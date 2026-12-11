use std::sync::Arc;

use astrid_core::{PrincipalId, PrincipalUid, UplinkDescriptor};

use super::{
    Capsule, CapsuleError, CapsuleId, CapsuleRegistry, CapsuleResult, InstanceEntry,
    ReplacedRuntime, RuntimeId, RuntimeKey, RuntimePublicationError, RuntimeScope, WasmHash,
    capsule_source_uuid, system_uplink_descriptors,
};

/// Descriptors checked against the registered owners and each other before publication.
struct CheckedSystemUplinks(Vec<UplinkDescriptor>);

impl CheckedSystemUplinks {
    fn new(
        registry: &CapsuleRegistry,
        id: &CapsuleId,
        descriptors: Vec<UplinkDescriptor>,
    ) -> CapsuleResult<Self> {
        let mut pending = std::collections::HashSet::new();
        for descriptor in &descriptors {
            if registry
                .uplinks
                .get(&descriptor.id)
                .is_some_and(|(owner, _)| owner != id)
                || !pending.insert(descriptor.id)
            {
                return Err(CapsuleError::UnsupportedEntryPoint(format!(
                    "Uplink already registered: {}",
                    descriptor.id
                )));
            }
        }
        Ok(Self(descriptors))
    }
}

impl CapsuleRegistry {
    /// Atomically replace the principal runtime currently visible in one view.
    ///
    /// The replacement capsule must already be loaded but not autonomously
    /// activated. No registry reader can observe a missing view or a partially
    /// installed generation.
    pub fn replace_principal_runtime(
        &mut self,
        expected: &RuntimeId,
        replacement: Box<dyn Capsule>,
        artifact: WasmHash,
        principal: &PrincipalId,
        uid: PrincipalUid,
    ) -> CapsuleResult<ReplacedRuntime> {
        let id = replacement.id().clone();
        if expected.key.scope() != RuntimeScope::Principal(uid)
            || self.runtime_id_for(principal, &id).as_ref() != Some(expected)
        {
            return Err(CapsuleError::ExecutionFailed(format!(
                "runtime generation changed before replacing '{id}' for '{principal}'"
            )));
        }
        if !replacement.manifest().uplinks.is_empty() {
            return Err(CapsuleError::UnsupportedEntryPoint(format!(
                "uplink capsule '{id}' requires explicit system runtime scope"
            )));
        }

        let runtime_id = self.next_runtime_id(id, artifact, RuntimeScope::Principal(uid))?;
        self.replace_principal_runtime_reserved(expected, replacement, runtime_id, principal, uid)
    }

    /// Atomically publish a preallocated principal generation.
    ///
    /// The reservation must be strictly newer than `expected` and must not
    /// already name an installed runtime. The current generation, an older
    /// reservation, and any live identity are refused before the registry
    /// changes.
    pub fn replace_principal_runtime_reserved(
        &mut self,
        expected: &RuntimeId,
        replacement: Box<dyn Capsule>,
        runtime_id: RuntimeId,
        principal: &PrincipalId,
        uid: PrincipalUid,
    ) -> CapsuleResult<ReplacedRuntime> {
        self.try_replace_principal_runtime_reserved(
            expected,
            replacement,
            runtime_id,
            principal,
            uid,
        )
        .map_err(|rejected| rejected.error)
    }

    /// Publish a reserved principal generation or return its candidate for teardown.
    /// The reservation must be newer than the expected principal generation and
    /// must not already name an installed runtime. Refusal returns the candidate
    /// for teardown and leaves the registry unchanged.
    pub fn try_replace_principal_runtime_reserved(
        &mut self,
        expected: &RuntimeId,
        replacement: Box<dyn Capsule>,
        runtime_id: RuntimeId,
        principal: &PrincipalId,
        uid: PrincipalUid,
    ) -> Result<ReplacedRuntime, RuntimePublicationError> {
        let id = replacement.id().clone();
        if runtime_id.key.scope() != RuntimeScope::Principal(uid)
            || runtime_id.key.capsule_id() != &id
        {
            return Err(RuntimePublicationError {
                capsule: replacement,
                error: CapsuleError::ExecutionFailed(format!(
                    "reserved runtime identity does not match principal replacement '{id}'"
                )),
            });
        }
        if !replacement.manifest().uplinks.is_empty() {
            return Err(RuntimePublicationError {
                capsule: replacement,
                error: CapsuleError::UnsupportedEntryPoint(format!(
                    "uplink capsule '{id}' requires explicit system runtime scope"
                )),
            });
        }
        if expected.key.scope() != RuntimeScope::Principal(uid)
            || self.runtime_id_for(principal, &id).as_ref() != Some(expected)
        {
            return Err(RuntimePublicationError {
                capsule: replacement,
                error: CapsuleError::ExecutionFailed(format!(
                    "runtime generation changed before replacing '{id}' for '{principal}'"
                )),
            });
        }
        if let Err(error) = self.admit_reserved_replacement(expected, &runtime_id) {
            return Err(RuntimePublicationError {
                capsule: replacement,
                error,
            });
        }
        let previous = self.swap_runtime(
            expected,
            runtime_id.clone(),
            replacement,
            Some(principal.clone()),
        )?;
        Ok(ReplacedRuntime {
            runtime_id,
            previous,
        })
    }

    /// Atomically replace an explicit system singleton and all of its views.
    pub fn replace_system_runtime(
        &mut self,
        expected: &RuntimeId,
        replacement: Box<dyn Capsule>,
        artifact: WasmHash,
    ) -> CapsuleResult<ReplacedRuntime> {
        let descriptors = self.system_replacement_uplinks(expected, replacement.as_ref())?;
        let runtime_id = self.next_runtime_id(
            replacement.id().clone(),
            artifact,
            RuntimeScope::SystemResident,
        )?;
        self.publish_system_replacement(expected, replacement, runtime_id, descriptors)
            .map_err(|rejected| rejected.error)
    }

    /// Atomically publish a preallocated system generation.
    pub fn replace_system_runtime_reserved(
        &mut self,
        expected: &RuntimeId,
        replacement: Box<dyn Capsule>,
        runtime_id: RuntimeId,
    ) -> CapsuleResult<ReplacedRuntime> {
        self.try_replace_system_runtime_reserved(expected, replacement, runtime_id)
            .map_err(|rejected| rejected.error)
    }

    /// Publish a reserved system replacement or return its candidate for teardown.
    ///
    /// # Errors
    ///
    /// A stale generation, mismatched reservation or conflicting uplink leaves the registry unchanged.
    /// The reservation must be newer than the expected system generation and
    /// must not already name an installed runtime. Refusal returns the candidate
    /// for teardown and leaves the registry unchanged.
    pub fn try_replace_system_runtime_reserved(
        &mut self,
        expected: &RuntimeId,
        replacement: Box<dyn Capsule>,
        runtime_id: RuntimeId,
    ) -> Result<ReplacedRuntime, RuntimePublicationError> {
        let descriptors =
            match self.reserved_system_uplinks(expected, replacement.as_ref(), &runtime_id) {
                Ok(descriptors) => descriptors,
                Err(error) => {
                    return Err(RuntimePublicationError {
                        capsule: replacement,
                        error,
                    });
                },
            };
        self.publish_system_replacement(expected, replacement, runtime_id, descriptors)
    }

    fn publish_system_replacement(
        &mut self,
        expected: &RuntimeId,
        replacement: Box<dyn Capsule>,
        runtime_id: RuntimeId,
        descriptors: CheckedSystemUplinks,
    ) -> Result<ReplacedRuntime, RuntimePublicationError> {
        let owner_alias = self
            .instances
            .get(expected)
            .and_then(|entry| entry.owner_alias.clone());
        let previous = self.swap_runtime(expected, runtime_id.clone(), replacement, owner_alias)?;
        let id = runtime_id.key.capsule_id();
        self.unregister_capsule_uplinks(id);
        for descriptor in descriptors.0 {
            self.uplinks.insert(descriptor.id, (id.clone(), descriptor));
        }
        Ok(ReplacedRuntime {
            runtime_id,
            previous,
        })
    }

    /// Preflight a prepared system replacement without consuming it.
    pub fn validate_system_runtime_replacement(
        &self,
        expected: &RuntimeId,
        replacement: &dyn Capsule,
        runtime_id: &RuntimeId,
    ) -> CapsuleResult<()> {
        self.reserved_system_uplinks(expected, replacement, runtime_id)
            .map(drop)
    }

    fn reserved_system_uplinks(
        &self,
        expected: &RuntimeId,
        replacement: &dyn Capsule,
        runtime_id: &RuntimeId,
    ) -> CapsuleResult<CheckedSystemUplinks> {
        let id = replacement.id();
        if runtime_id.key.scope() != RuntimeScope::SystemResident
            || runtime_id.key.capsule_id() != id
        {
            return Err(CapsuleError::ExecutionFailed(format!(
                "reserved runtime identity does not match system replacement '{id}'"
            )));
        }
        self.admit_reserved_replacement(expected, runtime_id)?;
        self.system_replacement_uplinks(expected, replacement)
    }

    fn system_replacement_uplinks(
        &self,
        expected: &RuntimeId,
        replacement: &dyn Capsule,
    ) -> CapsuleResult<CheckedSystemUplinks> {
        let id = replacement.id();
        if expected.key.scope() != RuntimeScope::SystemResident
            || !self.instances.contains_key(expected)
        {
            return Err(CapsuleError::ExecutionFailed(format!(
                "system runtime generation changed before replacing '{id}'"
            )));
        }
        if expected.key.capsule_id() != id {
            return Err(CapsuleError::ExecutionFailed(format!(
                "replacement capsule id '{id}' does not match runtime '{}'",
                expected.key.capsule_id()
            )));
        }
        CheckedSystemUplinks::new(self, id, system_uplink_descriptors(replacement)?)
    }

    /// A reservation may be published only when it is strictly newer than the
    /// installed generation and is not already installed. This read happens
    /// before any index, uplink, or view change.
    fn admit_reserved_replacement(
        &self,
        expected: &RuntimeId,
        reserved: &RuntimeId,
    ) -> CapsuleResult<()> {
        let id = reserved.key.capsule_id();
        if self.instances.contains_key(reserved) {
            return Err(CapsuleError::ExecutionFailed(format!(
                "reserved generation {} of '{id}' is already installed and cannot replace \
                 installed generation {}",
                reserved.generation(),
                expected.generation()
            )));
        }
        if reserved.generation() <= expected.generation() {
            return Err(CapsuleError::ExecutionFailed(format!(
                "reserved generation {} of '{id}' is not newer than installed generation {} \
                 and cannot replace it",
                reserved.generation(),
                expected.generation()
            )));
        }
        Ok(())
    }

    pub(super) fn next_runtime_id(
        &mut self,
        id: CapsuleId,
        artifact: WasmHash,
        scope: RuntimeScope,
    ) -> CapsuleResult<RuntimeId> {
        let generation = self.next_generation;
        self.next_generation = self.next_generation.checked_add(1).ok_or_else(|| {
            CapsuleError::ExecutionFailed("capsule runtime generation space exhausted".into())
        })?;
        Ok(RuntimeId {
            key: RuntimeKey::new(id, artifact, scope),
            generation,
        })
    }

    fn swap_runtime(
        &mut self,
        expected: &RuntimeId,
        runtime_id: RuntimeId,
        replacement: Box<dyn Capsule>,
        owner_alias: Option<PrincipalId>,
    ) -> Result<Arc<dyn Capsule>, RuntimePublicationError> {
        let previous_artifact = expected.key.artifact().clone();
        let Some(previous) = self.instances.remove(expected) else {
            return Err(RuntimePublicationError {
                error: CapsuleError::NotFound(format!("runtime {expected:?}")),
                capsule: replacement,
            });
        };
        let previous = previous.capsule;
        self.instances.insert(
            runtime_id.clone(),
            InstanceEntry {
                capsule: Arc::from(replacement),
                owner_alias,
            },
        );
        for view in self.views.values_mut() {
            for mapped in view.values_mut() {
                if mapped == expected {
                    *mapped = runtime_id.clone();
                }
            }
        }
        self.uuid_map
            .retain(|_, mapped_runtime| mapped_runtime != expected);
        let previous_source = self.source_uuid_by_runtime.remove(expected);
        if let Some(previous_source) = previous_source
            && !self
                .source_uuid_by_runtime
                .values()
                .any(|candidate| candidate == &previous_source)
        {
            self.uuid_id_map.remove(&previous_source);
        }
        let source_uuid =
            capsule_source_uuid(runtime_id.key.capsule_id(), runtime_id.key.artifact());
        for (principal, view) in &self.views {
            if view
                .values()
                .any(|mapped_runtime| mapped_runtime == &runtime_id)
            {
                self.uuid_map
                    .insert((source_uuid, principal.clone()), runtime_id.clone());
            }
        }
        self.source_uuid_by_runtime
            .insert(runtime_id.clone(), source_uuid);
        self.uuid_id_map
            .insert(source_uuid, runtime_id.key.capsule_id().clone());
        self.remove_legacy_uuid_mappings_if_unused(&previous_artifact);
        Ok(previous)
    }
}

#[cfg(test)]
mod tests;
