//! Capsule registry.
//!
//! Manages loaded capsule instances and principal-scoped capsule views.
//!
//! Immutable capsule artifacts are content-addressed, but executable runtimes
//! are authority-scoped. A mutable Wasmtime `Store`/`Instance`, run task, native
//! child, subscription, readiness channel, or cancellation token is never shared
//! by two durable principal identities. Sharing stops at verified bytes and
//! compiled code.

use std::collections::HashMap;
use std::sync::Arc;

use tracing::{debug, info};
use uuid::Uuid;

use astrid_core::{PrincipalId, PrincipalUid};
use astrid_core::{UplinkCapabilities, UplinkDescriptor, UplinkId};

use crate::capsule::{Capsule, CapsuleId};
use crate::error::{CapsuleError, CapsuleResult};

mod compatibility;
pub(crate) mod generation;
mod replacement;
mod runtime_id;
mod uplink_index;
mod uplinks;
mod view_owner;
pub use runtime_id::{RuntimeId, RuntimeKey, RuntimeScope, WasmHash};

fn capsule_source_uuid(id: &CapsuleId, artifact: &WasmHash) -> Uuid {
    const CAPSULE_ID_NAMESPACE: Uuid = Uuid::from_u128(0x310714d5_9c6d_4c94_8187_75258f393bb6);
    let seed = format!("{}\0{}", id.as_str(), artifact.as_str());
    Uuid::new_v5(&CAPSULE_ID_NAMESPACE, seed.as_bytes())
}

fn system_uplink_descriptors(capsule: &dyn Capsule) -> CapsuleResult<Vec<UplinkDescriptor>> {
    let id = capsule.id();
    capsule
        .manifest()
        .uplinks
        .iter()
        .map(|uplink| {
            let source = astrid_core::uplink::UplinkSource::new_wasm(id.as_str()).map_err(|e| {
                CapsuleError::UnsupportedEntryPoint(format!("Failed to create source: {e}"))
            })?;
            Ok(
                UplinkDescriptor::builder(uplink.name.clone(), uplink.platform.clone())
                    .source(source)
                    .capabilities(UplinkCapabilities::receive_only())
                    .profile(uplink.profile)
                    .build(),
            )
        })
        .collect()
}

mod dependent_views;
mod generation_replacement;
mod instance_swap;
mod registration;
mod source_lookup;
mod view_lookup;
pub use view_lookup::RestartSnapshot;
mod viewers;
type InstanceEntry = instance_swap::Entry<dyn Capsule, PrincipalId>;

/// A selected runtime and its immutable package origin.
pub struct SharedPackageMatch {
    runtime: RuntimeId,
    origin: crate::capsule::RuntimePackageOrigin,
}

impl SharedPackageMatch {
    /// Return the actual runtime's source package, including its installation.
    #[must_use]
    pub const fn origin(&self) -> &crate::capsule::RuntimePackageOrigin {
        &self.origin
    }
}

/// Outcome of removing one principal's runtime view.
#[non_exhaustive]
pub struct Unregistered {
    /// A handle to the removed runtime.
    pub capsule: Arc<dyn Capsule>,
    /// `true` when the runtime itself was removed. A dependent system view can
    /// detach while its explicit owner and singleton remain live.
    pub torn_down: bool,
    /// Principal views removed by this operation, including dependent views
    /// when an explicit system runtime loses its owner. Order is unspecified.
    pub removed_principals: Vec<PrincipalId>,
}

/// Result of atomically replacing one runtime generation.
#[non_exhaustive]
pub struct ReplacedRuntime {
    /// Identity assigned to the newly published generation.
    pub runtime_id: RuntimeId,
    /// The generation removed from every affected view.
    pub previous: Arc<dyn Capsule>,
}

impl ReplacedRuntime {
    /// Resolve this receipt under the registry guard. A removed generation has no handle.
    #[must_use]
    pub fn installed(&self, registry: &CapsuleRegistry) -> Option<Arc<dyn Capsule>> {
        instance_swap::installed(&registry.instances, &self.runtime_id)
    }
}

/// Publication failure that preserves ownership of the activated candidate so
/// the kernel can cancel and unload it synchronously.
pub struct RuntimePublicationError {
    pub capsule: Box<dyn Capsule>,
    pub error: CapsuleError,
}

impl std::fmt::Debug for RuntimePublicationError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RuntimePublicationError")
            .field("capsule_id", &self.capsule.id())
            .field("error", &self.error)
            .finish()
    }
}

impl std::fmt::Debug for Unregistered {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Unregistered")
            .field("capsule_id", &self.capsule.id())
            .field("torn_down", &self.torn_down)
            .field("removed_view_count", &self.removed_principals.len())
            .finish()
    }
}

/// Registry of loaded capsules.
///
/// Stores authority-scoped runtime incarnations and per-principal views.
#[non_exhaustive]
pub struct CapsuleRegistry {
    instances: HashMap<RuntimeId, InstanceEntry>,
    views: HashMap<PrincipalId, HashMap<CapsuleId, RuntimeId>>,
    next_generation: u64,
    uplinks: HashMap<UplinkId, (CapsuleId, UplinkDescriptor)>,
    /// Legacy reverse map from WASM session UUIDs to capsule IDs.
    uuid_id_map: HashMap<Uuid, CapsuleId>,
    /// Principal-scoped map from public, content-derived source UUIDs to the
    /// current runtime generation. Identical artifacts intentionally retain the
    /// same wire UUID; the authentic principal view disambiguates them.
    uuid_map: HashMap<(Uuid, PrincipalId), RuntimeId>,
    /// Forward map from runtime incarnations to their live source IDs.
    source_uuid_by_runtime: HashMap<RuntimeId, Uuid>,
    /// Legacy caller-supplied UUID mappings retained at the artifact boundary.
    /// Resolution is scoped to a principal view, or fails closed when an
    /// unscoped lookup spans more than one authority-scoped runtime.
    legacy_uuid_map: HashMap<Uuid, WasmHash>,
}

impl CapsuleRegistry {
    /// Create an empty capsule registry.
    #[must_use]
    pub fn new() -> Self {
        Self {
            instances: HashMap::new(),
            views: HashMap::new(),
            next_generation: 1,
            uplinks: HashMap::new(),
            uuid_id_map: HashMap::new(),
            uuid_map: HashMap::new(),
            source_uuid_by_runtime: HashMap::new(),
            legacy_uuid_map: HashMap::new(),
        }
    }

    /// Register a principal-scoped capsule in the default principal's view.
    ///
    /// This compatibility wrapper is for older unit tests and single-principal
    /// callers. Kernel loading should prefer [`Self::register_for`] with an
    /// actual content hash.
    pub fn register(&mut self, capsule: Box<dyn Capsule>) -> CapsuleResult<()> {
        let id = capsule.id().clone();
        let version = capsule.manifest().package.version.clone();
        let hash = WasmHash::synthetic(id.as_str(), &version);
        self.register_for(capsule, hash, &PrincipalId::default())
    }

    /// Register a capsule under `hash` in `principal`'s view, owned by
    /// `principal`.
    ///
    /// This compatibility entry point creates a fresh principal runtime. An
    /// identical hash already loaded for another principal does not share any
    /// executable state.
    ///
    /// # Errors
    ///
    /// Returns an error when the principal already has a capsule with that ID,
    /// or when the capsule requires explicit System scope.
    pub fn register_for(
        &mut self,
        capsule: Box<dyn Capsule>,
        hash: WasmHash,
        principal: &PrincipalId,
    ) -> CapsuleResult<()> {
        // Compatibility edge for callers that do not yet have the durable
        // directory. Production kernel loads call `register_principal_runtime`
        // with the admitted UID. The derived value is local to this legacy API
        // and never used for durable storage or authorization.
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"astrid legacy registry principal uid\0");
        hasher.update(principal.as_str().as_bytes());
        let uid = PrincipalUid::from_bytes(*hasher.finalize().as_bytes());
        self.register_principal_runtime(capsule, hash, principal, uid)
            .map(|_| ())
    }

    /// Register a fresh executable runtime owned by one durable principal.
    ///
    /// A second principal loading identical bytes receives a distinct runtime
    /// generation. The compiled artifact cache may still reuse immutable code.
    pub fn register_principal_runtime(
        &mut self,
        capsule: Box<dyn Capsule>,
        artifact: WasmHash,
        principal: &PrincipalId,
        uid: PrincipalUid,
    ) -> CapsuleResult<RuntimeId> {
        if !capsule.manifest().uplinks.is_empty() {
            return Err(CapsuleError::UnsupportedEntryPoint(format!(
                "uplink capsule '{}' requires explicit system runtime scope",
                capsule.id()
            )));
        }
        let runtime_id =
            self.reserve_runtime_id(capsule.id().clone(), artifact, RuntimeScope::Principal(uid))?;
        self.commit_reserved_runtime(capsule, runtime_id, principal, Some(principal.clone()))
    }

    /// Register a fresh explicit system runtime.
    pub fn register_system_runtime(
        &mut self,
        capsule: Box<dyn Capsule>,
        artifact: WasmHash,
        view_principal: &PrincipalId,
    ) -> CapsuleResult<RuntimeId> {
        if let Some(runtime_id) = self.system_runtime_for_hash(capsule.id(), &artifact) {
            self.add_system_view(capsule.id(), &runtime_id, view_principal)?;
            return Ok(runtime_id);
        }
        let runtime_id =
            self.reserve_runtime_id(capsule.id().clone(), artifact, RuntimeScope::SystemResident)?;
        self.commit_reserved_runtime(
            capsule,
            runtime_id,
            view_principal,
            Some(view_principal.clone()),
        )
    }

    /// Reserve the exact generation identity before constructing its mutable
    /// runtime. A reservation carries no authority and is safe to abandon.
    pub fn reserve_runtime_id(
        &mut self,
        id: CapsuleId,
        artifact: WasmHash,
        scope: RuntimeScope,
    ) -> CapsuleResult<RuntimeId> {
        self.next_runtime_id(id, artifact, scope)
    }

    /// Commit a previously validated runtime generation.
    fn commit_reserved_runtime(
        &mut self,
        capsule: Box<dyn Capsule>,
        runtime_id: RuntimeId,
        view_principal: &PrincipalId,
        owner_alias: Option<PrincipalId>,
    ) -> CapsuleResult<RuntimeId> {
        let id = runtime_id.key().capsule_id();
        if id != capsule.id() {
            return Err(CapsuleError::ExecutionFailed(format!(
                "reserved runtime belongs to '{id}', not '{}'",
                capsule.id()
            )));
        }
        let artifact = runtime_id.key().artifact();
        let scope = runtime_id.key().scope();
        if matches!(scope, RuntimeScope::Principal(_)) && !capsule.manifest().uplinks.is_empty() {
            return Err(CapsuleError::UnsupportedEntryPoint(format!(
                "uplink capsule '{id}' requires explicit system runtime scope"
            )));
        }
        if self
            .views
            .get(view_principal)
            .is_some_and(|view| view.contains_key(id))
        {
            return Err(CapsuleError::UnsupportedEntryPoint(format!(
                "Already registered: {id}"
            )));
        }

        let generation = runtime_id.generation();
        let descriptors = if scope == RuntimeScope::SystemResident {
            system_uplink_descriptors(capsule.as_ref())?
        } else {
            Vec::new()
        };
        let mut pending_ids = std::collections::HashSet::new();
        for descriptor in &descriptors {
            if self.uplinks.contains_key(&descriptor.id) || !pending_ids.insert(descriptor.id) {
                return Err(CapsuleError::UnsupportedEntryPoint(format!(
                    "Uplink already registered: {}",
                    descriptor.id
                )));
            }
        }
        let capsule: Arc<dyn Capsule> = Arc::from(capsule);
        for descriptor in descriptors {
            self.uplinks.insert(descriptor.id, (id.clone(), descriptor));
        }

        info!(capsule_id = %id, ?scope, view = %view_principal, hash = %artifact, generation, "Registered authority-scoped capsule runtime");
        let source_uuid = capsule_source_uuid(id, artifact);
        Ok(registration::Registration {
            runtime: runtime_id,
            principal: view_principal.clone(),
            source: source_uuid,
            entry: InstanceEntry {
                capsule,
                owner_alias,
            },
        }
        .publish(
            &mut self.instances,
            &mut self.views,
            &mut self.uuid_map,
            &mut self.source_uuid_by_runtime,
            &mut self.uuid_id_map,
        ))
    }

    /// Publish a reserved runtime while preserving the candidate on error.
    pub fn try_register_reserved_runtime(
        &mut self,
        capsule: Box<dyn Capsule>,
        runtime_id: RuntimeId,
        view_principal: &PrincipalId,
        owner_alias: Option<PrincipalId>,
    ) -> Result<RuntimeId, RuntimePublicationError> {
        if let Err(error) =
            self.validate_reserved_runtime(capsule.as_ref(), &runtime_id, view_principal)
        {
            return Err(RuntimePublicationError { capsule, error });
        }
        Ok(self
            .commit_reserved_runtime(capsule, runtime_id, view_principal, owner_alias)
            .expect("validated runtime publication must commit"))
    }

    fn validate_reserved_runtime(
        &self,
        capsule: &dyn Capsule,
        runtime_id: &RuntimeId,
        view_principal: &PrincipalId,
    ) -> CapsuleResult<()> {
        let id = capsule.id();
        if runtime_id.key().capsule_id() != id {
            return Err(CapsuleError::ExecutionFailed(format!(
                "reserved runtime belongs to '{}', not '{id}'",
                runtime_id.key().capsule_id()
            )));
        }
        if matches!(runtime_id.key().scope(), RuntimeScope::Principal(_))
            && !capsule.manifest().uplinks.is_empty()
        {
            return Err(CapsuleError::UnsupportedEntryPoint(format!(
                "uplink capsule '{id}' requires explicit system runtime scope"
            )));
        }
        if self
            .views
            .get(view_principal)
            .is_some_and(|view| view.contains_key(id))
        {
            return Err(CapsuleError::UnsupportedEntryPoint(format!(
                "Already registered: {id}"
            )));
        }
        let mut pending = std::collections::HashSet::new();
        for descriptor in system_uplink_descriptors(capsule)? {
            if self.uplinks.contains_key(&descriptor.id) || !pending.insert(descriptor.id) {
                return Err(CapsuleError::UnsupportedEntryPoint(format!(
                    "Uplink already registered: {}",
                    descriptor.id
                )));
            }
        }
        Ok(())
    }

    /// Add an already-loaded explicit system runtime to `principal`'s view.
    ///
    /// # Errors
    ///
    /// Returns [`CapsuleError::NotFound`] if no instance exists for `hash`, or
    /// an unsupported-entry error if the principal already has `id`.
    pub fn register_existing(
        &mut self,
        id: &CapsuleId,
        hash: &WasmHash,
        principal: &PrincipalId,
    ) -> CapsuleResult<()> {
        if self
            .views
            .get(principal)
            .is_some_and(|view| view.contains_key(id))
        {
            return Err(CapsuleError::UnsupportedEntryPoint(format!(
                "Already registered: {id}"
            )));
        }
        let runtime_id = self.system_runtime_for_hash(id, hash).ok_or_else(|| {
            CapsuleError::NotFound(format!(
                "system runtime {id} ({hash}); principal runtimes cannot be shared"
            ))
        })?;
        self.add_system_view(id, &runtime_id, principal)
    }

    /// Find a shared runtime built from the same fixed package
    /// files as this view. Owner-local installation markers may differ.
    #[must_use]
    pub fn shared_package_match(
        &self,
        id: &CapsuleId,
        hash: &WasmHash,
        requested: astrid_storage::CapsulePublicationIdentity,
    ) -> Option<SharedPackageMatch> {
        let runtime = view_lookup::shared_where(&self.instances, id, hash, |entry| {
            entry
                .capsule
                .package_origin()
                .is_some_and(|origin| origin.publication.same_content(requested))
        })?;
        let origin = self
            .instances
            .get(&runtime)?
            .capsule
            .package_origin()?
            .clone();
        Some(SharedPackageMatch { runtime, origin })
    }

    /// Attach the selected generation while holding its viewer and source
    /// package guards. The selection names a concrete runtime, even when
    /// other generations have the same executable hash.
    ///
    /// # Errors
    /// Refuses a superseded runtime or an occupied view.
    pub fn register_package_view(
        &mut self,
        selected: SharedPackageMatch,
        principal: &PrincipalId,
    ) -> CapsuleResult<()> {
        let id = selected.runtime.key().capsule_id();
        if self.runtime_id_for(principal, id).is_some() {
            return Err(CapsuleError::UnsupportedEntryPoint(format!(
                "Already registered: {id}"
            )));
        }
        let origin = self
            .instances
            .get(&selected.runtime)
            .and_then(|entry| entry.capsule.package_origin());
        if origin != Some(&selected.origin) {
            return Err(CapsuleError::NotFound(format!(
                "shared package runtime {id} was superseded"
            )));
        }
        self.add_system_view(id, &selected.runtime, principal)
    }

    /// Attach a shared system runtime from the explicitly unbound portal.
    /// Durable runtimes use [Self::register_package_view] instead.
    ///
    /// # Errors
    /// Refuses if the view cannot be added.
    pub fn register_unbound_system_view(
        &mut self,
        id: &CapsuleId,
        hash: &WasmHash,
        principal: &PrincipalId,
    ) -> CapsuleResult<bool> {
        let Some(runtime) = view_lookup::shared_where(&self.instances, id, hash, |entry| {
            entry.capsule.package_origin().is_none()
        }) else {
            return Ok(false);
        };
        if self.runtime_id_for(principal, id).is_some() {
            return Err(CapsuleError::UnsupportedEntryPoint(format!(
                "Already registered: {id}"
            )));
        }
        self.add_system_view(id, &runtime, principal)?;
        Ok(true)
    }

    fn system_runtime_for_hash(&self, id: &CapsuleId, hash: &WasmHash) -> Option<RuntimeId> {
        view_lookup::shared(&self.instances, id, hash)
    }

    /// Whether this exact capsule artifact has an explicit System runtime.
    #[must_use]
    pub fn contains_system_runtime(&self, id: &CapsuleId, hash: &WasmHash) -> bool {
        self.system_runtime_for_hash(id, hash).is_some()
    }

    fn add_system_view(
        &mut self,
        id: &CapsuleId,
        runtime_id: &RuntimeId,
        principal: &PrincipalId,
    ) -> CapsuleResult<()> {
        let entry = self
            .instances
            .get(runtime_id)
            .ok_or_else(|| CapsuleError::NotFound(format!("runtime {runtime_id:?}")))?;
        if runtime_id.key().scope() != RuntimeScope::SystemResident {
            return Err(CapsuleError::UnsupportedEntryPoint(
                "only explicit system runtimes may have multiple principal views".into(),
            ));
        }
        if entry.capsule.id() != id {
            return Err(CapsuleError::UnsupportedEntryPoint(format!(
                "Runtime is registered for capsule {}",
                entry.capsule.id()
            )));
        }
        view_lookup::attach(
            &mut self.views,
            &mut self.uuid_map,
            &self.source_uuid_by_runtime,
            principal,
            runtime_id,
        );
        info!(capsule_id = %id, principal = %principal, generation = runtime_id.generation(), "Registered explicit system capsule view");
        Ok(())
    }

    /// Unregister a capsule from the default principal's view.
    ///
    /// # Errors
    ///
    /// Returns [`CapsuleError::NotFound`] if the capsule is absent from the
    /// default principal's view.
    pub fn unregister(&mut self, id: &CapsuleId) -> CapsuleResult<Unregistered> {
        self.unregister_for(&PrincipalId::default(), id)
    }

    /// Unregister a capsule from `principal`'s view.
    ///
    /// A principal runtime is always removed. An explicit system runtime is
    /// removed when its owner departs or after its last dependent view leaves.
    ///
    /// # Errors
    ///
    /// Returns [`CapsuleError::NotFound`] if the capsule is absent from that
    /// principal's view.
    pub fn unregister_for(
        &mut self,
        principal: &PrincipalId,
        id: &CapsuleId,
    ) -> CapsuleResult<Unregistered> {
        let (runtime_id, capsule) =
            view_lookup::detach(&mut self.views, &self.instances, principal, id)
                .ok_or_else(|| CapsuleError::NotFound(format!("capsule {id}")))?;
        let capsule = capsule.expect("principal view referenced missing capsule runtime");

        let mut removed_principals = vec![principal.clone()];
        let torn_down = dependent_views::depart(
            &mut self.views,
            &mut self.instances,
            &runtime_id,
            principal,
            &mut removed_principals,
        );
        dependent_views::revoke_sources(
            &mut self.uuid_map,
            &mut self.source_uuid_by_runtime,
            &mut self.uuid_id_map,
            &runtime_id,
            principal,
            torn_down,
        );
        if torn_down {
            uplink_index::prune_unviewed(&self.views, &mut self.uplinks, id);
            self.remove_legacy_uuid_mappings_if_unused(runtime_id.key().artifact());
            info!(capsule_id = %id, principal = %principal, generation = runtime_id.generation(), "Unregistered capsule runtime");
        } else {
            info!(capsule_id = %id, principal = %principal, generation = runtime_id.generation(), "Unregistered system capsule view (runtime retained)");
        }

        Ok(Unregistered {
            capsule,
            torn_down,
            removed_principals,
        })
    }

    // -----------------------------------------------------------------
    // UUID mapping
    // -----------------------------------------------------------------

    /// Register a session UUID for a capsule ID.
    ///
    /// Called during WASM capsule load so that host functions can resolve
    /// IPC `source_id` UUIDs back to capsule identities.
    ///
    /// Silently overwrites on duplicate UUID. Installed WASM runtimes use a
    /// deterministic v5 UUID derived from capsule ID and artifact hash.
    pub fn register_uuid(&mut self, uuid: Uuid, capsule_id: CapsuleId) {
        debug!(
            %uuid,
            capsule_id = %capsule_id,
            "Registered capsule UUID ID mapping"
        );
        self.uuid_id_map.insert(uuid, capsule_id);
    }

    /// Register a legacy caller-supplied UUID for an artifact hash.
    ///
    /// The mapping intentionally stops at immutable artifact identity. Scoped
    /// lookup resolves it through the caller's current view; unscoped lookup
    /// succeeds only when exactly one live runtime uses the artifact.
    pub fn register_instance_uuid(&mut self, uuid: Uuid, hash: WasmHash) {
        debug!(%uuid, hash = %hash, "Registered legacy artifact UUID mapping");
        self.legacy_uuid_map.insert(uuid, hash);
    }

    /// Look up a capsule instance by source UUID within one principal view.
    #[must_use]
    pub fn find_instance_by_uuid_for(
        &self,
        principal: &PrincipalId,
        uuid: &Uuid,
    ) -> Option<Arc<dyn Capsule>> {
        source_lookup::capsule_for(
            &self.uuid_map,
            &self.legacy_uuid_map,
            &self.instances,
            &self.views,
            (*uuid, principal.clone()),
        )
    }

    /// Compatibility lookup. Returns a runtime only when the UUID is
    /// unambiguous across all principal views; security-sensitive callers must
    /// use [`Self::find_instance_by_uuid_for`].
    #[must_use]
    pub fn find_instance_by_uuid(&self, uuid: &Uuid) -> Option<Arc<dyn Capsule>> {
        let mut matches: Box<dyn Iterator<Item = &RuntimeId> + '_> =
            if let Some(artifact) = self.legacy_uuid_map.get(uuid) {
                Box::new(
                    self.instances
                        .keys()
                        .filter(move |runtime_id| runtime_id.key().artifact() == artifact),
                )
            } else {
                Box::new(
                    self.uuid_map
                        .iter()
                        .filter(|((candidate, _), _)| candidate == uuid)
                        .map(|(_, runtime_id)| runtime_id),
                )
            };
        let first = matches.next()?;
        if matches.any(|candidate| candidate != first) {
            return None;
        }
        self.instances
            .get(first)
            .map(|entry| Arc::clone(&entry.capsule))
    }

    /// Look up a capsule ID by its session UUID.
    #[must_use]
    pub fn find_by_uuid(&self, uuid: &Uuid) -> Option<&CapsuleId> {
        self.uuid_id_map.get(uuid)
    }

    /// Whether any runtime currently uses this immutable artifact hash.
    #[must_use]
    pub fn contains_hash(&self, hash: &WasmHash) -> bool {
        dependent_views::uses_artifact(&self.instances, hash)
    }

    fn remove_legacy_uuid_mappings_if_unused(&mut self, artifact: &WasmHash) {
        dependent_views::prune_legacy(&mut self.legacy_uuid_map, &self.instances, artifact);
    }

    /// Get a shared reference to a capsule by ID.
    ///
    /// This compatibility wrapper resolves across any principal view. Security
    /// sensitive callers should use [`Self::get_for`].
    #[must_use]
    pub fn get(&self, id: &CapsuleId) -> Option<Arc<dyn Capsule>> {
        self.get_any(id)
    }

    /// Get a capsule visible to `principal`.
    ///
    /// Returns a cloned `Arc` so callers can use the capsule after releasing
    /// the registry lock.
    #[must_use]
    pub fn get_for(&self, principal: &PrincipalId, id: &CapsuleId) -> Option<Arc<dyn Capsule>> {
        view_lookup::capsule_for(&self.views, &self.instances, principal, id)
    }

    /// Capture the installed capsule and its generation together before restart preparation.
    #[must_use]
    pub fn restart_snapshot_for(
        &self,
        principal: &PrincipalId,
        id: &CapsuleId,
        expected: Option<&RuntimeId>,
    ) -> RestartSnapshot<RuntimeId, dyn Capsule> {
        view_lookup::snapshot(&self.views, &self.instances, principal, id, expected)
    }

    /// Runtime incarnation currently visible as `id` to `principal`.
    #[must_use]
    pub fn runtime_id_for(&self, principal: &PrincipalId, id: &CapsuleId) -> Option<RuntimeId> {
        view_lookup::resolve(&self.views, principal, id).cloned()
    }

    /// Check the captured generation against this principal's current capsule view.
    #[must_use]
    pub fn is_current_runtime(
        &self,
        principal: &PrincipalId,
        id: &CapsuleId,
        expected: &RuntimeId,
    ) -> bool {
        view_lookup::current(&self.views, principal, id, expected)
    }

    /// Runtime identities and handles visible to one principal.
    #[must_use]
    pub fn cloned_runtimes_for(
        &self,
        principal: &PrincipalId,
    ) -> Vec<(RuntimeId, Arc<dyn Capsule>)> {
        self.views.get(principal).map_or_else(Vec::new, |view| {
            view.values()
                .filter_map(|runtime_id| {
                    self.instances
                        .get(runtime_id)
                        .map(|entry| (runtime_id.clone(), Arc::clone(&entry.capsule)))
                })
                .collect()
        })
    }

    /// Every distinct runtime incarnation and handle.
    #[must_use]
    pub fn cloned_runtimes(&self) -> Vec<(RuntimeId, Arc<dyn Capsule>)> {
        self.instances
            .iter()
            .map(|(runtime_id, entry)| (runtime_id.clone(), Arc::clone(&entry.capsule)))
            .collect()
    }

    /// One health/lifecycle representative per distinct runtime generation.
    #[must_use]
    pub fn cloned_runtimes_with_principal(
        &self,
    ) -> Vec<(PrincipalId, RuntimeId, Arc<dyn Capsule>)> {
        self.instances
            .iter()
            .filter_map(|(runtime_id, entry)| {
                let principal = entry.owner_alias.clone().or_else(|| {
                    self.views.iter().find_map(|(principal, view)| {
                        view.values()
                            .any(|candidate| candidate == runtime_id)
                            .then(|| principal.clone())
                    })
                })?;
                Some((principal, runtime_id.clone(), Arc::clone(&entry.capsule)))
            })
            .collect()
    }

    /// Explicit system runtimes only. Principal-less lifecycle events must not
    /// select an arbitrary human principal runtime.
    #[must_use]
    pub fn cloned_system_runtimes(&self) -> Vec<(RuntimeId, Arc<dyn Capsule>)> {
        self.instances
            .iter()
            .filter(|(runtime_id, _)| runtime_id.key().scope() == RuntimeScope::SystemResident)
            .map(|(runtime_id, entry)| (runtime_id.clone(), Arc::clone(&entry.capsule)))
            .collect()
    }

    /// Get a capsule from any principal view.
    #[must_use]
    pub fn get_any(&self, id: &CapsuleId) -> Option<Arc<dyn Capsule>> {
        self.views.values().find_map(|view| {
            let runtime_id = view.get(id)?;
            self.instances
                .get(runtime_id)
                .map(|entry| Arc::clone(&entry.capsule))
        })
    }

    /// List capsule IDs visible to the default principal.
    #[must_use]
    pub fn list(&self) -> Vec<&CapsuleId> {
        self.list_for(&PrincipalId::default())
    }

    /// List capsule IDs visible to `principal`.
    #[must_use]
    pub fn list_for(&self, principal: &PrincipalId) -> Vec<&CapsuleId> {
        self.views
            .get(principal)
            .map_or_else(Vec::new, |view| view.keys().collect())
    }

    /// List capsule IDs from every principal view, deduplicated by ID.
    #[must_use]
    pub fn list_any(&self) -> Vec<&CapsuleId> {
        let mut ids = Vec::new();
        for view in self.views.values() {
            for id in view.keys() {
                if !ids.contains(&id) {
                    ids.push(id);
                }
            }
        }
        ids
    }

    /// The content [`WasmHash`] that `principal`'s view resolves `id` to, if any.
    ///
    /// Two principals can resolve the same id to DIFFERENT hashes (per-principal
    /// installs of different versions), so a restart must pin the specific hash
    /// the requesting principal views rather than assume one hash per id.
    #[must_use]
    pub fn hash_for(&self, principal: &PrincipalId, id: &CapsuleId) -> Option<WasmHash> {
        view_lookup::resolve(&self.views, principal, id)
            .map(|runtime_id| runtime_id.key().artifact().clone())
    }

    /// Kernel-stamped IPC source ID for the runtime visible as `id` to
    /// `principal`.
    #[must_use]
    pub fn source_id_for(&self, principal: &PrincipalId, id: &CapsuleId) -> Option<Uuid> {
        let runtime_id = view_lookup::resolve(&self.views, principal, id)?;
        self.source_uuid_by_runtime.get(runtime_id).copied()
    }

    /// Return an arbitrary principal whose view contains `id`.
    #[must_use]
    pub fn any_principal_with(&self, id: &CapsuleId) -> Option<PrincipalId> {
        self.views
            .iter()
            .find(|(_, view)| view.contains_key(id))
            .map(|(principal, _)| principal.clone())
    }

    /// Every principal whose view contains `id`.
    ///
    /// Principal runtimes have one viewer. Explicit System runtimes may have
    /// several views, all of which are returned. Order is unspecified.
    #[must_use]
    pub fn principals_viewing(&self, id: &CapsuleId) -> Vec<PrincipalId> {
        self.views
            .iter()
            .filter(|(_, view)| view.contains_key(id))
            .map(|(principal, _)| principal.clone())
            .collect()
    }

    /// Iterator over all distinct loaded capsule instances.
    pub fn values(&self) -> impl Iterator<Item = &(dyn Capsule + '_)> {
        self.instances.values().map(|entry| entry.capsule.as_ref())
    }

    /// Snapshot of cloned `Arc` handles to every distinct loaded instance.
    ///
    /// One pass over the map (the public [`Self::values`] yields `&dyn Capsule`,
    /// so it can't be `cloned()` into owned handles). Lets a caller release the
    /// registry lock before doing async work on the capsules (e.g. invoking an
    /// interceptor that may `block_in_place`).
    #[must_use]
    pub fn cloned_values(&self) -> Vec<Arc<dyn Capsule>> {
        self.instances
            .values()
            .map(|entry| Arc::clone(&entry.capsule))
            .collect()
    }

    /// Snapshot of `(viewing principal, capsule)` for every principal view.
    ///
    /// A principal runtime appears once for its owner. An explicit System
    /// runtime appears once per principal view, sharing its `Arc` deliberately.
    #[must_use]
    pub fn cloned_values_with_principal(&self) -> Vec<(PrincipalId, Arc<dyn Capsule>)> {
        let mut out = Vec::new();
        for (principal, view) in &self.views {
            for runtime_id in view.values() {
                if let Some(entry) = self.instances.get(runtime_id) {
                    out.push((principal.clone(), Arc::clone(&entry.capsule)));
                }
            }
        }
        out
    }

    /// Snapshot of `(viewing principal, content hash, capsule)` for every view.
    ///
    /// Like [`cloned_values_with_principal`](Self::cloned_values_with_principal)
    /// but also carries the [`WasmHash`] each view resolves to. A capsule id can
    /// legitimately map to TWO distinct hashes at once — e.g. `default` on
    /// `foo@1.0` and `alice` on `foo@2.0`, since installs are owned by each
    /// principal's immutable UID and each derives its own content hash. The
    /// health monitor keys dedup and restart by
    /// `(id, hash)` off this snapshot so two distinct runtimes for one id are each
    /// probed and restarted independently rather than collapsed to one.
    #[must_use]
    pub fn cloned_values_with_principal_and_hash(
        &self,
    ) -> Vec<(PrincipalId, WasmHash, Arc<dyn Capsule>)> {
        let mut out = Vec::new();
        for (principal, view) in &self.views {
            for runtime_id in view.values() {
                if let Some(entry) = self.instances.get(runtime_id) {
                    out.push((
                        principal.clone(),
                        runtime_id.key().artifact().clone(),
                        Arc::clone(&entry.capsule),
                    ));
                }
            }
        }
        out
    }

    /// Every principal whose view resolves `id` to the specific `hash`.
    ///
    /// Distinct from [`principals_viewing`](Self::principals_viewing), which
    /// returns every viewer of the id regardless of which hash they point at.
    /// A per-`(id, hash)` restart must rebuild ONLY the views pointing at the
    /// failed runtime's exact hash — rebuilding a viewer that points at a
    /// *different* hash of the same id would wrongly re-home it onto the
    /// restarted version. Order is unspecified (`HashMap` iteration).
    #[must_use]
    pub fn principals_viewing_hash(&self, id: &CapsuleId, hash: &WasmHash) -> Vec<PrincipalId> {
        self.views
            .iter()
            .filter(|(_, view)| {
                view.get(id)
                    .is_some_and(|runtime_id| runtime_id.key().artifact() == hash)
            })
            .map(|(principal, _)| principal.clone())
            .collect()
    }

    /// Every alias whose view targets this exact runtime generation.
    #[must_use]
    pub fn principals_viewing_runtime(&self, runtime_id: &RuntimeId) -> Vec<PrincipalId> {
        viewers::viewers(&self.views, runtime_id)
    }

    /// Snapshot of cloned `Arc` handles visible to `principal`.
    #[must_use]
    pub fn cloned_values_for(&self, principal: &PrincipalId) -> Vec<Arc<dyn Capsule>> {
        self.views.get(principal).map_or_else(Vec::new, |view| {
            view.values()
                .filter_map(|runtime_id| {
                    self.instances
                        .get(runtime_id)
                        .map(|entry| Arc::clone(&entry.capsule))
                })
                .collect()
        })
    }

    /// Number of distinct loaded runtime generations.
    #[must_use]
    pub fn len(&self) -> usize {
        self.instances.len()
    }

    /// Whether the registry is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.instances.is_empty()
    }

    /// Number of principal views that reference `hash`, or `None` if absent.
    /// This preserves the pre-runtime-scope public hash-query semantics.
    #[must_use]
    pub fn refcount_for_hash(&self, hash: &WasmHash) -> Option<usize> {
        let count = self
            .views
            .values()
            .flat_map(HashMap::values)
            .filter(|runtime_id| runtime_id.key().artifact() == hash)
            .count();
        (count > 0).then_some(count)
    }
}

impl Default for CapsuleRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for CapsuleRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CapsuleRegistry")
            .field("instance_count", &self.instances.len())
            .field("view_count", &self.views.len())
            .field("uplink_count", &self.uplinks.len())
            .finish()
    }
}

#[cfg(test)]
#[path = "registry_tests.rs"]
mod tests;
