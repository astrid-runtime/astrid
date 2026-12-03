//! Runtime handle snapshots for lifecycle management.

use std::sync::Arc;

use astrid_core::PrincipalId;

use super::{Capsule, CapsuleRegistry, RuntimeId, RuntimeScope};

impl CapsuleRegistry {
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
}
