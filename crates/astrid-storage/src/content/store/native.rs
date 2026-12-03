//! Native composition hooks kept outside the public content-store surface.

use std::sync::Arc;

use crate::content_dag::VerifiedContent;
use crate::engine::PrincipalProjectionEngine;

use super::super::{ContentName, ContentWriteOutcome, PrincipalContentError};
use super::PrincipalContentStore;

impl<P: Ord, E> PrincipalContentStore<P, E> {
    /// Construct without a principal-specific quota.
    #[must_use]
    pub fn from_engine(engine: Arc<E>) -> Self {
        Self {
            engine,
            quota: None,
            validated_catalogs: Arc::new(
                parking_lot::Mutex::new(std::collections::BTreeMap::new()),
            ),
            validated_kv: Arc::new(crate::kv::KvValidationCache::default()),
            read_leases: Arc::new(super::ContentReadLeaseRegistry::default()),
            #[cfg(test)]
            list_invocations: std::sync::atomic::AtomicU64::new(0),
            #[cfg(test)]
            list_prefix_invocations: std::sync::atomic::AtomicU64::new(0),
            #[cfg(test)]
            prefix_exists_invocations: std::sync::atomic::AtomicU64::new(0),
            #[cfg(test)]
            decode_header_invocations: std::sync::atomic::AtomicU64::new(0),
            #[cfg(test)]
            catalog_validation_invocations: std::sync::atomic::AtomicU64::new(0),
        }
    }

    #[cfg(test)]
    pub(crate) fn engine(&self) -> Arc<E> {
        Arc::clone(&self.engine)
    }
}

impl<P, E> PrincipalContentStore<P, E>
where
    P: Clone + Ord + Send + Sync,
    E: PrincipalProjectionEngine<P>,
{
    pub(crate) fn publish_verified_content(
        &self,
        principal: &P,
        name: &ContentName,
        verified: VerifiedContent,
        staged_objects_inserted: u64,
    ) -> Result<ContentWriteOutcome, PrincipalContentError> {
        self.publish(principal, name, verified, None, staged_objects_inserted)
    }
}

#[cfg(not(target_family = "wasm"))]
impl crate::principal_state::NativePrincipalContentStore {
    pub(crate) fn while_entries_current<T>(
        &self,
        owner: &crate::StateOwner,
        names: &[ContentName; 4],
        expected: &[Option<crate::storage_model::ObjectId>; 4],
        effect: impl FnOnce() -> T,
    ) -> Result<Option<T>, PrincipalContentError> {
        let header = self.header(owner)?;
        let Some(root) = header.root else {
            return Ok(None);
        };
        let observe = |name| {
            self.catalog_lookup(owner, header.catalog, name)
                .map(|entry| entry.map(|entry| entry.file))
        };
        let observed = [
            observe(&names[0])?,
            observe(&names[1])?,
            observe(&names[2])?,
            observe(&names[3])?,
        ];
        if !crate::storage_model::RootState::matches_entries(expected, &observed) {
            return Ok(None);
        }
        self.engine
            .while_root_current(owner, root, effect)
            .map_err(|error| {
                crate::engine::PrincipalProjectionError::Engine(error.to_string()).into()
            })
    }
}
