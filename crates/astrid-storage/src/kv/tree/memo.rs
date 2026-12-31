//! One publication epoch invalidates pre-purge work without owner tombstones.
use super::{KvValidationCache, MemoEpoch};
use crate::content::CatalogValidation;
use parking_lot::Mutex;
use std::collections::BTreeMap;
use std::sync::atomic::Ordering;

#[derive(Clone, Copy)]
pub(super) struct MemoSnapshot {
    pub(super) root: crate::storage_model::RootState,
    pub(super) epoch: MemoEpoch,
}

impl<P: Ord> KvValidationCache<P> {
    pub(crate) fn memo_epoch(&self) -> MemoEpoch {
        MemoEpoch::new(self.epoch.load(Ordering::Acquire))
    }

    pub(super) fn epoch_is_current(&self, epoch: MemoEpoch) -> bool {
        // Exhaustion conservatively disables memo publication, never wraps to
        // a ticket held by old work. Authoritative reads remain unaffected.
        epoch.is_current(self.memo_epoch())
    }

    pub(crate) fn forget_owner(&self, owner: &P, catalogs: &Mutex<BTreeMap<P, CatalogValidation>>) {
        // Same guard/order as every publisher; a no-op purge also invalidates
        // already-admitted work even though its immutable root did not change.
        let mut projections = self.projections.lock();
        self.epoch.store(
            MemoEpoch::new(self.epoch.load(Ordering::Relaxed)).after_purge(),
            Ordering::Release,
        );
        self.trees.lock().remove(owner);
        super::memo_projection::forget(&mut projections, owner);
        catalogs.lock().remove(owner);
    }
}

impl<P: Clone + Ord> KvValidationCache<P> {
    /// Check the captured root while holding the purge/publication guard.
    /// The callback may query currency only, never validate or commit a graph.
    pub(crate) fn publish_catalog_if_current<E>(
        &self,
        catalogs: &Mutex<BTreeMap<P, CatalogValidation>>,
        owner: &P,
        epoch: MemoEpoch,
        validation: CatalogValidation,
        expected: Option<crate::storage_model::RootState>,
        sample: impl FnOnce(&P) -> Result<Option<crate::storage_model::RootState>, E>,
    ) -> bool {
        let _publication = self.projections.lock();
        epoch.publish_if_current(
            self.memo_epoch(),
            owner,
            expected,
            validation,
            sample,
            |owner, exact| {
                catalogs.lock().insert(owner.clone(), exact);
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exhausted_epoch_never_wraps_or_admits_a_stale_memo() {
        let cache = KvValidationCache::<String>::default();
        let catalogs = Mutex::new(BTreeMap::new());
        let owner = "retiring".to_owned();
        cache.epoch.store(u64::MAX - 1, Ordering::Release);
        let old = cache.memo_epoch();
        cache.forget_owner(&owner, &catalogs);
        assert!(!cache.epoch_is_current(old));
        assert!(!cache.epoch_is_current(cache.memo_epoch()));
        cache.forget_owner(&owner, &catalogs);
        assert_eq!(cache.epoch.load(Ordering::Acquire), u64::MAX);
    }
}
