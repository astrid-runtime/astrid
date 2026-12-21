//! Whole-cache eviction without rebuilding indexes that are being discarded.

use super::{CacheState, projection_charge, resident};

impl<P: Ord> CacheState<P> {
    pub(super) fn clear(&mut self) {
        self.evictions = self
            .evictions
            .saturating_add(u64::try_from(self.entries.len()).unwrap_or(u64::MAX));
        self.projection_evictions = self
            .projection_evictions
            .saturating_add(self.resident_projection_entries);
        // The caller holds both accounting and state locks. Drop every owned
        // reference before returning its leases, preserving ordinary eviction
        // metrics without allocating an ID list or rebalancing each index.
        resident::clear(&mut self.entries);
        self.lru.clear();
        self.principals.clear();
        self.resident_record_bytes = 0;
        self.resident_association_bytes = 0;
        self.resident_associations = 0;
        self.resident_projection_bytes = 0;
        self.resident_projection_entries = 0;
    }
}

impl<P: Clone + Ord> CacheState<P> {
    pub(super) fn clear_principal(&mut self, principal: &P) {
        let Some((principal, partition)) = self.principals.remove_entry(principal) else {
            return;
        };
        let membership = principal;
        // Take this partition once. Its forward entries and LRU are discarded,
        // so only surviving physical records need inverse-index maintenance.
        // Owned canonical identity remains alive until all its links are gone.
        for (object, principal_entry) in partition.entries {
            let (projection, projections) = projection_charge(&principal_entry.projections);
            self.release_association(projection, projections);
            self.projection_evictions = self.projection_evictions.saturating_add(projections);
            let remove_physical =
                resident::membership_mut(&mut self.entries, object).is_some_and(|(_, members)| {
                    members.remove(membership.as_ref());
                    members.is_empty()
                });
            if remove_physical {
                self.remove_physical(object);
            }
        }
        // All payloads, the discarded LRU and canonical identity are dropped
        // before the caller releases physical and principal leases.
    }
}
