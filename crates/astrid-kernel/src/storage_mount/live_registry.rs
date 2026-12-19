//! Keep production live-table mutations behind the mount reservation lock.

use std::sync::{Arc, MutexGuard};

use astrid_core::storage_provider::StorageMountId;
use dashmap::{DashMap, mapref::one::Ref};

use super::{StorageMountLeaseState, requester_lifecycle::Reservations};

type Lease = Arc<StorageMountLeaseState>;

#[derive(Default)]
pub(crate) struct LiveMounts {
    entries: DashMap<StorageMountId, Lease>,
}

impl LiveMounts {
    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub(crate) fn contains_key(&self, id: &StorageMountId) -> bool {
        self.entries.contains_key(id)
    }

    pub(crate) fn get(&self, id: &StorageMountId) -> Option<Ref<'_, StorageMountId, Lease>> {
        self.entries.get(id)
    }

    pub(super) fn iter(&self) -> dashmap::iter::Iter<'_, StorageMountId, Lease> {
        self.entries.iter()
    }

    pub(super) fn bind_writer<'a>(
        &'a self,
        reservations: &'a mut MutexGuard<'_, Reservations>,
    ) -> (&'a mut Reservations, LiveMountWriter<'a>) {
        (reservations, LiveMountWriter { table: self })
    }

    pub(super) fn remove_selected(
        &self,
        reservations: &MutexGuard<'_, Reservations>,
        id: &StorageMountId,
        selected: &Lease,
    ) -> bool {
        super::lease_authority::retirement::remove_from_live_table(
            self,
            reservations,
            id,
            selected,
            |table, _, key, lease| {
                table
                    .entries
                    .remove_if(key, |_, current| Arc::ptr_eq(current, lease))
                    .map(|(_, removed)| removed)
            },
        )
    }

    #[cfg(test)]
    pub(super) fn insert(&self, id: StorageMountId, lease: Lease) -> Option<Lease> {
        self.entries.insert(id, lease)
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }
}

// The writer lifetime keeps the reservation guard borrowed through publication.
pub(super) struct LiveMountWriter<'a> {
    table: &'a LiveMounts,
}

impl LiveMountWriter<'_> {
    pub(super) fn publish(&self, id: StorageMountId, lease: &Lease) {
        super::lease_authority::reservation::publish_live_row(
            self.table,
            &id,
            lease,
            |table, id, lease| {
                table.entries.insert(*id, Arc::clone(lease));
            },
        );
    }
}
