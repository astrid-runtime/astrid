//! Keep production live-table mutations behind the mount reservation lock.

use std::sync::{Arc, Mutex};

use astrid_core::storage_provider::StorageMountId;
use dashmap::{
    DashMap,
    mapref::{entry::Entry, one::Ref},
};

use super::{
    StorageMountLeaseState,
    requester_lifecycle::{ReservationGuard, Reservations},
};

type Lease = Arc<StorageMountLeaseState>;

pub(crate) struct LiveMounts {
    reservations: Arc<Mutex<Reservations>>,
    entries: DashMap<StorageMountId, Lease>,
}

impl LiveMounts {
    pub(super) fn new(reservations: Arc<Mutex<Reservations>>) -> Self {
        Self {
            reservations,
            entries: DashMap::new(),
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub(crate) fn contains_key(&self, id: &StorageMountId) -> bool {
        self.entries.contains_key(id)
    }

    pub(crate) fn get(&self, id: &StorageMountId) -> Option<Ref<'_, StorageMountId, Lease>> {
        self.entries.get(id)
    }

    pub(super) fn observe(&self, id: &StorageMountId) -> Option<Lease> {
        super::lease_authority::observe_row(
            self,
            id,
            Self::get,
            |entry| Arc::clone(entry.value()),
            vstd::prelude::Ghost::assume_new(),
        )
    }

    pub(super) fn snapshot(
        &self,
        guard: &ReservationGuard<'_>,
    ) -> Option<Vec<(StorageMountId, Lease)>> {
        super::lease_authority::reservation::bind_registry_writer(
            self,
            guard,
            |table, guard| guard.belongs_to(&table.reservations),
            |table, _guard| {
                let mut rows =
                    super::lease_authority::shutdown::SnapshotRows::new(table.entries.len());
                for entry in &table.entries {
                    let key = *entry.key();
                    let lease = entry.value();
                    if !rows.retain(
                        key,
                        key.as_uuid().as_u128(),
                        lease.issued.scope.id.as_uuid().as_u128(),
                        || Arc::clone(lease),
                    ) {
                        return None;
                    }
                }
                rows.finish()
            },
        )
        .flatten()
    }

    pub(super) fn owns_guard(&self, guard: &ReservationGuard<'_>) -> bool {
        super::lease_authority::reservation::owns_registry_guard(self, guard, |table, guard| {
            guard.belongs_to(&table.reservations)
        })
    }

    pub(super) fn bind_writer<'a>(
        &'a self,
        reservations: &'a mut ReservationGuard<'_>,
    ) -> Option<(&'a mut Reservations, LiveMountWriter<'a>)> {
        super::lease_authority::reservation::bind_registry_writer(
            self,
            reservations,
            |table, guard| guard.belongs_to(&table.reservations),
            |table, guard| (&mut **guard, LiveMountWriter { table }),
        )
    }

    pub(super) fn remove_selected(
        &self,
        reservations: &ReservationGuard<'_>,
        id: &StorageMountId,
        selected: &Lease,
    ) -> bool {
        let Some((table, reservations)) = super::lease_authority::reservation::bind_registry_writer(
            self,
            reservations,
            |table, guard| guard.belongs_to(&table.reservations),
            |table, guard| (table, guard),
        ) else {
            return false;
        };
        super::lease_authority::retirement::remove_from_live_table(
            table,
            reservations,
            id,
            selected,
            |table, _, key, lease| {
                use super::lease_authority::retirement::{
                    matches_registry_removal, remove_occupied_registry_entry,
                };
                let Entry::Occupied(occupied) = table.entries.entry(*key) else {
                    return None;
                };
                remove_occupied_registry_entry(
                    occupied,
                    |entry| {
                        matches_registry_removal(
                            key,
                            entry.key(),
                            lease,
                            entry.get(),
                            PartialEq::eq,
                            Arc::ptr_eq,
                        )
                    },
                    dashmap::mapref::entry::OccupiedEntry::remove_entry,
                )
                .ok()
            },
            PartialEq::eq,
            Arc::ptr_eq,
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
    /// Observe the exact live slot while the matching reservation guard is held.
    pub(super) fn contains_key(&self, id: &StorageMountId) -> bool {
        self.table.contains_key(id)
    }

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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage_mount::{
        PrincipalId, StorageFilesystemTargetV1, StorageProviderAccessV1, StorageProviderViewV1,
        issue_lease, revoke_lease,
    };
    use dashmap::try_result::TryResult;

    fn observe_during_stale_removal(
        table: &LiveMounts,
        kernel: &crate::Kernel,
        id: StorageMountId,
        stale: &Lease,
    ) -> Lease {
        std::thread::scope(|scope| {
            let (read_locked, reader) = std::sync::mpsc::channel();
            let (write_blocked, writer) = std::sync::mpsc::channel();
            let removal = scope.spawn(move || {
                let timeout = std::time::Duration::from_secs(5);
                reader.recv_timeout(timeout).unwrap();
                let reservations = kernel.pending_mount_issues.lock();
                assert!(table.owns_guard(&reservations));
                assert!(matches!(table.entries.try_get_mut(&id), TryResult::Locked));
                write_blocked.send(()).unwrap();
                table.remove_selected(&reservations, &id, stale)
            });
            let observed = crate::storage_mount::lease_authority::observe_row(
                table,
                &id,
                LiveMounts::get,
                |entry| {
                    read_locked.send(()).unwrap();
                    writer
                        .recv_timeout(std::time::Duration::from_secs(5))
                        .unwrap();
                    Arc::clone(entry.value())
                },
                vstd::prelude::Ghost::assume_new(),
            )
            .unwrap();
            assert!(!removal.join().unwrap());
            observed
        })
    }

    fn snapshot_during_removal(
        table: &LiveMounts,
        issues: &super::super::requester_lifecycle::PendingMountIssues,
        id: StorageMountId,
        selected: &Lease,
    ) -> Vec<(StorageMountId, Lease)> {
        std::thread::scope(|scope| {
            let guard = issues.lock();
            let (attempt, attempted) = std::sync::mpsc::channel();
            let (finished, removed) = std::sync::mpsc::channel();
            let retirement = scope.spawn(move || {
                attempt.send(()).unwrap();
                let guard = issues.lock();
                finished
                    .send(table.remove_selected(&guard, &id, selected))
                    .unwrap();
            });
            let timeout = std::time::Duration::from_secs(5);
            attempted.recv_timeout(timeout).unwrap();
            let snapshot = table.snapshot(&guard).unwrap();
            let before_release = removed.try_recv();
            drop(guard);
            assert!(matches!(
                before_release,
                Err(std::sync::mpsc::TryRecvError::Empty)
            ));
            retirement.join().unwrap();
            assert!(removed.recv_timeout(timeout).unwrap());
            snapshot
        })
    }

    fn verify_snapshot_refuses_wrong_key(
        table: &LiveMounts,
        kernel: &crate::Kernel,
        id: StorageMountId,
        wrong: &Lease,
    ) {
        let guard = kernel.pending_mount_issues.lock();
        let previous = table.insert(id, Arc::clone(wrong)).unwrap();
        assert!(table.snapshot(&guard).is_none());
        assert!(Arc::ptr_eq(&table.observe(&id).unwrap(), wrong));
        table.insert(id, previous).unwrap();
    }

    async fn verify_foreign_removal_leaves_listener(
        table: &LiveMounts,
        id: StorageMountId,
        observed: &Lease,
    ) {
        let foreign = super::super::requester_lifecycle::PendingMountIssues::default();
        {
            let mut guard = foreign.lock();
            assert!(table.bind_writer(&mut guard).is_none());
            assert!(table.snapshot(&guard).is_none());
            assert!(!table.remove_selected(&guard, &id, observed));
            let result = super::super::drain::remove_drained_lease_with_registry(
                table, &guard, id, observed,
            );
            assert!(matches!(result, Err(error) if error.contains("foreign reservation guard")));
            assert!(observed.resource_path.is_dir());
            assert!(Arc::ptr_eq(table.get(&id).unwrap().value(), observed));
        }
        let callback = astrid_core::local_transport::connect_outcome(&observed.callback_path)
            .await
            .expect("inspect the listener after the refused removal");
        assert!(
            matches!(
                callback,
                astrid_core::local_transport::ConnectOutcome::Connected(_)
            ),
            "a refused removal must leave the native listener connectable"
        );
        drop(callback);
    }

    #[tokio::test]
    async fn guarded_read_orders_removal_and_retains_its_selected_lease() {
        let temporary = tempfile::tempdir().unwrap();
        let home = astrid_core::dirs::AstridHome::from_path(temporary.path().join(".astrid"));
        let kernel = crate::test_kernel_with_home(home).await;
        let caller = PrincipalId::default();
        let lease = issue_lease(
            &kernel,
            caller.clone(),
            true,
            StorageProviderViewV1::Admin,
            StorageFilesystemTargetV1::OwnerRoot,
            StorageProviderAccessV1::ReadOnly,
            "test-provider".to_owned(),
            temporary.path().join("mount"),
        )
        .await
        .unwrap();
        let neighbor = issue_lease(
            &kernel,
            caller.clone(),
            true,
            StorageProviderViewV1::Admin,
            StorageFilesystemTargetV1::OwnerRoot,
            StorageProviderAccessV1::ReadOnly,
            "test-neighbor".to_owned(),
            temporary.path().join("neighbor"),
        )
        .await
        .unwrap();
        let table = &kernel.storage_mounts;
        let id = lease.mount_id;
        let neighbor_state = table.observe(&neighbor.mount_id).unwrap();
        let observed = observe_during_stale_removal(table, &kernel, id, &neighbor_state);
        {
            let guard = kernel.pending_mount_issues.lock();
            let snapshot = table.snapshot(&guard).unwrap();
            assert_eq!(snapshot.len(), 2);
            assert!(
                snapshot
                    .iter()
                    .any(|(key, lease)| *key == id && Arc::ptr_eq(lease, &observed))
            );
            assert!(snapshot.iter().any(
                |(key, lease)| *key == neighbor.mount_id && Arc::ptr_eq(lease, &neighbor_state)
            ));
        }

        verify_snapshot_refuses_wrong_key(table, &kernel, id, &neighbor_state);
        let production = table.observe(&id).expect("live row is observable");
        assert!(Arc::ptr_eq(&production, &observed));
        verify_foreign_removal_leaves_listener(table, id, &observed).await;

        revoke_lease(&kernel, &caller, true, id).await.unwrap();

        // The native revoke already drained and cleaned this allocation.
        // Use an isolated table so this adapter check cannot revive a live lease.
        let source = Arc::new(Mutex::default());
        let issues = super::super::requester_lifecycle::PendingMountIssues::with_reservations(
            Arc::clone(&source),
        );
        let isolated = LiveMounts::new(source);
        {
            let mut guard = issues.lock();
            let (_, writer) = isolated.bind_writer(&mut guard).unwrap();
            writer.publish(id, &observed);
            writer.publish(neighbor.mount_id, &neighbor_state);
        }
        let snapshot = snapshot_during_removal(&isolated, &issues, id, &observed);
        assert_eq!(snapshot.len(), 2);
        assert!(
            snapshot
                .iter()
                .any(|(key, lease)| *key == id && Arc::ptr_eq(lease, &observed))
        );
        assert!(
            snapshot.iter().any(
                |(key, lease)| *key == neighbor.mount_id && Arc::ptr_eq(lease, &neighbor_state)
            )
        );
        assert!(isolated.observe(&id).is_none());

        assert_eq!(observed.issued.scope.id, id);
        assert!(table.observe(&id).is_none());
        assert!(Arc::ptr_eq(
            table.get(&neighbor.mount_id).unwrap().value(),
            &neighbor_state
        ));
        revoke_lease(&kernel, &caller, true, neighbor.mount_id)
            .await
            .unwrap();
    }
}
