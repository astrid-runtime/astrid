//! Order lease publication against disable and deletion without holding a lock
//! while a provider callback path is being prepared.
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};

use astrid_core::storage_provider::StorageMountId;
use astrid_core::{PrincipalId, PrincipalUid};

use super::lease_authority::reservation::{RequesterKey, RequesterRetirement, Reservation};
use super::{Kernel, StorageMountLeaseState, retire_mount_snapshot};

#[derive(Clone, PartialEq, Eq)]
pub(super) enum Requester {
    Registered(PrincipalUid),
    // Global management authority can have a profile without a storage UID.
    Management(PrincipalId),
}

impl Requester {
    pub(super) fn new(alias: &PrincipalId, uid: Option<PrincipalUid>) -> Self {
        uid.map_or_else(|| Self::Management(alias.clone()), Self::Registered)
    }

    pub(super) fn uid(&self) -> Option<PrincipalUid> {
        match self {
            Self::Registered(uid) => Some(*uid),
            Self::Management(_) => None,
        }
    }

    fn retiring(
        &self,
        alias: &PrincipalId,
        uid: Option<PrincipalUid>,
        scope: RequesterRetirement,
    ) -> bool {
        self.key()
            .retires(alias.as_str(), uid.map(|id| *id.as_bytes()), scope)
    }

    fn key(&self) -> RequesterKey<'_> {
        match self {
            Self::Registered(id) => RequesterKey::Registered(*id.as_bytes()),
            Self::Management(name) => RequesterKey::Management(name.as_str()),
        }
    }
}

pub(super) type Reservations = BTreeMap<StorageMountId, Reservation<Requester>>;

#[derive(Default)]
pub(crate) struct PendingMountIssues(
    Arc<Mutex<Reservations>>,
    #[cfg(test)] Mutex<Option<PublicationPause>>,
    #[cfg(test)] Mutex<Option<DisableLookupPause>>,
);

#[cfg(test)]
struct PublicationPause {
    prepared: tokio::sync::oneshot::Sender<(std::path::PathBuf, std::path::PathBuf)>,
    resume: std::sync::mpsc::Receiver<()>,
}

#[cfg(test)]
struct DisableLookupPause {
    reached: tokio::sync::oneshot::Sender<()>,
    release: tokio::sync::oneshot::Receiver<()>,
}

#[cfg(test)]
impl PendingMountIssues {
    pub(crate) fn hold_next_publication(
        &self,
    ) -> (
        tokio::sync::oneshot::Receiver<(std::path::PathBuf, std::path::PathBuf)>,
        std::sync::mpsc::Sender<()>,
    ) {
        let (prepared, received) = tokio::sync::oneshot::channel();
        let (release, resume) = std::sync::mpsc::channel();
        *self.1.lock().unwrap() = Some(PublicationPause { prepared, resume });
        (received, release)
    }

    pub(crate) fn hold_next_disable_lookup(
        &self,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *self.2.lock().expect("disable lookup pause") = Some(DisableLookupPause {
            reached: reached_tx,
            release: release_rx,
        });
        (reached_rx, release_tx)
    }

    pub(crate) async fn wait_for_disable_lookup(&self) {
        let pause = self.2.lock().expect("disable lookup pause").take();
        if let Some(pause) = pause {
            let _ = pause.reached.send(());
            let _ = pause.release.await;
        }
    }
}

pub(super) struct ReservationGuard<'a> {
    source: &'a Arc<Mutex<Reservations>>,
    held: MutexGuard<'a, Reservations>,
}

impl ReservationGuard<'_> {
    pub(super) fn belongs_to(&self, source: &Arc<Mutex<Reservations>>) -> bool {
        Arc::ptr_eq(self.source, source)
    }
}

impl std::ops::Deref for ReservationGuard<'_> {
    type Target = Reservations;

    fn deref(&self) -> &Self::Target {
        &self.held
    }
}

impl std::ops::DerefMut for ReservationGuard<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.held
    }
}

impl PendingMountIssues {
    pub(super) fn with_reservations(reservations: Arc<Mutex<Reservations>>) -> Self {
        Self(
            reservations,
            #[cfg(test)]
            Mutex::default(),
            #[cfg(test)]
            Mutex::default(),
        )
    }

    pub(super) fn lock(&self) -> ReservationGuard<'_> {
        ReservationGuard {
            source: &self.0,
            held: self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        }
    }
}

pub(super) struct Issue<'a> {
    issues: &'a PendingMountIssues,
    id: StorageMountId,
    _work: crate::runtime_work::WorkPermit<'a>,
}

impl<'a> Issue<'a> {
    pub(super) async fn admit(
        kernel: &'a Kernel,
        mount_id: StorageMountId,
        caller: &PrincipalId,
        requester: &Requester,
    ) -> Result<Self, String> {
        let issue = Self::begin(kernel, mount_id, requester.clone())?;
        if kernel.principal_directory.uid_for(caller).ok() != requester.uid()
            || kernel.capabilities.is_principal_retiring(caller).await
            || !kernel
                .profile_cache
                .resolve(caller)
                .map_err(|error| format!("resolve storage requester profile: {error}"))?
                .enabled
        {
            return Err("storage mount requester is no longer active".to_owned());
        }
        Ok(issue)
    }

    fn begin(kernel: &'a Kernel, id: StorageMountId, requester: Requester) -> Result<Self, String> {
        // The reservation owns admission through publication or rollback.
        // Shutdown cannot collect the registry while either is pending.
        let work = kernel
            .runtime_work
            .admit()
            .ok_or_else(|| "kernel lifecycle is shutting down".to_owned())?;
        let issues = &kernel.pending_mount_issues;
        let mut pending = issues.lock();
        let (reservations, live) =
            kernel
                .storage_mounts
                .bind_writer(&mut pending)
                .ok_or_else(|| {
                    "storage mount registries have different reservation guards".to_owned()
                })?;
        if !super::lease_authority::reservation::reserve_pending_mount(
            reservations,
            id,
            requester,
            |key| live.contains_key(key),
        ) {
            return Err("storage mount identity already allocated".to_owned());
        }
        Ok(Self {
            issues,
            id,
            _work: work,
        })
    }

    pub(super) fn install<H>(
        &self,
        kernel: &Kernel,
        state: &Arc<StorageMountLeaseState>,
        listener: H,
        start_listener: impl FnOnce(Arc<StorageMountLeaseState>, H),
    ) -> Result<(), H> {
        #[cfg(test)]
        {
            let pause = self.issues.1.lock().unwrap().take();
            if let Some(pause) = pause {
                let _ = pause
                    .prepared
                    .send((state.resource_path.clone(), state.callback_path.clone()));
                pause
                    .resume
                    .recv_timeout(std::time::Duration::from_secs(20))
                    .expect("test must release prepared listener");
            }
        }
        let scope = &state.issued.scope;
        let same_mount = self.id == scope.id;
        let same_registry = std::ptr::eq(self.issues, &raw const kernel.pending_mount_issues);
        let mut pending = self.issues.lock();
        let Some((reservations, live)) = kernel.storage_mounts.bind_writer(&mut pending) else {
            return Err(listener);
        };
        let listener = super::lease_authority::reservation::require_vacant_publication(
            &self.id,
            listener,
            |id| live.contains_key(id),
        )?;
        super::lease_authority::reservation::publish_from_pending(
            reservations,
            &self.id,
            (same_mount, same_registry),
            (Arc::clone(state), listener),
            |requester| requester == &scope.requester,
            |(selected, _)| {
                live.publish(self.id, selected);
            },
            |(published, selected_listener)| start_listener(published, selected_listener),
        )
        .map_err(|(_, listener)| listener)
    }

    #[cfg(test)]
    fn publish<L>(
        &self,
        matches_scope: impl FnOnce(&Requester) -> bool,
        lease: L,
        install: impl FnOnce(L),
    ) -> Result<(), L> {
        let mut pending = self.issues.lock();
        super::lease_authority::reservation::publish_reserved(
            pending.get_mut(&self.id),
            lease,
            |reservation: &mut Reservation<Requester>, lease| {
                let matches_scope = reservation.requester().is_some_and(matches_scope);
                reservation.install_or_return(matches_scope, lease, install)
            },
        )
    }
}

impl Drop for Issue<'_> {
    fn drop(&mut self) {
        super::lease_authority::reservation::release_pending_mount(
            &mut self.issues.lock(),
            &self.id,
        );
    }
}

/// Drain the requester captured before the profile decision.
///
/// A changed binding never selects the newer UID. A mismatch closes only the
/// captured generation, so a registered capture does not revoke a management
/// replacement and a management capture does not revoke a UID bound later.
/// A stable binding matches delete, including this alias's management leases.
/// The caller decides whether the alias profile was saved. This function does
/// not restore an enabled bit onto a replacement.
pub(crate) async fn retire_disabled_alias(
    kernel: &Kernel,
    alias: &PrincipalId,
    captured: Option<PrincipalUid>,
) -> Result<(), String> {
    let observed = kernel.principal_directory.uid_for(alias).ok();
    let scope = disable_scope(captured, observed);
    let cleanup = retire_matching(kernel, alias, captured, scope).await;
    // The directory can change while published mounts are being removed.
    // A success after that change would hide a generation this drain did not select.
    let after = kernel.principal_directory.uid_for(alias).ok();
    scope.finish_disable(
        observed.map(|uid| *uid.as_bytes()),
        after.map(|uid| *uid.as_bytes()),
        cleanup,
        "storage mount requester changed while disabling".to_owned(),
    )
}

fn disable_scope(
    captured: Option<PrincipalUid>,
    observed: Option<PrincipalUid>,
) -> RequesterRetirement {
    RequesterRetirement::for_disable(
        captured.map(|uid| *uid.as_bytes()),
        observed.map(|uid| *uid.as_bytes()),
    )
}

pub(crate) async fn retire_requester(
    kernel: &Kernel,
    alias: &PrincipalId,
    uid: Option<PrincipalUid>,
) {
    if let Err(error) =
        retire_matching(kernel, alias, uid, RequesterRetirement::AliasAndCaptured).await
    {
        tracing::warn!(principal = %alias, %error, "Requester mount cleanup remains pending");
    }
}

async fn retire_matching(
    kernel: &Kernel,
    alias: &PrincipalId,
    uid: Option<PrincipalUid>,
    scope: RequesterRetirement,
) -> Result<(), String> {
    let retired = {
        let mut pending = kernel.pending_mount_issues.lock();
        // Fence new publication even if the live snapshot cannot be validated.
        // The caller receives the error and can retry retirement.
        for reservation in pending.values_mut() {
            let affected = reservation
                .requester()
                .is_some_and(|requester| requester.retiring(alias, uid, scope));
            reservation.retire(affected);
        }
        let mut retired = Vec::new();
        let snapshot = kernel.storage_mounts.snapshot(&pending).ok_or_else(|| {
            "mount requester retirement could not validate the live registry snapshot".to_owned()
        })?;
        for (_, lease) in snapshot {
            if lease.issued.scope.requester.retiring(alias, uid, scope) {
                retired.push(lease);
            }
        }
        super::lease_authority::shutdown::prepare_retirement(retired, |lease| {
            StorageMountLeaseState::seal_callbacks(lease);
        })
    };
    retire_mount_snapshot(kernel, retired).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn shutdown_waits_for_a_pending_mount_reservation() {
        let dir = tempfile::tempdir().unwrap();
        let home = astrid_core::dirs::AstridHome::from_path(dir.path().join(".astrid"));
        let kernel = crate::test_kernel_with_home(home).await;
        let requester = Requester::Management(PrincipalId::default());
        let issue = Issue::begin(&kernel, StorageMountId::new(), requester.clone()).unwrap();
        let drain = kernel.runtime_work.close_and_drain();
        let mut drain = std::pin::pin!(drain);
        std::future::poll_fn(|cx| {
            assert!(std::future::Future::poll(drain.as_mut(), cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        assert!(Issue::begin(&kernel, StorageMountId::new(), requester).is_err());
        drop(issue);
        let drained = tokio::time::timeout(std::time::Duration::from_secs(5), drain)
            .await
            .unwrap();
        drained.acknowledge(&kernel.runtime_work, ());
        assert!(kernel.pending_mount_issues.lock().is_empty());
    }

    #[tokio::test]
    async fn retirement_closes_prepared_publication_and_preserves_other_requesters() {
        let dir = tempfile::tempdir().unwrap();
        let home = astrid_core::dirs::AstridHome::from_path(dir.path().join(".astrid"));
        let kernel = crate::test_kernel_with_home(home).await;
        let original = PrincipalId::default();
        let uid = kernel.principal_directory.uid_for(&original).unwrap();
        let renamed = PrincipalId::new("renamed").unwrap();
        let id = StorageMountId::new();
        let prepared = Issue::begin(&kernel, id, Requester::Registered(uid)).unwrap();
        let other = Issue::begin(
            &kernel,
            StorageMountId::new(),
            Requester::Management(original.clone()),
        )
        .unwrap();
        retire_requester(&kernel, &renamed, Some(uid)).await;
        assert!(Issue::begin(&kernel, id, Requester::Registered(uid)).is_err());
        assert_eq!(
            prepared.publish(|_| true, id, |_| panic!("retired issue published")),
            Err(id)
        );
        assert!(other.publish(|_| true, (), |()| {}).is_ok());
        drop(prepared);
        drop(other);
        assert!(kernel.pending_mount_issues.lock().is_empty());
        let abandoned = Issue::begin(&kernel, id, Requester::Registered(uid)).unwrap();
        drop(abandoned);
        assert!(kernel.pending_mount_issues.lock().is_empty());
    }

    #[cfg(any(unix, windows))]
    #[tokio::test]
    async fn publication_checks_both_channels_against_the_selected_lease() {
        use crate::storage_mount::{
            StorageFilesystemTargetV1, StorageProviderAccessV1, StorageProviderViewV1, issue_lease,
            listener_channels_match_lease, revoke_lease,
        };
        use tokio::sync::watch;

        let dir = tempfile::tempdir().unwrap();
        let home = astrid_core::dirs::AstridHome::from_path(dir.path().join(".astrid"));
        let kernel = crate::test_kernel_with_home(home).await;
        let alias = PrincipalId::default();
        let lease = issue_lease(
            &kernel,
            alias.clone(),
            false,
            StorageProviderViewV1::Principal(alias.clone()),
            StorageFilesystemTargetV1::OwnerRoot,
            StorageProviderAccessV1::ReadOnly,
            "test-provider".to_owned(),
            dir.path().join("mount"),
        )
        .await
        .unwrap();
        let state = kernel.storage_mounts.observe(&lease.mount_id).unwrap();
        let own_shutdown = state.shutdown_tx.subscribe();
        let (foreign_exit, _) = watch::channel(());
        let (_, foreign_shutdown) = watch::channel(false);
        for (shutdown, expected) in [
            (&own_shutdown, (false, true)),
            (&foreign_shutdown, (false, false)),
        ] {
            let (exit_matches, shutdown_matches) =
                listener_channels_match_lease(&state, &foreign_exit, shutdown);
            assert_eq!((exit_matches, shutdown_matches), expected);
            let prepared = Box::new(73u64);
            let prepared_identity = std::ptr::from_ref(prepared.as_ref());
            let refused = super::super::lease_authority::reservation::install_bound_listener(
                prepared,
                exit_matches,
                shutdown_matches,
                |_| panic!("listener installation ran with foreign channels"),
            )
            .unwrap_err();
            assert_eq!(std::ptr::from_ref(refused.as_ref()), prepared_identity);
        }
        revoke_lease(&kernel, &alias, false, lease.mount_id)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn installation_holds_the_writer_through_listener_handoff() {
        use crate::storage_mount::{
            StorageFilesystemTargetV1, StorageProviderAccessV1, StorageProviderViewV1, issue_lease,
            revoke_lease,
        };

        let dir = tempfile::tempdir().unwrap();
        let home = astrid_core::dirs::AstridHome::from_path(dir.path().join(".astrid"));
        let kernel = crate::test_kernel_with_home(home).await;
        let alias = PrincipalId::default();
        let lease = issue_lease(
            &kernel,
            alias.clone(),
            false,
            StorageProviderViewV1::Principal(alias.clone()),
            StorageFilesystemTargetV1::OwnerRoot,
            StorageProviderAccessV1::ReadOnly,
            "test-provider".to_owned(),
            dir.path().join("mount"),
        )
        .await
        .unwrap();
        let state = kernel.storage_mounts.observe(&lease.mount_id).unwrap();
        {
            let guard = kernel.pending_mount_issues.lock();
            assert!(
                kernel
                    .storage_mounts
                    .remove_selected(&guard, &lease.mount_id, &state)
            );
        }
        let issue = Issue::begin(
            &kernel,
            lease.mount_id,
            state.issued.scope.requester.clone(),
        )
        .unwrap();
        let transport = Box::new(0u8);
        let transport_identity = std::ptr::from_ref(transport.as_ref());
        let mut handed_off = false;
        issue
            .install(&kernel, &state, transport, |published, listener| {
                assert!(Arc::ptr_eq(&published, &state));
                assert_eq!(std::ptr::from_ref(listener.as_ref()), transport_identity);
                assert!(matches!(
                    kernel.pending_mount_issues.0.try_lock(),
                    Err(std::sync::TryLockError::WouldBlock)
                ));
                let registered = kernel.storage_mounts.observe(&lease.mount_id).unwrap();
                assert!(Arc::ptr_eq(&registered, &published));
                handed_off = true;
            })
            .unwrap();
        assert!(handed_off);
        assert!(matches!(
            kernel.pending_mount_issues.lock().get(&lease.mount_id),
            Some(Reservation::Closed)
        ));
        drop(issue);
        revoke_lease(&kernel, &alias, false, lease.mount_id)
            .await
            .unwrap();
    }

    #[tokio::test]
    #[cfg(unix)]
    async fn occupied_live_slot_preserves_owner_and_rolls_back_replacement_listener() {
        use crate::storage_mount::{
            LEASE_MANIFEST_NAME, StorageFilesystemTargetV1, StorageProviderAccessV1,
            StorageProviderViewV1, bind_private_listener, issue_lease, revoke_lease,
            rollback_private_listener,
        };

        let dir = tempfile::Builder::new()
            .prefix("mount-live-slot-")
            .tempdir_in("/tmp")
            .unwrap();
        let home = astrid_core::dirs::AstridHome::from_path(dir.path().join(".astrid"));
        let kernel = crate::test_kernel_with_home(home).await;
        let alias = PrincipalId::default();
        let lease = issue_lease(
            &kernel,
            alias.clone(),
            false,
            StorageProviderViewV1::Principal(alias.clone()),
            StorageFilesystemTargetV1::OwnerRoot,
            StorageProviderAccessV1::ReadOnly,
            "test-provider".to_owned(),
            dir.path().join("mount"),
        )
        .await
        .unwrap();
        let state = kernel.storage_mounts.observe(&lease.mount_id).unwrap();
        {
            let guard = kernel.pending_mount_issues.lock();
            assert!(
                kernel
                    .storage_mounts
                    .remove_selected(&guard, &lease.mount_id, &state)
            );
        }
        let issue = Issue::begin(
            &kernel,
            lease.mount_id,
            state.issued.scope.requester.clone(),
        )
        .unwrap();
        // Model an occupied slot at installation without reusing its endpoint.
        assert!(
            kernel
                .storage_mounts
                .insert(lease.mount_id, Arc::clone(&state))
                .is_none()
        );

        let resource = dir.path().join("replacement");
        astrid_core::platform_fs::ensure_private_directory(&resource).unwrap();
        let endpoint = resource.join("control.sock");
        let manifest = resource.join(LEASE_MANIFEST_NAME);
        let prepared = crate::storage_mount::lease_authority::reservation::prepare_publication(
            bind_private_listener(&resource, &endpoint),
            &manifest,
            |path| std::fs::write(path, b"replacement receipt").map_err(|error| error.to_string()),
            |listener| rollback_private_listener(listener, &resource, &endpoint),
        )
        .unwrap();
        assert!(endpoint.exists());
        assert!(manifest.exists());
        let rejected = "publication refused".to_owned();
        let result = crate::storage_mount::lease_authority::reservation::publish_prepared(
            Ok(prepared),
            |listener| {
                issue.install(&kernel, &state, listener, |_, _| {
                    panic!("occupied slot started the replacement listener");
                })
            },
            rejected.clone(),
            |listener| rollback_private_listener(listener, &resource, &endpoint),
        );
        assert_eq!(result, Err(rejected));
        assert!(!resource.exists());
        assert!(Arc::ptr_eq(
            &kernel.storage_mounts.observe(&lease.mount_id).unwrap(),
            &state
        ));
        assert!(matches!(
            kernel.pending_mount_issues.lock().get(&lease.mount_id),
            Some(Reservation::Preparing(_))
        ));
        drop(issue);
        assert!(kernel.pending_mount_issues.lock().is_empty());
        revoke_lease(&kernel, &alias, false, lease.mount_id)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn invalid_live_snapshot_still_closes_the_requesters_pending_publication() {
        use crate::storage_mount::{
            StorageFilesystemTargetV1, StorageProviderAccessV1, StorageProviderViewV1, issue_lease,
            revoke_lease,
        };

        let dir = tempfile::tempdir().unwrap();
        let home = astrid_core::dirs::AstridHome::from_path(dir.path().join(".astrid"));
        let kernel = crate::test_kernel_with_home(home).await;
        let alias = PrincipalId::default();
        let uid = kernel.principal_directory.uid_for(&alias).unwrap();
        let pending_id = StorageMountId::new();
        let pending = Issue::begin(&kernel, pending_id, Requester::Registered(uid)).unwrap();
        let live = issue_lease(
            &kernel,
            alias.clone(),
            false,
            StorageProviderViewV1::Principal(alias.clone()),
            StorageFilesystemTargetV1::OwnerRoot,
            StorageProviderAccessV1::ReadOnly,
            "test-provider".to_owned(),
            dir.path().join("mount"),
        )
        .await
        .unwrap();
        let original = kernel.storage_mounts.observe(&live.mount_id).unwrap();
        {
            let mut guard = kernel.pending_mount_issues.lock();
            let (_, writer) = kernel.storage_mounts.bind_writer(&mut guard).unwrap();
            writer.publish(pending_id, &original);
        }
        let error = retire_disabled_alias(&kernel, &alias, Some(uid))
            .await
            .unwrap_err();
        assert!(error.contains("could not validate the live registry snapshot"));
        assert_eq!(
            pending.publish(
                |_| true,
                pending_id,
                |_| panic!("closed preparation published")
            ),
            Err(pending_id),
        );
        assert!(original.is_live());

        {
            let guard = kernel.pending_mount_issues.lock();
            assert!(
                kernel
                    .storage_mounts
                    .remove_selected(&guard, &pending_id, &original)
            );
        }
        drop(pending);
        revoke_lease(&kernel, &alias, false, live.mount_id)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn captured_registered_generation_leaves_a_management_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let home = astrid_core::dirs::AstridHome::from_path(dir.path().join(".astrid"));
        let kernel = crate::test_kernel_with_home(home).await;
        let alias = PrincipalId::new("rebound-alias").unwrap();
        let original = PrincipalUid::from_bytes([0x11; 32]);
        let registered_id = StorageMountId::new();
        let management_id = StorageMountId::new();
        let registered =
            Issue::begin(&kernel, registered_id, Requester::Registered(original)).unwrap();
        let management =
            Issue::begin(&kernel, management_id, Requester::Management(alias.clone())).unwrap();
        let error = retire_disabled_alias(&kernel, &alias, Some(original))
            .await
            .expect_err("missing binding is a different generation");
        assert!(error.contains("storage mount requester changed while disabling"));
        let pending = kernel.pending_mount_issues.lock();
        assert!(matches!(
            pending.get(&registered_id),
            Some(Reservation::Closed)
        ));
        assert!(matches!(
            pending.get(&management_id),
            Some(Reservation::Preparing(Requester::Management(_)))
        ));
        drop(pending);
        drop(registered);
        drop(management);
    }

    #[tokio::test]
    async fn stable_disable_retires_the_alias_management_lease() {
        let dir = tempfile::tempdir().unwrap();
        let home = astrid_core::dirs::AstridHome::from_path(dir.path().join(".astrid"));
        let kernel = crate::test_kernel_with_home(home).await;
        let alias = PrincipalId::new("stable-alias").unwrap();
        let uid = PrincipalUid::from_bytes([0x33; 32]);
        kernel
            .principal_directory
            .register(alias.clone(), uid)
            .unwrap();
        let registered_id = StorageMountId::new();
        let management_id = StorageMountId::new();
        let other_id = StorageMountId::new();
        let registered = Issue::begin(&kernel, registered_id, Requester::Registered(uid)).unwrap();
        let management =
            Issue::begin(&kernel, management_id, Requester::Management(alias.clone())).unwrap();
        let other = Issue::begin(
            &kernel,
            other_id,
            Requester::Management(PrincipalId::new("other-alias").unwrap()),
        )
        .unwrap();
        retire_disabled_alias(&kernel, &alias, Some(uid))
            .await
            .expect("stable binding disables");
        let pending = kernel.pending_mount_issues.lock();
        assert!(matches!(
            pending.get(&registered_id),
            Some(Reservation::Closed)
        ));
        assert!(matches!(
            pending.get(&management_id),
            Some(Reservation::Closed)
        ));
        assert!(matches!(
            pending.get(&other_id),
            Some(Reservation::Preparing(Requester::Management(_)))
        ));
        drop(pending);
        drop(registered);
        drop(management);
        drop(other);
    }
}
