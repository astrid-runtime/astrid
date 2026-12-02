//! Order lease publication against disable and deletion without holding a lock
//! while a provider callback path is being prepared.
use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use astrid_core::storage_provider::StorageMountId;
use astrid_core::{PrincipalId, PrincipalUid};

use super::{Kernel, StorageMountLeaseState, cleanup_resource};

#[derive(Clone)]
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

    /// Delete, and a disable whose captured binding is still current, match
    /// the UID and any management lease for the alias. A mismatched disable
    /// passes `generation_only` so a registered capture does not also revoke
    /// a no-UID replacement that now uses the alias.
    fn covers(
        &self,
        alias: &PrincipalId,
        uid: Option<PrincipalUid>,
        generation_only: bool,
    ) -> bool {
        match self {
            Self::Registered(id) => Some(*id) == uid,
            Self::Management(name) => name == alias && !(generation_only && uid.is_some()),
        }
    }
}

impl StorageMountLeaseState {
    pub(super) fn is_owned_by(&self, caller: Option<astrid_core::PrincipalUid>) -> bool {
        self.requester.uid().is_some() && self.requester.uid() == caller
    }
}

type Reservations = HashMap<StorageMountId, Option<Requester>>;

#[derive(Default)]
pub(crate) struct PendingMountIssues(
    Mutex<Reservations>,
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

impl PendingMountIssues {
    fn lock(&self) -> std::sync::MutexGuard<'_, Reservations> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

pub(super) struct Issue<'a> {
    issues: &'a PendingMountIssues,
    id: StorageMountId,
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
        let issues = &kernel.pending_mount_issues;
        let mut pending = issues.lock();
        if pending.contains_key(&id) || kernel.storage_mounts.contains_key(&id) {
            return Err("storage mount identity already allocated".to_owned());
        }
        pending.insert(id, Some(requester));
        Ok(Self { issues, id })
    }

    pub(super) fn install(
        self,
        kernel: &Kernel,
        state: &Arc<StorageMountLeaseState>,
        start_listener: impl FnOnce(),
    ) -> bool {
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
        self.publish(|| {
            kernel
                .storage_mounts
                .insert(state.mount_id, Arc::clone(state));
            start_listener();
        })
    }

    fn publish(self, install: impl FnOnce()) -> bool {
        let pending = self.issues.lock();
        if !matches!(pending.get(&self.id), Some(Some(_))) {
            return false;
        }
        install();
        drop(pending);
        true
    }
}

impl Drop for Issue<'_> {
    fn drop(&mut self) {
        self.issues.lock().remove(&self.id);
    }
}

/// Result of deciding whether an alias-keyed profile disable may be saved.
pub(crate) enum DisableProfileCommit {
    Written {
        changed: bool,
    },
    /// The alias already names a different generation. The caller must not save.
    Rebound,
}

/// Save a disabled profile only while `captured` is still this alias's binding.
///
/// The profile path is alias-keyed. The directory read lock is held across the
/// sample and `save`, so a rename or replacement cannot land underneath the
/// write. A mismatch returns [`DisableProfileCommit::Rebound`] without saving
/// and without writing the previous enabled bit back onto a replacement.
pub(crate) fn commit_disabled_profile<E>(
    directory: &astrid_storage::PrincipalDirectory,
    alias: &PrincipalId,
    captured: Option<PrincipalUid>,
    save: impl FnOnce() -> Result<bool, E>,
) -> Result<DisableProfileCommit, E> {
    directory.with_alias_binding(alias, |observed| {
        if observed != captured {
            return Ok(DisableProfileCommit::Rebound);
        }
        save().map(|changed| DisableProfileCommit::Written { changed })
    })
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
    let (_uid, mut rebound) = disable_drain(captured, observed);
    // The pre-drain sample decides selection. A stable alias uses the same
    // match as delete. A mismatch closes only the captured generation and
    // leaves a replacement's management lease in place.
    let generation_only = captured != observed;
    retire_matching(kernel, alias, captured, generation_only).await;
    // The directory can change while published mounts are being removed.
    // A success after that change would hide a generation this drain did not select.
    if kernel.principal_directory.uid_for(alias).ok() != observed {
        rebound = true;
    }
    if rebound {
        Err("storage mount requester changed while disabling".to_owned())
    } else {
        Ok(())
    }
}

fn disable_drain(
    captured: Option<PrincipalUid>,
    observed: Option<PrincipalUid>,
) -> (Option<PrincipalUid>, bool) {
    match (captured, observed) {
        (Some(original), Some(current)) if original == current => (Some(original), false),
        (Some(original), _) => (Some(original), true),
        (None, None) => (None, false),
        (None, Some(_)) => (None, true),
    }
}

pub(crate) async fn retire_requester(
    kernel: &Kernel,
    alias: &PrincipalId,
    uid: Option<PrincipalUid>,
) {
    retire_matching(kernel, alias, uid, false).await;
}

async fn retire_matching(
    kernel: &Kernel,
    alias: &PrincipalId,
    uid: Option<PrincipalUid>,
    generation_only: bool,
) {
    let retired = {
        let mut pending = kernel.pending_mount_issues.lock();
        for reservation in pending.values_mut() {
            if reservation
                .as_ref()
                .is_some_and(|requester| requester.covers(alias, uid, generation_only))
            {
                // Keep this mount ID reserved until its preparation unwinds.
                *reservation = None;
            }
        }
        let mut retired = Vec::new();
        for lease in kernel.storage_mounts.iter() {
            if lease.requester.covers(alias, uid, generation_only) {
                lease.revoked.store(true, Ordering::Release);
                let _ = lease.shutdown_tx.send(true);
                retired.push(Arc::clone(lease.value()));
            }
        }
        retired
    };
    if retired.is_empty() {
        return;
    }
    let _drain = kernel.storage_mount_mutations.lock().await;
    for state in retired {
        kernel.storage_mounts.remove(&state.mount_id);
        cleanup_resource(&state.resource_path, &state.callback_path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(!prepared.publish(|| panic!("retired issue published")));
        assert!(other.publish(|| {}));
        assert!(kernel.pending_mount_issues.lock().is_empty());
        let abandoned = Issue::begin(&kernel, id, Requester::Registered(uid)).unwrap();
        drop(abandoned);
        assert!(kernel.pending_mount_issues.lock().is_empty());
    }

    #[test]
    fn disable_drain_keeps_the_captured_uid_when_the_alias_changes() {
        let original = PrincipalUid::from_bytes([0x11; 32]);
        let replacement = PrincipalUid::from_bytes([0x22; 32]);
        assert_eq!(
            disable_drain(Some(original), Some(original)),
            (Some(original), false)
        );
        assert_eq!(
            disable_drain(Some(original), Some(replacement)),
            (Some(original), true)
        );
        assert_eq!(disable_drain(Some(original), None), (Some(original), true));
        assert_eq!(disable_drain(None, None), (None, false));
        assert_eq!(disable_drain(None, Some(replacement)), (None, true));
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
        assert!(matches!(pending.get(&registered_id), Some(None)));
        assert!(matches!(
            pending.get(&management_id),
            Some(Some(Requester::Management(_)))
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
        assert!(matches!(pending.get(&registered_id), Some(None)));
        assert!(matches!(pending.get(&management_id), Some(None)));
        assert!(matches!(
            pending.get(&other_id),
            Some(Some(Requester::Management(_)))
        ));
        drop(pending);
        drop(registered);
        drop(management);
        drop(other);
    }
}
