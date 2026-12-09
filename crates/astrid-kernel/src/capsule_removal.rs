//! Authenticated durable capsule removal and optional state reclamation.

use astrid_capsule_types::CapsuleId;
use astrid_core::PrincipalId;

use std::sync::Arc;

use crate::{
    CapsuleViewGuard, Kernel,
    capsule_retirement::{RetirementAdmission, RetirementTarget, fence, unload_exclusive},
};

impl Kernel {
    async fn lock_capsule_view_for_removal(
        &self,
        id: &CapsuleId,
        principal: &PrincipalId,
    ) -> Result<CapsuleViewGuard, anyhow::Error> {
        astrid_runtime::time::timeout(
            self.runtime_limits.restart_quiesce_timeout,
            self.lock_capsule_view(principal, id),
        )
        .await
        .map_err(|_| anyhow::anyhow!("capsule '{id}' lifecycle is busy; retry unload or removal"))
    }

    /// Unload a single capsule by id without a daemon restart.
    ///
    /// The keyed lifecycle fence remains held until the old view has quiesced,
    /// its final runtime has unloaded, and the refreshed capsule inventory has
    /// been published. Internal principal reclamation waits for this fence
    /// because it may run after the principal's identity was unlinked.
    ///
    /// # Errors
    ///
    /// Returns an error if shutdown has closed admission, the registry
    /// rejects the operation or the owned cleanup task fails to join.
    pub(crate) async fn unload_one_capsule(
        self: &Arc<Self>,
        id: &CapsuleId,
        principal: &PrincipalId,
    ) -> Result<bool, anyhow::Error> {
        let view_guard = Arc::new(self.lock_capsule_view(principal, id).await);
        self.unload_one_capsule_with_view_guard(id, principal, &view_guard, None)
            .await
    }

    /// Unload one capsule while the caller retains its keyed lifecycle fence.
    pub(crate) async fn unload_one_capsule_bound(
        self: &Arc<Self>,
        id: &CapsuleId,
        principal: &PrincipalId,
        expected_owner: Option<astrid_core::PrincipalUid>,
    ) -> Result<bool, anyhow::Error> {
        let identity_guard = self.admin_write_lock.lock().await;
        let view_guard = Arc::new(self.lock_capsule_view_for_removal(id, principal).await?);
        let current_owner = self.principal_directory.uid_for(principal)?;
        if expected_owner != Some(current_owner) {
            anyhow::bail!("principal binding changed before unloading capsule '{id}'");
        }
        self.unload_one_capsule_with_view_guard(id, principal, &view_guard, Some(identity_guard))
            .await
    }

    async fn unload_one_capsule_with_view_guard(
        self: &Arc<Self>,
        id: &CapsuleId,
        principal: &PrincipalId,
        view_guard: &Arc<CapsuleViewGuard>,
        identity_guard: Option<tokio::sync::MutexGuard<'_, ()>>,
    ) -> Result<bool, anyhow::Error> {
        let retirement = RetirementAdmission::reserve(&self.runtime_work, ())?;
        let load_guard = self.capsule_load_lock.lock().await;
        let (target, affected_views) = {
            let mut registry = self.capsules.write().await;
            let removed = match registry.unregister_for(principal, id) {
                Ok(removed) => removed,
                Err(astrid_capsule_types::error::CapsuleError::NotFound(_)) => return Ok(false),
                Err(error) => {
                    return Err(anyhow::anyhow!(
                        "failed to unregister capsule '{id}': {error}"
                    ));
                },
            };
            let target = fence(removed.capsule, removed.torn_down, |capsule| {
                capsule.retire();
                capsule.request_cancel();
            });
            (target, removed.removed_principals)
        };
        drop(load_guard);
        drop(identity_guard);

        let kernel = Arc::clone(self);
        let id = id.clone();
        let principal = principal.clone();
        let view_guard = Arc::clone(view_guard);
        retirement.spawn(async move {
            let _view_guard = view_guard;
            match target {
                RetirementTarget::View(runtime) => runtime.quiesce_for(&principal).await,
                RetirementTarget::Runtime(runtime) => {
                    runtime.quiesce_for(&principal).await;
                    runtime.quiesce_all().await;
                    if let Err(error) = unload_exclusive(runtime, || {}).await {
                        tracing::warn!(capsule_id = %id, %error, "Capsule unload failed during unload request");
                    }
                },
            }
            for affected in affected_views {
                kernel.publish_capsules_loaded_for(&affected).await;
            }
        }).await?;
        Ok(true)
    }

    /// Atomically remove one capsule package from the authenticated owner's
    /// durable registry, then tear down the corresponding live view. Native
    /// install directories are never consulted or deleted by this path.
    ///
    /// A purge is deliberately retryable after package deletion: if state
    /// reclamation was interrupted, the operator can repeat the same command
    /// without reinstalling untrusted package bytes first.
    ///
    /// # Errors
    ///
    /// Returns an error when the durable store or owner mapping is unavailable,
    /// the registry mutation fails, the live view cannot be unloaded, or the
    /// selected capsule's KV namespace cannot be reclaimed.
    #[cfg(all(test, not(target_family = "wasm")))]
    pub(crate) async fn remove_one_capsule(
        self: &Arc<Self>,
        id: &CapsuleId,
        principal: &PrincipalId,
        purge: bool,
    ) -> Result<bool, anyhow::Error> {
        self.remove_one_capsule_bound(
            id,
            principal,
            purge,
            self.principal_directory.uid_for(principal).ok(),
        )
        .await
    }

    #[cfg(not(target_family = "wasm"))]
    pub(crate) async fn remove_one_capsule_bound(
        self: &Arc<Self>,
        id: &CapsuleId,
        principal: &PrincipalId,
        purge: bool,
        expected_owner: Option<astrid_core::PrincipalUid>,
    ) -> Result<bool, anyhow::Error> {
        // Identity mutations use the same barrier. Keep the mutable alias
        // bound to one immutable UID until every alias-addressed state
        // mutation below has committed.
        let _identity_guard = self.admin_write_lock.lock().await;
        let view_guard = Arc::new(self.lock_capsule_view_for_removal(id, principal).await?);
        let store = self
            .principal_store
            .clone()
            .ok_or_else(|| anyhow::anyhow!("authoritative principal store is unavailable"))?;
        let uid = self
            .principal_directory
            .uid_for(principal)
            .map_err(|error| anyhow::anyhow!("resolve durable owner for {principal}: {error}"))?;
        if expected_owner != Some(uid) {
            anyhow::bail!("principal binding changed before removing capsule '{id}'");
        }
        let owner = astrid_storage::StateOwner::Principal(uid);
        let snapshot = store
            .capsules()
            .get_snapshot(&owner, id.as_str())
            .map_err(|error| anyhow::anyhow!("read durable capsule package '{id}': {error}"))?;
        let Some(snapshot) = snapshot else {
            if purge {
                purge_capsule_state(&store, principal, uid, id).await?;
                return Ok(true);
            }
            return Ok(false);
        };

        // Quiesce and unload before deleting the durable package. If unload
        // fails, the package remains authoritative and can be retried on the
        // next request; no live runtime is left without its registry source.
        let _ = self
            .unload_one_capsule_with_view_guard(id, principal, &view_guard, None)
            .await?;
        let removed = match store.capsules().remove_checked(
            &owner,
            id.as_str(),
            snapshot.publication_expectation(),
        ) {
            Ok(removed) => removed,
            Err(error) => {
                // A replacement may have published while its activation was
                // waiting on `view_guard`. Release that fence before restoring
                // the currently authoritative generation.
                drop(view_guard);
                self.ensure_principal_loaded(principal).await;
                return Err(anyhow::anyhow!(
                    "remove durable capsule package '{id}': {error}"
                ));
            },
        };
        if !removed {
            drop(view_guard);
            self.ensure_principal_loaded(principal).await;
            return Err(anyhow::anyhow!(
                "durable capsule package '{id}' disappeared during removal"
            ));
        }
        if purge {
            purge_capsule_state(&store, principal, uid, id).await?;
        }
        Ok(true)
    }

    #[cfg(target_family = "wasm")]
    pub(crate) async fn remove_one_capsule_bound(
        self: &Arc<Self>,
        _id: &CapsuleId,
        _principal: &PrincipalId,
        _purge: bool,
        _expected_owner: Option<astrid_core::PrincipalUid>,
    ) -> Result<bool, anyhow::Error> {
        Err(anyhow::anyhow!(
            "durable capsule removal is unavailable on portable hosts"
        ))
    }
}

#[cfg(not(target_family = "wasm"))]
async fn purge_capsule_state(
    store: &astrid_storage::RuntimePrincipalStore,
    principal: &PrincipalId,
    expected_uid: astrid_core::PrincipalUid,
    id: &CapsuleId,
) -> Result<(), anyhow::Error> {
    store
        .purge_capsule_kv_for_owner(expected_uid, principal, id.as_str())
        .await
        .map(|_| ())
        .map_err(|error| anyhow::anyhow!("purge capsule state for '{id}': {error}"))
}
