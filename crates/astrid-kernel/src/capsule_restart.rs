//! Principal-scoped replacement with lifecycle admission.

use super::{Kernel, PreparedRuntimeReplacement, capsule_audit, runtime_work::OwnedWorkPermit};
use astrid_capsule_types::error::CapsuleError;
use astrid_core::PrincipalId;
use std::{
    ops::{Deref, DerefMut},
    sync::Arc,
};

/// A retired generation did not drain within the restart deadline.
#[derive(Debug)]
pub(super) struct RestartDrainTimeout {
    id: astrid_capsule_types::CapsuleId,
    phase: &'static str,
}

impl std::fmt::Display for RestartDrainTimeout {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "capsule '{}' restart deadline expired during {}; the old generation remains retired",
            self.id, self.phase,
        )
    }
}

impl std::error::Error for RestartDrainTimeout {}

struct ActiveRestart<'a> {
    kernel: &'a Kernel,
    runtime: &'a astrid_capsule::registry::RuntimeId,
}

impl Drop for ActiveRestart<'_> {
    fn drop(&mut self) {
        self.kernel.active_restarts.remove(self.runtime);
    }
}

/// Own a ready replacement until its registry publication consumes it. A
/// cancelled restart must not detach activated run-loop workers by dropping
/// their `JoinHandle`s without first requesting cancellation and unload.
pub(super) struct PendingRestart {
    prepared: Option<PreparedRuntimeReplacement>,
    cleanup_work: Option<OwnedWorkPermit>,
}

impl PendingRestart {
    pub(super) fn new(prepared: PreparedRuntimeReplacement, cleanup_work: OwnedWorkPermit) -> Self {
        Self {
            prepared: Some(prepared),
            cleanup_work: Some(cleanup_work),
        }
    }

    fn take(&mut self) -> PreparedRuntimeReplacement {
        self.prepared
            .take()
            .expect("pending restart candidate exists")
    }

    fn restore(&mut self, prepared: PreparedRuntimeReplacement) {
        assert!(
            self.prepared.replace(prepared).is_none(),
            "candidate restored once"
        );
    }

    fn restore_rejected(
        &mut self,
        rejected: astrid_capsule::registry::RuntimePublicationError,
        runtime_id: astrid_capsule::registry::RuntimeId,
        principal_uid: Option<astrid_core::PrincipalUid>,
        system_runtime: bool,
    ) -> CapsuleError {
        self.restore(PreparedRuntimeReplacement {
            capsule: rejected.capsule,
            runtime_id,
            principal_uid,
            system_runtime,
        });
        rejected.error
    }

    fn spawn_cleanup(&mut self) -> Option<tokio::task::JoinHandle<()>> {
        let mut prepared = self.prepared.take()?;
        let cleanup_work = self
            .cleanup_work
            .take()
            .expect("pending restart cleanup retains admitted work");
        let id = prepared.capsule.id().clone();
        prepared.capsule.retire();
        prepared.capsule.request_cancel();
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            tracing::error!(capsule_id = %id, "No runtime available to unload abandoned restart candidate");
            return None;
        };
        Some(runtime.spawn(async move {
            let _work = cleanup_work;
            if let Err(error) = prepared.capsule.unload().await {
                tracing::warn!(capsule_id = %id, %error, "Failed to unload abandoned restart candidate");
            }
        }))
    }

    async fn cleanup(&mut self) {
        if let Some(task) = self.spawn_cleanup() {
            let _ = task.await;
        }
    }
}

impl Deref for PendingRestart {
    type Target = PreparedRuntimeReplacement;

    fn deref(&self) -> &Self::Target {
        self.prepared
            .as_ref()
            .expect("pending restart candidate exists")
    }
}

impl DerefMut for PendingRestart {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.prepared
            .as_mut()
            .expect("pending restart candidate exists")
    }
}

impl Drop for PendingRestart {
    fn drop(&mut self) {
        let _ = self.spawn_cleanup();
    }
}

impl Kernel {
    /// Restart the exact runtime generation visible to `principal`. Principal
    /// failures affect only that immutable UID. A `SystemResident` failure
    /// rebuilds its explicit singleton and restores its dependent views.
    ///
    /// The replacement is activated behind a closed route-admission gate and
    /// must become ready before it is atomically published. Returns
    /// [`RestartOutcome::Clean`] when the old runtime was then fully unloaded,
    /// [`RestartOutcome::OldInstanceUnloadFailed`] if its unload returned an error,
    /// or [`RestartOutcome::OldInstanceLingering`] when another `Arc` still
    /// holds its already-cancelled resources.
    ///
    /// # Errors
    ///
    /// Returns an error if the capsule has no source directory, cannot be
    /// unregistered, or fails to reload.
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    pub(super) async fn restart_capsule(
        &self,
        id: &astrid_capsule_types::CapsuleId,
        principal: &PrincipalId,
        expected_runtime: Option<&astrid_capsule::registry::RuntimeId>,
    ) -> Result<RestartOutcome, anyhow::Error> {
        let work = self
            .runtime_work
            .admit_owned()
            .ok_or_else(|| anyhow::anyhow!("runtime is shutting down"))?;
        self.restart_capsule_admitted(id, principal, expected_runtime, &work)
            .await
    }

    async fn restart_capsule_admitted(
        &self,
        id: &astrid_capsule_types::CapsuleId,
        principal: &PrincipalId,
        expected_runtime: Option<&astrid_capsule::registry::RuntimeId>,
        work: &OwnedWorkPermit,
    ) -> Result<RestartOutcome, anyhow::Error> {
        let Some((source_dir, current_runtime)) =
            self.restart_source(id, principal, expected_runtime).await?
        else {
            return Ok(RestartOutcome::Superseded);
        };

        match self.active_restarts.entry(current_runtime.clone()) {
            dashmap::mapref::entry::Entry::Occupied(_) => return Ok(RestartOutcome::Superseded),
            dashmap::mapref::entry::Entry::Vacant(entry) => {
                entry.insert(());
            },
        }
        let _active = ActiveRestart {
            kernel: self,
            runtime: &current_runtime,
        };

        // Prepare and prove a route-gated replacement while the current
        // generation remains visible and healthy. A preparation or readiness
        // failure leaves the running view untouched.
        let mut prepared = self
            .prepare_restart_candidate(id, &source_dir, principal, &current_runtime, work)
            .await?;

        let identity = capsule_audit::CapsuleIdentity::of(prepared.capsule.as_ref());
        let load_guard = self.capsule_load_lock.lock().await;
        if self.capabilities.is_principal_retiring(principal).await {
            drop(load_guard);
            discard_prepared_runtime(&mut prepared).await;
            anyhow::bail!("cannot replace capsule '{id}' for retiring principal '{principal}'");
        }
        let preflight = self
            .retire_old_generation(id, principal, &current_runtime, &prepared)
            .await;
        let Ok(Some((old, viewers))) = preflight else {
            drop(load_guard);
            discard_prepared_runtime(&mut prepared).await;
            return preflight.map(|_| RestartOutcome::Superseded);
        };
        drop(load_guard);
        let load_guard = self
            .drain_old_generation(id, &current_runtime, &old, viewers)
            .await?;
        drop(old);
        if self.capabilities.is_principal_retiring(principal).await {
            drop(load_guard);
            discard_prepared_runtime(&mut prepared).await;
            anyhow::bail!("cannot replace capsule '{id}' for retiring principal '{principal}'");
        }
        let Some((mut previous, replacement)) = self
            .publish_restart_candidate(id, principal, &current_runtime, &mut prepared, load_guard)
            .await?
        else {
            return Ok(RestartOutcome::Superseded);
        };
        capsule_audit::record_capsule_loaded(self, principal, identity, "replace").await;

        let outcome = unload_replaced_runtime(id, &mut previous).await;
        if let Err(error) = replacement
            .invoke_interceptor("handle_lifecycle_restart", &[], None)
            .await
        {
            tracing::debug!(
                capsule_id = %id,
                error = %error,
                "Capsule does not handle lifecycle restart (optional)"
            );
        }

        Ok(outcome)
    }

    async fn publish_restart_candidate(
        &self,
        id: &astrid_capsule_types::CapsuleId,
        principal: &PrincipalId,
        current_runtime: &astrid_capsule::registry::RuntimeId,
        prepared: &mut PendingRestart,
        load_guard: tokio::sync::MutexGuard<'_, ()>,
    ) -> Result<
        Option<(
            Arc<dyn astrid_capsule::capsule::Capsule>,
            Arc<dyn astrid_capsule::capsule::Capsule>,
        )>,
        anyhow::Error,
    > {
        let mut registry = self.capsules.write().await;
        if registry.runtime_id_for(principal, id).as_ref() != Some(current_runtime) {
            drop((registry, load_guard));
            discard_prepared_runtime(prepared).await;
            return Ok(None);
        }
        let candidate = prepared.take();
        let reservation = candidate.runtime_id.clone();
        let principal_uid = candidate.principal_uid;
        let publication = if candidate.system_runtime {
            registry.try_replace_system_runtime_reserved(
                current_runtime,
                candidate.capsule,
                candidate.runtime_id,
            )
        } else {
            registry.try_replace_principal_runtime_reserved(
                current_runtime,
                candidate.capsule,
                candidate.runtime_id,
                principal,
                candidate
                    .principal_uid
                    .expect("principal replacement resolved durable uid"),
            )
        };
        let replaced = match publication {
            Ok(replaced) => replaced,
            Err(rejected) => {
                let error = prepared.restore_rejected(
                    rejected,
                    reservation,
                    principal_uid,
                    candidate.system_runtime,
                );
                drop((registry, load_guard));
                discard_prepared_runtime(prepared).await;
                return Err(anyhow::anyhow!(error));
            },
        };
        let replacement = registry
            .get_for(principal, id)
            .expect("replacement generation was atomically published");

        // The old generation was retired and its attached views drained
        // before this atomic registry replacement.
        for viewer in registry.principals_viewing_runtime(&replaced.runtime_id) {
            replacement.resume_for(&viewer);
        }
        replacement.publish();
        drop((registry, load_guard));
        Ok(Some((replaced.previous, replacement)))
    }

    async fn restart_source(
        &self,
        id: &astrid_capsule_types::CapsuleId,
        principal: &PrincipalId,
        expected_runtime: Option<&astrid_capsule::registry::RuntimeId>,
    ) -> Result<Option<(std::path::PathBuf, astrid_capsule::registry::RuntimeId)>, anyhow::Error>
    {
        let registry = self.capsules.read().await;
        let capsule = registry
            .get_for(principal, id)
            .ok_or_else(|| anyhow::anyhow!("capsule '{id}' not found in registry"))?;
        let runtime_id = registry
            .runtime_id_for(principal, id)
            .ok_or_else(|| anyhow::anyhow!("capsule '{id}' not found in registry"))?;
        if expected_runtime.is_some_and(|expected| expected != &runtime_id) {
            return Ok(None);
        }
        let source_dir = capsule
            .source_dir()
            .map(std::path::Path::to_path_buf)
            .ok_or_else(|| anyhow::anyhow!("capsule '{id}' has no source directory"))?;
        Ok(Some((source_dir, runtime_id)))
    }

    async fn prepare_restart_candidate(
        &self,
        id: &astrid_capsule_types::CapsuleId,
        source_dir: &std::path::Path,
        principal: &PrincipalId,
        current_runtime: &astrid_capsule::registry::RuntimeId,
        work: &OwnedWorkPermit,
    ) -> Result<PendingRestart, anyhow::Error> {
        let mut shutdown = self.shutdown_tx.subscribe();
        tokio::select! {
            biased;
            _ = shutdown.wait_for(|requested| *requested) => {
                anyhow::bail!("capsule '{id}' restart preparation interrupted by shutdown");
            },
            result = self.prepare_runtime_replacement(
                id, source_dir, principal, current_runtime.key().scope(), work
            ) => result,
        }
    }

    async fn retire_old_generation(
        &self,
        id: &astrid_capsule_types::CapsuleId,
        principal: &PrincipalId,
        current_runtime: &astrid_capsule::registry::RuntimeId,
        prepared: &PreparedRuntimeReplacement,
    ) -> Result<Option<(Arc<dyn astrid_capsule::capsule::Capsule>, Vec<PrincipalId>)>, anyhow::Error>
    {
        let (old, viewers) = {
            let registry = self.capsules.read().await;
            if registry.runtime_id_for(principal, id).as_ref() != Some(current_runtime) {
                return Ok(None);
            }
            if prepared.system_runtime {
                registry.validate_system_runtime_replacement(
                    current_runtime,
                    prepared.capsule.as_ref(),
                    &prepared.runtime_id,
                )?;
            }
            (
                registry
                    .get_for(principal, id)
                    .expect("validated runtime remains registered"),
                registry.principals_viewing_runtime(current_runtime),
            )
        };

        // A held Arc can prevent exclusive unload. Retire every attached view
        // before waiting, then drain old host work before publishing the new
        // generation. Cancellation leaves the registered old view closed.
        old.retire();
        old.request_cancel();
        for viewer in &viewers {
            old.request_cancel_for(viewer);
        }
        Ok(Some((old, viewers)))
    }

    async fn drain_old_generation<'a>(
        &'a self,
        id: &astrid_capsule_types::CapsuleId,
        current_runtime: &astrid_capsule::registry::RuntimeId,
        old: &Arc<dyn astrid_capsule::capsule::Capsule>,
        viewers: Vec<PrincipalId>,
    ) -> Result<tokio::sync::MutexGuard<'a, ()>, anyhow::Error> {
        // Shutdown joins this restart's work permit, but has a shorter hard
        // grace than a normal restart drain. Dropping the drain future leaves
        // the old generation retired and registered; the pending candidate's
        // owned cleanup continues under its split work permit.
        let mut shutdown = self.shutdown_tx.subscribe();
        tokio::select! {
            biased;
            _ = shutdown.wait_for(|requested| *requested) => {
                anyhow::bail!("capsule '{id}' restart interrupted by shutdown; its registered generation remains retired");
            },
            result = self.drain_old_generation_inner(id, current_runtime, old, viewers) => result,
        }
    }

    async fn drain_old_generation_inner<'a>(
        &'a self,
        id: &astrid_capsule_types::CapsuleId,
        current_runtime: &astrid_capsule::registry::RuntimeId,
        old: &Arc<dyn astrid_capsule::capsule::Capsule>,
        mut viewers: Vec<PrincipalId>,
    ) -> Result<tokio::sync::MutexGuard<'a, ()>, anyhow::Error> {
        let deadline = astrid_runtime::time::Instant::now()
            .checked_add(self.runtime_limits.restart_quiesce_timeout)
            .ok_or_else(|| anyhow::anyhow!("restart quiescence deadline overflow"))?;
        let mut drained = Vec::new();
        loop {
            for viewer in viewers.drain(..) {
                let remaining =
                    deadline.saturating_duration_since(astrid_runtime::time::Instant::now());
                astrid_runtime::time::timeout(remaining, old.quiesce_for(&viewer))
                    .await
                    .map_err(|_| RestartDrainTimeout {
                        id: id.clone(),
                        phase: "principal drain",
                    })?;
                drained.push(viewer);
            }
            // System runtimes can be called with a principal that is not an
            // attached registry view (including caller-less default calls).
            // The instance retirement fence closes those admissions as well.
            let remaining =
                deadline.saturating_duration_since(astrid_runtime::time::Instant::now());
            astrid_runtime::time::timeout(remaining, old.quiesce_all())
                .await
                .map_err(|_| RestartDrainTimeout {
                    id: id.clone(),
                    phase: "runtime drain",
                })?;
            let remaining =
                deadline.saturating_duration_since(astrid_runtime::time::Instant::now());
            let load_guard =
                astrid_runtime::time::timeout(remaining, self.capsule_load_lock.lock())
                    .await
                    .map_err(|_| RestartDrainTimeout {
                        id: id.clone(),
                        phase: "lifecycle lock reacquisition",
                    })?;
            let attached = self
                .capsules
                .read()
                .await
                .principals_viewing_runtime(current_runtime);
            viewers = attached
                .into_iter()
                .filter(|viewer| !drained.contains(viewer))
                .collect();
            if viewers.is_empty() {
                return Ok(load_guard);
            }
            for viewer in &viewers {
                old.request_cancel_for(viewer);
            }
            drop(load_guard);
        }
    }
}

pub(super) async fn discard_prepared_runtime(prepared: &mut PendingRestart) {
    prepared.cleanup().await;
}

#[cfg(test)]
pub(super) mod preparation_test_hook {
    use std::sync::OnceLock;
    use tokio::sync::{Notify, Semaphore};

    pub(crate) struct Barrier {
        pub(crate) entered: Notify,
        pub(crate) release: Semaphore,
    }

    pub(crate) static BARRIER: OnceLock<Barrier> = OnceLock::new();
    pub(crate) static SHUTDOWN_BARRIER: OnceLock<Barrier> = OnceLock::new();

    pub(crate) async fn pause(id: &astrid_capsule_types::CapsuleId) {
        let barrier = match id.as_str() {
            "restart-abandoned-before-activation" => BARRIER.get(),
            "restart-shutdown-preparation" => SHUTDOWN_BARRIER.get(),
            _ => None,
        };
        if let Some(barrier) = barrier {
            barrier.entered.notify_one();
            barrier.release.acquire().await.unwrap().forget();
        }
    }
}

/// Whether [`Kernel::restart_capsule`] fully tore the old instance down.
///
/// A restart publishes a fresh generation either way; this is a diagnostic of what
/// happened to the OLD one. It deliberately does NOT drive the retry cap: the
/// cap counts consecutive HEALTH failures (a lingering old instance is a normal,
/// harmless state for a busy capsule whose dispatcher consumer still holds a
/// clone — it is NOT a restart failure), and the health monitor prunes a
/// tracker when the capsule RECOVERS, not on the restart-call outcome.
#[derive(Debug)]
pub(super) enum RestartOutcome {
    /// The old runtime was exclusively unloaded after the fresh generation was
    /// atomically published.
    Clean,
    /// The replacement was published and exclusive unload returned the engine error.
    OldInstanceUnloadFailed(CapsuleError),
    /// The old runtime's exclusive `unload` was skipped because an `Arc` clone
    /// (e.g. a live dispatcher consumer holding a clone for up to its idle
    /// grace) was still held. Its run-loop and subprocesses were cooperatively
    /// cancelled — no CPU/process leak — and its memory reclaims when the last
    /// clone drops. This is common for a capsule under load and is NOT counted
    /// as a restart failure.
    OldInstanceLingering,
    /// The observed failed generation was already replaced before restart.
    Superseded,
}

async fn unload_replaced_runtime(
    id: &astrid_capsule_types::CapsuleId,
    previous: &mut Arc<dyn astrid_capsule::capsule::Capsule>,
) -> RestartOutcome {
    for retry in 0..20_u32 {
        if let Some(capsule) = Arc::get_mut(previous) {
            return match capsule.unload().await {
                Ok(()) => RestartOutcome::Clean,
                Err(error) => RestartOutcome::OldInstanceUnloadFailed(error),
            };
        }
        if retry < 19 {
            astrid_runtime::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }
    tracing::warn!(
        capsule_id = %id,
        strong_count = Arc::strong_count(previous),
        "Old capsule generation remains referenced after replacement; autonomous \
         work was cancelled and memory reclaims when the last reference drops"
    );
    RestartOutcome::OldInstanceLingering
}

#[cfg(test)]
mod tests;
