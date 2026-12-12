//! Principal-scoped replacement with lifecycle admission.

use super::{
    Kernel, PreparedRuntimeReplacement, capsule_audit, capsule_retirement::RetirementAdmission,
};
use astrid_capsule::registry::{RestartSnapshot, RuntimeId};
use astrid_capsule_types::error::CapsuleError;
use astrid_core::PrincipalId;
use std::sync::Arc;

type LiveCapsule = Arc<dyn astrid_capsule::capsule::Capsule>;
type RetiredViews = (RuntimeId, LiveCapsule, Vec<PrincipalId>);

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

mod cleanup_outcome;
mod drained_generation;
use drained_generation::DrainedGeneration;
type RestartDrain<'a> = DrainedGeneration<RuntimeId, tokio::sync::MutexGuard<'a, ()>>;

mod install_route;
pub(crate) use install_route::InstallRoute;
mod route_handoff;
#[cfg(test)]
mod route_handoff_tests;

/// Outcome observed by the owner-aware reload operation.
pub(crate) enum ReloadDisposition {
    Ready,
    Absent,
}

impl Kernel {
    /// Reload a single capsule by id without a daemon restart.
    ///
    /// If the capsule is already registered, [`Self::restart_capsule`] re-reads
    /// its source directory — picking up the new content-addressed bytes a
    /// reinstall wrote (a live upgrade / hot-swap). If it isn't registered yet,
    /// the currently-installed set is discovered and loaded (a fresh add;
    /// already-loaded capsules are skipped by `load_capsule`'s guard). Either
    /// way `astrid.v1.capsules_loaded` is published so the tool surface
    /// refreshes. Backs [`astrid_core::kernel_api::KernelRequest::ReloadCapsule`].
    #[cfg(test)]
    pub(crate) async fn reload_one_capsule(
        &self,
        id: &astrid_capsule_types::CapsuleId,
        principal: &PrincipalId,
    ) -> Result<(), anyhow::Error> {
        self.reload_capsule_for_owner(id, principal, None).await
    }

    pub(crate) async fn reload_capsule_for_owner(
        &self,
        id: &astrid_capsule_types::CapsuleId,
        principal: &PrincipalId,
        admitted_uid: Option<astrid_core::PrincipalUid>,
    ) -> Result<(), anyhow::Error> {
        match self
            .reload_if_present_for_owner(id, principal, admitted_uid)
            .await?
        {
            ReloadDisposition::Ready => Ok(()),
            ReloadDisposition::Absent => anyhow::bail!(
                "capsule '{id}' was not found in the install directories or failed to load"
            ),
        }
    }

    /// Discover or refresh the requested generation. Only an observed absence
    /// can return `Absent`; startup, ownership and replacement errors propagate.
    pub(crate) async fn reload_if_present_for_owner(
        &self,
        id: &astrid_capsule_types::CapsuleId,
        principal: &PrincipalId,
        admitted_uid: Option<astrid_core::PrincipalUid>,
    ) -> Result<ReloadDisposition, anyhow::Error> {
        let view_guard = self.lock_capsule_view(principal, id).await;
        let registered = self.capsules.read().await.runtime_id_for(principal, id);
        if let Some(expected) = admitted_uid {
            self.principal_directory
                .bound_uid(principal, Some(expected))?;
        }
        if self.capabilities.is_principal_retiring(principal).await {
            anyhow::bail!("cannot reload capsule '{id}' for retiring principal '{principal}'");
        }
        if let Some(runtime) = registered {
            if admitted_uid.is_some_and(|uid| !runtime.key().scope().matches_view_owner(uid)) {
                anyhow::bail!("capsule '{id}' belongs to a different principal UID");
            }
            match self.restart_capsule(id, principal, Some(&runtime)).await? {
                RestartOutcome::Clean | RestartOutcome::OldInstanceLingering => {},
                RestartOutcome::OldInstanceUnloadFailed(error) => {
                    tracing::warn!(capsule_id = %id, %principal, %error,
                        "Capsule reloaded but the old runtime failed to unload");
                },
                RestartOutcome::Superseded => anyhow::bail!(
                    "capsule '{id}' for principal '{principal}' observed generation {generation} was superseded during reload",
                    generation = runtime.generation()
                ),
            }
            self.publish_capsules_loaded().await;
        } else {
            drop(view_guard);
            // Build or refresh this principal's view from its installed set.
            self.ensure_principal_loaded_for_owner(principal, admitted_uid)
                .await;
            if self.capsules.read().await.get_for(principal, id).is_none()
                && let Some((_, dir)) = self
                    .sorted_principal_capsules(principal, admitted_uid)
                    .into_iter()
                    .find(|(manifest, _)| manifest.package.name == id.as_str())
            {
                self.load_capsule_for_owner(dir, principal, admitted_uid)
                    .await
                    .map_err(|error| anyhow::anyhow!("capsule '{id}' failed to load: {error:#}"))?;
            }
            // Discovery takes this lock itself. Reacquire it for the final
            // observation so a concurrent activation finishes before absence
            // can acknowledge the environment write.
            let _view_guard = self.lock_capsule_view(principal, id).await;
            if self.capabilities.is_principal_retiring(principal).await {
                anyhow::bail!("cannot reload capsule '{id}' for retiring principal '{principal}'");
            }
            {
                let registry = self.capsules.read().await;
                if let Some(uid) = admitted_uid {
                    self.principal_directory.bound_uid(principal, Some(uid))?;
                }
                let Some(runtime) = registry.runtime_id_for(principal, id) else {
                    return Ok(ReloadDisposition::Absent);
                };
                if admitted_uid.is_some_and(|uid| !runtime.key().scope().matches_view_owner(uid)) {
                    anyhow::bail!("capsule '{id}' belongs to a different principal UID");
                }
            }
            self.publish_capsules_loaded().await;
        }
        Ok(ReloadDisposition::Ready)
    }

    /// Prepare only the committed installed package and publish it under its
    /// original install authority. Ordinary reload retains full discovery.
    pub(crate) async fn activate_install_route(
        &self,
        activation: InstallRoute<'_>,
    ) -> anyhow::Result<()> {
        let _work = self
            .runtime_work
            .admit()
            .ok_or_else(|| anyhow::anyhow!("runtime is shutting down"))?;
        let id = activation.id;
        let principal = activation.principal;
        let uid = activation.uid;
        let _view = self.lock_capsule_view(principal, id).await;
        let _permit = activation.permit()?;
        if self.capabilities.is_principal_retiring(principal).await {
            anyhow::bail!("cannot activate capsule '{id}' for retiring principal '{principal}'");
        }
        let current = self.capsules.read().await.runtime_id_for(principal, id);
        let source = activation.source(self)?;
        if let Some(runtime) = current {
            if !runtime.key().scope().matches_view_owner(uid) {
                anyhow::bail!("capsule '{id}' belongs to a different principal UID");
            }
            let prepared = self
                .prepare_replacement_from_source(
                    id,
                    principal,
                    runtime.key().scope(),
                    source,
                    Some(&activation),
                )
                .await?;
            match self
                .publish_runtime_replacement(id, principal, runtime, prepared, Some(&activation))
                .await?
            {
                RestartOutcome::Clean | RestartOutcome::OldInstanceLingering => {},
                RestartOutcome::OldInstanceUnloadFailed(error) => {
                    tracing::warn!(capsule_id = %id, %principal, %error,
                        "Capsule activated but the old runtime failed to unload");
                },
                RestartOutcome::Superseded => anyhow::bail!(
                    "capsule '{id}' for principal '{principal}' was superseded during install activation"
                ),
            }
        } else {
            self.load_runtime_from_source(source, principal, Some(uid), Some(&activation))
                .await?;
            if self
                .capsules
                .read()
                .await
                .runtime_id_for(principal, id)
                .is_none()
            {
                anyhow::bail!("installed capsule '{id}' was not published");
            }
        }
        activation.require_environment_release()?;
        self.publish_capsules_loaded().await;
        Ok(())
    }

    /// Restart the exact runtime generation visible to `principal`. Principal
    /// failures affect only that immutable UID. A `SystemResident` failure
    /// rebuilds its explicit singleton and restores its dependent views.
    ///
    /// The replacement is activated behind a closed route-admission gate and
    /// must become ready before it is atomically published. Returns
    /// [`RestartOutcome::Clean`] when the old runtime was then fully unloaded,
    /// [`RestartOutcome::OldInstanceUnloadFailed`] if its unload returned an error,
    /// or [`RestartOutcome::OldInstanceLingering`] when cleanup is still
    /// running after the observation window.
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
        let _work = self
            .runtime_work
            .admit_owned()
            .ok_or_else(|| anyhow::anyhow!("runtime is shutting down"))?;
        self.restart_capsule_admitted(id, principal, expected_runtime)
            .await
    }

    async fn restart_capsule_admitted(
        &self,
        id: &astrid_capsule_types::CapsuleId,
        principal: &PrincipalId,
        expected_runtime: Option<&astrid_capsule::registry::RuntimeId>,
    ) -> Result<RestartOutcome, anyhow::Error> {
        let (source_dir, current_runtime) = {
            let registry = self.capsules.read().await;
            let (runtime_id, capsule) =
                match registry.restart_snapshot_for(principal, id, expected_runtime) {
                    RestartSnapshot::Missing => {
                        anyhow::bail!("capsule '{id}' not found in registry")
                    },
                    RestartSnapshot::Superseded => return Ok(RestartOutcome::Superseded),
                    RestartSnapshot::Current(runtime_id, capsule) => (runtime_id, capsule),
                };
            let source_dir = capsule
                .source_dir()
                .map(std::path::Path::to_path_buf)
                .ok_or_else(|| anyhow::anyhow!("capsule '{id}' has no source directory"))?;
            (source_dir, runtime_id)
        };

        // Prepare and prove a route-gated replacement while the current
        // generation remains visible and healthy. A preparation or readiness
        // failure leaves the running view untouched.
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
        let mut shutdown = self.shutdown_tx.subscribe();
        let prepared = tokio::select! {
            biased;
            _ = shutdown.wait_for(|requested| *requested) => {
                anyhow::bail!("capsule '{id}' restart preparation interrupted by shutdown");
            },
            prepared = self.prepare_runtime_replacement(
                id, &source_dir, principal, current_runtime.key().scope(),
            ) => prepared?,
        };

        self.publish_runtime_replacement(id, principal, current_runtime.clone(), prepared, None)
            .await
    }

    async fn publish_runtime_replacement(
        &self,
        id: &astrid_capsule_types::CapsuleId,
        principal: &PrincipalId,
        current_runtime: astrid_capsule::registry::RuntimeId,
        mut prepared: super::PreparedRuntimeReplacement,
        activation: Option<&InstallRoute<'_>>,
    ) -> Result<RestartOutcome, anyhow::Error> {
        if !prepared.system_runtime && prepared.principal_uid.is_none() {
            prepared.capsule.cleanup_rejected().await;
            anyhow::bail!("principal replacement did not resolve a durable UID");
        }
        let identity = capsule_audit::CapsuleIdentity::of(prepared.capsule.runtime());
        let retirement = match self.admit_replacement_retirement(activation) {
            Ok(retirement) => retirement,
            Err(error) => {
                return self
                    .reject_replacement(activation, prepared.capsule, Err(error))
                    .await;
            },
        };
        let drained = match self
            .retire_and_drain_generation(id, principal, &current_runtime, &prepared, activation)
            .await
        {
            Ok(Some(guard)) => guard,
            Ok(None) => {
                return self
                    .reject_replacement(
                        activation,
                        prepared.capsule,
                        Ok(RestartOutcome::Superseded),
                    )
                    .await;
            },
            Err(error) => {
                return self
                    .reject_replacement(activation, prepared.capsule, Err(error))
                    .await;
            },
        };
        let publication = self
            .commit_replacement(id, principal, drained, &mut prepared, activation)
            .await;
        let (previous, replacement) = match publication {
            Ok(Some(published)) => published,
            Ok(None) => {
                return self
                    .reject_replacement(
                        activation,
                        prepared.capsule,
                        Ok(RestartOutcome::Superseded),
                    )
                    .await;
            },
            Err(error) => {
                return self
                    .reject_replacement(activation, prepared.capsule, Err(error))
                    .await;
            },
        };
        let (exclusive, started) = tokio::sync::oneshot::channel();
        let cleanup = retirement.spawn_unload(previous, move || {
            let _ = exclusive.send(());
        });
        capsule_audit::record_capsule_loaded(self, principal, identity, "replace").await;

        let outcome = wait_for_retired_runtime(id, started, cleanup).await;
        route_handoff::notify_installed(&replacement, |installed| {
            notify_capsule_restarted(id, installed.as_ref())
        })
        .await;
        Ok(outcome)
    }

    // The drain receipt retains the load guard through the checked route swap.
    async fn commit_replacement(
        &self,
        id: &astrid_capsule_types::CapsuleId,
        principal: &PrincipalId,
        drained: RestartDrain<'_>,
        prepared: &mut PreparedRuntimeReplacement,
        activation: Option<&InstallRoute<'_>>,
    ) -> anyhow::Result<Option<(LiveCapsule, LiveCapsule)>> {
        if self.capabilities.is_principal_retiring(principal).await {
            anyhow::bail!("cannot replace capsule '{id}' for retiring principal '{principal}'");
        }
        let activation = if let Some(activation) = activation {
            let observed = self.capsules.read().await.runtime_id_for(principal, id);
            let Some((route, release)) =
                drained.prepare_current(observed.as_ref(), activation, |route, _| {
                    (route, route.authorize_environment_release(self))
                })
            else {
                return Ok(None);
            };
            drained_generation::prepared_install(route, release.await)?
        } else {
            None
        };
        let mut registry = self.capsules.write().await;
        let observed = registry.runtime_id_for(principal, id);
        let owner = prepared.principal_uid.filter(|_| !prepared.system_runtime);
        let uid = activation
            .map(|install| install.uid)
            .or(prepared.principal_uid);
        drained
            .with_replacement(
                observed.as_ref(),
                &prepared.runtime_id,
                |current_runtime, reserved| {
                    self.while_publishing_capsule(principal, uid, id, activation, || {
                        prepared.capsule.transfer(|runtime| {
                            let replaced = match owner {
                                None => registry.try_replace_system_runtime_reserved(
                                    current_runtime,
                                    runtime,
                                    reserved.clone(),
                                ),
                                Some(uid) => registry.try_replace_principal_runtime_reserved(
                                    current_runtime,
                                    runtime,
                                    reserved.clone(),
                                    principal,
                                    uid,
                                ),
                            };
                            let replaced = replaced.map_err(|rejected| {
                                (rejected.capsule, anyhow::anyhow!(rejected.error))
                            })?;
                            Ok(publish_replacement_routes(&registry, replaced))
                        })
                    })
                },
            )
            .transpose()
    }

    fn admit_replacement_retirement(
        &self,
        activation: Option<&InstallRoute<'_>>,
    ) -> anyhow::Result<RetirementAdmission<Option<astrid_capsule_install::InstallPermit>>> {
        let permit = activation.map(InstallRoute::permit).transpose()?.flatten();
        RetirementAdmission::reserve(&self.runtime_work, permit)
    }

    async fn reject_replacement(
        &self,
        activation: Option<&InstallRoute<'_>>,
        capsule: crate::capsule_candidate::CapsuleCandidate,
        outcome: anyhow::Result<RestartOutcome>,
    ) -> anyhow::Result<RestartOutcome> {
        let withdrawal = InstallRoute::withdraw_environment_release(activation, self).await;
        let outcome = match (outcome, capsule.cleanup().await) {
            (Err(error), Err(cleanup)) => {
                Err(error.context(format!("candidate cleanup failed: {cleanup:#}")))
            },
            (Ok(_), Err(cleanup)) => Err(cleanup),
            (outcome, Ok(())) => outcome,
        };
        InstallRoute::after_withdrawal(outcome, withdrawal)
    }

    async fn retire_and_drain_generation(
        &self,
        id: &astrid_capsule_types::CapsuleId,
        principal: &PrincipalId,
        current: &astrid_capsule::registry::RuntimeId,
        prepared: &PreparedRuntimeReplacement,
        activation: Option<&InstallRoute<'_>>,
    ) -> anyhow::Result<Option<RestartDrain<'_>>> {
        let load_guard = self.capsule_load_lock.lock().await;
        if self.capabilities.is_principal_retiring(principal).await {
            anyhow::bail!("cannot replace capsule '{id}' for retiring principal '{principal}'");
        }
        let old = self
            .retire_old_generation(id, principal, current, prepared, activation)
            .await?;
        drop(load_guard);
        let Some((selected, old, viewers)) = old else {
            return Ok(None);
        };
        self.drain_old_generation(id, &selected, &old, viewers)
            .await
            .map(Some)
    }

    async fn retire_old_generation(
        &self,
        id: &astrid_capsule_types::CapsuleId,
        principal: &PrincipalId,
        current_runtime: &astrid_capsule::registry::RuntimeId,
        prepared: &PreparedRuntimeReplacement,
        activation: Option<&InstallRoute<'_>>,
    ) -> Result<Option<RetiredViews>, anyhow::Error> {
        let (selected, old, viewers) = {
            let registry = self.capsules.read().await;
            let RestartSnapshot::Current(selected, old) =
                registry.restart_snapshot_for(principal, id, Some(current_runtime))
            else {
                return Ok(None);
            };
            if prepared.system_runtime {
                registry.validate_system_runtime_replacement(
                    current_runtime,
                    prepared.capsule.runtime(),
                    &prepared.runtime_id,
                )?;
            }
            let viewers = registry.principals_viewing_runtime(&selected);
            (selected, old, viewers)
        };

        // A held Arc can prevent exclusive unload. Retire every attached view
        // before waiting, then drain old host work before publishing the new
        // generation. Cancellation leaves the registered old view closed.
        let uid = activation
            .map(|install| install.uid)
            .or(prepared.principal_uid);
        let retire = || {
            Ok(Some(drained_generation::retired_views(
                selected,
                old,
                viewers,
                |runtime| runtime.retire(),
                |runtime| runtime.request_cancel(),
                |runtime, viewer| runtime.request_cancel_for(viewer),
            )))
        };
        if let Some(activation) = activation {
            anyhow::ensure!(
                activation.matches(principal, uid, id),
                "retirement target differs from the admitted installation"
            );
            activation.with_current_package(self, retire)
        } else {
            self.while_publishing_capsule(principal, uid, id, None, retire)
        }
    }

    async fn drain_old_generation<'a>(
        &'a self,
        id: &astrid_capsule_types::CapsuleId,
        current_runtime: &astrid_capsule::registry::RuntimeId,
        old: &Arc<dyn astrid_capsule::capsule::Capsule>,
        viewers: Vec<PrincipalId>,
    ) -> anyhow::Result<RestartDrain<'a>> {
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
    ) -> anyhow::Result<RestartDrain<'a>> {
        let deadline = astrid_runtime::time::Instant::now()
            .checked_add(self.runtime_limits.restart_quiesce_timeout)
            .ok_or_else(|| anyhow::anyhow!("restart quiescence deadline overflow"))?;
        let mut drained = Vec::new();
        loop {
            for viewer in viewers.drain(..) {
                let remaining =
                    deadline.saturating_duration_since(astrid_runtime::time::Instant::now());
                let observed = astrid_runtime::time::timeout(remaining, old.quiesce_for(&viewer))
                    .await
                    .map_err(|_| RestartDrainTimeout {
                        id: id.clone(),
                        phase: "principal drain",
                    });
                drained_generation::record_viewer_drain(&mut drained, viewer, observed)?;
            }
            // System runtimes can be called with a principal that is not an
            // attached registry view (including caller-less default calls).
            // The instance retirement fence closes those admissions as well.
            let remaining =
                deadline.saturating_duration_since(astrid_runtime::time::Instant::now());
            let observed = astrid_runtime::time::timeout(remaining, old.quiesce_all())
                .await
                .map_err(|_| RestartDrainTimeout {
                    id: id.clone(),
                    phase: "runtime drain",
                });
            let quiesced =
                drained_generation::QuiescedGeneration::observe(current_runtime.clone(), observed)?;
            let remaining =
                deadline.saturating_duration_since(astrid_runtime::time::Instant::now());
            let load_guard =
                astrid_runtime::time::timeout(remaining, self.capsule_load_lock.lock())
                    .await
                    .map_err(|_| RestartDrainTimeout {
                        id: id.clone(),
                        phase: "lifecycle lock reacquisition",
                    })?;
            let remaining =
                deadline.saturating_duration_since(astrid_runtime::time::Instant::now());
            let attached = astrid_runtime::time::timeout(remaining, self.capsules.read())
                .await
                .map_err(|_| RestartDrainTimeout {
                    id: id.clone(),
                    phase: "registry viewer observation",
                })?
                .principals_viewing_runtime(quiesced.viewer_generation());
            let (load_guard, pending) = match DrainedGeneration::from_viewer_snapshot(
                quiesced, load_guard, &attached, &drained,
            ) {
                Ok(drained) => return Ok(drained),
                Err(retry) => retry,
            };
            viewers = drained_generation::retry_viewers(
                old,
                pending.as_slice(),
                |runtime, viewer| runtime.request_cancel_for(viewer),
                Clone::clone,
            );
            drop(load_guard);
        }
    }
}

async fn notify_capsule_restarted(
    id: &astrid_capsule_types::CapsuleId,
    replacement: &dyn astrid_capsule::capsule::Capsule,
) {
    if let Err(error) = replacement
        .invoke_interceptor("handle_lifecycle_restart", &[], None)
        .await
    {
        tracing::debug!(capsule_id = %id, %error, "Capsule does not handle lifecycle restart (optional)");
    }
}

/// The registry write guard is held throughout. Principal replacement also
/// holds the directory read guard until its route handoff has completed.
fn publish_replacement_routes(
    registry: &astrid_capsule::registry::CapsuleRegistry,
    replaced: astrid_capsule::registry::ReplacedRuntime,
) -> (
    Arc<dyn astrid_capsule::capsule::Capsule>,
    Arc<dyn astrid_capsule::capsule::Capsule>,
) {
    let replacement = replaced
        .installed(registry)
        .expect("the write guard still holds the newly installed generation");
    let (previous, replacement, ()) = route_handoff::handoff(
        replaced.previous,
        replacement,
        |previous| previous.retire(),
        |previous, ()| previous.request_cancel(),
        |replacement, ()| {
            for viewer in registry.principals_viewing_runtime(&replaced.runtime_id) {
                replacement.resume_for(&viewer);
            }
        },
        |replacement, ()| replacement.publish(),
    );
    (previous, replacement)
}

/// Outcome of publishing a fresh generation and observing its predecessor.
#[derive(Debug)]
pub(super) enum RestartOutcome {
    /// The old runtime was exclusively unloaded after the fresh generation was
    /// atomically published.
    Clean,
    /// The replacement was published and exclusive unload returned the engine error.
    OldInstanceUnloadFailed(CapsuleError),
    /// The replacement is live and the old runtime is still owned by cleanup.
    OldInstanceLingering,
    /// The observed failed generation was already replaced before restart.
    Superseded,
}

async fn wait_for_retired_runtime(
    id: &astrid_capsule_types::CapsuleId,
    started: tokio::sync::oneshot::Receiver<()>,
    cleanup: tokio::task::JoinHandle<astrid_capsule_types::error::CapsuleResult<()>>,
) -> RestartOutcome {
    use cleanup_outcome::CleanupOutcome;

    let started = astrid_runtime::time::timeout(std::time::Duration::from_millis(950), started);
    let observed = if started.await.is_ok() {
        Some(cleanup.await)
    } else {
        None
    };
    match cleanup_outcome::classify(observed, |error| {
        CapsuleError::ExecutionFailed(format!("retired runtime cleanup task: {error}"))
    }) {
        CleanupOutcome::Clean => RestartOutcome::Clean,
        CleanupOutcome::Failed(error) => RestartOutcome::OldInstanceUnloadFailed(error),
        CleanupOutcome::Lingering => {
            tracing::debug!(capsule_id = %id, "Old runtime cleanup continues after replacement");
            RestartOutcome::OldInstanceLingering
        },
    }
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

#[cfg(test)]
mod tests;
