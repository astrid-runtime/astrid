//! Principal-scoped replacement with lifecycle admission.

use super::{
    Kernel, capsule_audit,
    capsule_retirement::{RetirementAdmission, unload_exclusive},
};
use astrid_capsule::registry::RestartSnapshot;
use astrid_capsule_types::error::CapsuleError;
use astrid_core::PrincipalId;
use std::sync::Arc;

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
            .admit()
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
        let prepared = self
            .prepare_runtime_replacement(id, &source_dir, principal, current_runtime.key().scope())
            .await?;

        self.publish_runtime_replacement(id, principal, current_runtime, prepared, None)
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
        let owner = match (prepared.system_runtime, prepared.principal_uid) {
            (true, _) => None,
            (false, Some(uid)) => Some(uid),
            (false, None) => {
                prepared.capsule.cleanup_rejected().await;
                anyhow::bail!("principal replacement did not resolve a durable UID")
            },
        };
        let identity = capsule_audit::CapsuleIdentity::of(prepared.capsule.runtime());
        let load_guard = self.capsule_load_lock.lock().await;
        if self.capabilities.is_principal_retiring(principal).await {
            drop(load_guard);
            prepared.capsule.cleanup_rejected().await;
            anyhow::bail!("cannot replace capsule '{id}' for retiring principal '{principal}'");
        }
        if activation.is_some()
            && !self
                .capsules
                .read()
                .await
                .is_current_runtime(principal, id, &current_runtime)
        {
            drop(load_guard);
            return self
                .reject_replacement(activation, prepared.capsule, Ok(RestartOutcome::Superseded))
                .await;
        }
        let retirement = match self.admit_replacement_release(activation).await {
            Ok(retirement) => retirement,
            Err(error) => {
                drop(load_guard);
                return self
                    .reject_replacement(activation, prepared.capsule, Err(error))
                    .await;
            },
        };
        let mut registry = self.capsules.write().await;
        if !registry.is_current_runtime(principal, id, &current_runtime) {
            drop(registry);
            drop(load_guard);
            return self
                .reject_replacement(activation, prepared.capsule, Ok(RestartOutcome::Superseded))
                .await;
        }

        let uid = activation
            .map(|install| install.uid)
            .or(prepared.principal_uid);
        let publication = self.while_publishing_capsule(principal, uid, id, activation, || {
            prepared.capsule.transfer(|runtime| {
                let replaced = match owner {
                    None => registry.try_replace_system_runtime_reserved(
                        &current_runtime,
                        runtime,
                        prepared.runtime_id,
                    ),
                    Some(uid) => registry.try_replace_principal_runtime_reserved(
                        &current_runtime,
                        runtime,
                        prepared.runtime_id,
                        principal,
                        uid,
                    ),
                };
                let replaced = replaced
                    .map_err(|rejected| (rejected.capsule, anyhow::anyhow!(rejected.error)))?;
                Ok(publish_replacement_routes(&registry, replaced))
            })
        });
        drop(registry);
        drop(load_guard);
        let (previous, replacement) = match publication {
            Ok(published) => published,
            Err(error) => {
                return self
                    .reject_replacement(activation, prepared.capsule, Err(error))
                    .await;
            },
        };
        let (exclusive, started) = tokio::sync::oneshot::channel();
        let cleanup = retirement.spawn(unload_exclusive(previous, move || {
            let _ = exclusive.send(());
        }));
        capsule_audit::record_capsule_loaded(self, principal, identity, "replace").await;

        let outcome = wait_for_retired_runtime(id, started, cleanup).await;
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

    async fn admit_replacement_release(
        &self,
        activation: Option<&InstallRoute<'_>>,
    ) -> anyhow::Result<RetirementAdmission<Option<astrid_capsule_install::InstallPermit>>> {
        let permit = activation.map(InstallRoute::permit).transpose()?.flatten();
        let retirement = RetirementAdmission::reserve(&self.runtime_work, permit)?;
        if let Some(activation) = activation {
            activation.authorize_environment_release(self).await?;
        }
        Ok(retirement)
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
    if astrid_runtime::time::timeout(std::time::Duration::from_millis(950), started)
        .await
        .is_err()
    {
        tracing::debug!(capsule_id = %id, "Old runtime cleanup continues after replacement");
        return RestartOutcome::OldInstanceLingering;
    }
    match cleanup.await {
        Ok(Ok(())) => RestartOutcome::Clean,
        Ok(Err(error)) => RestartOutcome::OldInstanceUnloadFailed(error),
        Err(error) => RestartOutcome::OldInstanceUnloadFailed(CapsuleError::ExecutionFailed(
            format!("retired runtime cleanup task: {error}"),
        )),
    }
}

#[cfg(test)]
mod tests;
