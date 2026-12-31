//! Bind a new system view to the actual source runtime and both packages.

use anyhow::{Context, ensure};
use astrid_capsule::capsule::RuntimePackageOrigin;
use astrid_capsule::registry::{CapsuleRegistry, SharedPackageMatch, WasmHash};
use astrid_capsule_types::CapsuleId;
use astrid_core::{PrincipalId, PrincipalUid};

use crate::{BoundMaterialization, Kernel, capsule_restart::InstallRoute};

#[derive(Clone, Copy)]
pub(super) struct ViewAttachment<'a> {
    pub(super) principal: &'a PrincipalId,
    pub(super) uid: Option<PrincipalUid>,
    pub(super) id: &'a CapsuleId,
    pub(super) artifact: &'a WasmHash,
    pub(super) system_runtime: bool,
    pub(super) package: Option<&'a RuntimePackageOrigin>,
}

impl BoundMaterialization {
    pub(super) fn runtime_origin(
        &self,
        principal: &PrincipalId,
    ) -> std::sync::Arc<RuntimePackageOrigin> {
        std::sync::Arc::new(RuntimePackageOrigin {
            principal: principal.clone(),
            uid: self.uid,
            publication: self.snapshot.publication_identity(),
        })
    }
}

impl Kernel {
    pub(super) async fn try_attach_ready_view(
        &self,
        view: ViewAttachment<'_>,
        activation: Option<&InstallRoute<'_>>,
    ) -> anyhow::Result<bool> {
        if view.system_runtime
            && let (Some(activation), Some(viewer)) = (activation, view.package)
        {
            ensure!(
                Some(viewer.uid) == view.uid && &viewer.principal == view.principal,
                "system capsule viewer differs from the verified package owner"
            );
            let selected = self.capsules.read().await.shared_package_match(
                view.id,
                view.artifact,
                viewer.publication,
            );
            let Some(selected) = selected else {
                InstallRoute::withdraw_environment_release(Some(activation), self).await?;
                return Ok(false);
            };
            activation.authorize_environment_release(self).await?;
            let attached = self.attach_current_package(
                &mut *self.capsules.write().await,
                &view,
                viewer,
                selected,
                Some(activation),
            );
            let withdrawal = if attached.is_err() {
                InstallRoute::withdraw_environment_release(Some(activation), self).await
            } else {
                Ok(())
            };
            return InstallRoute::after_withdrawal(attached, withdrawal).map(|()| true);
        }
        self.attach_existing_capsule(&mut *self.capsules.write().await, view, activation)
    }

    /// The live registry write guard is held until this exact view is attached.
    pub(super) fn attach_existing_capsule(
        &self,
        registry: &mut CapsuleRegistry,
        view: ViewAttachment<'_>,
        activation: Option<&InstallRoute<'_>>,
    ) -> anyhow::Result<bool> {
        if let Some(runtime) = registry.runtime_id_for(view.principal, view.id) {
            self.while_publishing_capsule(view.principal, view.uid, view.id, activation, || {
                ensure!(
                    activation.is_none(),
                    "capsule '{}' acquired a live generation during initial install activation",
                    view.id
                );
                ensure!(
                    view.uid
                        .is_none_or(|uid| runtime.key().scope().matches_view_owner(uid)),
                    "capsule '{}' belongs to a different principal UID",
                    view.id
                );
                Ok(())
            })?;
            return Ok(true);
        }
        if !view.system_runtime {
            return Ok(false);
        }
        let attached = if let Some(viewer) = view.package {
            ensure!(
                Some(viewer.uid) == view.uid && &viewer.principal == view.principal,
                "system capsule viewer differs from the verified package owner"
            );
            let Some(matched) =
                registry.shared_package_match(view.id, view.artifact, viewer.publication)
            else {
                ensure!(
                    !registry.contains_system_runtime(view.id, view.artifact),
                    "system capsule '{}' is already running from different package files",
                    view.id
                );
                return Ok(false);
            };
            self.attach_current_package(registry, &view, viewer, matched, activation)?;
            true
        } else {
            ensure!(
                activation.is_none(),
                "hosted installation is missing its durable package origin"
            );
            self.while_publishing_capsule(view.principal, view.uid, view.id, None, || {
                let attached = registry.register_unbound_system_view(
                    view.id,
                    view.artifact,
                    view.principal,
                )?;
                if attached {
                    if let Some(capsule) = registry.get_for(view.principal, view.id) {
                        capsule.resume_for(view.principal);
                    }
                } else {
                    ensure!(
                        !registry.contains_system_runtime(view.id, view.artifact),
                        "system capsule '{}' is already running from a durable package",
                        view.id
                    );
                }
                Ok(attached)
            })?
        };
        Ok(attached)
    }

    fn attach_current_package(
        &self,
        registry: &mut CapsuleRegistry,
        view: &ViewAttachment<'_>,
        viewer: &RuntimePackageOrigin,
        selected: SharedPackageMatch,
        activation: Option<&InstallRoute<'_>>,
    ) -> anyhow::Result<()> {
        let source = selected.origin().clone();
        let store = self
            .principal_store
            .as_ref()
            .context("durable capsule registry is unavailable")?;
        let target_guard = store.package_publication_authority(
            viewer.uid,
            view.id.as_str(),
            viewer.publication,
        )?;
        let source_guard = store.package_publication_authority(
            source.uid,
            view.id.as_str(),
            source.publication,
        )?;
        let attach = |uid| {
            let bound = self.principal_directory.with_bound_access(
                Some((&source.principal, source.uid)),
                (view.principal, uid),
                selected,
                |selected| {
                    let guarded = target_guard.while_both_current(&source_guard, || {
                        registry.register_package_view(selected, view.principal)?;
                        // This trusted host callback only resumes the admitted view's
                        // in-memory invocation and cancellation state.
                        if let Some(capsule) = registry.get_for(view.principal, view.id) {
                            capsule.resume_for(view.principal);
                        }
                        Ok(())
                    })?;
                    guarded.context(
                        "shared capsule source or viewer installation changed before attachment",
                    )?
                },
            );
            match bound {
                Ok(result) => result,
                Err(_) => {
                    anyhow::bail!("shared capsule source or viewer owner changed before attachment")
                },
            }
        };
        match activation {
            Some(activation) => activation.admit_shared_attach(viewer, view.id, attach),
            None => attach(viewer.uid),
        }
    }
}
