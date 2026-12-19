//! Admission for preparation and publication of the exact committed install.

use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context, ensure};
use astrid_capsule_install::InstallAdmission;
use astrid_capsule_types::CapsuleId;
use astrid_core::{PrincipalId, PrincipalUid};
use astrid_storage::{CapsulePublicationIdentity, PackageLaunchAuthority};

use crate::{
    BoundMaterialization, Kernel,
    capsule_materialization::LoadSource,
    kernel_router::{InstallEnvironmentJournal, route_release_allowed, with_route_release},
};

pub(crate) struct InstallRoute<'a> {
    pub(super) principal: &'a PrincipalId,
    pub(super) uid: PrincipalUid,
    pub(super) id: &'a CapsuleId,
    publication: CapsulePublicationIdentity,
    package: PackageLaunchAuthority,
    admission: Option<&'a InstallAdmission>,
    environment: Option<&'a tokio::sync::Mutex<InstallEnvironmentJournal>>,
    release_authorized: AtomicBool,
}

impl<'a> InstallRoute<'a> {
    pub(crate) fn new(
        kernel: &Kernel,
        principal: &'a PrincipalId,
        uid: PrincipalUid,
        id: &'a CapsuleId,
        publication: CapsulePublicationIdentity,
        admission: Option<&'a InstallAdmission>,
    ) -> anyhow::Result<Self> {
        let store = kernel
            .principal_store
            .as_ref()
            .context("durable capsule registry is unavailable")?;
        Ok(Self {
            principal,
            uid,
            id,
            publication,
            package: store.package_publication_authority(uid, id.as_str(), publication)?,
            admission,
            environment: None,
            release_authorized: AtomicBool::new(false),
        })
    }

    pub(crate) fn with_environment(
        mut self,
        environment: Option<&'a tokio::sync::Mutex<InstallEnvironmentJournal>>,
    ) -> Self {
        self.environment = environment;
        self
    }

    /// Called after candidate readiness, before taking registry or catalogue
    /// custody for the final route exchange. Publication still rechecks both.
    pub(crate) async fn authorize_environment_release(
        &self,
        kernel: &Kernel,
    ) -> anyhow::Result<()> {
        let Some(environment) = self.environment else {
            return Ok(());
        };
        let mut journal = environment.lock().await;
        if !self.release_authorized.load(Ordering::Acquire) {
            let _permit = self.permit()?;
            kernel
                .principal_directory
                .bound_uid(self.principal, Some(self.uid))?;
            self.package
                .while_current(|| ())?
                .context("installed capsule publication changed before the release decision")?;
            journal.authorize_release(kernel.kv.as_ref()).await?;
            self.release_authorized.store(true, Ordering::Release);
        }
        Ok(())
    }

    /// Close the live gate and reset its durable decision before awaiting
    /// rejected-candidate cleanup or retrying attachment.
    pub(crate) async fn withdraw_environment_release(
        activation: Option<&Self>,
        kernel: &Kernel,
    ) -> anyhow::Result<()> {
        if let Some(activation) = activation
            && let Some(environment) = activation.environment
        {
            let mut journal = environment.lock().await;
            activation
                .release_authorized
                .store(false, Ordering::Release);
            journal.withdraw_release(kernel.kv.as_ref()).await?;
        }
        Ok(())
    }

    pub(crate) fn after_withdrawal<T>(
        rejected: anyhow::Result<T>,
        withdrawal: anyhow::Result<()>,
    ) -> anyhow::Result<T> {
        match (rejected, withdrawal) {
            (Err(error), Err(withdrawal)) => Err(error.context(format!(
                "install environment withdrawal failed: {withdrawal:#}"
            ))),
            (result, Ok(())) => result,
            (Ok(_), Err(withdrawal)) => Err(withdrawal),
        }
    }

    pub(super) fn require_environment_release(&self) -> anyhow::Result<()> {
        ensure!(
            route_release_allowed(
                self.environment.is_some(),
                self.release_authorized.load(Ordering::Acquire)
            ),
            "installed capsule environment has no durable route release decision"
        );
        Ok(())
    }

    pub(crate) fn matches(
        &self,
        principal: &PrincipalId,
        uid: Option<PrincipalUid>,
        id: &CapsuleId,
    ) -> bool {
        self.principal == principal && Some(self.uid) == uid && self.id == id
    }

    pub(crate) fn permit(&self) -> anyhow::Result<Option<astrid_capsule_install::InstallPermit>> {
        self.admission
            .map(|admission| admission.permit(self.uid))
            .transpose()
    }

    pub(super) fn source(&self, kernel: &Kernel) -> anyhow::Result<LoadSource> {
        let _permit = self.permit()?;
        kernel
            .principal_directory
            .bound_uid(self.principal, Some(self.uid))?;
        let store = kernel
            .principal_store
            .as_ref()
            .context("durable capsule registry is unavailable")?;
        let verified = astrid_capsule_install::read_verified_durable_package(
            store,
            self.uid,
            self.id.as_str(),
        )?
        .context("installed capsule disappeared before activation")?;
        let snapshot = verified.snapshot();
        ensure!(
            self.publication.same(snapshot.publication_identity()),
            "installed capsule publication changed before activation"
        );
        let runtime_dir = kernel.published_cache_target(self.uid, verified.manifest(), snapshot)?;
        let manifest = kernel.ensure_published_materialization(
            &runtime_dir,
            self.uid,
            verified.manifest(),
            snapshot,
        )?;
        let bound = BoundMaterialization {
            uid: self.uid,
            snapshot: snapshot.clone(),
            runtime_dir: runtime_dir.clone(),
            manifest: manifest.clone(),
        };
        Ok(LoadSource {
            bound: Some(bound),
            runtime_dir,
            manifest,
        })
    }

    pub(crate) fn admit_shared_attach<T>(
        &self,
        viewer: &astrid_capsule::capsule::RuntimePackageOrigin,
        id: &CapsuleId,
        attach: impl FnOnce(PrincipalUid) -> anyhow::Result<T>,
    ) -> anyhow::Result<T> {
        self.require_environment_release()?;
        ensure!(
            self.matches(&viewer.principal, Some(viewer.uid), id)
                && self.publication.same(viewer.publication),
            "shared capsule view differs from the admitted installation"
        );
        match self.admission {
            Some(admission) => admission.run(self.uid, attach),
            None => attach(self.uid),
        }
    }

    /// The caller holds the live registry write guard. Hold the target
    /// binding before guarding its durable root. The callback only updates
    /// the registry and route gates and must not re-enter either authority.
    pub(crate) fn publish<T>(
        &self,
        kernel: &Kernel,
        effect: impl FnOnce() -> anyhow::Result<T>,
    ) -> anyhow::Result<T> {
        with_route_release(
            self.environment.is_some(),
            self.release_authorized.load(Ordering::Acquire),
            self,
            |route| route.with_current_package(kernel, effect),
            || {
                anyhow::anyhow!(
                    "installed capsule environment has no durable route release decision"
                )
            },
        )
    }

    /// Guard a synchronous pre-publication effect without releasing environment values.
    pub(super) fn with_current_package<T>(
        &self,
        kernel: &Kernel,
        effect: impl FnOnce() -> anyhow::Result<T>,
    ) -> anyhow::Result<T> {
        let publish = |uid| {
            kernel
                .principal_directory
                .with_bound_input(self.principal, uid, (), |()| {
                    self.package
                        .while_current(effect)?
                        .context("installed capsule publication changed before route publication")?
                })
                .map_err(|()| {
                    anyhow::anyhow!("installed capsule owner changed before route publication")
                })?
        };
        match self.admission {
            Some(admission) => admission.run(self.uid, publish),
            None => publish(self.uid),
        }
    }
}
