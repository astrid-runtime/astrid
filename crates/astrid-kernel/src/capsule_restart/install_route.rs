//! Admission for preparation and publication of the exact committed install.

use anyhow::{Context, ensure};
use astrid_capsule_install::InstallAdmission;
use astrid_capsule_types::CapsuleId;
use astrid_core::{PrincipalId, PrincipalUid};
use astrid_storage::{CapsulePublicationIdentity, PackageLaunchAuthority};

use crate::{BoundMaterialization, Kernel, capsule_materialization::LoadSource};

pub(crate) struct InstallRoute<'a> {
    pub(super) principal: &'a PrincipalId,
    pub(super) uid: PrincipalUid,
    pub(super) id: &'a CapsuleId,
    publication: CapsulePublicationIdentity,
    package: PackageLaunchAuthority,
    admission: Option<&'a InstallAdmission>,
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
        })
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
