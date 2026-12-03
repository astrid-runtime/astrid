//! Bind a synchronous native launch effect to the current installed package.

use std::sync::Arc;

use astrid_core::PrincipalUid;

use crate::StateOwner;
use crate::principal_state::{NativePrincipalContentStore, RuntimePrincipalStore};
use crate::storage_model::ObjectId;

use super::{
    CapsulePackageSnapshot, CapsulePublicationIdentity, CapsuleRegistryError, ContentName,
    publication_names,
};

/// Owner and exact installed package entries required at native payload release.
#[derive(Clone)]
pub struct PackageLaunchAuthority(Arc<PackageBinding>);

struct PackageBinding {
    content: Arc<NativePrincipalContentStore>,
    owner: PrincipalUid,
    names: [ContentName; 4],
    entries: [Option<ObjectId>; 4],
}

impl RuntimePrincipalStore {
    /// Retain the expected fixed-file identities of a verified package publication.
    /// # Errors
    /// Rejects an invalid package name.
    pub fn package_launch_authority(
        &self,
        owner: PrincipalUid,
        id: &str,
        snapshot: &CapsulePackageSnapshot,
    ) -> Result<PackageLaunchAuthority, CapsuleRegistryError> {
        self.package_publication_authority(owner, id, snapshot.publication_identity())
    }

    /// Require this exact installation receipt for a later native effect.
    ///
    /// # Errors
    /// Rejects an invalid package name.
    pub fn package_publication_authority(
        &self,
        owner: PrincipalUid,
        id: &str,
        publication: CapsulePublicationIdentity,
    ) -> Result<PackageLaunchAuthority, CapsuleRegistryError> {
        Ok(PackageLaunchAuthority(Arc::new(PackageBinding {
            content: self.capsules().content,
            owner,
            names: publication_names(id)?,
            entries: publication.entries(),
        })))
    }
}

impl PackageLaunchAuthority {
    /// Return the immutable UID of the package owner.
    #[must_use]
    pub fn owner(&self) -> PrincipalUid {
        self.0.owner
    }

    /// Run a synchronous effect while the matched owner root is guarded.
    ///
    /// The callback must not call back into durable storage. Returns `None`
    /// when the package differs or the observed root changes before admission.
    /// # Errors
    /// Propagates failure to read or guard the current durable state.
    pub fn while_current<T>(
        &self,
        effect: impl FnOnce() -> T,
    ) -> Result<Option<T>, CapsuleRegistryError> {
        let binding = &self.0;
        binding
            .content
            .while_entries_current(
                &StateOwner::Principal(binding.owner),
                &binding.names,
                &binding.entries,
                effect,
            )
            .map_err(Into::into)
    }
}
