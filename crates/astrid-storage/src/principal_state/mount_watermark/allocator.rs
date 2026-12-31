//! Native reservation binds the same store and namespace to every issued ID.

use std::path::{Path, PathBuf};

use astrid_core::dirs::AstridHome;
use astrid_core::platform_fs::{DirectoryIdentity, private_directory_identity};
use astrid_core::storage_provider::StorageMountId;

use super::{MountNamespaceRegistry, MountWatermark, RuntimePrincipalStore};
use crate::error::{StorageError, StorageResult};

/// Mount ID reservations under one admitted store and durable native registry.
pub struct NativeMountAllocator {
    store: RuntimePrincipalStore,
    registry_root: PathBuf,
    registry_identity: DirectoryIdentity,
    home: AstridHome,
    owner: DirectoryIdentity,
}

impl NativeMountAllocator {
    /// Bind the store to the directory that its caller admitted under boot custody.
    ///
    /// # Errors
    /// Returns an error if the registry or the admitted directory cannot be
    /// opened under the native private-path contract.
    pub async fn open(
        store: RuntimePrincipalStore,
        registry_root: &Path,
        home: &AstridHome,
    ) -> StorageResult<Self> {
        let registry = registry_root.to_owned();
        let admitted_home = home.clone();
        let admitted_store = store.clone();
        let (registry_identity, owner) = tokio::task::spawn_blocking(move || {
            admitted_store.require_volume_binding(&admitted_home)?;
            Ok::<_, StorageError>((
                MountNamespaceRegistry::open(&registry)
                    .map_err(storage_error)?
                    .identity(),
                private_directory_identity(admitted_home.root()).map_err(storage_error)?,
            ))
        })
        .await
        .map_err(storage_error)??;
        Ok(Self {
            store,
            registry_root: registry_root.to_owned(),
            registry_identity,
            home: home.clone(),
            owner,
        })
    }

    /// Enroll an uninitialized store using an unused namespace candidate.
    ///
    /// # Errors
    /// Returns an error if the candidate cannot be claimed, storage fails, or
    /// the owner changed. A claimed candidate remains reserved upon failure.
    pub async fn enroll(&self, candidate: u64) -> StorageResult<()> {
        if self.store.mount_watermark().await?.is_some() {
            return Err(StorageError::Internal(
                "mount namespace is already initialized".to_owned(),
            ));
        }
        let registry = self.registry_root.clone();
        let registry_identity = self.registry_identity;
        let home = self.home.clone();
        let store = self.store.clone();
        let owner = self.owner;
        tokio::task::spawn_blocking(move || {
            store.require_volume_binding(&home)?;
            require_owner(home.root(), owner).map_err(storage_error)?;
            let registry = MountNamespaceRegistry::open(&registry).map_err(storage_error)?;
            registry
                .require_identity(registry_identity)
                .map_err(storage_error)?;
            registry.claim(candidate, owner).map_err(storage_error)
        })
        .await
        .map_err(storage_error)??;
        if !self.store.initialize_mount_watermark(candidate).await? {
            return Err(StorageError::Internal(
                "mount namespace was initialized concurrently".to_owned(),
            ));
        }
        Ok(())
    }

    /// Return whether the store has a persisted namespace.
    ///
    /// # Errors
    /// Returns a store or record validation error.
    pub async fn is_enrolled(&self) -> StorageResult<bool> {
        Ok(self.store.mount_watermark().await?.is_some())
    }

    /// Reserve an ID after checking the exact native namespace and store binding.
    ///
    /// # Errors
    /// Returns an error for absent or mismatched namespace, changed store
    /// identity, exhausted sequence, or a failed storage operation.
    pub async fn reserve(&self) -> StorageResult<StorageMountId> {
        let observed = self.read_watermark().await?;
        self.reserve_at_or_above(observed, observed).await
    }

    /// Reserve using the watermark sampled when the same store was opened.
    ///
    /// # Errors
    /// Returns an error if the live observation is absent, below the supplied
    /// floor, or in a different namespace, or if store admission or CAS fails.
    pub async fn reserve_from_floor(&self, floor: MountWatermark) -> StorageResult<StorageMountId> {
        let observed = self.read_watermark().await?;
        self.reserve_at_or_above(floor, observed).await
    }

    async fn reserve_at_or_above(
        &self,
        mut floor: MountWatermark,
        mut observed: MountWatermark,
    ) -> StorageResult<StorageMountId> {
        loop {
            let Some((namespace, sequence)) = super::codec::advance_mount_floor(
                (floor.namespace(), floor.sequence()),
                (observed.namespace(), observed.sequence()),
            ) else {
                return Err(StorageError::Internal(
                    "mount watermark changed namespace or moved backwards".to_owned(),
                ));
            };
            let registry = self.registry_root.clone();
            let registry_identity = self.registry_identity;
            let home = self.home.clone();
            let store = self.store.clone();
            let owner = self.owner;
            tokio::task::spawn_blocking(move || {
                store.require_volume_binding(&home)?;
                require_owner(home.root(), owner).map_err(storage_error)?;
                let registry = MountNamespaceRegistry::open(&registry).map_err(storage_error)?;
                registry
                    .require_identity(registry_identity)
                    .map_err(storage_error)?;
                registry.verify(observed, owner).map_err(storage_error)
            })
            .await
            .map_err(storage_error)??;
            let committed = self.store.advance_mount_watermark(observed).await?;
            let committed = committed.map(|value| (value.namespace(), value.sequence()));
            match super::codec::confirm_mount_reservation((namespace, sequence), committed) {
                Ok((namespace, sequence)) => {
                    return Ok(encode_mount_id(MountWatermark {
                        namespace,
                        sequence,
                    }));
                },
                Err(Some((namespace, sequence))) => {
                    floor = MountWatermark {
                        namespace,
                        sequence,
                    }
                },
                Err(None) => {
                    return Err(StorageError::Internal(
                        "mount watermark committed an unexpected successor".to_owned(),
                    ));
                },
            }
            observed = self.read_watermark().await?;
        }
    }

    async fn read_watermark(&self) -> StorageResult<MountWatermark> {
        let (_, watermark) = self.store.read_rooted_mount_watermark().await?;
        watermark
            .ok_or_else(|| StorageError::Internal("mount namespace is not initialized".to_owned()))
    }
}

fn require_owner(path: &Path, expected: DirectoryIdentity) -> std::io::Result<()> {
    if private_directory_identity(path)? != expected {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "admitted mount store directory changed",
        ));
    }
    Ok(())
}

fn encode_mount_id(watermark: MountWatermark) -> StorageMountId {
    let wire = super::codec::mount_namespaced_uuid(watermark.sequence(), watermark.namespace());
    StorageMountId::from_uuid(uuid::Uuid::from_u128(wire))
}

fn storage_error(error: impl std::fmt::Display) -> StorageError {
    StorageError::Connection(format!("native mount namespace: {error}"))
}

#[cfg(test)]
mod tests;
