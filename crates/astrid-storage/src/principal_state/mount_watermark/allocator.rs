//! Native reservation binds the same store and namespace to every issued ID.

use std::path::{Path, PathBuf};

use astrid_core::platform_fs::{DirectoryIdentity, private_directory_identity};
use astrid_core::storage_provider::StorageMountId;

use super::{MountNamespaceRegistry, MountWatermark, RuntimePrincipalStore};
use crate::error::{StorageError, StorageResult};

/// Mount ID reservations under one admitted store and durable native registry.
pub struct NativeMountAllocator {
    store: RuntimePrincipalStore,
    registry_root: PathBuf,
    registry_identity: DirectoryIdentity,
    owner_path: PathBuf,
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
        owner_path: &Path,
    ) -> StorageResult<Self> {
        let registry = registry_root.to_owned();
        let path = owner_path.to_owned();
        let (registry_identity, owner) = tokio::task::spawn_blocking(move || {
            Ok::<_, std::io::Error>((
                MountNamespaceRegistry::open(&registry)?.identity(),
                private_directory_identity(&path)?,
            ))
        })
        .await
        .map_err(storage_error)?
        .map_err(storage_error)?;
        Ok(Self {
            store,
            registry_root: registry_root.to_owned(),
            registry_identity,
            owner_path: owner_path.to_owned(),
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
        let path = self.owner_path.clone();
        let owner = self.owner;
        tokio::task::spawn_blocking(move || {
            require_owner(&path, owner)?;
            let registry = MountNamespaceRegistry::open(&registry)?;
            registry.require_identity(registry_identity)?;
            registry.claim(candidate, owner)
        })
        .await
        .map_err(storage_error)?
        .map_err(storage_error)?;
        if !self.store.initialize_mount_watermark(candidate).await? {
            return Err(StorageError::Internal(
                "mount namespace was initialized concurrently".to_owned(),
            ));
        }
        Ok(())
    }

    /// Reserve an ID after checking the exact native namespace and store binding.
    ///
    /// # Errors
    /// Returns an error for absent or mismatched namespace, changed store
    /// identity, exhausted sequence, or a failed storage operation.
    pub async fn reserve(&self) -> StorageResult<StorageMountId> {
        loop {
            let observed = self.store.mount_watermark().await?.ok_or_else(|| {
                StorageError::Internal("mount namespace is not initialized".to_owned())
            })?;
            let registry = self.registry_root.clone();
            let registry_identity = self.registry_identity;
            let path = self.owner_path.clone();
            let owner = self.owner;
            tokio::task::spawn_blocking(move || {
                require_owner(&path, owner)?;
                let registry = MountNamespaceRegistry::open(&registry)?;
                registry.require_identity(registry_identity)?;
                registry.verify(observed, owner)
            })
            .await
            .map_err(storage_error)?
            .map_err(storage_error)?;
            if let Some(next) = self.store.advance_mount_watermark(observed).await? {
                return Ok(encode_mount_id(next));
            }
        }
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
    let namespace = u128::from(watermark.namespace());
    let sequence = u128::from(watermark.sequence());
    let wire = (8 << 76)
        | (2 << 62)
        | ((sequence >> 62) << 64)
        | (sequence & 0x3fff_ffff_ffff_ffff)
        | ((namespace & 0x3ff) << 66)
        | ((namespace >> 10) << 80);
    StorageMountId::from_uuid(uuid::Uuid::from_u128(wire))
}

fn storage_error(error: impl std::fmt::Display) -> StorageError {
    StorageError::Connection(format!("native mount namespace: {error}"))
}

#[cfg(test)]
mod tests;
