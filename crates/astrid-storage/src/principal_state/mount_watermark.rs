//! Durable host-control record for native mount sequence reservations.

use super::RuntimePrincipalStore;
use crate::error::{StorageError, StorageResult};

mod codec;

#[cfg(any(unix, windows))]
mod allocator;
#[cfg(any(unix, windows))]
mod namespace;
#[cfg(any(unix, windows))]
pub use allocator::NativeMountAllocator;
#[cfg(any(unix, windows))]
pub use namespace::MountNamespaceRegistry;

const SCOPE: &str = "mount-watermark";
const KEY: &str = "sequence-v1";
const CONTROL_NAMESPACE: &str = "system:control:mount-watermark";
const NAMESPACE_LIMIT: u64 = 1 << 58;

/// An exact observation of one store namespace and its issued sequence watermark.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MountWatermark {
    namespace: u64,
    sequence: u64,
}

impl MountWatermark {
    /// Create the initial watermark after obtaining native namespace custody.
    ///
    /// # Errors
    /// Returns an error if the namespace cannot fit in a mount ID.
    pub fn initial(namespace: u64) -> StorageResult<Self> {
        if namespace >= NAMESPACE_LIMIT {
            return Err(StorageError::Internal(
                "mount namespace exceeds 58 bits".to_owned(),
            ));
        }
        Ok(Self {
            namespace,
            sequence: 0,
        })
    }

    /// Namespace assigned by the native owner.
    #[must_use]
    pub const fn namespace(self) -> u64 {
        self.namespace
    }

    /// Most recent reserved sequence in this observation.
    #[must_use]
    pub const fn sequence(self) -> u64 {
        self.sequence
    }

    fn encode(self) -> Vec<u8> {
        codec::encode_mount_watermark_bytes(self.namespace, self.sequence)
    }

    fn decode_row(row: Option<Vec<u8>>) -> StorageResult<Option<Self>> {
        let valid_length = row.as_ref().is_some_and(|bytes| bytes.len() == 16);
        let value = codec::decode_mount_watermark_observation(Ok(row), ()).map_err(|()| {
            let message = if valid_length {
                "mount namespace exceeds 58 bits"
            } else {
                "invalid mount watermark record"
            };
            StorageError::Internal(message.to_owned())
        })?;
        Ok(value.map(|(namespace, sequence)| Self {
            namespace,
            sequence,
        }))
    }
}

impl RuntimePrincipalStore {
    /// Read the host-only mount watermark, preserving absence as a separate state.
    ///
    /// # Errors
    /// Returns a store or record validation error.
    pub async fn mount_watermark(&self) -> StorageResult<Option<MountWatermark>> {
        let row = self.system_control_kv(SCOPE)?.get(KEY).await?;
        MountWatermark::decode_row(row)
    }

    /// Read the startup watermark and retain the System root that supplied it.
    ///
    /// # Errors
    /// Returns a store or record validation error.
    pub async fn startup_mount_watermark(
        &self,
    ) -> StorageResult<(
        Option<crate::storage_model::RootState>,
        Option<MountWatermark>,
    )> {
        let point = self
            .runtime_kv
            .read_owner_point(super::StateOwner::System, CONTROL_NAMESPACE, KEY)
            .await;
        codec::decode_rooted_observation(
            point,
            StorageError::Internal("mount watermark row has no System root".to_owned()),
            MountWatermark::decode_row,
        )
    }

    /// Publish the initial namespace if the store has no mount watermark.
    ///
    /// # Errors
    /// Returns a store or namespace validation error.
    pub async fn initialize_mount_watermark(&self, namespace: u64) -> StorageResult<bool> {
        let initial = MountWatermark::initial(namespace)?;
        self.system_control_kv(SCOPE)?
            .compare_and_swap(KEY, None, initial.encode())
            .await
    }

    /// Reserve the next sequence only if the full observed record still matches.
    ///
    /// # Errors
    /// Returns a store error or sequence exhaustion. If the outcome is uncertain,
    /// reload the observation before retrying.
    pub async fn advance_mount_watermark(
        &self,
        observed: MountWatermark,
    ) -> StorageResult<Option<MountWatermark>> {
        let (sequence, expected, replacement) =
            codec::mount_watermark_update(observed.namespace, observed.sequence)
                .ok_or_else(|| StorageError::Internal("mount sequence exhausted".to_owned()))?;
        let committed = self
            .system_control_kv(SCOPE)?
            .compare_and_swap(KEY, Some(&expected), replacement)
            .await?;
        Ok(
            codec::accept_mount_watermark(observed.namespace, sequence, committed).map(
                |(namespace, sequence)| MountWatermark {
                    namespace,
                    sequence,
                },
            ),
        )
    }
}

#[cfg(test)]
mod tests;
