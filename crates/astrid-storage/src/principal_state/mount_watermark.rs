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

fn mount_watermark_text_location() -> (&'static str, &'static str) {
    let (namespace, key) = codec::mount_watermark_location();
    (
        std::str::from_utf8(namespace).expect("mount watermark namespace must be UTF-8"),
        std::str::from_utf8(key).expect("mount watermark key must be UTF-8"),
    )
}

type WatermarkPoint = (Option<crate::storage_model::RootState>, Option<Vec<u8>>);

/// Admit the decoded watermark only at the System root selected by recovery.
pub(crate) fn admit_startup_watermark(
    expected: Option<crate::storage_model::RootState>,
    point: StorageResult<WatermarkPoint>,
) -> StorageResult<(
    Option<crate::storage_model::RootState>,
    Option<MountWatermark>,
)> {
    codec::admit_startup_watermark(
        expected,
        point,
        StorageError::Internal("mount watermark row has no System root".to_owned()),
        StorageError::Internal("System root changed during startup watermark read".to_owned()),
        MountWatermark::decode_row,
    )
}

impl RuntimePrincipalStore {
    /// Read the host-only mount watermark, preserving absence as a separate state.
    ///
    /// # Errors
    /// Returns a store or record validation error.
    pub async fn mount_watermark(&self) -> StorageResult<Option<MountWatermark>> {
        let (namespace, key) = mount_watermark_text_location();
        let row = self.kv.get(namespace, key).await?;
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
        let engine = self.engine.clone();
        let expected = tokio::task::spawn_blocking(move || engine.root(&super::StateOwner::System))
            .await
            .map_err(|error| StorageError::Internal(format!("read startup System root: {error}")))?
            .map_err(|error| {
                StorageError::Internal(format!("recover startup System root: {error}"))
            })?;
        admit_startup_watermark(expected, self.read_mount_watermark_point().await)
    }

    /// Observe the live root and watermark together in kernel integration tests.
    ///
    /// # Errors
    /// Returns a store or record validation error.
    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub async fn live_mount_watermark_for_test(
        &self,
    ) -> StorageResult<(
        Option<crate::storage_model::RootState>,
        Option<MountWatermark>,
    )> {
        self.read_rooted_mount_watermark().await
    }

    /// Read the row from the same captured System header used to report its root.
    pub(super) async fn read_rooted_mount_watermark(
        &self,
    ) -> StorageResult<(
        Option<crate::storage_model::RootState>,
        Option<MountWatermark>,
    )> {
        codec::decode_rooted_observation(
            self.read_mount_watermark_point().await,
            StorageError::Internal("mount watermark row has no System root".to_owned()),
            MountWatermark::decode_row,
        )
    }

    async fn read_mount_watermark_point(&self) -> StorageResult<WatermarkPoint> {
        let (namespace, key) = mount_watermark_text_location();
        self.runtime_kv
            .read_owner_point(super::StateOwner::System, namespace, key)
            .await
    }

    /// Publish the initial namespace if the store has no mount watermark.
    ///
    /// # Errors
    /// Returns a store or namespace validation error.
    pub async fn initialize_mount_watermark(&self, namespace: u64) -> StorageResult<bool> {
        let initial = MountWatermark::initial(namespace)?;
        let (namespace, key) = mount_watermark_text_location();
        self.kv
            .compare_and_swap(namespace, key, None, initial.encode())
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
        let (commit, expected, replacement) =
            codec::MountWatermarkCommit::prepare(observed.namespace, observed.sequence)
                .ok_or_else(|| StorageError::Internal("mount sequence exhausted".to_owned()))?;
        let (namespace, key) = mount_watermark_text_location();
        let committed = self
            .kv
            .compare_and_swap(namespace, key, Some(&expected), replacement)
            .await?;
        Ok(commit
            .finish(committed)
            .map(|(namespace, sequence)| MountWatermark {
                namespace,
                sequence,
            }))
    }
}

#[cfg(test)]
mod tests;
