//! Durable host-control record for native mount sequence reservations.

use super::RuntimePrincipalStore;
use crate::error::{StorageError, StorageResult};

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
        [self.namespace.to_be_bytes(), self.sequence.to_be_bytes()].concat()
    }

    fn decode(bytes: &[u8]) -> StorageResult<Self> {
        let malformed = || StorageError::Internal("invalid mount watermark record".to_owned());
        let (namespace, sequence) = <&[u8; 16]>::try_from(bytes)
            .map_err(|_| malformed())?
            .split_at(8);
        let namespace = namespace.try_into().map_err(|_| malformed())?;
        let sequence = sequence.try_into().map_err(|_| malformed())?;
        let mut watermark = Self::initial(u64::from_be_bytes(namespace))?;
        watermark.sequence = u64::from_be_bytes(sequence);
        Ok(watermark)
    }
}

impl RuntimePrincipalStore {
    /// Read the host-only mount watermark, preserving absence as a separate state.
    ///
    /// # Errors
    /// Returns a store or record validation error.
    pub async fn mount_watermark(&self) -> StorageResult<Option<MountWatermark>> {
        self.system_control_kv(SCOPE)?
            .get(KEY)
            .await?
            .as_deref()
            .map(MountWatermark::decode)
            .transpose()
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
        let sequence = observed
            .sequence
            .checked_add(1)
            .ok_or_else(|| StorageError::Internal("mount sequence exhausted".to_owned()))?;
        let next = MountWatermark {
            sequence,
            ..observed
        };
        let expected = observed.encode();
        let committed = self
            .system_control_kv(SCOPE)?
            .compare_and_swap(KEY, Some(&expected), next.encode())
            .await?;
        Ok(committed.then_some(next))
    }
}

#[cfg(test)]
mod tests;
