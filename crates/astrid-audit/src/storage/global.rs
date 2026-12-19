use serde::{Deserialize, Serialize};

/// Default global entry cap. Operators can replace the projection during
/// provisioning; the default keeps recovery and retention work bounded.
pub(crate) const DEFAULT_GLOBAL_MAX_ENTRIES: u64 = 1_000_000;
/// Default global canonical-byte cap (`1 GiB`).
pub(crate) const DEFAULT_GLOBAL_MAX_BYTES: u64 = 1024 * 1024 * 1024;

/// O(1) system-wide audit accounting and retention caps.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct GlobalMetadata {
    pub(crate) schema: u8,
    pub(crate) total_count: u64,
    pub(crate) total_bytes: u64,
    pub(crate) sealed_segments: u64,
    pub(crate) segments: u64,
    pub(crate) eligible_segments: u64,
    pub(crate) next_seal_ordinal: u64,
    pub(crate) cap_entries: u64,
    pub(crate) cap_bytes: u64,
    pub(crate) degraded: bool,
    pub(crate) last_error: Option<String>,
    /// Why appends are admitted over the cap: it was reached and every
    /// prune candidate would remove history that is not anchored. Absent
    /// when not held, so metadata without a hold re-encodes to the bytes it
    /// was stored with, which append-intent recovery compares exactly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) retention_hold: Option<String>,
}

impl Default for GlobalMetadata {
    fn default() -> Self {
        Self {
            schema: 1,
            total_count: 0,
            total_bytes: 0,
            sealed_segments: 0,
            segments: 0,
            eligible_segments: 0,
            next_seal_ordinal: 0,
            cap_entries: DEFAULT_GLOBAL_MAX_ENTRIES,
            cap_bytes: DEFAULT_GLOBAL_MAX_BYTES,
            degraded: false,
            last_error: None,
            retention_hold: None,
        }
    }
}

impl super::KvAuditStorage {
    pub(super) async fn load_global_metadata(
        &self,
    ) -> crate::error::AuditResult<(Option<Vec<u8>>, GlobalMetadata)> {
        let bytes = self
            .store
            .get(super::NS_GLOBAL_METADATA, "current")
            .await
            .map_err(|e| crate::error::AuditError::StorageError(e.to_string()))?;
        let metadata = bytes
            .as_deref()
            .map(serde_json::from_slice)
            .transpose()
            .map_err(|e| crate::error::AuditError::SerializationError(e.to_string()))?
            .unwrap_or_default();
        Ok((bytes, metadata))
    }

    pub(super) async fn persist_global_metadata(
        &self,
        expected: Option<&[u8]>,
        metadata: &GlobalMetadata,
    ) -> crate::error::AuditResult<bool> {
        let bytes = serde_json::to_vec(metadata)
            .map_err(|e| crate::error::AuditError::SerializationError(e.to_string()))?;
        self.store
            .compare_and_swap(super::NS_GLOBAL_METADATA, "current", expected, bytes)
            .await
            .map_err(|e| crate::error::AuditError::StorageError(e.to_string()))
    }
}
