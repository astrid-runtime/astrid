//! Keep an invite's alias unavailable to installs until enrollment is committed.

use astrid_core::PrincipalId;
use astrid_storage::{
    KvBatchCondition, KvBatchMutation, KvEntryKey, KvMutationBatch, KvStore, StorageError,
    StorageResult,
};

use super::{DurableInviteStore, SYSTEM_KV_NAMESPACE};

pub(crate) struct PendingEnrollment {
    key: KvEntryKey,
    id: Vec<u8>,
}

impl PendingEnrollment {
    fn key(principal: &PrincipalId) -> StorageResult<KvEntryKey> {
        KvEntryKey::new(
            SYSTEM_KV_NAMESPACE,
            format!("pending-enrollment:{principal}"),
        )
    }

    pub(crate) async fn exists(
        backend: &dyn KvStore,
        principal: &PrincipalId,
    ) -> StorageResult<bool> {
        let key = Self::key(principal)?;
        Ok(backend.get(key.namespace(), key.key()).await?.is_some())
    }

    /// The caller must hold alias exclusion and confirm that it has no live UID.
    pub(crate) async fn clear_orphan(
        backend: &dyn KvStore,
        principal: &PrincipalId,
    ) -> StorageResult<()> {
        let key = Self::key(principal)?;
        let Some(id) = backend.get(key.namespace(), key.key()).await? else {
            return Ok(());
        };
        let (condition, mutation) = Self { key, id }.finish();
        let batch = KvMutationBatch::new(vec![condition], vec![mutation])?;
        if !backend.apply_batch(&batch).await?.applied {
            return Err(StorageError::InvalidKey(
                "invite enrollment reservation changed before cleanup".to_owned(),
            ));
        }
        Ok(())
    }

    pub(super) fn finish(&self) -> (KvBatchCondition, KvBatchMutation) {
        (
            KvBatchCondition::ValueEquals {
                key: self.key.clone(),
                expected: Some(self.id.clone()),
            },
            KvBatchMutation::Delete {
                key: self.key.clone(),
            },
        )
    }
}

impl DurableInviteStore {
    /// The caller must hold alias exclusion and confirm that it has no live UID.
    pub(crate) async fn mark_enrollment(
        &self,
        principal: &PrincipalId,
    ) -> StorageResult<PendingEnrollment> {
        let key = PendingEnrollment::key(principal)?;
        let id = uuid::Uuid::new_v4().as_bytes().to_vec();
        self.backend
            .set(key.namespace(), key.key(), id.clone())
            .await?;
        Ok(PendingEnrollment { key, id })
    }
}
