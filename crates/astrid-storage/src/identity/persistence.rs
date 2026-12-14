//! Storage-private identity envelope and atomic user-record helpers.

use crate::{KvBatchMutation, KvEntryKey, KvMutationBatch};
use astrid_core::identity::PrincipalIdentity;
use astrid_core::identity::types::AstridUserId;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{IdentityError, KvIdentityStore};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct PersistedUser {
    #[serde(flatten)]
    pub(super) user: AstridUserId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) principal_identity: Option<PrincipalIdentity>,
}

impl KvIdentityStore {
    pub(super) async fn persist_frontend_user(
        &self,
        user: &AstridUserId,
    ) -> Result<(), IdentityError> {
        let Some(name) = indexed_name(user) else {
            return self.persist_user_record(user, None).await;
        };
        let backend = self.kv.backend();
        if !backend.supports_atomic_batch() {
            self.persist_user_record(user, None).await?;
            return self.index_display_name(user).await;
        }

        // The index is last-writer-wins. Both rows commit in one transaction,
        // so cancellation cannot leave a newly created user without its index.
        let namespace = self.kv.namespace();
        let batch = super::create_commit::named_rows(
            user,
            name,
            |user| -> Result<KvBatchMutation, IdentityError> {
                let key =
                    KvEntryKey::new(namespace, Self::user_key(user.id)).map_err(storage_error)?;
                let row = PersistedUser {
                    user: user.clone(),
                    principal_identity: None,
                };
                let value = serde_json::to_vec(&row).map_err(storage_error)?;
                Ok(KvBatchMutation::Set { key, value })
            },
            |user, name| -> Result<KvBatchMutation, IdentityError> {
                let key =
                    KvEntryKey::new(namespace, Self::name_key(name)).map_err(storage_error)?;
                Ok(KvBatchMutation::Set {
                    key,
                    value: user.id.to_string().into_bytes(),
                })
            },
            |row, index| -> Result<KvMutationBatch, IdentityError> {
                KvMutationBatch::new(Vec::new(), vec![row, index]).map_err(storage_error)
            },
        )?;
        let applied = backend
            .apply_batch(&batch)
            .await
            .map(|outcome| outcome.applied)
            .map_err(storage_error);
        super::create_commit::acknowledge(applied, || {
            IdentityError::Storage(format!(
                "identity user batch was not committed for user {} in namespace {namespace}",
                user.id
            ))
        })
    }

    pub(super) async fn persist_user_record(
        &self,
        user: &AstridUserId,
        principal_identity: Option<PrincipalIdentity>,
    ) -> Result<(), IdentityError> {
        self.kv
            .set_json(
                &Self::user_key(user.id),
                &PersistedUser {
                    user: user.clone(),
                    principal_identity,
                },
            )
            .await
            .map_err(|error| IdentityError::Storage(error.to_string()))
    }

    pub(super) async fn load_user_record(
        &self,
        id: Uuid,
    ) -> Result<Option<PersistedUser>, IdentityError> {
        let record: Option<PersistedUser> = self
            .kv
            .get_json(&Self::user_key(id))
            .await
            .map_err(storage_error)?;
        record
            .map(|row| Self::bind_user_record(id, row))
            .transpose()
    }

    pub(super) fn bind_user_record(
        expected: Uuid,
        record: PersistedUser,
    ) -> Result<PersistedUser, IdentityError> {
        super::record_binding::bind_user_uuid(
            record,
            expected.into_bytes(),
            Self::user_address_mismatch(expected),
            |record| record.user.id.into_bytes(),
        )
    }

    pub(super) fn user_address_mismatch(expected: Uuid) -> IdentityError {
        IdentityError::Storage(format!("stored user does not match address {expected}"))
    }

    pub(super) async fn index_display_name(
        &self,
        user: &AstridUserId,
    ) -> Result<(), IdentityError> {
        if let Some(name) = indexed_name(user) {
            self.kv
                .set(&Self::name_key(name), user.id.to_string().into_bytes())
                .await
                .map_err(|error| IdentityError::Storage(error.to_string()))?;
        }
        Ok(())
    }
}

fn indexed_name(user: &AstridUserId) -> Option<&str> {
    user.display_name
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty())
}

pub(super) fn storage_error(error: impl std::fmt::Display) -> IdentityError {
    IdentityError::Storage(error.to_string())
}
