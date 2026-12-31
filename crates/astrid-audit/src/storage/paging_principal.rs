use super::{
    AuditEntry, AuditEntryId, AuditError, AuditResult, KvAuditStorage, NS_SESSION_ENTRIES,
};
use astrid_core::{PrincipalId, SessionId};

impl KvAuditStorage {
    pub(super) async fn load_principal_entries_page(
        &self,
        session_id: &SessionId,
        principal: Option<&PrincipalId>,
        after: Option<&str>,
        limit: usize,
    ) -> AuditResult<Vec<(String, AuditEntry)>> {
        let session_key = session_id.0.to_string();
        let prefix = format!("{session_key}:");
        let mut cursor = after.map(ToOwned::to_owned);
        let mut result = Vec::with_capacity(limit.min(256));
        while result.len() < limit {
            let page_limit = limit.saturating_sub(result.len()).clamp(1, 256);
            let keys = self
                .store
                .list_keys_with_prefix_page(
                    NS_SESSION_ENTRIES,
                    &prefix,
                    cursor.as_deref(),
                    page_limit,
                )
                .await
                .map_err(|error| AuditError::StorageError(error.to_string()))?;
            let Some(last) = keys.last().cloned() else {
                break;
            };
            for key in &keys {
                let (_, encoded_id) = key.rsplit_once(':').ok_or_else(|| {
                    AuditError::StorageError(format!("invalid audit session index key: {key}"))
                })?;
                let id = AuditEntryId(
                    uuid::Uuid::parse_str(encoded_id)
                        .map_err(|error| AuditError::StorageError(error.to_string()))?,
                );
                let entry = self.session_entry(session_id, &id).await?.ok_or_else(|| {
                    AuditError::StorageError(format!("audit page points to missing entry {id}"))
                })?;
                if let Some(entry) = super::binding::bind_selected_row(entry, |row| {
                    super::binding::same_principal(
                        row.principal.as_ref().map(PrincipalId::as_str),
                        principal.map(PrincipalId::as_str),
                    )
                }) {
                    result.push((key.clone(), entry));
                    if result.len() == limit {
                        break;
                    }
                }
            }
            cursor = Some(last);
            if keys.len() < page_limit {
                break;
            }
        }
        Ok(result)
    }

    /// The entry whose session-index key is `key`, or `None` when no such
    /// key is stored: it was never written, or a prune removed it.
    pub(crate) async fn indexed_entry(&self, key: &str) -> AuditResult<Option<AuditEntry>> {
        let Some(id) = key
            .rsplit_once(':')
            .and_then(|(_, id)| uuid::Uuid::parse_str(id).ok())
        else {
            return Ok(None);
        };
        if !self
            .store
            .exists(NS_SESSION_ENTRIES, key)
            .await
            .map_err(|error| AuditError::StorageError(error.to_string()))?
        {
            return Ok(None);
        }
        let session = key
            .split_once(':')
            .and_then(|(prefix, _)| uuid::Uuid::parse_str(prefix).ok())
            .ok_or_else(|| {
                AuditError::StorageError("invalid stored audit session index key".into())
            })?;
        self.session_entry(&SessionId::from_uuid(session), &AuditEntryId(id))
            .await
    }
}
