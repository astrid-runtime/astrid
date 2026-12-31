use super::{AuditEntry, AuditEntryId, AuditError, AuditResult, AuditStorage, KvAuditStorage};
use astrid_core::SessionId;

impl KvAuditStorage {
    /// Fetch an indexed record and verify its embedded session before returning it.
    pub(super) async fn session_entry(
        &self,
        session_id: &SessionId,
        id: &AuditEntryId,
    ) -> AuditResult<Option<AuditEntry>> {
        self.get(id)
            .await?
            .map(|row| {
                super::binding::Index::Session(session_id.0.as_u128())
                    .bind(row, super::helpers::entry_coordinates)
                    .map_err(|()| {
                        AuditError::StorageError(format!(
                            "audit entry {id} does not belong to indexed session {session_id}"
                        ))
                    })
            })
            .transpose()
    }

    pub(super) async fn load_session_entries_page(
        &self,
        session_id: &SessionId,
        after: Option<&str>,
        limit: usize,
    ) -> AuditResult<Vec<(String, AuditEntry)>> {
        let page = self
            .load_indexed_session_entries_page(session_id, after, limit)
            .await?;
        if !page.is_empty() {
            return Ok(page);
        }
        if limit == 0 || after.is_some_and(|cursor| !cursor.starts_with("legacy:")) {
            return Ok(Vec::new());
        }

        // Released pre-page stores kept one JSON index array. Resume by its
        // original index position, and count only rows returned to the caller.
        let ids = self.get_legacy_session_entry_ids(session_id).await?;
        let mut page = Vec::with_capacity(ids.len().min(limit));
        for (index, id) in ids.into_iter().enumerate() {
            let cursor = format!("legacy:{index:020}");
            if after.is_some_and(|previous| cursor.as_str() <= previous) {
                continue;
            }
            if let Some(entry) = self.session_entry(session_id, &id).await? {
                page.push((cursor, entry));
                if page.len() == limit {
                    break;
                }
            }
        }
        Ok(page)
    }

    pub(super) async fn load_indexed_session_entries_page(
        &self,
        session_id: &SessionId,
        after: Option<&str>,
        limit: usize,
    ) -> AuditResult<Vec<(String, AuditEntry)>> {
        let session_key = session_id.0.to_string();
        let keys = super::binding::read_session_index_page(
            &session_key,
            after,
            limit,
            |namespace, prefix, cursor, bound| async move {
                self.store
                    .list_keys_with_prefix_page(namespace, &prefix, cursor, bound)
                    .await
            },
        )
        .await
        .map_err(|error| AuditError::StorageError(error.to_string()))?;
        let mut page = super::binding::SessionPage::start(keys);
        loop {
            let selected = match page.next() {
                super::binding::SessionPageStep::Complete(rows) => return Ok(rows),
                super::binding::SessionPageStep::Key(selected) => selected,
            };
            let lookup = selected.lookup(|key| {
                let decoded = super::binding::decode_session_receipt(
                    key,
                    || AuditError::StorageError(format!("invalid audit session index key: {key}")),
                    |encoded_id| {
                        let text = std::str::from_utf8(encoded_id)
                            .map_err(|error| AuditError::StorageError(error.to_string()))?;
                        uuid::Uuid::parse_str(text)
                            .map(|id| *id.as_bytes())
                            .map_err(|error| AuditError::StorageError(error.to_string()))
                    },
                );
                async move {
                    let id = AuditEntryId(uuid::Uuid::from_bytes(decoded?));
                    self.session_entry(session_id, &id).await?.ok_or_else(|| {
                        AuditError::StorageError(format!("audit page points to missing entry {id}"))
                    })
                }
            });
            let entry = lookup.await?;
            page = selected.accept(entry);
        }
    }
}
