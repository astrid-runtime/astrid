//! Maintain pending HTTP request IDs alongside the signed append.
use astrid_capabilities::AuditEntryId;
use astrid_core::SessionId;
use std::collections::HashSet;

pub(super) use super::binding::NS_HTTP_PENDING;
use super::binding::{PendingMutation, PendingPage, PendingPageStep, pending_mutation};
use super::{AuditError, AuditResult, AuditStorage, KvAuditStorage};
use crate::entry::{AuditAction, AuditEntry};

/// A request enters the index. Only a response linked to its signed record
/// may clear it. Repeating either transition during append-intent replay is safe.
pub(super) enum PendingChange {
    Insert(AuditEntryId),
    Remove(AuditEntryId),
}

impl KvAuditStorage {
    pub(super) async fn http_pending_change(
        &self,
        entry: &AuditEntry,
        earlier_in_batch: Option<&AuditEntry>,
    ) -> AuditResult<Option<PendingChange>> {
        if entry.is_http_request_requiring_completion() {
            return Ok(Some(PendingChange::Insert(entry.id.clone())));
        }
        let AuditAction::HttpResponse {
            request_entry_id: Some(id),
            ..
        } = &entry.action
        else {
            return Ok(None);
        };
        let stored;
        let request = if let Some(request) = earlier_in_batch {
            Some(request)
        } else {
            stored = self.get(id).await?;
            stored.as_ref()
        };
        Ok(super::binding::pending_retirement(
            id.0.as_u128(),
            request,
            |request| request.id.0.as_u128(),
            |request| request.is_completed_by_http_response(entry),
        )
        .map(|target| PendingChange::Remove(AuditEntryId(uuid::Uuid::from_u128(target)))))
    }

    pub(super) async fn apply_http_pending_change(&self, entry: &AuditEntry) -> AuditResult<()> {
        let mutation = match self.http_pending_change(entry, None).await? {
            Some(PendingChange::Insert(id)) => pending_mutation(id.0.as_bytes(), true),
            Some(PendingChange::Remove(id)) => pending_mutation(id.0.as_bytes(), false),
            None => return Ok(()),
        };
        match mutation {
            PendingMutation::Set(key) => self
                .store
                .set(NS_HTTP_PENDING, pending_key_text(&key)?, vec![1])
                .await
                .map_err(storage_error),
            PendingMutation::Delete(key) => self
                .store
                .delete(NS_HTTP_PENDING, pending_key_text(&key)?)
                .await
                .map(|_| ())
                .map_err(storage_error),
        }
    }
}

pub(super) const NS_HTTP_PENDING_META: &str = "audit:http_pending_meta";
const VERSION_KEY: &str = "version";
const VERSION: u8 = b'1';

impl KvAuditStorage {
    /// Initialize the index for a pre-index audit store. Native boot holds the
    /// singleton; the append lock also serializes compatibility writers.
    pub(crate) async fn prepare_http_pending_index(&self) -> AuditResult<()> {
        let _guard = super::DURABLE_APPEND_LOCK.lock().await;
        let replayed = self.recover_append_intents().await;
        let version = super::binding::after_write(
            (NS_HTTP_PENDING_META, VERSION_KEY),
            replayed,
            |(namespace, key)| self.store.get(namespace, key),
        )?
        .await
        .map_err(storage_error)?;
        if super::binding::pending_index_ready(version, VERSION, || {
            AuditError::StorageError("unsupported HTTP audit index version".into())
        })? {
            return Ok(());
        }

        let rebuilt = self.rebuild_http_pending_index().await;
        super::binding::publish_pending_version(
            rebuilt,
            NS_HTTP_PENDING_META,
            VERSION_KEY,
            VERSION,
            |namespace, key, version| self.store.set(namespace, key, vec![version]),
        )?
        .await
        .map_err(storage_error)
    }

    async fn rebuild_http_pending_index(&self) -> AuditResult<()> {
        // Replaying the retained signed sequence from the beginning also
        // repairs any prefix applied by an interrupted initialization.
        let cleared = self
            .store
            .clear_namespace(NS_HTTP_PENDING)
            .await
            .map(|_| ())
            .map_err(storage_error);
        let sessions = super::binding::after_write((), cleared, |()| self.list_sessions())?.await?;
        for session in sessions {
            let legacy = self.rebuild_legacy_pending_rows(&session).await?;
            let mut page =
                super::binding::request_rebuild_page(&session, None, |session, cursor, limit| {
                    self.load_indexed_session_entries_page(session, cursor, limit)
                })
                .await?;
            loop {
                let mut rebuilding = super::binding::RebuildPage::start(page);
                let cursor = loop {
                    match rebuilding.next() {
                        super::binding::RebuildPageStep::Complete(cursor) => break cursor,
                        super::binding::RebuildPageStep::Apply(row) => {
                            let (applying, update) = row.apply(
                                |entry| legacy.contains(&entry.id),
                                |entry| async move {
                                    match entry {
                                        Some(entry) => self.apply_http_pending_change(&entry).await,
                                        None => Ok(()),
                                    }
                                },
                            );
                            rebuilding = applying.acknowledge(update.await)?;
                        },
                    }
                };
                let Some(next_page) = super::binding::continue_rebuild(
                    &session,
                    cursor.as_deref(),
                    |session, cursor| {
                        super::binding::request_rebuild_page(
                            session,
                            Some(cursor),
                            |session, cursor, limit| {
                                self.load_indexed_session_entries_page(session, cursor, limit)
                            },
                        )
                    },
                ) else {
                    break;
                };
                page = next_page.await?;
            }
        }
        Ok(())
    }

    // Older releases kept these rows in an ordered JSON index. A session
    // can receive sequence-indexed appends before the pending index exists.
    async fn rebuild_legacy_pending_rows(
        &self,
        session: &SessionId,
    ) -> AuditResult<HashSet<AuditEntryId>> {
        let mut replayed = HashSet::new();
        for id in self.get_legacy_session_entry_ids(session).await? {
            if !replayed.contains(&id) {
                let found = self.session_entry(session, &id).await;
                let update = super::binding::apply_legacy_pending_row(found, |entry| async move {
                    self.apply_http_pending_change(&entry).await
                })?;
                if let Some(update) = update {
                    super::binding::record_legacy_pending_update(&mut replayed, id, update.await)?;
                }
            }
        }
        Ok(replayed)
    }

    pub(crate) async fn http_pending_page(
        &self,
        after: Option<&AuditEntryId>,
        limit: usize,
    ) -> AuditResult<Vec<AuditEntry>> {
        let after = after.map(|id| id.0.to_string());
        let keys = self
            .store
            .list_keys_with_prefix_page(NS_HTTP_PENDING, "", after.as_deref(), limit)
            .await
            .map_err(storage_error)?;
        let mut page = PendingPage::start(keys);
        loop {
            let lookup = match page.next() {
                PendingPageStep::Complete(rows) => return Ok(rows),
                PendingPageStep::Lookup(lookup) => lookup,
            };
            let address = lookup.decode(|bytes| {
                let text = std::str::from_utf8(bytes).map_err(storage_error)?;
                uuid::Uuid::parse_str(text)
                    .map(|id| *id.as_bytes())
                    .map_err(storage_error)
            })?;
            let id = AuditEntryId(uuid::Uuid::from_bytes(address.lookup_id()));
            let entry = self
                .get(&id)
                .await?
                .ok_or_else(|| AuditError::EntryNotFound {
                    entry_id: id.to_string(),
                })?;
            page = address
                .accept(
                    entry,
                    |row| *row.id.0.as_bytes(),
                    AuditEntry::is_http_request_requiring_completion,
                )
                .ok_or_else(|| AuditError::IntegrityViolation {
                    entry_id: id.to_string(),
                    reason: "HTTP pending index references a different audit event".into(),
                })?;
        }
    }
}

pub(super) fn pending_key_text(key: &[u8; 36]) -> AuditResult<&str> {
    std::str::from_utf8(key).map_err(storage_error)
}

fn storage_error(error: impl std::fmt::Display) -> AuditError {
    AuditError::StorageError(error.to_string())
}
