use super::key_types::{
    ChainKey, SegmentIndexKey, SessionIndexKey, SessionKey, SessionSequence, SessionSequenceBytes,
};
use super::{
    AuditStorage, ChainMetadata, DEFAULT_SEGMENT_MAX_BYTES, DEFAULT_SEGMENT_MAX_ENTRIES,
    DURABLE_APPEND_LOCK, GlobalMetadata, KvAuditStorage, NS_APPEND_INTENTS, NS_CHAIN_HEADS,
    NS_CHAIN_METADATA, NS_COMMITTED_ENTRIES, NS_ENTRIES, NS_GLOBAL_METADATA, NS_SEGMENT_INDEX,
    NS_SESSION_ENTRIES, NS_SESSION_SEQUENCE, chain_head_key,
};
use crate::entry::AuditEntry;
use crate::error::{AuditError, AuditResult};
use astrid_capabilities::AuditEntryId;

struct Preparation {
    head_key: ChainKey,
    expected_head_bytes: Option<Vec<u8>>,
    metadata_bytes: Option<Vec<u8>>,
    prior: ChainMetadata,
}

struct GlobalState {
    expected_bytes: Option<Vec<u8>>,
    metadata: GlobalMetadata,
}

struct ChainTransition {
    prior_count_zero: bool,
    prior_sealed: bool,
    next: ChainMetadata,
}

#[derive(serde::Deserialize, serde::Serialize)]
struct AppendIntent {
    entry: AuditEntry,
    head_key: ChainKey,
    session_sequence_key: SessionKey,
    expected_session_sequence: Option<SessionSequenceBytes>,
    next_session_sequence: SessionSequenceBytes,
    session_index_key: SessionIndexKey,
    expected_head: Option<Vec<u8>>,
    expected_metadata: Option<Vec<u8>>,
    next_metadata: ChainMetadata,
    expected_global: Option<Vec<u8>>,
    next_global: GlobalMetadata,
    segment_key: Option<SegmentIndexKey>,
}

struct SessionSequenceWrite {
    sequence_key: SessionKey,
    expected: Option<SessionSequenceBytes>,
    next_sequence: SessionSequenceBytes,
    index_key: SessionIndexKey,
}

const APPEND_INTENT_KEY: &str = "current";

impl KvAuditStorage {
    pub(super) async fn append_if_head_durable(
        &self,
        entry: &AuditEntry,
        expected: Option<&AuditEntryId>,
    ) -> AuditResult<bool> {
        let guard = DURABLE_APPEND_LOCK.lock().await;
        self.recover_append_intents().await?;
        let result = self
            .append_if_head_durable_locked(&guard, entry, expected)
            .await;
        drop(guard);
        result
    }

    pub(super) async fn append_if_head_durable_locked(
        &self,
        _guard: &tokio::sync::MutexGuard<'_, ()>,
        entry: &AuditEntry,
        expected: Option<&AuditEntryId>,
    ) -> AuditResult<bool> {
        self.check_registry_state([entry]).await?;
        let Some(prepared) = self.prepare_append(entry, expected).await? else {
            return Ok(false);
        };
        let entry_bytes = serialized_len(entry)?;
        let mut global = self.admit_append(entry_bytes).await?;
        let transition = advance_chain(entry, &prepared.prior, entry_bytes, &mut global.metadata);
        account_global_append(&mut global.metadata, &transition, entry_bytes);
        let segment_key =
            sealed_segment_key(&prepared.head_key, &transition.next, &global.metadata)?;
        let sequence = self
            .prepare_session_sequence(&entry.session_id, &entry.id)
            .await?;
        let intent_written = self
            .install_append_intent(
                entry,
                &prepared,
                &transition.next,
                &global,
                segment_key.as_ref(),
                &sequence,
            )
            .await;

        let preparation = &prepared;
        let marked = super::binding::after_commit(intent_written, |intent| async move {
            self.commit_entry_and_head(preparation, &intent).await
        })?
        .await;
        let metadata_written = super::binding::after_write(
            (entry, preparation, &transition.next),
            marked,
            |(entry, prepared, next)| self.persist_chain_transition(entry, prepared, next),
        )?
        .await;
        let segment_written = super::binding::after_write(
            (segment_key.as_ref(), &transition.next),
            metadata_written,
            |(segment, next)| self.persist_sealed_segment(segment, next),
        )?
        .await;
        let global_written = super::binding::after_write(&global, segment_written, |global| {
            self.persist_append_global(global)
        })?
        .await;
        let pending_written = super::binding::after_write(entry, global_written, |entry| {
            self.apply_http_pending_change(entry)
        })?
        .await;
        super::binding::after_write((), pending_written, |()| self.remove_append_intent())?.await?;
        Ok(true)
    }

    pub(super) async fn recover_append_intents(&self) -> AuditResult<()> {
        let read = super::binding::intent_address(
            NS_APPEND_INTENTS,
            APPEND_INTENT_KEY,
            |namespace, key| self.store.get(namespace, key),
        )
        .await;
        let Some(recovered) = super::binding::decode_for_replay(
            read,
            |error| AuditError::StorageError(error.to_string()),
            |bytes| {
                serde_json::from_slice::<AppendIntent>(bytes)
                    .map_err(|error| AuditError::SerializationError(error.to_string()))
            },
        )?
        else {
            return Ok(());
        };
        let projection = recovered
            .start(
                |intent| (intent.entry.id.0, intent.entry.content_hash()),
                |intent| {
                    intent
                        .next_metadata
                        .head
                        .as_ref()
                        .map(|id| (id.0, intent.next_metadata.head_hash))
                },
                |row, recorded| row == recorded,
                |intent, (head, _)| async move {
                    let entry_key = self.commit_entry_projection(intent).await?;
                    Ok::<_, AuditError>((head, entry_key))
                },
            )
            .ok_or_else(|| {
                AuditError::StorageError(
                    "audit append intent head does not match its entry".to_owned(),
                )
            })?;
        let (head, entry_key) = projection.await?;
        let intent = recovered.intent();

        let marked = self
            .store
            .set(NS_COMMITTED_ENTRIES, &entry_key, vec![1])
            .await
            .map_err(|error| AuditError::StorageError(error.to_string()));
        let published = super::binding::after_write(head, marked, |head| async move {
            let next_head = head.to_string().into_bytes();
            self.recover_cas(
                NS_CHAIN_HEADS,
                intent.head_key.as_str(),
                intent.expected_head.as_deref(),
                &next_head,
            )
            .await
        })?
        .await;
        let metadata_written =
            super::binding::after_write(intent, published, |intent| async move {
                let next_metadata = serde_json::to_vec(&intent.next_metadata)
                    .map_err(|error| AuditError::SerializationError(error.to_string()))?;
                self.recover_cas(
                    NS_CHAIN_METADATA,
                    intent.head_key.as_str(),
                    intent.expected_metadata.as_deref(),
                    &next_metadata,
                )
                .await
            })?
            .await;
        let segment_written = super::binding::after_write(intent, metadata_written, |intent| {
            self.persist_sealed_segment(intent.segment_key.as_ref(), &intent.next_metadata)
        })?
        .await;
        let global_written =
            super::binding::after_write(intent, segment_written, |intent| async move {
                let next_global = serde_json::to_vec(&intent.next_global)
                    .map_err(|error| AuditError::SerializationError(error.to_string()))?;
                self.recover_cas(
                    NS_GLOBAL_METADATA,
                    "current",
                    intent.expected_global.as_deref(),
                    &next_global,
                )
                .await
            })?
            .await;
        let pending_written =
            super::binding::after_write(&intent.entry, global_written, |entry| {
                self.apply_http_pending_change(entry)
            })?
            .await;
        super::binding::after_write((), pending_written, |()| self.remove_append_intent())?.await?;
        Ok(())
    }

    async fn recover_cas(
        &self,
        namespace: &str,
        key: &str,
        expected: Option<&[u8]>,
        next: &[u8],
    ) -> AuditResult<()> {
        let installed = self
            .install_projection(namespace, key, expected, next)
            .await;
        super::replay::require_projection(installed, || {
            AuditError::StorageError(
                "durable audit append intent conflicts with canonical state".to_owned(),
            )
        })
    }

    async fn install_projection(
        &self,
        namespace: &str,
        key: &str,
        expected: Option<&[u8]>,
        next: &[u8],
    ) -> AuditResult<bool> {
        let projection = super::replay::Projection {
            namespace,
            key,
            expected,
            next,
        };
        let swapped = projection
            .install(|ns, key, old, new| self.store.compare_and_swap(ns, key, old, new.to_vec()))
            .await
            .map_err(|error| AuditError::StorageError(error.to_string()))?;
        let Some(read) = projection.read_after_conflict(swapped, |ns, key| self.store.get(ns, key))
        else {
            return Ok(true);
        };
        let current = read
            .await
            .map_err(|error| AuditError::StorageError(error.to_string()))?;
        Ok(projection.confirms(current.as_deref()))
    }

    async fn install_append_intent(
        &self,
        entry: &AuditEntry,
        prepared: &Preparation,
        next_metadata: &ChainMetadata,
        global: &GlobalState,
        segment_key: Option<&SegmentIndexKey>,
        sequence: &SessionSequenceWrite,
    ) -> AuditResult<AppendIntent> {
        let intent = AppendIntent {
            entry: entry.clone(),
            head_key: prepared.head_key.clone(),
            session_sequence_key: sequence.sequence_key.clone(),
            expected_session_sequence: sequence.expected,
            next_session_sequence: sequence.next_sequence,
            session_index_key: sequence.index_key.clone(),
            expected_head: prepared.expected_head_bytes.clone(),
            expected_metadata: prepared.metadata_bytes.clone(),
            next_metadata: next_metadata.clone(),
            expected_global: global.expected_bytes.clone(),
            next_global: global.metadata.clone(),
            segment_key: segment_key.cloned(),
        };
        super::binding::write_intent(
            NS_APPEND_INTENTS,
            APPEND_INTENT_KEY,
            &intent,
            |intent| {
                serde_json::to_vec(intent)
                    .map_err(|error| AuditError::SerializationError(error.to_string()))
            },
            |namespace, key, bytes| self.store.set(namespace, key, bytes),
        )?
        .await
        .map_err(|error| AuditError::StorageError(error.to_string()))?;
        Ok(intent)
    }

    async fn prepare_session_sequence(
        &self,
        session_id: &astrid_core::SessionId,
        id: &AuditEntryId,
    ) -> AuditResult<SessionSequenceWrite> {
        let sequence_key = SessionKey::new(session_id.0.to_string())
            .map_err(|error| AuditError::StorageError(error.to_owned()))?;
        let expected = self
            .store
            .get(NS_SESSION_SEQUENCE, sequence_key.as_str())
            .await
            .map_err(|error| AuditError::StorageError(error.to_string()))?;
        let current = expected
            .as_deref()
            .map(super::parse_sequence)
            .transpose()?
            .unwrap_or(SessionSequence::ZERO);
        let next = current
            .checked_next()
            .map_err(|error| AuditError::StorageError(error.to_owned()))?;
        let index_key = SessionIndexKey::new(format!(
            "{}:{:020}:{}",
            sequence_key.as_str(),
            next.value(),
            id.0
        ))
        .map_err(|error| AuditError::StorageError(error.to_owned()))?;
        Ok(SessionSequenceWrite {
            sequence_key,
            expected: expected
                .as_deref()
                .map(SessionSequenceBytes::from_bytes)
                .transpose()
                .map_err(|error| AuditError::StorageError(error.to_owned()))?,
            next_sequence: SessionSequenceBytes::from_sequence(next),
            index_key,
        })
    }

    async fn remove_append_intent(&self) -> AuditResult<()> {
        super::binding::intent_address(NS_APPEND_INTENTS, APPEND_INTENT_KEY, |namespace, key| {
            self.store.delete(namespace, key)
        })
        .await
        .map_err(|error| AuditError::StorageError(error.to_string()))
        .map(|_| ())
    }

    async fn prepare_append(
        &self,
        entry: &AuditEntry,
        expected: Option<&AuditEntryId>,
    ) -> AuditResult<Option<Preparation>> {
        let current = self
            .get_chain_head(&entry.session_id, entry.principal.as_ref())
            .await?;
        if current.as_ref() != expected {
            return Ok(None);
        }
        let head_key = ChainKey::new(chain_head_key(&entry.session_id, entry.principal.as_ref()))
            .map_err(|error| AuditError::StorageError(error.to_owned()))?;
        let stored_head = self
            .store
            .get(NS_CHAIN_HEADS, head_key.as_str())
            .await
            .map_err(|error| AuditError::StorageError(error.to_string()))?;
        let (metadata_bytes, metadata) = self
            .load_chain_metadata(&entry.session_id, entry.principal.as_ref())
            .await?;
        if metadata
            .as_ref()
            .and_then(|value| value.head.as_ref())
            .is_some_and(|head| Some(head) != expected)
        {
            return Ok(None);
        }
        let expected_head_bytes = expected.map(|id| id.0.to_string().into_bytes());
        if !self
            .reconcile_stored_head(
                &head_key,
                stored_head.as_deref(),
                expected_head_bytes.as_deref(),
            )
            .await?
        {
            return Ok(None);
        }
        Ok(Some(Preparation {
            head_key,
            expected_head_bytes,
            metadata_bytes,
            prior: metadata.unwrap_or_default(),
        }))
    }

    async fn reconcile_stored_head(
        &self,
        head_key: &ChainKey,
        stored: Option<&[u8]>,
        expected: Option<&[u8]>,
    ) -> AuditResult<bool> {
        if stored == expected {
            return Ok(true);
        }
        let Some(expected) = expected else {
            return Ok(false);
        };
        self.store
            .compare_and_swap(NS_CHAIN_HEADS, head_key.as_str(), stored, expected.to_vec())
            .await
            .map_err(|error| AuditError::StorageError(error.to_string()))
    }

    async fn admit_append(&self, entry_bytes: u64) -> AuditResult<GlobalState> {
        let (expected_bytes, mut metadata) = self.load_global_metadata().await?;
        if metadata.total_count >= metadata.cap_entries
            || metadata.total_bytes.saturating_add(entry_bytes) > metadata.cap_bytes
        {
            metadata.degraded = true;
            if let Some(hold) = &metadata.retention_hold {
                // Keep unanchored history over the cap rather than drop it.
                metadata.last_error = Some(hold.clone());
                return Ok(GlobalState {
                    expected_bytes,
                    metadata,
                });
            }
            metadata.last_error =
                Some("system audit retention cap reached; prune sealed segments".to_owned());
            let _ = self
                .persist_global_metadata(expected_bytes.as_deref(), &metadata)
                .await?;
            return Err(AuditError::RetentionCapReached);
        }
        Ok(GlobalState {
            expected_bytes,
            metadata,
        })
    }

    async fn commit_entry_and_head(
        &self,
        prepared: &Preparation,
        intent: &AppendIntent,
    ) -> AuditResult<()> {
        let projected = self.commit_entry_projection(intent).await;
        let (entry_key, committed) =
            super::binding::after_commit(projected, |entry_key| async move {
                let committed = self
                    .store
                    .compare_and_swap(
                        NS_CHAIN_HEADS,
                        prepared.head_key.as_str(),
                        prepared.expected_head_bytes.as_deref(),
                        entry_key.as_bytes().to_vec(),
                    )
                    .await
                    .map_err(|error| AuditError::StorageError(error.to_string()));
                (entry_key, committed)
            })?
            .await;
        super::binding::after_head_swap(
            entry_key,
            committed,
            || AuditError::StorageError("audit chain head CAS lost after entry commit".to_owned()),
            |entry_key| async move {
                self.store
                    .set(NS_COMMITTED_ENTRIES, &entry_key, vec![1])
                    .await
                    .map_err(|error| AuditError::StorageError(error.to_string()))
            },
        )?
        .await
    }

    async fn commit_entry_projection(&self, intent: &AppendIntent) -> AuditResult<String> {
        let (entry_key, entry_data) = super::binding::encode_row(
            &intent.entry,
            |row| row.id.0.to_string(),
            serde_json::to_vec,
        )
        .map_err(|error| AuditError::SerializationError(error.to_string()))?;
        self.store
            .set(NS_ENTRIES, &entry_key, entry_data)
            .await
            .map_err(|error| AuditError::StorageError(error.to_string()))?;

        if self
            .install_projection(
                NS_SESSION_SEQUENCE,
                intent.session_sequence_key.as_str(),
                intent
                    .expected_session_sequence
                    .as_ref()
                    .map(SessionSequenceBytes::as_bytes),
                intent.next_session_sequence.as_bytes(),
            )
            .await?
        {
            self.write_session_index(intent).await?;
            return Ok(entry_key);
        }
        Err(AuditError::StorageError(
            "audit append intent conflicts with session sequence".to_owned(),
        ))
    }

    async fn write_session_index(&self, intent: &AppendIntent) -> AuditResult<()> {
        self.store
            .set(
                NS_SESSION_ENTRIES,
                intent.session_index_key.as_str(),
                vec![1],
            )
            .await
            .map_err(|error| AuditError::StorageError(error.to_string()))
    }

    async fn persist_chain_transition(
        &self,
        entry: &AuditEntry,
        prepared: &Preparation,
        next: &ChainMetadata,
    ) -> AuditResult<()> {
        if self
            .persist_chain_metadata(
                &entry.session_id,
                entry.principal.as_ref(),
                prepared.metadata_bytes.as_deref(),
                next,
            )
            .await?
        {
            return Ok(());
        }
        Err(AuditError::StorageError(
            "audit chain metadata CAS lost after head commit".to_owned(),
        ))
    }

    async fn persist_sealed_segment(
        &self,
        segment_key: Option<&SegmentIndexKey>,
        next: &ChainMetadata,
    ) -> AuditResult<()> {
        let Some(segment_key) = segment_key else {
            return Ok(());
        };
        let segment_bytes = serde_json::to_vec(next)
            .map_err(|error| AuditError::SerializationError(error.to_string()))?;
        self.store
            .set(NS_SEGMENT_INDEX, segment_key.as_str(), segment_bytes)
            .await
            .map_err(|error| AuditError::StorageError(error.to_string()))
    }

    async fn persist_append_global(&self, global: &GlobalState) -> AuditResult<()> {
        if self
            .persist_global_metadata(global.expected_bytes.as_deref(), &global.metadata)
            .await?
        {
            return Ok(());
        }
        Err(AuditError::StorageError(
            "audit global metadata CAS lost after append".to_owned(),
        ))
    }
}

fn serialized_len(entry: &AuditEntry) -> AuditResult<u64> {
    let bytes = serde_json::to_vec(entry)
        .map_err(|error| AuditError::SerializationError(error.to_string()))?;
    Ok(u64::try_from(bytes.len()).unwrap_or(u64::MAX))
}

fn advance_chain(
    entry: &AuditEntry,
    prior: &ChainMetadata,
    entry_bytes: u64,
    global: &mut GlobalMetadata,
) -> ChainTransition {
    let prior_segment_count = if prior.segment_count == 0 && prior.count > 0 {
        prior.count
    } else {
        prior.segment_count
    };
    let prior_segment_bytes = if prior.segment_bytes == 0 && prior.bytes > 0 {
        prior.bytes
    } else {
        prior.segment_bytes
    };
    let starts_new_segment = prior.sealed;
    let segment_count = if starts_new_segment {
        1
    } else {
        prior_segment_count.saturating_add(1)
    };
    let segment_bytes = if starts_new_segment {
        entry_bytes
    } else {
        prior_segment_bytes.saturating_add(entry_bytes)
    };
    let sealed =
        segment_count >= DEFAULT_SEGMENT_MAX_ENTRIES || segment_bytes >= DEFAULT_SEGMENT_MAX_BYTES;
    if sealed {
        global.next_seal_ordinal = global.next_seal_ordinal.saturating_add(1);
    }
    ChainTransition {
        prior_count_zero: prior.count == 0,
        prior_sealed: prior.sealed,
        next: ChainMetadata {
            schema: 1,
            segment: if starts_new_segment {
                prior.segment.saturating_add(1)
            } else {
                prior.segment
            },
            sealed,
            count: prior.count.saturating_add(1),
            bytes: prior.bytes.saturating_add(entry_bytes),
            head: Some(entry.id.clone()),
            head_hash: entry.content_hash(),
            segment_count,
            segment_bytes,
            segment_first: if starts_new_segment {
                Some(entry.id.clone())
            } else {
                prior
                    .segment_first
                    .clone()
                    .or_else(|| Some(entry.id.clone()))
            },
            seal_ordinal: if sealed {
                Some(global.next_seal_ordinal)
            } else if starts_new_segment {
                None
            } else {
                prior.seal_ordinal
            },
            omitted_total: prior.omitted_total,
            omitted_generation: prior.omitted_generation,
        },
    }
}

fn account_global_append(
    global: &mut GlobalMetadata,
    transition: &ChainTransition,
    entry_bytes: u64,
) {
    global.total_count = global.total_count.saturating_add(1);
    global.total_bytes = global.total_bytes.saturating_add(entry_bytes);
    if transition.prior_count_zero || transition.prior_sealed {
        global.segments = global.segments.saturating_add(1);
    }
    if transition.next.sealed && !transition.prior_sealed {
        global.sealed_segments = global.sealed_segments.saturating_add(1);
        global.eligible_segments = global.eligible_segments.saturating_add(1);
        // A new sealed segment may be prunable; the next append at the cap
        // looks again.
        global.retention_hold = None;
    }
    global.degraded =
        global.total_count > global.cap_entries || global.total_bytes > global.cap_bytes;
    if !global.degraded {
        global.last_error = None;
    }
}

fn sealed_segment_key(
    head_key: &ChainKey,
    next: &ChainMetadata,
    global: &GlobalMetadata,
) -> AuditResult<Option<SegmentIndexKey>> {
    next.sealed
        .then(|| {
            SegmentIndexKey::new(format!(
                "{:020}:{}:{:020}",
                global.next_seal_ordinal,
                head_key.as_str(),
                next.segment
            ))
            .map_err(|error| AuditError::StorageError(error.to_owned()))
        })
        .transpose()
}

#[cfg(test)]
#[path = "append_replay_tests.rs"]
mod replay_tests;
