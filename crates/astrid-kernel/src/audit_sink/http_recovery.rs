//! Reconcile retained request records before the native runtime starts accepting work.

use std::collections::{HashMap, HashSet};

use astrid_audit::{
    AuditAction, AuditEntry, AuditEntryFormat, AuditEntryId, AuditError, AuditLog, AuditOutcome,
    AuditResult, AuthorizationProof, CapsuleActor, PrincipalAttribution, PrincipalAuditEntry,
};
use astrid_core::{PrincipalId, PrincipalUid, SessionId};

/// Bound each disk read independently of the number of retained records.
const READ_PAGE: usize = 128;
const UNKNOWN_OUTCOME: &str = "HTTP outcome unknown after runtime restart";

struct Pending {
    run_id: String,
    sequence: u64,
    uid: Option<PrincipalUid>,
    actor: Option<CapsuleActor>,
}

impl Pending {
    fn from_request(entry: &AuditEntry) -> Option<Self> {
        let AuditAction::HttpRequest {
            run_id,
            sequence,
            actor,
            ..
        } = &entry.action
        else {
            return None;
        };
        if !matches!(entry.outcome, AuditOutcome::Success { .. })
            || matches!(entry.authorization, AuthorizationProof::Denied { .. })
        {
            return None;
        }
        Some(Self {
            run_id: run_id.clone(),
            sequence: *sequence,
            uid: entry.v2.as_ref().and_then(|seal| seal.principal_uid),
            actor: actor.clone(),
        })
    }

    fn matches_response(&self, id: &AuditEntryId, entry: &AuditEntry) -> bool {
        let AuditAction::HttpResponse {
            request_entry_id,
            run_id,
            sequence,
            actor,
            ..
        } = &entry.action
        else {
            return false;
        };
        super::http_recovery_binding::linked(
            id.0.as_u128(),
            request_entry_id.as_ref().map(|entry| entry.0.as_u128()),
            self.sequence,
            *sequence,
            self.run_id == *run_id,
            self.uid == entry.v2.as_ref().and_then(|seal| seal.principal_uid),
            self.actor == *actor,
        )
    }

    fn into_response(
        self,
        request: AuditEntryId,
        session: &SessionId,
        principal: &PrincipalId,
    ) -> PrincipalAuditEntry {
        PrincipalAuditEntry {
            session: session.clone(),
            principal: principal.clone(),
            attribution: PrincipalAttribution::Pinned(self.uid),
            action: AuditAction::HttpResponse {
                sequence: self.sequence,
                run_id: self.run_id,
                request_entry_id: Some(request),
                status: None,
                body_hash: None,
                body_len: 0,
                complete: false,
                provider_request_ids: Vec::new(),
                actor: self.actor,
            },
            authorization: AuthorizationProof::System {
                reason: "runtime restart reconciliation".to_owned(),
            },
            outcome: AuditOutcome::failure(UNKNOWN_OUTCOME),
        }
    }
}

async fn pending_in_chain(
    log: &AuditLog,
    session: &SessionId,
    principal: &PrincipalId,
) -> AuditResult<HashMap<AuditEntryId, Pending>> {
    let mut cursor = None;
    let mut pending = HashMap::<AuditEntryId, Pending>::new();
    loop {
        let page = log
            .chain_entries_page(session, Some(principal), cursor.as_deref(), READ_PAGE)
            .await?;
        if page.is_empty() {
            return Ok(pending);
        }
        for (next, entry) in page {
            if let Some(request) = Pending::from_request(&entry) {
                pending.insert(entry.id, request);
            } else if let AuditAction::HttpResponse {
                request_entry_id: Some(request),
                ..
            } = &entry.action
                && pending
                    .get(request)
                    .is_some_and(|candidate| candidate.matches_response(request, &entry))
            {
                pending.remove(request);
            }
            cursor = Some(next);
        }
    }
}

/// Runs under the native singleton, before the audit writer, retention
/// worker or capsule engines can touch these chains. A second restart sees
/// previously committed reconciliation entries as ordinary matched responses.
pub(crate) async fn reconcile(log: &AuditLog) -> AuditResult<()> {
    let mut verified = HashSet::new();
    for chain in log.heads_snapshot().await? {
        let Some(principal) = chain.principal else {
            continue;
        };
        let pending = pending_in_chain(log, &chain.session_id, &principal).await?;
        if pending.is_empty() {
            continue;
        }
        if verified.insert(chain.session_id.clone())
            && !log.verify_chain(&chain.session_id).await?.valid
        {
            return Err(AuditError::StorageError(format!(
                "HTTP recovery refused unverifiable audit session {}",
                chain.session_id,
            )));
        }
        if log.entry_format() == AuditEntryFormat::V1
            && pending.values().any(|request| request.uid.is_some())
        {
            return Err(AuditError::StorageError(
                "HTTP recovery requires format v2 to preserve the original principal UID"
                    .to_owned(),
            ));
        }
        let mut pending: Vec<_> = pending.into_iter().collect();
        pending.sort_unstable_by_key(|(id, _)| id.0);
        let mut pending = pending.into_iter();
        loop {
            let batch: Vec<_> = pending
                .by_ref()
                .take(READ_PAGE)
                .map(|(id, request)| request.into_response(id, &chain.session_id, &principal))
                .collect();
            if batch.is_empty() {
                break;
            }
            let count = batch.len();
            let results = log.append_batch_with_attribution(batch).await;
            if results.len() != count {
                return Err(AuditError::StorageError(
                    "HTTP recovery received the wrong number of append results".to_owned(),
                ));
            }
            for result in results {
                result?;
            }
        }
    }
    Ok(())
}
