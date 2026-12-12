//! Reconcile retained request records before the native runtime starts accepting work.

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
        Some(Self {
            run_id: run_id.clone(),
            sequence: *sequence,
            uid: entry.v2.as_ref().and_then(|seal| seal.principal_uid),
            actor: actor.clone(),
        })
    }

    fn into_response(
        self,
        request: AuditEntryId,
        session: &SessionId,
        principal: Option<&PrincipalId>,
        format: AuditEntryFormat,
    ) -> AuditResult<PrincipalAuditEntry> {
        let (principal, uid) = super::admission_state::admit_recovery_principal(
            principal,
            self.uid,
            format != AuditEntryFormat::V1,
            || {
                AuditError::StorageError(
                    "HTTP recovery requires format v2 to preserve the original principal UID"
                        .into(),
                )
            },
            || AuditError::StorageError("HTTP request pending recovery has no principal".into()),
        )?;
        Ok(PrincipalAuditEntry {
            session: session.clone(),
            principal: principal.clone(),
            attribution: PrincipalAttribution::Pinned(uid),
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
        })
    }
}

/// Runs before native audit producers start. A committed completion removes
/// its request from the index in the same append, including through a restart.
pub(crate) async fn reconcile(log: &AuditLog) -> AuditResult<()> {
    log.prepare_http_pending_index().await?;
    let mut after = None;
    loop {
        let page = log.http_pending_page(after.as_ref(), READ_PAGE).await?;
        let Some(last) = page.last() else {
            return Ok(());
        };
        let next = last.id.clone();
        let mut batch = Vec::with_capacity(page.len());
        for request in page {
            let pending = Pending::from_request(&request).ok_or_else(|| {
                AuditError::StorageError("HTTP recovery received a different audit event".into())
            })?;
            batch.push(pending.into_response(
                request.id,
                &request.session_id,
                request.principal.as_ref(),
                log.entry_format(),
            )?);
        }
        let count = batch.len();
        let results = log.append_batch_with_attribution(batch).await;
        after = super::admission_state::reconcile_page(results, count, next, || {
            AuditError::StorageError(
                "HTTP recovery received the wrong number of append results".into(),
            )
        })?;
    }
}
