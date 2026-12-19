//! Reconcile retained request records before the native runtime starts accepting work.

use astrid_audit::{
    AuditAction, AuditEntry, AuditEntryFormat, AuditEntryId, AuditError, AuditLog, AuditOutcome,
    AuditResult, AuthorizationProof, CapsuleActor, PrincipalAttribution, PrincipalAuditEntry,
};
use astrid_core::{PrincipalId, PrincipalUid, SessionId};

/// Bound each disk read independently of the number of retained records.
const READ_PAGE: usize = AuditLog::MAX_MULTI_SESSION_ATOMIC_BATCH_ENTRIES;
const UNKNOWN_OUTCOME: &str = "HTTP outcome unknown after runtime restart";

struct Pending {
    request: super::admission_state::RecoveryRequest<AuditEntryId, String, CapsuleActor>,
    session: SessionId,
    principal: Option<PrincipalId>,
    uid: Option<PrincipalUid>,
}

impl Pending {
    fn from_request(entry: AuditEntry) -> Option<Self> {
        let AuditAction::HttpRequest {
            run_id,
            sequence,
            actor,
            ..
        } = entry.action
        else {
            return None;
        };
        Some(Self {
            request: super::admission_state::RecoveryRequest {
                id: entry.id,
                run: run_id,
                sequence,
                actor,
            },
            session: entry.session_id,
            principal: entry.principal,
            uid: entry.v2.and_then(|seal| seal.principal_uid),
        })
    }

    fn into_response(self, format: AuditEntryFormat) -> AuditResult<PrincipalAuditEntry> {
        let (principal, uid) = super::admission_state::admit_recovery_principal(
            self.principal,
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
        let response = self.request.linked_response();
        Ok(PrincipalAuditEntry {
            session: self.session,
            principal,
            attribution: PrincipalAttribution::Pinned(uid),
            action: AuditAction::HttpResponse {
                sequence: response.sequence,
                run_id: response.run,
                request_entry_id: response.id,
                status: None,
                body_hash: None,
                body_len: 0,
                complete: false,
                provider_request_ids: Vec::new(),
                actor: response.actor,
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
pub(crate) async fn reconcile<L: std::borrow::Borrow<AuditLog>>(
    log: L,
) -> AuditResult<super::PreparedAudit<L>> {
    let audit = log.borrow();
    audit.prepare_http_pending_index().await?;
    let mut after = None;
    loop {
        let page = super::admission_state::read_recovery_page(
            after.as_ref(),
            READ_PAGE,
            |cursor, limit| audit.http_pending_page(cursor, limit),
        )
        .await?;
        let page = super::admission_state::bound_recovery_page(page, READ_PAGE, || {
            AuditError::StorageError(
                "HTTP recovery page exceeds the atomic audit batch limit".into(),
            )
        })?;
        let remaining = page.len();
        let Some(batch) = super::admission_state::prepare_recovery_batch(
            page,
            |entry| entry.id.clone(),
            |request| {
                let pending = Pending::from_request(request).ok_or_else(|| {
                    AuditError::StorageError(
                        "HTTP recovery received a different audit event".into(),
                    )
                })?;
                pending.into_response(audit.entry_format())
            },
        )?
        else {
            return super::PreparedAudit::after_exhaustion(
                log,
                remaining,
                AuditError::StorageError("HTTP recovery stopped with receipts remaining".into()),
            );
        };
        let (responses, append) = batch.start_append();
        let results = audit.append_batch_with_attribution(responses).await;
        after = append.acknowledge(results, || {
            AuditError::StorageError(
                "HTTP recovery received the wrong number of append results".into(),
            )
        })?;
    }
}
