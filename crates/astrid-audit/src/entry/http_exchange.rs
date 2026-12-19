//! Match HTTP response evidence to the request it actually completes.

use super::{AuditAction, AuditEntry, AuditOutcome, AuthorizationProof, http_binding};

impl AuditEntry {
    /// An admitted HTTP request can reach the network and requires completion evidence.
    #[must_use]
    pub fn is_http_request_requiring_completion(&self) -> bool {
        matches!(self.action, AuditAction::HttpRequest { .. })
            && matches!(self.outcome, AuditOutcome::Success { .. })
            && !matches!(self.authorization, AuthorizationProof::Denied { .. })
    }

    /// Check whether this response closes the original request within its chain.
    #[must_use]
    pub fn is_completed_by_http_response(&self, response: &Self) -> bool {
        let AuditAction::HttpRequest {
            run_id,
            sequence,
            actor,
            ..
        } = &self.action
        else {
            return false;
        };
        let AuditAction::HttpResponse {
            request_entry_id,
            run_id: reply_run,
            sequence: reply_seq,
            actor: reply_actor,
            ..
        } = &response.action
        else {
            return false;
        };
        self.session_id == response.session_id
            && self.principal == response.principal
            && http_binding::linked(
                self.id.0.as_u128(),
                request_entry_id.as_ref().map(|id| id.0.as_u128()),
                *sequence,
                *reply_seq,
                run_id == reply_run,
                self.v2.as_ref().and_then(|seal| seal.principal_uid)
                    == response.v2.as_ref().and_then(|seal| seal.principal_uid),
                actor == reply_actor,
            )
    }
}
