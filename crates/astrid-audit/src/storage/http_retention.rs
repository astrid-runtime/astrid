//! Preserve unanswered request evidence across audit retention.

use std::collections::HashMap;

use super::{AuditError, AuditResult, AuditStorage, KvAuditStorage};
use crate::entry::{AuditAction, http_binding::allow_prune};
use astrid_core::{PrincipalId, SessionId};

/// Limit the indexed read window while inspecting a chain.
const PAGE: usize = 128;

impl KvAuditStorage {
    /// Check under the append lock before publishing a deletion plan.
    pub(super) async fn protect_http_requests(
        &self,
        session: &SessionId,
        principal: Option<&PrincipalId>,
        cutoff: &str,
    ) -> AuditResult<()> {
        let mut cursor = None;
        let mut pending = HashMap::new();
        loop {
            let page = self
                .principal_entries_page(session, principal, cursor.as_deref(), PAGE)
                .await?;
            if page.is_empty() {
                break;
            }
            for (next, entry) in page {
                if next.as_str() <= cutoff && entry.is_http_request_requiring_completion() {
                    pending.insert(entry.id.clone(), entry);
                } else if let AuditAction::HttpResponse {
                    request_entry_id: Some(id),
                    ..
                } = &entry.action
                    && pending
                        .get(id)
                        .is_some_and(|request| request.is_completed_by_http_response(&entry))
                {
                    pending.remove(id);
                }
                cursor = Some(next);
            }
            if allow_prune(pending.len()) && cursor.as_deref().is_some_and(|next| next >= cutoff) {
                return Ok(());
            }
        }
        if allow_prune(pending.len()) {
            Ok(())
        } else {
            Err(AuditError::PendingHttpPrune)
        }
    }
}
