use super::{AuditEntry, AuditEntryId, AuditError, AuditLog, AuditResult};
use crate::ChainVerifier;

impl AuditLog {
    /// Initialize the native pending-request index before starting producers.
    ///
    /// # Errors
    ///
    /// Returns if the backend cannot initialize or read the durable index.
    pub async fn prepare_http_pending_index(&self) -> AuditResult<()> {
        self.storage
            .as_kv_audit_storage()
            .ok_or(AuditError::UnsupportedOperation {
                operation: "HTTP audit pending index",
            })?
            .prepare_http_pending_index()
            .await
    }

    /// Return at most `limit` authenticated pending requests after the last ID.
    ///
    /// # Errors
    ///
    /// Returns on storage failure or if a row does not identify a signed HTTP request.
    pub async fn http_pending_page(
        &self,
        after: Option<&AuditEntryId>,
        limit: usize,
    ) -> AuditResult<Vec<AuditEntry>> {
        let storage =
            self.storage
                .as_kv_audit_storage()
                .ok_or(AuditError::UnsupportedOperation {
                    operation: "HTTP audit pending index",
                })?;
        let entries = storage.http_pending_page(after, limit).await?;
        let registry = self.verification_registry().await?;
        let verifier = ChainVerifier::new(registry.as_deref());
        crate::storage::binding::validate_pending_page(entries, |entry| {
            if verifier.check_entry(entry, None).is_empty() {
                Ok(())
            } else {
                Err(AuditError::IntegrityViolation {
                    entry_id: entry.id.to_string(),
                    reason: "pending HTTP request failed audit verification".into(),
                })
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AuditAction, AuditOutcome, AuthorizationProof};
    use astrid_core::{PrincipalId, SessionId};
    use astrid_crypto::{ContentHash, KeyPair};

    #[tokio::test]
    async fn pending_index_backfills_and_clears_only_for_a_matching_response() {
        let log = AuditLog::in_memory(KeyPair::generate());
        let session = SessionId::new();
        let principal = PrincipalId::default();
        let authorization = || AuthorizationProof::System {
            reason: "test".into(),
        };
        let id = log
            .append_with_principal(
                session.clone(),
                principal.clone(),
                AuditAction::HttpRequest {
                    sequence: 1,
                    run_id: "old-run".into(),
                    method: "POST".into(),
                    host: "example.com".into(),
                    port: 443,
                    path_hash: ContentHash::zero(),
                    headers_hash: ContentHash::zero(),
                    body_hash: ContentHash::zero(),
                    body_len: 0,
                    redirect_hop: 0,
                    injected_secrets: Vec::new(),
                    actor: None,
                },
                authorization(),
                AuditOutcome::success(),
            )
            .await
            .unwrap();
        // Initialization clears any partial projection and rebuilds from durable history.
        log.prepare_http_pending_index().await.unwrap();
        assert_eq!(log.http_pending_page(None, 1).await.unwrap()[0].id, id);
        assert!(
            log.http_pending_page(Some(&id), 1)
                .await
                .unwrap()
                .is_empty()
        );
        for run_id in ["other-run", "old-run"] {
            log.append_with_principal(
                session.clone(),
                principal.clone(),
                AuditAction::HttpResponse {
                    sequence: 1,
                    run_id: run_id.into(),
                    request_entry_id: Some(id.clone()),
                    status: None,
                    body_hash: None,
                    body_len: 0,
                    complete: false,
                    provider_request_ids: Vec::new(),
                    actor: None,
                },
                authorization(),
                AuditOutcome::failure("unknown"),
            )
            .await
            .unwrap();
            assert_eq!(
                log.http_pending_page(None, 1).await.unwrap().len(),
                usize::from(run_id == "other-run")
            );
        }
        log.prepare_http_pending_index().await.unwrap();
        assert!(log.http_pending_page(None, 1).await.unwrap().is_empty());
    }
}
