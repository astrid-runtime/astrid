use astrid_audit::AuditLog;

#[test]
fn restart_page_rejects_a_result_larger_than_the_atomic_budget() {
    let limit = AuditLog::MAX_MULTI_SESSION_ATOMIC_BATCH_ENTRIES;
    let page = vec![0; limit];
    assert_eq!(
        super::super::admission_state::bound_recovery_page(page.clone(), limit, || "oversized"),
        Ok(page)
    );
    let oversized = vec![0; limit.strict_add(1)];
    assert_eq!(
        super::super::admission_state::bound_recovery_page(oversized, limit, || "oversized"),
        Err("oversized")
    );
}

#[test]
fn restart_cursor_requires_every_submitted_response_to_be_acknowledged() {
    use super::super::admission_state::prepare_recovery_batch;

    let prepare = || {
        prepare_recovery_batch(vec![11, 22], |id| *id, Ok::<_, &str>)
            .unwrap()
            .unwrap()
            .start_append()
    };
    let (responses, append) = prepare();
    assert_eq!(responses, [11, 22]);
    assert_eq!(
        append.acknowledge(vec![Ok(())], || "wrong count"),
        Err("wrong count")
    );
    let (_, append) = prepare();
    assert_eq!(
        append.acknowledge(vec![Ok(()), Err("append failed")], || "wrong count"),
        Err("append failed")
    );
    let (_, append) = prepare();
    assert_eq!(
        append.acknowledge(vec![Ok(()), Ok(())], || "wrong count"),
        Ok(Some(22))
    );
}

#[tokio::test]
async fn restart_reconciles_across_pages_without_duplicating_responses() {
    use astrid_audit::{AuditAction, AuditOutcome, AuthorizationProof};
    use astrid_core::{PrincipalId, SessionId};
    use astrid_crypto::{ContentHash, KeyPair};

    let log = std::sync::Arc::new(AuditLog::in_memory(KeyPair::generate()));
    let principal = PrincipalId::default();
    let count = AuditLog::MAX_MULTI_SESSION_ATOMIC_BATCH_ENTRIES.strict_add(1);
    let mut requests = Vec::new();
    for _ in 0..count {
        let session = SessionId::new();
        let id = log
            .append_with_principal(
                session.clone(),
                principal.clone(),
                AuditAction::HttpRequest {
                    sequence: 1,
                    run_id: "restart-page".into(),
                    method: "GET".into(),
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
                AuthorizationProof::System {
                    reason: "test".into(),
                },
                AuditOutcome::success(),
            )
            .await
            .unwrap();
        requests.push((session, id));
    }

    for _ in 0..2 {
        let prepared = super::super::http_recovery::reconcile(std::sync::Arc::clone(&log))
            .await
            .unwrap();
        assert!(std::sync::Arc::ptr_eq(&prepared.into_log(), &log));
    }
    assert!(log.http_pending_page(None, count).await.unwrap().is_empty());
    for (session, id) in requests {
        let rows = log
            .get_principal_entries(&session, Some(&principal))
            .await
            .unwrap();
        let [request, response] = rows.as_slice() else {
            panic!("expected one request and one response for {session}");
        };
        assert_eq!(request.id, id);
        assert!(request.is_completed_by_http_response(response));
    }
}
