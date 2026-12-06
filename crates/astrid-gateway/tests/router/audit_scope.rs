use super::*;
use std::sync::atomic::AtomicUsize;

#[tokio::test]
async fn firehose_grant_after_initial_probe_preserves_self_only_page() {
    let (state, audit_log, session_id) = fresh_state_with_audit_log();
    for name in ["alice", "bob", "charlie"] {
        audit_log
            .append_with_principal(
                session_id.clone(),
                PrincipalId::new(name).unwrap(),
                AuditAction::AdminRequest {
                    method: "List".into(),
                    required_capability: "test:list".into(),
                    target_principal: None,
                    params: None,
                    device_key_id: None,
                },
                AuthorizationProof::System {
                    reason: "test".into(),
                },
                AuditOutcome::Success { details: None },
            )
            .await
            .unwrap();
    }
    let alice = PrincipalId::new("alice").unwrap();
    let bearer = mint_bearer(&state.signing.signer, &alice, 3600);
    for uri in ["/api/sys/audit", "/api/sys/audit?principal=bob"] {
        let observations = Arc::new(AtomicUsize::new(0));
        let probe_count = Arc::clone(&observations);
        let router = routes::build_with_capability_probe(Arc::clone(&state), move |_, _, cap| {
            cap == "audit:read_all" && probe_count.fetch_add(1, Ordering::SeqCst) > 0
        });
        let req = Request::builder()
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
            .body(Body::empty())
            .unwrap();
        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            observations.load(Ordering::SeqCst),
            1,
            "the denied initial probe fixes this page to self-only scope"
        );
        let bytes = to_bytes(resp.into_body(), 64 * 1024).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let entries = body["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["principal"], "alice");
    }
}

#[tokio::test]
async fn buffered_foreign_page_requires_firehose_when_the_body_is_polled() {
    let (state, audit_log, session) = fresh_state_with_audit_log();
    for actor in ["bob", "alice"] {
        audit_log
            .append_with_principal(
                session.clone(),
                PrincipalId::new(actor).unwrap(),
                AuditAction::AdminRequest {
                    method: "List".into(),
                    required_capability: "test:list".into(),
                    target_principal: None,
                    params: None,
                    device_key_id: None,
                },
                AuthorizationProof::System {
                    reason: "test".into(),
                },
                AuditOutcome::Success { details: None },
            )
            .await
            .unwrap();
    }
    let active = Arc::new(AtomicBool::new(true));
    let probe = Arc::clone(&active);
    let router = routes::build_with_capability_probe(Arc::clone(&state), move |_, _, cap| {
        cap == "audit:read_all" && probe.load(Ordering::SeqCst)
    });
    let caller = PrincipalId::new("alice").unwrap();
    let bearer = mint_bearer(&state.signing.signer, &caller, 3600);
    let request = |path| {
        Request::builder()
            .uri(path)
            .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
            .body(Body::empty())
            .unwrap()
    };
    let foreign = router
        .clone()
        .oneshot(request("/api/sys/audit?principal=bob"))
        .await
        .unwrap();
    // The newest row belongs to the caller, but the unrestricted cursor
    // carries broader scope. Verify the fixture before dropping the grant.
    let cursor_page = router
        .clone()
        .oneshot(request("/api/sys/audit?limit=1"))
        .await
        .unwrap();
    let bytes = to_bytes(cursor_page.into_body(), 4096).await.unwrap();
    let page: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(page["entries"][0]["principal"], "alice");
    assert!(page["next_cursor"].as_str().unwrap().contains("_all_"));
    let cursor_page = router
        .clone()
        .oneshot(request("/api/sys/audit?limit=1"))
        .await
        .unwrap();
    let own = router
        .oneshot(request("/api/sys/audit?principal=alice"))
        .await
        .unwrap();
    assert_eq!(foreign.status(), StatusCode::OK);
    assert_eq!(own.status(), StatusCode::OK);
    active.store(false, Ordering::SeqCst);
    assert!(to_bytes(foreign.into_body(), 4096).await.is_err());
    assert!(to_bytes(cursor_page.into_body(), 4096).await.is_err());
    let own = to_bytes(own.into_body(), 4096).await.unwrap();
    let body: serde_json::Value = serde_json::from_slice(&own).unwrap();
    assert_eq!(body["entries"][0]["principal"], "alice");
}
