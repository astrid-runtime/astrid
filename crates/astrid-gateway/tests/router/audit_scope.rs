use super::*;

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
        let granted = AtomicBool::new(false);
        let router = routes::build_with_capability_probe(Arc::clone(&state), move |_, _, cap| {
            assert_eq!(cap, "audit:read_all");
            granted.swap(true, Ordering::SeqCst)
        });
        let req = Request::builder()
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
            .body(Body::empty())
            .unwrap();
        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = to_bytes(resp.into_body(), 4096).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let entries = body["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["principal"], "alice");
    }
}
