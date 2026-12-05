use super::tests::{admin_action, audit_device};
use super::*;

use astrid_audit::{AuditLog, AuthorizationProof};
use astrid_core::SessionId;
use astrid_crypto::KeyPair;

async fn request_audit_page(
    state: Arc<GatewayState>,
    principal: &PrincipalId,
    uid: impl Into<Option<PrincipalUid>>,
    suffix: &str,
    firehose: bool,
) -> Response {
    use axum::Router;
    use axum::routing::get;
    use tower::ServiceExt;

    let bearer =
        crate::auth::mint_principal_bearer(&state.signing.signer, principal, uid.into(), 600);
    Router::new()
        .route("/api/sys/audit", get(get_audit))
        .route_layer(axum::middleware::from_fn_with_state(
            Arc::clone(&state),
            crate::auth::require_session,
        ))
        .with_state(state)
        .oneshot(
            Request::get(format!("/api/sys/audit{suffix}"))
                .header("authorization", format!("Bearer {bearer}"))
                .extension(super::super::events::CapabilityProbe::new(
                    move |_, _, _| firehose,
                ))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
}

async fn audit_page_json(response: Response) -> serde_json::Value {
    assert_eq!(response.status(), axum::http::StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .unwrap();
    serde_json::from_slice(&body).unwrap()
}

async fn historical_audit_with_reused_alias()
-> (Arc<GatewayState>, PrincipalId, PrincipalUid, PrincipalUid) {
    let principal = PrincipalId::new("alice").unwrap();
    let original = PrincipalUid::from_bytes([7; 32]);
    let current = PrincipalUid::from_bytes([8; 32]);
    let directory = astrid_storage::PrincipalDirectory::default();
    directory.register(principal.clone(), original).unwrap();
    let runtime = Arc::new(KeyPair::generate());
    let log = Arc::new(AuditLog::in_memory(Arc::clone(&runtime)));
    let session = SessionId::new();
    let authorization = || AuthorizationProof::System {
        reason: "test".into(),
    };
    log.append_with_principal(
        session.clone(),
        principal.clone(),
        admin_action("Legacy", None),
        authorization(),
        AuditOutcome::success(),
    )
    .await
    .unwrap();
    log.enable_entry_v2(astrid_audit::EntryV2Config {
        audit_key: Arc::new(KeyPair::generate()),
        genesis_roles: vec![(astrid_audit::KeyRole::AuditV1, runtime)],
        principals: None,
    })
    .await
    .unwrap();
    for (method, uid) in [
        ("Old1", original),
        ("Old2", original),
        ("Current1", current),
        ("Current2", current),
    ] {
        log.append_with_captured_principal(
            session.clone(),
            principal.clone(),
            uid,
            admin_action(method, None),
            authorization(),
            AuditOutcome::success(),
        )
        .await
        .unwrap();
    }
    log.append_with_principal(
        session.clone(),
        principal.clone(),
        admin_action("UnresolvedV2", None),
        authorization(),
        AuditOutcome::success(),
    )
    .await
    .unwrap();
    let mut state = crate::auth::test_state();
    let configured = Arc::get_mut(&mut state).unwrap();
    configured.audit_log = Some(log);
    configured.session_id = Some(session);
    configured.principal_directory = Some(directory);
    (state, principal, original, current)
}

fn audit_methods(page: &serde_json::Value) -> Vec<&str> {
    page["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["method"].as_str().unwrap())
        .collect()
}

#[tokio::test]
async fn historical_audit_uses_the_bearer_uid_across_alias_reuse() {
    let (state, alias, original, current) = historical_audit_with_reused_alias().await;
    let first = audit_page_json(
        request_audit_page(Arc::clone(&state), &alias, original, "?limit=1", false).await,
    )
    .await;
    assert_eq!(audit_methods(&first), ["Old2"]);
    let prior = first["next_cursor"].as_str().unwrap();
    let directory = state.principal_directory.as_ref().unwrap();
    directory
        .rename(original, &alias, PrincipalId::new("former-alice").unwrap())
        .unwrap();
    directory.register(alias.clone(), current).unwrap();

    let old_cursor_response = request_audit_page(
        Arc::clone(&state),
        &alias,
        current,
        &format!("?cursor={prior}"),
        false,
    )
    .await;
    assert_eq!(
        old_cursor_response.status(),
        axum::http::StatusCode::BAD_REQUEST
    );
    let (anchor, _) = prior.rsplit_once('_').unwrap();
    let rewired = request_audit_page(
        Arc::clone(&state),
        &alias,
        current,
        &format!("?cursor={anchor}_{current}"),
        false,
    )
    .await;
    assert_eq!(rewired.status(), axum::http::StatusCode::BAD_REQUEST);
    let first = audit_page_json(
        request_audit_page(Arc::clone(&state), &alias, current, "?limit=1", false).await,
    )
    .await;
    assert_eq!(audit_methods(&first), ["Current2"]);
    let cursor = first["next_cursor"].as_str().unwrap();
    let remainder = audit_page_json(
        request_audit_page(
            Arc::clone(&state),
            &alias,
            current,
            &format!("?cursor={cursor}"),
            false,
        )
        .await,
    )
    .await;
    assert_eq!(audit_methods(&remainder), ["Current1", "Legacy"]);
    let firehose =
        audit_page_json(request_audit_page(state, &alias, current, "?principal=alice", true).await)
            .await;
    assert_eq!(
        audit_methods(&firehose),
        [
            "UnresolvedV2",
            "Current2",
            "Current1",
            "Old2",
            "Old1",
            "Legacy"
        ]
    );
}

#[tokio::test]
async fn historical_audit_hidden_incarnation_cannot_extend_a_self_page() {
    let (state, alias, original, current) = historical_audit_with_reused_alias().await;
    let directory = state.principal_directory.as_ref().unwrap();
    directory
        .rename(original, &alias, PrincipalId::new("former-alice").unwrap())
        .unwrap();
    directory.register(alias.clone(), current).unwrap();

    let log = state.audit_log.as_ref().unwrap();
    let session = state.session_id.as_ref().unwrap();
    for uid in [original, current] {
        log.append_with_captured_principal(
            session.clone(),
            alias.clone(),
            uid,
            admin_action("SharedMethod", None),
            AuthorizationProof::System {
                reason: "test".into(),
            },
            AuditOutcome::success(),
        )
        .await
        .unwrap();
    }
    let page = audit_page_json(
        request_audit_page(
            Arc::clone(&state),
            &alias,
            current,
            "?method=SharedMethod&limit=1",
            false,
        )
        .await,
    )
    .await;
    assert_eq!(audit_methods(&page), ["SharedMethod"]);
    assert!(page["next_cursor"].is_null());

    let access_probe = super::super::events::CapabilityProbe::new(|_, _, _| true);
    let access = AuditAccess {
        capability_probe: &access_probe,
        caller_principal: &alias,
        caller_uid: Some(current),
        allow_firehose: true,
        device: audit_device(),
        requested_principal: Some(&alias),
    };
    let entries = log.get_session_entries(session).await.unwrap();
    let query = AuditQuery {
        method: Some("SharedMethod".into()),
        ..AuditQuery::default()
    };
    let (rows, _, requires_firehose) =
        paginate_page(entries, &query, &access, AuditCursor::default(), 2).unwrap();
    assert_eq!(rows.len(), 2);
    assert!(
        requires_firehose,
        "the other UID requires authority even with the same alias"
    );
}

#[tokio::test]
async fn historical_audit_legacy_bearer_cannot_cursor_through_hidden_v2_rows() {
    let (state, alias, _, _) = historical_audit_with_reused_alias().await;
    let page = audit_page_json(
        request_audit_page(Arc::clone(&state), &alias, None, "?limit=1", false).await,
    )
    .await;
    assert_eq!(audit_methods(&page), ["Legacy"]);
    assert!(page["next_cursor"].is_null());

    let log = state.audit_log.as_ref().unwrap();
    let entries = log
        .get_session_entries(state.session_id.as_ref().unwrap())
        .await
        .unwrap();
    let hidden = entries.last().unwrap();
    assert!(hidden.v2.is_some());
    let cursor = format!(
        "?cursor=1700000000_1_{}_{}",
        CursorScope::SelfOnly(alias.clone()).encode(),
        hidden.id.0
    );
    let response = request_audit_page(Arc::clone(&state), &alias, None, &cursor, false).await;
    assert_eq!(response.status(), axum::http::StatusCode::BAD_REQUEST);
    let response = request_audit_page(state, &alias, None, "?cursor=1700000000_1", false).await;
    assert_eq!(response.status(), axum::http::StatusCode::BAD_REQUEST);
}
