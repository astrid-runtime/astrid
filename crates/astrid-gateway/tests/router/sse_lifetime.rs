use super::*;
use astrid_events::{
    AstridEvent, EventBus, EventMetadata,
    ipc::{IpcMessage, IpcPayload, Topic},
};
use futures::{StreamExt, poll};
use std::{task::Poll, time::Duration};

fn live_state() -> (Arc<GatewayState>, Arc<EventBus>) {
    let mut state = fresh_state_with_distro(None);
    let bus = Arc::new(EventBus::new());
    Arc::get_mut(&mut state).unwrap().event_bus = Some(Arc::clone(&bus));
    (state, bus)
}

fn publish_own_entry(bus: &EventBus) {
    publish_entry(bus, "alice");
}

fn publish_entry(bus: &EventBus, actor: &str) {
    let message = IpcMessage::new(
        Topic::from_raw("astrid.v1.audit.entry"),
        IpcPayload::RawJson(serde_json::json!({"principal": actor})),
        uuid::Uuid::nil(),
    )
    .with_principal(actor.to_owned());
    bus.publish(AstridEvent::Ipc {
        metadata: EventMetadata::new("audit"),
        message,
    });
}

async fn open(state: Arc<GatewayState>, bearer: &str, route: &str) -> axum::body::BodyDataStream {
    let request = Request::get(route)
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .body(Body::empty())
        .unwrap();
    let response = routes::build(state).oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response.into_body().into_data_stream()
}

#[tokio::test]
async fn audit_waiting_on_a_record_stops_at_the_principal_fence() {
    let (state, bus) = live_state();
    let principal = PrincipalId::new("alice").unwrap();
    let token = mint_bearer(&state.signing.signer, &principal, 3600);
    let issued = verify_bearer(&state, &token).unwrap().issued_at_epoch;
    let mut body = open(Arc::clone(&state), &token, "/api/events").await;
    assert!(body.next().await.unwrap().is_ok());
    publish_own_entry(&bus);
    assert!(body.next().await.unwrap().is_ok());
    let mut pending = Box::pin(body.next());
    assert!(matches!(poll!(&mut pending), Poll::Pending));
    state.revoked_at.write().unwrap().insert(principal, issued);
    publish_own_entry(&bus);
    assert!(
        tokio::time::timeout(Duration::from_secs(2), pending)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn device_revocation_before_first_agent_feed_poll_suppresses_ready() {
    let (state, _) = live_state();
    let principal = PrincipalId::new("alice").unwrap();
    let key = "0123456789abcdef";
    let token = mint_bearer_scoped(&state.signing.signer, &principal, key, 3600);
    let issued = verify_bearer(&state, &token).unwrap().issued_at_epoch;
    let mut body = open(Arc::clone(&state), &token, "/api/agent/stream").await;
    state
        .revoked_key_ids
        .write()
        .unwrap()
        .insert(key.to_owned(), issued);
    assert!(body.next().await.is_none());
}

#[tokio::test]
async fn owner_device_revocation_closes_only_that_owners_stream() {
    let (state, _) = live_state();
    let alice = PrincipalId::new("alice").unwrap();
    let bob = PrincipalId::new("bob").unwrap();
    let key = "0123456789abcdef";
    let token = |principal| mint_bearer_scoped(&state.signing.signer, principal, key, 3600);
    let alice_token = token(&alice);
    let bob_token = token(&bob);
    let issued = verify_bearer(&state, &alice_token).unwrap().issued_at_epoch;
    let mut alice_stream = open(Arc::clone(&state), &alice_token, "/api/agent/stream").await;
    let mut bob_stream = open(Arc::clone(&state), &bob_token, "/api/agent/stream").await;
    state.revoked_key_ids.write().unwrap().insert(
        astrid_storage::gateway_fences::device_address(alice.as_str(), key),
        issued,
    );
    assert!(alice_stream.next().await.is_none());
    let frame = bob_stream
        .next()
        .await
        .expect("peer stream stays open")
        .unwrap();
    assert!(std::str::from_utf8(&frame).unwrap().contains("ready"));
}

#[tokio::test]
async fn signed_expiry_stops_an_open_feed() {
    use std::time::{SystemTime, UNIX_EPOCH};
    let (state, bus) = live_state();
    let principal = PrincipalId::new("alice").unwrap();
    let token = mint_bearer(&state.signing.signer, &principal, 5);
    let expiry = verify_bearer(&state, &token).unwrap().expires_at_epoch;
    let mut body = open(state, &token, "/api/events").await;
    assert!(body.next().await.unwrap().is_ok());
    publish_own_entry(&bus);
    assert!(body.next().await.unwrap().is_ok());
    let mut pending = Box::pin(body.next());
    assert!(matches!(poll!(&mut pending), Poll::Pending));
    let deadline = UNIX_EPOCH + Duration::from_secs(expiry);
    tokio::time::sleep(
        deadline
            .duration_since(SystemTime::now())
            .unwrap_or_default(),
    )
    .await;
    publish_own_entry(&bus);
    assert!(
        tokio::time::timeout(Duration::from_secs(2), pending)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn revocation_during_a_ready_body_poll_suppresses_that_frame() {
    let (state, _) = live_state();
    let principal = PrincipalId::new("alice").unwrap();
    let token = mint_bearer(&state.signing.signer, &principal, 3600);
    let issued = verify_bearer(&state, &token).unwrap().issued_at_epoch;
    let poll_state = Arc::clone(&state);
    let owner = principal.clone();
    let route = axum::routing::get(move || async move {
        let body = futures::stream::once(async move {
            poll_state.revoked_at.write().unwrap().insert(owner, issued);
            Ok::<_, std::convert::Infallible>("data: protected\n\n")
        });
        (
            [(header::CONTENT_TYPE, "text/event-stream")],
            Body::from_stream(body),
        )
    });
    let app =
        axum::Router::new()
            .route("/", route)
            .route_layer(axum::middleware::from_fn_with_state(
                Arc::clone(&state),
                astrid_gateway::auth::require_session,
            ));
    let request = Request::get("/")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let mut stream = response.into_body().into_data_stream();
    assert!(stream.next().await.is_none());
    assert_eq!(
        state.revoked_at.read().unwrap().get(&principal),
        Some(&issued)
    );
}

#[tokio::test]
async fn firehose_loss_between_selection_and_handoff_skips_only_the_foreign_event() {
    use std::sync::atomic::AtomicUsize;

    let (state, bus) = live_state();
    let caller = PrincipalId::new("alice").unwrap();
    let token = mint_bearer(&state.signing.signer, &caller, 3600);
    let observations = Arc::new(AtomicUsize::new(0));
    let probe = Arc::clone(&observations);
    let router = routes::build_with_capability_probe(state, move |_, _, capability| {
        capability == "audit:read_all" && probe.fetch_add(1, Ordering::SeqCst) < 2
    });
    let response = router
        .oneshot(
            Request::get("/api/events")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let mut body = response.into_body().into_data_stream();
    let ready = body.next().await.unwrap().unwrap();
    assert!(ready.starts_with(b"event: ready\n"));

    publish_entry(&bus, "bob");
    assert!(
        tokio::time::timeout(Duration::from_millis(100), body.next())
            .await
            .is_err()
    );
    assert_eq!(observations.load(Ordering::SeqCst), 3);
    publish_own_entry(&bus);
    let own = tokio::time::timeout(Duration::from_secs(2), body.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(own.starts_with(b"event: audit\n"));
    assert!(
        std::str::from_utf8(&own)
            .unwrap()
            .contains(r#""principal":"alice""#)
    );
}
