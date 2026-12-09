//! Unit tests for [`super::connection_signal`] — the classifier that lets the
//! connection tracker recognise both typed `IpcPayload::Connect`/`Disconnect`
//! from native listeners and the `client.v1.connect`/`client.v1.disconnect`
//! topics. Only the host listener lifecycle lane reaches the tracker; ordinary
//! IPC on those topics is classified here but never delivered to it.

use astrid_events::AstridEvent;
use astrid_events::EventMetadata;
use astrid_events::ipc::{IpcMessage, IpcPayload, Topic};

use super::{
    CallerResolutionError, ConnectionSignal, connection_signal, resolve_connection_principal,
};

#[test]
fn typed_connect_payload_opens() {
    assert_eq!(
        connection_signal("client.v1.connect", &IpcPayload::Connect),
        Some(ConnectionSignal::Opened)
    );
}

#[test]
fn typed_disconnect_payload_closes() {
    let payload = IpcPayload::Disconnect {
        reason: Some("quit".to_string()),
    };
    assert_eq!(
        connection_signal("client.v1.disconnect", &payload),
        Some(ConnectionSignal::Closed {
            reason: Some("quit".to_string())
        })
    );
}

#[test]
fn typed_disconnect_without_reason_closes() {
    let payload = IpcPayload::Disconnect { reason: None };
    assert_eq!(
        connection_signal("client.v1.disconnect", &payload),
        Some(ConnectionSignal::Closed { reason: None })
    );
}

#[test]
fn connected_topic_with_json_payload_opens() {
    // The host socket adapter publishes JSON, so the typed payload is absent
    // and the topic is the open signal.
    let payload = IpcPayload::RawJson(serde_json::json!({ "principal": "alice" }));
    assert_eq!(
        connection_signal("client.v1.connect", &payload),
        Some(ConnectionSignal::Opened)
    );
}

#[test]
fn disconnect_topic_with_json_payload_closes_and_extracts_reason() {
    let payload = IpcPayload::RawJson(serde_json::json!({ "reason": "quit" }));
    assert_eq!(
        connection_signal("client.v1.disconnect", &payload),
        Some(ConnectionSignal::Closed {
            reason: Some("quit".to_string())
        })
    );
}

#[test]
fn disconnect_topic_with_json_payload_without_reason_closes() {
    // Reason is optional — a JSON disconnect with no `reason` key still closes.
    let payload = IpcPayload::RawJson(serde_json::json!({ "principal": "alice" }));
    assert_eq!(
        connection_signal("client.v1.disconnect", &payload),
        Some(ConnectionSignal::Closed { reason: None })
    );
}

#[test]
fn unrelated_client_topic_is_ignored() {
    // Ordinary `client.v1.*` traffic is classified but never delivered to the
    // tracker. These topics are not connection signals.
    let payload = IpcPayload::RawJson(serde_json::json!({ "hello": "world" }));
    assert_eq!(connection_signal("client.v1.heartbeat", &payload), None);
    assert_eq!(connection_signal("client.v1.prompt", &payload), None);
}

#[test]
fn typed_payload_wins_even_on_an_unrelated_topic() {
    // A native producer's typed payload is honoured regardless of topic, so a
    // mismatched topic never suppresses a real connection event.
    assert_eq!(
        connection_signal("some.other.topic", &IpcPayload::Connect),
        Some(ConnectionSignal::Opened)
    );
    assert_eq!(
        connection_signal("some.other.topic", &IpcPayload::Disconnect { reason: None }),
        Some(ConnectionSignal::Closed { reason: None })
    );
}

#[test]
fn missing_connection_principal_maps_to_anonymous_not_default() {
    let message = IpcMessage::new(
        Topic::client_connect(),
        IpcPayload::Connect,
        uuid::Uuid::nil(),
    );
    let principal = resolve_connection_principal(&message).expect("anonymous identity");
    assert_eq!(principal, astrid_core::PrincipalId::anonymous());
    assert_ne!(principal, astrid_core::PrincipalId::default());
}

#[test]
fn malformed_connection_principal_is_ignored_not_defaulted() {
    let message = IpcMessage::new(
        Topic::client_connect(),
        IpcPayload::Connect,
        uuid::Uuid::nil(),
    )
    .with_principal("alice@evil.example");
    assert_eq!(
        resolve_connection_principal(&message),
        Err(CallerResolutionError::Invalid)
    );
}

// ── End-to-end counter balance through the live tracker ──────────────────
//
// The classifier tests above are pure. These drive the real
// `register_connection_tracker` observer against a live `Kernel` event bus,
// publishing the exact `client.v1.connect` / `client.v1.disconnect` shape the
// HOST now emits (it used to come from the capsule-cli proxy). They guard the
// connection-tracker leak fix: connect and disconnect for one connection carry
// the IDENTICAL principal, so the per-principal counter returns to baseline.
//
// The leak this regresses: the proxy published `client.v1.disconnect` AFTER
// the connection closed, so the host stamped it `anonymous` instead of the
// real principal — connect incremented `default` and disconnect decremented
// `anonymous` (a saturating no-op), leaking `+1` per connection. Moving
// emission into the host pairs both events on one verified principal.

/// Publish a host-shaped `client.v1.connect` for `principal` onto the bus.
fn publish_connect(kernel: &crate::Kernel, principal: &str) {
    let message = IpcMessage::new(
        Topic::client_connect(),
        IpcPayload::RawJson(serde_json::json!({})),
        uuid::Uuid::nil(),
    )
    .with_principal(principal);
    assert!(
        kernel.client_lifecycle_publisher().publish(
            &kernel.event_bus,
            EventMetadata::new("test").with_session_id(uuid::Uuid::nil()),
            message,
        ),
        "the kernel bus must accept its own lifecycle publisher"
    );
}

/// Publish a host-shaped `client.v1.disconnect` for `principal` onto the bus.
fn publish_disconnect(kernel: &crate::Kernel, principal: &str) {
    let message = IpcMessage::new(
        Topic::client_disconnect(),
        IpcPayload::RawJson(serde_json::json!({ "reason": "socket closed" })),
        uuid::Uuid::nil(),
    )
    .with_principal(principal);
    assert!(
        kernel.client_lifecycle_publisher().publish(
            &kernel.event_bus,
            EventMetadata::new("test").with_session_id(uuid::Uuid::nil()),
            message,
        ),
        "the kernel bus must accept its own lifecycle publisher"
    );
}

fn publish_lifecycle_noise(kernel: &crate::Kernel) {
    let message = IpcMessage::new(
        Topic::from_raw("client.v1.heartbeat"),
        IpcPayload::RawJson(serde_json::json!({})),
        uuid::Uuid::nil(),
    );
    kernel.event_bus.publish(AstridEvent::Ipc {
        metadata: EventMetadata::new("test").with_session_id(uuid::Uuid::nil()),
        message,
    });
}

/// Poll `cond` until it holds or the attempt budget is exhausted.
async fn wait_until(mut cond: impl FnMut() -> bool) -> bool {
    for _ in 0..2000 {
        if cond() {
            return true;
        }
        tokio::task::yield_now().await;
        astrid_runtime::time::sleep(std::time::Duration::from_millis(1)).await;
    }
    cond()
}

/// N matched connect+disconnect cycles for one verified principal return the
/// global AND per-principal counts to baseline (zero). This is the leak
/// regression: a disconnect that lost its principal would decrement a DIFFERENT
/// key, leaving this principal's count stuck at N.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn matched_cycles_balance_to_baseline_for_verified_principal() {
    /// Matched connect/disconnect cycles to drive through the tracker.
    const CYCLES: usize = 5;

    let dir = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(dir.path());
    let kernel = crate::test_kernel_with_home(home).await;
    super::register_connection_tracker(&kernel);

    let principal = astrid_core::PrincipalId::new("claude-code").unwrap();
    assert_eq!(kernel.total_connection_count(), 0, "baseline");

    for _ in 0..CYCLES {
        publish_connect(&kernel, principal.as_str());
        assert!(
            wait_until(|| kernel.total_connection_count() == 1).await,
            "connect should raise the count to 1"
        );

        publish_disconnect(&kernel, principal.as_str());
        assert!(
            wait_until(|| kernel.total_connection_count() == 0).await,
            "disconnect must return the count to 0 — a leak leaves it at 1"
        );
    }

    assert_eq!(
        kernel.total_connection_count(),
        0,
        "after {CYCLES} matched cycles the global count is back to baseline"
    );
    assert!(
        kernel
            .connections_by_principal()
            .iter()
            .all(|(p, _)| *p != principal),
        "the verified principal must hold no residual connection"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lifecycle_accounting_is_lossless_under_a_broadcast_storm() {
    let dir = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(dir.path());
    let kernel = crate::test_kernel_with_home(home).await;
    super::register_connection_tracker(&kernel);
    kernel.set_ephemeral(true);
    let shutdown = kernel.shutdown_tx.subscribe();

    publish_connect(&kernel, "alice");
    for _ in 0..2_048 {
        publish_lifecycle_noise(&kernel);
    }
    publish_connect(&kernel, "bob");
    for _ in 0..2_048 {
        publish_lifecycle_noise(&kernel);
    }

    publish_disconnect(&kernel, "alice");
    assert_eq!(kernel.total_connection_count(), 1);
    assert!(
        !*shutdown.borrow(),
        "Bob's synchronously recorded lease must survive broadcast overflow"
    );

    publish_disconnect(&kernel, "bob");
    assert_eq!(kernel.total_connection_count(), 0);
    assert!(*shutdown.borrow());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_principal_lifecycle_balances_under_anonymous() {
    let dir = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(dir.path());
    let kernel = crate::test_kernel_with_home(home).await;
    super::register_connection_tracker(&kernel);

    for (topic, expected) in [
        (Topic::client_connect(), 1),
        (Topic::client_disconnect(), 0),
    ] {
        let message = IpcMessage::new(
            topic,
            IpcPayload::RawJson(serde_json::json!({})),
            uuid::Uuid::nil(),
        );
        assert!(
            kernel.client_lifecycle_publisher().publish(
                &kernel.event_bus,
                EventMetadata::new("test").with_session_id(uuid::Uuid::nil()),
                message,
            ),
            "the kernel bus must accept its own lifecycle publisher"
        );
        assert!(
            wait_until(|| kernel.total_connection_count() == expected).await,
            "anonymous lifecycle count should become {expected}"
        );
    }

    assert!(
        kernel
            .connections_by_principal()
            .iter()
            .all(|(principal, _)| *principal != astrid_core::PrincipalId::default()),
        "missing lifecycle identity must never touch the bootstrap principal"
    );
}

/// The historical leak, reproduced as a guard: a connect stamped with the real
/// principal but a disconnect stamped `anonymous` (what the proxy produced
/// post-close) does NOT balance — the real principal stays at 1 while
/// `anonymous` saturates at 0. This asserts the buggy pairing is detectably
/// broken, so the fix (identical-principal pairing) is load-bearing, not
/// incidental.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mismatched_principal_pairing_leaks_as_the_original_bug_did() {
    let dir = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(dir.path());
    let kernel = crate::test_kernel_with_home(home).await;
    super::register_connection_tracker(&kernel);

    publish_connect(&kernel, "claude-code");
    assert!(
        wait_until(|| kernel.total_connection_count() == 1).await,
        "connect raises the count"
    );

    // Disconnect stamped with the WRONG principal (the old anonymous-stamp
    // bug). It decrements `anonymous` (saturating no-op), not `claude-code`.
    let anon = astrid_core::PrincipalId::anonymous();
    publish_disconnect(&kernel, anon.as_str());
    // Give the tracker ample opportunity to process before asserting the leak.
    let _ = wait_until(|| false).await;

    assert_eq!(
        kernel.total_connection_count(),
        1,
        "a principal-mismatched disconnect leaks — claude-code stays at 1"
    );
    assert!(
        kernel
            .connections_by_principal()
            .iter()
            .any(|(p, c)| p.as_str() == "claude-code" && *c == 1),
        "the leak lands on the original (connect) principal"
    );
}

#[tokio::test]
async fn ordinary_ipc_never_mutates_the_listener_connection_count() {
    let dir = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(dir.path());
    let kernel = crate::test_kernel_with_home(home).await;
    super::register_connection_tracker(&kernel);
    kernel.set_ephemeral(true);
    let shutdown = kernel.shutdown_tx.subscribe();

    publish_connect(&kernel, "alice");
    let mut diagnostics = kernel.event_bus.subscribe_topic("client.v1.*");

    for (topic, payload) in [
        (Topic::client_connect(), IpcPayload::Connect),
        (
            Topic::client_disconnect(),
            IpcPayload::RawJson(serde_json::json!({ "reason": "socket closed" })),
        ),
    ] {
        let event = AstridEvent::Ipc {
            metadata: EventMetadata::new("net_client_lifecycle"),
            message: IpcMessage::new(topic, payload, uuid::Uuid::nil()).with_principal("alice"),
        };
        kernel.event_bus.publish(event.clone());
        assert!(diagnostics.try_recv().is_some());
        assert_eq!(kernel.total_connection_count(), 1);
        assert!(!*shutdown.borrow());

        kernel
            .event_bus
            .reserve_publication(event)
            .await
            .unwrap()
            .publish()
            .unwrap();
        assert!(diagnostics.try_recv().is_some());
        assert_eq!(kernel.total_connection_count(), 1);
        assert!(!*shutdown.borrow());
    }

    publish_disconnect(&kernel, "alice");
    assert_eq!(kernel.total_connection_count(), 0);
    assert!(*shutdown.borrow());
}

/// The Wasmtime host socket adapter is a real accounting producer. Replacing
/// its lifecycle helper with an ordinary bus publish leaves this count at zero.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_socket_adapter_lifecycle_moves_the_live_connection_count() {
    let dir = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(dir.path());
    let kernel = crate::test_kernel_with_home(home).await;
    super::register_connection_tracker(&kernel);
    let principal = astrid_core::PrincipalId::new("claude-code").unwrap();

    assert_eq!(kernel.total_connection_count(), 0);
    assert!(astrid_capsule::test_support::publish_host_adapter_opened(
        kernel.client_lifecycle_publisher().as_ref(),
        &kernel.event_bus,
        &principal,
    ));
    assert_eq!(kernel.total_connection_count(), 1);
    assert!(astrid_capsule::test_support::publish_host_adapter_closed(
        kernel.client_lifecycle_publisher().as_ref(),
        &kernel.event_bus,
        &principal,
    ));
    assert_eq!(kernel.total_connection_count(), 0);
}

/// The native uplink listener is a real accounting producer. Replacing its
/// lifecycle helper with an ordinary bus publish leaves this count at zero.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_listener_lifecycle_moves_the_live_connection_count() {
    let dir = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(dir.path());
    let kernel = crate::test_kernel_with_home(home).await;
    super::register_connection_tracker(&kernel);

    assert_eq!(kernel.total_connection_count(), 0);
    assert!(astrid_uplink::test_support::publish_listener_opened(
        kernel.client_lifecycle_publisher().as_ref(),
        &kernel.event_bus,
        "claude-code",
    ));
    assert_eq!(kernel.total_connection_count(), 1);
    assert!(astrid_uplink::test_support::publish_listener_closed(
        kernel.client_lifecycle_publisher().as_ref(),
        &kernel.event_bus,
        "claude-code",
    ));
    assert_eq!(kernel.total_connection_count(), 0);
}
