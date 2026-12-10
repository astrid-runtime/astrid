//! Tests for host-emitted client-connection lifecycle events.
//!
//! These prove the connection-tracker leak fix at the emission boundary: a
//! connect and its matching disconnect carry the IDENTICAL host-verified
//! principal (never `anonymous` for an authenticated connection), so the
//! kernel's per-principal counter — which keys off `IpcMessage.principal` —
//! balances. The end-to-end counter-balance assertion against a live `Kernel`
//! tracker lives in `astrid-kernel` (this crate has no dependency on it); here
//! we assert the wire-level shape the tracker consumes.

use astrid_core::principal::PrincipalId;
use astrid_events::AstridEvent;
use astrid_events::ipc::IpcPayload;

use super::{emit_client_disconnect, register_and_emit_connect};
use crate::engine::wasm::test_fixtures::minimal_host_state;

/// Drain the next `client.v1.*` IPC event off `receiver`, returning its topic
/// and principal. Panics if none arrives — the emission is synchronous, so the
/// event is already queued by the time we poll.
fn next_client_event(receiver: &mut astrid_events::EventReceiver) -> (String, Option<String>) {
    let event = receiver
        .try_recv()
        .expect("a client lifecycle event was emitted");
    match &*event {
        AstridEvent::Ipc { message, .. } => (message.topic.to_string(), message.principal.clone()),
        other => panic!("expected an Ipc event, got {other:?}"),
    }
}

/// Connect emits `client.v1.connect` stamped with the supplied verified
/// principal; the subsequent drop emits `client.v1.disconnect` stamped with the
/// SAME principal — the core invariant: an authenticated connection's
/// disconnect must NOT collapse to `anonymous`.
#[tokio::test]
async fn connect_and_disconnect_stamp_the_same_verified_principal() {
    let state = minimal_host_state(tokio::runtime::Handle::current());
    let mut rx = state.event_bus.subscribe_topic_as("client.v1.*", "test");

    let claude = PrincipalId::new("claude-code").expect("valid principal");
    let rep = 42u32;

    register_and_emit_connect(&state, rep, claude.clone());
    let (connect_topic, connect_principal) = next_client_event(&mut rx);
    assert_eq!(connect_topic, "client.v1.connect");
    assert_eq!(connect_principal.as_deref(), Some("claude-code"));

    emit_client_disconnect(&state, rep);
    let (disconnect_topic, disconnect_principal) = next_client_event(&mut rx);
    assert_eq!(disconnect_topic, "client.v1.disconnect");
    // The whole point of the fix: disconnect carries the identical principal,
    // never `anonymous`.
    assert_eq!(disconnect_principal.as_deref(), Some("claude-code"));
    assert_eq!(connect_principal, disconnect_principal);
}

/// The disconnect payload carries `{"reason":"socket closed"}`, matching the
/// shape the proxy used to emit so the kernel tracker's reason extraction is
/// unchanged.
#[tokio::test]
async fn disconnect_payload_carries_socket_closed_reason() {
    let state = minimal_host_state(tokio::runtime::Handle::current());
    let mut rx = state.event_bus.subscribe_topic_as("client.v1.*", "test");

    let rep = 7u32;
    register_and_emit_connect(&state, rep, PrincipalId::default());
    let _ = rx.try_recv().expect("connect event");

    emit_client_disconnect(&state, rep);
    let event = rx.try_recv().expect("disconnect event");
    let AstridEvent::Ipc { message, .. } = &*event else {
        panic!("expected Ipc event");
    };
    match &message.payload {
        IpcPayload::RawJson(val) => {
            assert_eq!(
                val.get("reason").and_then(|r| r.as_str()),
                Some("socket closed")
            );
        },
        other => panic!("expected RawJson payload, got {other:?}"),
    }
}

/// A legacy/unauthenticated connection balances on the reserved `anonymous`
/// identity — connect AND disconnect both stamp `anonymous`, so the pair still
/// nets to zero on a single principal.
#[tokio::test]
async fn anonymous_connection_balances_on_anonymous() {
    let state = minimal_host_state(tokio::runtime::Handle::current());
    let mut rx = state.event_bus.subscribe_topic_as("client.v1.*", "test");

    let rep = 3u32;
    let anon = PrincipalId::anonymous();
    register_and_emit_connect(&state, rep, anon.clone());
    let (_, connect_principal) = next_client_event(&mut rx);
    assert_eq!(connect_principal.as_deref(), Some(anon.as_str()));

    emit_client_disconnect(&state, rep);
    let (_, disconnect_principal) = next_client_event(&mut rx);
    assert_eq!(disconnect_principal.as_deref(), Some(anon.as_str()));
}

/// Dropping a rep that was never registered (an outbound TCP stream, or a
/// non-net resource) emits NOTHING — a capsule-dialed socket must never move
/// the client connection counter.
#[tokio::test]
async fn unregistered_rep_drop_emits_nothing() {
    let state = minimal_host_state(tokio::runtime::Handle::current());
    let mut rx = state.event_bus.subscribe_topic_as("client.v1.*", "test");

    // Never registered via `register_and_emit_connect`.
    emit_client_disconnect(&state, 999u32);
    assert!(
        rx.try_recv().is_none(),
        "dropping an unregistered (outbound/non-client) rep must not emit a disconnect"
    );
}

/// The registry entry is removed on disconnect, so a second drop of the same
/// rep is a silent no-op (idempotent) and cannot double-decrement the counter.
#[tokio::test]
async fn disconnect_is_idempotent_after_entry_removed() {
    let state = minimal_host_state(tokio::runtime::Handle::current());
    let mut rx = state.event_bus.subscribe_topic_as("client.v1.*", "test");

    let rep = 11u32;
    register_and_emit_connect(&state, rep, PrincipalId::default());
    let _ = rx.try_recv().expect("connect");
    emit_client_disconnect(&state, rep);
    let _ = rx.try_recv().expect("first disconnect");

    // Second drop of the same rep: entry already gone, no further emission.
    emit_client_disconnect(&state, rep);
    assert!(
        rx.try_recv().is_none(),
        "a second disconnect for an already-removed rep must not emit"
    );
}

#[tokio::test]
async fn clearing_a_resource_table_disconnects_only_its_own_clients() {
    use crate::engine::wasm::pool::clear_on_return;

    let mut first = minimal_host_state(tokio::runtime::Handle::current());
    let mut second = minimal_host_state(tokio::runtime::Handle::current());
    second.event_bus = first.event_bus.clone();
    second.client_lifecycle.clone_from(&first.client_lifecycle);
    let mut rx = first.event_bus.subscribe_topic_as("client.v1.*", "test");
    let first_rep = first.resource_table.push(()).unwrap().rep();
    let second_rep = second.resource_table.push(()).unwrap().rep();
    assert_eq!(first_rep, second_rep);
    for (state, rep, name) in [(&first, first_rep, "alice"), (&second, second_rep, "bob")] {
        let principal = PrincipalId::new(name).unwrap();
        state.bind_connection_principal(rep, principal.clone(), None);
        register_and_emit_connect(state, rep, principal);
        assert_eq!(
            next_client_event(&mut rx),
            ("client.v1.connect".into(), Some(name.into()))
        );
    }
    clear_on_return(&mut first, true);
    assert_eq!(
        next_client_event(&mut rx),
        ("client.v1.disconnect".into(), Some("alice".into()))
    );
    assert!(first.connection_principals.is_empty());
    assert_eq!(
        second
            .connection_principals
            .get(&second_rep)
            .unwrap()
            .principal
            .as_str(),
        "bob"
    );
    clear_on_return(&mut first, true);
    assert!(rx.try_recv().is_none());
    clear_on_return(&mut second, true);
    assert_eq!(
        next_client_event(&mut rx),
        ("client.v1.disconnect".into(), Some("bob".into()))
    );
}

/// Discarding a Store must release an unsigned connection that never went
/// through a resource-table reset. The synchronous lifecycle observer is the
/// accounting lane; a broadcast-only check would miss a publisher that no
/// longer reaches it.
#[tokio::test]
async fn dropping_a_store_releases_an_unsigned_adapter_connection() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicIsize, Ordering};

    let (bus, publisher, registration) = astrid_events::EventBus::with_client_lifecycle(128);
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    state.event_bus = bus;
    state.client_lifecycle = Some(Arc::clone(&publisher));
    let net = Arc::new(AtomicIsize::new(0));
    let seen = Arc::clone(&net);
    registration.observe("unsigned-store-discard", move |event| {
        let astrid_events::AstridEvent::Ipc { message, .. } = event else {
            return;
        };
        let delta = match message.topic.as_str() {
            "client.v1.connect" => 1,
            "client.v1.disconnect" => -1,
            _ => 0,
        };
        seen.fetch_add(delta, Ordering::Relaxed);
    });

    register_and_emit_connect(
        &state,
        42,
        PrincipalId::new("claude-code").expect("valid principal"),
    );
    assert_eq!(net.load(Ordering::Relaxed), 1);
    drop(state);
    assert_eq!(net.load(Ordering::Relaxed), 0);
}

/// Production load copies the context publisher into every store it builds.
/// A hand-built `HostState` does not exercise that copy: dropping either
/// clone leaves this connect off the accounting observer.
#[tokio::test]
async fn context_publisher_reaches_the_store_built_by_load() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::engine::ExecutionEngine;
    use crate::engine::wasm::WasmEngine;

    let wasm = wat::parse_str("(component)").expect("component");
    let capsule_dir = tempfile::tempdir().expect("capsule dir");
    let workspace = tempfile::tempdir().expect("workspace");
    std::fs::write(
        capsule_dir.path().join("Capsule.toml"),
        "[package]\nname = \"lifecycle-handoff\"\nversion = \"1.0.0\"\n\n[[component]]\nid = \"main\"\nfile = \"component.wasm\"\n",
    )
    .expect("manifest");
    std::fs::write(capsule_dir.path().join("component.wasm"), &wasm).expect("component");
    let wasm_hash = blake3::hash(&wasm).to_hex().to_string();
    std::fs::write(
        capsule_dir.path().join("meta.json"),
        serde_json::json!({"wasm_hash": wasm_hash}).to_string(),
    )
    .expect("metadata");
    std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(workspace.path())
        .status()
        .expect("git init keeps load off the operator home");

    let manifest = crate::discovery::load_manifest(&capsule_dir.path().join("Capsule.toml"))
        .expect("manifest loads");
    let limits = crate::engine::wasm::limits::CapsuleRuntimeLimits {
        instance_pool_size: 2,
        ..crate::engine::wasm::limits::CapsuleRuntimeLimits::default()
    };
    let mut engine = WasmEngine::new(
        manifest,
        capsule_dir.path().to_path_buf(),
        crate::FuelLedger::default(),
        crate::FuelRateLimiter::default(),
        crate::MemoryLedger::default(),
        limits,
        crate::engine::wasm::limits::HttpLimits::default(),
    );
    let (bus, publisher, registration) = astrid_events::EventBus::with_client_lifecycle(128);
    let hits = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&hits);
    registration.observe("context-store-handoff", move |event| {
        let astrid_events::AstridEvent::Ipc { message, .. } = event else {
            return;
        };
        if message.topic.as_str() == "client.v1.connect" {
            seen.fetch_add(1, Ordering::Relaxed);
        }
    });
    let kv = astrid_storage::ScopedKvStore::new(
        Arc::new(astrid_storage::MemoryKvStore::new()),
        "lifecycle-handoff",
    )
    .expect("kv");
    let ctx = crate::context::CapsuleContext::new(
        PrincipalId::new("lifecycle-handoff").expect("principal"),
        workspace.path().to_path_buf(),
        None,
        kv,
        Arc::new(bus),
        None,
    )
    .with_client_lifecycle(publisher);
    engine.load(&ctx).await.expect("production factory loads");
    let (state, _other) = engine
        .pool
        .as_ref()
        .expect("pooled capsule")
        .two_factory_states();
    let principal = PrincipalId::new("claude-code").expect("principal");
    register_and_emit_connect(&state, 7, principal.clone());
    assert_eq!(hits.load(Ordering::Relaxed), 1);
    assert_eq!(
        state
            .client_connections
            .get(&7)
            .expect("recorded connect")
            .as_str(),
        principal.as_str()
    );
    drop(state);
    engine.unload().await.expect("unload");
}

/// A publisher issued by another bus is refused. The connection is not
/// recorded, so a later disconnect or resource-table reset has nothing to
/// publish.
#[tokio::test]
async fn refused_unsigned_connect_stays_out_of_the_map() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::engine::wasm::pool::clear_on_return;

    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    let (bus, _publisher, registration) = astrid_events::EventBus::with_client_lifecycle(8);
    let (_foreign_bus, foreign, _foreign_registration) =
        astrid_events::EventBus::with_client_lifecycle(8);
    let hits = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&hits);
    registration.observe("unsigned-connect-refusal", move |event| {
        if matches!(event, astrid_events::AstridEvent::Ipc { .. }) {
            seen.fetch_add(1, Ordering::Relaxed);
        }
    });
    state.event_bus = bus;
    state.client_lifecycle = Some(foreign);
    let mut rx = state.event_bus.subscribe_topic_as("client.v1.*", "test");
    let principal = PrincipalId::new("claude-code").expect("valid principal");

    register_and_emit_connect(&state, 42, principal);
    assert!(
        state.client_connections.is_empty(),
        "a refused connect must not be recorded"
    );
    emit_client_disconnect(&state, 42);
    clear_on_return(&mut state, true);
    assert_eq!(hits.load(Ordering::Relaxed), 0);
    assert!(rx.try_recv().is_none());
    assert!(state.client_connections.is_empty());
}
