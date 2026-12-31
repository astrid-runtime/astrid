//! Bind / quota / shared-listener tests for `astrid:net` host TCP.
//!
//! Split out of `mod.rs` to stay under the 1000-line CI cap.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use super::*;
use crate::engine::wasm::bindings::astrid::net::host::{Host as _, HostTcpListener};
use crate::engine::wasm::host_state::HostState;
use crate::engine::wasm::test_fixtures::minimal_host_state;

#[tokio::test(flavor = "multi_thread")]
async fn lookup_host_returns_ip_literals_without_a_port() {
    let mut state = minimal_host_state(tokio::runtime::Handle::current());

    for ip in ["1.1.1.1", "2606:4700:4700::1111"] {
        // Numeric inputs exercise the host import without querying external DNS.
        assert_eq!(state.lookup_host(ip.into()).unwrap(), [ip]);
    }
}

#[tokio::test]
async fn outbound_tcp_refuses_retired_principal_before_waiting_for_capacity() {
    use crate::engine::wasm::PrincipalInvocationTracker;

    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    let tracker = Arc::new(PrincipalInvocationTracker::default());
    let principal = state.effective_principal();
    tracker.retire(&principal);
    state.principal_invocations = Some(tracker);

    assert!(matches!(
        state.connect_tcp("1.1.1.1".into(), 443),
        Err(ErrorCode::CapabilityDenied)
    ));
}

struct PendingTcpManifest(tokio::sync::Notify);

#[async_trait::async_trait]
impl crate::security::CapsuleSecurityGate for PendingTcpManifest {
    async fn check_http_request(&self, _: &str, _: &str, _: &str) -> Result<(), String> {
        unreachable!()
    }

    async fn check_file_read(
        &self,
        _: &str,
        _: &str,
        _: Option<&std::path::Path>,
    ) -> Result<(), String> {
        unreachable!()
    }

    async fn check_file_write(
        &self,
        _: &str,
        _: &str,
        _: Option<&std::path::Path>,
    ) -> Result<(), String> {
        unreachable!()
    }

    async fn check_host_process(&self, _: &str, _: &str) -> Result<(), String> {
        unreachable!()
    }

    async fn check_net_connect(&self, _: &str, _: &str, _: u16) -> Result<(), String> {
        self.0.notify_one();
        // Bound the test even if the host stops responding to cancellation.
        tokio::time::sleep(std::time::Duration::from_secs(10)).await;
        Err("test authorization timed out".into())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn outbound_tcp_manifest_wait_releases_principal_guard_after_cancel() {
    use crate::engine::wasm::PrincipalInvocationTracker;
    use crate::engine::wasm::host::audit_sink_tests::{
        CapturedEvent, CapturedOutcome, state_with_sink,
    };

    let (mut state, sink) = state_with_sink(tokio::runtime::Handle::current());
    let instance_cancel = state.cancel_token.clone();
    state.invocation_cancel_token = Some(instance_cancel.child_token());
    let gate = Arc::new(PendingTcpManifest(tokio::sync::Notify::new()));
    state.security = Some(gate.clone());
    let tracker = Arc::new(PrincipalInvocationTracker::default());
    state.principal_invocations = Some(Arc::clone(&tracker));
    let principal = state.effective_principal();
    let cancel = state.effective_cancel_token();
    let dial = tokio::task::spawn_blocking(move || state.connect_tcp("1.1.1.1".into(), 443));
    let span = std::time::Duration::from_secs(5);
    tokio::time::timeout(span, gate.0.notified()).await.unwrap();

    tracker.retire(&principal);
    let mut drained = Box::pin(tracker.wait_for_quiescence(&principal));
    let drained_early = tokio::select! {
        biased;
        () = &mut drained => true,
        () = std::future::ready(()) => false,
    };
    cancel.cancel();
    let result = tokio::time::timeout(span, dial).await.unwrap().unwrap();

    assert!(
        !drained_early,
        "manifest authorization must retain the principal guard"
    );
    assert!(matches!(result, Err(ErrorCode::Closed)));
    assert!(!instance_cancel.is_cancelled());
    let records = sink.snapshot();
    assert!(
        matches!(
            records.as_slice(),
            [(actor, CapturedEvent::NetConnect(host, 443), CapturedOutcome::Denied(reason))]
                if *actor == principal && host == "1.1.1.1"
                    && reason == "cancelled while waiting for manifest authorization"
        ),
        "{records:?}"
    );
    tokio::time::timeout(span, drained).await.unwrap();
}

#[tokio::test]
async fn udp_stub_pollable_and_destructor_preserve_unrelated_resources() {
    use super::net::{HostUdpSocket, UdpSocket};
    use crate::engine::wasm::bindings::astrid::io::poll::HostPollable;

    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    let unrelated = state.resource_table.push(String::from("keep")).unwrap();
    HostUdpSocket::drop(&mut state, Resource::new_own(unrelated.rep())).unwrap();
    assert_eq!(state.resource_table.get(&unrelated).unwrap(), "keep");

    let chosen = state.resource_table.push(UdpSocketSlot).unwrap();
    let peer = state.resource_table.push(UdpSocketSlot).unwrap();
    let socket = Resource::<UdpSocket>::new_borrow(chosen.rep());
    let child = HostUdpSocket::subscribe_readable(&mut state, socket).unwrap();
    HostPollable::drop(&mut state, child).unwrap();
    HostUdpSocket::drop(&mut state, Resource::new_borrow(chosen.rep())).unwrap();
    assert!(state.resource_table.get(&chosen).is_ok());
    let dependent = state
        .resource_table
        .push_child("dependent", &chosen)
        .unwrap();
    HostUdpSocket::drop(&mut state, Resource::new_own(chosen.rep())).unwrap();
    assert!(state.resource_table.get(&chosen).is_ok());
    assert_eq!(state.resource_table.delete(dependent).unwrap(), "dependent");
    HostUdpSocket::drop(&mut state, Resource::new_own(chosen.rep())).unwrap();

    assert!(state.resource_table.get(&chosen).is_err());
    assert!(state.resource_table.delete(peer).is_ok());
    assert!(state.resource_table.delete(unrelated).is_ok());
    assert!(state.resource_table.is_empty());
}

#[tokio::test]
async fn tcp_stub_halves_are_closed_and_release_their_exact_entries() {
    use super::net::HostTcpStream;
    use crate::engine::wasm::bindings::astrid::io::streams::{HostInputStream, HostOutputStream};
    use wasmtime_wasi::p2::{DynInputStream, DynOutputStream, StreamError};

    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    let unrelated = state.resource_table.push("keep").unwrap();
    // Disabled halves do not need to resolve the source socket.
    let source = || Resource::<TcpStream>::new_borrow(u32::MAX);
    let read = HostTcpStream::read_stream(&mut state, source()).unwrap();
    let write = HostTcpStream::write_stream(&mut state, source()).unwrap();
    let input = Resource::<DynInputStream>::new_borrow(read.rep());
    let output = Resource::<DynOutputStream>::new_borrow(write.rep());

    assert!(matches!(
        state.resource_table.get_mut(&input).unwrap().read(1),
        Err(StreamError::Closed)
    ));
    let writer = state.resource_table.get_mut(&output).unwrap();
    assert!(matches!(writer.check_write(), Err(StreamError::Closed)));
    assert!(matches!(
        writer.write(bytes::Bytes::from_static(b"data")),
        Err(StreamError::Closed)
    ));
    assert!(matches!(writer.flush(), Err(StreamError::Closed)));

    HostInputStream::drop(&mut state, read).await.unwrap();
    HostOutputStream::drop(&mut state, write).await.unwrap();
    assert!(state.resource_table.get(&input).is_err());
    assert!(state.resource_table.get(&output).is_err());
    assert_eq!(state.resource_table.delete(unrelated).unwrap(), "keep");
    assert!(state.resource_table.is_empty());
}

#[test]
fn unavailable_udp_calls_return_capability_denied() {
    use super::net::{HostUdpSocket, UdpSocket};

    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let mut state = minimal_host_state(runtime.handle().clone());
    let socket = || Resource::<UdpSocket>::new_borrow(u32::MAX);

    assert!(matches!(
        state.udp_bind("127.0.0.1".into(), 0),
        Err(ErrorCode::CapabilityDenied)
    ));
    assert!(matches!(
        state.send_to(socket(), vec![1], "127.0.0.1".into(), 9),
        Err(ErrorCode::CapabilityDenied)
    ));
    assert!(matches!(
        state.recv_from(socket(), 1),
        Err(ErrorCode::CapabilityDenied)
    ));
    assert!(matches!(
        HostUdpSocket::connect(&mut state, socket(), "127.0.0.1".into(), 9),
        Err(ErrorCode::CapabilityDenied)
    ));
    assert!(matches!(
        HostUdpSocket::disconnect(&mut state, socket()),
        Err(ErrorCode::CapabilityDenied)
    ));
    assert!(matches!(
        HostUdpSocket::send(&mut state, socket(), vec![1]),
        Err(ErrorCode::CapabilityDenied)
    ));
    assert!(matches!(
        HostUdpSocket::recv(&mut state, socket(), 1),
        Err(ErrorCode::CapabilityDenied)
    ));
    assert!(matches!(
        HostUdpSocket::peer_addr(&mut state, socket()),
        Err(ErrorCode::CapabilityDenied)
    ));
    assert!(matches!(
        HostUdpSocket::set_read_timeout(&mut state, socket(), Some(10)),
        Err(ErrorCode::CapabilityDenied)
    ));
    assert!(matches!(
        HostUdpSocket::local_addr(&mut state, socket()),
        Err(ErrorCode::CapabilityDenied)
    ));
}

#[test]
fn unix_listener_drop_removes_only_its_owned_slot() {
    use super::net::HostUnixListener;

    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let mut state = minimal_host_state(runtime.handle().clone());
    let listener = state.bind_unix().unwrap();
    let unrelated = state.resource_table.push("keep").unwrap();
    let chosen = Resource::<UnixListenerSlot>::new_borrow(listener.rep());

    HostUnixListener::drop(&mut state, Resource::new_own(unrelated.rep())).unwrap();
    assert_eq!(state.resource_table.get(&unrelated).unwrap(), &"keep");
    HostUnixListener::drop(&mut state, Resource::new_borrow(listener.rep())).unwrap();
    assert!(state.resource_table.get(&chosen).is_ok());
    // An id that names no row is a successful no-op and removes nothing.
    const ABSENT: u32 = 9_999;
    assert!(
        state
            .resource_table
            .get(&Resource::<UnixListenerSlot>::new_borrow(ABSENT))
            .is_err()
    );
    HostUnixListener::drop(&mut state, Resource::new_own(ABSENT)).unwrap();
    assert_eq!(state.resource_table.get(&unrelated).unwrap(), &"keep");
    assert!(state.resource_table.get(&chosen).is_ok());
    HostUnixListener::drop(&mut state, listener).unwrap();
    assert!(state.resource_table.get(&chosen).is_err());
    assert_eq!(state.resource_table.delete(unrelated).unwrap(), "keep");
    assert!(state.resource_table.is_empty());
}

#[test]
fn max_active_streams_pinned() {
    assert_eq!(MAX_ACTIVE_STREAMS, 8);
    assert_eq!(MAX_ACTIVE_TCP_LISTENERS, 4);
}

#[tokio::test(flavor = "multi_thread")]
async fn tcp_listener_quota_is_independent_and_released_on_drop() {
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    let mut listeners = Vec::new();
    for _ in 0..MAX_ACTIVE_TCP_LISTENERS {
        listeners.push(state.bind_tcp("127.0.0.1".into(), 0).unwrap());
    }
    assert!(matches!(
        state.bind_tcp("127.0.0.1".into(), 0),
        Err(ErrorCode::Quota)
    ));

    let released = listeners.pop().unwrap();
    HostTcpListener::drop(&mut state, released).unwrap();
    let replacement = state.bind_tcp("127.0.0.1".into(), 0).unwrap();
    HostTcpListener::drop(&mut state, replacement).unwrap();
    for listener in listeners {
        HostTcpListener::drop(&mut state, listener).unwrap();
    }
    assert_eq!(state.tcp_listener_count.load(Ordering::Acquire), 0);
}

/// #1231: the N worker Stores of one run-loop capsule must land on ONE
/// bound socket, not N. Models the real load path, where `shared_listeners`
/// and `tcp_listener_count` are created once per capsule and cloned into
/// every worker's HostState.
///
/// Asserts the quota too, because the obvious implementation charges the
/// listener quota per worker: `bind_workers = 8` would then burn 8 of
/// MAX_ACTIVE_TCP_LISTENERS (which is 4) for a single real listener, and a
/// capsule that binds one port could not start at all.
/// A concrete free port, the way a manifest declares one. Sharing is only
/// defined for a concrete port — port 0 means "any ephemeral port", so two
/// such requests are different addresses and never dedupe.
fn free_port() -> u16 {
    let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("probe bind");
    let port = probe.local_addr().expect("probe addr").port();
    drop(probe);
    port
}

/// Load-path N>1 worker Stores set `share_tcp_listeners` so a concrete port
/// is cloned from the shared registry instead of racing the OS bind.
fn worker_host_state(handle: tokio::runtime::Handle) -> HostState {
    let mut state = minimal_host_state(handle);
    state.share_tcp_listeners = true;
    state
}

#[tokio::test(flavor = "multi_thread")]
async fn worker_stores_dedupe_onto_one_bound_socket() {
    let port = free_port();
    let handle = tokio::runtime::Handle::current();
    let mut worker_a = worker_host_state(handle.clone());
    let mut worker_b = worker_host_state(handle);
    // Same capsule ⇒ shared registry and shared quota counter.
    worker_b.shared_listeners = Arc::clone(&worker_a.shared_listeners);
    worker_b.tcp_listener_count = Arc::clone(&worker_a.tcp_listener_count);

    let a = worker_a.bind_tcp("127.0.0.1".into(), port).unwrap();
    let b = worker_b.bind_tcp("127.0.0.1".into(), port).unwrap();

    assert_eq!(
        worker_a.shared_listeners.len(),
        1,
        "both workers must observe ONE registry entry for the address"
    );
    assert_eq!(
        worker_a.tcp_listener_count.load(Ordering::Acquire),
        1,
        "the quota bounds OS listeners, and there is exactly one"
    );

    HostTcpListener::drop(&mut worker_a, a).unwrap();
    HostTcpListener::drop(&mut worker_b, b).unwrap();
    assert_eq!(
        worker_a.shared_listeners.len(),
        0,
        "last slot drop must evict the registry so the OS socket closes"
    );
    assert_eq!(worker_a.tcp_listener_count.load(Ordering::Acquire), 0);
}

/// The registry key is the NORMALIZED host. `bind_tcp` rewrites `localhost`
/// to a loopback literal (local name service is mutable host config and may
/// not resolve to loopback), so the rewrite has to happen BEFORE the key is
/// taken — otherwise one worker saying `localhost` and another saying
/// `127.0.0.1` produce two entries and race for the same OS port, which on
/// macOS is an EADDRINUSE failure rather than a second socket.
#[tokio::test(flavor = "multi_thread")]
async fn localhost_and_loopback_literal_share_one_registry_entry() {
    let port = free_port();
    let handle = tokio::runtime::Handle::current();
    let mut worker_a = worker_host_state(handle.clone());
    let mut worker_b = worker_host_state(handle);
    worker_b.shared_listeners = Arc::clone(&worker_a.shared_listeners);
    worker_b.tcp_listener_count = Arc::clone(&worker_a.tcp_listener_count);

    let a = worker_a.bind_tcp("localhost".into(), port).unwrap();
    let b = worker_b.bind_tcp("127.0.0.1".into(), port).unwrap();

    assert_eq!(
        worker_a.shared_listeners.len(),
        1,
        "`localhost` and `127.0.0.1` are the same address and must share one entry"
    );
    assert!(
        worker_a
            .shared_listeners
            .contains_key(&("127.0.0.1".to_string(), port)),
        "the registry must be keyed on the normalized literal, never on `localhost`"
    );

    HostTcpListener::drop(&mut worker_a, a).unwrap();
    HostTcpListener::drop(&mut worker_b, b).unwrap();
    assert_eq!(worker_a.shared_listeners.len(), 0);
    assert_eq!(worker_a.tcp_listener_count.load(Ordering::Acquire), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn last_slot_drop_closes_os_socket_so_rebind_succeeds() {
    let port = free_port();
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    let first = state.bind_tcp("127.0.0.1".into(), port).unwrap();
    HostTcpListener::drop(&mut state, first).unwrap();
    assert_eq!(
        state.shared_listeners.len(),
        0,
        "N=1 never enters the shared registry"
    );
    assert_eq!(state.tcp_listener_count.load(Ordering::Acquire), 0);
    let rebound = state
        .bind_tcp("127.0.0.1".into(), port)
        .expect("same concrete port must be bindable after last drop");
    HostTcpListener::drop(&mut state, rebound).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn binder_first_drop_keeps_quota_until_last_live_slot() {
    let port = free_port();
    let handle = tokio::runtime::Handle::current();
    let mut binder = worker_host_state(handle.clone());
    let mut sibling = worker_host_state(handle.clone());
    sibling.shared_listeners = Arc::clone(&binder.shared_listeners);
    sibling.tcp_listener_count = Arc::clone(&binder.tcp_listener_count);

    let binder_slot = binder.bind_tcp("127.0.0.1".into(), port).unwrap();
    let sibling_slot = sibling.bind_tcp("127.0.0.1".into(), port).unwrap();
    HostTcpListener::drop(&mut binder, binder_slot).unwrap();
    assert_eq!(
        binder.tcp_listener_count.load(Ordering::Acquire),
        1,
        "quota tracks the live socket, not the binder slot"
    );
    assert_eq!(binder.shared_listeners.len(), 1);

    let mut outsider = minimal_host_state(handle);
    assert!(
        matches!(
            outsider.bind_tcp("127.0.0.1".into(), port),
            Err(ErrorCode::AddressInUse)
        ),
        "sibling still holds the OS socket after binder-first drop"
    );

    HostTcpListener::drop(&mut sibling, sibling_slot).unwrap();
    assert_eq!(binder.tcp_listener_count.load(Ordering::Acquire), 0);
    assert_eq!(binder.shared_listeners.len(), 0);
    let rebound = outsider
        .bind_tcp("127.0.0.1".into(), port)
        .expect("port is free after last live slot drops");
    HostTcpListener::drop(&mut outsider, rebound).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn n1_double_bind_on_same_host_state_is_address_in_use() {
    let port = free_port();
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    assert!(
        !state.share_tcp_listeners,
        "minimal_host_state models N=1 / interceptor HostState"
    );
    let first = state.bind_tcp("127.0.0.1".into(), port).unwrap();
    assert_eq!(
        state.shared_listeners.len(),
        0,
        "N=1 must not insert into shared_listeners"
    );
    assert!(
        matches!(
            state.bind_tcp("127.0.0.1".into(), port),
            Err(ErrorCode::AddressInUse)
        ),
        "N=1 must attempt a real OS bind; a second bind on the same HostState must not clone the socket"
    );
    HostTcpListener::drop(&mut state, first).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn pooled_interceptor_instances_do_not_share_a_concrete_port() {
    let port = free_port();
    let handle = tokio::runtime::Handle::current();
    let mut first = minimal_host_state(handle.clone());
    let mut second = minimal_host_state(handle);
    second.tcp_listener_count = Arc::clone(&first.tcp_listener_count);
    // Deliberately do NOT clone shared_listeners: interceptor / non-worker
    // pool instances each get a fresh map.
    let first_slot = first.bind_tcp("127.0.0.1".into(), port).unwrap();
    assert!(
        matches!(
            second.bind_tcp("127.0.0.1".into(), port),
            Err(ErrorCode::AddressInUse)
        ),
        "two pooled instances must not clone one concrete-port socket"
    );
    HostTcpListener::drop(&mut first, first_slot).unwrap();
    let second_slot = second
        .bind_tcp("127.0.0.1".into(), port)
        .expect("second instance can bind after the first closes");
    HostTcpListener::drop(&mut second, second_slot).unwrap();
}

#[test]
fn public_store_count_excludes_other_pending_reservations() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let mut state = minimal_host_state(runtime.handle().clone());

    assert!(state.reserve_net_stream());
    state
        .capsule_net_stream_count
        .fetch_add(1, Ordering::AcqRel);
    state.local_net_stream_count.fetch_add(1, Ordering::AcqRel);
    assert_eq!(state.net_stream_count, 1);

    state.release_net_stream();
    assert_eq!(state.net_stream_count, 0);
    state.claim_reserved_net_stream();
    assert_eq!(state.net_stream_count, 1);
    assert_eq!(state.capsule_net_stream_count.load(Ordering::Acquire), 1);
    assert_eq!(state.local_net_stream_count.load(Ordering::Acquire), 1);
}

#[test]
fn public_store_count_excludes_existing_pending_on_direct_reserve() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let mut state = minimal_host_state(runtime.handle().clone());

    state
        .capsule_net_stream_count
        .fetch_add(1, Ordering::AcqRel);
    state.local_net_stream_count.fetch_add(1, Ordering::AcqRel);
    assert_eq!(state.net_stream_count, 0);

    assert!(state.reserve_net_stream());
    assert_eq!(state.net_stream_count, 1);
    state.claim_reserved_net_stream();
    assert_eq!(state.net_stream_count, 2);
    assert_eq!(state.capsule_net_stream_count.load(Ordering::Acquire), 2);
    assert_eq!(state.local_net_stream_count.load(Ordering::Acquire), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn localhost_binds_a_concrete_loopback_address() {
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    let listener = state.bind_tcp("localhost".into(), 0).unwrap();
    let local = state
        .local_addr(Resource::new_borrow(listener.rep()))
        .unwrap();
    let addr: std::net::SocketAddr = local.parse().unwrap();
    assert!(addr.ip().is_loopback());
    assert_ne!(addr.port(), 0);
    HostTcpListener::drop(&mut state, listener).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn nonloopback_bind_is_refused_before_a_listener_is_charged() {
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    let result = state.bind_tcp("192.0.2.1".into(), 0);
    assert!(matches!(result, Err(ErrorCode::AirlockRejected)));
    assert_eq!(state.tcp_listener_count.load(Ordering::Acquire), 0);
    assert!(state.shared_listeners.is_empty());
}

#[test]
fn validate_host_accepts_normal_names() {
    assert!(validate_host("example.com").is_ok());
    assert!(validate_host("fulcrum.unicity.network").is_ok());
    assert!(validate_host("127.0.0.1").is_ok());
    assert!(validate_host("::1").is_ok());
}

#[test]
fn validate_host_rejects_empty() {
    assert!(validate_host("").is_err());
}

#[test]
fn validate_host_rejects_null_bytes() {
    assert!(validate_host("evil\0.com").is_err());
}

#[test]
fn validate_host_rejects_overlength() {
    let long = "a".repeat(256);
    assert!(validate_host(&long).is_err());
}

#[test]
fn validate_host_accepts_max_length() {
    let max = "a".repeat(255);
    assert!(validate_host(&max).is_ok());
}

#[test]
fn loopback_bind_host_accepts_loopback() {
    assert!(bind_target("127.0.0.1", 0).is_some());
    assert!(bind_target("127.0.0.5", 0).is_some());
    assert!(bind_target("::1", 0).is_some());
    assert!(bind_target("localhost", 0).is_some());
    assert!(bind_target("LOCALHOST", 0).is_some());
}

#[test]
fn loopback_bind_host_rejects_non_loopback() {
    assert!(bind_target("0.0.0.0", 0).is_none());
    assert!(bind_target("192.168.1.10", 0).is_none());
    assert!(bind_target("8.8.8.8", 0).is_none());
    assert!(bind_target("::", 0).is_none());
    // A hostname other than localhost is refused (not resolved).
    assert!(bind_target("example.com", 0).is_none());
    assert!(bind_target("", 0).is_none());
}

#[test]
fn dns_disclosure_keeps_admitted_addresses_in_resolver_order() {
    let first: std::net::SocketAddr = "1.1.1.1:0".parse().unwrap();
    let second: std::net::SocketAddr = "[2606:4700:4700::1111]:0".parse().unwrap();
    let local = "127.0.0.1:0".parse::<std::net::SocketAddr>().unwrap();
    let mut expected = vec![
        second.ip().to_string(),
        first.ip().to_string(),
        second.ip().to_string(),
    ];
    // The native airlock has an operator-controlled development bypass.
    if is_safe_ip(local.ip()) {
        expected.insert(1, local.ip().to_string());
    }
    assert_eq!(
        stream::disclose_dns_answers(&[second, local, first, second]),
        expected,
    );
    assert!(stream::disclose_dns_answers(&[]).is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn dns_live_caller_gets_addresses_and_releases_admission() {
    let temporary = tempfile::tempdir().unwrap();
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    let key =
        crate::engine::wasm::test_fixtures::register_stream_caller(&mut state, temporary.path());
    let tracker = Arc::new(crate::engine::wasm::PrincipalInvocationTracker::default());
    state.principal_invocations = Some(Arc::clone(&tracker));
    let principal = state.effective_principal();

    // A numeric public address exercises native resolution without external DNS.
    assert_eq!(state.lookup_host("1.1.1.1".into()).unwrap(), ["1.1.1.1"]);
    assert_eq!(tracker.active(&principal), 0);
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        state.device_sessions.retire(&principal, &key),
    )
    .await
    .unwrap()
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn dns_retired_principal_is_denied_before_resolver_dispatch() {
    use crate::engine::wasm::PrincipalInvocationTracker;

    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    let tracker = Arc::new(PrincipalInvocationTracker::default());
    let principal = state.effective_principal();
    tracker.retire(&principal);
    state.principal_invocations = Some(tracker);

    assert!(matches!(
        state.lookup_host("1.1.1.1".into()),
        Err(ErrorCode::CapabilityDenied)
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn dns_cancellation_on_resolver_completion_refuses_disclosure() {
    let state = minimal_host_state(tokio::runtime::Handle::current());
    let cancel = state.effective_cancel_token();
    let result = stream::lookup_dns(&state, &cancel, None, |_work| async {
        cancel.cancel();
        Ok(vec!["1.1.1.1:0".parse().unwrap()])
    });

    assert!(matches!(result, Err(ErrorCode::Closed)));
}

#[tokio::test(flavor = "multi_thread")]
async fn dns_alias_rebinding_stops_a_pending_resolver_before_its_next_poll() {
    let state = minimal_host_state(tokio::runtime::Handle::current());
    let principal = state.effective_principal();
    let directory = state.principal_directory.clone();
    let original = directory.uid_for(&principal).unwrap();
    let (started, observed) = tokio::sync::oneshot::channel();
    let (resume, resumed) = tokio::sync::oneshot::channel();
    let rename = tokio::spawn(async move {
        observed.await.unwrap();
        directory
            .rename(
                original,
                &principal,
                astrid_core::PrincipalId::new("renamed-dns-caller").unwrap(),
            )
            .unwrap();
        directory
            .register(principal, astrid_core::PrincipalUid::from_bytes([47; 32]))
            .unwrap();
        resume.send(()).unwrap();
    });
    let cancel = state.effective_cancel_token();
    let result = stream::lookup_dns(&state, &cancel, None, |_work| async {
        started.send(()).unwrap();
        resumed.await.unwrap();
        panic!("a resolver must not be polled after its caller alias changes owners");
    });
    rename.await.unwrap();
    assert!(matches!(result, Err(ErrorCode::Closed)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dns_device_retirement_wakes_the_pending_resolver_and_waits_for_drop() {
    use crate::engine::wasm::test_fixtures::register_stream_caller;

    let temporary = tempfile::tempdir().unwrap();
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    let key = register_stream_caller(&mut state, temporary.path());
    let principal = state.effective_principal();
    let sessions = state.device_sessions.clone();
    let cancel = state.effective_cancel_token();
    let fallback_cancel = cancel.clone();
    let (entered, waiting) = tokio::sync::oneshot::channel();
    let (released, dropped) = tokio::sync::oneshot::channel::<()>();
    let span = std::time::Duration::from_secs(5);

    let lookup = tokio::task::spawn_blocking(move || {
        stream::lookup_dns(&state, &cancel, None, |_work| async move {
            let released = released;
            entered.send(()).unwrap();
            std::future::pending::<()>().await;
            drop(released);
            Ok(Vec::new())
        })
    });

    let drained = tokio::time::timeout(span, async {
        waiting.await.unwrap();
        sessions.retire(&principal, &key).await.unwrap();
        assert!(
            dropped.await.is_err(),
            "resolver must be dropped without completion"
        );
    })
    .await;
    if drained.is_err() {
        fallback_cancel.cancel();
    }
    let result = lookup.await.unwrap();
    drained.expect("device retirement must wake and drain the resolver");
    assert!(matches!(result, Err(ErrorCode::Closed)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dns_native_worker_keeps_its_slot_after_guest_cancellation() {
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    let slots = Arc::new(tokio::sync::Semaphore::new(1));
    state.blocking_semaphore = Arc::clone(&slots);
    let temporary = tempfile::tempdir().unwrap();
    let key =
        crate::engine::wasm::test_fixtures::register_stream_caller(&mut state, temporary.path());
    let sessions = state.device_sessions.clone();
    let tracker = Arc::new(crate::engine::wasm::PrincipalInvocationTracker::default());
    state.principal_invocations = Some(Arc::clone(&tracker));
    let principal = state.effective_principal();
    let admission = state.begin_host_operation().unwrap();
    let cancel = state.effective_cancel_token();
    let (entered, waiting) = tokio::sync::oneshot::channel();
    let (release, blocked) = std::sync::mpsc::channel();
    let span = std::time::Duration::from_secs(5);
    let lookup = tokio::task::spawn_blocking({
        let cancel = cancel.clone();
        move || {
            stream::lookup_dns(&state, &cancel, admission, |work| {
                stream::run_dns_worker(work, (), move |()| {
                    entered.send(()).unwrap();
                    blocked.recv_timeout(span).unwrap();
                    Ok(vec!["1.1.1.1:0".parse().unwrap()])
                })
            })
        }
    });

    tokio::time::timeout(span, waiting).await.unwrap().unwrap();
    cancel.cancel();
    let result = tokio::time::timeout(span, lookup).await;
    let available_during_cancel = slots.available_permits();
    let active_during_cancel = tracker.active(&principal);
    tracker.retire(&principal);
    let mut retirement = Box::pin(sessions.retire(&principal, &key));
    let device_drained_early = tokio::select! {
        biased;
        _ = &mut retirement => true,
        () = std::future::ready(()) => false,
    };
    release.send(()).unwrap();

    assert!(matches!(result.unwrap().unwrap(), Err(ErrorCode::Closed)));
    assert_eq!(available_during_cancel, 0);
    assert_eq!(active_during_cancel, 1);
    assert!(!device_drained_early);
    tokio::time::timeout(span, retirement)
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(span, tracker.wait_for_quiescence(&principal))
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(span, slots.acquire())
            .await
            .unwrap()
            .is_ok()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dns_worker_refuses_to_start_if_principal_retires_after_submission() {
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    let tracker = Arc::new(crate::engine::wasm::PrincipalInvocationTracker::default());
    state.principal_invocations = Some(Arc::clone(&tracker));
    let principal = state.effective_principal();
    let admission = state.begin_host_operation().unwrap();
    let cancel = state.effective_cancel_token();
    let result = stream::lookup_dns(&state, &cancel, admission, |work| {
        // The captured observer is still live, but retirement has won by
        // the time the submitted native worker checks its start authority.
        tracker.retire(&principal);
        stream::run_dns_worker(work, (), |()| Ok(vec!["1.1.1.1:0".parse().unwrap()]))
    });

    assert!(matches!(result, Err(ErrorCode::Closed)));
    assert_eq!(tracker.active(&principal), 0);
}

#[tokio::test]
async fn outbound_connect_checks_all_resolved_answers_before_dialling() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    let port = target.port();
    let other_port = if port == u16::MAX { port - 1 } else { port + 1 };
    let mut other = target;
    other.set_port(other_port);
    assert!(matches!(
        stream::connect_resolved(&[], port, |_| true).await,
        Err(ErrorCode::NameUnresolvable)
    ));
    assert!(matches!(
        stream::connect_resolved(&[target, other], port, |_| true).await,
        Err(ErrorCode::AirlockRejected)
    ));
    assert!(matches!(
        stream::connect_resolved(&[target], port, |_| false).await,
        Err(ErrorCode::AirlockRejected)
    ));
    let connection = stream::connect_resolved(&[target], port, |ip| ip == target.ip())
        .await
        .unwrap();
    let (accepted, _) = listener.accept().await.unwrap();
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    let cancel = state.effective_cancel_token();
    let guest = stream::finish_outbound(&mut state, Some(Ok(connection)), &cancel).unwrap();
    let NetStream::Tcp(slot) = net_stream(&state.resource_table, guest.rep()).unwrap() else {
        panic!("outbound handle must identify the published TCP slot");
    };
    let stream = slot.stream.lock().await;
    assert_eq!(stream.peer_addr().unwrap(), target);
    assert_eq!(accepted.peer_addr().unwrap(), stream.local_addr().unwrap());
    drop(stream);
    drop(slot);
    assert_eq!(state.capsule_net_stream_count.load(Ordering::Acquire), 1);
    assert_eq!(state.local_net_stream_count.load(Ordering::Acquire), 1);
    assert_eq!(state.net_stream_count, 1);
    net::HostTcpStream::drop(&mut state, guest).unwrap();
    assert_eq!(state.capsule_net_stream_count.load(Ordering::Acquire), 0);
    assert_eq!(state.local_net_stream_count.load(Ordering::Acquire), 0);
    assert_eq!(state.net_stream_count, 0);
}

#[tokio::test]
async fn outbound_peer_confirmation_rejects_socket_outside_offered_addresses() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    let connection = tokio::net::TcpStream::connect(target).await.unwrap();
    let mut unoffered = target;
    unoffered.set_port(if target.port() == u16::MAX {
        target.port() - 1
    } else {
        target.port() + 1
    });
    assert!(matches!(
        stream::confirm_connected_peer(&[unoffered], connection),
        Err(ErrorCode::AirlockRejected)
    ));
}

#[tokio::test]
async fn outbound_publication_failure_releases_charge_and_closes_socket() {
    use tokio::io::AsyncReadExt as _;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    let connection = stream::connect_resolved(&[target], target.port(), |_| true)
        .await
        .unwrap();
    let (mut peer, _) = listener.accept().await.unwrap();
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    state.resource_table.set_max_capacity(0);

    let cancel = state.effective_cancel_token();
    assert!(
        matches!(stream::finish_outbound(&mut state, Some(Ok(connection)), &cancel), Err(ErrorCode::Unknown(message))
        if message == format!("resource table: {}", wasmtime::component::ResourceTableError::Full))
    );
    assert_eq!(state.capsule_net_stream_count.load(Ordering::Acquire), 0);
    assert_eq!(state.local_net_stream_count.load(Ordering::Acquire), 0);
    assert_eq!(state.net_stream_count, 0);
    let mut byte = [0];
    let read = tokio::time::timeout(std::time::Duration::from_secs(1), peer.read(&mut byte))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read, 0);
}

#[tokio::test]
async fn outbound_cancellation_after_confirmation_closes_socket_without_charging() {
    use tokio::io::AsyncReadExt as _;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    let connection = stream::connect_resolved(&[target], target.port(), |_| true)
        .await
        .unwrap();
    let (mut peer, _) = listener.accept().await.unwrap();
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    let cancel = state.effective_cancel_token();
    cancel.cancel();

    assert!(matches!(
        stream::finish_outbound(&mut state, Some(Ok(connection)), &cancel),
        Err(ErrorCode::Closed)
    ));
    assert_eq!(state.capsule_net_stream_count.load(Ordering::Acquire), 0);
    assert_eq!(state.local_net_stream_count.load(Ordering::Acquire), 0);
    assert_eq!(state.net_stream_count, 0);
    let mut byte = [0];
    let read = tokio::time::timeout(std::time::Duration::from_secs(1), peer.read(&mut byte))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read, 0);
}

#[tokio::test(start_paused = true)]
async fn outbound_deadline_refuses_a_result_ready_at_the_cutoff() {
    let span = std::time::Duration::from_secs(1);
    let deadline = tokio::time::Instant::now() + span;
    let result = stream::before_connect_deadline(deadline, async {
        tokio::time::advance(span).await;
        Ok(42)
    })
    .await;
    assert!(matches!(result, Err(ErrorCode::Timeout)));

    let result = stream::before_connect_deadline(
        deadline,
        std::future::poll_fn(|_| -> std::task::Poll<Result<(), ErrorCode>> {
            panic!("expired work must not be polled");
        }),
    )
    .await;
    assert!(matches!(result, Err(ErrorCode::Timeout)));
}

#[tokio::test(flavor = "multi_thread")]
async fn equivalent_ipv6_spellings_publish_the_same_worker_listener() {
    let probe = match std::net::TcpListener::bind((std::net::Ipv6Addr::LOCALHOST, 0)) {
        Ok(listener) => listener,
        Err(error) if error.kind() == std::io::ErrorKind::AddrNotAvailable => return,
        Err(error) => panic!("IPv6 loopback probe failed: {error}"),
    };
    let endpoint = probe.local_addr().unwrap();
    drop(probe);
    let mut first = worker_host_state(tokio::runtime::Handle::current());
    let mut second = worker_host_state(tokio::runtime::Handle::current());
    second.shared_listeners = Arc::clone(&first.shared_listeners);
    second.tcp_listener_count = Arc::clone(&first.tcp_listener_count);
    let a = first
        .bind_tcp("0:0:0:0:0:0:0:1".into(), endpoint.port())
        .unwrap();
    let b = second.bind_tcp("::1".into(), endpoint.port()).unwrap();
    assert_eq!(
        first.local_addr(Resource::new_borrow(a.rep())).unwrap(),
        endpoint.to_string()
    );
    assert_eq!(
        second.local_addr(Resource::new_borrow(b.rep())).unwrap(),
        endpoint.to_string()
    );
    assert_eq!(first.tcp_listener_count.load(Ordering::Acquire), 1);
    HostTcpListener::drop(&mut first, a).unwrap();
    HostTcpListener::drop(&mut second, b).unwrap();
    assert_eq!(first.tcp_listener_count.load(Ordering::Acquire), 0);
    assert!(first.shared_listeners.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn worker_rejects_a_cached_listener_with_a_different_os_port() {
    let mut worker = worker_host_state(tokio::runtime::Handle::current());
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let actual = listener.local_addr().unwrap();
    let requested = if actual.port() == 1 { 2 } else { 1 };
    let key = (actual.ip().to_string(), requested);
    worker.shared_listeners.insert(
        key.clone(),
        SharedTcpListener {
            listener: Arc::new(listener),
            principal: worker.effective_principal(),
            holders: std::sync::atomic::AtomicUsize::new(1),
        },
    );
    worker.tcp_listener_count.store(1, Ordering::Release);
    let result = worker.bind_tcp(key.0.clone(), requested);
    assert!(matches!(result, Err(ErrorCode::AirlockRejected)));
    assert!(worker.resource_table.is_empty());
    let original = worker.shared_listeners.get(&key).unwrap();
    assert_eq!(original.holders.load(Ordering::Acquire), 1);
    assert_eq!(original.listener.local_addr().unwrap(), actual);
    assert_eq!(worker.tcp_listener_count.load(Ordering::Acquire), 1);
}
