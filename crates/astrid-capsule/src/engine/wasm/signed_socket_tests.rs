use super::*;
use astrid_core::PrincipalId;
use astrid_core::profile::{DeviceKeyId, device_sessions::DeviceSessions};
use tokio::io::AsyncReadExt;

fn connection(
    registry: &DeviceSessions,
    owner: &PrincipalId,
    key: &DeviceKeyId,
) -> (SignedSocket, LocalStream) {
    let session = registry
        .challenge(owner.clone())
        .unwrap()
        .bind(key.clone(), None)
        .unwrap();
    let (server, peer) = LocalStream::pair().unwrap();
    let directory = astrid_storage::PrincipalDirectory::default();
    let uid = astrid_core::PrincipalUid::from_bytes([1; 32]);
    directory.register(owner.clone(), uid).unwrap();
    (
        SignedSocket::new(
            server,
            session,
            ConnectionIdentity::new(owner.clone(), Some(key.as_str().to_owned())),
            uid,
            directory,
            &tokio::runtime::Handle::current(),
        ),
        peer,
    )
}

#[tokio::test]
async fn captured_frame_outlives_socket_but_not_device_grant() {
    let registry = DeviceSessions::default();
    let owner = PrincipalId::new("alice").unwrap();
    let key = DeviceKeyId::new("1".repeat(16)).unwrap();
    let (socket, mut peer) = connection(&registry, &owner, &key);
    let frame = socket.authority().clone();
    drop(socket);
    assert_eq!(
        peer.read_u8().await.unwrap_err().kind(),
        std::io::ErrorKind::UnexpectedEof
    );
    assert_eq!(
        frame.session().unwrap().while_live(async { 1 }).await,
        Some(1)
    );
    registry.retire(&owner, &key).await.unwrap();
    let (_paired_again, _peer) = connection(&registry, &owner, &key);
    assert!(frame.session().is_none());
}

#[tokio::test]
async fn retirement_drains_pending_io_without_closing_a_sibling() {
    let registry = DeviceSessions::default();
    let owner = PrincipalId::new("alice").unwrap();
    let key = DeviceKeyId::new("1".repeat(16)).unwrap();
    let sibling_key = DeviceKeyId::new("2".repeat(16)).unwrap();
    let (socket, _peer) = connection(&registry, &owner, &key);
    let (sibling, mut peer) = connection(&registry, &owner, &sibling_key);
    let mut read = std::pin::pin!(socket.io(async |stream| stream.read_u8().await));
    tokio::select! {
        biased;
        _ = &mut read => panic!("idle read completed before retirement"),
        () = std::future::ready(()) => {}
    }
    let (read, retired) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        tokio::join!(read, registry.retire(&owner, &key))
    })
    .await
    .unwrap();
    assert!(read.is_none());
    retired.unwrap();
    use tokio::io::AsyncWriteExt;
    peer.write_u8(42).await.unwrap();
    assert_eq!(
        sibling.io(async |s| s.read_u8().await.unwrap()).await,
        Some(42)
    );
}

#[tokio::test]
async fn retirement_cancels_io_queued_for_the_stream_lock() {
    use std::future::{poll_fn, ready};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::task::Poll;
    use std::time::Duration;

    let registry = DeviceSessions::default();
    let owner = PrincipalId::new("alice").unwrap();
    let key = DeviceKeyId::new("1".repeat(16)).unwrap();
    let (socket, _peer) = connection(&registry, &owner, &key);

    tokio::time::timeout(Duration::from_secs(5), async {
        let live = socket.socket.upgrade().expect("live socket");
        let held = live.stream.lock().await;
        let entered = AtomicBool::new(false);
        let mut operation = std::pin::pin!(socket.io(async |_| {
            entered.store(true, Ordering::Relaxed);
        }));
        assert!(poll_fn(|cx| Poll::Ready(operation.as_mut().poll(cx).is_pending())).await);

        let mut retirement = std::pin::pin!(registry.retire(&owner, &key));
        tokio::select! {
            biased;
            _ = &mut retirement => panic!("retirement acknowledged while the socket is held"),
            () = ready(()) => {}
        }
        assert_eq!(operation.await, None);
        assert!(!entered.load(Ordering::Relaxed));
        drop(held);
        drop(live);
        retirement.await.unwrap();
    })
    .await
    .expect("retirement drains the operation without releasing the stream lock");
}

#[tokio::test]
async fn request_context_keeps_retired_socket_distinct_from_new_grant_and_slot_binding() {
    use crate::engine::wasm::bindings::astrid::request_context::host::Host;
    use crate::engine::wasm::host_state::NetStream;
    use crate::engine::wasm::test_fixtures::minimal_host_state;
    use wasmtime::component::Resource;

    let registry = DeviceSessions::default();
    let principal = PrincipalId::new("alice").unwrap();
    let key = DeviceKeyId::new("1".repeat(16)).unwrap();
    let (socket, _peer) = connection(&registry, &principal, &key);
    let owner = socket.authority().identity.request_owner.to_string();
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    let rep = state
        .resource_table
        .push(NetStream::Signed(socket))
        .unwrap()
        .rep();
    state.bind_connection_principal(rep, PrincipalId::new("bob").unwrap(), None);
    assert_eq!(
        Host::connection_owner(&mut state, Resource::new_borrow(rep)).unwrap(),
        Some(owner)
    );
    assert_eq!(
        Host::connection_principal(&mut state, Resource::new_borrow(rep)).unwrap(),
        Some(principal.to_string())
    );

    registry.retire(&principal, &key).await.unwrap();
    let (_replacement, _replacement_peer) = connection(&registry, &principal, &key);
    assert!(state.connection_principals.contains_key(&rep));
    assert_eq!(
        Host::connection_owner(&mut state, Resource::new_borrow(rep)).unwrap(),
        None
    );
    assert_eq!(
        Host::connection_principal(&mut state, Resource::new_borrow(rep)).unwrap(),
        None
    );
}

#[tokio::test]
async fn retirement_waits_for_the_admitted_request_identity_projection() {
    use std::time::Duration;

    let registry = DeviceSessions::default();
    let principal = PrincipalId::new("alice").unwrap();
    let key = DeviceKeyId::new("1".repeat(16)).unwrap();
    let (socket, _peer) = connection(&registry, &principal, &key);
    let expected_owner = socket.authority().identity.request_owner;
    let reader = socket.clone();
    let (entered, projecting) = oneshot::channel();
    let (release, released) = std::sync::mpsc::channel();
    let read = tokio::task::spawn_blocking(move || {
        reader.read_identity(|identity| {
            entered.send(()).unwrap();
            released.recv_timeout(Duration::from_secs(15)).unwrap();
            identity.request_owner.to_string()
        })
    });
    projecting.await.unwrap();
    let retirement_runtime = tokio::runtime::Handle::current();
    let retiring_principal = principal.clone();
    let retiring_key = key.clone();
    let (started, retiring) = oneshot::channel();
    let mut retire = tokio::task::spawn_blocking(move || {
        started.send(()).unwrap();
        retirement_runtime.block_on(async {
            let receipt = registry
                .retire_with_receipt(&retiring_principal, &retiring_key)
                .await
                .unwrap();
            (receipt.principal().to_owned(), receipt.key_id().to_owned())
        })
    });
    retiring.await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(25), &mut retire)
            .await
            .is_err(),
        "retirement acknowledged while the identity projection held the session"
    );
    release.send(()).unwrap();
    assert_eq!(read.await.unwrap(), Some(expected_owner.to_string()));
    let receipt = tokio::time::timeout(Duration::from_secs(5), retire)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(receipt.0, principal.as_str());
    assert_eq!(receipt.1, key.as_str());
    assert!(socket.read_identity(|_| ()).is_none());
}

#[tokio::test]
async fn live_device_socket_refuses_native_io_after_alias_rebind() {
    use crate::engine::wasm::bindings::astrid::request_context::host::Host;
    use crate::engine::wasm::host_state::NetStream;
    use crate::engine::wasm::test_fixtures::minimal_host_state;
    use std::time::Duration;
    use tokio::io::AsyncWriteExt;
    use wasmtime::component::Resource;

    let registry = DeviceSessions::default();
    let principal = PrincipalId::new("alice").unwrap();
    let key = DeviceKeyId::new("1".repeat(16)).unwrap();
    let (socket, mut peer) = connection(&registry, &principal, &key);
    let directory = socket.socket.upgrade().unwrap().directory.clone();
    let original = socket.authority().principal_uid;
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    let slot = state
        .resource_table
        .push(NetStream::Signed(socket.clone()))
        .unwrap()
        .rep();
    state.bind_connection_principal(slot, PrincipalId::new("bob").unwrap(), None);
    assert_eq!(
        Host::connection_principal(&mut state, Resource::new_borrow(slot)).unwrap(),
        Some(principal.to_string())
    );
    assert_eq!(
        Host::connection_owner(&mut state, Resource::new_borrow(slot)).unwrap(),
        Some(socket.authority().identity.request_owner.to_string())
    );
    socket
        .io(async |s| s.write_u8(7).await)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(peer.read_u8().await.unwrap(), 7);

    directory
        .rename(
            original,
            &principal,
            PrincipalId::new("former-alice").unwrap(),
        )
        .unwrap();
    directory
        .register(principal, astrid_core::PrincipalUid::from_bytes([2; 32]))
        .unwrap();
    assert!(!socket.authority().session().unwrap().is_retired());
    assert_eq!(
        Host::connection_principal(&mut state, Resource::new_borrow(slot)).unwrap(),
        None
    );
    assert_eq!(
        Host::connection_owner(&mut state, Resource::new_borrow(slot)).unwrap(),
        None
    );

    let write = socket.io(async |s| s.write_u8(8).await).await.unwrap();
    assert_eq!(
        write.unwrap_err().kind(),
        std::io::ErrorKind::ConnectionAborted
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(25), peer.read_u8())
            .await
            .is_err()
    );

    peer.write_u8(9).await.unwrap();
    let read = socket.io(async |s| s.read_u8().await).await.unwrap();
    assert_eq!(
        read.unwrap_err().kind(),
        std::io::ErrorKind::ConnectionAborted
    );
}

/// A publisher issued by a different bus than `event_bus` must not install a
/// lifecycle. The slot stays empty, so a later matching publisher still reaches
/// that bus's accounting observer.
#[tokio::test]
async fn refused_publish_installs_no_signed_lifecycle() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    // Shares the signed-connect warning callsite with the log regression.
    // Tracing caches that callsite's interest for the whole process.
    let _publication = serialize_signed_lifecycle_publication();
    let registry = DeviceSessions::default();
    let owner = PrincipalId::new("alice").unwrap();
    let key = DeviceKeyId::new("1".repeat(16)).unwrap();
    let (socket, _peer) = connection(&registry, &owner, &key);
    let mut state =
        crate::engine::wasm::test_fixtures::minimal_host_state(tokio::runtime::Handle::current());
    let (_foreign_bus, foreign_publisher, _foreign_registration) =
        astrid_events::EventBus::with_client_lifecycle(8);
    state.client_lifecycle = Some(foreign_publisher);
    assert!(
        !socket.register_connection(&state),
        "a publisher from another bus must not register the socket"
    );

    let (bus, publisher, registration) = astrid_events::EventBus::with_client_lifecycle(8);
    let hits = std::sync::Arc::new(AtomicUsize::new(0));
    let seen = std::sync::Arc::clone(&hits);
    registration.observe("signed-lifecycle-refusal", move |event| {
        if matches!(
            event,
            astrid_events::AstridEvent::Ipc { message, .. }
                if message.topic.as_str() == "client.v1.connect"
        ) {
            seen.fetch_add(1, Ordering::Relaxed);
        }
    });
    state.event_bus = bus;
    state.client_lifecycle = Some(publisher);
    assert!(
        socket.register_connection(&state),
        "a matching publisher must register once the refused attempt installed nothing"
    );
    assert_eq!(hits.load(Ordering::Relaxed), 1);
}

/// A publisher from another bus refuses the signed connect. The refusal is
/// logged once, and `Drop` must not emit a disconnect for a connection the
/// bus never accepted.
#[tokio::test]
async fn refused_signed_connect_logs_once_and_does_not_disconnect() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let registry = DeviceSessions::default();
    let owner = PrincipalId::new("alice").unwrap();
    let key = DeviceKeyId::new("1".repeat(16)).unwrap();
    let (socket, _peer) = connection(&registry, &owner, &key);
    let mut state =
        crate::engine::wasm::test_fixtures::minimal_host_state(tokio::runtime::Handle::current());
    let (bus, _publisher, registration) = astrid_events::EventBus::with_client_lifecycle(8);
    let (_foreign_bus, foreign, _foreign_registration) =
        astrid_events::EventBus::with_client_lifecycle(8);
    let hits = std::sync::Arc::new(AtomicUsize::new(0));
    let seen = std::sync::Arc::clone(&hits);
    registration.observe("signed-connect-refusal", move |event| {
        if matches!(event, astrid_events::AstridEvent::Ipc { .. }) {
            seen.fetch_add(1, Ordering::Relaxed);
        }
    });
    state.event_bus = bus;
    state.client_lifecycle = Some(foreign);
    let _publication = serialize_signed_lifecycle_publication();
    let messages = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    tracing::subscriber::with_default(
        LifecycleLogSubscriber {
            messages: std::sync::Arc::clone(&messages),
        },
        || {
            // A sibling test may already have recorded this warning as
            // uninteresting. Rebuild interest for this subscriber before
            // counting the refusal.
            tracing::callsite::rebuild_interest_cache();
            assert!(
                !socket.register_connection(&state),
                "a publisher from another bus must refuse the signed connect"
            );
            drop(socket);
        },
    );
    assert_eq!(hits.load(Ordering::Relaxed), 0);
    let messages = messages
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    assert_eq!(
        messages
            .iter()
            .filter(|message| message.contains("signed client lifecycle connect was not published"))
            .count(),
        1,
        "the refused connect is logged once: {messages:?}"
    );
    assert!(
        !messages
            .iter()
            .any(|message| message.contains("disconnect")),
        "a refused connect must not attempt disconnect: {messages:?}"
    );
}

fn serialize_signed_lifecycle_publication() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

struct LifecycleLogSubscriber {
    messages: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
}

struct LifecycleMessage(Option<String>);

impl tracing::field::Visit for LifecycleMessage {
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "message" {
            self.0 = Some(value.to_owned());
        }
    }

    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" && self.0.is_none() {
            self.0 = Some(format!("{value:?}"));
        }
    }
}

impl tracing::Subscriber for LifecycleLogSubscriber {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        *metadata.level() == tracing::Level::WARN
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let mut visitor = LifecycleMessage(None);
        event.record(&mut visitor);
        if let Some(message) = visitor.0 {
            self.messages
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(message);
        }
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}
