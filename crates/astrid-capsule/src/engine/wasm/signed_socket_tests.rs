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
        .bind(key.clone())
        .unwrap();
    let (server, peer) = LocalStream::pair().unwrap();
    (
        SignedSocket::new(
            server,
            session,
            ConnectionIdentity::new(owner.clone(), Some(key.as_str().to_owned())),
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
    assert_eq!(frame.run(async { 1 }).await, Some(1));
    registry.retire(&owner, &key).await.unwrap();
    let (_paired_again, _peer) = connection(&registry, &owner, &key);
    assert_eq!(frame.run(async { 1 }).await, None);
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
