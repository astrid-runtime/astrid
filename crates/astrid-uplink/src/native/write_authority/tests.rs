use std::future::Future;
use std::io;
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, TryLockError};
use std::task::{Context, Poll, Waker};

use super::*;
use astrid_core::profile::{DeviceKeyId, device_sessions::DeviceSessions};
use astrid_events::{AstridEvent, ipc::RequestOwnerId};

#[path = "revoke_tests.rs"]
mod revoke_tests;

struct RecordingSocket {
    live: Arc<Mutex<bool>>,
    writes: Arc<AtomicUsize>,
    flushes: Arc<AtomicUsize>,
    shutdowns: Arc<AtomicUsize>,
    suspend_body: bool,
    suspend_flush: bool,
}

impl RecordingSocket {
    fn assert_scoped(&self) {
        assert!(matches!(
            self.live.try_lock(),
            Err(TryLockError::WouldBlock)
        ));
    }
}

impl AsyncWrite for RecordingSocket {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.assert_scoped();
        let attempt = self.writes.fetch_add(1, Ordering::Relaxed);
        if self.suspend_body && attempt > 0 {
            Poll::Pending
        } else {
            Poll::Ready(Ok(bytes.len()))
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.assert_scoped();
        self.flushes.fetch_add(1, Ordering::Relaxed);
        if self.suspend_flush {
            Poll::Pending
        } else {
            Poll::Ready(Ok(()))
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.assert_scoped();
        self.shutdowns.fetch_add(1, Ordering::Relaxed);
        Poll::Ready(Ok(()))
    }
}

fn authority(live: &Arc<Mutex<bool>>, uid: PrincipalUid) -> PrincipalAuthority {
    let live = Arc::clone(live);
    PrincipalAuthority::new(
        Arc::new(move |_| Some(uid)),
        Arc::new(move |principal, captured, operation| {
            let guard = live.lock().expect("binding gate");
            if *guard && principal.as_str() == "alice" && captured == uid {
                operation();
                operation();
            }
        }),
    )
}

fn identity(uid: PrincipalUid) -> AuthenticatedIdentity {
    AuthenticatedIdentity {
        principal: PrincipalId::new("alice").expect("principal"),
        principal_uid: Some(uid),
        device_key_id: Some("a".repeat(16)),
        registration: None,
        request_owner: RequestOwnerId::generate(),
    }
}

fn session_for(sessions: &DeviceSessions, identity: &AuthenticatedIdentity) -> DeviceSession {
    let key = DeviceKeyId::new(identity.device_key_id.clone().expect("signed identity"))
        .expect("valid device key");
    sessions
        .challenge(identity.principal.clone())
        .expect("admitted device challenge")
        .bind(key, identity.registration)
        .expect("live device")
}

#[test]
fn frame_cannot_resume_writing_after_its_principal_loses_authority() {
    let uid = PrincipalUid::from_bytes([1; 32]);
    let identity = identity(uid);
    let live = Arc::new(Mutex::new(true));
    let poll_count = Arc::new(AtomicUsize::new(0));
    let socket = RecordingSocket {
        live: Arc::clone(&live),
        writes: Arc::clone(&poll_count),
        flushes: Arc::new(AtomicUsize::new(0)),
        shutdowns: Arc::new(AtomicUsize::new(0)),
        suspend_body: true,
        suspend_flush: false,
    };
    let authority = authority(&live, uid);
    let session = session_for(&DeviceSessions::default(), &identity);
    let mut writer = ScopedWriter::new(socket, &identity, Some(&authority), Some(&session));
    let mut frame = pin!(crate::native::framing::write_frame(&mut writer, b"reply"));
    let mut cx = Context::from_waker(Waker::noop());

    assert!(frame.as_mut().poll(&mut cx).is_pending());
    // The first poll wrote the prefix and then waited on the body. The scope
    // has already been released, so retirement can proceed before the retry.
    assert_eq!(poll_count.load(Ordering::Relaxed), 2);
    *live.try_lock().expect("no guard across Pending") = false;
    let Poll::Ready(Err(error)) = frame.as_mut().poll(&mut cx) else {
        panic!("a changed binding must terminate the frame");
    };
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(poll_count.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn revoked_frame_leaves_only_the_accepted_prefix() {
    use tokio::io::AsyncReadExt;

    let uid = PrincipalUid::from_bytes([1; 32]);
    let identity = identity(uid);
    let live = Arc::new(Mutex::new(true));
    let authority = authority(&live, uid);
    let session = session_for(&DeviceSessions::default(), &identity);
    let (socket, mut peer) = tokio::io::duplex(1);
    {
        let mut writer = ScopedWriter::new(socket, &identity, Some(&authority), Some(&session));
        let mut frame = pin!(crate::native::framing::write_frame(&mut writer, b"reply"));
        let mut cx = Context::from_waker(Waker::noop());
        // Accept the four header bytes and the first body byte, one at a time.
        for expected in [0, 0, 0, 5, b'r'] {
            assert!(frame.as_mut().poll(&mut cx).is_pending());
            assert_eq!(peer.read_u8().await.unwrap(), expected);
        }
        *live.try_lock().expect("no authority guard across Pending") = false;
        let Poll::Ready(Err(error)) = frame.as_mut().poll(&mut cx) else {
            panic!("retiring authority must terminate the partial frame");
        };
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }
    let mut remainder = Vec::new();
    peer.read_to_end(&mut remainder).await.unwrap();
    assert_eq!(remainder.len(), 0);
}

#[test]
fn flush_and_shutdown_also_require_authority_and_poll_once() {
    let uid = PrincipalUid::from_bytes([1; 32]);
    let identity = identity(uid);
    let live = Arc::new(Mutex::new(true));
    let flushes = Arc::new(AtomicUsize::new(0));
    let shutdowns = Arc::new(AtomicUsize::new(0));
    let socket = RecordingSocket {
        live: Arc::clone(&live),
        writes: Arc::new(AtomicUsize::new(0)),
        flushes: Arc::clone(&flushes),
        shutdowns: Arc::clone(&shutdowns),
        suspend_body: false,
        suspend_flush: false,
    };
    let authority = authority(&live, uid);
    let session = session_for(&DeviceSessions::default(), &identity);
    let mut writer = ScopedWriter::new(socket, &identity, Some(&authority), Some(&session));
    let mut cx = Context::from_waker(Waker::noop());

    assert!(matches!(
        Pin::new(&mut writer).poll_flush(&mut cx),
        Poll::Ready(Ok(()))
    ));
    assert!(matches!(
        Pin::new(&mut writer).poll_shutdown(&mut cx),
        Poll::Ready(Ok(()))
    ));
    *live.try_lock().expect("released authority") = false;
    for result in [
        Pin::new(&mut writer).poll_flush(&mut cx),
        Pin::new(&mut writer).poll_shutdown(&mut cx),
    ] {
        let Poll::Ready(Err(error)) = result else {
            panic!("a changed binding must refuse the operation");
        };
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }
    assert_eq!(flushes.load(Ordering::Relaxed), 1);
    assert_eq!(shutdowns.load(Ordering::Relaxed), 1);
}

#[test]
fn pending_frame_flush_rechecks_authority_before_polling_again() {
    let uid = PrincipalUid::from_bytes([1; 32]);
    let identity = identity(uid);
    let live = Arc::new(Mutex::new(true));
    let backend_polls = Arc::new(AtomicUsize::new(0));
    let flushes = Arc::new(AtomicUsize::new(0));
    let socket = RecordingSocket {
        live: Arc::clone(&live),
        writes: Arc::clone(&backend_polls),
        flushes: Arc::clone(&flushes),
        shutdowns: Arc::new(AtomicUsize::new(0)),
        suspend_body: false,
        suspend_flush: true,
    };
    let authority = authority(&live, uid);
    let session = session_for(&DeviceSessions::default(), &identity);
    let mut writer = ScopedWriter::new(socket, &identity, Some(&authority), Some(&session));
    let mut frame = pin!(crate::native::framing::write_frame(&mut writer, b"reply"));
    let mut cx = Context::from_waker(Waker::noop());

    assert!(frame.as_mut().poll(&mut cx).is_pending());
    assert_eq!(backend_polls.load(Ordering::Relaxed), 2);
    assert_eq!(flushes.load(Ordering::Relaxed), 1);
    *live.try_lock().expect("no guard across Pending") = false;
    let Poll::Ready(Err(error)) = frame.as_mut().poll(&mut cx) else {
        panic!("a changed binding must terminate the pending flush");
    };
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(backend_polls.load(Ordering::Relaxed), 2);
    assert_eq!(flushes.load(Ordering::Relaxed), 1);
}

#[test]
fn hosted_socket_requires_a_captured_uid_for_signed_output() {
    let uid = PrincipalUid::from_bytes([1; 32]);
    let live = Arc::new(Mutex::new(true));
    let authority = authority(&live, uid);
    let mut identity = identity(uid);
    identity.principal_uid = None;
    let mut cx = Context::from_waker(Waker::noop());

    let mut signed = ScopedWriter::new(tokio::io::sink(), &identity, Some(&authority), None);
    let Poll::Ready(Err(error)) = Pin::new(&mut signed).poll_write(&mut cx, b"reply") else {
        panic!("signed output without its captured UID must be refused");
    };
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);

    identity.device_key_id = None;
    identity.principal = PrincipalId::anonymous();
    let mut legacy = ScopedWriter::new(tokio::io::sink(), &identity, Some(&authority), None);
    assert!(matches!(
        Pin::new(&mut legacy).poll_write(&mut cx, b"reply"),
        Poll::Ready(Ok(5))
    ));
}

#[test]
fn pending_frame_cannot_resume_after_the_exact_device_session_retires() {
    assert_pending_frame_stops_at_device_retirement(false);
    assert_pending_frame_stops_at_device_retirement(true);
}

fn assert_pending_frame_stops_at_device_retirement(suspend_flush: bool) {
    let uid = PrincipalUid::from_bytes([1; 32]);
    let mut identity = identity(uid);
    let device = astrid_core::profile::DeviceKey::new(
        "a".repeat(64),
        astrid_core::profile::DeviceScope::Full,
        None,
        0,
    );
    identity.device_key_id = Some(device.key_id.clone());
    identity.registration = device.registration_id;
    let target = astrid_core::profile::AuthConfig {
        public_keys: vec![device],
        ..Default::default()
    }
    .revocation_target(DeviceKeyId::new(identity.device_key_id.clone().unwrap()).unwrap())
    .unwrap();
    let principals_live = Arc::new(Mutex::new(true));
    let authority = authority(&principals_live, uid);
    let sessions = DeviceSessions::default();
    let session = session_for(&sessions, &identity);
    let mut replacement = identity.clone();
    replacement.registration = Some("00000000-0000-0000-0000-000000000002".parse().unwrap());
    let replacement_session = session_for(&sessions, &replacement);
    let backend_polls = Arc::new(AtomicUsize::new(0));
    let flushes = Arc::new(AtomicUsize::new(0));
    let socket = RecordingSocket {
        live: Arc::clone(&principals_live),
        writes: Arc::clone(&backend_polls),
        flushes: Arc::clone(&flushes),
        shutdowns: Arc::new(AtomicUsize::new(0)),
        suspend_body: !suspend_flush,
        suspend_flush,
    };
    let mut retire = pin!(sessions.retire_registration(&identity.principal, &target));
    let mut cx = Context::from_waker(Waker::noop());
    {
        let mut writer = ScopedWriter::new(socket, &identity, Some(&authority), Some(&session));
        let mut frame = pin!(crate::native::framing::write_frame(&mut writer, b"reply"));
        assert!(frame.as_mut().poll(&mut cx).is_pending());
        assert_eq!(backend_polls.load(Ordering::Relaxed), 2);
        assert_eq!(flushes.load(Ordering::Relaxed), usize::from(suspend_flush));
        assert!(retire.as_mut().poll(&mut cx).is_pending());
        assert!(session.is_retired());
        assert!(!replacement_session.is_retired());
        assert!(*principals_live.try_lock().expect("no guard across Pending"));
        let Poll::Ready(Err(error)) = frame.as_mut().poll(&mut cx) else {
            panic!("the retired device must neither write nor flush");
        };
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(backend_polls.load(Ordering::Relaxed), 2);
        assert_eq!(flushes.load(Ordering::Relaxed), usize::from(suspend_flush));
    }
    drop(session);
    let Poll::Ready(Ok(receipt)) = retire.as_mut().poll(&mut cx) else {
        panic!("closing the retired session must complete its drain");
    };
    assert!(receipt.certifies_registration(&target));
}

#[tokio::test(start_paused = true)]
async fn contended_hosted_poll_checks_fresh_authority_once_before_touching_the_socket() {
    use tokio::io::AsyncWriteExt as _;

    let uid = PrincipalUid::from_bytes([1; 32]);
    let identity = identity(uid);
    let registry = DeviceSessions::default();
    let session = session_for(&registry, &identity);

    for (second, succeeds) in [
        (WriteScopeOutcome::Checked, true),
        (WriteScopeOutcome::Checked, false),
        (WriteScopeOutcome::ProfileContended, false),
    ] {
        let live = Arc::new(Mutex::new(true));
        let gate = Arc::clone(&live);
        let attempts = Arc::new(AtomicUsize::new(0));
        let check_count = Arc::clone(&attempts);
        let authority = PrincipalAuthority::with_checked_device_scope(
            Arc::new(move |_| Some(uid)),
            Arc::new(move |_, _, _, poll| {
                let guard = gate.lock().unwrap();
                if check_count.fetch_add(1, Ordering::Relaxed) == 0 {
                    return WriteScopeOutcome::ProfileContended;
                }
                if *guard && second == WriteScopeOutcome::Checked {
                    poll();
                }
                second
            }),
        );
        let socket_polls = Arc::new(AtomicUsize::new(0));
        let socket = RecordingSocket {
            live: Arc::clone(&live),
            writes: Arc::clone(&socket_polls),
            flushes: Arc::new(AtomicUsize::new(0)),
            shutdowns: Arc::new(AtomicUsize::new(0)),
            suspend_body: false,
            suspend_flush: false,
        };
        let mut writer = ScopedWriter::new(socket, &identity, Some(&authority), Some(&session));
        let mut write = pin!(writer.write(b"reply"));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(write.as_mut().poll(&mut cx).is_pending());
        assert_eq!(attempts.load(Ordering::Relaxed), 1);
        assert_eq!(socket_polls.load(Ordering::Relaxed), 0);

        *live.lock().unwrap() = succeeds;
        let result = write.await;
        assert_eq!(attempts.load(Ordering::Relaxed), 2);
        if succeeds {
            assert_eq!(result.unwrap(), 5);
            assert_eq!(socket_polls.load(Ordering::Relaxed), 1);
        } else {
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
            assert_eq!(socket_polls.load(Ordering::Relaxed), 0);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn contended_hosted_flush_rechecks_authority_before_touching_the_socket() {
    use tokio::io::AsyncWriteExt as _;

    let uid = PrincipalUid::from_bytes([1; 32]);
    let identity = identity(uid);
    let registry = DeviceSessions::default();
    let session = session_for(&registry, &identity);
    for allowed in [true, false] {
        let live = Arc::new(Mutex::new(true));
        let gate = Arc::clone(&live);
        let attempts = Arc::new(AtomicUsize::new(0));
        let checks = Arc::clone(&attempts);
        let authority = PrincipalAuthority::with_checked_device_scope(
            Arc::new(move |_| Some(uid)),
            Arc::new(move |_, _, _, poll| {
                let guard = gate.lock().unwrap();
                if checks.fetch_add(1, Ordering::Relaxed) == 0 {
                    return WriteScopeOutcome::ProfileContended;
                }
                if *guard {
                    poll();
                }
                WriteScopeOutcome::Checked
            }),
        );
        let flushes = Arc::new(AtomicUsize::new(0));
        let socket = RecordingSocket {
            live: Arc::clone(&live),
            writes: Arc::new(AtomicUsize::new(0)),
            flushes: Arc::clone(&flushes),
            shutdowns: Arc::new(AtomicUsize::new(0)),
            suspend_body: false,
            suspend_flush: false,
        };
        let mut writer = ScopedWriter::new(socket, &identity, Some(&authority), Some(&session));
        let mut flush = pin!(writer.flush());
        let mut cx = Context::from_waker(Waker::noop());
        assert!(flush.as_mut().poll(&mut cx).is_pending());
        assert_eq!(attempts.load(Ordering::Relaxed), 1);
        assert_eq!(flushes.load(Ordering::Relaxed), 0);

        *live.lock().unwrap() = allowed;
        let result = flush.await;
        assert_eq!(attempts.load(Ordering::Relaxed), 2);
        assert_eq!(flushes.load(Ordering::Relaxed), usize::from(allowed));
        if allowed {
            result.unwrap();
        } else {
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        }
    }
}

#[test]
fn signed_socket_poll_passes_the_captured_registration_to_the_host_scope() {
    let uid = PrincipalUid::from_bytes([1; 32]);
    let mut identity = identity(uid);
    let generation = "00000000-0000-0000-0000-000000000001".parse().unwrap();
    identity.registration = Some(generation);
    let host_generation = Arc::new(Mutex::new(identity.device_stamp().registration));
    let current = Arc::clone(&host_generation);
    let expected = identity.principal.clone();
    let authority = PrincipalAuthority::with_device_scope(
        Arc::new(move |_| Some(uid)),
        Arc::new(move |principal, captured, stamp, operation| {
            let live = current.lock().unwrap();
            assert_eq!(principal, &expected);
            assert_eq!(captured, uid);
            assert_eq!(stamp.fingerprint, Some("aaaaaaaaaaaaaaaa"));
            if stamp.registration == *live {
                operation();
            }
        }),
    );
    let registry = DeviceSessions::default();
    let session = session_for(&registry, &identity);
    let mut writer = ScopedWriter::new(
        tokio::io::sink(),
        &identity,
        Some(&authority),
        Some(&session),
    );
    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(
        Pin::new(&mut writer).poll_write(&mut cx, b"reply"),
        Poll::Ready(Ok(5))
    ));
    *host_generation.lock().unwrap() = None;
    assert!(!session.is_retired());
    assert!(matches!(
        Pin::new(&mut writer).poll_write(&mut cx, b"reply"),
        Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::PermissionDenied
    ));
}

#[test]
fn writer_refuses_another_session_with_the_same_generation() {
    let uid = PrincipalUid::from_bytes([1; 32]);
    let identity = identity(uid);
    let live = Arc::new(Mutex::new(true));
    let authority = authority(&live, uid);
    let registry = DeviceSessions::default();
    let key = DeviceKeyId::new("b".repeat(16)).unwrap();
    let wrong_key = registry
        .challenge(identity.principal.clone())
        .unwrap()
        .bind(key, identity.registration)
        .unwrap();
    let mut other_identity = identity.clone();
    other_identity.principal = PrincipalId::new("bob").unwrap();
    let wrong_owner = session_for(&registry, &other_identity);
    let mut cx = Context::from_waker(Waker::noop());
    for session in [&wrong_key, &wrong_owner] {
        let mut writer = ScopedWriter::new(
            tokio::io::sink(),
            &identity,
            Some(&authority),
            Some(session),
        );
        assert!(matches!(
            Pin::new(&mut writer).poll_write(&mut cx, b"reply"),
            Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::PermissionDenied
        ));
    }
}

fn private_prompt_event(identity: &AuthenticatedIdentity, request_id: uuid::Uuid) -> AstridEvent {
    use astrid_types::{
        Topic,
        ipc::{IpcMessage, IpcPayload, OnboardingField, OnboardingFieldType},
    };

    let mut message = IpcMessage::new(
        Topic::private_elicit_request(),
        IpcPayload::ElicitRequest {
            request_id,
            capsule_id: "test".into(),
            field: OnboardingField {
                key: "token".into(),
                prompt: "Token".into(),
                description: None,
                field_type: OnboardingFieldType::Secret,
                default: None,
                placeholder: None,
            },
        },
        uuid::Uuid::nil(),
    )
    .with_principal(identity.principal.as_str())
    .with_device_key_id(identity.device_key_id.clone().unwrap());
    message.transport_principal_uid = identity.principal_uid.map(|uid| *uid.as_bytes());
    message.device_registration_id = identity.device_stamp().registration;
    AstridEvent::Ipc {
        metadata: astrid_events::EventMetadata::new("test"),
        message,
    }
}

#[tokio::test]
async fn guarded_mount_sync_wire_preserves_the_published_reply() {
    use astrid_core::kernel_api::{AdminKernelResponse, AdminResponseBody, AdminRetirementReply};
    use astrid_core::storage_provider::StorageMountId;
    use astrid_events::{
        EventBus, EventMetadata,
        ipc::{IpcMessage, IpcPayload, Topic},
    };
    use tokio::io::AsyncReadExt;

    let uid = PrincipalUid::from_bytes([1; 32]);
    let mut identity = identity(uid);
    identity.registration = Some("550e8400-e29b-41d4-a716-446655440000".parse().unwrap());
    let sessions = DeviceSessions::default();
    let device = session_for(&sessions, &identity);
    let live = Arc::new(Mutex::new(true));
    let authority = authority(&live, uid);
    let (bus, publisher) = EventBus::new_hosted_kernel();
    let bus = Arc::new(bus);
    let registry = egress::Registry::install(&bus);
    let subscription = registry.subscribe_bound(
        identity.principal.to_string(),
        Some(uid),
        identity.device_stamp(),
        identity.request_owner,
    );
    let (binding, queue) =
        NativeDeliveryBinding::open(&identity, Some(&authority.lookup), &subscription).unwrap();
    let topic = Topic::admin_response("storage.mount.sync");
    let source = uuid::Uuid::new_v4();
    let mount_id = StorageMountId::new();
    let mut streams = std::collections::HashMap::new();
    for body in [
        AdminResponseBody::Success(serde_json::json!({ "mount_id": mount_id })),
        AdminResponseBody::Error(format!("storage mount lease {mount_id} was not found")),
    ] {
        let expected_body = serde_json::to_value(&body).unwrap();
        let request_id = "sync-\"\\é";
        let payload = serde_json::to_value(AdminRetirementReply {
            response: AdminKernelResponse::for_request(Some(request_id.to_owned()), body),
            self_retirement: None,
        })
        .unwrap();
        let mut message =
            IpcMessage::new(topic.clone(), IpcPayload::RawJson(payload.clone()), source)
                .with_principal(identity.principal.as_str())
                .with_request_owner(identity.request_owner)
                .with_device_key_id(identity.device_key_id.clone().unwrap());
        message.transport_principal_uid = Some(*uid.as_bytes());
        message.device_registration_id = identity.device_stamp().registration;
        let _ = publisher.publish(
            &bus,
            AstridEvent::Ipc {
                metadata: EventMetadata::new("kernel_router"),
                message,
            },
        );
        let frame = queue
            .try_recv()
            .expect("published sync reply reaches its connection");
        let (socket, mut reader) = tokio::io::duplex(1);
        let send = async {
            let mut writer = ScopedWriter::new(socket, &identity, Some(&authority), Some(&device));
            super::super::output::forward_queued(&mut writer, &frame, &binding, &mut streams)
                .await
                .expect("authorized reply reaches the guarded writer");
        };
        let receive = async {
            let length = reader.read_u32().await.unwrap() as usize;
            let mut bytes = Vec::new();
            reader.read_to_end(&mut bytes).await.unwrap();
            assert_eq!(length, bytes.len());
            let wire: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(
                wire,
                serde_json::json!({
                    "topic": topic.as_str(),
                    "source_id": source,
                    "principal": identity.principal.as_str(),
                    "request_owner": identity.request_owner.to_string(),
                    "payload": payload,
                })
            );
            let decoded = crate::admin_client::decode_response_frame(&bytes, &topic, request_id)
                .expect("client accepts the correlated sync response");
            assert_eq!(serde_json::to_value(decoded).unwrap(), expected_body);
            assert!(
                crate::admin_client::decode_response_frame(&bytes, &topic, "other-sync-request",)
                    .is_none()
            );
        };
        tokio::join!(send, receive);
    }
}

#[tokio::test]
async fn broker_reply_retirement_straddles_dequeue_and_scoped_socket_write() {
    use super::super::output::forward_queued;
    use astrid_events::{EventBus, EventMetadata, RouteAdmissionGate};
    use astrid_types::{
        Topic,
        ipc::{IpcMessage, IpcPayload},
    };

    let uid = PrincipalUid::from_bytes([1; 32]);
    let identity = identity(uid);
    let sessions = DeviceSessions::default();
    let device = session_for(&sessions, &identity);
    let live = Arc::new(Mutex::new(true));
    let authority = authority(&live, uid);
    let socket_polls = Arc::new(AtomicUsize::new(0));
    let socket = RecordingSocket {
        live,
        writes: Arc::clone(&socket_polls),
        flushes: Arc::default(),
        shutdowns: Arc::default(),
        suspend_body: false,
        suspend_flush: false,
    };
    let mut writer = ScopedWriter::new(socket, &identity, Some(&authority), Some(&device));
    let bus = Arc::new(EventBus::new());
    let registry = egress::Registry::install(&bus);
    let receiver = registry.subscribe_bound(
        identity.principal.to_string(),
        identity.principal_uid,
        identity.device_stamp(),
        identity.request_owner,
    );
    let (binding, queue) =
        NativeDeliveryBinding::open(&identity, Some(&authority.lookup), &receiver).unwrap();
    let topic = Topic::kernel_response("request-id");
    let source = uuid::Uuid::new_v4();
    let publish = |gate: &RouteAdmissionGate| {
        let mut message = IpcMessage::new(
            topic.clone(),
            IpcPayload::RawJson(serde_json::json!({"kind":"tool.call"})),
            source,
        )
        .with_principal(identity.principal.as_str())
        .with_request_owner(identity.request_owner)
        .with_device_key_id(identity.device_key_id.clone().unwrap());
        message.device_registration_id = identity.device_stamp().registration;
        message.transport_principal_uid = Some(*uid.as_bytes());
        message.response_ticket = gate.response_ticket(
            topic.clone(),
            identity.principal.to_string(),
            identity.request_owner,
            source,
            7,
        );
        bus.publish(AstridEvent::Ipc {
            metadata: EventMetadata::new("wasm_guest"),
            message,
        });
    };

    let retired_before_dequeue = RouteAdmissionGate::published();
    publish(&retired_before_dequeue);
    retired_before_dequeue.retire();
    assert!(matches!(queue.try_recv(), Err(egress::TryRecvError::Empty)));
    assert_eq!(socket_polls.load(Ordering::Relaxed), 0);

    let retired_after_dequeue = RouteAdmissionGate::published();
    publish(&retired_after_dequeue);
    let admitted = queue.try_recv().expect("live broker reply admitted");
    retired_after_dequeue.retire();
    let mut stream_state = std::collections::HashMap::new();
    forward_queued(&mut writer, &admitted, &binding, &mut stream_state)
        .await
        .expect("admitted reply may finish under recipient guard");
    assert_eq!(socket_polls.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn cancelled_prompt_is_discarded_from_the_signed_queue_before_any_frame_bytes() {
    use super::super::output::forward_queued;
    use astrid_events::{EventBus, NativePromptLifetime};

    let uid = PrincipalUid::from_bytes([1; 32]);
    let identity = identity(uid);
    let sessions = DeviceSessions::default();
    let device = session_for(&sessions, &identity);
    let live = Arc::new(Mutex::new(true));
    let authority = authority(&live, uid);
    let socket_polls = Arc::new(AtomicUsize::new(0));
    let socket = RecordingSocket {
        live,
        writes: Arc::clone(&socket_polls),
        flushes: Arc::default(),
        shutdowns: Arc::default(),
        suspend_body: false,
        suspend_flush: false,
    };
    let mut writer = ScopedWriter::new(socket, &identity, Some(&authority), Some(&device));
    let bus = Arc::new(EventBus::new());
    let registry = egress::Registry::install(&bus);
    let receiver = registry.subscribe_bound(
        identity.principal.to_string(),
        identity.principal_uid,
        identity.device_stamp(),
        identity.request_owner,
    );
    let (binding, queue) =
        NativeDeliveryBinding::open(&identity, Some(&authority.lookup), &receiver).unwrap();
    let expired_id = uuid::Uuid::new_v4();
    let expired = NativePromptLifetime::new(expired_id);
    assert!(bus.publish_native_prompt(
        &private_prompt_event(&identity, expired_id),
        &expired.lease()
    ));
    expired.retire();
    let live_id = uuid::Uuid::new_v4();
    let pending = NativePromptLifetime::new(live_id);
    assert!(bus.publish_native_prompt(&private_prompt_event(&identity, live_id), &pending.lease()));
    let mut stream_state = std::collections::HashMap::new();
    let discarded = queue.try_recv().unwrap();
    forward_queued(&mut writer, &discarded, &binding, &mut stream_state)
        .await
        .unwrap();
    assert_eq!(socket_polls.load(Ordering::Relaxed), 0);
    let delivered = queue.try_recv().unwrap();
    forward_queued(&mut writer, &delivered, &binding, &mut stream_state)
        .await
        .unwrap();
    assert_eq!(socket_polls.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn retiring_a_partially_written_prompt_refuses_the_next_socket_poll() {
    use super::super::output::forward_queued;
    use astrid_events::NativePromptLifetime;

    let uid = PrincipalUid::from_bytes([2; 32]);
    let identity = identity(uid);
    let sessions = DeviceSessions::default();
    let device = session_for(&sessions, &identity);
    let live = Arc::new(Mutex::new(true));
    let authority = authority(&live, uid);
    let socket_polls = Arc::new(AtomicUsize::new(0));
    let socket = RecordingSocket {
        live,
        writes: Arc::clone(&socket_polls),
        flushes: Arc::default(),
        shutdowns: Arc::default(),
        suspend_body: true,
        suspend_flush: false,
    };
    let mut writer = ScopedWriter::new(socket, &identity, Some(&authority), Some(&device));
    let binding = NativeDeliveryBinding {
        identity: &identity,
        lookup: Some(&authority.lookup),
    };
    let request_id = uuid::Uuid::new_v4();
    let pending = NativePromptLifetime::new(request_id);
    let frame = egress::AdmittedFrame::for_test(egress::QueuedFrame {
        event: Arc::new(private_prompt_event(&identity, request_id)),
        prompt: Some(pending.lease()),
    });
    let mut stream_state = std::collections::HashMap::new();
    let mut write = pin!(forward_queued(
        &mut writer,
        &frame,
        &binding,
        &mut stream_state
    ));
    assert!(
        write
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    assert_eq!(socket_polls.load(Ordering::Relaxed), 2);
    pending.retire();
    assert_eq!(
        write.await.unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(socket_polls.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn queued_audit_frame_cannot_resume_after_export_permission_is_revoked() {
    use astrid_events::{
        EventMetadata,
        ipc::{IpcMessage, IpcPayload, Topic},
    };
    let uid = PrincipalUid::from_bytes([1; 32]);
    let identity = identity(uid);
    let live = Arc::new(Mutex::new(true));
    let policy = Arc::clone(&live);
    let uid_probe = Arc::new(move |_: &PrincipalId| Some(uid));
    let authority = PrincipalAuthority::with_device_scope(
        uid_probe.clone(),
        Arc::new(|_, _, _, _| panic!("an audit frame must use its audit capability")),
    )
    .with_audit_scope(Arc::new(
        move |principal, admitted, device, capability, operation| {
            assert_eq!(principal.as_str(), "alice");
            assert_eq!(admitted, uid);
            assert_eq!(device.fingerprint, Some("aaaaaaaaaaaaaaaa"));
            assert_eq!(capability, "audit:export");
            let guard = policy.lock().unwrap();
            if *guard {
                operation();
            }
        },
    ));
    let sessions = DeviceSessions::default();
    let session = session_for(&sessions, &identity);
    let backend_polls = Arc::new(AtomicUsize::new(0));
    let socket = RecordingSocket {
        live: Arc::clone(&live),
        writes: Arc::clone(&backend_polls),
        flushes: Arc::new(AtomicUsize::new(0)),
        shutdowns: Arc::new(AtomicUsize::new(0)),
        suspend_body: true,
        suspend_flush: false,
    };
    let mut writer = ScopedWriter::new(socket, &identity, Some(&authority), Some(&session));
    let binding = NativeDeliveryBinding {
        identity: &identity,
        lookup: Some(&authority.lookup),
    };
    let mut message = IpcMessage::new(
        Topic::admin_response("audit.export"),
        IpcPayload::RawJson(serde_json::json!({ "status": "AuditExport", "data": [] })),
        uuid::Uuid::nil(),
    )
    .with_principal("alice")
    .with_request_owner(identity.request_owner);
    message.transport_principal_uid = Some(*uid.as_bytes());
    let frame = super::egress::AdmittedFrame::for_test(super::egress::QueuedFrame {
        event: Arc::new(AstridEvent::Ipc {
            metadata: EventMetadata::new("kernel_router"),
            message,
        }),
        prompt: None,
    });
    let mut accumulators = std::collections::HashMap::new();
    let mut pending = pin!(crate::native::output::forward_queued(
        &mut writer,
        &frame,
        &binding,
        &mut accumulators,
    ));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(pending.as_mut().poll(&mut cx).is_pending());
    assert_eq!(backend_polls.load(Ordering::Relaxed), 2);
    *live.try_lock().expect("no authority guard across Pending") = false;
    let Poll::Ready(Err(error)) = pending.as_mut().poll(&mut cx) else {
        panic!("the export must not resume writing after revocation");
    };
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(backend_polls.load(Ordering::Relaxed), 2);
}

#[cfg(unix)]
#[tokio::test]
async fn native_revoke_preserves_the_registry_reply_at_the_admin_client() {
    use crate::admin_client::{response_topic, socket_client};
    use astrid_core::kernel_api::{
        AdminKernelResponse, AdminRequestKind, AdminResponseBody, AdminRetirementReply,
    };
    use astrid_core::storage_provider::StorageMountId;
    use astrid_events::{
        EventBus, EventMetadata,
        ipc::{IpcMessage, IpcPayload},
    };
    use tokio::io::AsyncReadExt;

    let uid = PrincipalUid::from_bytes([1; 32]);
    let mut identity = identity(uid);
    identity.registration = Some("550e8400-e29b-41d4-a716-446655440000".parse().unwrap());
    let sessions = DeviceSessions::default();
    let device = session_for(&sessions, &identity);
    let live = Arc::new(Mutex::new(true));
    let authority = authority(&live, uid);
    let (bus, publisher) = EventBus::new_hosted_kernel();
    let bus = Arc::new(bus);
    let registry = egress::Registry::install(&bus);
    let subscription = registry.subscribe_bound(
        identity.principal.to_string(),
        Some(uid),
        identity.device_stamp(),
        identity.request_owner,
    );
    let (binding, queue) =
        NativeDeliveryBinding::open(&identity, Some(&authority.lookup), &subscription).unwrap();
    let mut streams = std::collections::HashMap::new();
    let retired = StorageMountId::new();

    let success = AdminResponseBody::Success(serde_json::json!({ "mount_id": retired }));
    let refusal = AdminResponseBody::Error(format!("storage mount lease {retired} was not found"));
    for (body, can_write) in [(success.clone(), true), (refusal, true), (success, false)] {
        let (mut client, mut peer) = socket_client(std::time::Duration::from_secs(5));
        let request = AdminRequestKind::StorageMountRevoke { mount_id: retired };
        let topic = response_topic(&request);
        let reply = std::pin::pin!(client.request(request));
        let server = async {
            let len = peer.read_u32().await.unwrap() as usize;
            let mut bytes = vec![0; len];
            peer.read_exact(&mut bytes).await.unwrap();
            let incoming: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(incoming["topic"], "astrid.v1.admin.storage.mount.revoke");
            let request_id = incoming["payload"]["request_id"].as_str().unwrap();
            let envelope = AdminRetirementReply {
                response: AdminKernelResponse::for_request(
                    Some(request_id.to_owned()),
                    body.clone(),
                ),
                self_retirement: None,
            };
            let mut message = IpcMessage::new(
                topic,
                IpcPayload::RawJson(serde_json::to_value(envelope).unwrap()),
                uuid::Uuid::nil(),
            )
            .with_principal(identity.principal.as_str())
            .with_request_owner(identity.request_owner)
            .with_device_key_id(identity.device_key_id.clone().unwrap());
            message.transport_principal_uid = Some(*uid.as_bytes());
            message.device_registration_id = identity.device_stamp().registration;
            let _ = publisher.publish(
                &bus,
                AstridEvent::Ipc {
                    metadata: EventMetadata::new("kernel_router"),
                    message,
                },
            );

            let frame = queue.try_recv().unwrap();
            // Change the live authority only after dequeue, before any write.
            *live.lock().unwrap() = can_write;
            let mut writer = ScopedWriter::new(peer, &identity, Some(&authority), Some(&device));
            super::super::output::forward_queued(&mut writer, &frame, &binding, &mut streams).await
        };
        let (actual, sent) = tokio::join!(reply, server);
        if can_write {
            sent.expect("authorized revoke reply reaches the guarded writer");
            assert_eq!(
                serde_json::to_value(actual.unwrap()).unwrap(),
                serde_json::to_value(body).unwrap(),
            );
        } else {
            assert_eq!(
                sent.unwrap_err().kind(),
                std::io::ErrorKind::PermissionDenied
            );
            let error = actual.expect_err("client must not receive the queued revoke success");
            assert!(
                format!("{error:#}").contains("Daemon closed the connection before responding")
            );
        }
    }
}
