use super::*;
use astrid_core::kernel_api::{AdminKernelResponse, AdminResponseBody, AdminRetirementReply};
use astrid_core::storage_provider::StorageMountId;
use astrid_events::{
    EventBus, EventMetadata,
    ipc::{IpcMessage, IpcPayload, Topic},
};

#[test]
fn interrupted_revoke_reply_cannot_resume_after_authority_is_withdrawn() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let _entered = runtime.enter();
    assert_revoke_reply_stops_at_pending_poll(true);
    assert_revoke_reply_stops_at_pending_poll(false);
}

fn assert_revoke_reply_stops_at_pending_poll(suspend_body: bool) {
    let uid = PrincipalUid::from_bytes([1; 32]);
    let identity = identity(uid);
    let sessions = DeviceSessions::default();
    let device = session_for(&sessions, &identity);
    let live = Arc::new(Mutex::new(true));
    let authority = authority(&live, uid);
    let socket_polls = Arc::new(AtomicUsize::new(0));
    let flushes = Arc::new(AtomicUsize::new(0));
    let socket = RecordingSocket {
        live: Arc::clone(&live),
        writes: Arc::clone(&socket_polls),
        flushes: Arc::clone(&flushes),
        shutdowns: Arc::default(),
        suspend_body,
        suspend_flush: !suspend_body,
    };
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
    let payload = serde_json::to_value(AdminRetirementReply {
        response: AdminKernelResponse::for_request(
            Some("partial-revoke".to_owned()),
            AdminResponseBody::Success(serde_json::json!({ "mount_id": StorageMountId::new() })),
        ),
        self_retirement: None,
    })
    .unwrap();
    let mut message = IpcMessage::new(
        Topic::admin_response("storage.mount.revoke"),
        IpcPayload::RawJson(payload),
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
    let mut writer = ScopedWriter::new(socket, &identity, Some(&authority), Some(&device));
    let mut streams = std::collections::HashMap::new();
    let mut send = pin!(crate::native::output::forward_queued(
        &mut writer,
        &frame,
        &binding,
        &mut streams
    ));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(send.as_mut().poll(&mut cx).is_pending());
    assert_eq!(socket_polls.load(Ordering::Relaxed), 2);
    let expected_flush_polls = usize::from(!suspend_body);
    assert_eq!(flushes.load(Ordering::Relaxed), expected_flush_polls);
    *live.try_lock().expect("no authority guard across Pending") = false;
    let Poll::Ready(Err(error)) = send.as_mut().poll(&mut cx) else {
        panic!("pending revoke reply must stop when write authority is withdrawn");
    };
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(socket_polls.load(Ordering::Relaxed), 2);
    assert_eq!(flushes.load(Ordering::Relaxed), expected_flush_polls);
}
