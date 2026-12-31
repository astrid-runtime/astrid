//! Kernel-response publishing + the long-request keepalive pinger.
//!
//! Split out of `kernel_router/mod.rs` to keep that file under the 1000-line CI
//! threshold. Holds the canonical response envelope helpers and the RAII
//! [`KeepalivePinger`] that emits [`KernelResponse::Working`] frames while a slow
//! handler is in flight. The dispatcher passes the captured recipient through
//! these helpers so terminal and keepalive frames use one envelope shape.

use std::sync::Arc;
use std::time::Duration;

use astrid_core::PrincipalUid;
use astrid_core::principal::PrincipalId;
use astrid_events::ipc::{DeviceStamp, IpcMessage, IpcPayload, RequestOwnerId, Topic};
use astrid_events::kernel_api::KernelResponse;
use serde::Serialize;

mod recipient;
mod serialization;

/// Reply address captured before a management handler can await or mutate.
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Default))]
pub(crate) struct ResponseRecipient {
    pub(crate) request_owner: Option<RequestOwnerId>,
    pub(crate) principal_uid: Option<PrincipalUid>,
}

impl ResponseRecipient {
    pub(super) fn from_message(message: &IpcMessage) -> Self {
        let trusted_transport = matches!(
            message.origin,
            astrid_events::ipc::MessageOrigin::LocalSocket
                | astrid_events::ipc::MessageOrigin::RemoteGateway
        );
        Self {
            request_owner: message.request_owner,
            principal_uid: trusted_transport
                .then_some(message.transport_principal_uid)
                .flatten()
                .map(PrincipalUid::from_bytes),
        }
    }

    pub(super) fn from_caller(caller: &super::ManagementCaller) -> Self {
        let (request_owner, principal_uid) =
            recipient::capture_reply_recipient(caller.request_owner, caller.expected_uid);
        Self {
            request_owner,
            principal_uid,
        }
    }
}

#[cfg(test)]
pub(crate) fn publish_response<R: Serialize>(
    kernel: &Arc<crate::Kernel>,
    response_topic: Topic,
    principal: &str,
    device: DeviceStamp<'_>,
    res: R,
) {
    publish_response_for(
        kernel,
        response_topic,
        principal,
        device,
        ResponseRecipient::default(),
        res,
    );
}

pub(crate) fn publish_response_for<R: Serialize>(
    kernel: &Arc<crate::Kernel>,
    response_topic: Topic,
    principal: &str,
    device: DeviceStamp<'_>,
    recipient: ResponseRecipient,
    res: R,
) {
    serialization::publish_serialized_reply(res, serde_json::to_value, |value| {
        publish_response_value_for(kernel, response_topic, principal, device, recipient, value);
    });
}

/// Publish an already-serialized response body on `response_topic` using the
/// canonical kernel-response envelope (`RawJson` payload, kernel session id,
/// `"kernel_router"` metadata source).
///
/// Single-sourced so the periodic [`KernelResponse::Working`] keepalive lands
/// on the response topic with the **identical** envelope the uplink already
/// reads for the terminal response — the uplink can't tell a keepalive frame
/// apart from a real one by envelope shape, only by the inner variant.
fn publish_response_value_for(
    kernel: &Arc<crate::Kernel>,
    response_topic: Topic,
    principal: &str,
    device: DeviceStamp<'_>,
    recipient: ResponseRecipient,
    val: serde_json::Value,
) {
    recipient::publish_reply_event(
        val,
        |payload| {
            response_event(
                kernel,
                response_topic,
                principal,
                device,
                recipient.request_owner,
                recipient.principal_uid,
                payload,
            )
        },
        |event| {
            let _ = kernel.reply_publisher.publish(&kernel.event_bus, event);
        },
    );
}

pub(super) fn response_event(
    kernel: &crate::Kernel,
    response_topic: Topic,
    principal: &str,
    device: DeviceStamp<'_>,
    request_owner: Option<astrid_events::ipc::RequestOwnerId>,
    principal_uid: Option<astrid_core::PrincipalUid>,
    val: serde_json::Value,
) -> astrid_events::AstridEvent {
    let mut msg = IpcMessage::new(
        response_topic,
        IpcPayload::RawJson(val),
        kernel.session_id.0,
    )
    .with_principal(principal);
    msg.device_key_id = device.fingerprint.map(str::to_owned);
    msg.device_registration_id = device.registration;
    recipient::stamp_reply_recipient(
        &mut msg.request_owner,
        &mut msg.transport_principal_uid,
        (request_owner, principal_uid.map(|uid| *uid.as_bytes())),
    );
    astrid_events::AstridEvent::Ipc {
        metadata: astrid_events::EventMetadata::new("kernel_router"),
        message: msg,
    }
}

/// Interval between [`KernelResponse::Working`] keepalive frames the kernel
/// emits on a long-running request's response topic.
///
/// Chosen so a fast request finishes and drops the [`KeepalivePinger`] guard
/// *before* the first sleep elapses — a fast op emits **zero** keepalive frames
/// and adds no extra bus traffic (the guard still spawns + aborts a task, but no
/// frame is published). Only a genuinely slow handler (one running longer than
/// this interval) ever gets pinged. The uplink's inactivity timeout is set to a
/// small multiple of this (see `astrid-uplink`'s `DEFAULT_TIMEOUT`) so it
/// tolerates a couple of missed pings before giving up.
pub(crate) const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(5);

/// RAII guard around the background keepalive task for one in-flight request.
///
/// Mirrors `EpochTickerGuard` (`astrid-capsule`): while alive it publishes a
/// [`KernelResponse::Working`] frame on the request's response topic every
/// [`KEEPALIVE_INTERVAL`], resetting each waiting uplink's inactivity window so
/// a slow-but-live handler is never mistaken for a dead one. Dropping the guard
/// aborts the task. The dispatch drops it *after* the handler produces its
/// terminal result and *before* the terminal response is published, so the
/// terminal frame is not preceded by a redundant late ping. A `Working` that
/// still races out after the terminal is harmless — the uplink skips it.
pub(crate) struct KeepalivePinger {
    handle: astrid_runtime::JoinHandle<()>,
}

impl KeepalivePinger {
    /// Spawn the keepalive task for `response_topic`. The first `Working` frame
    /// is emitted only after the first [`KEEPALIVE_INTERVAL`] sleep, so a
    /// handler that completes sooner produces none.
    pub(crate) fn spawn(
        kernel: &Arc<crate::Kernel>,
        response_topic: Topic,
        principal: &PrincipalId,
        device: DeviceStamp<'_>,
        recipient: ResponseRecipient,
    ) -> Self {
        Self::spawn_with_interval(
            kernel,
            response_topic,
            principal,
            device,
            recipient,
            KEEPALIVE_INTERVAL,
        )
    }

    /// [`spawn`](Self::spawn) with an explicit interval. Production passes
    /// [`KEEPALIVE_INTERVAL`]; tests pass a short interval so the ping/stop
    /// behaviour is observable without a multi-second wait.
    fn spawn_with_interval(
        kernel: &Arc<crate::Kernel>,
        response_topic: Topic,
        principal: &PrincipalId,
        device: DeviceStamp<'_>,
        recipient: ResponseRecipient,
        interval: Duration,
    ) -> Self {
        let kernel = Arc::clone(kernel);
        let principal = principal.to_string();
        let device = astrid_events::ipc::OwnedDeviceStamp::from(device);
        let handle = astrid_runtime::spawn(async move {
            loop {
                astrid_runtime::time::sleep(interval).await;
                let Ok(val) = serde_json::to_value(KernelResponse::Working) else {
                    return;
                };
                publish_response_value_for(
                    &kernel,
                    response_topic.clone(),
                    &principal,
                    device.as_stamp(),
                    recipient,
                    val,
                );
            }
        });
        Self { handle }
    }
}

impl Drop for KeepalivePinger {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

/// Approve (`commit == true`) or discard (`commit == false`) a capsule's
/// OS-level copy-on-write workspace changes, shaping the [`KernelResponse`].
/// Shared by the `PromoteWorkspace` / `RollbackWorkspace` dispatch arms.
pub(crate) async fn workspace_commit_response(
    kernel: &Arc<crate::Kernel>,
    caller: &PrincipalId,
    id: &str,
    commit: bool,
) -> KernelResponse {
    let verb = if commit { "promoted" } else { "rolled_back" };
    match astrid_capsule::capsule::CapsuleId::new(id.to_string()) {
        Ok(cap_id) => match kernel.commit_workspace_for(&cap_id, caller, commit).await {
            Ok(Some(true)) => {
                KernelResponse::Success(serde_json::json!({"status": verb, "capsule": id}))
            },
            Ok(Some(false)) => KernelResponse::Success(serde_json::json!({
                "status": "not_applicable",
                "capsule": id,
                "reason": "git-managed or no copy-on-write workspace",
            })),
            Ok(None) => {
                KernelResponse::Success(serde_json::json!({"status": "not_loaded", "capsule": id}))
            },
            Err(e) => {
                KernelResponse::Error(format!("workspace commit for capsule '{id}' failed: {e}"))
            },
        },
        Err(e) => KernelResponse::Error(format!("invalid capsule id '{id}': {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "multi_thread")]
    async fn management_dispatch_preserves_the_native_request_owner() {
        use astrid_core::kernel_api::{AdminKernelRequest, AdminRequestKind};
        use astrid_events::kernel_api::KernelRequest;

        let dir = tempfile::tempdir().expect("tempdir");
        let home = astrid_core::dirs::AstridHome::from_path(dir.path());
        let kernel = crate::test_kernel_with_home(home).await;
        drop(super::super::spawn_kernel_router(Arc::clone(&kernel)));

        let owner = RequestOwnerId::generate();
        for (topic, response_topic, payload) in [
            (
                Topic::kernel_request("status.reply_owner"),
                Topic::kernel_response("status.reply_owner"),
                serde_json::to_value(KernelRequest::GetStatus).expect("kernel request"),
            ),
            (
                Topic::admin_request("group.list.reply_owner"),
                Topic::admin_response("group.list.reply_owner"),
                serde_json::to_value(AdminKernelRequest::from(AdminRequestKind::GroupList))
                    .expect("admin request"),
            ),
        ] {
            let mut receiver = kernel.event_bus.subscribe_topic(response_topic.as_str());
            let request = IpcMessage::new(topic, IpcPayload::RawJson(payload), kernel.session_id.0)
                .with_principal("default")
                .with_request_owner(owner)
                .with_origin(astrid_events::ipc::MessageOrigin::LocalSocket);
            kernel.event_bus.publish(astrid_events::AstridEvent::Ipc {
                metadata: astrid_events::EventMetadata::new("test"),
                message: request,
            });
            let event = astrid_runtime::time::timeout(Duration::from_secs(2), receiver.recv())
                .await
                .expect("management reply within 2s")
                .expect("management reply event");
            let astrid_events::AstridEvent::Ipc { message, .. } = &*event else {
                panic!("expected IPC response");
            };
            assert_eq!(message.request_owner, Some(owner));
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn missing_mount_reply_keeps_the_request_owner_and_id() {
        use astrid_core::kernel_api::{
            AdminKernelRequest, AdminKernelResponse, AdminRequestKind, AdminResponseBody,
        };
        use astrid_core::storage_provider::StorageMountId;

        let dir = tempfile::tempdir().expect("tempdir");
        let home = astrid_core::dirs::AstridHome::from_path(dir.path());
        let kernel = crate::test_kernel_with_home(home).await;
        drop(super::super::spawn_kernel_router(Arc::clone(&kernel)));

        let owner = RequestOwnerId::generate();
        let mount_id = StorageMountId::new();
        let request_id = "missing-mount-owner";
        let kind = AdminRequestKind::StorageMountStatus { mount_id };
        let payload = serde_json::to_value(AdminKernelRequest::with_request_id(
            request_id.to_owned(),
            kind,
        ))
        .expect("mount request");
        let response_topic = Topic::admin_response("storage.mount.status");
        let mut receiver = kernel.event_bus.subscribe_topic(response_topic.as_str());
        let request = IpcMessage::new(
            Topic::admin_request("storage.mount.status"),
            IpcPayload::RawJson(payload),
            kernel.session_id.0,
        )
        .with_principal("default")
        .with_request_owner(owner)
        .with_origin(astrid_events::ipc::MessageOrigin::LocalSocket);
        kernel.event_bus.publish(astrid_events::AstridEvent::Ipc {
            metadata: astrid_events::EventMetadata::new("test"),
            message: request,
        });

        let event = astrid_runtime::time::timeout(Duration::from_secs(2), receiver.recv())
            .await
            .expect("mount reply within 2s")
            .expect("mount reply event");
        assert!(kernel.event_bus.is_kernel_reply(&event));
        let astrid_events::AstridEvent::Ipc { message, .. } = &*event else {
            panic!("expected IPC response");
        };
        assert_eq!(message.request_owner, Some(owner));
        assert_eq!(message.topic, response_topic);
        let IpcPayload::RawJson(value) = &message.payload else {
            panic!("expected native JSON response");
        };
        let response: AdminKernelResponse =
            serde_json::from_value(value.clone()).expect("typed mount response");
        assert_eq!(response.request_id.as_deref(), Some(request_id));
        assert!(matches!(response.body, AdminResponseBody::Error(error)
            if error == format!("storage mount lease {mount_id} was not found")));
    }

    #[tokio::test]
    async fn terminal_response_is_scoped_to_principal_and_device() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = astrid_core::dirs::AstridHome::from_path(dir.path());
        let kernel = crate::test_kernel_with_home(home).await;
        let response_topic = Topic::kernel_response("device-scoped");
        let mut receiver = kernel.event_bus.subscribe_topic(response_topic.as_str());

        publish_response(
            &kernel,
            response_topic,
            "alice",
            DeviceStamp {
                fingerprint: Some("device-a"),
                registration: Some(uuid::Uuid::from_u128(17)),
            },
            KernelResponse::Success(serde_json::json!({"ok": true})),
        );

        let event = receiver.recv().await.expect("response event");
        assert!(kernel.event_bus.is_kernel_reply(&event));
        let astrid_events::AstridEvent::Ipc { message, .. } = &*event else {
            panic!("expected IPC response");
        };
        assert_eq!(message.principal.as_deref(), Some("alice"));
        assert_eq!(message.device_key_id.as_deref(), Some("device-a"));
        assert_eq!(
            message.device_registration_id,
            Some(uuid::Uuid::from_u128(17))
        );
    }

    /// The keepalive pinger publishes `KernelResponse::Working` frames on the
    /// response topic while a slow handler is in flight, and STOPS the moment its
    /// RAII guard drops. Drives `KeepalivePinger` directly with a short interval so
    /// the ping/stop behaviour is observable without a multi-second wait.
    ///
    /// Proves: (1) a handler outliving the interval yields >=1 `Working`; (2) after
    /// the guard drops (handler done, terminal about to publish), no further
    /// `Working` arrives — so the terminal frame is never preceded by a late ping.
    #[tokio::test(flavor = "multi_thread")]
    async fn keepalive_pinger_emits_working_then_stops_on_drop() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = astrid_core::dirs::AstridHome::from_path(dir.path());
        let kernel = crate::test_kernel_with_home(home).await;

        let response_topic = Topic::kernel_response("keepalive_probe.probe");
        let mut rx = kernel.event_bus.subscribe_topic(response_topic.as_str());

        let interval = std::time::Duration::from_millis(40);
        let principal = PrincipalId::new("alice").expect("valid principal");
        let pinger = KeepalivePinger::spawn_with_interval(
            &kernel,
            response_topic.clone(),
            &principal,
            DeviceStamp {
                fingerprint: Some("device-a"),
                registration: Some(uuid::Uuid::from_u128(17)),
            },
            ResponseRecipient::default(),
            interval,
        );

        // Count Working frames over ~5 intervals while the guard is alive.
        let deadline = astrid_runtime::time::Instant::now() + std::time::Duration::from_millis(220);
        let mut working_seen = 0u32;
        loop {
            let remaining =
                deadline.saturating_duration_since(astrid_runtime::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            match astrid_runtime::time::timeout(remaining, rx.recv()).await {
                Ok(Some(event)) => {
                    if let astrid_events::AstridEvent::Ipc { message, .. } = &*event
                        && let IpcPayload::RawJson(val) = &message.payload
                        && let Ok(KernelResponse::Working) =
                            serde_json::from_value::<KernelResponse>(val.clone())
                    {
                        assert!(kernel.event_bus.is_kernel_reply(&event));
                        assert_eq!(message.principal.as_deref(), Some("alice"));
                        assert_eq!(message.device_key_id.as_deref(), Some("device-a"));
                        assert_eq!(
                            message.device_registration_id,
                            Some(uuid::Uuid::from_u128(17))
                        );
                        working_seen += 1;
                    }
                },
                Ok(None) | Err(_) => break,
            }
        }
        assert!(
            working_seen >= 1,
            "a handler outliving the keepalive interval must emit >=1 Working (saw {working_seen})"
        );

        // Drop the guard: the pinger must stop. A `Working` racing the abort may
        // still land right after the drop — harmless by construction (the uplink
        // `continue`s past a stray late ping). Allow a grace window for such a
        // straggler and drain it, then assert the stream goes SILENT: no fresh ping
        // arrives across several further intervals, proving the loop task stopped.
        drop(pinger);
        let grace_deadline = astrid_runtime::time::Instant::now() + interval * 2;
        loop {
            let remaining =
                grace_deadline.saturating_duration_since(astrid_runtime::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            // Drain stragglers during the grace window; stop early on silence.
            if astrid_runtime::time::timeout(remaining, rx.recv())
                .await
                .is_err()
            {
                break;
            }
        }

        let after = astrid_runtime::time::timeout(interval * 4, rx.recv()).await;
        assert!(
            after.is_err(),
            "no Working frame may arrive after the pinger guard is dropped, got {after:?}"
        );
    }
}
