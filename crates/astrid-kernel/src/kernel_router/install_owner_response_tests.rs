//! Recipient regression for the install-owner error returns.
//!
//! `publish_response` is test-only and stamps an empty recipient, so a
//! `cargo test` build would still pass if those two returns dropped the
//! ingress owner. These tests drive `spawn_kernel_router` and require the
//! error frame to keep the inbound owner, caller, and device.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex, PoisonError};
use std::time::Duration;

use astrid_core::profile::{AuthMethod, DeviceKey, DeviceScope};
use astrid_core::{PrincipalId, PrincipalProfile, PrincipalUid};
use astrid_events::ipc::{IpcMessage, IpcPayload, RequestOwnerId};
use astrid_events::kernel_api::{KernelRequest, KernelResponse};

use super::spawn_kernel_router;

use std::sync::Arc;

struct RecheckGate {
    entered: tokio::sync::oneshot::Sender<()>,
    release: tokio::sync::oneshot::Receiver<()>,
}

static RECHECK_GATES: LazyLock<Mutex<HashMap<usize, RecheckGate>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

struct RecheckGuard {
    key: usize,
}

impl Drop for RecheckGuard {
    fn drop(&mut self) {
        let mut gates = RECHECK_GATES.lock().unwrap_or_else(PoisonError::into_inner);
        gates.remove(&self.key);
    }
}

fn arm_install_owner_recheck(
    kernel: &Arc<crate::Kernel>,
    entered: tokio::sync::oneshot::Sender<()>,
    release: tokio::sync::oneshot::Receiver<()>,
) -> RecheckGuard {
    let key = Arc::as_ptr(kernel) as usize;
    let mut gates = RECHECK_GATES.lock().unwrap_or_else(PoisonError::into_inner);
    gates.insert(key, RecheckGate { entered, release });
    RecheckGuard { key }
}

/// Park a test that armed [`arm_install_owner_recheck`] until it releases the
/// gate. Unarmed handlers, including every other router test, return here
/// without awaiting.
pub(super) async fn wait_for_install_owner_recheck(kernel: &Arc<crate::Kernel>) {
    let gate = {
        let mut gates = RECHECK_GATES.lock().unwrap_or_else(PoisonError::into_inner);
        gates.remove(&(Arc::as_ptr(kernel) as usize))
    };
    if let Some(gate) = gate {
        let _ = gate.entered.send(());
        let _ = gate.release.await;
    }
}

struct BatchProbe {
    caller: PrincipalId,
    target: PrincipalId,
    owner: RequestOwnerId,
    device_key_id: String,
    device_registration_id: Option<uuid::Uuid>,
}

fn seed_profile(kernel: &Arc<crate::Kernel>, principal: &PrincipalId, profile: &PrincipalProfile) {
    let path = PrincipalProfile::path_for(&kernel.astrid_home, principal);
    profile.save_to_path(&path).expect("seed profile");
    kernel.profile_cache.invalidate(principal);
}

fn register_principal(kernel: &Arc<crate::Kernel>, principal: &PrincipalId, byte: u8) {
    kernel
        .principal_directory
        .register(principal.clone(), PrincipalUid::from_bytes([byte; 32]))
        .expect("register durable principal identity");
}

async fn open_install_router(
    register_target: bool,
) -> (tempfile::TempDir, Arc<crate::Kernel>, BatchProbe) {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = astrid_core::dirs::AstridHome::from_path(dir.path());
    let kernel = crate::test_kernel_with_home(home).await;
    let caller = PrincipalId::new("install_owner_caller").expect("caller principal");
    let target = PrincipalId::new("install_owner_target").expect("target principal");
    let device = DeviceKey::new("a".repeat(64), DeviceScope::Full, None, 0);
    let device_key_id = device.key_id.clone();
    let device_registration_id = device.registration_id.map(Into::into);
    let mut profile = PrincipalProfile {
        grants: vec!["capsule:install".to_string()],
        ..PrincipalProfile::default()
    };
    profile.auth.methods.push(AuthMethod::Keypair);
    profile.auth.public_keys = vec![device];
    seed_profile(&kernel, &caller, &profile);
    register_principal(&kernel, &caller, 11);
    if register_target {
        register_principal(&kernel, &target, 12);
    }
    drop(spawn_kernel_router(Arc::clone(&kernel)));
    let probe = BatchProbe {
        caller,
        target,
        owner: RequestOwnerId::generate(),
        device_key_id,
        device_registration_id,
    };
    (dir, kernel, probe)
}

async fn batch_error_frame(
    kernel: &Arc<crate::Kernel>,
    probe: &BatchProbe,
    suffix: &str,
) -> (KernelResponse, IpcMessage) {
    let request_topic = astrid_events::ipc::Topic::kernel_request(suffix);
    let response_topic = astrid_events::ipc::Topic::kernel_response(suffix);
    let mut receiver = kernel.event_bus.subscribe_topic(response_topic.as_str());
    let payload = serde_json::to_value(KernelRequest::BeginCapsuleInstallBatch {
        target_principal: Some(probe.target.clone()),
        members: Vec::new(),
    })
    .expect("serialize batch request");
    let mut message = IpcMessage::new(
        request_topic,
        IpcPayload::RawJson(payload),
        kernel.session_id.0,
    )
    .with_principal(probe.caller.as_str())
    .with_request_owner(probe.owner);
    message.device_key_id = Some(probe.device_key_id.clone());
    message.device_registration_id = probe.device_registration_id;
    let _ = kernel.event_bus.publish(astrid_events::AstridEvent::Ipc {
        metadata: astrid_events::EventMetadata::new("test"),
        message,
    });

    let event = astrid_runtime::time::timeout(Duration::from_secs(10), receiver.recv())
        .await
        .expect("install-owner error within 10s")
        .expect("response event");
    let astrid_events::AstridEvent::Ipc { message, .. } = event.as_ref() else {
        panic!("expected IPC response");
    };
    let IpcPayload::RawJson(value) = &message.payload else {
        panic!("expected raw JSON response");
    };
    let response: KernelResponse =
        serde_json::from_value(value.clone()).expect("typed kernel response");
    (response, message.clone())
}

fn assert_bound_identity_error(
    message: &IpcMessage,
    response: &KernelResponse,
    probe: &BatchProbe,
    expected_reason: &str,
) {
    assert_eq!(message.request_owner, Some(probe.owner));
    assert_eq!(message.principal.as_deref(), Some(probe.caller.as_str()));
    assert_eq!(
        message.device_key_id.as_deref(),
        Some(probe.device_key_id.as_str())
    );
    assert_eq!(message.device_registration_id, probe.device_registration_id);
    let KernelResponse::Error(reason) = response else {
        panic!("expected install-owner error, got {response:?}");
    };
    assert!(
        reason.contains(expected_reason),
        "expected {expected_reason}, got {reason}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn install_owner_error_keeps_request_owner_when_target_is_unregistered() {
    let (_dir, kernel, probe) = open_install_router(false).await;
    let (response, message) =
        batch_error_frame(&kernel, &probe, "install-owner-unregistered").await;
    assert_bound_identity_error(
        &message,
        &response,
        &probe,
        "principal alias install_owner_target has no registered durable identity",
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn install_owner_error_keeps_request_owner_when_identity_changes() {
    let (_dir, kernel, probe) = open_install_router(true).await;
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let _guard = arm_install_owner_recheck(&kernel, entered_tx, release_rx);

    let request_topic = astrid_events::ipc::Topic::kernel_request("install-owner-rebind");
    let response_topic = astrid_events::ipc::Topic::kernel_response("install-owner-rebind");
    let mut receiver = kernel.event_bus.subscribe_topic(response_topic.as_str());
    let payload = serde_json::to_value(KernelRequest::BeginCapsuleInstallBatch {
        target_principal: Some(probe.target.clone()),
        members: Vec::new(),
    })
    .expect("serialize batch request");
    let mut message = IpcMessage::new(
        request_topic,
        IpcPayload::RawJson(payload),
        kernel.session_id.0,
    )
    .with_principal(probe.caller.as_str())
    .with_request_owner(probe.owner);
    message.device_key_id = Some(probe.device_key_id.clone());
    message.device_registration_id = probe.device_registration_id;
    let _ = kernel.event_bus.publish(astrid_events::AstridEvent::Ipc {
        metadata: astrid_events::EventMetadata::new("test"),
        message,
    });

    astrid_runtime::time::timeout(Duration::from_secs(10), entered_rx)
        .await
        .expect("handler reached the post-admission identity recheck")
        .expect("recheck gate stayed open");
    let target_uid = kernel
        .principal_directory
        .uid_for(&probe.target)
        .expect("target identity captured before the recheck");
    kernel
        .principal_directory
        .rename(
            target_uid,
            &probe.target,
            PrincipalId::new("install_owner_rebound").expect("rebound alias"),
        )
        .expect("rebind target before ensure_current");
    release_tx
        .send(())
        .expect("handler is waiting on the identity recheck");

    let event = astrid_runtime::time::timeout(Duration::from_secs(10), receiver.recv())
        .await
        .expect("identity-change error within 10s")
        .expect("response event");
    let astrid_events::AstridEvent::Ipc { message, .. } = event.as_ref() else {
        panic!("expected IPC response");
    };
    let IpcPayload::RawJson(value) = &message.payload else {
        panic!("expected raw JSON response");
    };
    let response: KernelResponse =
        serde_json::from_value(value.clone()).expect("typed kernel response");
    assert_bound_identity_error(
        message,
        &response,
        &probe,
        "install principal install_owner_target changed identity",
    );
}
