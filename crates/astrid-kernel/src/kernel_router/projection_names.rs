//! Projection-name diagnostic request boundary.
//!
//! This method is intentionally transported as a named raw-JSON request rather
//! than extending the public exhaustive [`KernelRequest`] and
//! [`KernelResponse`] enums. The module owns the complete boundary: strict wire
//! decoding, authenticated caller resolution, capability enforcement, audit,
//! and store dispatch.

use std::sync::Arc;

use astrid_audit::{AuditOutcome, AuthorizationProof};
use astrid_events::ipc::{DeviceStamp, IpcMessage, RequestOwnerId, Topic};
use astrid_events::kernel_api::{
    KernelResponse, PROJECTION_NAME_DIAGNOSTIC_METHOD, ProjectionNamePolicyPreset,
};
use tracing::warn;

use crate::runtime_work::OwnedWorkPermit;

use super::caller::MANAGEMENT_CALLER_REQUIRED;
use super::response::response_event;
use super::{AdminAuditEntry, admit_management_request, record_admin_audit, response_topic_for};

const REQUIRED_CAPABILITY: &str = "system:status";

#[derive(serde::Deserialize)]
struct WireRequest {
    method: String,
    params: WireParams,
}

#[derive(serde::Deserialize)]
struct WireParams {
    policy: ProjectionNamePolicyPreset,
}

/// Handle the projection diagnostic when `value` names its additive method.
///
/// Returns `false` without side effects for every other method so the parent
/// router can continue with the stable `KernelRequest` decoder.
pub(super) async fn try_handle(
    kernel: &Arc<crate::Kernel>,
    message: &IpcMessage,
    value: &serde_json::Value,
) -> bool {
    if value.get("method").and_then(serde_json::Value::as_str)
        != Some(PROJECTION_NAME_DIAGNOSTIC_METHOD)
    {
        return false;
    }

    let Some(work) = kernel.runtime_work.admit_owned() else {
        publish_notice(
            kernel,
            response_topic_for(&message.topic),
            message.principal.as_deref().unwrap_or("anonymous"),
            message.device_stamp(),
            message.request_owner,
            KernelResponse::Error("runtime is shutting down".to_owned()),
        );
        return true;
    };

    let request = match serde_json::from_value::<WireRequest>(value.clone()) {
        Ok(request) if request.method == PROJECTION_NAME_DIAGNOSTIC_METHOD => request,
        Ok(_) | Err(_) => {
            publish_notice(
                kernel,
                response_topic_for(&message.topic),
                message.principal.as_deref().unwrap_or("anonymous"),
                message.device_stamp(),
                message.request_owner,
                KernelResponse::Error("invalid projection-name diagnostic request".to_owned()),
            );
            return true;
        },
    };
    let caller = match super::resolve_management_caller(message) {
        Ok(caller) => caller,
        Err(error) => {
            warn!(
                security_event = true,
                topic = %message.topic,
                reason = error.reason(),
                "Rejected projection-name diagnostic without a valid principal"
            );
            publish_notice(
                kernel,
                response_topic_for(&message.topic),
                message.principal.as_deref().unwrap_or("anonymous"),
                message.device_stamp(),
                message.request_owner,
                KernelResponse::Error(MANAGEMENT_CALLER_REQUIRED.to_string()),
            );
            return true;
        },
    };

    handle(
        kernel,
        message.topic.clone(),
        caller,
        message.device_stamp(),
        message.request_owner,
        request.params.policy,
        &Arc::new(work),
    )
    .await;
    true
}

async fn handle(
    kernel: &Arc<crate::Kernel>,
    topic: Topic,
    caller: super::ManagementCaller,
    device: astrid_events::ipc::DeviceStamp<'_>,
    request_owner: Option<RequestOwnerId>,
    policy: ProjectionNamePolicyPreset,
    #[cfg_attr(target_family = "wasm", allow(unused_variables))] work: &Arc<OwnedWorkPermit>,
) {
    let super::ManagementCaller {
        principal: caller,
        expected_uid,
        ..
    } = caller;
    // Retain the immutable owner before the authorization or audit can yield.
    let captured = kernel.principal_directory.bound_uid(&caller, expected_uid);
    let admission_uid = captured.as_ref().ok().copied().or(expected_uid);
    let response_topic = response_topic_for(&topic);
    let authorization =
        admit_management_request(kernel, &caller, admission_uid, device, REQUIRED_CAPABILITY)
            .await
            .map_err(|error| error.to_string());
    let (proof, outcome) = match &authorization {
        Ok(_) => (
            AuthorizationProof::System {
                reason: format!("policy allow: {caller} holds {REQUIRED_CAPABILITY}"),
            },
            AuditOutcome::success(),
        ),
        Err(reason) => (
            AuthorizationProof::Denied {
                reason: reason.clone(),
            },
            AuditOutcome::failure(reason.clone()),
        ),
    };
    record_admin_audit(
        kernel,
        AdminAuditEntry {
            caller: &caller,
            caller_uid: admission_uid,
            method: PROJECTION_NAME_DIAGNOSTIC_METHOD,
            required_cap: REQUIRED_CAPABILITY,
            device_key_id: device.fingerprint,
            target_principal: None,
            params: Some(serde_json::json!({ "policy": policy })),
            authorization: proof,
            outcome,
        },
    )
    .await;
    let authorization = match authorization {
        Ok(authorization) => authorization,
        Err(reason) => {
            publish_notice(
                kernel,
                response_topic,
                caller.as_str(),
                device,
                request_owner,
                KernelResponse::Error(reason),
            );
            return;
        },
    };

    let pinned_device = astrid_events::ipc::DeviceStamp {
        fingerprint: device.fingerprint,
        registration: authorization
            .device_registration
            .map(Into::into)
            .or(device.registration),
    };

    #[cfg(not(target_family = "wasm"))]
    if let (Some(store), Ok(_)) = (kernel.principal_store.as_ref(), &captured) {
        let authorization = Arc::new(authorization);
        let reply =
            read_bound_report(kernel, store, &authorization, pinned_device, policy, work).await;
        publish_bound_reply(
            kernel,
            &authorization,
            response_topic,
            pinned_device,
            request_owner,
            reply,
        );
        return;
    }

    #[cfg(target_family = "wasm")]
    let _ = policy;
    let error = captured.err().map_or_else(
        || "projection-name diagnosis is unavailable on this host".to_owned(),
        |error| error.to_string(),
    );
    publish_notice(
        kernel,
        response_topic,
        caller.as_str(),
        pinned_device,
        request_owner,
        KernelResponse::Error(error),
    );
}

#[cfg(not(target_family = "wasm"))]
fn publish_bound_reply(
    kernel: &crate::Kernel,
    authorization: &super::AuthorizedRequest,
    topic: Topic,
    device: DeviceStamp<'_>,
    request_owner: Option<RequestOwnerId>,
    reply: Result<serde_json::Value, String>,
) {
    let caller = &authorization.principal;
    let reply = match reply {
        Ok(value) => Ok(value),
        Err(error) => serde_json::to_value(KernelResponse::Error(error)),
    };
    let Ok(value) = reply else { return };
    let event = response_event(
        kernel,
        topic.clone(),
        caller.as_str(),
        device,
        request_owner,
        authorization.expected_uid,
        value,
    );
    if kernel
        .reply_publisher
        .publish_guarded(&kernel.event_bus, event, || {
            let policy = try_hold_diagnostic_policy(kernel, authorization)?;
            let directory = kernel
                .principal_directory
                .try_guard_binding(caller, authorization.expected_uid?)?;
            Some((policy, directory))
        })
        .is_none()
    {
        publish_notice(
            kernel,
            topic,
            caller.as_str(),
            device,
            request_owner,
            KernelResponse::Error("projection diagnostic binding unavailable".to_owned()),
        );
    }
}

#[cfg(not(target_family = "wasm"))]
fn try_hold_diagnostic_policy<'a>(
    kernel: &'a crate::Kernel,
    authorization: &super::AuthorizedRequest,
) -> Option<impl Sized + use<'a>> {
    // Group publication takes the administration lock. The profile cache
    // also serializes removal and invalidation with its own write lock.
    let administration = kernel.admin_write_lock.try_lock().ok()?;
    let groups = kernel.groups.load_full();
    if !Arc::ptr_eq(&groups, &authorization.groups) {
        return None;
    }
    let caller = &authorization.principal;
    let retirement = kernel.capabilities.try_hold_unfenced_principal(caller)?;
    let profile = kernel
        .profile_cache
        .try_hold_snapshot(caller, &authorization.profile)?;
    Some((administration, retirement, profile))
}

fn publish_notice(
    kernel: &crate::Kernel,
    topic: Topic,
    principal: &str,
    device: DeviceStamp<'_>,
    request_owner: Option<RequestOwnerId>,
    response: KernelResponse,
) {
    if let Ok(value) = serde_json::to_value(response) {
        let _ = kernel.reply_publisher.publish(
            &kernel.event_bus,
            response_event(kernel, topic, principal, device, request_owner, None, value),
        );
    }
}

#[cfg(not(target_family = "wasm"))]
async fn read_bound_report(
    kernel: &Arc<crate::Kernel>,
    store: &astrid_storage::RuntimePrincipalStore,
    authorization: &Arc<super::AuthorizedRequest>,
    device: astrid_events::ipc::DeviceStamp<'_>,
    policy: ProjectionNamePolicyPreset,
    work: &Arc<OwnedWorkPermit>,
) -> Result<serde_json::Value, String> {
    let caller = &authorization.principal;
    let response = read_bound_catalog(kernel, store, authorization, policy, Arc::clone(work))
        .await
        .map_err(|error| error.to_string())
        .and_then(|report| {
            let report = serde_json::to_value(report).map_err(|error| error.to_string())?;
            serde_json::to_value(KernelResponse::Success(report)).map_err(|error| error.to_string())
        });
    // Bus publication follows this observation. Keep bus observers outside
    // the directory lock, since an observer can call back into the directory.
    admit_management_request(
        kernel,
        caller,
        authorization.expected_uid,
        device,
        REQUIRED_CAPABILITY,
    )
    .await
    .map_err(|error| error.to_string())?;
    response
}

#[cfg(not(target_family = "wasm"))]
async fn read_bound_catalog(
    kernel: &Arc<crate::Kernel>,
    store: &astrid_storage::RuntimePrincipalStore,
    authorization: &Arc<super::AuthorizedRequest>,
    policy: ProjectionNamePolicyPreset,
    work: Arc<OwnedWorkPermit>,
) -> astrid_storage::StorageResult<astrid_core::kernel_api::ProjectionNameDiagnostic> {
    let uid = authorization.expected_uid.ok_or_else(|| {
        astrid_storage::StorageError::InvalidKey(
            "projection diagnostic owner unavailable".to_owned(),
        )
    })?;
    let worker_kernel = Arc::clone(kernel);
    let worker_authorization = Arc::clone(authorization);
    store
        .projection_name_diagnostic_for_alias_retaining(
            authorization.principal.clone(),
            uid,
            policy,
            work,
            move |read| {
                let _admission = try_hold_diagnostic_policy(&worker_kernel, &worker_authorization)
                    .ok_or_else(|| {
                        astrid_storage::StorageError::InvalidKey(
                            "projection diagnostic policy unavailable".to_owned(),
                        )
                    })?;
                read.read()
            },
        )
        .await
}

#[cfg(all(test, not(target_family = "wasm")))]
mod tests {
    use super::*;
    use astrid_core::dirs::AstridHome;
    use astrid_core::identity::PrincipalUid;
    use astrid_core::principal::PrincipalId;
    use astrid_core::profile::{AuthConfig, AuthMethod, DeviceKey, DeviceKeyId, DeviceScope};

    #[tokio::test]
    async fn diagnostic_shutdown_waits_for_the_worker_after_waiter_cancellation() {
        use std::sync::mpsc;
        use std::time::Duration;

        let home = tempfile::tempdir().expect("tempdir");
        let kernel = crate::test_kernel_with_home(AstridHome::from_path(home.path())).await;
        let alias = PrincipalId::default();
        let uid = kernel
            .principal_directory
            .uid_for(&alias)
            .expect("principal UID");
        let store = kernel
            .principal_store
            .as_ref()
            .expect("runtime storage")
            .clone();
        let (started, entered) = tokio::sync::oneshot::channel();
        let (release, released) = mpsc::channel();
        let runtime_work = Arc::clone(&kernel.runtime_work);
        let timeout = Duration::from_secs(5);
        let waiter = tokio::spawn(async move {
            let work = Arc::new(runtime_work.admit_owned().expect("runtime open"));
            store
                .projection_name_diagnostic_for_alias_retaining(
                    alias,
                    uid,
                    ProjectionNamePolicyPreset::UnicodeCanonicalCaselessV1,
                    Arc::clone(&work),
                    move |read| {
                        started.send(()).expect("diagnostic worker entered");
                        released
                            .recv_timeout(timeout)
                            .expect("release diagnostic worker");
                        read.read()
                    },
                )
                .await
        });

        tokio::time::timeout(timeout, entered)
            .await
            .unwrap()
            .unwrap();
        waiter.abort();
        assert!(waiter.await.expect_err("cancelled waiter").is_cancelled());

        let mut close = std::pin::pin!(kernel.runtime_work.close());
        assert!(
            std::future::poll_fn(|cx| std::task::Poll::Ready(close.as_mut().poll(cx).is_pending()))
                .await
        );
        assert!(kernel.runtime_work.admit_owned().is_none());
        release.send(()).expect("release diagnostic worker");
        tokio::time::timeout(timeout, close)
            .await
            .expect("shutdown resumes after the blocking worker releases admission");
    }

    enum PolicyChange {
        RetirePrincipal,
        RemoveDevice,
        ReplaceGroups,
    }

    #[tokio::test]
    async fn diagnostic_enqueue_refuses_principal_retirement() {
        assert_diagnostic_refused_after(PolicyChange::RetirePrincipal).await;
    }

    #[tokio::test]
    async fn diagnostic_enqueue_refuses_device_revocation() {
        assert_diagnostic_refused_after(PolicyChange::RemoveDevice).await;
    }

    #[tokio::test]
    async fn diagnostic_enqueue_refuses_group_policy_replacement() {
        assert_diagnostic_refused_after(PolicyChange::ReplaceGroups).await;
    }

    async fn assert_diagnostic_refused_after(change: PolicyChange) {
        let home = tempfile::tempdir().expect("tempdir");
        let kernel = crate::test_kernel_with_home(AstridHome::from_path(home.path())).await;
        let caller = PrincipalId::new("alice").expect("valid principal");
        let uid = PrincipalUid::from_bytes([0x20; 32]);
        kernel
            .principal_directory
            .register(caller.clone(), uid)
            .expect("register principal");
        let registered = DeviceKey::new("e".repeat(64), DeviceScope::Full, None, 0);
        let fingerprint = registered.key_id.clone();
        let device = DeviceStamp {
            fingerprint: Some(&fingerprint),
            registration: registered.registration_id.map(Into::into),
        };
        let profile = astrid_core::profile::PrincipalProfile {
            grants: vec![REQUIRED_CAPABILITY.to_owned()],
            auth: AuthConfig {
                methods: vec![AuthMethod::Keypair],
                public_keys: vec![registered],
            },
            ..Default::default()
        };
        profile
            .save_to_path(&astrid_core::profile::PrincipalProfile::path_for(
                &kernel.astrid_home,
                &caller,
            ))
            .expect("save principal profile");
        let authorization = Arc::new(
            admit_management_request(&kernel, &caller, Some(uid), device, REQUIRED_CAPABILITY)
                .await
                .expect("authorize diagnostic"),
        );
        let store = kernel.principal_store.as_ref().expect("runtime storage");
        let policy = ProjectionNamePolicyPreset::UnicodeCanonicalCaselessV1;
        let work = Arc::new(kernel.runtime_work.admit_owned().expect("running"));
        assert!(
            read_bound_catalog(&kernel, store, &authorization, policy, Arc::clone(&work))
                .await
                .is_ok()
        );
        let topic = Topic::kernel_response("projection_names.retirement");
        let mut responses = kernel.event_bus.subscribe_topic(topic.as_str());
        let owner = Some(RequestOwnerId::generate());
        let report = serde_json::json!({"catalog": "bound owner only"});
        let mut send = || {
            publish_bound_reply(
                &kernel,
                &authorization,
                topic.clone(),
                device,
                owner,
                Ok(report.clone()),
            );
            let event = responses.try_recv().expect("diagnostic reply");
            let astrid_events::AstridEvent::Ipc { message, .. } = &*event else {
                panic!("expected IPC response");
            };
            assert_eq!(message.request_owner, owner);
            let astrid_events::ipc::IpcPayload::RawJson(value) = &message.payload else {
                panic!("expected diagnostic JSON");
            };
            value.clone()
        };
        assert_eq!(send(), report);

        apply_policy_change(change, &kernel, &authorization, &fingerprint).await;
        assert_eq!(
            kernel
                .principal_directory
                .bound_uid(&caller, Some(uid))
                .expect("live binding"),
            uid
        );
        let read = read_bound_catalog(&kernel, store, &authorization, policy, work).await;
        assert!(
            matches!(read, Err(astrid_storage::StorageError::InvalidKey(reason))
            if reason == "projection diagnostic policy unavailable")
        );
        let response: KernelResponse = serde_json::from_value(send()).expect("refusal frame");
        assert!(matches!(response, KernelResponse::Error(reason)
            if reason == "projection diagnostic binding unavailable"));
        assert!(responses.try_recv().is_none());
    }

    async fn apply_policy_change(
        change: PolicyChange,
        kernel: &crate::Kernel,
        authorization: &super::super::AuthorizedRequest,
        fingerprint: &str,
    ) {
        let caller = &authorization.principal;
        match change {
            PolicyChange::RetirePrincipal => {
                kernel
                    .capabilities
                    .begin_principal_retirement(caller.clone())
                    .await;
            },
            PolicyChange::RemoveDevice => {
                let key = DeviceKeyId::new(fingerprint).expect("fingerprint");
                let removal = kernel
                    .profile_cache
                    .remove_paired_device(caller, &key)
                    .expect("apply device revocation");
                assert!(matches!(
                    removal,
                    astrid_capsule::profile_cache::DeviceRemoval::Removed(_)
                ));
            },
            PolicyChange::ReplaceGroups => {
                let _administration = kernel.admin_write_lock.lock().await;
                let replacement = Arc::new(authorization.groups.as_ref().clone());
                kernel.groups.store(replacement);
            },
        }
    }
}
