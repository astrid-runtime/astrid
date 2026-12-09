//! Detached reload, unload, and removal.
//!
//! The serial management router only admits the request. The permit and the
//! reply route stay with the detached task so a view wait cannot stall the
//! next management call. One struct carries that handoff; a parameter list
//! would mix the permit, the reply route, and the admitted caller.

use std::sync::Arc;

use astrid_audit::{AuditOutcome, AuthorizationProof};
use astrid_core::principal::PrincipalId;
use astrid_events::ipc::{DeviceStamp, OwnedDeviceStamp, Topic};
use astrid_events::kernel_api::{KernelRequest, KernelResponse};
use tokio::sync::OwnedSemaphorePermit;

use super::response::ResponseRecipient;
use super::{AdminAuditEntry, KeepalivePinger, publish_response_for, record_admin_audit};
use crate::runtime_work::OwnedWorkPermit;

/// Values the router must keep when lifecycle admission does not finish the
/// request itself.
pub(super) struct Continuation {
    pub(super) slot: Option<OwnedSemaphorePermit>,
    pub(super) response_topic: Topic,
    pub(super) target_principal: Option<PrincipalId>,
    pub(super) authorization: AuthorizationProof,
}

/// Borrowed router state for one lifecycle admission decision.
pub(super) struct Admission<'a> {
    pub(super) kernel: &'a Arc<crate::Kernel>,
    pub(super) request: &'a KernelRequest,
    pub(super) caller: &'a PrincipalId,
    pub(super) method: &'a str,
    pub(super) required_cap: &'a str,
    pub(super) device: DeviceStamp<'a>,
    pub(super) caller_uid: Option<astrid_core::PrincipalUid>,
    pub(super) recipient: ResponseRecipient,
    pub(super) response_topic: Topic,
    pub(super) target_principal: Option<PrincipalId>,
    pub(super) authorization: AuthorizationProof,
}

/// Owned handoff for a lifecycle request that already holds a slot.
pub(super) struct DetachedLifecycle {
    pub(super) kernel: Arc<crate::Kernel>,
    pub(super) request: KernelRequest,
    pub(super) caller: PrincipalId,
    pub(super) device: OwnedDeviceStamp,
    pub(super) recipient: ResponseRecipient,
    pub(super) response_topic: Topic,
    pub(super) request_work: OwnedWorkPermit,
    pub(super) slot: OwnedSemaphorePermit,
    pub(super) admitted_uid: Option<astrid_core::PrincipalUid>,
}

fn is_lifecycle(request: &KernelRequest) -> bool {
    matches!(
        request,
        KernelRequest::ReloadCapsule { .. }
            | KernelRequest::UnloadCapsule { .. }
            | KernelRequest::RemoveCapsule { .. }
    )
}

/// Acquire a lifecycle slot, or publish the busy reply and stop the router.
///
/// Non-lifecycle requests return [`None`] in [`Continuation::slot`] and give
/// the audit values back to the caller. A busy lifecycle request returns
/// `None` after its failure audit and error response.
pub(super) async fn admit(admission: Admission<'_>) -> Option<Continuation> {
    let Admission {
        kernel,
        request,
        caller,
        method,
        required_cap,
        device,
        caller_uid,
        recipient,
        response_topic,
        target_principal,
        authorization,
    } = admission;
    if !is_lifecycle(request) {
        return Some(Continuation {
            slot: None,
            response_topic,
            target_principal,
            authorization,
        });
    }
    let Ok(slot) = Arc::clone(&kernel.lifecycle_request_slots).try_acquire_owned() else {
        let reason = "capsule lifecycle queue is busy; retry the request";
        record_admin_audit(
            kernel,
            AdminAuditEntry {
                caller,
                caller_uid,
                method,
                required_cap,
                device_key_id: device.fingerprint,
                target_principal,
                params: None,
                authorization,
                outcome: AuditOutcome::failure(reason),
            },
        )
        .await;
        publish_response_for(
            kernel,
            response_topic,
            caller.as_str(),
            device,
            recipient,
            KernelResponse::Error(reason.into()),
        );
        return None;
    };
    Some(Continuation {
        slot: Some(slot),
        response_topic,
        target_principal,
        authorization,
    })
}

pub(super) fn spawn(work: DetachedLifecycle) {
    astrid_runtime::spawn(drive(work));
}

async fn drive(work: DetachedLifecycle) {
    let DetachedLifecycle {
        kernel,
        request: req,
        caller,
        device,
        recipient,
        response_topic,
        request_work,
        slot,
        admitted_uid,
    } = work;
    let bound_wait = matches!(
        &req,
        KernelRequest::UnloadCapsule { .. } | KernelRequest::RemoveCapsule { .. }
    );
    let pinger = KeepalivePinger::spawn(
        &kernel,
        response_topic.clone(),
        &caller,
        device.as_stamp(),
        recipient,
    );
    let task_kernel = Arc::clone(&kernel);
    let task_caller = caller.clone();
    let operation = match &req {
        KernelRequest::ReloadCapsule { id } => ("reload", id.clone()),
        KernelRequest::UnloadCapsule { id } => ("unload", id.clone()),
        KernelRequest::RemoveCapsule { id, .. } => ("remove", id.clone()),
        _ => unreachable!("only capsule lifecycle requests are dispatched here"),
    };
    let mut task = astrid_runtime::spawn(async move {
        let _slot = slot;
        let _work = request_work;
        capsule_lifecycle_response(&task_kernel, req, &task_caller, admitted_uid).await
    });
    let (res, timed_out) = await_lifecycle(&kernel, bound_wait, &mut task).await;
    drop(pinger);
    publish_response_for(
        &kernel,
        response_topic,
        caller.as_str(),
        device.as_stamp(),
        recipient,
        res,
    );
    if timed_out {
        report_late_lifecycle(operation, &caller, task).await;
    }
}

async fn await_lifecycle(
    kernel: &crate::Kernel,
    bound_wait: bool,
    task: &mut astrid_runtime::JoinHandle<KernelResponse>,
) -> (KernelResponse, bool) {
    if bound_wait {
        match astrid_runtime::time::timeout(kernel.runtime_limits.restart_quiesce_timeout, task)
            .await
        {
            Ok(result) => (
                result.unwrap_or_else(|error| lifecycle_task_failed(&error)),
                false,
            ),
            Err(_) => (
                KernelResponse::Error(
                    "capsule lifecycle request timed out; the operation may still be running"
                        .into(),
                ),
                true,
            ),
        }
    } else {
        (
            task.await
                .unwrap_or_else(|error| lifecycle_task_failed(&error)),
            false,
        )
    }
}

async fn report_late_lifecycle(
    operation: (&'static str, String),
    caller: &PrincipalId,
    task: astrid_runtime::JoinHandle<KernelResponse>,
) {
    let (method, capsule_id) = operation;
    let result = task
        .await
        .unwrap_or_else(|error| lifecycle_task_failed(&error));
    match result {
        KernelResponse::Error(error) => tracing::warn!(
            method, %capsule_id, %caller, %error,
            "Capsule lifecycle operation failed after response timeout"
        ),
        result => tracing::info!(
            method, %capsule_id, %caller, ?result,
            "Capsule lifecycle operation finished after response timeout"
        ),
    }
}

fn lifecycle_task_failed(error: &astrid_runtime::JoinError) -> KernelResponse {
    tracing::error!(%error, "Capsule lifecycle task failed");
    KernelResponse::Error("capsule lifecycle task failed".into())
}

async fn capsule_lifecycle_response(
    kernel: &Arc<crate::Kernel>,
    request: KernelRequest,
    caller: &PrincipalId,
    admitted_uid: Option<astrid_core::PrincipalUid>,
) -> KernelResponse {
    match request {
        KernelRequest::ReloadCapsule { id } => {
            reload_capsule_response(kernel, &id, caller, admitted_uid).await
        },
        KernelRequest::UnloadCapsule { id } => {
            // Unload a single capsule from the running daemon without a restart.
            // The on-disk removal that triggers this is authoritative and
            // dependency-checked by the CLI; here we only unregister the live
            // instance. `id` is client-supplied over IPC, so validate it
            // (CapsuleId::new rejects unsafe ids) before using it as a registry
            // key — never construct it unchecked from untrusted input.
            match astrid_capsule::capsule::CapsuleId::new(id.clone()) {
                Ok(cap_id) => match kernel
                    .unload_one_capsule_bound(&cap_id, caller, admitted_uid)
                    .await
                {
                    Ok(true) => KernelResponse::Success(
                        serde_json::json!({"status": "unloaded", "capsule": id}),
                    ),
                    Ok(false) => KernelResponse::Success(
                        serde_json::json!({"status": "not_loaded", "capsule": id}),
                    ),
                    Err(e) => {
                        KernelResponse::Error(format!("unload of capsule '{id}' failed: {e}"))
                    },
                },
                Err(e) => KernelResponse::Error(format!("invalid capsule id '{id}': {e}")),
            }
        },
        KernelRequest::RemoveCapsule {
            id,
            force: _,
            purge,
        } => match astrid_capsule::capsule::CapsuleId::new(id.clone()) {
            Ok(cap_id) => match kernel
                .remove_one_capsule_bound(&cap_id, caller, purge, admitted_uid)
                .await
            {
                Ok(true) => {
                    KernelResponse::Success(serde_json::json!({"status": "removed", "capsule": id}))
                },
                Ok(false) => KernelResponse::Error(format!(
                    "capsule '{id}' is not installed for principal '{caller}'"
                )),
                Err(error) => {
                    KernelResponse::Error(format!("remove of capsule '{id}' failed: {error}"))
                },
            },
            Err(error) => KernelResponse::Error(format!("invalid capsule id '{id}': {error}")),
        },
        _ => unreachable!("only capsule lifecycle requests are dispatched here"),
    }
}

async fn reload_capsule_response(
    kernel: &crate::Kernel,
    id: &str,
    caller: &PrincipalId,
    admitted_uid: Option<astrid_core::PrincipalUid>,
) -> KernelResponse {
    // Validate the untrusted id before using it as a registry key. The kernel
    // publishes capsules_loaded after a successful hot-swap.
    match astrid_capsule::capsule::CapsuleId::new(id.to_owned()) {
        Ok(cap_id) => match kernel
            .reload_capsule_for_owner(&cap_id, caller, admitted_uid)
            .await
        {
            Ok(()) => {
                KernelResponse::Success(serde_json::json!({"status": "reloaded", "capsule": id}))
            },
            Err(error) => {
                KernelResponse::Error(format!("reload of capsule '{id}' failed: {error}"))
            },
        },
        Err(error) => KernelResponse::Error(format!("invalid capsule id '{id}': {error}")),
    }
}
