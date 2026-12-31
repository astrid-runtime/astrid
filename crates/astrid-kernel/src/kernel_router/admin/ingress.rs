//! Receive and dispatch the native and in-process admin broadcast requests.

use super::{
    AdminKernelRequest, Arc, ResponseRecipient, Topic, admin_response_topic, agent_derive,
    handle_admin_request, reject_admin_request_without_caller, reject_mismatched_topic,
    request_route,
};
use astrid_core::kernel_api::admin_topic_suffix;
use astrid_events::ipc::IpcPayload;
use tracing::warn;

/// Spawn the admin dispatcher task. Mirrors [`super::spawn_kernel_router`]
/// but listens on `astrid.v1.admin.*` and parses
/// [`AdminKernelRequest`] payloads.
pub(crate) fn spawn_admin_router(kernel: Arc<crate::Kernel>) -> astrid_runtime::JoinHandle<()> {
    let mut receiver = kernel
        .event_bus
        .subscribe_topic_as("astrid.v1.admin.*", "admin_router");

    astrid_runtime::spawn(async move {
        while let Some(event) = receiver.recv().await {
            let astrid_events::AstridEvent::Ipc { message, .. } = &*event else {
                continue;
            };

            let Some((actual_topic, val)) = request_route::select_envelope(message, |envelope| {
                let IpcPayload::RawJson(body) = &envelope.payload else {
                    return None;
                };
                Some((envelope.topic.as_str(), body))
            }) else {
                continue;
            };

            if agent_derive::try_dispatch(&kernel, message, val) {
                continue;
            }

            match request_route::decode(val, |body| {
                serde_json::from_value::<AdminKernelRequest>(body.clone())
            }) {
                Ok(req) => {
                    // Spawn a fresh task per request so reads
                    // (AgentList, GroupList, QuotaGet, …) run in
                    // parallel. Writes still serialize through
                    // `kernel.admin_write_lock` inside the handler.
                    // Without this, a single in-flight admin
                    // request blocked every other admin request —
                    // the dispatcher was the bottleneck pinning
                    // gateway admin throughput at ~120 RPS even on
                    // pure-read endpoints. (For an HTTP front that
                    // hosts thousands of agents the serial loop is
                    // unworkable.)
                    let caller = match super::super::resolve_management_caller(message) {
                        Ok(caller) => caller,
                        Err(error) => {
                            warn!(
                                security_event = true,
                                topic = %message.topic,
                                reason = error.reason(),
                                "Rejected admin management request without a valid principal"
                            );
                            let kernel = Arc::clone(&kernel);
                            let response_topic = admin_response_topic(&message.topic);
                            let recipient = ResponseRecipient::from_message(message);
                            let device =
                                astrid_events::ipc::OwnedDeviceStamp::from(message.device_stamp());
                            astrid_runtime::spawn(async move {
                                reject_admin_request_without_caller(
                                    &kernel,
                                    response_topic,
                                    device.as_stamp(),
                                    recipient,
                                    req,
                                    error,
                                )
                                .await;
                            });
                            continue;
                        },
                    };
                    let device = astrid_events::ipc::OwnedDeviceStamp::from(message.device_stamp());
                    let (caller, device, req) = match request_route::select_operation(
                        actual_topic,
                        (caller, device, req),
                        |request| admin_topic_suffix(&request.kind),
                    ) {
                        Ok(matched) => matched,
                        Err((expected, caller, _, mismatched)) => {
                            reject_mismatched_topic(
                                &kernel,
                                message,
                                &Topic::from_raw(expected),
                                caller,
                                mismatched,
                            );
                            continue;
                        },
                    };
                    request_route::handoff_dispatch(
                        Arc::clone(&kernel),
                        message.topic.clone(),
                        (caller, device, req),
                        |kernel, topic, (caller, device, req)| {
                            astrid_runtime::spawn(async move {
                                let device = device.as_stamp();
                                handle_admin_request(&kernel, topic, caller, device, req).await;
                            })
                        },
                    );
                },
                Err(e) => {
                    warn!(
                        error = %e,
                        topic = %message.topic,
                        "Failed to parse AdminKernelRequest from IPC"
                    );
                },
            }
        }
    })
}
