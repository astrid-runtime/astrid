//! Native frame delivery after recipient queue admission.

use std::collections::HashMap;
use std::sync::Arc;

use astrid_core::kernel_api::audit_reply_capability;
use astrid_events::{
    AstridEvent,
    ipc::{IpcMessage, IpcPayload},
};
use tokio::io::AsyncWrite;

use super::{NativeDeliveryBinding, egress, routing, write_authority, write_message};

pub(super) fn protected_audit_capability(message: &IpcMessage) -> Option<&'static str> {
    if matches!(&message.payload, IpcPayload::RawJson(body)
    if body.as_object().is_some_and(|fields| {
        fields.get("status").and_then(serde_json::Value::as_str) == Some("Error")
            && fields.get("data").is_some_and(serde_json::Value::is_string)
            && fields.keys().all(|key| matches!(key.as_str(), "status" | "data" | "request_id"))
    })) {
        return None;
    }
    audit_reply_capability(message.topic.as_str())
}

pub(super) async fn forward_connection_egress(
    writer: &mut write_authority::ScopedWriter<'_, impl AsyncWrite + Unpin>,
    outbound: Result<egress::AdmittedFrame, egress::RecvError>,
    binding: &NativeDeliveryBinding<'_>,
    accumulators: &mut HashMap<String, Option<String>>,
) -> Option<Arc<AstridEvent>> {
    let principal = binding.identity.principal.as_str();
    let Ok(frame) = outbound else {
        tracing::error!(security_event = true, %principal, "closing lagged local uplink connection");
        return None;
    };
    if let Err(error) = forward_queued(writer, &frame, binding, accumulators).await {
        tracing::warn!(%principal, %error, "local uplink write failed");
        return None;
    }
    Some(frame.into_event())
}

pub(super) async fn drain_outbound_on_shutdown(
    writer: &mut write_authority::ScopedWriter<'_, impl AsyncWrite + Unpin>,
    receiver: &egress::EgressQueue,
    binding: &NativeDeliveryBinding<'_>,
    stream_accumulators: &mut HashMap<String, Option<String>>,
) {
    let principal = binding.identity.principal.as_str();
    loop {
        let frame = match receiver.try_recv() {
            Ok(frame) => frame,
            Err(egress::TryRecvError::Empty) => break,
            Err(egress::TryRecvError::Lagged) => {
                tracing::error!(
                    security_event = true,
                    %principal,
                    "closing lagged local uplink connection"
                );
                break;
            },
        };
        if let Err(error) = forward_queued(writer, &frame, binding, stream_accumulators).await {
            tracing::warn!(
                %principal,
                %error,
                "local uplink write failed during shutdown drain"
            );
            break;
        }
    }
}

pub(super) async fn forward_queued(
    writer: &mut write_authority::ScopedWriter<'_, impl AsyncWrite + Unpin>,
    frame: &egress::AdmittedFrame,
    binding: &NativeDeliveryBinding<'_>,
    accumulators: &mut HashMap<String, Option<String>>,
) -> std::io::Result<()> {
    if binding.lookup.is_some()
        && let AstridEvent::Ipc { message, .. } = &**frame.event()
        && let Some(capability) = protected_audit_capability(message)
    {
        if frame.prompt().is_some()
            || message.transport_principal_uid.is_none()
            || message.request_owner != Some(binding.identity.request_owner)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "native audit reply is not bound to this connection",
            ));
        }
        return forward_outbound(
            &mut writer.for_audit(capability),
            frame.event(),
            binding,
            accumulators,
        )
        .await;
    }
    let Some(lease) = frame.prompt() else {
        return forward_outbound(writer, frame.event(), binding, accumulators).await;
    };
    let mut writer = writer.for_prompt(lease);
    let mut retired_while_pending = false;
    let result = tokio::select! {
        biased;
        () = lease.wait_until_retired() => {
            retired_while_pending = true;
            Err(write_authority::prompt_retired())
        },
        result = forward_outbound(&mut writer, frame.event(), binding, accumulators) => result,
    };
    if writer.discarded(retired_while_pending) {
        // No bytes entered the socket, so the connection can write another
        // frame. An interrupted partial frame must instead close the socket.
        return Ok(());
    }
    result
}

pub(super) async fn forward_outbound(
    writer: &mut (impl AsyncWrite + Unpin),
    event: &AstridEvent,
    binding: &NativeDeliveryBinding<'_>,
    stream_accumulators: &mut HashMap<String, Option<String>>,
) -> std::io::Result<()> {
    let AstridEvent::Ipc { message, .. } = event else {
        return Ok(());
    };
    if !binding.permits_uid(message.transport_principal_uid.as_ref()) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "native transport principal binding changed",
        ));
    }
    // The per-subscription queue admitted this event synchronously at
    // publication time using immutable principal/device identity and the
    // then-current turn owner. Do not re-check mutable session state here:
    // terminal publication clears ownership after enqueueing, and a second
    // filter would discard that accepted terminal plus earlier queued deltas.
    if super::topic_policy::reconciles_stream(message.topic.as_str().as_bytes()) {
        let mut message = message.clone();
        routing::reconcile_stream(&mut message, stream_accumulators);
        write_message(writer, &message).await
    } else {
        write_message(writer, message).await
    }
}
