//! Dispatch only a request whose operation matches the exact subscribed topic.
use vstd::prelude::*;

verus! {

pub(super) fn select<T>(actual: &str, expected: &str, request: T) -> (out: Result<T, T>)
    ensures out == if actual@ == expected@ { Ok(request) } else { Err(request) },
{
    if actual == expected { Ok(request) } else { Err(request) }
}

}

#[cfg(test)]
mod tests {
    use astrid_core::kernel_api::{
        AdminKernelRequest, AdminKernelResponse, AdminRequestKind, AdminResponseBody,
    };
    use astrid_core::{PrincipalId, dirs::AstridHome, profile::PrincipalProfile};
    use astrid_events::{AstridEvent, EventMetadata, IpcMessage, IpcPayload, ipc::Topic};

    #[tokio::test]
    async fn admin_dispatch_does_not_apply_a_request_on_a_different_operations_topic() {
        let dir = tempfile::tempdir().unwrap();
        let kernel = crate::test_kernel_with_home(AstridHome::from_path(dir.path())).await;
        let caller = PrincipalId::default();
        let target = PrincipalId::new("route-target").unwrap();
        let caller_path = PrincipalProfile::path_for(&kernel.astrid_home, &caller);
        let target_path = PrincipalProfile::path_for(&kernel.astrid_home, &target);
        PrincipalProfile {
            groups: vec!["admin".to_owned()],
            ..Default::default()
        }
        .save_to_path(&caller_path)
        .unwrap();
        kernel.profile_cache.invalidate(&caller);

        PrincipalProfile::default()
            .save_to_path(&target_path)
            .unwrap();
        let enabled = || {
            PrincipalProfile::load_from_path(&target_path)
                .unwrap()
                .enabled
        };
        assert!(enabled());
        let kind = AdminRequestKind::AgentDisable { principal: target };
        let roundtrip = |topic: &'static str, request_id: &'static str| {
            let req = AdminKernelRequest::with_request_id(request_id, kind.clone());
            let topic_rx = Topic::admin_response(topic);
            let mut receiver = kernel.event_bus.subscribe_topic(topic_rx.as_str());
            let message = IpcMessage::new(
                Topic::admin_request(topic),
                IpcPayload::RawJson(serde_json::to_value(req).unwrap()),
                uuid::Uuid::nil(),
            )
            .with_principal(caller.to_string());
            kernel.event_bus.publish(AstridEvent::Ipc {
                metadata: EventMetadata::new("test::admin_topic"),
                message,
            });
            let kernel = &kernel;
            async move {
                let reply = astrid_runtime::time::timeout(
                    std::time::Duration::from_secs(5),
                    receiver.recv(),
                )
                .await
                .unwrap()
                .unwrap();
                assert!(kernel.event_bus.is_kernel_reply(&reply));
                let AstridEvent::Ipc { message, .. } = &*reply else {
                    panic!("expected IPC reply");
                };
                let IpcPayload::RawJson(value) = &message.payload else {
                    panic!("expected admin envelope");
                };
                let reply: AdminKernelResponse = serde_json::from_value(value.clone()).unwrap();
                assert_eq!(reply.request_id.as_deref(), Some(request_id));
                reply.body
            }
        };

        let mismatch = roundtrip("agent.list", "mismatched-topic").await;
        assert!(
            matches!(mismatch, AdminResponseBody::Error(error) if error.contains("topic does not match"))
        );
        assert!(enabled());

        let valid = roundtrip("agent.disable", "matching-topic").await;
        assert!(matches!(valid, AdminResponseBody::Success(_)), "{valid:?}");
        assert!(!enabled());
    }
}
