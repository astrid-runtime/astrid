//! Host-only publication authority for replies on a kernel's event bus.
use std::sync::Arc;

use super::EventBus;
use crate::AstridEvent;

mod selection;
pub(super) use selection::select;

/// Publication authority retained by the native kernel when it creates its bus.
#[derive(Debug)]
pub struct KernelReplyPublisher(pub(super) Arc<()>);

impl KernelReplyPublisher {
    /// Publish a reply on the bus for which this authority was issued.
    #[must_use]
    pub fn publish(&self, bus: &EventBus, event: AstridEvent) -> usize {
        self.publish_guarded(bus, event, || Some(())).unwrap_or(0)
    }

    /// Preserve the host's admission guard through the authenticated reply enqueue.
    #[must_use]
    pub fn publish_guarded<G>(
        &self,
        bus: &EventBus,
        event: AstridEvent,
        acquire: impl FnOnce() -> Option<G>,
    ) -> Option<usize> {
        bus.publish_reserved_guarded(
            (event, Some(self), None),
            None,
            None,
            Vec::new(),
            None,
            acquire,
        )
    }
}

impl EventBus {
    /// Create a kernel bus and hand its private reply publisher to the owner.
    #[must_use]
    pub fn new_kernel() -> (Self, KernelReplyPublisher) {
        Self::new().bind_kernel_replies()
    }

    /// Create a kernel bus with the private hosted elicitation lane.
    #[must_use]
    pub fn new_hosted_kernel() -> (Self, KernelReplyPublisher) {
        Self::new_hosted().bind_kernel_replies()
    }

    fn bind_kernel_replies(mut self) -> (Self, KernelReplyPublisher) {
        let stamp = Arc::new(());
        self.kernel_reply_stamp = Some(Arc::clone(&stamp));
        (self, KernelReplyPublisher(stamp))
    }

    pub(super) fn prepare_kernel_reply(
        &self,
        event: &mut AstridEvent,
        publisher: Option<&KernelReplyPublisher>,
    ) -> bool {
        let AstridEvent::Ipc { metadata, .. } = event else {
            return publisher.is_none();
        };
        let (stamp, admit) = selection::prepare_ipc(
            self.kernel_reply_stamp.as_ref(),
            publisher.map(|publisher| &publisher.0),
            Arc::ptr_eq,
        );
        // Ordinary publication clears copied stamps, including on reserved events.
        metadata.set_kernel_reply_stamp(stamp.cloned());
        admit
    }

    /// Check the provenance of an IPC event received from this bus.
    #[must_use]
    pub fn is_kernel_reply(&self, event: &AstridEvent) -> bool {
        let AstridEvent::Ipc { metadata, .. } = event else {
            return false;
        };
        select(
            self.kernel_reply_stamp.as_ref(),
            metadata.kernel_reply_stamp(),
            Arc::ptr_eq,
        )
        .is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EventMetadata, IpcMessage, IpcPayload, ipc::Topic};

    #[tokio::test]
    async fn only_the_bus_owner_can_stamp_an_enqueued_reply() {
        let (bus, publisher) = EventBus::new_kernel();
        let (_, other) = EventBus::new_kernel();
        let mut receive = bus.subscribe();
        let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
        let observed_events = Arc::clone(&observed);
        bus.observe_permanently_with_bus("kernel_reply_identity", move |event, publisher_bus| {
            if let AstridEvent::Ipc { message, .. } = event {
                observed_events.lock().unwrap().push((
                    publisher_bus.is_kernel_reply(event),
                    message.seq,
                    message.topic.clone(),
                    message.payload.clone(),
                    message.request_owner,
                ));
            }
        });
        let msg = IpcMessage::new(
            Topic::admin_response("storage.mount.status"),
            IpcPayload::RawJson(serde_json::json!({
                "request_id": "restart-status",
                "status": "Error",
                "data": "mount lease missing",
            })),
            uuid::Uuid::nil(),
        )
        .with_request_owner(crate::ipc::RequestOwnerId::generate());
        let reply = AstridEvent::Ipc {
            metadata: EventMetadata::new("test::kernel_reply"),
            message: msg,
        };
        assert_eq!(other.publish(&bus, reply.clone()), 0);
        assert!(receive.try_recv().is_none());
        assert!(observed.lock().unwrap().is_empty());

        assert!(publisher.publish(&bus.clone(), reply) > 0);
        let received = receive.recv().await.expect("authenticated reply");
        assert!(bus.is_kernel_reply(&received));
        let AstridEvent::Ipc { message, .. } = received.as_ref() else {
            panic!("kernel reply must be IPC");
        };
        assert_eq!(
            *observed.lock().unwrap(),
            [(
                true,
                message.seq,
                message.topic.clone(),
                message.payload.clone(),
                message.request_owner,
            )]
        );

        // Ordinary publication must clear a stamp even when it receives a copy.
        assert!(bus.publish((*received).clone()) > 0);
        let forwarded = receive.recv().await.expect("ordinary publication");
        assert!(!bus.is_kernel_reply(&forwarded));

        assert!(
            bus.publish_guarded((*received).clone(), || Some(()))
                .is_some()
        );
        let guarded = receive.recv().await.expect("guarded publication");
        assert!(!bus.is_kernel_reply(&guarded));
        let reserved = bus.reserve_publication((*received).clone()).await.unwrap();
        assert!(reserved.publish().unwrap() > 0);
        let enqueued = receive.recv().await.expect("reserved publication");
        assert!(!bus.is_kernel_reply(&enqueued));

        // Wire representations do not carry this process-local authority.
        let bytes = serde_json::to_vec(&*received).expect("serializable event");
        let restored = serde_json::from_slice(&bytes).expect("event round trip");
        assert!(!bus.is_kernel_reply(&restored));
    }
}
