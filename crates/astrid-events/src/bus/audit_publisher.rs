//! Native publication authority for a kernel event bus's live audit topic.
use std::sync::Arc;

use super::EventBus;
use crate::{AstridEvent, ipc::Topic};

mod policy;

/// The authority to publish audit events on the bus that issued it.
#[derive(Debug)]
pub struct AuditPublisher(Arc<()>);

impl AuditPublisher {
    /// Publish an audit event on the issuing bus. Other topics and buses
    /// reject this authority.
    #[must_use]
    pub fn publish(&self, bus: &EventBus, event: AstridEvent) -> usize {
        bus.publish_reserved_guarded(
            (event, None, None),
            None,
            None,
            Vec::new(),
            Some(self),
            || Some(()),
        )
        .unwrap_or(0)
    }
}

impl EventBus {
    /// Create a bus that reserves its live audit topic for its native owner.
    #[must_use]
    pub fn new_with_audit_publisher() -> (Self, AuditPublisher) {
        Self::new().bind_audit_publisher()
    }

    /// Create a kernel bus with both private reply and audit publication.
    #[must_use]
    pub fn new_kernel_with_audit() -> (Self, super::KernelReplyPublisher, AuditPublisher) {
        let (bus, reply) = Self::new_kernel();
        let (bus, audit) = bus.bind_audit_publisher();
        (bus, reply, audit)
    }

    /// Create a hosted kernel bus with both private reply and audit publication.
    #[must_use]
    pub fn new_hosted_kernel_with_audit() -> (Self, super::KernelReplyPublisher, AuditPublisher) {
        let (bus, reply) = Self::new_hosted_kernel();
        let (bus, audit) = bus.bind_audit_publisher();
        (bus, reply, audit)
    }

    fn bind_audit_publisher(mut self) -> (Self, AuditPublisher) {
        let authority = Arc::new(());
        self.audit_publisher = Some(Arc::clone(&authority));
        (self, AuditPublisher(authority))
    }

    pub(super) fn admits_audit(
        &self,
        event: &AstridEvent,
        publisher: Option<&AuditPublisher>,
    ) -> bool {
        let is_audit = matches!(event, AstridEvent::Ipc { message, .. }
            if message.topic.as_str() == Topic::AUDIT_ENTRY);
        let matched = super::kernel_reply::select(
            self.audit_publisher.as_ref(),
            publisher.map(|presented| &presented.0),
            Arc::ptr_eq,
        )
        .is_some();
        policy::admitted(
            is_audit,
            self.audit_publisher.is_some(),
            publisher.map(|_| matched),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EventMetadata, IpcMessage, IpcPayload};

    fn event(topic: Topic) -> AstridEvent {
        AstridEvent::Ipc {
            metadata: EventMetadata::new("audit publication test"),
            message: IpcMessage::new(topic, IpcPayload::Connect, uuid::Uuid::nil()),
        }
    }

    #[tokio::test]
    async fn audit_publication_requires_the_exact_bus_authority() {
        let (bus, audit) = EventBus::new_with_audit_publisher();
        let (_, other) = EventBus::new_with_audit_publisher();
        let mut received = bus.subscribe();
        let entry = event(Topic::audit_entry());

        assert_eq!(bus.publish(entry.clone()), 0);
        assert!(bus.reserve_publication(entry.clone()).await.is_err());
        assert_eq!(other.publish(&bus, entry.clone()), 0);
        assert_eq!(audit.publish(&bus, event(Topic::from_raw("test.other"))), 0);
        assert!(received.try_recv().is_none());

        assert!(audit.publish(&bus.clone(), entry) > 0);
        let published = received
            .try_recv()
            .expect("one authorized audit publication");
        assert_eq!(bus.publish((*published).clone()), 0);
        assert!(received.try_recv().is_none());
    }

    #[test]
    fn kernel_audit_publisher_preserves_reply_provenance() {
        let (bus, _replies, audit) = EventBus::new_kernel_with_audit();
        let mut received = bus.subscribe();
        assert!(audit.publish(&bus, event(Topic::audit_entry())) > 0);
        let published = received.try_recv().expect("kernel audit event");
        assert!(bus.is_kernel_reply(&published));
        assert_eq!(bus.publish((*published).clone()), 0);
        assert!(received.try_recv().is_none());
    }
}
