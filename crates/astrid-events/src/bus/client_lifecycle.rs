//! Listener-owned connection lifecycle publication.
//!
//! Ordinary bus publication still broadcasts `client.v1.*` notifications.
//! Only the publisher issued with a bus reaches that bus's lifecycle registry.

use std::sync::Arc;

use super::{AuditPublisher, EventBus, KernelReplyPublisher, PermanentObserver};
use crate::event::{AstridEvent, EventMetadata};
use crate::ipc::IpcMessage;
use crate::subscriber::SubscriberRegistry;

/// The authority to publish listener connection lifecycle on the bus that issued it.
///
/// The bus mints this value. It is not [`Clone`]: callers share one authority
/// by cloning the `Arc` returned with the bus. A publisher issued by another
/// bus is ignored, and that attempt does not broadcast.
#[derive(Debug)]
pub struct ClientLifecyclePublisher(Arc<()>);

impl ClientLifecyclePublisher {
    /// Publish one lifecycle transition.
    ///
    /// Returns `false` when this bus did not issue the publisher. Nothing is
    /// broadcast in that case. `true` means this bus accepted the publisher and
    /// `publish_authorized` ran. The lifecycle observer is notified only for
    /// lifecycle topics, which are the only topics production callers send. A
    /// private-prompt or audit-topic event is dropped inside that call while
    /// `true` is still returned.
    #[must_use]
    pub fn publish(&self, bus: &EventBus, metadata: EventMetadata, message: IpcMessage) -> bool {
        if !bus
            .client_lifecycle_authority
            .as_ref()
            .is_some_and(|authority| Arc::ptr_eq(authority, &self.0))
        {
            return false;
        }
        let event = AstridEvent::Ipc { metadata, message };
        let _ = bus.publish_reserved_guarded(
            (event, None, Some(&bus.client_lifecycle)),
            None,
            None,
            Vec::new(),
            None,
            || Some(()),
        );
        true
    }
}

/// One-time registration for the synchronous lifecycle observer.
///
/// Consumed when the observer is attached. It is not [`Clone`], so a copied
/// token cannot register a second observer.
#[derive(Debug)]
pub struct ClientLifecycleRegistration {
    registry: Arc<SubscriberRegistry>,
}

impl ClientLifecycleRegistration {
    /// Register `callback` for the lifetime of the bus.
    ///
    /// The callback must return quickly and must not own this event bus.
    pub fn observe<F>(self, name: &'static str, callback: F)
    where
        F: Fn(&AstridEvent) + Send + Sync + 'static,
    {
        self.registry
            .register(Arc::new(PermanentObserver { name, callback }));
    }
}

fn issue_client_lifecycle(
    bus: &mut EventBus,
) -> (Arc<ClientLifecyclePublisher>, ClientLifecycleRegistration) {
    let authority = Arc::new(());
    bus.client_lifecycle_authority = Some(Arc::clone(&authority));
    (
        Arc::new(ClientLifecyclePublisher(authority)),
        ClientLifecycleRegistration {
            registry: Arc::clone(&bus.client_lifecycle),
        },
    )
}

impl EventBus {
    /// Create a bus that reserves audit publication and listener lifecycle.
    ///
    /// Both authorities are minted here, before the bus is shared. Lifecycle
    /// publication is not a method on an already shared bus.
    #[must_use]
    pub fn new_with_native_authorities() -> (
        Self,
        AuditPublisher,
        Arc<ClientLifecyclePublisher>,
        ClientLifecycleRegistration,
    ) {
        let (mut bus, audit) = Self::new_with_audit_publisher();
        let (publisher, registration) = issue_client_lifecycle(&mut bus);
        (bus, audit, publisher, registration)
    }

    /// Mint listener lifecycle, audit, and reply authority before sharing the bus.
    #[must_use]
    pub fn new_kernel_with_lifecycle() -> (
        Self,
        KernelReplyPublisher,
        AuditPublisher,
        Arc<ClientLifecyclePublisher>,
        ClientLifecycleRegistration,
    ) {
        let (mut bus, reply, audit) = Self::new_kernel_with_audit();
        let (publisher, registration) = issue_client_lifecycle(&mut bus);
        (bus, reply, audit, publisher, registration)
    }

    /// Mint listener lifecycle alongside the hosted kernel's private authorities.
    #[must_use]
    pub fn new_hosted_kernel_with_lifecycle() -> (
        Self,
        KernelReplyPublisher,
        AuditPublisher,
        Arc<ClientLifecyclePublisher>,
        ClientLifecycleRegistration,
    ) {
        let (mut bus, reply, audit) = Self::new_hosted_kernel_with_audit();
        let (publisher, registration) = issue_client_lifecycle(&mut bus);
        (bus, reply, audit, publisher, registration)
    }

    /// Create a bus that reserves listener lifecycle and not the audit topic.
    ///
    /// `capacity` is the broadcast capacity passed to [`EventBus::with_capacity`].
    #[must_use]
    pub fn with_client_lifecycle(
        capacity: usize,
    ) -> (
        Self,
        Arc<ClientLifecyclePublisher>,
        ClientLifecycleRegistration,
    ) {
        let mut bus = Self::with_capacity(capacity);
        let (publisher, registration) = issue_client_lifecycle(&mut bus);
        (bus, publisher, registration)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::ipc::{IpcPayload, Topic};

    fn message() -> IpcMessage {
        IpcMessage::new(
            Topic::client_connect(),
            IpcPayload::Connect,
            uuid::Uuid::nil(),
        )
    }

    #[test]
    fn client_lifecycle_publication_requires_the_exact_bus_authority() {
        let (bus, publisher, registration) = EventBus::with_client_lifecycle(8);
        let (_, foreign, _) = EventBus::with_client_lifecycle(8);
        let mut received = bus.subscribe();
        let hits = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&hits);
        registration.observe("lifecycle-test", move |_| {
            seen.fetch_add(1, Ordering::Relaxed);
        });
        let metadata = EventMetadata::new("lifecycle publication test");
        let message = message();

        assert!(
            bus.publish(AstridEvent::Ipc {
                metadata: metadata.clone(),
                message: message.clone(),
            }) > 0
        );
        assert!(received.try_recv().is_some());
        assert_eq!(hits.load(Ordering::Relaxed), 0);

        assert!(
            !foreign.publish(&bus, metadata.clone(), message.clone()),
            "a publisher from another bus must be refused"
        );
        assert!(received.try_recv().is_none());
        assert_eq!(hits.load(Ordering::Relaxed), 0);

        assert!(
            publisher.publish(&bus, metadata, message),
            "the issuing bus must accept its publisher"
        );
        assert!(received.try_recv().is_some());
        assert_eq!(hits.load(Ordering::Relaxed), 1);
    }
}
