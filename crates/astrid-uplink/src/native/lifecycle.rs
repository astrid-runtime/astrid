//! Client lifecycle publication for the local socket and listener bridge.

use std::sync::Arc;

use astrid_events::{ClientLifecyclePublisher, EventBus, EventMetadata};
use astrid_types::Topic;
use astrid_types::ipc::{IpcMessage, IpcPayload};

use super::EVENT_SOURCE;

pub(super) struct LifecycleBus {
    pub(super) bus: Arc<EventBus>,
    pub(super) publisher: Arc<ClientLifecyclePublisher>,
}

pub(super) struct ConnectedClient<'a> {
    bus: &'a EventBus,
    publisher: &'a ClientLifecyclePublisher,
    principal: &'a str,
}

impl<'a> ConnectedClient<'a> {
    pub(super) fn connect(
        bus: &'a EventBus,
        publisher: &'a ClientLifecyclePublisher,
        principal: &'a str,
    ) -> Self {
        publish_listener_transition(publisher, bus, Topic::client_connect(), principal, None);
        Self {
            bus,
            publisher,
            principal,
        }
    }
}

impl Drop for ConnectedClient<'_> {
    fn drop(&mut self) {
        publish_listener_transition(
            self.publisher,
            self.bus,
            Topic::client_disconnect(),
            self.principal,
            Some("socket closed"),
        );
        // Keep the native listener event target stable when this code moves.
        tracing::info!(
            target: "astrid_uplink::native",
            principal = %self.principal,
            "local client disconnected"
        );
    }
}

fn publish_listener_transition(
    publisher: &ClientLifecyclePublisher,
    event_bus: &EventBus,
    topic: Topic,
    principal: &str,
    reason: Option<&str>,
) {
    if !publish_lifecycle(publisher, event_bus, topic, principal, reason) {
        tracing::warn!(principal, "listener lifecycle publish was refused");
    }
}

/// Return value of [`ClientLifecyclePublisher::publish`].
///
/// `true` means the bus accepted the publisher and `publish_authorized` ran.
/// The lifecycle observer is notified only for lifecycle topics, which are the
/// only topics production callers send. A private-prompt or audit-topic event
/// can still return `true` without notifying that observer.
#[must_use]
pub(crate) fn publish_lifecycle(
    publisher: &ClientLifecyclePublisher,
    event_bus: &EventBus,
    topic: Topic,
    principal: &str,
    reason: Option<&str>,
) -> bool {
    let payload = match reason {
        Some(reason) => IpcPayload::Disconnect {
            reason: Some(reason.to_owned()),
        },
        None => IpcPayload::Connect,
    };
    let message = IpcMessage::new(topic, payload, uuid::Uuid::nil()).with_principal(principal);
    publisher.publish(event_bus, EventMetadata::new(EVENT_SOURCE), message)
}

#[cfg(all(test, unix))]
pub(super) fn test_lifecycle_parts() -> (Arc<EventBus>, Arc<ClientLifecyclePublisher>) {
    let (bus, publisher, _registration) = EventBus::with_client_lifecycle(1024);
    (Arc::new(bus), publisher)
}
