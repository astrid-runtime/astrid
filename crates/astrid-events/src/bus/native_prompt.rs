//! Dedicated handoff from the host's private prompt producer to the native uplink.

use std::sync::Arc;

use crate::event::AstridEvent;
use crate::ipc::{IpcPayload, Topic};

use super::{EventBus, PermanentObserver};

#[path = "native_prompt/topic.rs"]
mod topic;

pub(super) fn is_private_prompt(event: &AstridEvent) -> bool {
    matches!(event, AstridEvent::Ipc { message, .. }
        if topic::is_private_prompt(message.topic.as_str(), Topic::PRIVATE_ELICIT_REQUEST))
}

impl EventBus {
    /// Observe private prompts on behalf of a native transport.
    ///
    /// The callback must return quickly and must not own this event bus.
    pub fn observe_native_prompts<F>(&self, callback: F)
    where
        F: Fn(&AstridEvent) + Send + Sync + 'static,
    {
        self.native_prompts.register(Arc::new(PermanentObserver {
            name: "native_private_prompts",
            callback,
        }));
    }

    /// Offer a host-produced private prompt only to its native transport observers.
    /// Ordinary broadcast, interceptor, and guest subscription routes do not run.
    #[must_use]
    pub fn publish_native_prompt(&self, event: &AstridEvent) -> bool {
        if !is_private_prompt(event)
            || !matches!(event, AstridEvent::Ipc { message, .. }
                if matches!(message.payload, IpcPayload::ElicitRequest { .. })
                    && message.source_id.is_nil()
                    && message.principal.is_some()
                    && message.device_key_id.is_some())
        {
            return false;
        }
        let _guard = self.publish_order.lock();
        self.native_prompts.notify(event, self);
        true
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::event::EventMetadata;
    use crate::ipc::{IpcMessage, OnboardingField, OnboardingFieldType, Topic};
    use uuid::Uuid;

    use super::*;

    #[tokio::test]
    async fn private_prompt_only_reaches_its_native_observers() {
        let bus = EventBus::new();
        let topic = Topic::private_elicit_request();
        let mut broadcast = bus.subscribe();
        let mut exact = bus.subscribe_topic_routed(Uuid::new_v4(), topic.as_str(), "exact", "test");
        let mut wildcard = bus.subscribe_topic_routed(
            Uuid::new_v4(),
            "astrid.v1.private.elicit.*",
            "wild",
            "test",
        );
        let mut inbox = bus.subscribe_ordered_delivery();
        let observations = Arc::new(AtomicUsize::new(0));
        let received = Arc::clone(&observations);
        bus.observe_native_prompts(move |_| {
            received.fetch_add(1, Ordering::Relaxed);
        });
        let event = AstridEvent::Ipc {
            metadata: EventMetadata::new("test"),
            message: IpcMessage::new(
                topic,
                IpcPayload::ElicitRequest {
                    request_id: Uuid::new_v4(),
                    capsule_id: "test".into(),
                    field: OnboardingField {
                        key: "token".into(),
                        prompt: "Token".into(),
                        description: None,
                        field_type: OnboardingFieldType::Secret,
                        default: None,
                        placeholder: None,
                    },
                },
                Uuid::nil(),
            )
            .with_principal("alice")
            .with_device_key_id("0123456789abcdef"),
        };
        assert_eq!(bus.publish(event.clone()), 0);
        assert_eq!(
            bus.publish_guarded::<()>(event.clone(), || panic!(
                "private admission is refused before the callback"
            )),
            None::<usize>
        );
        assert!(matches!(
            bus.reserve_publication(event.clone()).await,
            Err(crate::DeliveryAdmissionError::Closed)
        ));
        assert_eq!(observations.load(Ordering::Relaxed), 0);
        assert!(bus.clone().publish_native_prompt(&event));
        assert_eq!(observations.load(Ordering::Relaxed), 1);
        assert!(broadcast.try_recv().is_none());
        assert!(exact.try_recv_one().is_none());
        assert!(wildcard.try_recv_one().is_none());
        assert!(
            std::future::Future::poll(
                std::pin::pin!(inbox.recv()).as_mut(),
                &mut std::task::Context::from_waker(std::task::Waker::noop()),
            )
            .is_pending()
        );
    }
}
