//! Dedicated handoff from the host's private prompt producer to the native uplink.

use std::sync::Arc;

use parking_lot::RwLock;
use uuid::Uuid;

use crate::event::AstridEvent;
use crate::ipc::{IpcPayload, Topic};
use crate::{RouteAdmissionGate, RouteCommitGuard};

use super::EventBus;

#[path = "native_prompt/topic.rs"]
mod topic;

pub(super) fn is_private_prompt(event: &AstridEvent) -> bool {
    matches!(event, AstridEvent::Ipc { message, .. }
        if topic::is_private_prompt(message.topic.as_str(), Topic::PRIVATE_ELICIT_REQUEST))
}

/// Owned by the exact pending request that can issue a private prompt.
pub struct NativePromptLifetime(NativePromptLease);

/// The native delivery path can retain and check this lease, but only the
/// pending request's owner can retire it.
#[derive(Clone)]
pub struct NativePromptLease {
    request_id: Uuid,
    gate: RouteAdmissionGate,
}

impl NativePromptLifetime {
    /// Create a lifetime for a host-owned private request ID.
    #[must_use]
    pub fn new(request_id: Uuid) -> Self {
        Self(NativePromptLease {
            request_id,
            gate: RouteAdmissionGate::published(),
        })
    }

    /// Bind this request's notification to its original lifetime.
    #[must_use]
    pub fn lease(&self) -> NativePromptLease {
        self.0.clone()
    }

    /// Refuse further socket polls for this prompt.
    pub fn retire(&self) {
        if self.0.gate.is_published() {
            self.0.gate.retire();
        }
    }
}

impl Drop for NativePromptLifetime {
    fn drop(&mut self) {
        self.retire();
    }
}

impl NativePromptLease {
    /// Wake a pending writer when its request stops accepting replies.
    pub async fn wait_until_retired(&self) {
        self.gate.wait_until_retired().await;
    }

    /// Hold admission only through one synchronous socket poll.
    #[must_use]
    pub fn commit_guard(&self) -> Option<RouteCommitGuard> {
        self.gate.commit_guard()
    }
}

type Observer = Arc<dyn Fn(&AstridEvent, &NativePromptLease) + Send + Sync>;

#[derive(Default)]
pub(super) struct NativePromptObservers(RwLock<Arc<Vec<Observer>>>);

impl std::fmt::Debug for NativePromptObservers {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NativePromptObservers")
            .finish_non_exhaustive()
    }
}

impl EventBus {
    /// Observe private prompts on behalf of a native transport.
    ///
    /// The callback must return quickly and must not own this event bus.
    pub fn observe_native_prompts<F>(&self, callback: F)
    where
        F: Fn(&AstridEvent, &NativePromptLease) + Send + Sync + 'static,
    {
        Arc::make_mut(&mut self.native_prompts.0.write()).push(Arc::new(callback));
    }

    /// Offer a host-produced private prompt only to its native transport observers.
    /// Ordinary broadcast, interceptor, and guest subscription routes do not run.
    #[must_use]
    pub fn publish_native_prompt(&self, event: &AstridEvent, lease: &NativePromptLease) -> bool {
        if !is_private_prompt(event)
            || !matches!(event, AstridEvent::Ipc { message, .. }
                if matches!(message.payload, IpcPayload::ElicitRequest { request_id, .. }
                    if topic::matches_request(request_id.as_u128(), lease.request_id.as_u128()))
                    && message.source_id.is_nil()
                    && message.principal.is_some()
                    && message.device_key_id.is_some())
        {
            return false;
        }
        let _guard = self.publish_order.lock();
        let observers = Arc::clone(&self.native_prompts.0.read());
        for observer in observers.iter() {
            observer(event, lease);
        }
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
        bus.observe_native_prompts(move |_, _| {
            received.fetch_add(1, Ordering::Relaxed);
        });
        let request_id = Uuid::new_v4();
        let prompt = NativePromptLifetime::new(request_id);
        let event = AstridEvent::Ipc {
            metadata: EventMetadata::new("test"),
            message: IpcMessage::new(
                topic,
                IpcPayload::ElicitRequest {
                    request_id,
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
            bus.publish_reserved(event.clone(), None, None, Vec::new()),
            0
        );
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
        assert!(
            !bus.publish_native_prompt(&event, &NativePromptLifetime::new(Uuid::new_v4()).lease())
        );
        assert!(bus.clone().publish_native_prompt(&event, &prompt.lease()));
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
