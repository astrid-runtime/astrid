//! Non-serializable authority across the native hook's broker/adapter relay.

use super::{IpcMessage, RequestOwnerId, ResponseTicket};
use crate::topic::Topic;
use uuid::Uuid;

#[derive(Clone, Debug, PartialEq, Eq)]
enum Phase {
    Broker,
    AwaitAdapter,
    Adapter(ResponseTicket),
    AwaitBroker(ResponseTicket),
}

/// A host-selected reply and its two exact internal relay hops.
///
/// This is carried only in host message metadata. Intermediate handlers never
/// receive the broker's response ticket as publish authority. Each forwarding
/// leg is checked against its selected runtime incarnation and live gate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HookReplyRoute {
    broker: ResponseTicket,
    validated: Topic,
    relay: Topic,
    phase: Phase,
}

impl HookReplyRoute {
    /// Construct only after admitting an authenticated native hook and selecting
    /// its sole live broker. Topics are derived from that admitted request.
    #[must_use]
    pub fn from_host_selection(broker: ResponseTicket, validated: Topic, relay: Topic) -> Self {
        Self {
            broker,
            validated,
            relay,
            phase: Phase::Broker,
        }
    }

    /// Advance only a normal publish from the selected live invocation. Neither
    /// a body field nor publish-as can replace this host-owned route.
    #[must_use]
    pub fn forward(
        &self,
        topic: &Topic,
        principal: &str,
        owner: Option<RequestOwnerId>,
        source: Uuid,
        generation: Option<u64>,
    ) -> Option<Self> {
        let phase = match &self.phase {
            Phase::Broker
                if topic == &self.validated
                    && self.broker.authorizes(
                        &self.broker.topic,
                        principal,
                        owner,
                        source,
                        generation,
                    ) =>
            {
                Phase::AwaitAdapter
            },
            Phase::Adapter(adapter)
                if topic == &self.relay
                    && self.broker.is_live()
                    && adapter.authorizes(
                        &self.broker.topic,
                        principal,
                        owner,
                        source,
                        generation,
                    ) =>
            {
                Phase::AwaitBroker(adapter.clone())
            },
            _ => return None,
        };
        Some(Self {
            phase,
            ..self.clone()
        })
    }

    /// Only these exact internal topics can transport the opaque route.
    #[must_use]
    pub fn carries_topic(&self, topic: &Topic) -> bool {
        topic == &self.validated || topic == &self.relay
    }

    /// Whether this publication is awaiting selection of its intermediary.
    #[must_use]
    pub fn awaits_adapter(&self) -> bool {
        matches!(self.phase, Phase::AwaitAdapter)
    }

    /// Install one live adapter's exact leg after the broker's validated event.
    #[must_use]
    pub fn select_adapter(&self, message: &IpcMessage, adapter: ResponseTicket) -> Option<Self> {
        if !self.awaits_adapter()
            || message.topic != self.validated
            || !self.bound_message(&self.broker, message)
            || !adapter.is_live()
            || adapter.topic != self.broker.topic
            || adapter.principal != self.broker.principal
            || adapter.owner != self.broker.owner
        {
            return None;
        }
        Some(Self {
            phase: Phase::Adapter(adapter),
            ..self.clone()
        })
    }

    /// The adapter cannot retarget this suffix when the dispatcher binds its leg.
    #[must_use]
    pub fn response_topic(&self) -> &Topic {
        &self.broker.topic
    }

    /// Give the final relay invocation the original ticket only if both legs
    /// remain live and the receiver is the originally selected broker runtime.
    #[must_use]
    pub fn select_broker(
        &self,
        message: &IpcMessage,
        source: Uuid,
        generation: u64,
    ) -> Option<ResponseTicket> {
        let Phase::AwaitBroker(adapter) = &self.phase else {
            return None;
        };
        let principal = message.principal.as_deref()?;
        (message.topic == self.relay
            && self.bound_message(adapter, message)
            && self.broker.authorizes(
                &self.broker.topic,
                principal,
                message.request_owner,
                source,
                Some(generation),
            ))
        .then(|| {
            let mut ticket = self.broker.clone();
            // Preserve adapter retirement through queued relay invocation,
            // guest publish and native egress, not just final dispatch admission.
            ticket.relay_live = Some(adapter.live.clone());
            ticket
        })
    }

    fn bound_message(&self, producer: &ResponseTicket, message: &IpcMessage) -> bool {
        message.origin == super::MessageOrigin::LocalSocket
            && self.broker.is_live()
            && message.principal.as_deref().is_some_and(|principal| {
                producer.matches_frame(
                    &self.broker.topic,
                    principal,
                    message.request_owner,
                    message.source_id,
                )
            })
    }
}
