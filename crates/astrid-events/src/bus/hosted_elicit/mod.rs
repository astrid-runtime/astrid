//! Private one-shot replies on a hosted bus. No event is published.

mod address;
mod authority;
pub use authority::HostedElicitAuthority;

use std::collections::{HashMap, hash_map::Entry};
use std::fmt;
use std::sync::Arc;

use astrid_core::{PrincipalId, PrincipalUid};
use parking_lot::Mutex;
use tokio::sync::oneshot;
use uuid::Uuid;

use super::EventBus;
use crate::AstridEvent;
use crate::ipc::{
    GATEWAY_ELICIT_REPLY_SOURCE, IpcPayload, MessageOrigin, NATIVE_UPLINK_SOURCE,
    OnboardingFieldType, Topic,
};

#[cfg(test)]
mod tests;

#[derive(Default)]
pub(super) struct Waiters(Mutex<HashMap<Uuid, Slot>>);

impl fmt::Debug for Waiters {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostedElicitWaiters")
            .finish_non_exhaustive()
    }
}

struct Slot {
    generation: Arc<()>,
    principal: PrincipalId,
    uid: PrincipalUid,
    expected: OnboardingFieldType,
    tx: oneshot::Sender<HostedElicitReply>,
}

/// One request's private receiver. Dropping it cancels the exact registration.
#[must_use = "dropping this receiver cancels the pending elicitation"]
pub struct HostedElicitWait {
    request: Uuid,
    generation: Arc<()>,
    waiters: Arc<Waiters>,
    rx: oneshot::Receiver<HostedElicitReply>,
}

impl HostedElicitWait {
    /// Receive the reply once, or return none if its sender was closed.
    pub async fn recv(mut self) -> Option<HostedElicitReply> {
        (&mut self.rx).await.ok()
    }
}

/// A reply and its host-only authority. This is never serialized or broadcast.
pub struct HostedElicitReply {
    event: AstridEvent,
    authority: HostedElicitAuthority,
}

impl HostedElicitReply {
    /// Borrow the authenticated account and request envelope.
    #[must_use]
    pub fn event(&self) -> &AstridEvent {
        &self.event
    }

    /// Transfer the answer and its authority together to settlement.
    #[must_use]
    pub fn into_parts(self) -> (AstridEvent, HostedElicitAuthority) {
        (self.event, self.authority)
    }
}

impl Drop for HostedElicitWait {
    fn drop(&mut self) {
        let mut waiters = self.waiters.0.lock();
        if let Entry::Occupied(entry) = waiters.entry(self.request)
            && Arc::ptr_eq(&entry.get().generation, &self.generation)
        {
            entry.remove();
        }
    }
}

/// Why an authenticated reply could not be delivered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostedElicitRejection {
    /// The ingress credential cannot authorize delivery.
    Unauthorized,
    /// The exact waiter is absent or the answer does not match.
    Unavailable,
}

impl EventBus {
    /// Create the hosted bus with a private elicitation lane shared by its clones.
    #[must_use]
    pub fn new_hosted() -> Self {
        let mut bus = Self::new();
        bus.hosted_elicits = Some(Arc::default());
        bus
    }

    /// Whether authenticated responders must use the one-shot lane.
    #[must_use]
    pub fn has_hosted_elicitation(&self) -> bool {
        self.hosted_elicits.is_some()
    }

    /// Reserve an exact one-shot waiter after acquiring the host's operation budget.
    #[must_use]
    pub fn register_hosted_elicit(
        &self,
        request: Uuid,
        principal: PrincipalId,
        uid: PrincipalUid,
        expected: OnboardingFieldType,
    ) -> Option<HostedElicitWait> {
        let waiters = Arc::clone(self.hosted_elicits.as_ref()?);
        let (tx, rx) = oneshot::channel();
        let generation = Arc::new(());
        {
            let mut slots = waiters.0.lock();
            let Entry::Vacant(entry) = slots.entry(request) else {
                return None;
            };
            entry.insert(Slot {
                generation: Arc::clone(&generation),
                principal,
                uid,
                expected,
                tx,
            });
        }
        Some(HostedElicitWait {
            request,
            generation,
            waiters,
            rx,
        })
    }

    /// Move one authenticated reply to its exact waiter without publishing it.
    ///
    /// The caller must retain its transport admission through this operation.
    /// This is the host-only ingress entry point. Neither guest IPC publication
    /// nor deserializing an event invokes it.
    ///
    /// # Errors
    /// Refuses retired credentials or a reply that does not match a live waiter.
    pub fn deliver_hosted_elicit(
        &self,
        event: AstridEvent,
        authority: &HostedElicitAuthority,
    ) -> Result<(), HostedElicitRejection> {
        match authority.with_live(|| self.send_hosted_elicit(event, authority.clone())) {
            Some(true) => Ok(()),
            Some(false) => Err(HostedElicitRejection::Unavailable),
            None => Err(HostedElicitRejection::Unauthorized),
        }
    }

    fn send_hosted_elicit(&self, event: AstridEvent, authority: HostedElicitAuthority) -> bool {
        let Some(waiters) = &self.hosted_elicits else {
            return false;
        };
        let AstridEvent::Ipc { message, metadata } = &event else {
            return false;
        };
        let IpcPayload::ElicitResponse {
            request_id,
            value,
            values,
        } = &message.payload
        else {
            return false;
        };
        if !message.source_id.is_nil() || message.topic != Topic::elicit_response(*request_id) {
            return false;
        }
        let producer = match (message.origin, metadata.source.as_str()) {
            (MessageOrigin::RemoteGateway, GATEWAY_ELICIT_REPLY_SOURCE) => true,
            (MessageOrigin::LocalSocket, NATIVE_UPLINK_SOURCE) => message.device_key_id.is_some(),
            _ => false,
        };
        let producer = producer && authority.matches_origin(message);
        let slot = {
            let mut waiters = waiters.0.lock();
            let Entry::Occupied(entry) = waiters.entry(*request_id) else {
                return false;
            };
            let pending = entry.get();
            if !address::matches(
                entry.key().as_u128(),
                pending.principal.as_str().as_bytes(),
                pending.uid.as_bytes(),
                request_id.as_u128(),
                message.principal.as_deref().map(str::as_bytes),
                message
                    .transport_principal_uid
                    .as_ref()
                    .map(<[u8; 32]>::as_slice),
                producer,
            ) || !answer_matches(&pending.expected, value.as_deref(), values.is_some())
            {
                return false;
            }
            entry.remove()
        };
        slot.tx.send(HostedElicitReply { event, authority }).is_ok()
    }
}

fn answer_matches(expected: &OnboardingFieldType, value: Option<&str>, array: bool) -> bool {
    use OnboardingFieldType::{Array, Enum, Secret, Text};
    match (expected, value, array) {
        (_, None, false) | (Text, Some(_), false) | (Array, None, true) => true,
        (Secret, Some(secret), false) => !secret.is_empty(),
        (Enum(options), Some(value), false) => options.iter().any(|option| option == value),
        _ => false,
    }
}
