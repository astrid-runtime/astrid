//! Host-only receipts for approved grant responses.

use std::sync::Arc;

use astrid_core::profile::device_sessions::{DeferredDeviceSession, DeviceSession};

use super::grant_reply_once;
use super::install_envelope::{Envelope, matches};
use crate::ipc::{DeviceStamp, IpcMessage, IpcPayload, MessageOrigin, RequestOwnerId, Topic};

type GatewayScope = dyn Fn(&mut dyn FnMut()) + Send + Sync;

/// The original HTTP approval bearer's synchronous release scope.
#[derive(Clone)]
pub struct GatewayGrantAuthority {
    message: Arc<IpcMessage>,
    scope: Arc<GatewayScope>,
}

impl GatewayGrantAuthority {
    /// Capture the reply stamped by the authenticating bearer and its release scope.
    pub fn new(
        message: &IpcMessage,
        scope: impl Fn(&mut dyn FnMut()) + Send + Sync + 'static,
    ) -> Self {
        Self {
            message: Arc::new(message.clone()),
            scope: Arc::new(scope),
        }
    }
}

/// Liveness of the exact transport that issued a grant response.
#[derive(Clone)]
pub enum GrantReplyAuthority {
    /// A weak receipt for the original native or Wasmtime signed socket.
    Native(DeferredDeviceSession),
    /// The HTTP bearer's live expiry and revocation scope.
    Gateway(GatewayGrantAuthority),
}

impl GrantReplyAuthority {
    /// Run one synchronous action while the original ingress authority is live.
    /// Acquire this scope only after asynchronous admission waits.
    #[must_use]
    pub fn with_live<T>(&self, operation: impl FnOnce() -> T) -> Option<T> {
        match self {
            Self::Native(session) => session.with_live_poll(operation),
            Self::Gateway(authority) => {
                let mut operation = Some(operation);
                let mut result = None;
                (authority.scope)(&mut || {
                    if let Some(operation) = grant_reply_once::take(&mut operation) {
                        result = Some(operation());
                    }
                });
                result
            },
        }
    }
}

type ApprovalEnvelope<'a> = Envelope<
    (&'a Topic, MessageOrigin, uuid::Uuid),
    (&'a str, &'a str, Option<&'a str>),
    (&'a str, [u8; 32], DeviceStamp<'a>),
    RequestOwnerId,
>;

fn project(message: &IpcMessage) -> Option<ApprovalEnvelope<'_>> {
    let IpcPayload::ApprovalResponse {
        request_id,
        decision,
        reason,
    } = &message.payload
    else {
        return None;
    };
    if message.topic != Topic::approval_response(request_id) {
        return None;
    }
    Some(Envelope {
        route: (&message.topic, message.origin, message.source_id),
        payload: (request_id, decision, reason.as_deref()),
        subject: (
            message.principal.as_deref()?,
            message.transport_principal_uid?,
            message.device_stamp(),
        ),
        owner: message.request_owner?,
    })
}

pub(super) struct BoundGrantReply {
    message: Arc<IpcMessage>,
    authority: GrantReplyAuthority,
}

impl std::fmt::Debug for BoundGrantReply {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("BoundGrantReply")
            .finish_non_exhaustive()
    }
}

impl BoundGrantReply {
    pub(super) fn native(message: &IpcMessage, session: &DeviceSession) -> Option<Self> {
        let actual = project(message)?;
        let (principal, key) = session.subject();
        let expected_device = DeviceStamp {
            fingerprint: Some(key.as_str()),
            registration: session.registration().map(Into::into),
        };
        (message.origin == MessageOrigin::LocalSocket
            && actual.subject.0 == principal.as_str()
            && actual.subject.2 == expected_device)
            .then(|| Self {
                message: Arc::new(message.clone()),
                authority: GrantReplyAuthority::Native(session.defer_effect()),
            })
    }

    pub(super) fn gateway(message: &IpcMessage, authority: GatewayGrantAuthority) -> Option<Self> {
        let actual = project(message)?;
        let stamped = project(&authority.message)?;
        (message.origin == MessageOrigin::RemoteGateway && matches(&stamped, &actual)).then(|| {
            Self {
                message: Arc::clone(&authority.message),
                authority: GrantReplyAuthority::Gateway(authority),
            }
        })
    }

    pub(super) fn authority(&self, message: &IpcMessage) -> Option<GrantReplyAuthority> {
        matches(&project(&self.message)?, &project(message)?).then(|| self.authority.clone())
    }
}
