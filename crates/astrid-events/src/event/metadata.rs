//! Event metadata and host-only install receipts.

use std::sync::Arc;

use astrid_core::profile::device_sessions::{DeferredDeviceSession, DeviceSession};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::ipc::{IpcMessage, IpcPayload, MessageOrigin};

use super::grant_reply::{BoundGrantReply, GatewayGrantAuthority, GrantReplyAuthority};
use super::install_envelope;

struct InstallAuthority<T> {
    envelope: IpcMessage,
    admission: T,
}

impl<T> std::fmt::Debug for InstallAuthority<T> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The bound payload can contain staged secrets.
        formatter
            .debug_struct("InstallAuthority")
            .finish_non_exhaustive()
    }
}

/// A host-side check of the original HTTP bearer's current lifetime.
/// The check carries verified claims and never needs the bearer bytes.
#[derive(Clone)]
pub struct GatewayInstallAuthority(Arc<dyn Fn() -> bool + Send + Sync>);

impl GatewayInstallAuthority {
    /// Capture an in-process bearer check. The callback must be nonblocking
    /// and must not call into kernel admission or session management.
    pub fn new(check: impl Fn() -> bool + Send + Sync + 'static) -> Self {
        Self(Arc::new(check))
    }

    /// Read the original bearer lifetime under the gateway's live fences.
    #[must_use]
    pub fn is_live(&self) -> bool {
        self.0()
    }
}

type EnvelopeProjection<'a> = install_envelope::Envelope<
    (&'a crate::ipc::Topic, MessageOrigin, Uuid),
    &'a Value,
    (
        Option<&'a str>,
        Option<[u8; 32]>,
        crate::ipc::DeviceStamp<'a>,
    ),
    Option<crate::ipc::RequestOwnerId>,
>;

fn project_install_envelope(message: &IpcMessage) -> Option<EnvelopeProjection<'_>> {
    let IpcPayload::RawJson(payload) = &message.payload else {
        return None;
    };
    Some(install_envelope::Envelope {
        route: (&message.topic, message.origin, message.source_id),
        payload,
        subject: (
            message.principal.as_deref(),
            message.transport_principal_uid,
            message.device_stamp(),
        ),
        owner: message.request_owner,
    })
}

fn same_install_envelope(message: &IpcMessage, envelope: &IpcMessage) -> bool {
    let (Some(expected), Some(actual)) = (
        project_install_envelope(envelope),
        project_install_envelope(message),
    ) else {
        return false;
    };
    install_envelope::matches(&expected, &actual)
}

fn is_install(message: &IpcMessage) -> bool {
    matches!(&message.payload, IpcPayload::RawJson(value)
        if value.get("method").and_then(Value::as_str) == Some("InstallCapsule"))
}

/// Metadata attached to every event.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventMetadata {
    /// Unique event identifier.
    pub event_id: Uuid,
    /// When the event was created.
    pub timestamp: DateTime<Utc>,
    /// Correlation ID for tracing related events.
    pub correlation_id: Option<Uuid>,
    /// Session ID if applicable.
    pub session_id: Option<Uuid>,
    /// User ID if applicable.
    pub user_id: Option<Uuid>,
    /// Source component that generated the event.
    pub source: String,
    #[serde(skip)]
    grant_principal_uid: Option<astrid_core::PrincipalUid>,
    #[serde(skip)]
    audit_principal_uid: Option<astrid_core::PrincipalUid>,
    #[serde(skip)]
    grant_reply: Option<Arc<BoundGrantReply>>,
    #[serde(skip)]
    native_install: Option<Arc<InstallAuthority<DeferredDeviceSession>>>,
    #[serde(skip)]
    kernel_reply_stamp: Option<Arc<()>>,
    #[serde(skip)]
    gateway_install: Option<Arc<InstallAuthority<GatewayInstallAuthority>>>,
}

impl EventMetadata {
    /// Create new event metadata.
    #[must_use]
    pub fn new(source: impl Into<String>) -> Self {
        Self {
            event_id: Uuid::new_v4(),
            timestamp: Utc::now(),
            correlation_id: None,
            session_id: None,
            user_id: None,
            source: source.into(),
            grant_principal_uid: None,
            audit_principal_uid: None,
            grant_reply: None,
            native_install: None,
            kernel_reply_stamp: None,
            gateway_install: None,
        }
    }

    /// Attach a native grant-on-use offer to its sampled durable owner.
    #[must_use]
    pub fn with_grant_principal_uid(mut self, uid: astrid_core::PrincipalUid) -> Self {
        self.grant_principal_uid = Some(uid);
        self
    }

    /// Return the durable owner of a native grant-on-use offer.
    #[must_use]
    pub fn grant_principal_uid(&self) -> Option<astrid_core::PrincipalUid> {
        self.grant_principal_uid
    }

    /// Attach the durable owner carried by native audit admission. This field
    /// has authority only on a publication authenticated by the event bus.
    #[must_use]
    pub fn with_audit_principal_uid(mut self, uid: Option<astrid_core::PrincipalUid>) -> Self {
        self.audit_principal_uid = uid;
        self
    }

    /// Return the admitted owner of a live audit entry after checking its
    /// publication provenance.
    #[must_use]
    pub fn audit_principal_uid(&self) -> Option<astrid_core::PrincipalUid> {
        self.audit_principal_uid
    }

    pub(crate) fn kernel_reply_stamp(&self) -> Option<&Arc<()>> {
        self.kernel_reply_stamp.as_ref()
    }

    pub(crate) fn set_kernel_reply_stamp(&mut self, value: Option<Arc<()>>) {
        self.kernel_reply_stamp = value;
    }

    /// Bind a signed native install to the connection that authenticated it.
    /// A copied or serialized request cannot substitute another operation or target.
    #[must_use]
    pub fn with_native_install(mut self, message: &IpcMessage, session: &DeviceSession) -> Self {
        let (principal, key) = session.subject();
        if message.origin == MessageOrigin::LocalSocket
            && message.transport_principal_uid.is_some()
            && message.principal.as_deref() == Some(principal.as_str())
            && message.device_key_id.as_deref() == Some(key.as_str())
            && message.device_registration_id == session.registration().map(Into::into)
            && is_install(message)
        {
            self.native_install = Some(Arc::new(InstallAuthority {
                envelope: message.clone(),
                admission: session.defer_effect(),
            }));
        }
        self
    }

    /// Recover the original connection only for the request bound at ingress.
    #[must_use]
    pub fn native_install_session(&self, message: &IpcMessage) -> Option<DeferredDeviceSession> {
        let InstallAuthority {
            envelope,
            admission,
        } = self.native_install.as_deref()?;
        same_install_envelope(message, envelope).then(|| admission.clone())
    }

    /// Bind the exact HTTP install envelope built from authenticated gateway claims.
    #[must_use]
    pub fn with_gateway_install(
        mut self,
        message: &IpcMessage,
        admission: GatewayInstallAuthority,
    ) -> Self {
        if message.origin == MessageOrigin::RemoteGateway
            && message.principal.is_some()
            && message.transport_principal_uid.is_some()
            && message.request_owner.is_some()
            && message.device_stamp().fingerprint.is_some()
                == message.device_stamp().registration.is_some()
            && is_install(message)
        {
            self.gateway_install = Some(Arc::new(InstallAuthority {
                envelope: message.clone(),
                admission,
            }));
        }
        self
    }

    /// Recover the original host-side bearer check only for the intact install.
    #[must_use]
    pub fn gateway_install_authority(
        &self,
        message: &IpcMessage,
    ) -> Option<GatewayInstallAuthority> {
        let InstallAuthority {
            envelope,
            admission,
        } = self.gateway_install.as_deref()?;
        same_install_envelope(message, envelope).then(|| admission.clone())
    }

    /// Bind an approval response to its original, authenticated local socket.
    #[must_use]
    pub fn with_native_grant_reply(
        mut self,
        message: &IpcMessage,
        session: &DeviceSession,
    ) -> Self {
        self.grant_reply = BoundGrantReply::native(message, session).map(Arc::new);
        self
    }

    /// Bind an approval response to the bearer accepted by the gateway.
    #[must_use]
    pub fn with_gateway_grant_reply(
        mut self,
        message: &IpcMessage,
        authority: GatewayGrantAuthority,
    ) -> Self {
        self.grant_reply = BoundGrantReply::gateway(message, authority).map(Arc::new);
        self
    }

    /// Recover the host-only transport authority for the intact approval envelope.
    #[must_use]
    pub fn grant_reply_authority(&self, message: &IpcMessage) -> Option<GrantReplyAuthority> {
        self.grant_reply.as_ref()?.authority(message)
    }

    /// Set correlation ID.
    #[must_use]
    pub fn with_correlation_id(mut self, id: Uuid) -> Self {
        self.correlation_id = Some(id);
        self
    }

    /// Set session ID.
    #[must_use]
    pub fn with_session_id(mut self, id: Uuid) -> Self {
        self.session_id = Some(id);
        self
    }

    /// Set user ID.
    #[must_use]
    pub fn with_user_id(mut self, id: Uuid) -> Self {
        self.user_id = Some(id);
        self
    }
}

impl Default for EventMetadata {
    fn default() -> Self {
        Self::new("unknown")
    }
}
