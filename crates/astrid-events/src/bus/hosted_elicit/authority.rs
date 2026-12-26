//! Authority transferred with a privately delivered answer.

use std::{
    future::Future,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use astrid_core::{PrincipalId, PrincipalUid, profile::device_sessions::DeviceSession};
use uuid::Uuid;

use crate::ipc::{DeviceStamp, IpcMessage, IpcPayload, MessageOrigin, OwnedDeviceStamp};

use super::address;

type GatewayCheck = dyn Fn(&mut dyn FnMut()) + Send + Sync;

/// The host-only credential behind a received answer.
#[derive(Clone)]
pub struct HostedElicitAuthority {
    request: Uuid,
    owner: PrincipalUid,
    credential: Authority,
}

#[derive(Clone)]
enum Authority {
    Gateway {
        principal: PrincipalId,
        device: OwnedDeviceStamp,
        expires: u64,
        authorize: Arc<GatewayCheck>,
    },
    Native(Arc<DeviceSession>),
}

impl HostedElicitAuthority {
    /// Carry the gateway's original bearer validation context and signed expiry.
    pub fn gateway(
        request: Uuid,
        principal: PrincipalId,
        owner: PrincipalUid,
        device: DeviceStamp<'_>,
        expires: u64,
        authorize: impl Fn(&mut dyn FnMut()) + Send + Sync + 'static,
    ) -> Self {
        Self {
            request,
            owner,
            credential: Authority::Gateway {
                principal,
                device: OwnedDeviceStamp::from(device),
                expires,
                authorize: Arc::new(authorize),
            },
        }
    }

    /// Retain the exact socket credential and its retirement signal.
    #[must_use]
    pub fn native(request: Uuid, owner: PrincipalUid, session: &DeviceSession) -> Self {
        Self {
            request,
            owner,
            credential: Authority::Native(Arc::new(session.retain_for_effect())),
        }
    }

    pub(super) fn matches_origin(&self, message: &IpcMessage) -> bool {
        let IpcPayload::ElicitResponse { request_id, .. } = &message.payload else {
            return false;
        };
        let (principal, producer_matches) = match &self.credential {
            Authority::Gateway {
                principal, device, ..
            } => (
                principal,
                message.origin == MessageOrigin::RemoteGateway
                    && message.device_stamp() == device.as_stamp(),
            ),
            Authority::Native(session) => {
                let (principal, fingerprint) = session.subject();
                (
                    principal,
                    message.origin == MessageOrigin::LocalSocket
                        && message.device_stamp().fingerprint == Some(fingerprint.as_str())
                        && message.device_stamp().registration
                            == session.registration().map(Into::into),
                )
            },
        };
        address::matches(
            self.request.as_u128(),
            principal.as_str().as_bytes(),
            self.owner.as_bytes(),
            request_id.as_u128(),
            message.principal.as_deref().map(str::as_bytes),
            message
                .transport_principal_uid
                .as_ref()
                .map(<[u8; 32]>::as_slice),
            producer_matches,
        )
    }

    /// Invoke a synchronous operation once while this credential is current.
    pub fn with_live<T>(&self, operation: impl FnOnce() -> T) -> Option<T> {
        match &self.credential {
            Authority::Gateway {
                expires, authorize, ..
            } => {
                if SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs() >= *expires {
                    return None;
                }
                let mut operation = Some(operation);
                let mut result = None;
                authorize(&mut || {
                    if let Some(operation) = address::take(&mut operation) {
                        result = Some(operation());
                    }
                });
                result
            },
            Authority::Native(session) => session.with_live_poll(operation),
        }
    }

    /// Wait for work, interrupted by native retirement or signed HTTP expiry.
    pub async fn while_live<T>(&self, work: impl Future<Output = T>) -> Option<T> {
        match &self.credential {
            Authority::Gateway { expires, .. } => {
                let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
                let remaining = Duration::from_secs(*expires).checked_sub(now)?;
                let value = tokio::time::timeout(remaining, work).await.ok()?;
                self.with_live(|| value)
            },
            Authority::Native(session) => session.while_live(work).await,
        }
    }
}
