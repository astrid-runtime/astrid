//! Composition of private local replies with host-owned secret requests.
//!
//! Binding is explicit: a caller selects the principal and already-approved
//! device key. Do not construct this from identity supplied in a reply frame.
//! This is not automatically enabled for every principal/device on daemon boot.

use std::collections::HashMap;
use std::sync::Arc;

use astrid_capsule::elicitation::{PendingSecretElicits, SecretElicitError, SecretElicitId};
use astrid_core::{PrincipalId, PrincipalUid, profile::DeviceKeyId};
use astrid_types::ipc::DeviceStamp;
use astrid_uplink::native::private_elicit::{PrivateElicitRejection, PrivateElicitResponder};
#[cfg(unix)]
use astrid_uplink::native::{DeviceWriteScope, private_elicit::PrivateElicitSource};
use uuid::Uuid;

type LiveDeviceCheck = Arc<dyn Fn(&PrincipalId, &str, Option<Uuid>) -> bool + Send + Sync>;

enum ReplyAuthority {
    Standalone(LiveDeviceCheck),
    #[cfg(unix)]
    Hosted(DeviceWriteScope),
}

/// A runtime-owned responder restricted to explicitly trusted principal/device
/// pairs. The uplink supplies the verified identity; the registry owns
/// the capsule/key destination. No request body can replace either boundary.
pub struct NativeSecretResponder {
    registry: Arc<PendingSecretElicits>,
    bindings: HashMap<PrincipalId, DeviceKeyId>,
    authority: ReplyAuthority,
}

impl NativeSecretResponder {
    /// Bind a device fingerprint already approved by the operator/runtime.
    /// Live profile revalidation is a constructor dependency so a revoked
    /// device cannot skip the check. This does not grant permissions or
    /// register device keys. This fingerprint-only callback admits legacy
    /// unversioned devices. For versioned keys use [`Self::with_registration_check`].
    ///
    /// # Errors
    /// Refuses a malformed fingerprint or the unauthenticated principal.
    pub fn new(
        registry: Arc<PendingSecretElicits>,
        principal: PrincipalId,
        device_key_id: String,
        device_is_live: impl Fn(&PrincipalId, &str) -> bool + Send + Sync + 'static,
    ) -> Result<Self, PrivateElicitRejection> {
        Self::with_registration_check(
            registry,
            principal,
            device_key_id,
            move |owner, key, registration| registration.is_none() && device_is_live(owner, key),
        )
    }

    /// Bind a single operator-selected device and check its captured registration at reply time.
    ///
    /// # Errors
    /// Refuses a malformed fingerprint or an unauthenticated principal.
    pub fn with_registration_check(
        registry: Arc<PendingSecretElicits>,
        principal: PrincipalId,
        device_key_id: String,
        device_is_live: impl Fn(&PrincipalId, &str, Option<Uuid>) -> bool + Send + Sync + 'static,
    ) -> Result<Self, PrivateElicitRejection> {
        if principal == PrincipalId::anonymous() {
            return Err(PrivateElicitRejection::Forbidden);
        }
        let device =
            DeviceKeyId::new(device_key_id).map_err(|_| PrivateElicitRejection::Forbidden)?;
        Ok(Self::from_bindings(
            registry,
            [(principal, device)].into(),
            ReplyAuthority::Standalone(Arc::new(device_is_live)),
        ))
    }

    fn from_bindings(
        registry: Arc<PendingSecretElicits>,
        bindings: HashMap<PrincipalId, DeviceKeyId>,
        authority: ReplyAuthority,
    ) -> Self {
        Self {
            registry,
            bindings,
            authority,
        }
    }

    fn is_configured_responder(&self, principal: &PrincipalId, device: DeviceStamp<'_>) -> bool {
        self.bindings
            .get(principal)
            .is_some_and(|bound| Some(bound.as_str()) == device.fingerprint)
    }

    fn deliver(
        &self,
        principal: &PrincipalId,
        uid: Option<PrincipalUid>,
        device: DeviceStamp<'_>,
        request_id: Uuid,
        value: Option<String>,
        values: Option<Vec<String>>,
    ) -> Result<(), PrivateElicitRejection> {
        self.registry
            .reply_for_owner(
                SecretElicitId::from_uuid(request_id),
                principal,
                uid,
                device,
                value,
                values,
            )
            .map_err(|error| match error {
                SecretElicitError::IdentityMismatch => PrivateElicitRejection::Forbidden,
                SecretElicitError::EmptySecret
                | SecretElicitError::EmptyKey
                | SecretElicitError::InvalidAnswer => PrivateElicitRejection::Invalid,
                _ => PrivateElicitRejection::Unavailable,
            })
    }
}

impl PrivateElicitResponder for NativeSecretResponder {
    fn reply(
        &self,
        principal: &PrincipalId,
        device_key_id: &str,
        request_id: Uuid,
        value: Option<String>,
        values: Option<Vec<String>>,
    ) -> Result<(), PrivateElicitRejection> {
        self.reply_for_registration(
            principal,
            DeviceStamp {
                fingerprint: Some(device_key_id),
                registration: None,
            },
            request_id,
            value,
            values,
        )
    }

    fn reply_for_registration(
        &self,
        principal: &PrincipalId,
        device: DeviceStamp<'_>,
        request_id: Uuid,
        value: Option<String>,
        values: Option<Vec<String>>,
    ) -> Result<(), PrivateElicitRejection> {
        if !self.is_configured_responder(principal, device) {
            return Err(PrivateElicitRejection::Forbidden);
        }
        let allowed = match &self.authority {
            ReplyAuthority::Standalone(check) => device
                .fingerprint
                .is_some_and(|key| check(principal, key, device.registration)),
            #[cfg(unix)]
            ReplyAuthority::Hosted(_) => false,
        };
        if !allowed {
            return Err(PrivateElicitRejection::Forbidden);
        }
        self.deliver(principal, None, device, request_id, value, values)
    }

    #[cfg(unix)]
    fn reply_from_socket(
        &self,
        source: &PrivateElicitSource<'_>,
        request_id: Uuid,
        value: Option<String>,
        values: Option<Vec<String>>,
    ) -> Result<(), PrivateElicitRejection> {
        let principal = source.principal();
        let device = source.device();
        let ReplyAuthority::Hosted(scope) = &self.authority else {
            return self.reply_for_registration(principal, device, request_id, value, values);
        };
        let uid = source
            .owner_uid()
            .ok_or(PrivateElicitRejection::Forbidden)?;
        if !self.is_configured_responder(principal, device) {
            return Err(PrivateElicitRejection::Forbidden);
        }
        let mut answer = Some((value, values));
        let mut outcome = Err(PrivateElicitRejection::Forbidden);
        scope(principal, uid, device, &mut || {
            if let Some((value, values)) = answer.take() {
                outcome = source
                    .with_live_session(|| {
                        self.deliver(principal, Some(uid), device, request_id, value, values)
                    })
                    .unwrap_or(Err(PrivateElicitRejection::Forbidden));
            }
        });
        outcome
    }
}

/// Compose operator-selected routing before boot capsules load. Empty bindings
/// keep the legacy transport. This never pairs keys or changes a profile.
///
/// # Errors
/// Refuses malformed config, an invalid pending-request limit, or a second bind.
#[cfg(unix)]
pub(crate) fn configure(
    kernel: &Arc<astrid_kernel::Kernel>,
    config: &astrid_config::Config,
) -> anyhow::Result<Option<Arc<dyn PrivateElicitResponder>>> {
    let bindings = config.native_input.bindings()?;
    if bindings.is_empty() {
        return Ok(None);
    }
    let capacity = usize::try_from(config.rate_limits.max_pending_requests)
        .ok()
        .and_then(std::num::NonZeroUsize::new)
        .ok_or_else(|| anyhow::anyhow!("native input needs a positive pending-request limit"))?;
    let weak_kernel = Arc::downgrade(kernel);
    let registry = Arc::new(
        PendingSecretElicits::for_hosted_bindings(capacity, bindings.clone())
            .with_hosted_result_scope(move |principal, uid, caller, responder, select| {
                if let Some(kernel) = weak_kernel.upgrade() {
                    kernel.with_private_result_authority(principal, uid, caller, responder, select);
                }
            }),
    );
    kernel.bind_native_secret_inputs(Arc::clone(&registry))?;
    let kernel = Arc::clone(kernel);
    Ok(Some(Arc::new(NativeSecretResponder::from_bindings(
        registry,
        bindings,
        ReplyAuthority::Hosted(Arc::new(move |principal, uid, device, consume| {
            kernel.with_native_socket_authority(principal, uid, device, consume);
        })),
    ))))
}

#[cfg(test)]
mod tests;
