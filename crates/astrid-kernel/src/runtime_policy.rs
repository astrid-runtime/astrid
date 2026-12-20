//! Evaluate live capabilities using a single resolved principal profile.
use crate::Kernel;
use astrid_core::{
    PrincipalId, PrincipalUid,
    profile::{DeviceKey, DeviceKeyId, DeviceScope, PrincipalProfile},
};
use astrid_events::ipc::DeviceStamp;

mod profile_handoff;

/// Outcome of the synchronous kernel response authorization check.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GatewayResponseAuthorization {
    /// The authorized handoff was invoked.
    Released,
    /// A profile-cache writer prevented sampling the exact snapshot.
    ProfileContended,
    /// The required authority was unavailable or did not match.
    Refused,
}

impl Kernel {
    /// Admit a gateway revocation effect before the runtime closes its stores.
    /// Retain the returned permit through both persistence and fence publication.
    #[must_use]
    pub fn admit_gateway_revocation(&self) -> Option<impl Send + 'static + use<>> {
        self.runtime_work.admit_owned()
    }

    /// Clone the live principal fence view shared with the co-located gateway.
    #[must_use]
    pub fn gateway_principal_fences(&self) -> astrid_storage::gateway_fences::PrincipalFences {
        self.gateway_principal_fences.clone()
    }

    /// The live device fence table shared with the co-located gateway.
    #[must_use]
    pub fn gateway_device_fences(&self) -> astrid_storage::gateway_fences::DeviceFences {
        self.gateway_device_fences.clone()
    }

    /// Evaluate one capability against the current principal and device policy.
    #[doc(hidden)]
    #[must_use]
    pub fn runtime_capability_allows(
        &self,
        principal: &PrincipalId,
        device_key_id: Option<&str>,
        capability: &str,
    ) -> bool {
        self.runtime_device_policy(principal, device_key_id, capability, |profile, key| {
            profile.active_device(key)
        })
    }

    /// Evaluate one remote capability against the registration authenticated by the transport.
    #[must_use]
    pub fn runtime_registration_capability_allows(
        &self,
        principal: &PrincipalId,
        stamp: DeviceStamp<'_>,
        capability: &str,
    ) -> bool {
        if stamp.fingerprint.is_none() && stamp.registration.is_some() {
            return false;
        }
        self.runtime_device_policy(principal, stamp.fingerprint, capability, |profile, key| {
            profile.active_registration(key, stamp.registration)
        })
    }

    /// Observe the exact registration in the current principal profile.
    #[must_use]
    pub fn runtime_registration_is_active(
        &self,
        principal: &PrincipalId,
        fingerprint: &str,
        registration: astrid_core::profile::DeviceRegistrationId,
    ) -> bool {
        let Ok(key) = DeviceKeyId::new(fingerprint) else {
            return false;
        };
        self.profile_cache.resolve(principal).is_ok_and(|profile| {
            profile
                .active_registration(&key, Some(registration.into()))
                .is_some()
        })
    }

    /// Poll a native writer under the live profile and its exact durable retirement view.
    /// The callback must not block or re-enter either authority.
    pub fn with_native_socket_authority(
        &self,
        principal: &PrincipalId,
        uid: PrincipalUid,
        device: DeviceStamp<'_>,
        operation: &mut dyn FnMut(),
    ) {
        self.check_native_socket_authority(principal, uid, device, operation);
    }

    /// Distinguish profile contention before an authorized native socket poll.
    pub fn check_native_socket_authority(
        &self,
        principal: &PrincipalId,
        uid: PrincipalUid,
        device: DeviceStamp<'_>,
        operation: &mut dyn FnMut(),
    ) -> GatewayResponseAuthorization {
        if device.fingerprint.is_none() {
            tracing::warn!("native response authority refused: missing device fingerprint");
            return GatewayResponseAuthorization::Refused;
        }
        self.check_gateway_response_authority(principal, Some(uid), device, None, operation)
    }

    /// Select a private elicit result under one snapshot of the owner's
    /// authority, checking both the invocation device and the responder.
    /// The callback must not block or re-enter the directory or profile cache.
    pub fn with_private_result_authority(
        &self,
        principal: &PrincipalId,
        uid: PrincipalUid,
        caller: DeviceStamp<'_>,
        responder: DeviceStamp<'_>,
        operation: &mut dyn FnMut(),
    ) {
        let _ = self.with_live_response_profile(principal, Some(uid), |uid, profile| {
            if responder.fingerprint.is_some()
                && active_device_scope(profile, caller).is_ok()
                && active_device_scope(profile, responder).is_ok()
            {
                self.native_device_fences
                    .with_unfenced_pair(uid, caller, responder, operation);
            }
        });
    }

    /// Hold the current retirement, ownership and profile views while a gateway
    /// hands off an authorized effect. Keyed callers also hold the exact durable
    /// device fence. The callback must be nonblocking and must not re-enter any
    /// of these authority views.
    pub fn with_gateway_response_authority(
        &self,
        principal: &PrincipalId,
        expected_uid: Option<PrincipalUid>,
        device: DeviceStamp<'_>,
        capability: Option<&str>,
        operation: &mut dyn FnMut(),
    ) {
        let _ = self.check_gateway_response_authority(
            principal,
            expected_uid,
            device,
            capability,
            operation,
        );
    }

    /// Distinguish transient profile contention without releasing any response.
    /// The callback follows the same rules as [`Self::with_gateway_response_authority`].
    pub fn check_gateway_response_authority(
        &self,
        principal: &PrincipalId,
        expected_uid: Option<PrincipalUid>,
        device: DeviceStamp<'_>,
        capability: Option<&str>,
        operation: &mut dyn FnMut(),
    ) -> GatewayResponseAuthorization {
        // Group administration publishes under this lock. Keep it through
        // the protected handoff when the response needs an extra capability.
        let _policy = if capability.is_some() {
            let Ok(guard) = self.admin_write_lock.try_lock() else {
                return GatewayResponseAuthorization::Refused;
            };
            Some(guard)
        } else {
            None
        };
        let mut released = false;
        let acquisition =
            self.with_live_response_profile(principal, expected_uid, |uid, profile| {
                let Ok(device_scope) = active_device_scope(profile, device) else {
                    tracing::warn!("response authority refused: inactive device scope");
                    return;
                };
                if let Some(capability) = capability {
                    let groups = self.groups.load();
                    let mut check = astrid_capabilities::CapabilityCheck::new_borrowed(
                        profile,
                        groups.as_ref(),
                        principal,
                    );
                    if let Some(scope) = device_scope {
                        check = check.with_device_scope(scope);
                    }
                    if !check.has(capability) {
                        return;
                    }
                }
                let mut release = || {
                    released = true;
                    operation();
                };
                if device.fingerprint.is_some() {
                    self.native_device_fences
                        .with_unfenced(uid, device, &mut release);
                } else {
                    release();
                }
            });
        if released {
            GatewayResponseAuthorization::Released
        } else {
            acquisition
                .err()
                .unwrap_or(GatewayResponseAuthorization::Refused)
        }
    }

    fn with_live_response_profile(
        &self,
        principal: &PrincipalId,
        expected_uid: Option<PrincipalUid>,
        operation: impl FnOnce(PrincipalUid, &PrincipalProfile),
    ) -> Result<(), GatewayResponseAuthorization> {
        let Ok(uid) = self.principal_directory.bound_uid(principal, expected_uid) else {
            tracing::warn!("response authority refused: principal binding unavailable");
            return Err(GatewayResponseAuthorization::Refused);
        };
        let Ok(profile) = self.profile_cache.resolve(principal) else {
            tracing::warn!("response authority refused: profile unavailable");
            return Err(GatewayResponseAuthorization::Refused);
        };
        let Some(retirement) = self.capabilities.try_hold_unfenced_principal(principal) else {
            tracing::warn!("response authority refused: principal retirement guard unavailable");
            return Err(GatewayResponseAuthorization::Refused);
        };
        let Some(binding) = self.principal_directory.try_guard_binding(principal, uid) else {
            tracing::warn!("response authority refused: principal binding guard unavailable");
            return Err(GatewayResponseAuthorization::Refused);
        };
        let snapshot = match self.profile_cache.check_hold_snapshot(principal, &profile) {
            Ok(guard) => guard,
            Err(reason) => {
                tracing::warn!(
                    ?reason,
                    "response authority refused: exact profile snapshot unavailable"
                );
                return Err(
                    if reason == astrid_capsule::profile_cache::SnapshotGuardError::Contended {
                        GatewayResponseAuthorization::ProfileContended
                    } else {
                        GatewayResponseAuthorization::Refused
                    },
                );
            },
        };
        profile_handoff::with_profile_guards(
            (retirement, binding, snapshot),
            uid,
            profile.as_ref(),
            |_, uid, profile| operation(uid, profile),
        );
        Ok(())
    }

    fn runtime_device_policy(
        &self,
        principal: &PrincipalId,
        device_key_id: Option<&str>,
        capability: &str,
        lookup: impl for<'p> FnOnce(&'p PrincipalProfile, &DeviceKeyId<&str>) -> Option<&'p DeviceKey>,
    ) -> bool {
        let Ok((profile, groups)) = self
            .profile_cache
            .resolve_with_groups(principal, &self.groups)
        else {
            return false;
        };
        if !profile.enabled {
            return false;
        }

        let device_scope = match device_key_id {
            Some(key_id) => {
                let Ok(key_id) = DeviceKeyId::new(key_id) else {
                    return false;
                };
                let Some(device) = lookup(&profile, &key_id) else {
                    return false;
                };
                Some(&device.scope)
            },
            None => None,
        };

        let mut check = astrid_capabilities::CapabilityCheck::new_borrowed(
            profile.as_ref(),
            groups.as_ref(),
            principal,
        );
        if let Some(scope) = device_scope {
            check = check.with_device_scope(scope);
        }
        check.has(capability)
    }
}

fn active_device_scope<'a>(
    profile: &'a PrincipalProfile,
    device: DeviceStamp<'_>,
) -> Result<Option<&'a DeviceScope>, ()> {
    match device.fingerprint {
        Some(fingerprint) => {
            let key = DeviceKeyId::new(fingerprint).map_err(|_| ())?;
            let active = profile
                .active_registration(&key, device.registration)
                .ok_or(())?;
            Ok(Some(&active.scope))
        },
        None if profile.enabled && device.registration.is_none() => Ok(None),
        None => Err(()),
    }
}
