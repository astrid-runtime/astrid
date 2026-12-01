//! Evaluate live capabilities using a single resolved principal profile.
use crate::Kernel;
use astrid_core::{
    PrincipalId,
    profile::{DeviceKey, DeviceKeyId, PrincipalProfile},
};
use astrid_events::ipc::DeviceStamp;

impl Kernel {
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
