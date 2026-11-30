//! Capability evaluation for co-located runtime callers.
use crate::Kernel;
use astrid_core::PrincipalId;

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
                let Ok(key_id) = astrid_core::profile::DeviceKeyId::new(key_id) else {
                    return false;
                };
                let Some(device) = profile.active_device(&key_id) else {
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
