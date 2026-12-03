//! Recheck the original hosted install decision before admitting more native work.

use std::sync::Arc;

use astrid_capsule_install::InstallAdmission;
use astrid_events::ipc::{DeviceStamp, OwnedDeviceStamp};

use super::super::{AuthorizedRequest, install_batch::InstallOwners};

pub(in crate::kernel_router) fn capture(
    kernel: &Arc<crate::Kernel>,
    owners: &InstallOwners,
    authorization: &AuthorizedRequest,
    device: DeviceStamp<'_>,
) -> InstallAdmission {
    let kernel = Arc::downgrade(kernel);
    let owners = owners.clone();
    let caller = authorization.principal.clone();
    let groups = Arc::clone(&authorization.groups);
    let profile = Arc::clone(&authorization.profile);
    let device = OwnedDeviceStamp::from(device);
    InstallAdmission::new(move |target| {
        let Some(kernel) = kernel.upgrade() else {
            return false;
        };
        if target != owners.target_uid()
            || owners.ensure_current(&kernel.principal_directory).is_err()
        {
            return false;
        }
        let Some(_retirement) = kernel.capabilities.try_hold_unfenced_principal(&caller) else {
            return false;
        };
        let Some(_binding) = kernel
            .principal_directory
            .try_guard_binding(&caller, owners.caller_uid())
        else {
            return false;
        };
        let Some(_profile) = kernel.profile_cache.try_hold_snapshot(&caller, &profile) else {
            return false;
        };
        if !Arc::ptr_eq(&kernel.groups.load_full(), &groups) {
            return false;
        }
        let stamp = device.as_stamp();
        if stamp.fingerprint.is_none() {
            return true;
        }
        let mut admitted = false;
        kernel
            .native_device_fences
            .with_unfenced(owners.caller_uid(), stamp, &mut || {
                admitted = true;
            });
        admitted
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use astrid_core::{
        PrincipalId,
        dirs::AstridHome,
        kernel_api::KernelRequest,
        profile::{AuthMethod, DeviceKey, DeviceKeyId, DeviceScope, PrincipalProfile},
    };

    #[tokio::test]
    async fn install_admission_rejects_device_fenced_before_profile_removal() {
        let root = tempfile::tempdir().unwrap();
        let kernel = crate::test_kernel_with_home(AstridHome::from_path(root.path())).await;
        let caller = PrincipalId::default();
        let uid = kernel.principal_directory.uid_for(&caller).unwrap();
        let path = PrincipalProfile::path_for(&kernel.astrid_home, &caller);
        let mut profile = PrincipalProfile::load_from_path(&path).unwrap();
        let device = DeviceKey::new("ab".repeat(32), DeviceScope::Full, None, 0);
        let key = DeviceKeyId::new(device.key_id.clone()).unwrap();
        let generation = device.registration_id.map(Into::into);
        profile.auth.methods = vec![AuthMethod::Keypair];
        profile.auth.public_keys.push(device);
        profile.save_to_path(&path).unwrap();
        kernel.profile_cache.invalidate(&caller);

        let stamp = DeviceStamp {
            fingerprint: Some(key.as_str()),
            registration: generation,
        };
        let request = KernelRequest::BeginCapsuleInstallBatch {
            target_principal: None,
            members: Vec::new(),
        };
        let owners =
            InstallOwners::for_request(&kernel.principal_directory, &caller, Some(uid), &request)
                .unwrap()
                .unwrap();
        let authorization = super::super::super::admit_management_request(
            &kernel,
            &caller,
            Some(uid),
            stamp,
            "self:capsule:install",
        )
        .await
        .unwrap();
        let admission = capture(&kernel, &owners, &authorization, stamp);
        admission.check(uid).unwrap();
        kernel
            .native_device_fences
            .publish(uid, &key, generation)
            .unwrap()
            .persist(kernel.kv.as_ref())
            .await
            .unwrap();
        assert!(admission.check(uid).is_err());
    }
}
