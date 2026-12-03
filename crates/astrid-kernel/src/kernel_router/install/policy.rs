//! Recheck the original hosted install decision before admitting more native work.

use std::sync::Arc;

use astrid_capsule_install::{InstallAdmission, InstallPermit};
use astrid_core::profile::device_sessions::DeviceSessionError;
use astrid_events::ipc::{DeviceStamp, OwnedDeviceStamp};

use super::super::{AuthorizedRequest, InstallTransport, install_batch::InstallOwners};

pub(in crate::kernel_router) fn capture(
    kernel: &Arc<crate::Kernel>,
    owners: &InstallOwners,
    authorization: &AuthorizedRequest,
    device: DeviceStamp<'_>,
    transport: InstallTransport,
) -> InstallAdmission {
    let kernel = Arc::downgrade(kernel);
    let owners = owners.clone();
    let caller = authorization.principal.clone();
    let groups = Arc::clone(&authorization.groups);
    let profile = Arc::clone(&authorization.profile);
    let stamp = OwnedDeviceStamp::from(device);
    let registration = authorization.device_registration;
    let key = authorization.device_key_id.clone();
    InstallAdmission::new(move |target| {
        let kernel = kernel.upgrade()?;
        if target != owners.target_uid() {
            return None;
        }

        let current = || {
            if owners.ensure_current(&kernel.principal_directory).is_err() {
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
            let stamp = stamp.as_stamp();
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
        };

        if let InstallTransport::SignedNative(session) = &transport {
            let session = session.as_ref()?.admit()?;
            return (current() && !session.is_retired())
                .then_some(InstallPermit::Registered(session));
        }

        match key.as_ref() {
            Some(key) => {
                let session = kernel
                    .device_sessions
                    .bind_current(&caller, key.clone(), |_, _| {
                        if current() {
                            Ok(registration)
                        } else {
                            Err(DeviceSessionError::Retired)
                        }
                    })
                    .ok()?;
                (!session.is_retired()).then_some(InstallPermit::Registered(session))
            },
            None => current().then_some(InstallPermit::Policy),
        }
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
        let admission = capture(
            &kernel,
            &owners,
            &authorization,
            stamp,
            InstallTransport::Other,
        );
        let original = kernel
            .device_sessions
            .bind_current(&caller, key.clone(), |_, _| {
                Ok(authorization.device_registration)
            })
            .unwrap();
        let signed = capture(
            &kernel,
            &owners,
            &authorization,
            stamp,
            InstallTransport::SignedNative(Some(original.defer_effect())),
        );
        let signed_permit = signed.permit(uid).unwrap();
        drop(original);
        assert!(signed.permit(uid).is_err());
        drop(signed_permit);
        let InstallPermit::Registered(session) = admission.permit(uid).unwrap() else {
            panic!("registered install must participate in the device drain");
        };
        let retire = kernel.device_sessions.retire(&caller, &key);
        tokio::pin!(retire);
        let pending = std::future::poll_fn(|cx| {
            std::task::Poll::Ready(std::future::Future::poll(retire.as_mut(), cx).is_pending())
        })
        .await;
        assert!(pending && session.is_retired());
        drop(session);
        retire.await.unwrap();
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
