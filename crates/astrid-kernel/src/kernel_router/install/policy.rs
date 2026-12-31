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
            let Some(_retirement) = kernel.capabilities.try_hold_unfenced_principal(&caller) else {
                return false;
            };
            kernel
                .principal_directory
                .try_with_bound_access(
                    (&caller, owners.caller_uid()),
                    (owners.target_alias(), owners.target_uid()),
                    (),
                    |()| {
                        let Some(_profile) =
                            kernel.profile_cache.try_hold_snapshot(&caller, &profile)
                        else {
                            return false;
                        };
                        if !Arc::ptr_eq(&kernel.groups.load_full(), &groups) {
                            return false;
                        }
                        let bearer_live = || match &transport {
                            InstallTransport::Gateway(bearer) => bearer
                                .as_ref()
                                .is_some_and(astrid_events::GatewayInstallAuthority::is_live),
                            _ => true,
                        };
                        let stamp = stamp.as_stamp();
                        if stamp.fingerprint != key.as_ref().map(astrid_core::DeviceKeyId::as_str)
                            || stamp.registration != registration.map(Into::into)
                            || key.as_ref().is_some_and(|key| {
                                profile
                                    .active_registration(key, stamp.registration)
                                    .is_none()
                            })
                        {
                            return false;
                        }
                        if stamp.fingerprint.is_none() {
                            return bearer_live();
                        }
                        let mut admitted = false;
                        kernel.native_device_fences.with_unfenced(
                            owners.caller_uid(),
                            stamp,
                            &mut || admitted = bearer_live(),
                        );
                        admitted
                    },
                )
                .unwrap_or(false)
        };

        if let InstallTransport::SignedNative(session) = &transport {
            let session = session.as_ref()?.admit()?;
            return session
                .with_live_poll(current)
                .unwrap_or(false)
                .then_some(InstallPermit::Registered(session));
        }

        if let Some(key) = key.as_ref() {
            let session = kernel
                .device_sessions
                .bind_current(&caller, key.clone(), |_, _| {
                    current()
                        .then_some(registration)
                        .ok_or(DeviceSessionError::Retired)
                })
                .ok()?;
            session
                .with_live_poll(current)
                .unwrap_or(false)
                .then_some(InstallPermit::Registered(session))
        } else {
            let receipt = kernel.device_sessions.principal_effect(&caller).ok()?;
            receipt
                .with_live_poll(current)
                .unwrap_or(false)
                .then_some(InstallPermit::Principal(receipt))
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
    async fn unkeyed_install_requires_the_original_bearer_and_drains_on_principal_retirement() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let root = tempfile::tempdir().unwrap();
        let kernel = crate::test_kernel_with_home(AstridHome::from_path(root.path())).await;
        let caller = PrincipalId::default();
        let uid = kernel.principal_directory.uid_for(&caller).unwrap();
        let stamp = DeviceStamp::default();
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
        let missing = capture(
            &kernel,
            &owners,
            &authorization,
            stamp,
            InstallTransport::Gateway(None),
        );
        assert!(missing.permit(uid).is_err());

        let live = Arc::new(AtomicBool::new(true));
        let original = Arc::clone(&live);
        let authority =
            astrid_events::GatewayInstallAuthority::new(move || original.load(Ordering::Acquire));
        let admission = capture(
            &kernel,
            &owners,
            &authorization,
            stamp,
            InstallTransport::Gateway(Some(authority)),
        );
        let local = capture(
            &kernel,
            &owners,
            &authorization,
            stamp,
            InstallTransport::Other,
        );
        let admitted = admission.permit(uid).unwrap();
        assert!(matches!(&admitted, InstallPermit::Principal(_)));
        let local_admitted = local.permit(uid).unwrap();
        assert!(matches!(&local_admitted, InstallPermit::Principal(_)));
        live.store(false, Ordering::Release);
        assert!(admission.permit(uid).is_err());
        let mut retired = std::pin::pin!(kernel.device_sessions.retire_principal(&caller));
        assert!(
            std::future::Future::poll(
                retired.as_mut(),
                &mut std::task::Context::from_waker(std::task::Waker::noop()),
            )
            .is_pending()
        );
        drop(admitted);
        drop(local_admitted);
        tokio::time::timeout(std::time::Duration::from_secs(2), retired)
            .await
            .unwrap()
            .unwrap();
    }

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
        let gateway = capture(
            &kernel,
            &owners,
            &authorization,
            stamp,
            InstallTransport::Gateway(Some(astrid_events::GatewayInstallAuthority::new(|| true))),
        );
        gateway.check(uid).unwrap();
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
        assert!(gateway.check(uid).is_err());
    }
}
