//! Principal-scoped durable capsule-install resume receipts.

mod validation;

use std::sync::Arc;

use astrid_core::kernel_api::{CapsuleInstallResumeReceipt, KernelResponse};
use astrid_core::{PrincipalId, PrincipalUid};
use astrid_storage::ScopedKvStore;

use crate::Kernel;

const NAMESPACE: &str = "capsule-install-resume";
// Receipts contain only three digests and an identifier. Keep the wire value
// bounded at the protocol layer rather than making this a user configuration
// knob; oversized bytes are never completion proof and fail closed on get.
const MAX_BYTES: usize = 16 * 1024;

/// Read one authenticated caller's resume receipt.
pub(super) async fn get(
    kernel: &Arc<Kernel>,
    caller: &PrincipalId,
    expected_uid: Option<PrincipalUid>,
    id: &str,
) -> KernelResponse {
    let key = match capsule_id(id) {
        Ok(key) => key,
        Err(error) => return KernelResponse::Error(error),
    };
    let store = match principal_store(kernel, caller, expected_uid) {
        Ok(store) => store,
        Err(error) => return KernelResponse::Error(error),
    };
    let value = match store.get(key).await {
        Ok(value) => value,
        Err(error) => {
            return KernelResponse::Error(format!("read capsule resume receipt: {error}"));
        },
    };
    let Some(value) = value else {
        return KernelResponse::CapsuleInstallResumeReceipt(None);
    };
    if value.len() > MAX_BYTES {
        return KernelResponse::CapsuleInstallResumeReceipt(None);
    }
    let Ok(receipt) = serde_json::from_slice::<CapsuleInstallResumeReceipt>(&value) else {
        return KernelResponse::CapsuleInstallResumeReceipt(None);
    };
    if !valid_receipt(&receipt, key) {
        return KernelResponse::CapsuleInstallResumeReceipt(None);
    }
    KernelResponse::CapsuleInstallResumeReceipt(Some(receipt))
}

/// Atomically replace one authenticated caller's resume receipt and verify the
/// exact bytes persisted before reporting success.
pub(super) async fn put(
    kernel: &Arc<Kernel>,
    caller: &PrincipalId,
    expected_uid: Option<PrincipalUid>,
    receipt: CapsuleInstallResumeReceipt,
) -> KernelResponse {
    let key = match capsule_id(&receipt.id) {
        Ok(key) => key,
        Err(error) => return KernelResponse::Error(error),
    };
    if !valid_receipt(&receipt, key) {
        return KernelResponse::Error("invalid capsule install resume receipt".to_owned());
    }
    let encoded = match serde_json::to_vec(&receipt) {
        Ok(encoded) if encoded.len() <= MAX_BYTES => encoded,
        Ok(_) => {
            return KernelResponse::Error(
                "capsule install resume receipt exceeds size limit".to_owned(),
            );
        },
        Err(error) => {
            return KernelResponse::Error(format!(
                "encode capsule install resume receipt: {error}"
            ));
        },
    };
    let store = match principal_store(kernel, caller, expected_uid) {
        Ok(store) => store,
        Err(error) => return KernelResponse::Error(error),
    };
    let previous = match store.get(key).await {
        Ok(previous) => previous,
        Err(error) => {
            return KernelResponse::Error(format!("read capsule resume receipt: {error}"));
        },
    };
    let swapped = match store
        .compare_and_swap(key, previous.as_deref(), encoded.clone())
        .await
    {
        Ok(swapped) => swapped,
        Err(error) => {
            return KernelResponse::Error(format!("write capsule resume receipt: {error}"));
        },
    };
    let Some((store, key, encoded)) = validation::after_swap(swapped, (store, key, encoded)) else {
        return KernelResponse::Error(
            "capsule install resume receipt changed concurrently; retry".to_owned(),
        );
    };
    let read_back = match store.get(key).await {
        Ok(read_back) => read_back,
        Err(error) => {
            return KernelResponse::Error(format!("verify capsule resume receipt write: {error}"));
        },
    };
    if !validation::confirmed(&encoded, read_back.as_deref()) {
        return KernelResponse::Error("capsule resume receipt write did not read back".to_owned());
    }
    KernelResponse::Success(serde_json::json!({ "stored": true }))
}

fn capsule_id(id: &str) -> Result<&str, String> {
    astrid_capsule_types::CapsuleId::new(id.to_owned())
        .map(|_| id)
        .map_err(|error| format!("invalid capsule id '{id}': {error}"))
}

fn principal_store(
    kernel: &Arc<Kernel>,
    caller: &PrincipalId,
    expected_uid: Option<PrincipalUid>,
) -> Result<ScopedKvStore, String> {
    let store = kernel
        .principal_store
        .as_ref()
        .ok_or_else(|| "authoritative principal store is unavailable".to_owned())?;
    let uid = kernel
        .principal_directory
        .bound_uid(caller, expected_uid)
        .map_err(|error| format!("resolve caller principal UID: {error}"))?;
    store
        .principal_control_kv(uid, NAMESPACE)
        .map_err(|error| format!("open capsule resume control namespace: {error}"))
}

fn valid_receipt(receipt: &CapsuleInstallResumeReceipt, key: &str) -> bool {
    validation::valid(
        &receipt.id,
        key,
        receipt.archive_digest.as_bytes(),
        receipt.generation.archive.as_bytes(),
        receipt.generation.metadata.as_bytes(),
        receipt.generation.authority.as_bytes(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use astrid_core::dirs::AstridHome;
    use astrid_core::kernel_api::InstalledCapsuleGeneration;

    fn generation(seed: char) -> InstalledCapsuleGeneration {
        let value = seed.to_string().repeat(64);
        InstalledCapsuleGeneration {
            archive: value.clone(),
            metadata: value.clone(),
            authority: value,
        }
    }

    fn receipt(id: &str, seed: char) -> CapsuleInstallResumeReceipt {
        CapsuleInstallResumeReceipt {
            id: id.to_owned(),
            archive_digest: "b".repeat(64),
            generation: generation(seed),
        }
    }

    #[tokio::test]
    async fn queued_receipt_requests_use_policy_after_the_owner_change() {
        use crate::kernel_router::{
            ManagementCaller, ManagementRateLimiter, handle_request,
            install_batch::InstallBatchRegistry,
        };
        use astrid_core::{
            identity::PrincipalUid, kernel_api::KernelRequest, profile::PrincipalProfile,
        };
        use astrid_events::ipc::{IpcPayload, Topic};

        let home = tempfile::tempdir().unwrap();
        let kernel = crate::test_kernel_with_home(AstridHome::from_path(home.path())).await;
        let directory = kernel.principal_directory();
        let mut limits = ManagementRateLimiter::from_kernel(&kernel);
        let mut batches = InstallBatchRegistry::default();

        for (alias, request) in [
            (
                "receipt-reader",
                KernelRequest::GetCapsuleInstallResumeReceipt {
                    id: "capsule".into(),
                },
            ),
            (
                "receipt-writer",
                KernelRequest::PutCapsuleInstallResumeReceipt {
                    receipt: receipt("capsule", 'a'),
                },
            ),
        ] {
            let owner = PrincipalId::new(alias).unwrap();
            let old_uid = PrincipalUid::from_bytes(*blake3::hash(alias.as_bytes()).as_bytes());
            let new_alias = PrincipalId::new(format!("{alias}-retired")).unwrap();
            let new_uid =
                PrincipalUid::from_bytes(*blake3::hash(new_alias.as_str().as_bytes()).as_bytes());
            directory.register(owner.clone(), old_uid).unwrap();
            let profile = PrincipalProfile {
                grants: vec!["self:capsule:install".into()],
                ..Default::default()
            };
            profile.save(&kernel.astrid_home, &owner).unwrap();
            let mut rx = kernel
                .event_bus
                .subscribe_topic(Topic::kernel_response(alias).as_str());
            let guard = kernel.admin_write_lock.lock().await;
            let mut pending = std::pin::pin!(handle_request(
                &kernel,
                &mut limits,
                &mut batches,
                Topic::kernel_request(alias),
                ManagementCaller {
                    principal: owner.clone(),
                    expected_uid: None
                },
                astrid_events::ipc::DeviceStamp::default(),
                request
            ));
            tokio::select! {
                biased;
                () = &mut pending => panic!("receipt ran while the owner change was pending"),
                () = std::future::ready(()) => {}
            }
            directory.rename(old_uid, &owner, new_alias).unwrap();
            directory.register(owner.clone(), new_uid).unwrap();
            let disabled = PrincipalProfile {
                enabled: false,
                ..profile
            };
            disabled.save(&kernel.astrid_home, &owner).unwrap();
            kernel.profile_cache.invalidate(&owner);
            drop(guard);
            pending.await;
            let event = tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv())
                .await
                .unwrap()
                .unwrap();
            let astrid_events::AstridEvent::Ipc { message, .. } = &*event else {
                panic!("expected IPC response");
            };
            let IpcPayload::RawJson(value) = &message.payload else {
                panic!("expected kernel response");
            };
            let response: KernelResponse = serde_json::from_value(value.clone()).unwrap();
            assert!(
                matches!(&response, KernelResponse::Error(reason) if reason.contains("disabled")),
                "{response:?}"
            );
            assert!(
                principal_store(&kernel, &owner, None)
                    .unwrap()
                    .get("capsule")
                    .await
                    .unwrap()
                    .is_none()
            );
        }
    }

    #[tokio::test]
    async fn queued_receipt_requests_refuse_a_replaced_gateway_owner() {
        use crate::kernel_router::{
            ManagementRateLimiter, handle_request, install_batch::InstallBatchRegistry,
        };
        use astrid_core::{
            identity::PrincipalUid, kernel_api::KernelRequest, profile::PrincipalProfile,
        };
        use astrid_events::ipc::{IpcPayload, Topic};

        let home = tempfile::tempdir().unwrap();
        let kernel = crate::test_kernel_with_home(AstridHome::from_path(home.path())).await;
        let directory = kernel.principal_directory();
        let mut limits = ManagementRateLimiter::from_kernel(&kernel);
        let mut batches = InstallBatchRegistry::default();

        for (alias, request) in [
            (
                "receipt-reader",
                KernelRequest::GetCapsuleInstallResumeReceipt {
                    id: "capsule".into(),
                },
            ),
            (
                "receipt-writer",
                KernelRequest::PutCapsuleInstallResumeReceipt {
                    receipt: receipt("capsule", 'a'),
                },
            ),
        ] {
            let owner = PrincipalId::new(alias).unwrap();
            let old_uid = PrincipalUid::from_bytes(*blake3::hash(alias.as_bytes()).as_bytes());
            let new_alias = PrincipalId::new(format!("{alias}-retired")).unwrap();
            let new_uid =
                PrincipalUid::from_bytes(*blake3::hash(new_alias.as_str().as_bytes()).as_bytes());
            directory.register(owner.clone(), old_uid).unwrap();
            let profile = PrincipalProfile {
                grants: vec!["self:capsule:install".into()],
                ..Default::default()
            };
            profile.save(&kernel.astrid_home, &owner).unwrap();
            let mut rx = kernel
                .event_bus
                .subscribe_topic(Topic::kernel_response(alias).as_str());
            let mut envelope = astrid_events::ipc::IpcMessage::new(
                Topic::kernel_request(alias),
                IpcPayload::RawJson(serde_json::to_value(&request).unwrap()),
                uuid::Uuid::nil(),
            )
            .with_principal(owner.to_string())
            .with_origin(astrid_events::ipc::MessageOrigin::RemoteGateway);
            envelope.transport_principal_uid = Some(*old_uid.as_bytes());
            let wire_copy: astrid_events::ipc::IpcMessage =
                serde_json::from_value(serde_json::to_value(&envelope).unwrap()).unwrap();
            assert_eq!(wire_copy.transport_principal_uid, None);
            let caller = crate::kernel_router::resolve_management_caller(&envelope).unwrap();
            assert_eq!(caller.expected_uid, Some(old_uid));
            let guard = kernel.admin_write_lock.lock().await;
            let mut pending = std::pin::pin!(handle_request(
                &kernel,
                &mut limits,
                &mut batches,
                Topic::kernel_request(alias),
                caller,
                astrid_events::ipc::DeviceStamp::default(),
                request
            ));
            tokio::select! {
                biased;
                () = &mut pending => panic!("receipt ran while the owner change was pending"),
                () = std::future::ready(()) => {}
            }
            directory.rename(old_uid, &owner, new_alias).unwrap();
            directory.register(owner.clone(), new_uid).unwrap();
            kernel.profile_cache.invalidate(&owner);
            drop(guard);
            pending.await;
            let event = tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv())
                .await
                .unwrap()
                .unwrap();
            let astrid_events::AstridEvent::Ipc { message, .. } = &*event else {
                panic!("expected IPC response");
            };
            let IpcPayload::RawJson(value) = &message.payload else {
                panic!("expected kernel response");
            };
            let response: KernelResponse = serde_json::from_value(value.clone()).unwrap();
            assert!(
                matches!(&response, KernelResponse::Error(reason) if reason.contains("identity changed")),
                "{response:?}"
            );
            assert!(
                principal_store(&kernel, &owner, None)
                    .unwrap()
                    .get("capsule")
                    .await
                    .unwrap()
                    .is_none()
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn missing_receipt_is_explicit_absence() {
        let directory = tempfile::tempdir().expect("test home");
        let kernel = crate::test_kernel_with_home(AstridHome::from_path(directory.path())).await;
        let response = get(&kernel, &PrincipalId::default(), None, "missing-capsule").await;
        assert!(matches!(
            response,
            KernelResponse::CapsuleInstallResumeReceipt(None)
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn receipt_roundtrip_is_uid_scoped() {
        let directory = tempfile::tempdir().expect("test home");
        let home = AstridHome::from_path(directory.path());
        let kernel = crate::test_kernel_with_home(home).await;
        let caller = PrincipalId::default();
        let value = receipt("scoped-capsule", 'a');
        let response = put(&kernel, &caller, None, value.clone()).await;
        assert!(
            matches!(response, KernelResponse::Success(_)),
            "{response:?}"
        );
        assert!(matches!(
            get(&kernel, &caller, None, "scoped-capsule").await,
            KernelResponse::CapsuleInstallResumeReceipt(Some(found)) if found == value
        ));
    }

    #[tokio::test]
    async fn receipts_require_the_addressed_capsule_and_a_valid_authority_digest() {
        let directory = tempfile::tempdir().unwrap();
        let kernel = crate::test_kernel_with_home(AstridHome::from_path(directory.path())).await;
        let caller = PrincipalId::default();
        let store = principal_store(&kernel, &caller, None).unwrap();
        let other = serde_json::to_vec(&receipt("other", 'a')).unwrap();
        store.set("target", other.clone()).await.unwrap();
        assert!(matches!(
            get(&kernel, &caller, None, "target").await,
            KernelResponse::CapsuleInstallResumeReceipt(None)
        ));

        let mut malformed = receipt("target", 'b');
        malformed.generation.authority.replace_range(63.., "G");
        assert!(matches!(
            put(&kernel, &caller, None, malformed).await,
            KernelResponse::Error(_)
        ));
        assert_eq!(store.get("target").await.unwrap(), Some(other));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn malformed_and_oversized_receipts_fail_closed_on_get() {
        let directory = tempfile::tempdir().expect("test home");
        let home = AstridHome::from_path(directory.path());
        let kernel = crate::test_kernel_with_home(home).await;
        let caller = PrincipalId::default();
        let store = principal_store(&kernel, &caller, None).expect("receipt store");
        store
            .set("bad-capsule", b"not-json".to_vec())
            .await
            .expect("write malformed receipt");
        assert!(matches!(
            get(&kernel, &caller, None, "bad-capsule").await,
            KernelResponse::CapsuleInstallResumeReceipt(None)
        ));
        store
            .set("large-capsule", vec![b'x'; MAX_BYTES + 1])
            .await
            .expect("write oversized receipt");
        assert!(matches!(
            get(&kernel, &caller, None, "large-capsule").await,
            KernelResponse::CapsuleInstallResumeReceipt(None)
        ));
    }
}
