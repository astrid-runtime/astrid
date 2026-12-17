use super::{AdminAuthorizationContext, AdminRequestKind, MountRequester, authorize_admin_request};
use astrid_audit::{AuditAction, EntryV2Config, KeyRole, PrincipalUidResolver};
use astrid_core::{PrincipalId, PrincipalUid, dirs::AstridHome, storage_provider::StorageMountId};
use astrid_crypto::KeyPair;
use std::sync::Arc;

struct AuditUid(PrincipalUid);

impl PrincipalUidResolver for AuditUid {
    fn resolve_uid(&self, _: &PrincipalId) -> Option<PrincipalUid> {
        Some(self.0)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mount_sync_authorization_records_the_captured_uid() {
    let temporary = tempfile::tempdir().unwrap();
    let kernel = crate::test_kernel_with_home(AstridHome::from_path(temporary.path())).await;
    let caller = PrincipalId::default();
    let captured = kernel.principal_directory.uid_for(&caller).unwrap();
    let later_uid = PrincipalUid::from_bytes([42; 32]);
    assert_ne!(later_uid, captured);
    // Supply a distinct later lookup result so re-resolving at append
    // would fail this test without relying on thread scheduling.
    kernel
        .audit_log
        .enable_entry_v2(EntryV2Config {
            audit_key: Arc::new(KeyPair::generate()),
            genesis_roles: vec![(KeyRole::AuditV1, Arc::clone(&kernel.runtime_key))],
            principals: Some(Arc::new(AuditUid(later_uid))),
        })
        .await
        .unwrap();

    let context = AdminAuthorizationContext {
        caller: &caller,
        expected_uid: Some(captured),
        device: astrid_events::ipc::DeviceStamp::default(),
        method: "storage.mount.sync",
        required_cap: "storage:mount:write",
        target_principal: None,
        audit_params: None,
    };
    let request = AdminRequestKind::StorageMountSync {
        mount_id: StorageMountId::from_uuid(uuid::Uuid::new_v4()),
    };
    let authorization = authorize_admin_request(&kernel, &context, &request)
        .await
        .unwrap();
    assert!(
        matches!(authorization.mount_requester, Some(MountRequester(Some(uid))) if uid == captured)
    );

    let rows = kernel
        .audit_log
        .get_principal_entries(&kernel.session_id, Some(&caller))
        .await
        .unwrap();
    let rows: Vec<_> = rows.iter().filter(|row| {
        matches!(&row.action, AuditAction::AdminRequest { method, .. } if method == "storage.mount.sync")
    }).collect();
    let [row] = rows.as_slice() else {
        panic!("expected exactly one mount sync authorization record");
    };
    assert_eq!(row.v2.as_ref().unwrap().principal_uid, Some(captured));
    assert!(
        kernel
            .audit_log
            .verify_chain(&kernel.session_id)
            .await
            .unwrap()
            .valid
    );
}
