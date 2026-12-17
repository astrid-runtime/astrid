use super::{
    AdminAuditEntry, AuditOutcome, MountRequester, Topic, record_admin_audit_with_mount_requester,
};
use astrid_audit::{AuditAction, AuthorizationProof, EntryV2Config, KeyRole, PrincipalUidResolver};
use astrid_core::{PrincipalId, PrincipalUid, dirs::AstridHome};
use astrid_crypto::KeyPair;
use astrid_events::AstridEvent;
use std::sync::Arc;

struct CurrentUid(PrincipalUid);

impl PrincipalUidResolver for CurrentUid {
    fn resolve_uid(&self, _: &PrincipalId) -> Option<PrincipalUid> {
        Some(self.0)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mount_audit_emits_the_same_captured_uid_in_storage_and_on_the_bus() {
    let directory = tempfile::tempdir().unwrap();
    let kernel = crate::test_kernel_with_home(AstridHome::from_path(directory.path())).await;
    let current_uid = PrincipalUid::from_bytes([8; 32]);
    kernel
        .audit_log
        .enable_entry_v2(EntryV2Config {
            audit_key: Arc::new(KeyPair::generate()),
            genesis_roles: vec![(KeyRole::AuditV1, Arc::clone(&kernel.runtime_key))],
            principals: Some(Arc::new(CurrentUid(current_uid))),
        })
        .await
        .unwrap();

    let caller = PrincipalId::new("test-mount-audit-caller").unwrap();
    let mut events = kernel
        .event_bus
        .subscribe_topic(Topic::audit_entry().as_str());
    let captured = [Some(PrincipalUid::from_bytes([7; 32])), None];
    for uid in captured {
        record_admin_audit_with_mount_requester(
            &kernel,
            AdminAuditEntry {
                caller: &caller,
                caller_uid: Some(current_uid),
                method: "storage.mount.sync",
                required_cap: "storage:mount:write",
                device_key_id: None,
                target_principal: None,
                params: None,
                authorization: AuthorizationProof::System {
                    reason: "mount audit fixture".into(),
                },
                outcome: AuditOutcome::success(),
            },
            Some(MountRequester(uid)),
        )
        .await;
        let event = events.try_recv().expect("mount audit event");
        let AstridEvent::Ipc { metadata, .. } = event.as_ref() else {
            panic!("expected audit IPC event");
        };
        assert_eq!(metadata.audit_principal_uid(), uid);
    }
    let rows = kernel
        .audit_log
        .get_principal_entries(&kernel.session_id, Some(&caller))
        .await
        .unwrap();
    assert_eq!(rows.len(), captured.len());
    for (row, uid) in rows.iter().zip(captured) {
        assert!(
            matches!(&row.action, AuditAction::AdminRequest { method, .. } if method == "storage.mount.sync")
        );
        assert_eq!(row.v2.as_ref().unwrap().principal_uid, uid);
    }
    assert!(
        kernel
            .audit_log
            .verify_chain(&kernel.session_id)
            .await
            .unwrap()
            .valid
    );
}
