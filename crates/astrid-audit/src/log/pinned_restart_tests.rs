use super::{AuditLog, EntryV2Config, PrincipalUidResolver};
use crate::entry_v2::KeyRole;
use crate::{AuditAction, AuditOutcome, AuthorizationProof};
use astrid_core::{PrincipalId, PrincipalUid, SessionId, dirs::AstridHome};
use astrid_crypto::KeyPair;
use astrid_storage::{KvQuotaResolver, StateOwner, open_runtime_principal_store};
use std::sync::Arc;

struct ResolvedUid(PrincipalUid);

impl PrincipalUidResolver for ResolvedUid {
    fn resolve_uid(&self, _: &PrincipalId) -> Option<PrincipalUid> {
        Some(self.0)
    }
}

#[tokio::test]
async fn hosted_audit_reopen_preserves_the_signed_pinned_attribution() {
    let directory = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(directory.path().join("audit-home"));
    let quota: Arc<dyn KvQuotaResolver<StateOwner>> = Arc::new(|_: &StateOwner| Ok(None));
    let runtime = Arc::new(KeyPair::from_secret_key(&[2; 32]).unwrap());
    let audit = Arc::new(KeyPair::from_secret_key(&[1; 32]).unwrap());
    let caller = PrincipalId::new("alice").unwrap();
    let captured = [Some(PrincipalUid::from_bytes([7; 32])), None];
    let sessions = [SessionId::new(), SessionId::new()];
    let config = |uid| EntryV2Config {
        audit_key: Arc::clone(&audit),
        genesis_roles: vec![
            (KeyRole::Capability, Arc::clone(&runtime)),
            (KeyRole::Build, Arc::clone(&runtime)),
            (KeyRole::AuditV1, Arc::clone(&runtime)),
        ],
        principals: Some(Arc::new(ResolvedUid(PrincipalUid::from_bytes([uid; 32])))),
    };

    let ids = {
        let store = open_runtime_principal_store(&home, Arc::clone(&quota))
            .await
            .unwrap();
        let backend = store.system_control_kv("audit").unwrap().backend();
        let log = AuditLog::open_with_kv_store(backend, Arc::clone(&runtime)).unwrap();
        log.enable_entry_v2(config(8)).await.unwrap();
        let mut ids = Vec::new();
        for (session, uid) in sessions.iter().zip(captured) {
            let id = log
                .append_with_pinned_attribution(
                    session.clone(),
                    caller.clone(),
                    uid,
                    AuditAction::ConfigReloaded,
                    AuthorizationProof::System {
                        reason: "pinned audit fixture".into(),
                    },
                    AuditOutcome::success(),
                )
                .await
                .unwrap();
            ids.push(id);
        }
        log.close().await.unwrap();
        ids
    };

    let store = open_runtime_principal_store(&home, quota).await.unwrap();
    let backend = store.system_control_kv("audit").unwrap().backend();
    let log = AuditLog::open_with_kv_store(backend, Arc::clone(&runtime)).unwrap();
    log.enable_entry_v2(config(9)).await.unwrap();
    log.prepare_http_pending_index().await.unwrap();
    for ((session, uid), id) in sessions.iter().zip(captured).zip(ids) {
        let entries = log
            .get_principal_entries(session, Some(&caller))
            .await
            .unwrap();
        let [entry] = entries.as_slice() else {
            panic!("expected exactly one reopened record");
        };
        assert_eq!(entry.id, id);
        assert_eq!(entry.v2.as_ref().unwrap().principal_uid, uid);
        assert!(log.verify_chain(session).await.unwrap().valid);
    }
    log.close().await.unwrap();
}
