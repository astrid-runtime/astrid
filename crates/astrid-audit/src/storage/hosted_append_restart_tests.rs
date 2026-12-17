use super::*;
use crate::{EntryV2Config, PrincipalUidResolver, entry_v2::KeyRole};
use astrid_core::{PrincipalId, PrincipalUid};

struct ResolvedUid(PrincipalUid);

impl PrincipalUidResolver for ResolvedUid {
    fn resolve_uid(&self, _: &PrincipalId) -> Option<PrincipalUid> {
        Some(self.0)
    }
}

fn v2_config(resolved_uid: u8) -> EntryV2Config {
    let runtime = Arc::new(KeyPair::from_secret_key(&[42; 32]).unwrap());
    EntryV2Config {
        audit_key: Arc::new(KeyPair::from_secret_key(&[1; 32]).unwrap()),
        genesis_roles: vec![
            (KeyRole::Capability, Arc::clone(&runtime)),
            (KeyRole::Build, Arc::clone(&runtime)),
            (KeyRole::AuditV1, runtime),
        ],
        principals: Some(Arc::new(ResolvedUid(PrincipalUid::from_bytes(
            [resolved_uid; 32],
        )))),
    }
}

/// Exercise the same host-only projection as native boot, with no graceful
/// drop or checkpoint between the interrupted append and startup recovery.
#[test]
fn append_intent_survives_abrupt_exit_on_hosted_audit_projection() {
    exercise_abrupt_append_replay(None);
}

#[test]
fn pinned_attribution_survives_abrupt_exit_on_hosted_audit_projection() {
    exercise_abrupt_append_replay(Some(PrincipalUid::from_bytes([7; 32])));
}

fn exercise_abrupt_append_replay(captured: Option<PrincipalUid>) {
    use astrid_core::dirs::AstridHome;
    use astrid_storage::{KvQuotaResolver, StateOwner, open_runtime_principal_store};

    const CHILD_ROOT: &str = "ASTRID_HOSTED_AUDIT_REPLAY_FIXTURE_ROOT";
    let test = if captured.is_some() {
        concat!(
            "storage::tests::hosted_append_restart_tests",
            "::pinned_attribution_survives_abrupt_exit_on_hosted_audit_projection"
        )
    } else {
        concat!(
            "storage::tests::hosted_append_restart_tests",
            "::append_intent_survives_abrupt_exit_on_hosted_audit_projection"
        )
    };
    const CHILD_STAGE: &str = "ASTRID_HOSTED_AUDIT_REPLAY_FIXTURE_STAGE";
    const INTERRUPTED: i32 = 77;

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let quota: Arc<dyn KvQuotaResolver<StateOwner>> = Arc::new(|_: &StateOwner| Ok(None));
    let key = Arc::new(KeyPair::from_secret_key(&[42; 32]).unwrap());
    let session = SessionId::SYSTEM;
    if let Some(path) = std::env::var_os(CHILD_ROOT) {
        let stage = match std::env::var(CHILD_STAGE).as_deref() {
            Ok("Sequence") => AppendFailureStage::Sequence,
            Ok("EntryHead") => AppendFailureStage::EntryHead,
            Ok("Metadata") => AppendFailureStage::Metadata,
            Ok("Global") => AppendFailureStage::Global,
            stage => panic!("unexpected audit restart fixture stage: {stage:?}"),
        };
        runtime.block_on(async {
            let home = AstridHome::from_path(path);
            let store = open_runtime_principal_store(&home, quota).await.unwrap();
            let backend = store.system_control_kv("audit").unwrap().backend();
            let scoped: Arc<dyn KvStore> = Arc::new(AuditSystemNamespace::new(backend).unwrap());
            let fault = Arc::new(FailAfterAppendStageStore {
                inner: Arc::clone(&scoped),
                stage,
                fired: AtomicBool::new(false),
            });
            let log = crate::AuditLog::with_test_storage(
                Box::new(KvAuditStorage::from_test_store(fault)),
                key,
            );
            let authorization = AuthorizationProof::System {
                reason: "interrupted append".into(),
            };
            let result = if let Some(uid) = captured {
                log.enable_entry_v2(v2_config(8)).await.unwrap();
                log.append_with_pinned_attribution(
                    session,
                    PrincipalId::new("alice").unwrap(),
                    Some(uid),
                    AuditAction::ConfigReloaded,
                    authorization,
                    AuditOutcome::success(),
                )
                .await
            } else {
                log.append(
                    session,
                    AuditAction::ConfigReloaded,
                    authorization,
                    AuditOutcome::success(),
                )
                .await
            };
            let error = result.expect_err("the fault must interrupt the append");
            assert!(
                error
                    .to_string()
                    .contains(&format!("injected single-append failure after {stage:?}"))
            );
            assert!(
                scoped
                    .get(NS_APPEND_INTENTS, "current")
                    .await
                    .unwrap()
                    .is_some()
            );
            std::process::exit(INTERRUPTED);
        });
    }

    for stage in ["Sequence", "EntryHead", "Metadata", "Global"] {
        let directory = tempfile::tempdir().unwrap();
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test, "--nocapture"])
            .env(CHILD_ROOT, directory.path())
            .env(CHILD_STAGE, stage)
            .output()
            .unwrap();
        assert_eq!(
            child.status.code(),
            Some(INTERRUPTED),
            "{stage}: {}{}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );

        runtime.block_on(assert_hosted_append_replay(
            directory.path(),
            stage,
            &key,
            captured,
        ));
    }
}

async fn assert_hosted_append_replay(
    path: &std::path::Path,
    stage: &str,
    key: &Arc<KeyPair>,
    captured: Option<PrincipalUid>,
) {
    use astrid_core::dirs::AstridHome;
    use astrid_storage::{KvQuotaResolver, StateOwner, open_runtime_principal_store};

    let quota: Arc<dyn KvQuotaResolver<StateOwner>> = Arc::new(|_: &StateOwner| Ok(None));
    let session = SessionId::SYSTEM;
    let home = AstridHome::from_path(path);
    let store = open_runtime_principal_store(&home, quota).await.unwrap();
    let backend = store.system_control_kv("audit").unwrap().backend();
    let scoped = AuditSystemNamespace::new(Arc::clone(&backend)).unwrap();
    assert!(
        scoped
            .get(NS_APPEND_INTENTS, "current")
            .await
            .unwrap()
            .is_some()
    );
    let log = crate::AuditLog::open_with_kv_store(Arc::clone(&backend), Arc::clone(key)).unwrap();
    log.prepare_http_pending_index().await.unwrap();
    assert!(
        scoped
            .get(NS_APPEND_INTENTS, "current")
            .await
            .unwrap()
            .is_none()
    );
    let entries = log.get_session_entries(&session).await.unwrap();
    assert_eq!(entries.len(), 1, "{stage}: exactly one recovered entry");
    assert!(matches!(
        &entries[0].authorization,
        AuthorizationProof::System { reason } if reason == "interrupted append"
    ));
    let caller = captured.map(|_| PrincipalId::new("alice").unwrap());
    if let Some(uid) = captured {
        log.enable_entry_v2(v2_config(9)).await.unwrap();
        assert_eq!(
            entries[0].v2.as_ref().unwrap().principal_uid,
            Some(uid),
            "{stage}"
        );
    }
    let head = log
        .chain_stats(&session, caller.as_ref())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(head.head.as_ref(), Some(&entries[0].id), "{stage}");
    assert_eq!(head.head_hash, entries[0].content_hash(), "{stage}");
    log.prepare_http_pending_index().await.unwrap();
    assert_eq!(
        log.get_session_entries(&session).await.unwrap().len(),
        1,
        "{stage}"
    );
    assert!(log.verify_chain(&session).await.unwrap().valid);
    log.close().await.unwrap();
}
