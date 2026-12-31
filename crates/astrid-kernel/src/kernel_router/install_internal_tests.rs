//! Internal install-handler tests kept beside `install.rs` so that production
//! file stays under the source-size cap.
use super::*;
use astrid_core::PrincipalId;
use std::fmt::Write as _;

async fn stage_fixture_env(
    kernel: &Arc<crate::Kernel>,
    target: &PrincipalId,
    uid: astrid_core::PrincipalUid,
    source: &Path,
    values: &[CapsuleInstallEnv],
    admission: Option<&InstallAdmission>,
) -> Result<Option<EnvTransaction>, String> {
    let manifest = astrid_capsule::discovery::load_manifest(&source.join("Capsule.toml"))
        .map_err(|error| error.to_string())?;
    super::stage_env_values(kernel, target, uid, &manifest, values, admission).await
}

#[tokio::test]
async fn installs_without_env_changes_keep_the_publication_fence() {
    let root = tempfile::tempdir().unwrap();
    let kernel =
        crate::test_kernel_with_home(astrid_core::dirs::AstridHome::from_path(root.path())).await;
    let principal = PrincipalId::default();
    let uid = kernel.principal_directory.uid_for(&principal).unwrap();
    let source = root.path().join("fixture");
    std::fs::create_dir_all(&source).unwrap();
    std::fs::write(
        source.join("Capsule.toml"),
        "[package]\nname = 'fixture'\nversion = '1.0.0'\n[env.PLAIN]\ntype = 'text'\n",
    )
    .unwrap();
    let values = [CapsuleInstallEnv {
        key: "PLAIN".into(),
        value: "unchanged".into(),
        kind: EnvValueKind::Text,
    }];
    let stale_uid = astrid_core::PrincipalUid::from_bytes([0x6c; 32]);
    assert!(
        matches!(stage_fixture_env(&kernel, &principal, stale_uid, &source, &values, None).await,
        Err(error) if error.contains("changed owners"))
    );
    assert!(
        kernel
            .kv
            .get(
                &env_namespace(uid, "fixture", EnvValueKind::Text, EnvStorageScope::Agent),
                &env_storage_key(&values[0])
            )
            .await
            .unwrap()
            .is_none()
    );
    kernel
        .kv
        .set(
            &env_namespace(uid, "fixture", EnvValueKind::Text, EnvStorageScope::Agent),
            &env_storage_key(&values[0]),
            b"unchanged".to_vec(),
        )
        .await
        .unwrap();
    for values in [&[][..], values.as_slice()] {
        let transaction = stage_fixture_env(&kernel, &principal, uid, &source, values, None)
            .await
            .unwrap()
            .expect("even a no-op environment must fence package publication");
        assert!(
            transaction
                .journal
                .as_ref()
                .unwrap()
                .lock()
                .await
                .package_attempt()
                .is_some()
        );
        assert!(kernel.env_install_fence.try_write().is_err());
        assert!(
            stage_fixture_env(&kernel, &principal, uid, &source, values, None)
                .await
                .is_err()
        );
        transaction.rollback(&kernel).await.unwrap();
        assert!(kernel.env_install_fence.try_write().is_ok());
    }
}

#[tokio::test]
async fn overlapping_failed_installs_cannot_restore_another_staged_value() {
    let root = tempfile::tempdir().unwrap();
    let kernel =
        crate::test_kernel_with_home(astrid_core::dirs::AstridHome::from_path(root.path())).await;
    let principal = PrincipalId::default();
    let uid = kernel.principal_directory.uid_for(&principal).unwrap();
    let source = root.path().join("fixture");
    std::fs::create_dir_all(&source).unwrap();
    std::fs::write(
        source.join("Capsule.toml"),
        "[package]\nname = 'fixture'\nversion = '1.0.0'\n[env.PLAIN]\ntype = 'text'\n[env.SECRET]\ntype = 'secret'\n",
    )
    .unwrap();
    for (key, kind, scope) in [
        ("PLAIN", EnvValueKind::Text, EnvStorageScope::Agent),
        ("SECRET", EnvValueKind::Secret, EnvStorageScope::Shared),
    ] {
        let mut values = [CapsuleInstallEnv {
            key: key.into(),
            value: "first-staged".into(),
            kind,
        }];
        let first = stage_fixture_env(&kernel, &principal, uid, &source, &values, None)
            .await
            .unwrap()
            .unwrap();
        values[0].value = "second-staged".into();
        let overlap = stage_fixture_env(&kernel, &principal, uid, &source, &values, None).await;
        assert!(matches!(overlap, Err(error) if error.contains("retry the install")));
        first.rollback(&kernel).await.unwrap();
        let second = stage_fixture_env(&kernel, &principal, uid, &source, &values, None)
            .await
            .unwrap()
            .unwrap();
        second.rollback(&kernel).await.unwrap();
        assert_eq!(
            kernel
                .kv
                .get(
                    &env_namespace(uid, "fixture", kind, scope),
                    &env_storage_key(&values[0])
                )
                .await
                .unwrap(),
            None,
            "both failed installs must leave the original absence: {kind:?}"
        );
    }
}

#[tokio::test]
async fn rollback_restores_other_keys_after_concurrent_set_and_delete() {
    use crate::kernel_router::admin::{dispatch_as_operator, seed_operator};
    use astrid_core::kernel_api::{AdminRequestKind, AdminResponseBody};
    let root = tempfile::tempdir().unwrap();
    let kernel =
        crate::test_kernel_with_home(astrid_core::dirs::AstridHome::from_path(root.path())).await;
    seed_operator(&kernel).await;
    let principal = PrincipalId::default();
    let uid = kernel.principal_directory.uid_for(&principal).unwrap();
    for (kind, scope, type_name) in [
        (EnvValueKind::Text, EnvStorageScope::Agent, "text"),
        (EnvValueKind::Secret, EnvStorageScope::Shared, "secret"),
    ] {
        let source = root.path().join(type_name);
        std::fs::create_dir_all(&source).unwrap();
        let mut manifest = "[package]\nname = 'fixture'\nversion = '1.0.0'\n".to_owned();
        let namespace = env_namespace(uid, "fixture", kind, scope);
        let values: Vec<_> = ["EDITED", "DELETED", "RESTORED", "REMOVED"]
            .into_iter()
            .map(|key| {
                writeln!(manifest, "[env.{key}]\ntype = '{type_name}'").unwrap();
                CapsuleInstallEnv {
                    key: key.into(),
                    value: "staged".into(),
                    kind,
                }
            })
            .collect();
        std::fs::write(source.join("Capsule.toml"), manifest).unwrap();
        for value in &values[..3] {
            kernel
                .kv
                .set(&namespace, &env_storage_key(value), b"original".to_vec())
                .await
                .unwrap();
        }
        let transaction = stage_fixture_env(&kernel, &principal, uid, &source, &values, None)
            .await
            .unwrap()
            .unwrap();
        for request in [
            AdminRequestKind::EnvSet {
                principal: principal.clone(),
                capsule: "fixture".into(),
                key: "EDITED".into(),
                value: "operator".into(),
                kind,
                scope,
                append: false,
            },
            AdminRequestKind::EnvDelete {
                principal: principal.clone(),
                capsule: "fixture".into(),
                key: "DELETED".into(),
                kind,
                scope,
            },
        ] {
            assert!(matches!(
                dispatch_as_operator(&kernel, &principal, request).await,
                AdminResponseBody::Success(_)
            ));
        }
        transaction.rollback(&kernel).await.unwrap();
        for (value, expected) in values.iter().zip([
            Some(b"operator".to_vec()),
            None,
            Some(b"original".to_vec()),
            None,
        ]) {
            assert_eq!(
                kernel
                    .kv
                    .get(&namespace, &env_storage_key(value))
                    .await
                    .unwrap(),
                expected,
                "{kind:?}: {}",
                value.key
            );
        }
    }
}

#[tokio::test]
async fn conditional_defaults_retry_after_failed_install_rollback() {
    use crate::kernel_router::admin::{dispatch_as_operator, seed_operator};
    use astrid_core::kernel_api::{AdminRequestKind, AdminResponseBody};

    let root = tempfile::tempdir().unwrap();
    let kernel =
        crate::test_kernel_with_home(astrid_core::dirs::AstridHome::from_path(root.path())).await;
    seed_operator(&kernel).await;
    let principal = PrincipalId::default();
    let uid = kernel.principal_directory.uid_for(&principal).unwrap();
    let source = root.path().join("fixture");
    std::fs::create_dir_all(&source).unwrap();
    std::fs::write(
        source.join("Capsule.toml"),
        r#"
        [package]
        name = "fixture"
        version = "1.0.0"
        [env.PLAIN]
        type = "text"
        [env.SECRET]
        type = "secret"
    "#,
    )
    .unwrap();
    for (key, kind) in [
        ("PLAIN", EnvValueKind::Text),
        ("SECRET", EnvValueKind::Secret),
    ] {
        let values = [CapsuleInstallEnv {
            key: key.into(),
            value: "temporary".into(),
            kind,
        }];
        let transaction = stage_fixture_env(&kernel, &principal, uid, &source, &values, None)
            .await
            .unwrap()
            .unwrap();
        let request = AdminRequestKind::EnvSetIfAbsent {
            principal: principal.clone(),
            capsule: "fixture".into(),
            key: key.into(),
            value: "default".into(),
            kind,
        };
        let response = dispatch_as_operator(&kernel, &principal, request.clone()).await;
        assert!(
            matches!(response, AdminResponseBody::Error(error) if error.contains("retry initialization"))
        );
        transaction.rollback(&kernel).await.unwrap();
        let response = dispatch_as_operator(&kernel, &principal, request).await;
        assert!(
            matches!(response, AdminResponseBody::Success(value) if value == serde_json::json!({}))
        );
        let namespace = env_namespace(uid, "fixture", kind, EnvStorageScope::Agent);
        assert_eq!(
            kernel
                .kv
                .get(&namespace, &env_storage_key(&values[0]))
                .await
                .unwrap(),
            Some(b"default".to_vec())
        );
    }
}

#[tokio::test]
async fn install_env_transaction_restores_existing_text_and_secret_values() {
    let root = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(root.path());
    let kernel = crate::test_kernel_with_home(home.clone()).await;
    let principal = PrincipalId::new("install-env").unwrap();
    kernel
        .principal_directory
        .register(
            principal.clone(),
            astrid_core::identity::PrincipalUid::from_bytes([7; 32]),
        )
        .unwrap();
    astrid_core::profile::PrincipalProfile::default()
        .save_to_path(&astrid_core::profile::PrincipalProfile::path_for(
            &home, &principal,
        ))
        .unwrap();
    let source = root.path().join("fixture");
    std::fs::create_dir_all(&source).unwrap();
    std::fs::write(
        source.join("Capsule.toml"),
        r#"
            [package]
            name = "fixture"
            version = "1.0.0"
            [env.PLAIN]
            type = "text"
            [env.SECRET]
            type = "secret"
        "#,
    )
    .unwrap();
    let uid = kernel.principal_directory.uid_for(&principal).unwrap();
    let plain = astrid_storage::ScopedKvStore::new(
        Arc::clone(&kernel.kv),
        astrid_storage::env::principal_capsule_namespace(uid, "fixture"),
    )
    .unwrap();
    plain
        .set(&astrid_storage::env::env_key("PLAIN"), b"old".to_vec())
        .await
        .unwrap();
    let secret = astrid_storage::ScopedKvStore::new(
        Arc::clone(&kernel.kv),
        astrid_storage::env::system_secret_namespace("fixture"),
    )
    .unwrap();
    secret
        .set(
            &format!("{}SECRET", astrid_storage::env::SECRET_KEY_PREFIX),
            b"old-secret".to_vec(),
        )
        .await
        .unwrap();

    let values = vec![
        CapsuleInstallEnv {
            key: "PLAIN".into(),
            value: "new".into(),
            kind: EnvValueKind::Text,
        },
        CapsuleInstallEnv {
            key: "SECRET".into(),
            value: "new-secret".into(),
            kind: EnvValueKind::Secret,
        },
    ];
    let transaction = stage_fixture_env(&kernel, &principal, uid, &source, &values, None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        plain
            .get(&astrid_storage::env::env_key("PLAIN"))
            .await
            .unwrap(),
        Some(b"new".to_vec())
    );
    assert_eq!(
        secret
            .get(&format!("{}SECRET", astrid_storage::env::SECRET_KEY_PREFIX))
            .await
            .unwrap(),
        Some(b"new-secret".to_vec())
    );
    transaction.rollback(&kernel).await.unwrap();
    assert_eq!(
        plain
            .get(&astrid_storage::env::env_key("PLAIN"))
            .await
            .unwrap(),
        Some(b"old".to_vec())
    );
    assert_eq!(
        secret
            .get(&format!("{}SECRET", astrid_storage::env::SECRET_KEY_PREFIX))
            .await
            .unwrap(),
        Some(b"old-secret".to_vec())
    );
}

#[tokio::test]
async fn env_rollback_does_not_clobber_a_concurrent_edit() {
    let root = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(root.path());
    let kernel = crate::test_kernel_with_home(home.clone()).await;
    let principal = PrincipalId::new("rollback-edit").unwrap();
    kernel
        .principal_directory
        .register(
            principal.clone(),
            astrid_core::identity::PrincipalUid::from_bytes([8; 32]),
        )
        .unwrap();
    astrid_core::profile::PrincipalProfile::default()
        .save_to_path(&astrid_core::profile::PrincipalProfile::path_for(
            &home, &principal,
        ))
        .unwrap();
    let source = root.path().join("fixture");
    std::fs::create_dir_all(&source).unwrap();
    std::fs::write(
        source.join("Capsule.toml"),
        r#"
            [package]
            name = "fixture"
            version = "1.0.0"
            [env.PLAIN]
            type = "text"
            [env.SECRET]
            type = "secret"
        "#,
    )
    .unwrap();
    let uid = kernel.principal_directory.uid_for(&principal).unwrap();
    let plain_namespace = astrid_storage::env::principal_capsule_namespace(uid, "fixture");
    let plain_key = astrid_storage::env::env_key("PLAIN");
    let secret_namespace = astrid_storage::env::system_secret_namespace("fixture");
    let secret_key = format!("{}SECRET", astrid_storage::env::SECRET_KEY_PREFIX);
    kernel
        .kv
        .set(&plain_namespace, &plain_key, b"old".to_vec())
        .await
        .unwrap();
    kernel
        .kv
        .set(&secret_namespace, &secret_key, b"old-secret".to_vec())
        .await
        .unwrap();
    let values = vec![
        CapsuleInstallEnv {
            key: "PLAIN".into(),
            value: "staged".into(),
            kind: EnvValueKind::Text,
        },
        CapsuleInstallEnv {
            key: "SECRET".into(),
            value: "staged-secret".into(),
            kind: EnvValueKind::Secret,
        },
    ];
    let transaction = stage_fixture_env(&kernel, &principal, uid, &source, &values, None)
        .await
        .unwrap()
        .unwrap();
    kernel
        .kv
        .set(&plain_namespace, &plain_key, b"operator-edit".to_vec())
        .await
        .unwrap();
    transaction.rollback(&kernel).await.unwrap();
    assert_eq!(
        kernel.kv.get(&plain_namespace, &plain_key).await.unwrap(),
        Some(b"operator-edit".to_vec())
    );
    assert_eq!(
        kernel.kv.get(&secret_namespace, &secret_key).await.unwrap(),
        Some(b"old-secret".to_vec()),
        "Shared secret rollback is a separate owner batch from Agent text"
    );
}

#[test]
fn provenance_source_digest_is_checked_before_install_mutation() {
    let provenance = CapsuleInstallProvenance {
        distro: Some("sealed-distro".into()),
        source_digest: Some(format!("blake3:{}", blake3::hash(b"different").to_hex())),
    };
    let error = validate_install_provenance(Some(b"capsule-bytes"), Some(&provenance)).unwrap_err();
    assert!(error.contains("source_digest mismatch"), "{error}");
}

#[tokio::test]
async fn single_archive_worker_requires_authority_and_keeps_its_original_snapshot() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("fixture.capsule");
    let source_name = source.to_str().unwrap();
    let uid = astrid_core::PrincipalUid::from_bytes([17; 32]);
    let allowed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let gate = InstallAdmission::new({
        let allowed = Arc::clone(&allowed);
        move |owner| {
            assert_eq!(owner, uid);
            allowed
                .load(std::sync::atomic::Ordering::Acquire)
                .then_some(astrid_capsule_install::InstallPermit::Policy)
        }
    });
    let denied = prepare_install_source(source_name, root.path(), uid, Some(&gate), None)
        .await
        .err()
        .expect("authority is checked before the nonexistent path");
    assert!(denied.contains("authority is no longer live"), "{denied}");

    let unpacked = root.path().join("unpacked");
    std::fs::create_dir(&unpacked).unwrap();
    std::fs::write(
        unpacked.join("Capsule.toml"),
        "[package]\nname = 'fixture'\nversion = '1.0.0'\n",
    )
    .unwrap();
    let bytes = astrid_capsule_install::canonical_capsule_archive(&unpacked).unwrap();
    std::fs::write(&source, &bytes).unwrap();
    let provenance = CapsuleInstallProvenance {
        distro: None,
        source_digest: Some(format!("blake3:{}", blake3::hash(&bytes).to_hex())),
    };
    allowed.store(true, std::sync::atomic::Ordering::Release);
    let prepared = prepare_install_source(source_name, root.path(), uid, Some(&gate), None)
        .await
        .unwrap();
    std::fs::write(&source, b"replacement").unwrap();
    assert_eq!(prepared.manifest().package.name, "fixture");
    assert_eq!(prepared.archive_bytes(), Some(bytes.as_slice()));
    validate_install_provenance(prepared.archive_bytes(), Some(&provenance)).unwrap();
}

#[test]
fn batch_archive_snapshot_survives_source_path_replacement() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("fixture.capsule");
    std::fs::write(&source, b"original-bytes").unwrap();
    let member = CapsuleInstallBatchMember {
        id: "fixture".to_owned(),
        version: "1.0.0".to_owned(),
        source_digest: format!("blake3:{}", blake3::hash(b"original-bytes").to_hex()),
        archive_digest: format!("blake3:{}", "a".repeat(64)),
        source_bytes: 14,
        expected_generation: None,
    };

    let snapshot = super::super::install_batch_archive::snapshot_batch_archive(&source, &member)
        .expect("immutable snapshot");
    std::fs::write(&source, b"replaced-bytes").unwrap();

    assert_eq!(snapshot, b"original-bytes");
    assert_eq!(std::fs::read(source).unwrap(), b"replaced-bytes");
}

#[tokio::test]
async fn install_secret_is_staged_in_system_secret_namespace() {
    let root = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(root.path());
    let kernel = crate::test_kernel_with_home(home.clone()).await;
    let principal = PrincipalId::new("install-shared-secret").unwrap();
    kernel
        .principal_directory
        .register(
            principal.clone(),
            astrid_core::identity::PrincipalUid::from_bytes([9; 32]),
        )
        .unwrap();
    astrid_core::profile::PrincipalProfile::default()
        .save_to_path(&astrid_core::profile::PrincipalProfile::path_for(
            &home, &principal,
        ))
        .unwrap();
    let source = root.path().join("fixture");
    std::fs::create_dir_all(&source).unwrap();
    std::fs::write(
        source.join("Capsule.toml"),
        r#"
            [package]
            name = "fixture"
            version = "1.0.0"
            [env.PLAIN]
            type = "text"
            [env.SECRET]
            type = "secret"
        "#,
    )
    .unwrap();
    let values = vec![
        CapsuleInstallEnv {
            key: "PLAIN".into(),
            value: "site-text".into(),
            kind: EnvValueKind::Text,
        },
        CapsuleInstallEnv {
            key: "SECRET".into(),
            value: "site-secret".into(),
            kind: EnvValueKind::Secret,
        },
    ];
    let uid = kernel.principal_directory.uid_for(&principal).unwrap();
    stage_fixture_env(&kernel, &principal, uid, &source, &values, None)
        .await
        .unwrap()
        .unwrap();

    let shared_secret = kernel
        .kv
        .get(
            &astrid_storage::env::system_secret_namespace("fixture"),
            &format!("{}SECRET", astrid_storage::env::SECRET_KEY_PREFIX),
        )
        .await
        .unwrap();
    assert_eq!(shared_secret.as_deref(), Some(b"site-secret".as_slice()));
    let installer_secret = kernel
        .kv
        .get(
            &astrid_storage::env::principal_secret_namespace(uid, "fixture"),
            &format!("{}SECRET", astrid_storage::env::SECRET_KEY_PREFIX),
        )
        .await
        .unwrap();
    assert!(
        installer_secret.is_none(),
        "install secrets must not land in the installer principal secret namespace"
    );
    let installer_text = kernel
        .kv
        .get(
            &astrid_storage::env::principal_capsule_namespace(uid, "fixture"),
            &astrid_storage::env::env_key("PLAIN"),
        )
        .await
        .unwrap();
    assert_eq!(installer_text.as_deref(), Some(b"site-text".as_slice()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropping_install_observer_keeps_environment_rollback_and_shutdown_permit() {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    let home = tempfile::tempdir().unwrap();
    let kernel =
        crate::test_kernel_with_home(astrid_core::dirs::AstridHome::from_path(home.path())).await;
    let principal = PrincipalId::default();
    let uid = kernel.principal_directory.uid_for(&principal).unwrap();
    let source = install_env_fixture(home.path());
    let value = CapsuleInstallEnv {
        key: "PLAIN".into(),
        value: "staged".into(),
        kind: EnvValueKind::Text,
    };
    let namespace = env_namespace(uid, "fixture", EnvValueKind::Text, EnvStorageScope::Agent);
    let key = env_storage_key(&value);
    kernel
        .kv
        .set(&namespace, &key, b"previous".to_vec())
        .await
        .unwrap();

    let (worker_entered, entered) = tokio::sync::oneshot::channel();
    let worker_entered = Mutex::new(Some(worker_entered));
    let (deny_worker, denial) = std::sync::mpsc::channel();
    let denial = Mutex::new(denial);
    let calls = AtomicUsize::new(0);
    let admission = InstallAdmission::new(move |owner| {
        assert_eq!(owner, uid);
        // Initial binding, source read, env snapshots, intent and env write succeed.
        // The native install worker then waits before declining its permit.
        if calls.fetch_add(1, Ordering::SeqCst) == 5 {
            worker_entered
                .lock()
                .unwrap()
                .take()
                .unwrap()
                .send(())
                .unwrap();
            denial
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(10))
                .unwrap();
            return None;
        }
        Some(astrid_capsule_install::InstallPermit::Policy)
    });
    let gated_principal = principal.clone();
    let observer = tokio::spawn({
        let kernel = Arc::clone(&kernel);
        async move {
            handle_install_capsule(
                &kernel,
                InstallCapsuleRequest {
                    caller: &principal,
                    requested_target: None,
                    captured_target_uid: uid,
                    admission: Some(admission),
                    source: &source,
                    workspace: false,
                    provenance: None,
                    authority: CapsuleInstallAuthority::Automatic,
                    env: &[value],
                    expected_generation: None,
                    batch_member: None,
                },
            )
            .await
        }
    });
    tokio::time::timeout(Duration::from_secs(10), entered)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        kernel.kv.get(&namespace, &key).await.unwrap().as_deref(),
        Some(b"staged".as_slice())
    );
    observer.abort();
    assert!(observer.await.unwrap_err().is_cancelled());
    assert!(
        kernel
            .principal_install_gate
            .try_enter(&gated_principal)
            .is_none()
    );

    let mut drain = std::pin::pin!(kernel.runtime_work.close());
    assert!(
        std::future::poll_fn(|cx| { std::task::Poll::Ready(drain.as_mut().poll(cx).is_pending()) })
            .await
    );
    assert!(kernel.env_install_fence.try_write().is_err());
    deny_worker.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(10), drain)
        .await
        .unwrap();
    assert_install_rollback_and_release(&kernel, &namespace, &key, &gated_principal).await;
}

async fn assert_install_rollback_and_release(
    kernel: &crate::Kernel,
    namespace: &str,
    key: &str,
    principal: &PrincipalId,
) {
    assert_eq!(
        kernel.kv.get(namespace, key).await.unwrap().as_deref(),
        Some(b"previous".as_slice())
    );
    assert!(kernel.env_install_fence.try_write().is_ok());
    assert!(kernel.principal_install_gate.try_enter(principal).is_some());
}

fn install_env_fixture(root: &std::path::Path) -> String {
    let source = root.join("source");
    std::fs::create_dir(&source).unwrap();
    std::fs::write(
        source.join("Capsule.toml"),
        "[package]\nname = 'fixture'\nversion = '1.0.0'\n[env.PLAIN]\ntype = 'text'\n",
    )
    .unwrap();
    source.to_str().unwrap().to_owned()
}

#[tokio::test]
async fn authorized_directory_install_uses_the_captured_tree() {
    let home = tempfile::tempdir().unwrap();
    let kernel =
        crate::test_kernel_with_home(astrid_core::dirs::AstridHome::from_path(home.path())).await;
    let principal = PrincipalId::default();
    let uid = kernel.principal_directory.uid_for(&principal).unwrap();

    let workspace = tempfile::tempdir().unwrap();
    let path = workspace.path().join("source");
    std::fs::create_dir(&path).unwrap();
    std::fs::write(
        path.join("Capsule.toml"),
        "[package]\nname = 'captured'\nversion = '1.0.0'\n[[component]]\nid = 'main'\nfile = 'captured.wasm'\n",
    )
    .unwrap();
    std::fs::write(
        path.join("captured.wasm"),
        wat::parse_str("(component)").unwrap(),
    )
    .unwrap();
    let gate = InstallAdmission::new(move |owner| {
        (owner == uid).then_some(astrid_capsule_install::InstallPermit::Policy)
    });
    let install_guard = admit_install(&kernel, &principal).await.unwrap();
    let source = path.to_str().unwrap();
    let InstallSource::Directory(snapshot) =
        prepare_install_source(source, kernel.astrid_home.root(), uid, Some(&gate), None)
            .await
            .unwrap()
    else {
        panic!("expected directory snapshot");
    };
    assert_eq!(snapshot.manifest().package.name, "captured");
    std::fs::write(path.join("Capsule.toml"), b"invalid replacement manifest").unwrap();
    std::fs::write(path.join("captured.wasm"), b"invalid replacement component").unwrap();
    let mut options = daemon_install_options(&kernel, uid, source, None, None, None);
    options.hosted_admission = Some(gate);
    let installed = run_authorized_directory_install(
        &kernel,
        &principal,
        *snapshot,
        kernel.astrid_home.clone(),
        options,
        CapsuleInstallAuthority::ExplicitApproval,
        install_guard,
    )
    .await
    .unwrap();
    assert_eq!(installed.capsule_id.as_str(), "captured");
}

pub(super) async fn install_without_activation(
    kernel: &Arc<crate::Kernel>,
    caller: &astrid_core::PrincipalId,
    work: &std::path::Path,
    name: &str,
) -> astrid_capsule_install::InstallOutput {
    let source = work.join(name);
    std::fs::create_dir_all(&source).expect("capsule source");
    let manifest = format!(
        "[package]\nname = {name:?}\nversion = \"1.2.3\"\n\n[[component]]\nid = \"main\"\nfile = \"component.wasm\"\n"
    );
    std::fs::write(source.join("Capsule.toml"), manifest).expect("manifest");
    let wasm = wat::parse_str("(component)").expect("component wasm");
    std::fs::write(source.join("component.wasm"), &wasm).expect("wasm");
    let bytes =
        astrid_capsule_install::canonical_capsule_archive(&source).expect("canonical archive");
    let archive = work.join(format!("{name}.capsule"));
    std::fs::write(&archive, bytes).expect("write archive");
    astrid_build::artifact::sign_archive(&archive, kernel.runtime_key.as_ref()).expect("sign");

    let uid = kernel
        .principal_directory
        .uid_for(caller)
        .expect("caller UID");
    let source_name = archive.display().to_string();
    let install_guard = super::admit_install(kernel, caller)
        .await
        .expect("admit install");
    let options = super::daemon_install_options(kernel, uid, &source_name, None, None, None);
    let prepared = install_batch_archive::prepare_archive(&archive, None).expect("prepare archive");
    install_batch_archive::run_authorized_archive_install(
        kernel,
        caller,
        prepared,
        kernel.astrid_home.clone(),
        options,
        astrid_core::kernel_api::CapsuleInstallAuthority::Automatic,
        install_guard,
    )
    .await
    .expect("install")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn approved_identity_survives_a_rewritten_installed_manifest() {
    let directory = tempfile::tempdir().expect("home");
    let kernel =
        crate::test_kernel_with_home(astrid_core::dirs::AstridHome::from_path(directory.path()))
            .await;
    super::super::admin::seed_operator(&kernel).await;
    super::super::install_env_activation_tests::write_runtime_signing_key(&kernel);

    let work = directory.path().join("src");
    std::fs::create_dir_all(&work).expect("source work");
    let caller = astrid_core::PrincipalId::default();
    let uid = kernel.principal_directory.uid_for(&caller).unwrap();
    let output = install_without_activation(&kernel, &caller, &work, "approved-install").await;
    let unrelated = install_without_activation(&kernel, &caller, &work, "inactive-sibling").await;

    let approved_id = output.capsule_id.as_str().to_owned();
    let approved_hash = output.manifest_hash;
    let manifest_path = output.target_dir.join("Capsule.toml");
    let installed_bytes = std::fs::read(&manifest_path).expect("installed manifest");
    assert_eq!(
        astrid_crypto::ContentHash::hash(&installed_bytes),
        approved_hash,
        "the install result must hash the manifest bytes it wrote"
    );
    let rewritten = "[package]\nname = \"rewritten-install\"\nversion = \"9.9.9\"\n\n[[component]]\nid = \"main\"\nfile = \"component.wasm\"\n";
    std::fs::write(&manifest_path, rewritten).expect("rewrite installed manifest");
    assert_ne!(
        approved_hash,
        astrid_crypto::ContentHash::hash(rewritten.as_bytes())
    );

    crate::capsule_audit::record_capsule_installed(&kernel, &caller, &output).await;
    let entries = kernel
        .audit_log
        .get_principal_entries(&kernel.session_id, Some(&caller))
        .await
        .expect("entries");
    let installed: Vec<_> = entries
        .iter()
        .filter_map(|entry| match &entry.action {
            astrid_audit::AuditAction::CapsuleInstalled {
                capsule_id,
                manifest_hash,
                ..
            } => Some((capsule_id.clone(), *manifest_hash)),
            _ => None,
        })
        .collect();
    assert_eq!(
        installed,
        vec![(approved_id.clone(), Some(approved_hash))],
        "the audit entry must keep the identity the installer accepted"
    );

    super::activate_installed_capsule(&kernel, &caller, uid, &output, None, None)
        .await
        .expect("activation must target the approved id after the projection manifest is replaced");
    assert_live_activation_kept_approved_manifest(
        &kernel,
        &caller,
        &approved_id,
        approved_hash,
        &output.capsule_id,
    )
    .await;

    assert!(
        kernel
            .capsules
            .read()
            .await
            .get_for(&caller, &unrelated.capsule_id)
            .is_none(),
        "this install must not activate a different package in the same principal view"
    );
    assert_activation_rejects_stale_install(&kernel, &caller, uid, &output).await;
}

async fn assert_activation_rejects_stale_install(
    kernel: &Arc<crate::Kernel>,
    caller: &astrid_core::PrincipalId,
    uid: astrid_core::PrincipalUid,
    output: &astrid_capsule_install::InstallOutput,
) {
    let denied = astrid_capsule_install::InstallAdmission::new(|_| None);
    let error = super::activate_installed_capsule(kernel, caller, uid, output, Some(&denied), None)
        .await
        .expect_err("a committed install must still admit its activation");
    assert!(
        error.contains("hosted install authority is no longer live"),
        "{error}"
    );

    let store = kernel.principal_store.as_ref().unwrap();
    let registry = store.capsules();
    let owner = astrid_storage::StateOwner::Principal(uid);
    let id = output.capsule_id.as_str();
    let snapshot = registry.get_snapshot(&owner, id).unwrap().unwrap();
    assert_eq!(output.publication, Some(snapshot.publication_identity()));
    registry.remove(&owner, id).unwrap();
    let replaced = registry
        .install_publication(
            &owner,
            id,
            snapshot.package(),
            astrid_storage::CapsuleInstallExpectation::Absent,
        )
        .unwrap();
    assert_ne!(output.publication, Some(replaced));
    let error = super::activate_installed_capsule(kernel, caller, uid, output, None, None)
        .await
        .expect_err("even an identical reinstall must not inherit this activation request");
    assert!(
        error.contains("publication changed before activation"),
        "{error}"
    );
}

async fn assert_live_activation_kept_approved_manifest(
    kernel: &crate::Kernel,
    caller: &astrid_core::PrincipalId,
    approved_id: &str,
    approved_hash: astrid_crypto::ContentHash,
    capsule_id: &astrid_capsule_types::CapsuleId,
) {
    let registry = kernel.capsules.read().await;
    let live = registry
        .get_for(caller, capsule_id)
        .expect("the live view must be the capsule the installer accepted");
    assert_eq!(live.manifest().package.name, "approved-install");
    assert_eq!(
        live.manifest().package.version,
        "1.2.3",
        "live activation must keep the manifest the installer accepted"
    );
    let rewritten_id =
        astrid_capsule_types::CapsuleId::new("rewritten-install".to_owned()).expect("rewritten id");
    assert!(
        registry.get_for(caller, &rewritten_id).is_none(),
        "the replaced projection manifest must not become a live capsule"
    );
    drop(registry);
    let loaded_entries = kernel
        .audit_log
        .get_principal_entries(&kernel.session_id, Some(caller))
        .await
        .expect("loaded entries");
    let loaded: Vec<_> = loaded_entries
        .iter()
        .filter_map(|entry| match &entry.action {
            astrid_audit::AuditAction::CapsuleLoaded {
                capsule_id,
                manifest_hash,
                ..
            } if capsule_id == approved_id => Some(*manifest_hash),
            _ => None,
        })
        .collect();
    assert!(
        !loaded.is_empty() && loaded.iter().all(|hash| *hash == Some(approved_hash)),
        "live activation must publish the manifest hash the installer accepted, not the replaced projection"
    );
}
