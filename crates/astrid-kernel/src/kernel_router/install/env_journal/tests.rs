use super::*;
use astrid_core::{PrincipalId, dirs::AstridHome};
use astrid_storage::{
    IdentityStore, KvIdentityStore, KvStore, RuntimePrincipalStore, ScopedKvStore, StateOwner,
};
use std::sync::Arc;

async fn open(home: &AstridHome) -> RuntimePrincipalStore {
    let unlimited = Arc::new(|_: &StateOwner| Ok(None));
    astrid_storage::open_runtime_principal_store(home, unlimited)
        .await
        .unwrap()
}

async fn stage(
    journal: &Journal,
    kv: &dyn KvStore,
    scope: EnvStorageScope,
    field: &str,
    staged: &[u8],
) -> KvEntryKey {
    let key = KvEntryKey::new(
        journal.env_namespace(scope),
        format!("{}{field}", prefix(scope)),
    )
    .unwrap();
    let snapshot = EnvSnapshot {
        scope,
        key: key.clone(),
        previous: kv.get(key.namespace(), key.key()).await.unwrap(),
        staged: Some(staged.to_vec()),
    };
    let mut conditions = vec![KvBatchCondition::ValueEquals {
        key: key.clone(),
        expected: snapshot.previous.clone(),
    }];
    let mut mutations = vec![KvBatchMutation::Set {
        key: key.clone(),
        value: staged.to_vec(),
    }];
    journal
        .record_scope(scope, &[snapshot], &mut conditions, &mut mutations)
        .unwrap();
    let batch = KvMutationBatch::new(conditions, mutations).unwrap();
    assert!(kv.apply_batch(&batch).await.unwrap().applied);
    key
}

#[tokio::test]
async fn recovery_reopens_both_owners_and_preserves_a_divergent_edit() {
    let scratch = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(scratch.path());
    home.ensure().unwrap();
    let store = open(&home).await;
    let kv = store.kv();
    let alias = PrincipalId::default();
    KvIdentityStore::with_principal_directory(
        ScopedKvStore::new(Arc::clone(&kv), "system:identity").unwrap(),
        store.principal_directory(),
    )
    .create_principal(alias.clone(), [41; 32])
    .await
    .unwrap();
    let owner = store.principal_directory().uid_for(&alias).unwrap();
    let journal = Journal::begin(
        kv.as_ref(),
        owner,
        "install-fixture",
        true,
        true,
        None,
        false,
    )
    .await
    .unwrap();
    let agent = stage(
        &journal,
        kv.as_ref(),
        EnvStorageScope::Agent,
        "URL",
        b"staged text",
    )
    .await;
    let secret = stage(
        &journal,
        kv.as_ref(),
        EnvStorageScope::Shared,
        "TOKEN",
        b"staged secret",
    )
    .await;
    kv.set(secret.namespace(), secret.key(), b"newer secret".to_vec())
        .await
        .unwrap();
    drop(kv);
    drop(store);

    let store = open(&home).await;
    assert_eq!(store.principal_directory().uid_for(&alias).unwrap(), owner);
    let kv = store.kv();
    assert_eq!(
        kv.get(agent.namespace(), agent.key())
            .await
            .unwrap()
            .as_deref(),
        Some(b"staged text".as_slice())
    );
    recover(kv.as_ref(), Some(&store)).await.unwrap();
    recover(kv.as_ref(), Some(&store)).await.unwrap();
    assert_eq!(kv.get(agent.namespace(), agent.key()).await.unwrap(), None);
    assert_eq!(
        kv.get(secret.namespace(), secret.key())
            .await
            .unwrap()
            .as_deref(),
        Some(b"newer secret".as_slice())
    );
    assert_eq!(kv.get(INDEX, ACTIVE).await.unwrap(), None);
    for scope in [EnvStorageScope::Agent, EnvStorageScope::Shared] {
        let undo = journal.undo_key(scope).unwrap();
        assert_eq!(kv.get(undo.namespace(), undo.key()).await.unwrap(), None);
    }
}
#[tokio::test]
async fn prepared_recovery_requires_the_exact_publication_across_reopen() {
    let scratch = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(scratch.path());
    home.ensure().unwrap();
    let store = open(&home).await;
    let kv = store.kv();
    let alias = PrincipalId::default();
    KvIdentityStore::with_principal_directory(
        ScopedKvStore::new(Arc::clone(&kv), "system:identity").unwrap(),
        store.principal_directory(),
    )
    .create_principal(alias.clone(), [45; 32])
    .await
    .unwrap();
    let owner = store.principal_directory().uid_for(&alias).unwrap();
    let id = "install-fixture";
    let mut journal = Journal::begin(kv.as_ref(), owner, id, true, false, None, false)
        .await
        .unwrap();
    let key = stage(
        &journal,
        kv.as_ref(),
        EnvStorageScope::Agent,
        "URL",
        b"staged",
    )
    .await;

    let registry = store.capsules();
    let package = astrid_storage::CapsulePackage::new(vec![1], vec![2], vec![3]);
    let publication = registry
        .install_publication(
            &StateOwner::Principal(owner),
            id,
            &package,
            astrid_storage::CapsuleInstallExpectation::Absent,
        )
        .unwrap();
    assert!(
        journal
            .prepare_activation(kv.as_ref(), owner, "other-capsule", publication)
            .await
            .is_err()
    );
    journal
        .prepare_activation(kv.as_ref(), owner, id, publication)
        .await
        .unwrap();
    journal.authorize_release(kv.as_ref()).await.unwrap();
    drop(registry);
    drop(kv);
    drop(store);

    let store = open(&home).await;
    let kv = store.kv();
    assert!(recover(kv.as_ref(), None).await.is_err());
    assert!(kv.get(INDEX, ACTIVE).await.unwrap().is_some());
    recover(kv.as_ref(), Some(&store)).await.unwrap();
    assert_eq!(
        kv.get(key.namespace(), key.key()).await.unwrap().as_deref(),
        Some(b"staged".as_slice()),
    );
    assert_eq!(kv.get(INDEX, ACTIVE).await.unwrap(), None);

    let registry = store.capsules();
    let mut retry = Journal::begin(kv.as_ref(), owner, id, true, false, None, false)
        .await
        .unwrap();
    retry
        .prepare_activation(kv.as_ref(), owner, id, publication)
        .await
        .unwrap();
    retry.authorize_release(kv.as_ref()).await.unwrap();
    assert!(
        registry
            .remove_checked(
                &StateOwner::Principal(owner),
                id,
                astrid_storage::CapsuleInstallExpectation::Publication(publication),
            )
            .unwrap()
    );
    let replacement = registry
        .install_publication(
            &StateOwner::Principal(owner),
            id,
            &package,
            astrid_storage::CapsuleInstallExpectation::Absent,
        )
        .unwrap();
    assert_ne!(replacement, publication);
    assert!(matches!(recover(kv.as_ref(), Some(&store)).await,
        Err(error) if error.to_string().contains("publication changed")));
    assert!(kv.get(INDEX, ACTIVE).await.unwrap().is_some());
}

#[tokio::test]
async fn failed_activation_settles_compensation_before_restoring_values() {
    let kv = astrid_storage::MemoryKvStore::new();
    let owner = PrincipalUid::from_bytes([43; 32]);
    let mut journal = Journal::begin(&kv, owner, "install-fixture", true, false, None, false)
        .await
        .unwrap();
    let key = stage(&journal, &kv, EnvStorageScope::Agent, "URL", b"staged").await;
    journal
        .write_decision(&kv, Some(std::array::from_fn(|_| "a".repeat(64))), false)
        .await
        .unwrap();
    journal.rollback(&kv, None).await.unwrap();
    assert_eq!(kv.get(key.namespace(), key.key()).await.unwrap(), None);
    assert_eq!(kv.get(INDEX, ACTIVE).await.unwrap(), None);
}
#[tokio::test]
async fn stale_handle_cannot_restore_after_the_prepared_decision_reaches_storage() {
    let kv = astrid_storage::MemoryKvStore::new();
    let owner = PrincipalUid::from_bytes([47; 32]);
    let journal = Journal::begin(&kv, owner, "install-fixture", true, false, None, false)
        .await
        .unwrap();
    let key = stage(&journal, &kv, EnvStorageScope::Agent, "URL", b"staged").await;

    let mut durable = Journal {
        intent: decode(&journal.encoded).unwrap(),
        encoded: journal.encoded.clone(),
        uncertain: None,
    };
    durable
        .write_decision(&kv, Some(std::array::from_fn(|_| "a".repeat(64))), false)
        .await
        .unwrap();
    assert!(journal.rollback(&kv, None).await.is_err());
    assert_eq!(
        kv.get(key.namespace(), key.key()).await.unwrap().as_deref(),
        Some(b"staged".as_slice()),
    );
    assert_eq!(kv.get(INDEX, ACTIVE).await.unwrap(), Some(durable.encoded));
}
#[tokio::test]
async fn abandoned_activation_resets_its_ambiguously_persisted_receipt() {
    let kv = astrid_storage::MemoryKvStore::new();
    let owner = PrincipalUid::from_bytes([49; 32]);
    let mut journal = Journal::begin(&kv, owner, "install-fixture", true, false, None, false)
        .await
        .unwrap();
    let key = stage(&journal, &kv, EnvStorageScope::Agent, "URL", b"staged").await;

    // Simulate a CAS that reached storage but whose outcome and first
    // read-back were lost to the activation task.
    let mut durable: Intent = decode(&journal.encoded).unwrap();
    durable.activation_receipt = Some(std::array::from_fn(|_| "a".repeat(64)));
    let encoded = encode(&durable).unwrap();
    assert!(
        kv.compare_and_swap(INDEX, ACTIVE, Some(&journal.encoded), encoded.clone())
            .await
            .unwrap()
    );
    journal.uncertain = Some(encoded);
    journal.rollback(&kv, None).await.unwrap();
    recover(&kv, None).await.unwrap();
    assert_eq!(kv.get(key.namespace(), key.key()).await.unwrap(), None);
    assert_eq!(kv.get(INDEX, ACTIVE).await.unwrap(), None);
}
const PREPARE_ONLY_HOME: &str = "ASTRID_TEST_PREPARE_ONLY_INSTALL_HOME";
const PREPARE_ONLY_WITHDRAW: &str = "ASTRID_TEST_WITHDRAW_INSTALL_RELEASE";
const PREPARED_EXIT: i32 = 77;

#[tokio::test]
#[ignore = "subprocess fixture for restart after prepare-only install"]
async fn exit_after_preparing_install_environment() {
    let home = AstridHome::from_path(std::env::var_os(PREPARE_ONLY_HOME).unwrap());
    home.ensure().unwrap();
    let store = open(&home).await;
    let kv = store.kv();
    let alias = PrincipalId::default();
    KvIdentityStore::with_principal_directory(
        ScopedKvStore::new(Arc::clone(&kv), "system:identity").unwrap(),
        store.principal_directory(),
    )
    .create_principal(alias.clone(), [51; 32])
    .await
    .unwrap();
    let owner = store.principal_directory().uid_for(&alias).unwrap();
    let capsule = "install-fixture";
    let mut journal = Journal::begin(kv.as_ref(), owner, capsule, true, false, None, false)
        .await
        .unwrap();
    stage(
        &journal,
        kv.as_ref(),
        EnvStorageScope::Agent,
        "URL",
        b"staged",
    )
    .await;
    let publication = store
        .capsules()
        .install_publication(
            &StateOwner::Principal(owner),
            capsule,
            &astrid_storage::CapsulePackage::new(vec![1], vec![2], vec![3]),
            astrid_storage::CapsuleInstallExpectation::Absent,
        )
        .unwrap();
    journal
        .prepare_activation(kv.as_ref(), owner, capsule, publication)
        .await
        .unwrap();
    if std::env::var_os(PREPARE_ONLY_WITHDRAW).as_deref() == Some(std::ffi::OsStr::new("1")) {
        journal.authorize_release(kv.as_ref()).await.unwrap();
        journal.withdraw_release(kv.as_ref()).await.unwrap();
    }
    std::process::exit(PREPARED_EXIT);
}

#[tokio::test]
async fn abrupt_exit_after_prepare_compensates_before_startup() {
    assert_interrupted_release_is_compensated(false).await;
}

#[tokio::test]
async fn abrupt_exit_after_withdrawing_release_compensates_before_startup() {
    assert_interrupted_release_is_compensated(true).await;
}

async fn assert_interrupted_release_is_compensated(withdraw: bool) {
    let scratch = tempfile::tempdir().unwrap();
    let (_, module) = module_path!().split_once("::").unwrap();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            &format!("{module}::exit_after_preparing_install_environment"),
        ])
        .env(PREPARE_ONLY_HOME, scratch.path())
        .env(PREPARE_ONLY_WITHDRAW, if withdraw { "1" } else { "0" })
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(PREPARED_EXIT), "{output:?}");

    let home = AstridHome::from_path(scratch.path());
    let store = open(&home).await;
    let kv = store.kv();
    let owner = store
        .principal_directory()
        .uid_for(&PrincipalId::default())
        .unwrap();
    let namespace = astrid_storage::env::principal_capsule_namespace(owner, "install-fixture");
    let key = format!("{}URL", prefix(EnvStorageScope::Agent));
    assert_eq!(
        kv.get(&namespace, &key).await.unwrap().as_deref(),
        Some(b"staged".as_slice())
    );
    recover(kv.as_ref(), Some(&store)).await.unwrap();
    assert_eq!(kv.get(&namespace, &key).await.unwrap(), None);
    assert_eq!(kv.get(INDEX, ACTIVE).await.unwrap(), None);
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_release_decision_keeps_the_candidate_out_of_the_live_registry() {
    use super::super::{activate_installed_capsule, tests::install_without_activation};
    let scratch = tempfile::tempdir().unwrap();
    let kernel = crate::test_kernel_with_home(AstridHome::from_path(scratch.path())).await;
    crate::kernel_router::admin::seed_operator(&kernel).await;
    crate::kernel_router::install_env_activation_tests::write_runtime_signing_key(&kernel);
    let source = scratch.path().join("src");
    std::fs::create_dir_all(&source).unwrap();
    let principal = PrincipalId::default();
    let uid = kernel.principal_directory.uid_for(&principal).unwrap();
    let output = install_without_activation(&kernel, &principal, &source, "refused-release").await;
    let id = output.capsule_id.as_str();
    let mut journal = Journal::begin(kernel.kv.as_ref(), uid, id, true, false, None, false)
        .await
        .unwrap();
    journal
        .prepare_activation(kernel.kv.as_ref(), uid, id, output.publication.unwrap())
        .await
        .unwrap();
    assert!(kernel.kv.delete(INDEX, ACTIVE).await.unwrap());
    let journal = tokio::sync::Mutex::new(journal);
    let error = activate_installed_capsule(&kernel, &principal, uid, &output, None, Some(&journal))
        .await
        .unwrap_err();
    assert!(
        error.contains("intent changed before activation decision"),
        "{error}"
    );
    assert!(
        kernel
            .capsules
            .read()
            .await
            .get_for(&principal, &output.capsule_id)
            .is_none()
    );
}
#[tokio::test]
async fn release_withdrawal_retries_from_a_still_authorized_intent() {
    let kv = astrid_storage::MemoryKvStore::new();
    let owner = PrincipalUid::from_bytes([57; 32]);
    let mut journal = Journal::begin(&kv, owner, "install-fixture", true, false, None, false)
        .await
        .unwrap();
    assert!(journal.withdraw_release(&kv).await.is_ok());
    journal
        .write_decision(&kv, Some(std::array::from_fn(|_| "a".repeat(64))), true)
        .await
        .unwrap();
    let authorized = journal.encoded.clone();
    kv.set(INDEX, ACTIVE, b"conflicting stored decision".to_vec())
        .await
        .unwrap();
    assert!(journal.withdraw_release(&kv).await.is_err());
    kv.set(INDEX, ACTIVE, authorized).await.unwrap();
    journal.withdraw_release(&kv).await.unwrap();
    journal.withdraw_release(&kv).await.unwrap();
    let stored: Intent = decode(&kv.get(INDEX, ACTIVE).await.unwrap().unwrap()).unwrap();
    assert_eq!(stored.release_authorized, Some(false));
    assert!(stored.activation_receipt.is_some());
}

const TRACKED_PUBLICATION_HOME: &str = "ASTRID_TEST_TRACKED_PUBLICATION_HOME";
const TRACKED_PUBLICATION_ENV: &str = "ASTRID_TEST_TRACKED_PUBLICATION_ENV";
const PUBLISHED_EXIT: i32 = 78;

#[tokio::test]
#[ignore = "subprocess fixture for package publication before preparation"]
async fn exit_after_publishing_the_tracked_package() {
    let home = AstridHome::from_path(std::env::var_os(TRACKED_PUBLICATION_HOME).unwrap());
    let store = open(&home).await;
    let kv = store.kv();
    let owner = store
        .principal_directory()
        .uid_for(&PrincipalId::default())
        .unwrap();
    let capsule = "tracked-install";
    let has_env =
        std::env::var_os(TRACKED_PUBLICATION_ENV).as_deref() == Some(std::ffi::OsStr::new("1"));
    let journal = Journal::begin(kv.as_ref(), owner, capsule, has_env, false, None, true)
        .await
        .unwrap();
    if has_env {
        stage(
            &journal,
            kv.as_ref(),
            EnvStorageScope::Agent,
            "URL",
            b"pending",
        )
        .await;
    }

    let registry = store.capsules();
    let owner = StateOwner::Principal(owner);
    let expected = registry.get_snapshot(&owner, capsule).unwrap().map_or(
        astrid_storage::CapsuleInstallExpectation::Absent,
        |snapshot| snapshot.publication_expectation(),
    );
    registry
        .install_publication_for_attempt(
            &owner,
            capsule,
            &astrid_storage::CapsulePackage::new(vec![4], vec![5], vec![6]),
            expected,
            journal.package_attempt().unwrap(),
        )
        .unwrap();
    std::process::exit(PUBLISHED_EXIT);
}

#[tokio::test]
async fn abrupt_exit_before_preparation_removes_a_new_install() {
    assert_tracked_publication_compensated(false).await;
}

#[tokio::test]
async fn abrupt_exit_before_preparation_restores_exact_upgrade_artifacts() {
    assert_tracked_publication_compensated(true).await;
}

async fn assert_tracked_publication_compensated(upgrade: bool) {
    let scratch = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(scratch.path());
    home.ensure().unwrap();
    let store = open(&home).await;
    let kv = store.kv();
    let principal = PrincipalId::default();
    KvIdentityStore::with_principal_directory(
        ScopedKvStore::new(Arc::clone(&kv), "system:identity").unwrap(),
        store.principal_directory(),
    )
    .create_principal(principal.clone(), [73; 32])
    .await
    .unwrap();
    let uid = store.principal_directory().uid_for(&principal).unwrap();
    let owner = StateOwner::Principal(uid);
    let id = "tracked-install";
    let prior = upgrade.then(|| {
        store
            .capsules()
            .install_publication(
                &owner,
                id,
                &astrid_storage::CapsulePackage::new(vec![1], vec![2], vec![3]),
                astrid_storage::CapsuleInstallExpectation::Absent,
            )
            .unwrap()
    });
    drop(kv);
    drop(store);

    let (_, module) = module_path!().split_once("::").unwrap();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            &format!("{module}::exit_after_publishing_the_tracked_package"),
        ])
        .env(TRACKED_PUBLICATION_HOME, scratch.path())
        .env(TRACKED_PUBLICATION_ENV, if upgrade { "1" } else { "0" })
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(PUBLISHED_EXIT), "{output:?}");

    let store = open(&home).await;
    let kv = store.kv();
    let registry = store.capsules();
    let unprepared = registry.get_snapshot(&owner, id).unwrap().unwrap();
    assert_ne!(Some(unprepared.publication_identity()), prior);
    let namespace = astrid_storage::env::principal_capsule_namespace(uid, id);
    let key = format!("{}URL", prefix(EnvStorageScope::Agent));
    assert_eq!(
        kv.get(&namespace, &key).await.unwrap().as_deref(),
        upgrade.then_some(b"pending".as_slice())
    );

    recover(kv.as_ref(), Some(&store)).await.unwrap();
    recover(kv.as_ref(), Some(&store)).await.unwrap();
    assert_eq!(
        registry
            .get_snapshot(&owner, id)
            .unwrap()
            .map(|snapshot| snapshot.publication_identity()),
        prior,
    );
    assert_eq!(kv.get(&namespace, &key).await.unwrap(), None);
    assert_eq!(kv.get(INDEX, ACTIVE).await.unwrap(), None);
}
