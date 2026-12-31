//! Exercise interrupted startup through the actual explicit-home boot owner.

use std::{path::Path, sync::Arc};

use super::*;
use astrid_core::dirs::{AstridHome, WorkspaceLayout};
use astrid_storage::{
    ContentName, KvIdentityStore, KvQuotaResolver, PrincipalDirectory, StateOwner,
};

fn quota() -> Arc<dyn KvQuotaResolver<StateOwner>> {
    Arc::new(|_: &StateOwner| Ok(None))
}

fn private_write(home: &AstridHome, name: &str, bytes: &[u8]) {
    let writer = astrid_core::platform_fs::PrivateFileProjection::open(home.root()).unwrap();
    writer.write(Path::new(name), bytes).unwrap();
    writer.sync().unwrap();
}

async fn fixture() -> (
    tempfile::TempDir,
    AstridHome,
    RuntimePrincipalStore,
    std::fs::File,
    Vec<u8>,
) {
    // These tests never consult or mutate an ambient application home/run dir.
    assert!(
        std::env::var_os("ASTRID_RUN_DIR").is_none(),
        "owned boot fixture needs its own run dir"
    );
    let directory = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(directory.path().join("home"));
    let principals = PrincipalDirectory::default();
    let (boot, origin) = NativeBootAdmission::acquire(&home)
        .unwrap()
        .open(quota(), principals.clone())
        .await
        .unwrap();
    let (store, singleton, ()) = boot.bind(|_| Ok::<_, io::Error>(())).unwrap();
    assert_eq!(origin, legacy_migration_barrier::LayoutOrigin::Fresh);
    let key = crate::load_or_generate_runtime_key(&home.keys_dir()).unwrap();
    let audit = Arc::new(astrid_audit::AuditLog::in_memory(key));
    let identities = KvIdentityStore::with_principal_directory(
        store.system_control_kv("identity").unwrap(),
        principals.clone(),
    );
    let workspace = directory.path().join("workspace");
    astrid_core::platform_fs::create_private_directory(&workspace).unwrap();
    // The production barrier writes the canonical complete ledger; the fixture
    // does not manufacture a migration JSON document or bypass validation.
    legacy_migration_barrier::run(
        &home,
        &store,
        &principals,
        &identities,
        &audit,
        origin,
        &workspace,
        &WorkspaceLayout::default(),
    )
    .await
    .unwrap();
    drop(identities);
    drop(audit);
    astrid_core::platform_fs::create_private_directory(&home.log_dir()).unwrap();
    astrid_core::platform_fs::create_private_directory(&home.wit_dir()).unwrap();
    store.publish_runtime_projection(&home).unwrap();
    let ledger = std::fs::read(legacy_migration_barrier::ledger_path(&home)).unwrap();
    (directory, home, store, singleton, ledger)
}

async fn open(
    home: &AstridHome,
) -> io::Result<(
    RuntimePrincipalStore,
    std::fs::File,
    legacy_migration_barrier::LayoutOrigin,
)> {
    let (boot, origin) = NativeBootAdmission::acquire(home)?
        .open(quota(), PrincipalDirectory::default())
        .await?;
    let (store, singleton, ()) = boot.bind(|_| Ok::<_, io::Error>(()))?;
    Ok((store, singleton, origin))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn native_boot_refuses_a_malformed_mount_watermark_before_binding() {
    let (directory, home, store, singleton, _) = fixture().await;
    store
        .system_control_kv("mount-watermark")
        .unwrap()
        .set("sequence-v1", vec![0; 15])
        .await
        .unwrap();
    drop(store);
    drop(singleton);

    let result = crate::Kernel::boot_configured_in_home(
        home.clone(),
        astrid_core::SessionId::new(),
        directory.path().join("workspace"),
        std::collections::HashMap::new(),
        WorkspaceLayout::default(),
        |_| panic!("boot policy ran after the watermark read failed"),
    )
    .await;
    let Err(error) = result else {
        panic!("boot accepted a malformed mount watermark");
    };
    assert!(
        error.to_string().contains("read recovered mount watermark"),
        "{error}"
    );
    let endpoint = astrid_core::local_transport::connect_outcome(&home.socket_path())
        .await
        .unwrap();
    assert!(matches!(
        endpoint,
        astrid_core::local_transport::ConnectOutcome::Absent
    ));

    let (store, singleton, _) = open(&home).await.unwrap();
    let control = store.system_control_kv("mount-watermark").unwrap();
    assert!(control.delete("sequence-v1").await.unwrap());
    drop(control);
    assert!(store.startup_mount_watermark().await.unwrap().1.is_none());
    assert!(store.initialize_mount_watermark(17).await.unwrap());
    let (expected_root, expected_watermark) = store.startup_mount_watermark().await.unwrap();
    let expected_root = expected_root.unwrap();
    let expected_watermark = expected_watermark.unwrap();
    drop(store);
    drop(singleton);

    let (kernel, _) = crate::Kernel::boot_configured_in_home(
        home,
        astrid_core::SessionId::new(),
        directory.path().join("workspace"),
        std::collections::HashMap::new(),
        WorkspaceLayout::default(),
        |_| Ok(Default::default()),
    )
    .await
    .unwrap();
    let installed = kernel.mount_startup_watermark.as_ref().unwrap();
    assert_eq!(installed.root, expected_root);
    assert_eq!(installed.watermark, expected_watermark);
    assert!(kernel.storage_mounts.is_empty());
    let listener = kernel
        .claim_native_uplink_listener()
        .expect("successful repaired boot must supply its listener");
    assert!(kernel.claim_native_uplink_listener().is_none());
    drop(listener);
    kernel.shutdown(None).await;
}

#[tokio::test]
async fn native_boot_refuses_an_uninspectable_projection_root() {
    let (directory, home, store, singleton, _ledger) = fixture().await;
    let projection_root = home.run_dir().join("process-storage");
    astrid_core::platform_fs::atomic_write_private_file(&projection_root, b"preserve").unwrap();
    drop(store);
    drop(singleton);

    let result = crate::Kernel::boot_configured_in_home(
        home.clone(),
        astrid_core::SessionId::new(),
        directory.path().join("workspace"),
        std::collections::HashMap::new(),
        WorkspaceLayout::default(),
        |_| panic!("boot policy ran after retained-root inspection failed"),
    )
    .await;
    let Err(error) = result else {
        panic!("boot accepted an invalid projection root");
    };
    assert!(
        error
            .to_string()
            .contains("inspect retained projection root")
    );
    assert_eq!(std::fs::read(&projection_root).unwrap(), b"preserve");
    assert!(!home.socket_path().try_exists().unwrap());

    std::fs::remove_file(projection_root).unwrap();
    assert!(
        open(&home).await.is_ok(),
        "boot did not recover after repair"
    );
}

#[tokio::test]
async fn native_boot_refuses_a_redirected_parent_of_an_absent_projection_root() {
    let (directory, home, store, singleton, _ledger) = fixture().await;
    drop(store);
    drop(singleton);

    let run = home.run_dir();
    let original = directory.path().join("original-run");
    let redirected = directory.path().join("redirected-run");
    std::fs::rename(&run, &original).unwrap();
    astrid_core::platform_fs::create_private_directory(&redirected).unwrap();
    std::os::unix::fs::symlink(&redirected, &run).unwrap();
    assert!(!redirected.join("process-storage").exists());

    // Boot can refuse the redirected runtime tree before projection
    // inspection. Exercise the inspection itself so this also checks
    // its handling of NotFound behind a redirected ancestor.
    let error = crate::storage_mount::inspect_previous_launches(&run).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("inspect retained projection root"),
        "{error}"
    );
    assert!(
        open(&home).await.is_err(),
        "boot accepted a redirected run directory"
    );
    assert_eq!(std::fs::read_link(&run).unwrap(), redirected);
    assert!(!redirected.join("process-storage").exists());

    std::fs::remove_file(&run).unwrap();
    std::fs::rename(original, run).unwrap();
    assert!(
        open(&home).await.is_ok(),
        "boot did not recover after repair"
    );
}

#[cfg(any(unix, windows))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_boot_preserves_classified_and_unclassified_projection_roots() {
    let (directory, home, store, singleton, _ledger) = fixture().await;
    let process_storage = home.run_dir().join("process-storage");
    astrid_core::platform_fs::ensure_private_directory(&process_storage).unwrap();
    let id = uuid::Uuid::new_v4();
    let classified = process_storage.join(id.simple().to_string());
    let unclassified = process_storage.join("unknown");
    for root in [&classified, &unclassified] {
        astrid_core::platform_fs::ensure_private_directory(root).unwrap();
    }
    let workspace = classified.join("workspace");
    let owner = classified.join("owner");
    for path in [&workspace, &owner] {
        astrid_core::platform_fs::ensure_private_directory(path).unwrap();
    }
    let record = classified.join("launch-custody.json");
    let payload = serde_json::to_vec(&serde_json::json!({
        "version": 3,
        "projection": id,
        "mountpoints": {
            "workspace": astrid_core::platform_fs::private_directory_identity(&workspace).unwrap(),
            "home": astrid_core::platform_fs::private_directory_identity(&owner).unwrap(),
            "fleet_shared": null,
        },
        "root_identity": astrid_core::platform_fs::private_directory_identity(&classified).unwrap(),
        "parent_pid": std::process::id(),
        "parent_start": "retained-start-instance",
    }))
    .unwrap();
    astrid_core::platform_fs::atomic_write_private_file(&record, &payload).unwrap();
    let mount_uuid = uuid::Uuid::new_v4();
    let provider_receipt = classified.join("provider-workspace.json");
    let receipt = serde_json::to_vec(&serde_json::json!({
        "version": 2,
        "role": "workspace",
        "projection": id,
        "root_identity": astrid_core::platform_fs::private_directory_identity(&classified).unwrap(),
        "mount_id": mount_uuid,
        "pid": std::process::id(),
        "start": "retained-provider-instance",
    }))
    .unwrap();
    astrid_core::platform_fs::atomic_write_private_file(&provider_receipt, &receipt).unwrap();
    let unclassified_marker = unclassified.join("marker");
    astrid_core::platform_fs::atomic_write_private_file(&unclassified_marker, b"preserve").unwrap();
    drop(store);
    drop(singleton);

    let (kernel, _) = crate::Kernel::boot_configured_in_home(
        home,
        astrid_core::SessionId::new(),
        directory.path().join("workspace"),
        std::collections::HashMap::new(),
        WorkspaceLayout::default(),
        |_| Ok(Default::default()),
    )
    .await
    .unwrap();

    assert_eq!(std::fs::read(record).unwrap(), payload);
    assert_eq!(std::fs::read(provider_receipt).unwrap(), receipt);
    assert_eq!(std::fs::read(unclassified_marker).unwrap(), b"preserve");
    assert!(kernel.storage_mounts.is_empty());
    let old_id = astrid_core::storage_provider::StorageMountId::from_uuid(mount_uuid);
    let caller = astrid_core::PrincipalId::default();
    let missing = format!("storage mount lease {old_id} was not found");
    assert_eq!(
        crate::storage_mount::sync_lease(&kernel, &caller, true, old_id)
            .await
            .unwrap_err(),
        missing
    );
    kernel.shutdown(None).await;
}

fn interrupt_retirement(home: &AstridHome, store: RuntimePrincipalStore, singleton: std::fs::File) {
    astrid_core::dirs::interrupt_retirement_before_unlink_once(home.root(), Path::new("log"))
        .unwrap();
    let error = store.pack_and_retire_runtime_projection(home).unwrap_err();
    assert!(
        error.to_string().contains("injected projection retirement"),
        "{error}"
    );
    assert!(!home.layout_version_path().exists());
    assert!(!home.runtime_key_path().exists());
    assert!(legacy_migration_barrier::ledger_path(home).is_file());
    drop(store);
    drop(singleton);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_boot_keeps_the_recovered_principal_fences() {
    use crate::authority_recovery_tests::test_allowance;
    use astrid_core::PrincipalId;
    use astrid_core::profile::device_sessions::DeviceSessionError;
    use astrid_storage::OwnershipStore;

    let (directory, home, store, singleton, _) = fixture().await;
    let retiring = PrincipalId::new("retiring-at-boot").unwrap();
    let ownership = OwnershipStore::new(store.kv(), store.principal_directory()).unwrap();
    drop(
        ownership
            .guard_legacy_alias_deletion(retiring.clone())
            .await
            .unwrap(),
    );
    drop(ownership);
    store.pack_and_retire_runtime_projection(&home).unwrap();
    drop(store);
    drop(singleton);

    let (kernel, _) = crate::Kernel::boot_configured_in_home(
        home,
        astrid_core::SessionId::new(),
        directory.path().join("workspace"),
        std::collections::HashMap::new(),
        WorkspaceLayout::default(),
        |_| Ok(Default::default()),
    )
    .await
    .unwrap();

    assert!(kernel.capabilities.is_principal_retiring(&retiring).await);
    assert!(matches!(
        kernel.allowance_store.add_allowance(test_allowance(&retiring)),
        Err(astrid_approval::ApprovalError::Storage(message))
            if message == format!("principal {retiring} is retiring")
    ));
    assert!(matches!(
        kernel.device_sessions.challenge(retiring),
        Err(DeviceSessionError::PrincipalRetiring)
    ));
    let unrelated = PrincipalId::new("unrelated-at-boot").unwrap();
    assert!(!kernel.capabilities.is_principal_retiring(&unrelated).await);
    kernel
        .allowance_store
        .add_allowance(test_allowance(&unrelated))
        .unwrap();
    assert!(kernel.device_sessions.challenge(unrelated).is_ok());
    kernel.shutdown(None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_boot_refuses_to_publish_authority_from_an_invalid_graph() {
    let (directory, home, store, singleton, _) = fixture().await;
    store
        .kv()
        .set(
            astrid_storage::ownership::OWNERSHIP_NAMESPACE,
            "graph-v1",
            b"{".to_vec(),
        )
        .await
        .unwrap();
    store.pack_and_retire_runtime_projection(&home).unwrap();
    drop(store);
    drop(singleton);

    let result = crate::Kernel::boot_configured_in_home(
        home.clone(),
        astrid_core::SessionId::new(),
        directory.path().join("workspace"),
        std::collections::HashMap::new(),
        WorkspaceLayout::default(),
        |_| Ok(Default::default()),
    )
    .await;
    let Err(error) = result else {
        panic!("boot published authority from an invalid ownership graph");
    };
    assert!(error.to_string().contains("ownership graph"), "{error}");

    let (reopened, _singleton, _) = open(&home).await.unwrap();
    let persisted = reopened
        .kv()
        .get(astrid_storage::ownership::OWNERSHIP_NAMESPACE, "graph-v1")
        .await
        .unwrap();
    assert_eq!(persisted.as_deref(), Some(b"{".as_slice()));
}

#[tokio::test]
async fn interrupted_retirement_resumes_before_home_ensure_through_native_boot() {
    let (_directory, home, store, singleton, ledger) = fixture().await;
    interrupt_retirement(&home, store, singleton);
    assert!(
        home.ensure().is_err(),
        "old early ensure must reject this actual partial retirement"
    );
    let (store, _singleton, origin) = open(&home).await.unwrap();
    assert_eq!(origin, legacy_migration_barrier::LayoutOrigin::ExistingV2);
    legacy_migration_barrier::reject_incomplete_layout_v2(&home).unwrap();
    assert_eq!(
        std::fs::read(legacy_migration_barrier::ledger_path(&home)).unwrap(),
        ledger
    );
    assert!(home.runtime_key_path().is_file());
    store.pack_and_retire_runtime_projection(&home).unwrap();
    assert_eq!(std::fs::read_dir(home.root()).unwrap().count(), 1);
}

#[tokio::test]
async fn interrupted_sentinel_restore_resumes_before_missing_ledger_rejection() {
    let (_directory, home, store, singleton, ledger) = fixture().await;
    store.pack_and_retire_runtime_projection(&home).unwrap();
    drop(store);
    drop(singleton);
    astrid_storage::engine::crash_replay::host_projection::interrupt_restore_after_write_once(
        &home,
        &ContentName::new("etc/layout-version").unwrap(),
    )
    .unwrap();
    let interrupted_home = home.clone();
    let Err(failure) = tokio::spawn(async move { open(&interrupted_home).await }).await else {
        panic!("restore interruption must panic before returning a store");
    };
    assert!(
        failure.is_panic(),
        "real restore must consume the interruption"
    );
    assert_eq!(
        home.layout_version().unwrap().as_deref(),
        Some(astrid_core::dirs::LAYOUT_VERSION)
    );
    assert!(!legacy_migration_barrier::ledger_path(&home).exists());
    assert!(legacy_migration_barrier::reject_incomplete_layout_v2(&home).is_err());
    let (store, _singleton, origin) = open(&home).await.unwrap();
    assert_eq!(origin, legacy_migration_barrier::LayoutOrigin::ExistingV2);
    assert_eq!(
        std::fs::read(legacy_migration_barrier::ledger_path(&home)).unwrap(),
        ledger
    );
    store.pack_and_retire_runtime_projection(&home).unwrap();
}

#[tokio::test]
async fn malformed_present_ledger_is_not_repaired_by_retiring_authority() {
    let (_directory, home, store, singleton, _ledger) = fixture().await;
    interrupt_retirement(&home, store, singleton);
    private_write(
        &home,
        "var/migrations/layout-v2-components.complete",
        b"{broken",
    );
    let volume = std::fs::read(home.storage_volume_path()).unwrap();
    let Err(error) = open(&home).await else {
        panic!("invalid startup state must not open a store");
    };
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    assert!(
        error.to_string().contains("decode migration ledger"),
        "{error}"
    );
    assert_eq!(
        std::fs::read(home.storage_volume_path()).unwrap(),
        volume,
        "preflight rejection must precede even physical container recovery"
    );
    assert_eq!(
        std::fs::read(legacy_migration_barrier::ledger_path(&home)).unwrap(),
        b"{broken"
    );
    assert!(!home.layout_version_path().exists());
}

#[tokio::test]
async fn missing_ledger_without_existing_media_never_initializes_a_volume() {
    let directory = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(directory.path().join("home"));
    home.ensure().unwrap();
    private_write(&home, "etc/layout-version", b"2");
    assert!(open(&home).await.is_err());
    assert!(!home.storage_volume_path().exists());
    assert!(!home.run_dir().exists());
}

#[tokio::test]
async fn active_receipt_cannot_authorize_a_missing_startup_ledger() {
    let (_directory, home, store, singleton, _ledger) = fixture().await;
    let receipt_name = ContentName::new("run/.active-projection-v1.json").unwrap();
    let receipt = store
        .content()
        .read(&StateOwner::System, &receipt_name)
        .unwrap();
    std::fs::remove_file(legacy_migration_barrier::ledger_path(&home)).unwrap();
    drop(store);
    drop(singleton);
    let Err(error) = open(&home).await else {
        panic!("invalid startup state must not open a store");
    };
    assert!(error.to_string().contains("RETIRING"), "{error}");
    assert!(!legacy_migration_barrier::ledger_path(&home).exists());
    let store =
        astrid_storage::principal_state::open_runtime_principal_store_for_pack(&home, quota())
            .await
            .unwrap();
    assert_eq!(
        store
            .content()
            .read(&StateOwner::System, &receipt_name)
            .unwrap(),
        receipt
    );
}

#[tokio::test]
async fn acquired_then_abandoned_stopped_boot_retries_before_first_media_open() {
    let (_directory, home, store, singleton, ledger) = fixture().await;
    let key = std::fs::read(home.runtime_key_path()).unwrap();
    store.pack_and_retire_runtime_projection(&home).unwrap();
    drop(store);
    drop(singleton);
    let volume = std::fs::read(home.storage_volume_path()).unwrap();

    // Acquisition itself creates the singleton namespace. Abandon it before
    // `.open`: neither container recovery nor host restoration has happened.
    let admission = NativeBootAdmission::acquire(&home).unwrap();
    assert!(home.run_dir().join("system.lock").is_file());
    assert!(!home.layout_version_path().exists());
    assert!(!home.runtime_key_path().exists());
    assert_eq!(std::fs::read(home.storage_volume_path()).unwrap(), volume);
    drop(admission);

    let (store, _singleton, origin) = open(&home).await.unwrap();
    assert_eq!(origin, legacy_migration_barrier::LayoutOrigin::Fresh);
    assert_eq!(
        std::fs::read(legacy_migration_barrier::ledger_path(&home)).unwrap(),
        ledger
    );
    assert_eq!(std::fs::read(home.runtime_key_path()).unwrap(), key);
    store.pack_and_retire_runtime_projection(&home).unwrap();
}

#[tokio::test]
async fn acquired_then_abandoned_fresh_boot_retries_without_prior_media() {
    assert!(std::env::var_os("ASTRID_RUN_DIR").is_none());
    let directory = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(directory.path().join("home"));
    let admission = NativeBootAdmission::acquire(&home).unwrap();
    assert!(home.run_dir().join("system.lock").is_file());
    assert!(!home.storage_volume_path().exists());
    assert!(!home.layout_version_path().exists());
    assert!(!legacy_migration_barrier::ledger_path(&home).exists());
    drop(admission);

    let (_store, _singleton, origin) = open(&home).await.unwrap();
    assert_eq!(origin, legacy_migration_barrier::LayoutOrigin::Fresh);
    assert!(home.storage_volume_path().is_file());
    // This is pre-barrier startup, not permission to invent a completed ledger.
    assert!(!legacy_migration_barrier::ledger_path(&home).exists());
}
