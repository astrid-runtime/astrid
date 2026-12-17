//! Ordered native store migration registry.
//!
//! Keep the executable upgrade window bounded. When the minimum supported
//! on-disk version advances, retired transforms move to the standalone
//! migrator while their specifications and golden fixtures remain in source
//! history.

use std::collections::BTreeMap;
#[cfg(feature = "legacy-surrealkv")]
use std::io;
use std::path::Path;
use std::sync::Arc;

use parking_lot::Mutex;

use super::{
    NativePrincipalContentStore, PrincipalDirectory, RuntimeEngine, StateOwner, atomic_write,
};
#[cfg(feature = "legacy-surrealkv")]
use super::{RuntimeStore, StateOwnerResolver, owner_migration};
use crate::content::CatalogValidation;
use crate::error::{StorageError, StorageResult};
use crate::kv::migrate_legacy_avl;
#[cfg(feature = "legacy-surrealkv")]
use crate::kv::{KvPrincipalResolver, SurrealKvStore};
use astrid_core::dirs::AstridHome;

#[cfg(feature = "legacy-surrealkv")]
const LEGACY_SNAPSHOT_DIR: &str = "legacy-state-db.snapshot";

pub(super) const MIGRATION_MARKER_FILE: &str = "migration.complete";
#[cfg(feature = "legacy-surrealkv")]
const MIGRATION_PAGE_ENTRIES: usize = 512;
const CURRENT_STORE_VERSION: u32 = 3;
const MINIMUM_SUPPORTED_STORE_VERSION: u32 = 1;
pub(super) const LEGACY_TO_V1_MARKER: &[u8] =
    b"migration=surrealkv-to-principal-store\nfrom=legacy\nto=1\n";
pub(super) const CATALOG_TREE_MARKER: &[u8] =
    b"migration=surrealkv-to-principal-store\nfrom=legacy\nto=1\n\
      migration=flat-content-catalog-to-radix-tree\nfrom=1\nto=2\n";
pub(super) const KV_TRANSITION_CHECKPOINT_MARKER: &[u8] =
    b"migration=surrealkv-to-principal-store\nfrom=legacy\nto=1\n\
      migration=flat-content-catalog-to-radix-tree\nfrom=1\nto=2\n\
      migration=principal-kv-avl-to-transition-checkpoints\nfrom=2\nto=3\n";

/// Human-auditable record of the transforms compiled into this binary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct MigrationDescriptor {
    id: &'static str,
    from: &'static str,
    to: u32,
    rollback: &'static str,
}

const MIGRATION_HISTORY: &[MigrationDescriptor] = &[
    MigrationDescriptor {
        id: "surrealkv-to-principal-store",
        from: "legacy",
        to: 1,
        rollback: "legacy source retained until verified cutover; rollback afterward requires export",
    },
    MigrationDescriptor {
        id: "flat-content-catalog-to-radix-tree",
        from: "1",
        to: 2,
        rollback: "old root remains in commit lineage until retention removes it",
    },
    MigrationDescriptor {
        id: "principal-kv-avl-to-transition-checkpoints",
        from: "2",
        to: 3,
        rollback: "old root remains in commit lineage until retention removes it",
    },
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MigrationState {
    Uninitialized,
    PrincipalStore,
    CatalogTree,
    KvTransitionCheckpoints,
}

fn migration_state(store_path: &Path) -> MigrationState {
    match std::fs::read(store_path.join(MIGRATION_MARKER_FILE)).as_deref() {
        Ok(bytes) if bytes == KV_TRANSITION_CHECKPOINT_MARKER => {
            MigrationState::KvTransitionCheckpoints
        },
        Ok(bytes) if bytes == CATALOG_TREE_MARKER => MigrationState::CatalogTree,
        Ok(bytes) if bytes == LEGACY_TO_V1_MARKER => MigrationState::PrincipalStore,
        _ => MigrationState::Uninitialized,
    }
}

pub(super) fn is_complete(store_path: &Path) -> bool {
    migration_state(store_path) != MigrationState::Uninitialized
}

pub(super) async fn apply_required(
    home: &AstridHome,
    store_path: &Path,
    engine: &Arc<RuntimeEngine>,
    validated_catalogs: &Arc<Mutex<BTreeMap<StateOwner, CatalogValidation>>>,
    principals: &PrincipalDirectory,
) -> StorageResult<()> {
    // This authority is consumed only by the optional legacy importer, but
    // keeping it in the common signature makes every migration entry point
    // share the same identity boundary.
    let _ = principals;
    let first = MIGRATION_HISTORY.first().ok_or_else(|| {
        StorageError::Internal("principal store has no compiled migration path".to_owned())
    })?;
    let last = MIGRATION_HISTORY.last().ok_or_else(|| {
        StorageError::Internal("principal store has no compiled migration path".to_owned())
    })?;
    if first.id != "surrealkv-to-principal-store"
        || first.from != "legacy"
        || first.to != MINIMUM_SUPPORTED_STORE_VERSION
        || last.id != "principal-kv-avl-to-transition-checkpoints"
        || last.to != CURRENT_STORE_VERSION
    {
        return Err(StorageError::Internal(
            "principal store migration registry is inconsistent".to_owned(),
        ));
    }
    let state = migration_state(store_path);
    if state == MigrationState::KvTransitionCheckpoints {
        return Ok(());
    }
    let legacy_path = home.state_db_path();
    if state == MigrationState::Uninitialized {
        let path_to_check = legacy_path.clone();
        let legacy_exists = run_blocking_migration(move || Ok(path_to_check.exists())).await?;
        if legacy_exists {
            #[cfg(feature = "legacy-surrealkv")]
            migrate_legacy(&legacy_path, engine, home, principals).await?;
            #[cfg(not(feature = "legacy-surrealkv"))]
            return Err(StorageError::Connection(format!(
                "legacy state exists at {}; rebuild with the legacy-surrealkv feature to migrate it",
                legacy_path.display()
            )));
        }
        if !legacy_exists {
            let engine = Arc::clone(engine);
            run_blocking_migration(move || {
                engine
                    .flush()
                    .map_err(|error| StorageError::Internal(error.to_string()))
            })
            .await?;
        }
    }
    migrate_content_catalogs(engine, validated_catalogs).await?;
    migrate_kv_trees(engine).await?;
    let marker = store_path.join(MIGRATION_MARKER_FILE);
    run_blocking_migration(move || atomic_write(&marker, KV_TRANSITION_CHECKPOINT_MARKER)).await
}

async fn migrate_content_catalogs(
    engine: &Arc<RuntimeEngine>,
    validated_catalogs: &Arc<Mutex<BTreeMap<StateOwner, CatalogValidation>>>,
) -> StorageResult<()> {
    let engine = Arc::clone(engine);
    let validated_catalogs = Arc::clone(validated_catalogs);
    run_blocking_migration(move || {
        let principals = engine
            .roots()
            .map_err(|error| StorageError::Internal(error.to_string()))?;
        let content = NativePrincipalContentStore::from_engine_with_validation(
            Arc::clone(&engine),
            validated_catalogs,
        );
        for (principal, _) in principals {
            content
                .migrate_legacy_catalog(&principal)
                .map_err(|error| StorageError::Serialization(error.to_string()))?;
        }
        engine
            .flush()
            .map_err(|error| StorageError::Internal(error.to_string()))
    })
    .await
}

async fn migrate_kv_trees(engine: &Arc<RuntimeEngine>) -> StorageResult<()> {
    let engine = Arc::clone(engine);
    run_blocking_migration(move || {
        let principals = engine
            .roots()
            .map_err(|error| StorageError::Internal(error.to_string()))?;
        for (principal, _) in principals {
            migrate_legacy_avl(engine.as_ref(), &principal)?;
        }
        engine
            .flush()
            .map_err(|error| StorageError::Internal(error.to_string()))
    })
    .await
}

#[cfg(feature = "legacy-surrealkv")]
async fn migrate_legacy(
    legacy_path: &Path,
    engine: &Arc<RuntimeEngine>,
    home: &AstridHome,
    principals: &PrincipalDirectory,
) -> StorageResult<()> {
    let legacy_path = legacy_path.to_path_buf();
    let snapshot_path = home.migrations_dir().join(LEGACY_SNAPSHOT_DIR);
    let snapshot_source = legacy_path.clone();
    let snapshot_target = snapshot_path.clone();
    run_blocking_migration(move || prepare_legacy_snapshot(&snapshot_source, &snapshot_target))
        .await?;
    let open_snapshot = snapshot_path.clone();
    let legacy =
        run_blocking_migration(move || SurrealKvStore::open(open_snapshot).map(Arc::new)).await?;
    let legacy_kv: Arc<dyn crate::KvStore> = legacy.clone();
    let scan_legacy = Arc::clone(&legacy);
    let capsule_aliases =
        run_blocking_migration(move || collect_legacy_capsule_aliases(&scan_legacy)).await?;
    owner_migration::admit_unbound_legacy_aliases(home, Arc::clone(&legacy_kv), &capsule_aliases)
        .await?;
    owner_migration::populate_directory(home, principals, legacy_kv).await?;
    let migration_legacy = Arc::clone(&legacy);
    let migration_engine = Arc::clone(engine);
    let migration_principals = principals.clone();
    run_blocking_migration(move || {
        migrate_legacy_blocking(&migration_legacy, &migration_engine, &migration_principals)
    })
    .await?;
    let migrated: Arc<dyn crate::KvStore> = Arc::new(RuntimeStore::from_engine(
        Arc::clone(engine),
        StateOwnerResolver::new(principals.clone()),
    ));
    owner_migration::backfill_principal_identities(home, principals, migrated).await?;
    legacy.close().await?;
    run_blocking_migration(move || cleanup_legacy_snapshot(&snapshot_path)).await
}

#[cfg(feature = "legacy-surrealkv")]
fn prepare_legacy_snapshot(source: &Path, destination: &Path) -> StorageResult<()> {
    if destination.exists() {
        super::native_io::quarantine_directory(destination, "interrupted")?;
    }
    astrid_core::platform_fs::ensure_private_directory(destination).map_err(|error| {
        StorageError::Connection(format!(
            "create private legacy migration snapshot {}: {error}",
            destination.display()
        ))
    })?;
    let source = super::native_io::PrivateDirectory::open(source)?;
    let destination = super::native_io::PrivateDirectory::open(destination)?;
    copy_legacy_tree(&source, &destination)
}

#[cfg(feature = "legacy-surrealkv")]
pub(super) fn copy_legacy_tree(
    source: &super::native_io::PrivateDirectory,
    destination: &super::native_io::PrivateDirectory,
) -> StorageResult<()> {
    let mut entries = source.entries()?;
    entries.sort();
    for name in entries {
        let relative = Path::new(&name);
        if source.entry_is_directory(relative)? {
            let source_child = source.open_child(relative)?;
            let destination_child = destination.ensure_child(relative)?;
            copy_legacy_tree(&source_child, &destination_child)?;
            destination_child.sync()?;
        } else {
            let mut input = source.open_file(relative)?;
            let mut output = destination.create_file(relative)?;
            io::copy(&mut input, &mut output).map_err(|error| {
                StorageError::Connection(format!(
                    "copy legacy migration entry {}: {error}",
                    name.to_string_lossy()
                ))
            })?;
            output.sync_all().map_err(|error| {
                StorageError::Connection(format!(
                    "flush legacy migration entry {}: {error}",
                    name.to_string_lossy()
                ))
            })?;
        }
    }
    destination.sync()
}

#[cfg(feature = "legacy-surrealkv")]
fn cleanup_legacy_snapshot(snapshot: &Path) -> StorageResult<()> {
    std::fs::remove_dir_all(snapshot).map_err(|error| {
        StorageError::Connection(format!(
            "remove consumed legacy migration snapshot {}: {error}",
            snapshot.display()
        ))
    })?;
    let parent = snapshot.parent().ok_or_else(|| {
        StorageError::Connection(format!(
            "legacy migration snapshot {} has no parent",
            snapshot.display()
        ))
    })?;
    super::native_io::sync_directory(parent)
}

#[cfg(feature = "legacy-surrealkv")]
fn collect_legacy_capsule_aliases(
    legacy: &crate::kv::SurrealKvStore,
) -> StorageResult<Vec<astrid_core::principal::PrincipalId>> {
    use std::collections::HashSet;

    let mut aliases = HashSet::new();
    let mut cursor = None;
    loop {
        let (entries, next) = legacy.migration_page(cursor.as_deref(), MIGRATION_PAGE_ENTRIES)?;
        if entries.is_empty() {
            break;
        }
        for entry in &entries {
            let Some((principal, capsule)) = entry.namespace.split_once(":capsule:") else {
                continue;
            };
            if capsule.is_empty() || capsule.contains(':') {
                continue;
            }
            if let Ok(alias) = astrid_core::principal::PrincipalId::new(principal.to_owned()) {
                aliases.insert(alias);
            }
        }
        cursor = next;
    }
    Ok(aliases.into_iter().collect())
}

#[cfg(feature = "legacy-surrealkv")]
fn migrate_legacy_blocking(
    legacy: &SurrealKvStore,
    engine: &Arc<RuntimeEngine>,
    principals: &PrincipalDirectory,
) -> StorageResult<()> {
    let resolver = StateOwnerResolver::new(principals.clone());
    let migration = RuntimeStore::from_engine(Arc::clone(engine), resolver.clone());
    let mut expected = BTreeMap::<StateOwner, MigrationDigest>::new();
    let mut cursor = None;
    loop {
        let (entries, next) = legacy.migration_page(cursor.as_deref(), MIGRATION_PAGE_ENTRIES)?;
        if entries.is_empty() {
            break;
        }
        import_page(&migration, &resolver, &entries, &mut expected)?;
        cursor = next;
    }
    verify_migration(engine, &expected, principals)?;
    engine
        .flush()
        .map_err(|error| StorageError::Internal(error.to_string()))?;
    Ok(())
}

async fn run_blocking_migration<T, F>(operation: F) -> StorageResult<T>
where
    T: Send + 'static,
    F: FnOnce() -> StorageResult<T> + Send + 'static,
{
    tokio::task::spawn_blocking(operation)
        .await
        .map_err(|error| {
            StorageError::Internal(format!("principal store migration worker failed: {error}"))
        })?
}

#[cfg(feature = "legacy-surrealkv")]
fn import_page(
    store: &RuntimeStore,
    resolver: &StateOwnerResolver,
    entries: &[crate::KvEntry],
    expected: &mut BTreeMap<StateOwner, MigrationDigest>,
) -> StorageResult<()> {
    if entries
        .iter()
        .any(|entry| entry.namespace == "system:control:mount-watermark")
    {
        return Err(StorageError::InvalidKey(
            "legacy KV contains the reserved native mount watermark namespace".to_owned(),
        ));
    }
    let mut start = 0;
    while start < entries.len() {
        let owner = resolver.resolve(&entries[start].namespace)?;
        let mut end = start.saturating_add(1);
        while end < entries.len() && resolver.resolve(&entries[end].namespace)? == owner {
            end = end.saturating_add(1);
        }
        store.import_entries_for_migration(&owner, &entries[start..end])?;
        let digest = expected.entry(owner).or_default();
        for entry in &entries[start..end] {
            digest.add(&entry.namespace, &entry.key, &entry.value)?;
        }
        start = end;
    }
    Ok(())
}

#[cfg(feature = "legacy-surrealkv")]
fn verify_migration(
    engine: &Arc<RuntimeEngine>,
    expected: &BTreeMap<StateOwner, MigrationDigest>,
    principals: &PrincipalDirectory,
) -> StorageResult<()> {
    for (owner, expected_digest) in expected {
        let mut actual = MigrationDigest::default();
        let store = RuntimeStore::from_engine(
            Arc::clone(engine),
            StateOwnerResolver::new(principals.clone()),
        );
        store.visit_entries_for_migration(owner, |namespace, key, value| {
            actual.add(namespace, key, value)
        })?;
        if actual.finish() != expected_digest.finish() {
            return Err(StorageError::Internal(format!(
                "legacy migration verification failed for {owner:?}"
            )));
        }
    }
    Ok(())
}

#[cfg(feature = "legacy-surrealkv")]
#[derive(Clone, Debug)]
struct MigrationDigest {
    count: u64,
    hasher: blake3::Hasher,
}

#[cfg(feature = "legacy-surrealkv")]
impl Default for MigrationDigest {
    fn default() -> Self {
        Self {
            count: 0,
            hasher: blake3::Hasher::new_derive_key(
                "astrid legacy principal migration verification v1",
            ),
        }
    }
}

#[cfg(feature = "legacy-surrealkv")]
impl MigrationDigest {
    fn add(&mut self, namespace: &str, key: &str, value: &[u8]) -> StorageResult<()> {
        self.count = self
            .count
            .checked_add(1)
            .ok_or_else(|| StorageError::Internal("migration entry count overflow".to_owned()))?;
        hash_field(&mut self.hasher, namespace.as_bytes())?;
        hash_field(&mut self.hasher, key.as_bytes())?;
        hash_field(&mut self.hasher, value)
    }

    fn finish(&self) -> (u64, [u8; 32]) {
        (self.count, *self.hasher.clone().finalize().as_bytes())
    }
}

#[cfg(feature = "legacy-surrealkv")]
fn hash_field(hasher: &mut blake3::Hasher, bytes: &[u8]) -> StorageResult<()> {
    let length = u64::try_from(bytes.len())
        .map_err(|_| StorageError::Internal("migration field length overflow".to_owned()))?;
    hasher.update(&length.to_le_bytes());
    hasher.update(bytes);
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    use super::*;

    #[test]
    fn compiled_history_is_contiguous_and_bounded() {
        assert_eq!(MINIMUM_SUPPORTED_STORE_VERSION, 1);
        assert_eq!(CURRENT_STORE_VERSION, 3);
        assert_eq!(MIGRATION_HISTORY.len(), 3);
        assert_eq!(MIGRATION_HISTORY[0].from, "legacy");
        assert_eq!(MIGRATION_HISTORY[0].to, MINIMUM_SUPPORTED_STORE_VERSION);
        assert_eq!(MIGRATION_HISTORY[1].from, "1");
        assert_eq!(MIGRATION_HISTORY[1].to, 2);
        assert_eq!(MIGRATION_HISTORY[2].from, "2");
        assert_eq!(MIGRATION_HISTORY[2].to, CURRENT_STORE_VERSION);
        assert!(
            MIGRATION_HISTORY[0]
                .rollback
                .contains("retained until verified cutover")
        );
        assert!(MIGRATION_HISTORY[1].rollback.contains("commit lineage"));
        assert!(MIGRATION_HISTORY[2].rollback.contains("commit lineage"));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn blocking_migration_work_does_not_stall_the_executor() {
        let entered = Arc::new(AtomicBool::new(false));
        let released = Arc::new(AtomicBool::new(false));
        let worker_entered = Arc::clone(&entered);
        let worker_released = Arc::clone(&released);
        let release_after_entry = tokio::spawn(async move {
            while !entered.load(Ordering::Acquire) {
                tokio::task::yield_now().await;
            }
            released.store(true, Ordering::Release);
        });

        run_blocking_migration(move || {
            worker_entered.store(true, Ordering::Release);
            let deadline = Instant::now()
                .checked_add(Duration::from_millis(500))
                .unwrap();
            while !worker_released.load(Ordering::Acquire) {
                if Instant::now() >= deadline {
                    return Err(StorageError::Internal(
                        "migration blocked its async executor".to_owned(),
                    ));
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            Ok(())
        })
        .await
        .unwrap();
        release_after_entry.await.unwrap();
    }

    #[cfg(all(unix, feature = "legacy-surrealkv"))]
    #[test]
    fn legacy_snapshot_copy_rejects_redirected_entries() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("source");
        let destination = root.path().join("destination");
        let outside = root.path().join("outside");
        std::fs::create_dir_all(&source).unwrap();
        std::fs::write(&outside, b"outside").unwrap();
        symlink(&outside, source.join("redirect")).unwrap();

        let error = prepare_legacy_snapshot(&source, &destination).unwrap_err();

        assert!(error.to_string().contains("redirected"));
        assert_eq!(std::fs::read(outside).unwrap(), b"outside");
    }
}
