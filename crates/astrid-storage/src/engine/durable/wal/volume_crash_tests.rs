//! Volume-backed crash and recovery regressions for the transaction WAL.

use std::num::NonZeroU64;
use std::sync::Arc;

use crate::engine::durable::format::{
    last_batch_spans, recovery_arena_scans, reset_last_batch_spans, reset_recovery_arena_scans,
};
use crate::engine::durable::recovery::WAL_RETIREMENT_TEST_HOOK;
use crate::engine::durable::tests::{
    TestIdentity, Utf8Codec, limits, transaction as kv_transaction,
};
use crate::engine::durable::{
    DurableEngine, DurableEnginePolicy, DurableError, FaultInjector, FaultPoint, GroupCommitPolicy,
    INDEX_FILE, ObjectCacheConfig, RecoveryRetryPolicy, TransactionWalPolicy, WAL_FILE,
};
use crate::storage_model::{ObjectId, RootGeneration, RootState};
use crate::volume::{
    AFTER_FOOTER_TEST_HOOK, AstridVolume, BEFORE_FOOTER_TEST_HOOK, HostedFileVolume, VolumeRegion,
};

use super::writer::{CHECKPOINT_TEST_HOOK, CheckpointStage};

#[derive(Debug)]
struct FailAt(FaultPoint);

impl FaultInjector for FailAt {
    fn should_fail(&self, point: FaultPoint) -> bool {
        point == self.0
    }
}

#[path = "volume_crash_tests/replay_arena_sync.rs"]
mod replay_arena_sync;

fn wal_policy() -> DurableEnginePolicy<String> {
    DurableEnginePolicy::new(
        GroupCommitPolicy::immediate(),
        RecoveryRetryPolicy::immediate(),
        ObjectCacheConfig::disabled(),
    )
    .with_transaction_wal(TransactionWalPolicy::enabled(
        NonZeroU64::new(u64::MAX).unwrap(),
    ))
}

fn disabled_wal_policy() -> DurableEnginePolicy<String> {
    DurableEnginePolicy::new(
        GroupCommitPolicy::immediate(),
        RecoveryRetryPolicy::immediate(),
        ObjectCacheConfig::disabled(),
    )
    .with_transaction_wal(TransactionWalPolicy::disabled())
}

fn open_volume(
    directory: &tempfile::TempDir,
) -> (
    Arc<dyn AstridVolume>,
    DurableEngine<String, TestIdentity, Utf8Codec>,
) {
    let volume_path = directory.path().join("astrid.volume");
    let volume: Arc<dyn AstridVolume> = HostedFileVolume::open(&volume_path).unwrap();
    let engine = DurableEngine::open_volume(
        Arc::clone(&volume),
        TestIdentity,
        Utf8Codec,
        limits(),
        wal_policy(),
    )
    .unwrap();
    (volume, engine)
}

#[test]
fn flush_refuses_a_wal_from_another_volume() {
    let directory = tempfile::tempdir().unwrap();
    let other_directory = tempfile::tempdir().unwrap();
    let (_, engine) = open_volume(&directory);
    let (_, other_engine) = open_volume(&other_directory);
    let (_, transaction) = kv_transaction("alice", None, b"other volume");
    other_engine.commit(transaction).unwrap();
    let other_writer = other_engine.wal.lock().take().unwrap();
    let before = other_writer.backing().get_ref().metadata().unwrap().len();
    assert!(before > 0);
    *engine.wal.lock() = Some(other_writer);

    assert!(matches!(
        engine.flush(),
        Err(DurableError::InvalidRepresentationState(
            "transaction WAL disagrees with the engine volume"
        ))
    ));
    let guard = engine.wal.lock();
    let writer = guard.as_ref().unwrap();
    assert_eq!(writer.backing().get_ref().metadata().unwrap().len(), before);
}

#[test]
fn recovery_checkpoint_refuses_a_wal_from_another_volume() {
    use crate::engine::durable::{NoFaults, recovery};

    let directory = tempfile::tempdir().unwrap();
    let other_directory = tempfile::tempdir().unwrap();
    let (volume, engine) = open_volume(&directory);
    let (other_volume, other_engine) = open_volume(&other_directory);
    let (_, transaction) = kv_transaction("alice", None, b"retained WAL");
    other_engine.commit(transaction).unwrap();
    let foreign = other_engine.wal.lock().take().unwrap();
    let region = VolumeRegion::new(WAL_FILE).unwrap();
    let before = other_volume.region_len(&region).unwrap();
    assert!(before > 0);

    let (recovered, _) = recovery::recover_volume(
        &volume,
        &engine.principal_codec,
        &engine.identity,
        limits(),
        true,
        &NoFaults,
    )
    .unwrap();

    assert!(matches!(
        recovery::checkpoint_recovered_wal((recovered, Some(foreign)), Some(&volume)),
        Err(DurableError::InvalidRepresentationState(
            "recovered WAL disagrees with the recovery volume"
        ))
    ));
    assert_eq!(other_volume.region_len(&region).unwrap(), before);
}

#[test]
fn recovery_checkpoint_refuses_canonical_files_from_another_volume() {
    use crate::engine::durable::{NoFaults, recovery};

    let directory = tempfile::tempdir().unwrap();
    let other_directory = tempfile::tempdir().unwrap();
    let (volume, engine) = open_volume(&directory);
    let (other_volume, _) = open_volume(&other_directory);
    let (_, transaction) = kv_transaction("alice", None, b"retained WAL");
    engine.commit(transaction).unwrap();
    let writer = engine.wal.lock().take().unwrap();
    let before = block_region_bytes(volume.as_ref(), WAL_FILE);
    let (foreign, _) = recovery::recover_volume(
        &other_volume,
        &engine.principal_codec,
        &engine.identity,
        limits(),
        true,
        &NoFaults,
    )
    .unwrap();

    assert!(matches!(
        recovery::checkpoint_recovered_wal((foreign, Some(writer)), Some(&volume)),
        Err(DurableError::InvalidRepresentationState(
            "authority files disagree with the engine volume"
        ))
    ));
    assert_eq!(block_region_bytes(volume.as_ref(), WAL_FILE), before);
}

#[test]
fn failed_recovery_root_flush_preserves_committed_wal_for_reopen() {
    let directory = tempfile::tempdir().unwrap();
    let volume: Arc<dyn AstridVolume> =
        HostedFileVolume::open(directory.path().join("astrid.volume")).unwrap();
    let engine = DurableEngine::open_volume_with_faults(
        Arc::clone(&volume),
        TestIdentity,
        Utf8Codec,
        limits(),
        wal_policy(),
        Arc::new(FailAt(FaultPoint::BeforeInProcessRecoveryRootFlush)),
    )
    .unwrap();
    let (commit, tx) = kv_transaction("alice", None, b"retain until stable");
    engine.commit(tx).unwrap();
    let wal = VolumeRegion::new(WAL_FILE).unwrap();
    let read_wal = || {
        let len = usize::try_from(volume.region_len(&wal).unwrap()).unwrap();
        let mut bytes = vec![0; len];
        assert_eq!(volume.read_region_at(&wal, 0, &mut bytes).unwrap(), len);
        bytes
    };
    let before = read_wal();
    assert!(!before.is_empty());
    engine.mark_requires_recovery(&mut engine.inner.lock());
    assert!(matches!(
        engine.recover_if_required(),
        Err(DurableError::Io {
            operation: "flush recovered root journal",
            ..
        })
    ));
    assert_eq!(read_wal(), before);
    drop(engine);

    let reopened = DurableEngine::open_volume(
        Arc::clone(&volume),
        TestIdentity,
        Utf8Codec,
        limits(),
        wal_policy(),
    )
    .unwrap();
    assert_eq!(
        reopened.root(&"alice".to_owned()).unwrap().unwrap().commit,
        commit
    );
    assert!(reopened.object(commit).unwrap().is_some());
    assert_eq!(volume.region_len(&wal).unwrap(), 0);
}

#[test]
fn after_wal_publication_crash_replays_committed_visibility() {
    let directory = tempfile::tempdir().unwrap();
    let volume_path = directory.path().join("astrid.volume");
    let volume: Arc<dyn AstridVolume> = HostedFileVolume::open(&volume_path).unwrap();
    let engine = DurableEngine::open_volume_with_faults(
        Arc::clone(&volume),
        TestIdentity,
        Utf8Codec,
        limits(),
        wal_policy(),
        Arc::new(FailAt(FaultPoint::AfterWalPublication)),
    )
    .unwrap();
    let (commit, tx) = kv_transaction("alice", None, b"published-before-fold");
    let error = engine.commit(tx).unwrap_err();
    assert!(matches!(
        error,
        DurableError::FaultInjected(FaultPoint::AfterWalPublication)
    ));
    drop(engine);

    let engine =
        DurableEngine::open_volume(volume, TestIdentity, Utf8Codec, limits(), wal_policy())
            .unwrap();
    assert_eq!(
        engine.root(&"alice".to_owned()).unwrap().unwrap().commit,
        commit
    );
    assert!(engine.object(commit).unwrap().is_some());
}

#[test]
fn volume_crash_reopen_keeps_committed_wal_visible() {
    let directory = tempfile::tempdir().unwrap();
    let (volume, engine) = open_volume(&directory);
    let (commit, tx) = kv_transaction("alice", None, b"crash-reopen");
    engine.commit(tx).unwrap();
    drop(engine);

    let engine =
        DurableEngine::open_volume(volume, TestIdentity, Utf8Codec, limits(), wal_policy())
            .unwrap();
    assert_eq!(
        engine.root(&"alice".to_owned()).unwrap().unwrap().commit,
        commit
    );
    assert!(engine.object(commit).unwrap().is_some());
}

#[test]
fn torn_wal_tail_on_volume_stays_invisible() {
    let directory = tempfile::tempdir().unwrap();
    let (volume, engine) = open_volume(&directory);
    let (first_commit, first) = kv_transaction("alice", None, b"durable-first");
    let first_root = engine.commit(first).unwrap().root();
    let wal = VolumeRegion::new(WAL_FILE).unwrap();
    let first_len = volume.region_len(&wal).unwrap();
    assert!(first_len > 0);

    let (second_commit, second) = kv_transaction("alice", Some(first_root), b"torn-second");
    engine.commit(second).unwrap();
    let second_len = volume.region_len(&wal).unwrap();
    assert!(second_len > first_len);
    drop(engine);

    let torn_len = first_len + (second_len - first_len) / 2;
    volume.set_region_len(&wal, torn_len).unwrap();
    volume.sync().unwrap();

    let engine =
        DurableEngine::open_volume(volume, TestIdentity, Utf8Codec, limits(), wal_policy())
            .unwrap();
    assert_eq!(
        engine.root(&"alice".to_owned()).unwrap().unwrap().commit,
        first_commit
    );
    assert!(engine.object(first_commit).unwrap().is_some());
    assert!(engine.object(second_commit).unwrap().is_none());
}

fn publish_watermark_until_process_cut(engine: crate::engine::durable::tests::TestEngine) -> ! {
    use crate::kv::KvStore as _;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime
        .block_on(mount_watermark_store(Arc::new(engine)).set(
            MOUNT_WATERMARK_NAMESPACE,
            MOUNT_WATERMARK_KEY,
            mount_watermark_row(42),
        ))
        .unwrap();
    panic!("mount watermark publication cut was never reached");
}

const MOUNT_WATERMARK_NAMESPACE: &str = "system:control:mount-watermark";
const MOUNT_WATERMARK_KEY: &str = "sequence-v1";
const SYSTEM_OWNER: &str = "system";

fn mount_watermark_row(sequence: u64) -> Vec<u8> {
    [7u64.to_be_bytes(), sequence.to_be_bytes()].concat()
}

fn mount_watermark_store(
    engine: Arc<crate::engine::durable::tests::TestEngine>,
) -> crate::kv::TreeKvStore<
    String,
    TestIdentity,
    impl crate::kv::KvPrincipalResolver<String>,
    crate::engine::durable::tests::TestEngine,
> {
    crate::kv::TreeKvStore::from_engine(engine, |_: &str| Ok(SYSTEM_OWNER.to_owned()))
}

#[tokio::test]
async fn hosted_wal_reopens_system_watermark_at_publication_and_retirement_cuts() {
    use crate::kv::KvStore as _;

    for cut in [
        "watermark-published",
        "before-retirement",
        "after-truncate",
        "after-rewind",
        "before-retirement-footer",
        "after-retirement-footer",
        "after-retirement",
    ] {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("astrid.volume");
        let (volume, engine) = open_volume(&directory);
        let engine = Arc::new(engine);
        let store = mount_watermark_store(Arc::clone(&engine));
        store
            .set(
                MOUNT_WATERMARK_NAMESPACE,
                MOUNT_WATERMARK_KEY,
                mount_watermark_row(41),
            )
            .await
            .unwrap();
        let previous = engine.root(&SYSTEM_OWNER.to_owned()).unwrap().unwrap();
        store.close().await.unwrap();
        drop(store);
        drop(engine);
        drop(volume);

        run_hosted_wal_process_cut(&path, "watermark-published");
        if cut != "watermark-published" {
            run_hosted_wal_process_cut(&path, cut);
        }

        let wal = VolumeRegion::new(WAL_FILE).unwrap();
        let before_replay = HostedFileVolume::open(&path).unwrap();
        assert_eq!(
            before_replay.region_len(&wal).unwrap() == 0,
            matches!(
                cut,
                "before-retirement-footer" | "after-retirement-footer" | "after-retirement"
            ),
            "{cut}: cold open must select the expected retirement boundary"
        );
        drop(before_replay);

        let mut selected = None;
        for _ in 0..2 {
            let volume: Arc<dyn AstridVolume> = HostedFileVolume::open(&path).unwrap();
            let engine = Arc::new(
                DurableEngine::open_volume(
                    Arc::clone(&volume),
                    TestIdentity,
                    Utf8Codec,
                    limits(),
                    disabled_wal_policy(),
                )
                .unwrap(),
            );
            let store = mount_watermark_store(Arc::clone(&engine));
            let owner = SYSTEM_OWNER.to_owned();
            let expected = engine.root(&owner).unwrap();
            let point = store
                .read_owner_point(owner, MOUNT_WATERMARK_NAMESPACE, MOUNT_WATERMARK_KEY)
                .await;
            assert_eq!(
                point.as_ref().unwrap().1,
                Some(mount_watermark_row(42)),
                "{cut}"
            );
            let (root, watermark) =
                crate::principal_state::admit_startup_watermark(expected, point).unwrap();
            let root = root.unwrap();
            let watermark = watermark.unwrap();
            assert_eq!(
                (watermark.namespace(), watermark.sequence()),
                (7, 42),
                "{cut}"
            );
            assert_eq!(
                root.generation,
                previous.generation.checked_next().unwrap(),
                "{cut}"
            );
            assert_eq!(Some(root), expected, "{cut}");
            if let Some(first) = selected {
                assert_eq!(root, first, "{cut}");
            }
            selected = Some(root);
            assert_eq!(volume.region_len(&wal).unwrap(), 0, "{cut}");
            store.close().await.unwrap();
        }
    }
}

#[test]
fn hosted_wal_survives_process_exit_after_trimming_a_torn_tail() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("astrid.volume");
    let (volume, engine) = open_volume(&directory);
    let owner = "alice".to_owned();
    let (committed, first) = kv_transaction(&owner, None, b"retained committed prefix");
    let first_root = engine.commit(first).unwrap().root();
    let wal = VolumeRegion::new(WAL_FILE).unwrap();
    let committed_len = volume.region_len(&wal).unwrap();
    assert!(committed_len > 0);
    let mut committed_prefix = vec![0; usize::try_from(committed_len).unwrap()];
    assert_eq!(
        volume
            .read_region_at(&wal, 0, &mut committed_prefix)
            .unwrap(),
        committed_prefix.len()
    );

    let (incomplete, second) = kv_transaction(&owner, Some(first_root), b"incomplete suffix");
    engine.commit(second).unwrap();
    let second_len = volume.region_len(&wal).unwrap();
    drop(engine);

    let removed = second_len.checked_sub(committed_len).unwrap() / 2;
    assert!(removed > 0);
    volume
        .set_region_len(&wal, committed_len.checked_add(removed).unwrap())
        .unwrap();
    volume.sync().unwrap();
    drop(volume);

    run_hosted_wal_process_cut(&path, "after-tail-trim");

    let volume: Arc<dyn AstridVolume> = HostedFileVolume::open(&path).unwrap();
    let mut retained_prefix = vec![0; committed_prefix.len()];
    assert_eq!(
        volume
            .read_region_at(&wal, 0, &mut retained_prefix)
            .unwrap(),
        retained_prefix.len()
    );
    assert_eq!(retained_prefix, committed_prefix);
    let engine =
        DurableEngine::open_volume(volume, TestIdentity, Utf8Codec, limits(), wal_policy())
            .unwrap();
    assert_eq!(engine.root(&owner).unwrap(), Some(first_root));
    assert_commit_and_child(&engine, committed, b"retained committed prefix");
    assert!(engine.object(incomplete).unwrap().is_none());
}

#[test]
fn disabled_wal_policy_still_replays_published_volume_wal() {
    let directory = tempfile::tempdir().unwrap();
    let (volume, engine) = open_volume(&directory);
    let (commit, tx) = kv_transaction("alice", None, b"keep-after-disable");
    engine.commit(tx).unwrap();
    drop(engine);

    let engine = DurableEngine::open_volume(
        Arc::clone(&volume),
        TestIdentity,
        Utf8Codec,
        limits(),
        disabled_wal_policy(),
    )
    .unwrap();
    assert_eq!(
        engine.root(&"alice".to_owned()).unwrap().unwrap().commit,
        commit
    );
    assert!(engine.object(commit).unwrap().is_some());

    let (next, next_tx) = kv_transaction(
        "alice",
        engine.root(&"alice".to_owned()).unwrap(),
        b"legacy-after",
    );
    let next_root = engine.commit(next_tx).unwrap().root();
    assert_eq!(next_root.commit, next);
    engine.close().unwrap();
    drop(engine);

    let engine = DurableEngine::open_volume(
        volume,
        TestIdentity,
        Utf8Codec,
        limits(),
        disabled_wal_policy(),
    )
    .unwrap();
    assert_eq!(
        engine.root(&"alice".to_owned()).unwrap().unwrap().commit,
        next
    );
}

#[test]
fn disabled_wal_volume_commit_survives_reopen_from_on_disk_bytes() {
    let directory = tempfile::tempdir().unwrap();
    let volume_path = directory.path().join("astrid.volume");
    let volume: Arc<dyn AstridVolume> = HostedFileVolume::open(&volume_path).unwrap();
    let engine = DurableEngine::open_volume(
        Arc::clone(&volume),
        TestIdentity,
        Utf8Codec,
        limits(),
        disabled_wal_policy(),
    )
    .unwrap();
    let (commit, tx) = kv_transaction("alice", None, b"legacy-barrier");
    engine.commit(tx).unwrap();
    let snapshot = directory.path().join("snapshot.volume");
    std::fs::copy(&volume_path, &snapshot).unwrap();
    drop(engine);
    drop(volume);

    let volume: Arc<dyn AstridVolume> = HostedFileVolume::open(&snapshot).unwrap();
    let engine = DurableEngine::open_volume(
        volume,
        TestIdentity,
        Utf8Codec,
        limits(),
        disabled_wal_policy(),
    )
    .unwrap();
    assert_eq!(
        engine.root(&"alice".to_owned()).unwrap().unwrap().commit,
        commit
    );
    assert!(engine.object(commit).unwrap().is_some());
}

#[test]
fn disabled_wal_volume_preserves_acknowledgements_across_append_prefixes() {
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("astrid.volume");
    let volume: Arc<dyn AstridVolume> = HostedFileVolume::open(&source).unwrap();
    let engine = DurableEngine::open_volume(
        volume,
        TestIdentity,
        Utf8Codec,
        limits(),
        disabled_wal_policy(),
    )
    .unwrap();
    let owner = "alice".to_owned();
    let peer = "bob".to_owned();
    let (_, seed) = kv_transaction(&owner, None, b"acknowledged");
    let previous = engine.commit(seed).unwrap().root();
    let (peer_id, seed) = kv_transaction(&peer, None, b"separate owner");
    let peer_root = engine.commit(seed).unwrap().root();
    let old = std::fs::read(&source).unwrap();
    let (next_id, transaction) = kv_transaction(&owner, Some(previous), b"new root");
    let next = engine.commit(transaction).unwrap().root();
    let new = std::fs::read(&source).unwrap();
    drop(engine);

    let start = old
        .iter()
        .zip(&new)
        .position(|(before, after)| before != after)
        .expect("a subsequent commit replaces the old footer");
    assert!(start < old.len() && old.len() < new.len());

    let cut = directory.path().join("partial-append.volume");
    for end in start..=new.len() {
        // Retain a prefix of the subsequent writes and only previously
        // acknowledged bytes outside it. This models file images, not a
        // power cut or filesystem writeback ordering.
        let mut image = old.clone();
        image.resize(old.len().max(end), 0);
        image[start..end].copy_from_slice(&new[start..end]);
        std::fs::write(&cut, image).unwrap();

        let mut first_selected = None;
        for restart in 0..2 {
            let opened = HostedFileVolume::open(&cut)
                .unwrap_or_else(|error| panic!("prefix {end}, restart {restart}: {error}"));
            let volume: Arc<dyn AstridVolume> = opened;
            let engine = DurableEngine::open_volume(
                volume,
                TestIdentity,
                Utf8Codec,
                limits(),
                disabled_wal_policy(),
            )
            .unwrap_or_else(|error| panic!("prefix {end}, restart {restart}: {error}"));
            let selected = engine.root(&owner).unwrap().unwrap();
            assert!(
                selected == previous || selected == next,
                "prefix {end}, restart {restart}: unexpected root {selected:?}"
            );
            if let Some(first) = first_selected {
                assert_eq!(
                    selected, first,
                    "prefix {end}: recovery changed on the second open"
                );
            }
            first_selected = Some(selected);
            if end == start {
                assert_eq!(selected, previous);
            }
            if end == new.len() {
                assert_eq!(selected, next);
            }
            assert_eq!(engine.root(&peer).unwrap(), Some(peer_root));
            let (selected_id, expected): (_, &[u8]) = if selected == next {
                (next_id, b"new root")
            } else {
                (previous.commit, b"acknowledged")
            };
            for (id, expected) in [(selected_id, expected), (peer_id, b"separate owner")] {
                assert_commit_and_child(&engine, id, expected);
            }
        }
    }
}

/// Run these phases on a scratch filesystem. The replay oracle uses fixed
/// logical expectations rather than trusting any markers stored on that disk.
#[cfg(unix)]
#[test]
#[ignore = "external block-device crash replay fixture"]
fn hosted_default_journal_block_replay() {
    let path = std::env::var_os("ASTRID_TEST_BLOCK_REPLAY_VOLUME").unwrap();
    let path = std::path::Path::new(&path);
    let requested_phase = std::env::var("ASTRID_TEST_BLOCK_REPLAY_PHASE").unwrap();
    if let Some(phase) = requested_phase.strip_prefix("tail-trim-") {
        run_tail_trim_block_phase(path, phase);
        return;
    }
    if requested_phase.starts_with("explicit-flush-") {
        let (phase, settled) = requested_phase
            .strip_suffix("-settled")
            .map_or((requested_phase.as_str(), false), |phase| (phase, true));
        run_explicit_flush_block_phase(path, phase, settled);
        return;
    }
    if let Some(phase) = requested_phase.strip_prefix("watermark-") {
        run_watermark_block_phase(path, phase);
        return;
    }
    let (phase, settled) = journal_replay_reopen_phase(&requested_phase);
    if prepare_block_replay_phase(path, phase) {
        return;
    }
    let (volume, retained_wal) = open_block_replay_volume(path, phase, settled);
    let engine = DurableEngine::open_volume(
        volume.clone(),
        TestIdentity,
        Utf8Codec,
        limits(),
        disabled_wal_policy(),
    )
    .unwrap();
    let owner = "alice".to_owned();
    let peer = "bob".to_owned();
    let (previous_id, seed) = kv_transaction(&owner, None, b"acknowledged");
    let wal_replay = phase.starts_with("wal-");
    let (peer_id, peer_seed) = kv_transaction(&peer, None, b"separate owner");

    if phase == "seed" {
        engine.commit(seed).unwrap();
        engine.commit(peer_seed).unwrap();
        return;
    }

    let previous = RootState {
        generation: RootGeneration::new(0),
        commit: previous_id,
    };
    let successor_value: &[u8] = if wal_replay {
        b"after process cut"
    } else {
        b"new root"
    };
    let (next_id, transaction) = kv_transaction(&owner, Some(previous), successor_value);
    let next = RootState {
        generation: previous.generation.checked_next().unwrap(),
        commit: next_id,
    };
    let selected = engine.root(&owner).unwrap().unwrap();
    match phase {
        "append" => {
            assert_eq!(selected, previous);
            assert_eq!(engine.commit(transaction).unwrap().root(), next);
            // An ordinary drop could sync dirty data and conceal a missing
            // barrier at the acknowledgement under test.
            std::process::exit(PROCESS_CUT_EXIT);
        },
        "before" => assert_eq!(selected, previous),
        "during" | "wal-during-publish" => assert!(selected == previous || selected == next),
        "wal-publication-confirmed"
        | "wal-retirement-confirmed"
        | "wal-after-publish"
        | "reclaim"
        | "after"
        | "reopen-settled" => assert_eq!(selected, next),
        _ => unreachable!("validated before opening the volume"),
    }
    let peer_state = engine.root(&peer).unwrap().unwrap();
    assert_eq!(peer_state.generation, previous.generation);
    assert_eq!(peer_state.commit, peer_id);
    let expected: &[u8] = if selected == next {
        successor_value
    } else {
        b"acknowledged"
    };
    for (id, expected) in [(selected.commit, expected), (peer_id, b"separate owner")] {
        assert_commit_and_child(&engine, id, expected);
    }
    if phase == "reclaim" {
        let predecessor = same_file::Handle::from_path(path).unwrap();
        volume.reclaim().unwrap();
        assert_ne!(predecessor, same_file::Handle::from_path(path).unwrap());
        std::process::exit(PROCESS_CUT_EXIT);
    }
    if wal_replay {
        assert_block_replay_wal_retired(volume.as_ref(), phase);
    }
    volume.finish_canonical_recovery().unwrap();
    if wal_replay {
        report_block_replay_root(selected == next, retained_wal);
    }
}

#[cfg(unix)]
fn run_watermark_block_phase(path: &std::path::Path, requested: &str) {
    use crate::kv::KvStore as _;

    if requested == "wal-cut-published" {
        run_hosted_wal_process_cut(path, "watermark-published");
        return;
    }
    let (phase, settled) = journal_replay_reopen_phase(requested);
    if prepare_block_replay_phase(path, phase) {
        return;
    }
    let (volume, retained_wal) = open_block_replay_volume(path, phase, settled);
    let engine = Arc::new(
        DurableEngine::open_volume(
            volume.clone(),
            TestIdentity,
            Utf8Codec,
            limits(),
            disabled_wal_policy(),
        )
        .unwrap(),
    );
    let store = mount_watermark_store(Arc::clone(&engine));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        use crate::storage_model::{ObjectClass, ObjectFormatVersion, ObjectKind, ObjectRecord};

        let specification = ObjectRecord::new(
            ObjectKind::Evidence,
            ObjectFormatVersion::V1,
            b"block replay physical format".to_vec(),
            Vec::new(),
            0,
            ObjectClass::Metadata,
        )
        .unwrap();
        if phase == "seed" {
            let (id, _) = engine.persist_standalone_object(&specification).unwrap();
            engine
                .ensure_direct_representation_catalogue(id, &[id])
                .unwrap();
            store
                .set(
                    MOUNT_WATERMARK_NAMESPACE,
                    MOUNT_WATERMARK_KEY,
                    mount_watermark_row(41),
                )
                .await
                .unwrap();
            let root = engine.root(&SYSTEM_OWNER.to_owned()).unwrap().unwrap();
            println!(
                "ASTRID_SOURCE_SYSTEM_ROOT={}",
                hex::encode(root.commit.as_bytes())
            );
            store.close().await.unwrap();
            return;
        }
        let owner = SYSTEM_OWNER.to_owned();
        let expected = engine.root(&owner).unwrap();
        let point = store
            .read_owner_point(owner, MOUNT_WATERMARK_NAMESPACE, MOUNT_WATERMARK_KEY)
            .await;
        let row = point.as_ref().unwrap().1.as_deref();
        let successor = row == Some(mount_watermark_row(42).as_slice());
        assert_eq!(
            row,
            Some(mount_watermark_row(if successor { 42 } else { 41 }).as_slice())
        );
        let (root, watermark) =
            crate::principal_state::admit_startup_watermark(expected, point).unwrap();
        let root = root.unwrap();
        let watermark = watermark.unwrap();
        assert_eq!(Some(root), expected);
        assert_eq!(watermark.namespace(), 7);
        assert_eq!(watermark.sequence(), if successor { 42 } else { 41 });
        assert_watermark_block_phase(phase, successor, root.generation);
        assert_eq!(
            engine.direct_representation_specification().unwrap(),
            Some(engine.identify(&specification)),
            "{phase}: reopened catalogue must select the seeded specification"
        );
        if phase == "source-retired" {
            assert_block_replay_wal_retired(volume.as_ref(), phase);
            println!(
                "ASTRID_SOURCE_SYSTEM_ROOT={}",
                hex::encode(root.commit.as_bytes())
            );
        }
        if phase.starts_with("wal-") {
            assert_block_replay_wal_retired(volume.as_ref(), phase);
            println!("ASTRID_SYSTEM_WATERMARK_EXACT=true");
            println!("ASTRID_REPRESENTATION_CATALOGUE_ACTIVE=true");
            println!(
                "ASTRID_SYSTEM_ROOT_COMMIT={}",
                hex::encode(root.commit.as_bytes())
            );
            report_block_replay_root(successor, retained_wal);
        }
        volume.finish_canonical_recovery().unwrap();
    });
}

#[cfg(unix)]
fn assert_watermark_block_phase(phase: &str, successor: bool, generation: RootGeneration) {
    assert_eq!(generation, RootGeneration::new(u64::from(successor)));
    match phase {
        "before" => assert!(!successor),
        "wal-during-publish" => {},
        "source-retired"
        | "wal-after-publish"
        | "wal-publication-confirmed"
        | "wal-retirement-confirmed" => {
            assert!(successor);
        },
        _ => unreachable!("validated before opening the volume"),
    }
}

#[cfg(unix)]
fn open_block_replay_volume(
    path: &std::path::Path,
    phase: &str,
    settled: bool,
) -> (Arc<HostedFileVolume>, bool) {
    if settled {
        BEFORE_FOOTER_TEST_HOOK.set(Some(|_, _| {
            panic!("settled volume open tried to repair the footer")
        }));
    }
    let volume = match phase {
        "before"
        | "during"
        | "after"
        | "reopen-settled"
        | "wal-during-publish"
        | "wal-after-publish"
        | "wal-publication-confirmed"
        | "wal-retirement-confirmed" => HostedFileVolume::open_existing_canonical(path).unwrap(),
        _ => HostedFileVolume::open(path).unwrap(),
    };
    if settled {
        BEFORE_FOOTER_TEST_HOOK.set(None);
        if phase.starts_with("wal-") {
            assert_block_replay_wal_retired(volume.as_ref(), phase);
        }
    }
    let retained_wal = phase.starts_with("wal-")
        && match volume.region_len(&VolumeRegion::new(WAL_FILE).unwrap()) {
            Ok(len) => len != 0,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(error) => panic!("read WAL before engine recovery: {error}"),
        };
    match phase {
        "wal-publication-confirmed" => {
            assert_block_reference(
                &block_region_bytes(volume.as_ref(), WAL_FILE),
                "published WAL",
            );
            println!("ASTRID_PUBLISHED_WAL_EXACT=true");
        },
        "wal-retirement-confirmed" => {
            assert_block_replay_wal_retired(volume.as_ref(), phase);
            assert_retired_block_state(volume.as_ref());
        },
        "wal-after-publish" if !settled => {
            if retained_wal {
                let reference = std::env::var_os("ASTRID_TEST_BLOCK_REPLAY_PUBLISHED_WAL").unwrap();
                let observed = block_region_bytes(volume.as_ref(), WAL_FILE);
                assert_eq!(observed, std::fs::read(reference).unwrap());
                println!("ASTRID_PUBLISHED_WAL_EXACT=true");
            } else {
                assert_retired_block_state(volume.as_ref());
            }
        },
        _ => {},
    }
    (volume, retained_wal)
}

fn block_region_bytes(volume: &dyn AstridVolume, name: &str) -> Vec<u8> {
    let region = VolumeRegion::new(name).unwrap();
    let size = usize::try_from(volume.region_len(&region).unwrap()).unwrap();
    assert!(size > 0);
    let mut bytes = vec![0; size];
    assert_eq!(volume.read_region_at(&region, 0, &mut bytes).unwrap(), size);
    bytes
}

#[cfg(unix)]
fn retired_block_state(volume: &dyn AstridVolume) -> Vec<u8> {
    let mut regions = [
        VolumeRegion::new(super::super::ROOT_FILE).unwrap(),
        VolumeRegion::new(super::super::ARENA_FILE).unwrap(),
    ]
    .to_vec();
    regions.extend(volume.list_regions("representations/").unwrap());
    regions.sort_unstable_by(|left, right| left.as_str().cmp(right.as_str()));

    let mut state = Vec::new();
    for region in regions {
        let name = region.as_str().as_bytes();
        let length = volume.region_len(&region).unwrap();
        state.extend_from_slice(&u64::try_from(name.len()).unwrap().to_le_bytes());
        state.extend_from_slice(name);
        state.extend_from_slice(&length.to_le_bytes());
        if length != 0 {
            state.extend_from_slice(&block_region_bytes(volume, region.as_str()));
        }
    }
    state
}

#[cfg(unix)]
#[test]
fn retired_block_reference_covers_the_representation_catalogue() {
    use crate::engine::durable::representations::RepresentationStore;

    let directory = tempfile::tempdir().unwrap();
    let (volume, engine) = open_volume(&directory);
    let (_, seed) = kv_transaction("alice", None, b"canonical seed");
    engine.commit(seed).unwrap();
    engine.close().unwrap();
    let before = retired_block_state(volume.as_ref());

    RepresentationStore::activate_volume(&volume, limits(), ObjectId::new([1; 32]), []).unwrap();
    volume.sync().unwrap();
    let with_catalogue = retired_block_state(volume.as_ref());
    assert_ne!(before, with_catalogue);
    assert_eq!(with_catalogue, retired_block_state(volume.as_ref()));

    let current = VolumeRegion::new("representations/CURRENT").unwrap();
    let length = volume.region_len(&current).unwrap();
    volume.set_region_len(&current, length - 1).unwrap();
    assert_ne!(with_catalogue, retired_block_state(volume.as_ref()));
}

#[cfg(unix)]
fn assert_retired_block_state(volume: &dyn AstridVolume) {
    assert_block_reference(&retired_block_state(volume), "retired canonical state");
    println!("ASTRID_RETIRED_CANONICAL_EXACT=true");
}

#[cfg(unix)]
fn capture_block_reference(
    path: &std::path::Path,
    read: impl FnOnce(&dyn AstridVolume) -> Vec<u8>,
) -> ! {
    let volume = HostedFileVolume::open_existing_canonical(path).unwrap();
    let reference = std::env::var_os("ASTRID_TEST_BLOCK_REPLAY_PREFIX").unwrap();
    std::fs::write(reference, read(volume.as_ref())).unwrap();
    // Keep the reference read from introducing any additional volume publication.
    std::process::exit(0);
}

#[cfg(unix)]
fn assert_block_reference(observed: &[u8], label: &str) {
    let reference = std::env::var_os("ASTRID_TEST_BLOCK_REPLAY_PREFIX").unwrap();
    assert!(
        observed == std::fs::read(reference).unwrap(),
        "{label} differs from the acknowledged bytes"
    );
}

#[cfg(unix)]
fn report_block_replay_root(successor: bool, retained_wal: bool) {
    let root = if successor {
        "successor"
    } else {
        "predecessor"
    };
    println!("ASTRID_WAL_RECOVERED_ROOT={root}");
    println!("ASTRID_WAL_PRESENT_BEFORE_RECOVERY={retained_wal}");
}

#[cfg(unix)]
fn run_tail_trim_block_phase(path: &std::path::Path, phase: &str) {
    let prefix_path = std::env::var_os("ASTRID_TEST_BLOCK_REPLAY_PREFIX").unwrap();
    let wal = VolumeRegion::new(WAL_FILE).unwrap();
    let owner = "alice".to_owned();
    let (committed, first) = kv_transaction(&owner, None, b"retained committed prefix");
    let expected = RootState {
        generation: RootGeneration::new(0),
        commit: committed,
    };
    let (incomplete, second) = kv_transaction(&owner, Some(expected), b"incomplete suffix");
    let volume: Arc<dyn AstridVolume> = HostedFileVolume::open(path).unwrap();
    if phase == "prepare" {
        let engine = DurableEngine::open_volume(
            Arc::clone(&volume),
            TestIdentity,
            Utf8Codec,
            limits(),
            wal_policy(),
        )
        .unwrap();
        assert_eq!(engine.commit(first).unwrap().root(), expected);
        let committed_len = volume.region_len(&wal).unwrap();
        assert!(committed_len > 0);
        let mut prefix = vec![0; usize::try_from(committed_len).unwrap()];
        assert_eq!(
            volume.read_region_at(&wal, 0, &mut prefix).unwrap(),
            prefix.len()
        );
        std::fs::write(prefix_path, prefix).unwrap();
        engine.commit(second).unwrap();
        drop(engine);
        let tail = volume
            .region_len(&wal)
            .unwrap()
            .checked_sub(committed_len)
            .unwrap()
            / 2;
        assert!(tail > 0);
        volume
            .set_region_len(&wal, committed_len.checked_add(tail).unwrap())
            .unwrap();
        volume.sync().unwrap();
        return;
    }
    assert!(matches!(phase, "publish" | "recover" | "settled"));
    if phase == "settled" {
        assert_eq!(volume.region_len(&wal).unwrap(), 0);
    } else {
        let prefix = std::fs::read(prefix_path).unwrap();
        assert!(!prefix.is_empty());
        let mut retained = vec![0; prefix.len()];
        assert_eq!(
            volume.read_region_at(&wal, 0, &mut retained).unwrap(),
            prefix.len()
        );
        assert_eq!(retained, prefix);
    }
    if phase == "publish" {
        volume.sync().unwrap();
        return;
    }
    let engine =
        DurableEngine::open_volume(volume, TestIdentity, Utf8Codec, limits(), wal_policy())
            .unwrap();
    assert_eq!(engine.root(&owner).unwrap(), Some(expected));
    assert_commit_and_child(&engine, committed, b"retained committed prefix");
    assert!(engine.object(incomplete).unwrap().is_none());
}

#[cfg(unix)]
fn journal_replay_reopen_phase(requested_phase: &str) -> (&str, bool) {
    requested_phase
        .strip_suffix("-settled")
        .filter(|phase| phase.starts_with("wal-"))
        .map_or(
            (requested_phase, requested_phase == "reopen-settled"),
            |phase| {
                assert!(matches!(
                    phase,
                    "wal-during-publish" | "wal-after-publish" | "wal-retirement-confirmed"
                ));
                (phase, true)
            },
        )
}

#[cfg(unix)]
fn run_explicit_flush_block_phase(path: &std::path::Path, phase: &str, settled: bool) {
    use crate::storage_model::{ObjectClass, ObjectFormatVersion, ObjectKind, ObjectRecord};

    if settled {
        BEFORE_FOOTER_TEST_HOOK.set(Some(|_, _| {
            panic!("settled explicit-flush reopen tried to repair the footer")
        }));
    }
    let volume = HostedFileVolume::open_existing_canonical(path).unwrap();
    if settled {
        BEFORE_FOOTER_TEST_HOOK.set(None);
    }
    let engine = DurableEngine::open_volume(
        Arc::clone(&volume) as Arc<dyn AstridVolume>,
        TestIdentity,
        Utf8Codec,
        limits(),
        disabled_wal_policy(),
    )
    .unwrap();
    let record = ObjectRecord::new(
        ObjectKind::Evidence,
        ObjectFormatVersion::V1,
        b"explicit durability barrier".to_vec(),
        Vec::new(),
        0,
        ObjectClass::Metadata,
    )
    .unwrap();
    let id = engine.identify(&record);
    if phase == "explicit-flush-write" {
        assert!(engine.object(id).unwrap().is_none());
        assert_eq!(engine.stage_object(&record).unwrap().0, id);
        engine.flush().unwrap();
        std::process::exit(PROCESS_CUT_EXIT);
    }
    let recovered = engine.object(id).unwrap();
    let present = recovered.is_some();
    match phase {
        "explicit-flush-before" => assert!(recovered.is_none()),
        "explicit-flush-during" => assert!(recovered.is_none() || recovered == Some(record)),
        "explicit-flush-after" => assert_eq!(recovered, Some(record)),
        _ => panic!("unknown explicit flush block replay phase: {phase}"),
    }
    for (owner, bytes) in [
        ("alice", b"acknowledged".as_slice()),
        ("bob", b"separate owner".as_slice()),
    ] {
        let (commit, _) = kv_transaction(owner, None, bytes);
        assert_eq!(
            engine.root(&owner.to_owned()).unwrap(),
            Some(RootState {
                generation: RootGeneration::new(0),
                commit
            }),
        );
        assert_commit_and_child(&engine, commit, bytes);
    }
    volume.finish_canonical_recovery().unwrap();
    println!("ASTRID_EXPLICIT_FLUSH_OBJECT_PRESENT={present}");
}

#[cfg(unix)]
fn assert_block_replay_wal_retired(volume: &dyn AstridVolume, phase: &str) {
    match volume.region_len(&VolumeRegion::new(WAL_FILE).unwrap()) {
        Ok(len) => assert_eq!(len, 0),
        Err(error)
            if phase == "wal-during-publish" && error.kind() == std::io::ErrorKind::NotFound => {},
        Err(error) => panic!("read WAL after recovery: {error}"),
    }
}

#[cfg(unix)]
fn prepare_block_replay_phase(path: &std::path::Path, phase: &str) -> bool {
    if phase == "wal-capture-published" {
        capture_block_reference(path, |volume| block_region_bytes(volume, WAL_FILE));
    }
    if phase == "wal-capture-retired-state" {
        capture_block_reference(path, retired_block_state);
    }
    if let Some(mode) = phase.strip_prefix("wal-cut-") {
        assert!(path.is_file(), "the acknowledged volume name must survive");
        assert!(matches!(
            mode,
            "published" | "after-retirement" | "after-tail-trim"
        ));
        run_hosted_wal_process_cut(path, mode);
        return true;
    }
    match phase {
        "seed" => assert!(!path.exists(), "seed requires a fresh volume"),
        "source-retired"
        | "append"
        | "reclaim"
        | "before"
        | "during"
        | "after"
        | "tear-footer"
        | "interrupt-repair"
        | "interrupt-repair-after-write"
        | "reopen-settled"
        | "wal-during-publish"
        | "wal-after-publish"
        | "wal-publication-confirmed"
        | "wal-retirement-confirmed" => {
            assert!(path.is_file(), "the acknowledged volume name must survive");
        },
        _ => panic!("invalid block replay phase: {phase}"),
    }
    run_block_replay_interruption(path, phase)
}

#[cfg(unix)]
fn run_block_replay_interruption(path: &std::path::Path, phase: &str) -> bool {
    if phase == "tear-footer" {
        use std::io::{Read as _, Seek as _, SeekFrom};

        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .unwrap();
        let footer_start = file.seek(SeekFrom::End(-64)).unwrap();
        let mut magic = [0; 8];
        file.read_exact(&mut magic).unwrap();
        assert_eq!(&magic, b"ASTFTR1\0");
        file.set_len(footer_start.strict_add(13)).unwrap();
        file.sync_all().unwrap();
        return true;
    }
    if phase == "interrupt-repair" {
        BEFORE_FOOTER_TEST_HOOK.set(Some(|file, end| {
            assert_eq!(file.metadata().unwrap().len(), end);
            std::process::exit(PROCESS_CUT_EXIT);
        }));
        drop(HostedFileVolume::open_existing_canonical(path).unwrap());
        panic!("canonical open skipped footer repair");
    }
    if phase == "interrupt-repair-after-write" {
        AFTER_FOOTER_TEST_HOOK.set(Some(|file, end| {
            assert_eq!(file.metadata().unwrap().len(), end.strict_add(64));
            std::process::exit(PROCESS_CUT_EXIT);
        }));
        drop(HostedFileVolume::open_existing_canonical(path).unwrap());
        panic!("canonical open skipped the replacement footer write");
    }
    false
}

fn assert_commit_and_child(
    engine: &DurableEngine<String, TestIdentity, Utf8Codec>,
    id: ObjectId,
    expected: &[u8],
) {
    let commit = engine.object(id).unwrap().unwrap();
    assert_eq!(commit.canonical_bytes(), expected);
    let [child] = commit.references() else {
        panic!("expected exactly one child in {id:?}");
    };
    let leaf = engine.object(child.target()).unwrap().unwrap();
    assert_eq!(leaf.canonical_bytes(), expected);
}

#[test]
fn disabled_wal_volume_publishes_index_before_fresh_backend_reopen() {
    let directory = tempfile::tempdir().unwrap();
    let volume_path = directory.path().join("astrid.volume");
    let volume: Arc<dyn AstridVolume> = HostedFileVolume::open(&volume_path).unwrap();
    let engine = DurableEngine::open_volume(
        Arc::clone(&volume),
        TestIdentity,
        Utf8Codec,
        limits(),
        disabled_wal_policy(),
    )
    .unwrap();
    let (commit, tx) = kv_transaction("alice", None, b"indexed-reopen");
    let root = engine.commit(tx).unwrap().root();
    assert_eq!(root.commit, commit);

    // Capture the complete volume while the source backend is still live.
    let snapshot = directory.path().join("snapshot.volume");
    std::fs::copy(&volume_path, &snapshot).unwrap();
    drop(engine);
    drop(volume);

    reset_recovery_arena_scans();
    reset_last_batch_spans();
    let fresh_volume: Arc<dyn AstridVolume> = HostedFileVolume::open(&snapshot).unwrap();
    let fresh = DurableEngine::open_volume(
        fresh_volume,
        TestIdentity,
        Utf8Codec,
        limits(),
        disabled_wal_policy(),
    )
    .unwrap();

    assert_eq!(fresh.root(&"alice".to_owned()).unwrap(), Some(root));
    assert_eq!(fresh.object_count().unwrap(), 2);
    assert_eq!(recovery_arena_scans(), 0);
    assert!(last_batch_spans() > 0);
}

#[test]
fn disabled_wal_index_publication_failure_after_root_append_returns_error() {
    let directory = tempfile::tempdir().unwrap();
    let volume_path = directory.path().join("astrid.volume");
    let volume: Arc<dyn AstridVolume> = HostedFileVolume::open(&volume_path).unwrap();
    let engine = DurableEngine::open_volume(
        Arc::clone(&volume),
        TestIdentity,
        Utf8Codec,
        limits(),
        disabled_wal_policy(),
    )
    .unwrap();
    let (_, first_tx) = kv_transaction("alice", None, b"index-publication-seed");
    let first_root = engine.commit(first_tx).unwrap().root();
    drop(engine);

    let engine = DurableEngine::open_volume_with_faults(
        volume,
        TestIdentity,
        Utf8Codec,
        limits(),
        disabled_wal_policy(),
        Arc::new(FailAt(FaultPoint::BeforeIndexCachePublication)),
    )
    .unwrap();
    let (_, tx) = kv_transaction("alice", Some(first_root), b"index-publication-failure");
    let error = engine.commit(tx).unwrap_err();
    assert!(matches!(
        error,
        DurableError::FaultInjected(FaultPoint::BeforeIndexCachePublication)
    ));
}

#[test]
fn volume_recovery_index_publication_failure_fails_open() {
    let directory = tempfile::tempdir().unwrap();
    let volume_path = directory.path().join("astrid.volume");
    let volume: Arc<dyn AstridVolume> = HostedFileVolume::open(&volume_path).unwrap();
    let engine = DurableEngine::open_volume(
        Arc::clone(&volume),
        TestIdentity,
        Utf8Codec,
        limits(),
        disabled_wal_policy(),
    )
    .unwrap();
    let (_, tx) = kv_transaction("alice", None, b"recovery-index-publication-failure");
    engine.commit(tx).unwrap();
    drop(engine);

    let index_region = crate::volume::VolumeRegion::new(INDEX_FILE).unwrap();
    volume.set_region_len(&index_region, 0).unwrap();
    volume.sync().unwrap();
    let error = DurableEngine::open_volume_with_faults(
        volume,
        TestIdentity,
        Utf8Codec,
        limits(),
        disabled_wal_policy(),
        Arc::new(FailAt(FaultPoint::BeforeIndexCachePublication)),
    )
    .unwrap_err();
    assert!(matches!(
        error,
        DurableError::FaultInjected(FaultPoint::BeforeIndexCachePublication)
    ));
}

const PROCESS_CUT_EXIT: i32 = 86;
const PROCESS_CUT_PATH: &str = "ASTRID_TEST_VOLUME_WAL_PROCESS_CUT_PATH";
const PROCESS_CUT_MODE: &str = "ASTRID_TEST_VOLUME_WAL_PROCESS_CUT_MODE";

struct ExitAfterWalPublication;

impl FaultInjector for ExitAfterWalPublication {
    fn should_fail(&self, point: FaultPoint) -> bool {
        if point == FaultPoint::AfterWalPublication {
            std::process::exit(PROCESS_CUT_EXIT);
        }
        false
    }
}

#[test]
#[ignore = "subprocess entry point for abrupt hosted WAL termination"]
fn hosted_wal_process_cut_child() {
    let path = std::env::var_os(PROCESS_CUT_PATH).unwrap();
    let mode = std::env::var(PROCESS_CUT_MODE).unwrap();
    match mode.as_str() {
        "before-retirement" => WAL_RETIREMENT_TEST_HOOK.set(Some(|retired| {
            if !retired {
                std::process::exit(PROCESS_CUT_EXIT);
            }
        })),
        "after-tail-trim" => CHECKPOINT_TEST_HOOK.set(Some(|stage| {
            if stage == CheckpointStage::ResumeTailTrimmed {
                std::process::exit(PROCESS_CUT_EXIT);
            }
        })),
        "after-truncate" => CHECKPOINT_TEST_HOOK.set(Some(|stage| {
            if stage == CheckpointStage::Truncated {
                std::process::exit(PROCESS_CUT_EXIT);
            }
        })),
        "after-rewind" => CHECKPOINT_TEST_HOOK.set(Some(|stage| {
            if stage == CheckpointStage::Rewound {
                std::process::exit(PROCESS_CUT_EXIT);
            }
        })),
        "before-repair-footer" => BEFORE_FOOTER_TEST_HOOK.set(Some(|file, end| {
            assert_eq!(file.metadata().unwrap().len(), end);
            std::process::exit(PROCESS_CUT_EXIT);
        })),
        "before-retirement-footer" => CHECKPOINT_TEST_HOOK.set(Some(|stage| {
            if stage == CheckpointStage::Rewound {
                // The truncate and rewind have both returned. Arm only for
                // the sync that publishes retirement, after the earlier drain.
                BEFORE_FOOTER_TEST_HOOK.set(Some(|file, end| {
                    assert_eq!(file.metadata().unwrap().len(), end);
                    std::process::exit(PROCESS_CUT_EXIT);
                }));
            }
        })),
        "after-retirement-footer" => CHECKPOINT_TEST_HOOK.set(Some(|stage| {
            if stage == CheckpointStage::Rewound {
                AFTER_FOOTER_TEST_HOOK.set(Some(|file, end| {
                    // This hook runs before the final flush. The complete
                    // footer should be visible on this live filesystem.
                    assert_eq!(file.metadata().unwrap().len(), end.strict_add(64));
                    std::process::exit(PROCESS_CUT_EXIT);
                }));
            }
        })),
        "after-retirement" => WAL_RETIREMENT_TEST_HOOK.set(Some(|retired| {
            if retired {
                std::process::exit(PROCESS_CUT_EXIT);
            }
        })),
        _ => {},
    }
    let volume: Arc<dyn AstridVolume> = HostedFileVolume::open(path).unwrap();
    assert_ne!(
        mode, "before-repair-footer",
        "cold open skipped footer repair"
    );
    let engine = match mode.as_str() {
        "published" | "watermark-published" => DurableEngine::open_volume_with_faults(
            volume,
            TestIdentity,
            Utf8Codec,
            limits(),
            wal_policy(),
            Arc::new(ExitAfterWalPublication),
        ),
        "acknowledged"
        | "before-retirement"
        | "after-tail-trim"
        | "after-truncate"
        | "after-rewind"
        | "before-retirement-footer"
        | "after-retirement-footer"
        | "after-retirement" => {
            DurableEngine::open_volume(volume, TestIdentity, Utf8Codec, limits(), wal_policy())
        },
        _ => panic!("invalid child cut mode"),
    }
    .unwrap();
    if mode == "watermark-published" {
        publish_watermark_until_process_cut(engine);
    }
    assert!(
        mode == "published" || mode == "acknowledged",
        "recovery retirement cut was never reached"
    );
    let owner = "alice".to_owned();
    let base = engine.root(&owner).unwrap().unwrap();
    let (_, tx) = kv_transaction(&owner, Some(base), b"after process cut");
    engine.commit(tx).unwrap();
    assert_eq!(mode, "acknowledged", "publication cut was never reached");
    std::process::exit(PROCESS_CUT_EXIT);
}

#[test]
fn hosted_wal_survives_process_exit_during_commit_and_recovery() {
    for mode in [
        "published",
        "acknowledged",
        "before-retirement",
        "after-truncate",
        "after-rewind",
        "before-retirement-footer",
        "after-retirement-footer",
        "after-retirement",
    ] {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("astrid.volume");
        let (volume, engine) = open_volume(&directory);
        let owner = "alice".to_owned();
        let (_, seed) = kv_transaction(&owner, None, b"seed");
        let previous = engine.commit(seed).unwrap().root();
        let (peer_id, peer) = kv_transaction("bob", None, b"separate owner");
        let peer_root = engine.commit(peer).unwrap().root();
        let (expected, _) = kv_transaction(&owner, Some(previous), b"after process cut");
        engine.close().unwrap();
        drop(engine);
        drop(volume);

        let during_recovery = !matches!(mode, "published" | "acknowledged");
        if during_recovery {
            run_hosted_wal_process_cut(&path, "published");
        }
        run_hosted_wal_process_cut(&path, mode);

        if mode == "before-retirement-footer" {
            let stable_records = std::fs::read(&path).unwrap();
            for _ in 0..2 {
                run_hosted_wal_process_cut(&path, "before-repair-footer");
                assert_eq!(std::fs::read(&path).unwrap(), stable_records);
            }
        }

        let wal = VolumeRegion::new(WAL_FILE).unwrap();
        if during_recovery {
            let volume = HostedFileVolume::open(&path).unwrap();
            assert_eq!(
                volume.region_len(&wal).unwrap() == 0,
                matches!(
                    mode,
                    "before-retirement-footer" | "after-retirement-footer" | "after-retirement"
                ),
                "{mode}: fresh open must observe the committed retirement boundary"
            );
        }

        for restart in 0..2 {
            let volume: Arc<dyn AstridVolume> = HostedFileVolume::open(&path).unwrap();
            let engine = DurableEngine::open_volume(
                Arc::clone(&volume),
                TestIdentity,
                Utf8Codec,
                limits(),
                wal_policy(),
            )
            .unwrap();
            assert_eq!(
                engine.root(&owner).unwrap().unwrap().commit,
                expected,
                "{mode}, restart {restart}"
            );
            assert_eq!(
                engine.root(&"bob".to_owned()).unwrap(),
                Some(peer_root),
                "{mode}, restart {restart}"
            );
            assert!(engine.object(expected).unwrap().is_some());
            assert!(engine.object(peer_id).unwrap().is_some());
            assert_eq!(
                volume.region_len(&wal).unwrap(),
                0,
                "{mode}, restart {restart}"
            );
        }
    }
}

fn run_hosted_wal_process_cut(path: &std::path::Path, mode: &str) {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "engine::durable::wal::volume_crash_tests::hosted_wal_process_cut_child",
        ])
        .env(PROCESS_CUT_PATH, path)
        .env(PROCESS_CUT_MODE, mode)
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(PROCESS_CUT_EXIT),
        "{mode}: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

#[test]
fn hosted_wal_recovers_every_prefix_of_retirement_publication() {
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("astrid.volume");
    let (volume, engine) = open_volume(&directory);
    let owner = "alice".to_owned();
    let (_, seed) = kv_transaction(&owner, None, b"seed");
    let previous = engine.commit(seed).unwrap().root();
    let (peer_id, peer) = kv_transaction("bob", None, b"separate owner");
    let peer_root = engine.commit(peer).unwrap().root();
    let (expected, _) = kv_transaction(&owner, Some(previous), b"after process cut");
    engine.close().unwrap();
    drop(engine);
    drop(volume);

    run_hosted_wal_process_cut(&source, "published");
    run_hosted_wal_process_cut(&source, "before-retirement");

    // The first recovery folded the WAL and validated roots, then stopped
    // before retiring the WAL. Use that exact image as the old commit.
    let old = std::fs::read(&source).unwrap();
    let wal = VolumeRegion::new(WAL_FILE).unwrap();
    let reference = directory.path().join("retired.volume");
    std::fs::write(&reference, &old).unwrap();
    let volume = HostedFileVolume::open(&reference).unwrap();
    assert!(volume.region_len(&wal).unwrap() > 0);
    let root_bytes = block_region_bytes(volume.as_ref(), super::super::ROOT_FILE);
    let arena_bytes = block_region_bytes(volume.as_ref(), super::super::ARENA_FILE);
    volume.set_region_len(&wal, 0).unwrap();
    volume.sync().unwrap();
    let retired = std::fs::read(&reference).unwrap();
    drop(volume);

    let footer_start = retired
        .windows(b"ASTFTR1\0".len())
        .rposition(|window| window == b"ASTFTR1\0")
        .expect("retirement image has a footer");
    let mut footer_first = old.clone();
    footer_first.resize(retired.len(), 0);
    footer_first[footer_start..].copy_from_slice(&retired[footer_start..]);

    let reordered = directory.path().join("retirement-footer-first.volume");
    std::fs::write(&reordered, &footer_first).unwrap();
    let error = HostedFileVolume::open(&reordered)
        .expect_err("the new footer cannot authenticate the missing retirement records");
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    assert_eq!(std::fs::read(&reordered).unwrap(), footer_first);

    let start = old
        .iter()
        .zip(&retired)
        .position(|(before, after)| before != after)
        .unwrap();
    assert!(start < old.len() && old.len() < retired.len());

    let cut = directory.path().join("partial-retirement.volume");
    let mut saw_published_wal = false;
    let mut saw_retired_wal = false;
    for end in start..=retired.len() {
        let mut image = old.clone();
        image.resize(old.len().max(end), 0);
        image[start..end].copy_from_slice(&retired[start..end]);
        std::fs::write(&cut, image).unwrap();

        let opened = HostedFileVolume::open(&cut)
            .unwrap_or_else(|error| panic!("retirement prefix ending at {end}: {error}"));
        assert_eq!(
            block_region_bytes(opened.as_ref(), super::super::ROOT_FILE),
            root_bytes,
            "root journal before engine recovery at retirement prefix {end}"
        );
        assert_eq!(
            block_region_bytes(opened.as_ref(), super::super::ARENA_FILE),
            arena_bytes,
            "object arena before engine recovery at retirement prefix {end}"
        );
        let wal_len = opened.region_len(&wal).unwrap();
        saw_published_wal |= wal_len > 0;
        saw_retired_wal |= wal_len == 0;
        let volume: Arc<dyn AstridVolume> = opened;
        let engine = DurableEngine::open_volume(
            Arc::clone(&volume),
            TestIdentity,
            Utf8Codec,
            limits(),
            wal_policy(),
        )
        .unwrap_or_else(|error| panic!("recover retirement prefix ending at {end}: {error}"));
        assert_eq!(
            engine.root(&owner).unwrap().unwrap().commit,
            expected,
            "prefix ending at {end}"
        );
        assert_eq!(
            engine.root(&"bob".to_owned()).unwrap(),
            Some(peer_root),
            "prefix ending at {end}"
        );
        assert!(engine.object(expected).unwrap().is_some());
        assert!(engine.object(peer_id).unwrap().is_some());
        assert_eq!(
            volume.region_len(&wal).unwrap(),
            0,
            "prefix ending at {end}"
        );
    }
    assert!(saw_published_wal && saw_retired_wal);
}
