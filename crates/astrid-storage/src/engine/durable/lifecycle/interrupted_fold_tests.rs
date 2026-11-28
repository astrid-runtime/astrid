//! Recovery after the canonical fold is durable and before the WAL is truncated.

use std::{num::NonZeroU64, path::Path, process::Command};

use crate::engine::durable::tests::{TestEngine, TestIdentity, Utf8Codec, limits, transaction};
use crate::engine::{DurableEnginePolicy, TransactionWalPolicy};
use crate::volume::HostedFileVolume;

fn open(directory: &Path, volume: bool) -> TestEngine {
    let policy = DurableEnginePolicy::default()
        .with_transaction_wal(TransactionWalPolicy::enabled(NonZeroU64::MAX));
    if volume {
        let media = HostedFileVolume::open(directory.join("store.volume")).unwrap();
        TestEngine::open_volume(media, TestIdentity, Utf8Codec, limits(), policy).unwrap()
    } else {
        TestEngine::open_with_policy(directory, TestIdentity, Utf8Codec, limits(), policy).unwrap()
    }
}

fn wal_file(directory: &Path, volume: bool) -> super::super::File {
    use super::super::{File, WAL_FILE};
    if volume {
        let media = HostedFileVolume::open(directory.join("store.volume")).unwrap();
        File::volume(media, WAL_FILE, false).unwrap()
    } else {
        File::native(std::fs::File::open(directory.join(WAL_FILE)).unwrap())
    }
}

#[test]
fn restart_after_folding_interleaved_owner_generations() {
    const STORE: &str = "ASTRID_TEST_INTERRUPTED_FOLD_DIRECTORY";
    const VOLUME: &str = "ASTRID_TEST_INTERRUPTED_FOLD_VOLUME";
    const AFTER_FOLD: i32 = 76;
    if let Some(directory) = std::env::var_os(STORE) {
        let engine = open(Path::new(&directory), std::env::var_os(VOLUME).is_some());
        let commit = |owner, prior, data: &[u8]| {
            engine
                .commit(transaction(owner, prior, data).1)
                .unwrap()
                .root()
        };
        let alice = commit("alice", None, b"alice first");
        let bob = commit("bob", None, b"bob first");
        let alice = commit("alice", Some(alice), b"alice second");
        commit("bob", Some(bob), b"bob second");
        commit("alice", Some(alice), b"alice third");
        let mut inner = engine.inner.lock();
        let shared = inner.representations.clone();
        let mut representations = super::super::checkpoint_worker::lock_live_representations(
            shared.as_ref(),
            engine.lifecycle.as_ref(),
        )
        .unwrap();
        let _stabilized = engine
            .fold_pending_wal(&mut inner, representations.as_deref_mut(), &engine.wal)
            .unwrap();
        // Exit with both durable images present. Running Drop or close could retire the WAL.
        std::process::exit(AFTER_FOLD);
    }
    for volume in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let name = std::thread::current().name().unwrap().to_owned();
        let mut child = Command::new(std::env::current_exe().unwrap());
        child
            .args(["--exact", &name])
            .env(STORE, directory.path())
            .env_remove(VOLUME);
        if volume {
            child.env(VOLUME, "1");
        }
        assert_eq!(child.status().unwrap().code(), Some(AFTER_FOLD));
        // Check the durable prefix after the child has exited and before a fresh
        // engine can retire it. Compare each committed WAL predecessor as well
        // as the generation and immutable commit named by that transition.
        let first_alice = transaction("alice", None, b"alice first").0;
        let first_bob = transaction("bob", None, b"bob first").0;
        let second_alice = transaction("alice", None, b"alice second").0;
        let second_bob = transaction("bob", None, b"bob second").0;
        let third_alice = transaction("alice", None, b"alice third").0;
        let state = |generation, commit| crate::storage_model::RootState {
            generation: crate::storage_model::RootGeneration::new(generation),
            commit,
        };
        let logged =
            super::super::wal::committed_roots_for_test(wal_file(directory.path(), volume));
        assert_eq!(
            logged,
            [
                ("alice".to_owned(), None, state(0, first_alice)),
                ("bob".to_owned(), None, state(0, first_bob)),
                (
                    "alice".to_owned(),
                    Some(state(0, first_alice)),
                    state(1, second_alice)
                ),
                (
                    "bob".to_owned(),
                    Some(state(0, first_bob)),
                    state(1, second_bob)
                ),
                (
                    "alice".to_owned(),
                    Some(state(1, second_alice)),
                    state(2, third_alice)
                ),
            ]
        );
        let reopened = open(directory.path(), volume);
        for (owner, generation, data) in [
            ("alice", 2, b"alice third".as_slice()),
            ("bob", 1, b"bob second"),
        ] {
            let latest = reopened.root(&owner.to_owned()).unwrap().unwrap();
            assert_eq!(latest.generation.get(), generation);
            assert_eq!(latest.commit, transaction(owner, None, data).0);
        }
    }
}
