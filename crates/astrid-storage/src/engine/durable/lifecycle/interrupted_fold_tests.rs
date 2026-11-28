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
