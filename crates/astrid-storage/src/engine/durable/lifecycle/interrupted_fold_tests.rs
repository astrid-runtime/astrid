//! Recovery after the canonical fold is durable and before the WAL is truncated.

use std::{io::Read, num::NonZeroU64, path::Path, process::Command};

use super::super::{ROOT_FILE, ROOT_MAGIC, WAL_FILE, format, roots};
use crate::engine::durable::tests::{TestEngine, TestIdentity, Utf8Codec, limits, transaction};
use crate::engine::{DurableEnginePolicy, TransactionWalPolicy};
use crate::volume::HostedFileVolume;

const VERIFY_REOPENED: &str = "ASTRID_TEST_VERIFY_REOPENED";
const AFTER_RECOVERY: i32 = 77;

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

fn stored_file(directory: &Path, volume: bool, name: &'static str) -> super::super::File {
    use super::super::File;
    if volume {
        let media = HostedFileVolume::open(directory.join("store.volume")).unwrap();
        File::volume(media, name, false).unwrap()
    } else {
        File::native(std::fs::File::open(directory.join(name)).unwrap())
    }
}

#[test]
fn restart_after_folding_interleaved_owner_generations() {
    const STORE: &str = "ASTRID_TEST_INTERRUPTED_FOLD_DIRECTORY";
    const VOLUME: &str = "ASTRID_TEST_INTERRUPTED_FOLD_VOLUME";
    const SUCCESSOR: &str = "ASTRID_TEST_INTERRUPTED_FOLD_SUCCESSOR";
    const AFTER_FOLD: i32 = 76;
    if let Some(directory) = std::env::var_os(STORE) {
        let engine = open(Path::new(&directory), std::env::var_os(VOLUME).is_some());
        if std::env::var_os(VERIFY_REOPENED).is_some() {
            check_live_roots(&engine, std::env::var_os(SUCCESSOR).is_some());
            std::process::exit(AFTER_RECOVERY);
        }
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
        let alice = commit("alice", Some(alice), b"alice third");
        let mut inner = engine.inner.lock();
        let shared = inner.representations.clone();
        let mut representations = super::super::checkpoint_worker::lock_live_representations(
            shared.as_ref(),
            engine.lifecycle.as_ref(),
        )
        .unwrap();
        let stabilized = engine
            .fold_pending_wal(&mut inner, representations.as_deref_mut())
            .unwrap();
        drop(stabilized);
        drop(representations);
        drop(inner);
        if std::env::var_os(SUCCESSOR).is_some() {
            commit("alice", Some(alice), b"alice fourth");
        }
        // Exit with both durable images present. Running Drop or close could retire the WAL.
        std::process::exit(AFTER_FOLD);
    }
    for (volume, successor) in [(false, false), (true, false), (false, true), (true, true)] {
        let directory = tempfile::tempdir().unwrap();
        let name = std::thread::current().name().unwrap().to_owned();
        let mut child = Command::new(std::env::current_exe().unwrap());
        child
            .args(["--exact", &name])
            .env(STORE, directory.path())
            .env_remove(VOLUME)
            .env_remove(SUCCESSOR)
            .env_remove(VERIFY_REOPENED);
        if successor {
            child.env(SUCCESSOR, "1");
        }
        if volume {
            child.env(VOLUME, "1");
        }
        assert_eq!(child.status().unwrap().code(), Some(AFTER_FOLD));
        check_reopened(directory.path(), volume, successor, child);
    }
}

fn check_reopened(directory: &Path, volume: bool, successor: bool, mut child: Command) {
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
    let file = |name| stored_file(directory, volume, name);
    let journal = || {
        let mut image = Vec::new();
        file(ROOT_FILE).read_to_end(&mut image).unwrap();
        image
    };
    let mut expected_image = journal();
    let logged = super::super::wal::committed_roots_for_test(file(WAL_FILE));
    let mut expected = vec![
        ("alice".to_owned(), None, state(0, first_alice)),
        ("bob".to_owned(), None, state(0, first_bob)),
        (
            "alice".to_owned(),
            Some(state(0, first_alice)),
            state(1, second_alice),
        ),
        (
            "bob".to_owned(),
            Some(state(0, first_bob)),
            state(1, second_bob),
        ),
        (
            "alice".to_owned(),
            Some(state(1, second_alice)),
            state(2, third_alice),
        ),
    ];
    if successor {
        let prior = Some(state(2, third_alice));
        let next = state(3, transaction("alice", None, b"alice fourth").0);
        expected.push(("alice".to_owned(), prior, next));
        let bytes = roots::encode_root_record(
            super::super::tests::TEST_IDENTITY_SCHEME,
            b"alice",
            prior,
            next,
        )
        .unwrap();
        let length = u64::try_from(bytes.len()).unwrap();
        let sum = format::frame_checksum(ROOT_MAGIC, length, &bytes);
        expected_image.extend(format::frame_header(ROOT_MAGIC, length, sum));
        expected_image.extend(bytes);
    }
    assert_eq!(logged, expected);
    // A fresh process runs recovery and then exits without closing the engine.
    // Reopen the media again to observe what startup itself made durable.
    child.env(VERIFY_REOPENED, "1");
    assert_eq!(child.status().unwrap().code(), Some(AFTER_RECOVERY));
    assert_eq!(file(WAL_FILE).metadata().unwrap().len(), 0);
    assert_eq!(journal(), expected_image);
}

fn check_live_roots(reopened: &TestEngine, successor: bool) {
    let alice = if successor {
        (3, b"alice fourth".as_slice())
    } else {
        (2, b"alice third".as_slice())
    };
    for (owner, generation, data) in [("alice", alice.0, alice.1), ("bob", 1, b"bob second")] {
        let latest = reopened.root(&owner.to_owned()).unwrap().unwrap();
        assert_eq!(latest.generation.get(), generation);
        assert_eq!(latest.commit, transaction(owner, None, data).0);
    }
}
