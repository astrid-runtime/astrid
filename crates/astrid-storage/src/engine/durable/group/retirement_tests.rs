use super::super::tests::{open, transaction};
#[test]
fn active_commit_group_cannot_transfer_authority() {
    let directory = tempfile::tempdir().unwrap();
    let engine = open(directory.path());
    engine.commit_group.lock().leader_active = true;
    assert!(engine.handoff_for_retirement().is_err());
    engine.commit_group.lock().leader_active = false;
    let (_, transaction) = transaction("agent", None, b"still writable");
    engine.commit(transaction).unwrap();
    engine.handoff_for_retirement().unwrap().close().unwrap();
}

#[test]
fn wal_descriptor_stays_with_the_delivered_commit_outcome() {
    use super::super::tests::{TestIdentity, Utf8Codec, limits};
    use super::super::{DurableEngine, group_tests::wal_policy};

    let directory = tempfile::tempdir().unwrap();
    let engine = DurableEngine::open_with_policy(
        directory.path(),
        TestIdentity,
        Utf8Codec,
        limits(),
        wal_policy(),
    )
    .unwrap();

    let mut descriptors = Vec::new();
    for principal in ["alice", "bob"] {
        let (commit, transaction) = transaction(principal, None, principal.as_bytes());
        let (outcome, descriptor) = engine.commit_inner(transaction, None).unwrap().into_parts();
        assert_eq!(outcome.root().commit, commit);
        let Some(super::receipt::Publication::Wal(descriptor)) = descriptor else {
            panic!("expected transaction WAL provenance");
        };
        descriptors.push(descriptor);
    }

    let bytes = std::fs::read(directory.path().join(super::super::WAL_FILE)).unwrap();
    super::super::wal::assert_acknowledged_descriptors(
        bytes,
        TestIdentity,
        Utf8Codec,
        &descriptors,
    );
}

#[test]
fn wal_commit_has_no_canonical_journal_offset() {
    use super::super::tests::{TestIdentity, Utf8Codec, limits};
    use super::super::{DurableEngine, group_tests::wal_policy};

    let directory = tempfile::tempdir().unwrap();
    let engine = DurableEngine::open_with_policy(
        directory.path(),
        TestIdentity,
        Utf8Codec,
        limits(),
        wal_policy(),
    )
    .unwrap();
    let (commit, transaction) = transaction("agent", None, b"wal publication");
    let (outcome, offset) = engine.commit_with_journal_offset(transaction).unwrap();
    assert_eq!(outcome.root().commit, commit);
    assert_eq!(offset, None);
}

#[test]
fn root_journal_receipts_match_the_recovered_owner_offsets() {
    use super::super::tests::{TestIdentity, Utf8Codec, limits};
    use super::super::{File, PersistentObjectIdentity, ROOT_FILE, recover_root_history};
    use std::collections::BTreeMap;

    let directory = tempfile::tempdir().unwrap();
    let engine = open(directory.path());
    let mut expected = BTreeMap::new();
    for principal in ["alice", "bob", "alice"] {
        let prior = expected.get(principal).map(|&(root, _)| root);
        let (commit, transaction) = transaction(principal, prior, principal.as_bytes());
        let (outcome, offset) = engine.commit_with_journal_offset(transaction).unwrap();
        assert_eq!(outcome.root().commit, commit);
        let offset = offset.expect("journal commit preserves its canonical frame offset");
        expected.insert(principal.to_owned(), (outcome.root(), offset));
    }
    engine.close().unwrap();
    let journal = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(directory.path().join(ROOT_FILE))
        .unwrap();
    let mut journal = File::native(journal);
    let recovered =
        recover_root_history(&mut journal, &Utf8Codec, TestIdentity.scheme(), limits()).unwrap();
    assert_eq!(recovered, expected);
}
