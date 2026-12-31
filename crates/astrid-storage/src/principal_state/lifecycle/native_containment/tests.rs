use super::*;
use crate::principal_state::RuntimeLifecycleGuard;
use astrid_core::dirs::AstridHome;

#[test]
fn missing_journal_recovers_without_observing_or_publishing() {
    let fixture = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(fixture.path().join("home"));
    let lifecycle = RuntimeLifecycleGuard::acquire(&home).unwrap();
    let journal = lifecycle.native_containment_journal().unwrap();

    journal
        .reconcile(|_| panic!("missing authority has no observable scope"))
        .unwrap();
    for name in [LIVE, STAGING] {
        let error = journal.directory.symlink_metadata(name).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }
}

#[test]
fn complete_recovery_preserves_reset_failure_and_leaves_an_empty_journal_untouched() {
    let fixture = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(fixture.path().join("home"));
    let lifecycle = RuntimeLifecycleGuard::acquire(&home).unwrap();
    let journal = lifecycle.native_containment_journal().unwrap();
    let record = NativeContainmentRecord::from_bytes([1; 48]);
    journal.publish(record).unwrap();
    let committed = journal.directory.read(LIVE).unwrap();

    journal.directory.create_dir(STAGING).unwrap();
    assert!(journal.reconcile(|scope| Ok(scope == record)).is_err());
    assert_eq!(journal.directory.read(LIVE).unwrap(), committed);

    journal.directory.remove_dir(STAGING).unwrap();
    journal.reconcile(|scope| Ok(scope == record)).unwrap();
    assert_eq!(journal.directory.read(LIVE).unwrap(), HEADER);

    journal.directory.create_dir(STAGING).unwrap();
    journal
        .reconcile(|_| panic!("an empty journal has no scope to observe"))
        .unwrap();
    assert_eq!(journal.directory.read(LIVE).unwrap(), HEADER);
}

#[test]
fn blocked_recovery_retains_every_record_until_all_are_quiescent() {
    let fixture = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(fixture.path().join("home"));
    let first = NativeContainmentRecord::from_bytes([1; 48]);
    let second = NativeContainmentRecord::from_bytes([2; 48]);
    {
        let lifecycle = RuntimeLifecycleGuard::acquire(&home).unwrap();
        let journal = lifecycle.native_containment_journal().unwrap();
        journal.publish(first).unwrap();
        journal.publish(second).unwrap();
        journal.publish(first).unwrap();

        // A crashed writer may leave incomplete preparatory data beside the
        // committed journal. Startup only opens the committed generation.
        journal.directory.write(STAGING, b"partial").unwrap();
    }

    let lifecycle = RuntimeLifecycleGuard::acquire(&home).unwrap();
    let journal = lifecycle.native_containment_journal().unwrap();
    let error = journal.reconcile(|record| Ok(record == first)).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    let error = journal
        .reconcile(|record| {
            if record == first {
                Ok(true)
            } else {
                Err(io::Error::other("host observation failed"))
            }
        })
        .unwrap_err();
    assert_eq!(error.to_string(), "host observation failed");
    let mut seen = Vec::new();
    journal
        .reconcile(|record| {
            seen.push(record);
            Ok(true)
        })
        .unwrap();
    assert_eq!(seen, [first, second]);
    journal
        .reconcile(|_| panic!("retired journal still contains a record"))
        .unwrap();
}

#[test]
fn retire_one_scope_preserves_every_other_record_in_order() {
    let fixture = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(fixture.path().join("home"));
    let lifecycle = RuntimeLifecycleGuard::acquire(&home).unwrap();
    let journal = lifecycle.native_containment_journal().unwrap();
    let first = NativeContainmentRecord::from_bytes([1; 48]);
    let retired = NativeContainmentRecord::from_bytes([2; 48]);
    let mut neighbor = [2; 48];
    neighbor[47] = 3;
    let neighbor = NativeContainmentRecord::from_bytes(neighbor);
    for record in [first, retired, neighbor] {
        journal.publish(record).unwrap();
    }
    journal.retire_quiescent(neighbor, |_| Ok(false)).unwrap();
    assert!(
        journal
            .retire_quiescent(neighbor, |_| Err(io::Error::other("uncertain scope")))
            .is_err()
    );
    journal
        .retire_quiescent(retired, |observed| Ok(observed == retired))
        .unwrap();
    journal
        .retire_quiescent(retired, |_| panic!("absent scope should not be observed"))
        .unwrap();
    let expected = [HEADER.as_slice(), first.as_bytes(), neighbor.as_bytes()].concat();
    assert_eq!(journal.directory.read(LIVE).unwrap(), expected);
}

#[test]
fn malformed_authority_cannot_be_replaced_by_a_new_launch() {
    let fixture = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(fixture.path().join("home"));
    let lifecycle = RuntimeLifecycleGuard::acquire(&home).unwrap();
    let journal = lifecycle.native_containment_journal().unwrap();
    let record = NativeContainmentRecord::from_bytes([1; 48]);
    journal.publish(record).unwrap();
    let corrupt = [HEADER.as_slice(), record.as_bytes(), &[2; 47]].concat();
    journal.directory.write(LIVE, &corrupt).unwrap();
    assert!(journal.publish(record).is_err());
    assert_eq!(journal.directory.read(LIVE).unwrap(), corrupt);

    let mut observed = Vec::new();
    let error = journal
        .reconcile(|record| {
            observed.push(record);
            Ok(true)
        })
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    assert_eq!(observed, [record]);
    assert_eq!(journal.directory.read(LIVE).unwrap(), corrupt);
}

#[test]
fn journal_holder_retains_the_exact_lifecycle_lock() {
    let fixture = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(fixture.path().join("home"));
    let lifecycle = RuntimeLifecycleGuard::acquire(&home).unwrap();
    let journal = Arc::new(lifecycle.native_containment_journal().unwrap());
    let background = Arc::clone(&journal);
    drop(lifecycle);
    drop(journal);
    assert!(matches!(
        RuntimeLifecycleGuard::acquire(&home),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock
    ));
    drop(background);
    assert!(RuntimeLifecycleGuard::acquire(&home).is_ok());
}

#[test]
fn independent_handles_cannot_lose_concurrent_launch_records() {
    let fixture = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(fixture.path().join("home"));
    let lifecycle = RuntimeLifecycleGuard::acquire(&home).unwrap();
    let first = lifecycle.native_containment_journal().unwrap();
    let second = lifecycle.native_containment_journal().unwrap();

    let start = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            start.wait();
            for value in 1..=8 {
                first
                    .publish(NativeContainmentRecord::from_bytes([value; 48]))
                    .unwrap();
            }
        });
        scope.spawn(|| {
            start.wait();
            for value in 9..=16 {
                second
                    .publish(NativeContainmentRecord::from_bytes([value; 48]))
                    .unwrap();
            }
        });
    });

    let mut observed = Vec::new();
    first
        .reconcile(|record| {
            observed.push(record.as_bytes()[0]);
            Ok(true)
        })
        .unwrap();
    observed.sort_unstable();
    assert_eq!(observed, (1..=16).collect::<Vec<_>>());
}

#[test]
fn abrupt_writer_exit_leaves_committed_evidence_for_the_next_owner() {
    let fixture = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(fixture.path().join("first").join("second").join("home"));
    let control = home.lifecycle_lock_path().unwrap();
    let control = control.parent().unwrap();
    assert!(!control.parent().unwrap().exists());
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "principal_state::lifecycle::native_containment::tests::abrupt_writer_fixture",
            "--quiet",
        ])
        .env("ASTRID_CONTAINMENT_WRITER_FIXTURE", home.root())
        .env_remove("ASTRID_RUN_DIR")
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(71));
    assert!(control.join(LIVE).is_file());

    let lifecycle = RuntimeLifecycleGuard::acquire(&home).unwrap();
    let journal = lifecycle.native_containment_journal().unwrap();
    let record = NativeContainmentRecord::from_bytes([17; 48]);
    assert_eq!(
        journal
            .reconcile(|prior| {
                assert_eq!(prior, record);
                Ok(false)
            })
            .unwrap_err()
            .kind(),
        io::ErrorKind::WouldBlock,
    );
    let mut seen = Vec::new();
    journal
        .reconcile(|prior| {
            seen.push(prior);
            Ok(true)
        })
        .unwrap();
    assert_eq!(seen, [record]);
}

#[test]
fn abrupt_writer_fixture() {
    let Some(home) = std::env::var_os("ASTRID_CONTAINMENT_WRITER_FIXTURE") else {
        return;
    };
    let lifecycle = RuntimeLifecycleGuard::acquire(&AstridHome::from_path(home)).unwrap();
    let journal = lifecycle.native_containment_journal().unwrap();
    journal
        .publish(NativeContainmentRecord::from_bytes([17; 48]))
        .unwrap();
    journal
        .directory
        .write(STAGING, b"abandoned write")
        .unwrap();
    std::process::exit(71);
}

#[test]
#[ignore = "requires a disposable filesystem image for each replay"]
fn containment_journal_block_replay() {
    use policy::RecordReader as _;

    let home = AstridHome::from_path(std::path::PathBuf::from(
        std::env::var_os("ASTRID_TEST_CONTAINMENT_REPLAY_HOME").unwrap(),
    ));
    let phase = std::env::var("ASTRID_TEST_BLOCK_REPLAY_PHASE").unwrap();
    if phase == "containment-first" {
        assert!(!home.root().parent().unwrap().exists());
    }
    let lifecycle = RuntimeLifecycleGuard::acquire(&home).unwrap();
    let journal = lifecycle.native_containment_journal().unwrap();
    let first = NativeContainmentRecord::from_bytes([17; 48]);
    let second = NativeContainmentRecord::from_bytes([29; 48]);
    match phase.as_str() {
        "containment-first" => journal.publish(first).unwrap(),
        "containment-append" => journal.publish(second).unwrap(),
        "containment-retire" => journal
            .retire_quiescent(second, |record| Ok(record == second))
            .unwrap(),
        "containment-reset" => {
            let mut seen = Vec::new();
            journal
                .reconcile(|record| {
                    seen.push(record);
                    Ok(record == first)
                })
                .unwrap();
            assert_eq!(seen, [first]);
        },
        expectation => {
            let mut reader = journal.committed_records().unwrap();
            let mut records = Vec::new();
            while let Some(prefix) = reader.first().unwrap() {
                let mut bytes = [prefix; 48];
                bytes[1..].copy_from_slice(&reader.remainder().unwrap());
                records.push(NativeContainmentRecord::from_bytes(bytes));
            }
            match expectation {
                "containment-empty" => {
                    assert_eq!(records.len(), 0);
                    assert_eq!(
                        journal.directory.symlink_metadata(LIVE).unwrap_err().kind(),
                        io::ErrorKind::NotFound
                    );
                },
                "containment-cleared" => {
                    assert_eq!(records.len(), 0);
                    assert_eq!(journal.directory.read(LIVE).unwrap(), HEADER);
                },
                "containment-during-first" => {
                    if records.is_empty() {
                        assert_eq!(
                            journal.directory.symlink_metadata(LIVE).unwrap_err().kind(),
                            io::ErrorKind::NotFound
                        );
                    } else {
                        assert_eq!(records, [first]);
                    }
                },
                "containment-during-reset" => {
                    if records.is_empty() {
                        assert_eq!(journal.directory.read(LIVE).unwrap(), HEADER);
                    } else {
                        assert_eq!(records, [first]);
                    }
                },
                "containment-first-retained" => assert_eq!(records, [first]),
                "containment-during-replace" => {
                    assert!(records == [first] || records == [first, second]);
                },
                "containment-both-retained" => assert_eq!(records, [first, second]),
                _ => panic!("unknown containment replay expectation {expectation}"),
            }
            drop(reader);
            if records.is_empty() {
                journal
                    .reconcile(|_| panic!("empty journal has no scope"))
                    .unwrap();
            } else {
                let error = journal
                    .reconcile(|record| {
                        assert_eq!(record, first);
                        Ok(false)
                    })
                    .unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
            }
            println!("ASTRID_CONTAINMENT_RECORDS={}", records.len());
        },
    }
}
