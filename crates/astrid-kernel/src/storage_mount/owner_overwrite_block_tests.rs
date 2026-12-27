//! Drive one real native owner overwrite on a replayable root-journal volume.
use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires an isolated scratch volume from the Linux block replay harness"]
async fn owner_overwrite_journal_block_replay() {
    let root = PathBuf::from(std::env::var_os("ASTRID_TEST_OWNER_REPLAY_HOME").unwrap());
    let phase = std::env::var("ASTRID_TEST_BLOCK_REPLAY_PHASE").unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(root.join("runtime"));
    let kernel = reopen_mount_test_kernel(&home, &root, phase != "seed").await;
    match phase.as_str() {
        "seed" => {
            let lease = issue(&kernel, &root, false, StorageProviderAccessV1::ReadWrite).await;
            create_and_write_restart_file(&lease).await;
        },
        "overwrite" => {
            let lease = issue(&kernel, &root, false, StorageProviderAccessV1::ReadWrite).await;
            let state = Arc::clone(kernel.storage_mounts.get(&lease.mount_id).unwrap().value());
            let store = kernel.principal_store.as_ref().unwrap();
            let (owner, predecessor, _) = owner_file_state(&kernel);
            let outcome = callback(
                &lease,
                &lease.lease_token,
                StorageFilesystemOperationV1::Write {
                    path: FILE.to_owned(),
                    offset: 13,
                    data: b"write survived process exit".to_vec(),
                },
            )
            .await;
            assert_eq!(
                outcome,
                StorageFilesystemOutcomeV1::Success(StorageFilesystemSuccessV1::Written(
                    u64::try_from(OVERWRITTEN_BYTES.len()).unwrap(),
                )),
            );
            let (acknowledged, offset) = state.overwrite_receipt.lock().unwrap().take().unwrap();
            let offset = offset.expect("ext4 overwrite returns its journal frame offset");
            let (_, root, file) = owner_file_state(&kernel);
            assert_eq!(acknowledged, root);
            assert_eq!(file, expected_owner_overwrite_file());
            assert!(
                store
                    .check_root_journal_transition_for_test(
                        offset,
                        &owner,
                        predecessor,
                        acknowledged
                    )
                    .unwrap()
            );
        },
        "read" => {},
        _ => panic!("unknown owner overwrite replay phase {phase}"),
    }

    let (owner, root, catalog_file) = owner_file_state(&kernel);
    let store = kernel.principal_store.as_ref().unwrap();
    let file = store
        .content()
        .open_read(&owner, &astrid_storage::ContentName::new(FILE).unwrap())
        .unwrap()
        .unwrap();
    let bytes = file.read().unwrap();
    let version = match bytes.as_slice() {
        BYTES => "predecessor",
        OVERWRITTEN_BYTES => {
            assert_eq!(catalog_file, expected_owner_overwrite_file());
            "successor"
        },
        _ => panic!("recovered a partial owner overwrite"),
    };
    if phase != "read" {
        assert_eq!(
            version,
            if phase == "seed" {
                "predecessor"
            } else {
                "successor"
            }
        );
    }
    println!(
        "ASTRID_OWNER_OVERWRITE={version}:{}",
        hex::encode(encode_owner_root(root))
    );
    if phase == "overwrite" {
        // End the capture at the reply without running daemon shutdown.
        std::io::Write::flush(&mut std::io::stdout()).unwrap();
        std::process::exit(0);
    }
}
