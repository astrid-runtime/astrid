//! Exercise marker recovery through the shipped durable tree and owner codec.

use super::*;
use astrid_storage::engine::{DurableEngine, RecoveryLimits};
use astrid_storage::{
    Blake3ObjectIdentityV1, PrincipalDirectory, StateOwner, StateOwnerCodecV2, StateOwnerResolver,
    TreeKvStore,
};

struct CrashChild(std::process::Child);

impl Drop for CrashChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn durable_capability_kv(path: &std::path::Path) -> Arc<dyn KvStore> {
    let engine = Arc::new(
        DurableEngine::open(
            path,
            Blake3ObjectIdentityV1,
            StateOwnerCodecV2,
            RecoveryLimits::process_addressable(),
        )
        .expect("open durable principal engine"),
    );
    Arc::new(
        TreeKvStore::<StateOwner, Blake3ObjectIdentityV1, _, _>::from_engine(
            engine,
            StateOwnerResolver::new(PrincipalDirectory::default()),
        ),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn durable_tree_reopen_denies_revoked_and_consumed_tokens() {
    let directory = tempfile::tempdir().expect("durable capability directory");
    let revoked = single_use_token();
    let revoked_id = revoked.id.clone();
    let consumed = single_use_token();
    let consumed_id = consumed.id.clone();
    assert_ne!(revoked_id, consumed_id);

    {
        let kv = durable_capability_kv(directory.path());
        let store = CapabilityStore::with_kv_store(Arc::clone(&kv))
            .await
            .expect("bootstrap capability store");
        store.add(revoked).await.expect("persist revoked token");
        store.add(consumed).await.expect("persist consumed token");
        store
            .revoke(&revoked_id)
            .await
            .expect("commit revocation marker");
        store
            .mark_used(&consumed_id)
            .await
            .expect("commit consumed marker");
        kv.set("verification:unrelated", "after-markers", vec![42])
            .await
            .expect("commit an unrelated later owner-root update");
        assert_eq!(
            kv.get(NS_REVOKED, &revoked_id.0.to_string())
                .await
                .unwrap()
                .as_deref(),
            Some(PRESENCE_MARKER),
        );
        assert_eq!(
            kv.get(NS_USED, &consumed_id.0.to_string())
                .await
                .unwrap()
                .as_deref(),
            Some(PRESENCE_MARKER),
        );
    }

    // Reopen from the directory after all store and engine handles are gone.
    let kv = durable_capability_kv(directory.path());
    let recovered = CapabilityStore::with_kv_store(Arc::clone(&kv))
        .await
        .expect("recover markers before admission");
    assert_eq!(
        kv.get(NS_REVOKED, &revoked_id.0.to_string())
            .await
            .unwrap()
            .as_deref(),
        Some(PRESENCE_MARKER),
    );
    assert_eq!(
        kv.get(NS_USED, &consumed_id.0.to_string())
            .await
            .unwrap()
            .as_deref(),
        Some(PRESENCE_MARKER),
    );
    assert_eq!(
        kv.get("verification:unrelated", "after-markers")
            .await
            .unwrap()
            .as_deref(),
        Some(&[42][..]),
    );
    assert!(matches!(
        recovered.get(&revoked_id).await,
        Err(CapabilityError::TokenRevoked { .. }),
    ));
    assert!(recovered.is_used(&consumed_id).await);
    assert!(matches!(
        recovered.use_token(&consumed_id).await,
        Err(CapabilityError::TokenAlreadyUsed { .. }),
    ));
    assert!(
        !recovered
            .has_capability(&alice(), "mcp://test:tool", Permission::Invoke)
            .await,
    );
}

#[test]
fn acknowledged_markers_survive_abrupt_writer_process_exit() {
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    let directory = tempfile::tempdir().expect("durable capability directory");
    let revoked = single_use_token();
    let consumed = single_use_token();
    assert_ne!(revoked.id, consumed.id);
    let input = directory.path().join("tokens.json");
    let acknowledged = directory.path().join("acknowledged");
    std::fs::write(
        &input,
        serde_json::to_vec(&[revoked.clone(), consumed.clone()]).expect("serialize tokens"),
    )
    .expect("write child input");

    let mut child = CrashChild(
        Command::new(std::env::current_exe().expect("test executable"))
            .args([
                "crash_child_writes_acknowledged_markers",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("ASTRID_CAPS_CRASH_CHILD", "1")
            .env("ASTRID_CAPS_CRASH_DIR", directory.path())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start marker writer process"),
    );
    let started = Instant::now();
    while !acknowledged.exists() {
        if let Some(status) = child.0.try_wait().expect("inspect writer process") {
            let stderr = child.0.stderr.take().map_or_else(String::new, |mut pipe| {
                use std::io::Read;
                let mut text = String::new();
                pipe.read_to_string(&mut text).expect("read child stderr");
                text
            });
            panic!("writer exited before acknowledging markers ({status}): {stderr}");
        }
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "writer did not acknowledge markers"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        std::fs::read(&acknowledged).expect("read acknowledgement"),
        b"committed"
    );
    assert!(child.0.try_wait().expect("inspect live writer").is_none());
    child
        .0
        .kill()
        .expect("terminate writer without dropping store");
    child.0.wait().expect("reap writer");

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("recovery runtime");
    runtime.block_on(async {
        let kv = durable_capability_kv(directory.path());
        let recovered = CapabilityStore::with_kv_store(Arc::clone(&kv))
            .await
            .expect("recover markers before admission");
        assert_eq!(
            kv.get(NS_REVOKED, &revoked.id.0.to_string())
                .await
                .expect("read revoked marker")
                .as_deref(),
            Some(PRESENCE_MARKER)
        );
        assert_eq!(
            kv.get(NS_USED, &consumed.id.0.to_string())
                .await
                .expect("read consumed marker")
                .as_deref(),
            Some(PRESENCE_MARKER)
        );
        assert!(matches!(
            recovered.get(&revoked.id).await,
            Err(CapabilityError::TokenRevoked { .. })
        ));
        assert!(recovered.is_used(&consumed.id).await);
        assert!(matches!(
            recovered.use_token(&consumed.id).await,
            Err(CapabilityError::TokenAlreadyUsed { .. })
        ));
    });
}

#[test]
fn crash_child_writes_acknowledged_markers() {
    if std::env::var_os("ASTRID_CAPS_CRASH_CHILD").is_none() {
        return;
    }
    let directory = std::path::PathBuf::from(
        std::env::var_os("ASTRID_CAPS_CRASH_DIR").expect("writer directory"),
    );
    let [revoked, consumed]: [CapabilityToken; 2] = serde_json::from_slice(
        &std::fs::read(directory.join("tokens.json")).expect("writer token input"),
    )
    .expect("decode writer tokens");
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("writer runtime");
    let kv = durable_capability_kv(&directory);
    let store = runtime
        .block_on(CapabilityStore::with_kv_store(Arc::clone(&kv)))
        .expect("bootstrap writer store");
    runtime.block_on(async {
        let revoked_id = revoked.id.clone();
        let consumed_id = consumed.id.clone();
        store.add(revoked).await.expect("persist revocable token");
        store.add(consumed).await.expect("persist consumable token");
        store
            .revoke(&revoked_id)
            .await
            .expect("acknowledge revocation");
        store
            .mark_used(&consumed_id)
            .await
            .expect("acknowledge consumption");
        kv.set("verification:unrelated", "after-markers", vec![42])
            .await
            .expect("commit later owner-root update");
    });
    std::fs::write(directory.join("acknowledged"), b"committed")
        .expect("signal acknowledged writes");
    loop {
        std::hint::black_box((&store, &kv, &runtime));
        std::thread::park();
    }
}
