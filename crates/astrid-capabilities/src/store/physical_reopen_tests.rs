//! Exercise marker recovery through the shipped durable tree and owner codec.

use super::*;
use astrid_storage::engine::{DurableEngine, RecoveryLimits};
use astrid_storage::{
    Blake3ObjectIdentityV1, PrincipalDirectory, StateOwner, StateOwnerCodecV2, StateOwnerResolver,
    TreeKvStore,
};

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
