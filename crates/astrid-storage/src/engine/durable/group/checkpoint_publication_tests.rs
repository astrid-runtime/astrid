//! Failed durability admission must never publish disposable KV validation.
use crate::engine::{
    DurableEngine, DurableEnginePolicy, FaultInjector, FaultPoint, PrincipalCodec, RecoveryLimits,
    TransactionWalPolicy,
};
use crate::principal_state::Blake3ObjectIdentityV1;
use crate::volume::HostedFileVolume;
use crate::{KvStore, TreeKvStore};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

const MOUNT_NAMESPACE: &str = "system:control:mount-watermark";
const MOUNT_KEY: &str = "sequence-v1";

struct Codec;
impl PrincipalCodec<String> for Codec {
    fn encode(&self, principal: &String) -> Vec<u8> {
        principal.as_bytes().to_vec()
    }
    fn decode(&self, bytes: &[u8]) -> Option<String> {
        String::from_utf8(bytes.to_vec()).ok()
    }
}
struct FailAdmission {
    point: FaultPoint,
    armed: AtomicBool,
}
impl FaultInjector for FailAdmission {
    fn should_fail(&self, point: FaultPoint) -> bool {
        point == self.point && self.armed.swap(false, Ordering::SeqCst)
    }
}
fn owner(namespace: &str) -> crate::StorageResult<String> {
    matches!(namespace, "test" | MOUNT_NAMESPACE)
        .then(|| "alice".to_owned())
        .ok_or_else(|| crate::StorageError::InvalidKey("unknown namespace".to_owned()))
}

fn checkpoint_publication_policy(point: FaultPoint) -> DurableEnginePolicy<String> {
    let policy = DurableEnginePolicy::default();
    if point == FaultPoint::AfterWalPublication {
        policy.with_transaction_wal(TransactionWalPolicy::enabled(std::num::NonZeroU64::MAX))
    } else {
        policy
    }
}

#[tokio::test]
async fn failed_durable_admission_does_not_publish_checkpoint_validation() {
    let watermark = [7_u64.to_be_bytes(), 13_u64.to_be_bytes()].concat();
    for point in [
        FaultPoint::AfterObjectAppend,
        FaultPoint::AfterCommitAppend,
        FaultPoint::AfterObjectFlush,
        FaultPoint::AfterCommitFlush,
        FaultPoint::BeforeRootCas,
        FaultPoint::AfterRootCas,
        FaultPoint::BeforeIndexCachePublication,
        FaultPoint::AfterWalPublication,
    ] {
        let directory = tempfile::tempdir().unwrap();
        let volume = HostedFileVolume::open(directory.path().join("store.volume")).unwrap();
        let faults = Arc::new(FailAdmission {
            point,
            armed: AtomicBool::new(false),
        });
        let engine = Arc::new(
            DurableEngine::open_volume_with_faults(
                volume.clone(),
                Blake3ObjectIdentityV1,
                Codec,
                RecoveryLimits::process_addressable(),
                checkpoint_publication_policy(point),
                faults.clone(),
            )
            .unwrap(),
        );
        let store =
            TreeKvStore::<String, Blake3ObjectIdentityV1, _, _>::from_engine(engine.clone(), owner);
        let bytes = vec![42; 512 * 1024];
        store.set("test", "value", bytes.clone()).await.unwrap();
        store
            .set(MOUNT_NAMESPACE, MOUNT_KEY, watermark.clone())
            .await
            .unwrap();
        let principal = "alice".to_owned();
        let prior_root = engine.root(&principal).unwrap().unwrap();
        assert!(store.delta_depth_for_test(principal.clone()).unwrap() > 0);
        let before = store.cached_checkpoint_for_test(&principal);
        assert!(before.0.is_some());
        assert!(before.1.is_none());
        faults.armed.store(true, Ordering::SeqCst);
        assert!(
            store.checkpoint_for_test(principal.clone()).is_err(),
            "{point:?}"
        );
        assert!(
            !faults.armed.load(Ordering::SeqCst),
            "fault was not reached: {point:?}"
        );
        assert_eq!(
            store.cached_checkpoint_for_test(&principal),
            before,
            "{point:?}"
        );
        // A failed durability boundary intentionally poisons the live engine;
        // recovery belongs to a fresh open, not a successful close assertion.
        assert!(store.close().await.is_err());
        drop(store);
        drop(engine);
        let reopened = Arc::new(
            DurableEngine::open_volume(
                volume.clone(),
                Blake3ObjectIdentityV1,
                Codec,
                RecoveryLimits::process_addressable(),
                checkpoint_publication_policy(point),
            )
            .unwrap(),
        );
        let recovered_root = reopened.root(&principal).unwrap().unwrap();
        let store =
            TreeKvStore::<String, Blake3ObjectIdentityV1, _, _>::from_engine(reopened, owner);
        assert_checkpoint_watermark_recovered(
            &store,
            &principal,
            prior_root,
            recovered_root,
            point,
            &watermark,
        )
        .await;
        assert_eq!(
            store.get("test", "value").await.unwrap(),
            Some(bytes),
            "{point:?}"
        );
        assert!(
            store.checkpoint_for_test(principal.clone()).unwrap()
                || store.cached_checkpoint_for_test(&principal).1.is_some(),
            "successful reopen did not validate the checkpoint: {point:?}"
        );
        assert!(
            store.cached_checkpoint_for_test(&principal).1.is_some(),
            "{point:?}"
        );
        store.close().await.unwrap();
    }
}

async fn assert_checkpoint_watermark_recovered(
    store: &TreeKvStore<
        String,
        Blake3ObjectIdentityV1,
        impl crate::KvPrincipalResolver<String>,
        DurableEngine<String, Blake3ObjectIdentityV1, Codec>,
    >,
    principal: &str,
    prior_root: crate::storage_model::RootState,
    recovered_root: crate::storage_model::RootState,
    point: FaultPoint,
    watermark: &[u8],
) {
    let observation = store
        .read_owner_point(principal.to_owned(), MOUNT_NAMESPACE, MOUNT_KEY)
        .await;
    assert_eq!(
        observation.as_ref().unwrap().1.as_deref(),
        Some(watermark),
        "{point:?}",
    );
    let (selected, decoded) =
        crate::principal_state::admit_startup_watermark(Some(recovered_root), observation).unwrap();
    assert_eq!(selected, Some(recovered_root), "{point:?}");
    let decoded = decoded.unwrap();
    assert_eq!(
        (decoded.namespace(), decoded.sequence()),
        (7, 13),
        "{point:?}"
    );
    let depth = store.delta_depth_for_test(principal.to_owned()).unwrap();
    if point == FaultPoint::BeforeRootCas {
        assert_eq!(recovered_root, prior_root);
        assert!(depth > 0);
    }
    if point == FaultPoint::AfterRootCas {
        assert!(recovered_root.generation > prior_root.generation);
        assert_ne!(recovered_root.commit, prior_root.commit);
        assert_eq!(depth, 0);
    }
}
