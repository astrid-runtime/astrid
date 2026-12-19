use std::sync::Arc;

use super::*;
use crate::Blake3ObjectIdentityV1;
use crate::content_dag::{ChunkingProfile, append_verified_content, build_content};
use crate::engine::InMemoryEngine;

#[test]
fn unverified_append_leaves_source_untouched_for_streaming_fallback() {
    let engine = Arc::new(InMemoryEngine::new(Blake3ObjectIdentityV1));
    let store = PrincipalContentStore::from_engine(engine);
    let owner = "alice".to_owned();
    let name = ContentName::new("file").unwrap();
    store.put(&owner, &name, b"old").unwrap();
    assert!(!store.try_append(&owner, &name, 3, b"new").unwrap());
    assert_eq!(store.read(&owner, &name).unwrap().unwrap(), b"old");
}

#[test]
fn conditional_append_rejects_changed_file_but_allows_unrelated_catalog_changes() {
    let engine = Arc::new(InMemoryEngine::new(Blake3ObjectIdentityV1));
    let store = PrincipalContentStore::from_engine(Arc::clone(&engine));
    let owner = "alice".to_owned();
    let name = ContentName::new("file").unwrap();
    let old = build_content(&Blake3ObjectIdentityV1, ChunkingProfile::ASTRID_V1, b"old").unwrap();
    store.put(&owner, &name, b"old").unwrap();
    let delta = append_verified_content(
        &Blake3ObjectIdentityV1,
        &EngineSource::new(engine.as_ref(), &owner),
        old.verified_content(),
        b"new",
    )
    .unwrap();
    store
        .put(&owner, &ContentName::new("unrelated").unwrap(), b"other")
        .unwrap();
    store
        .publish_deferred_expected(
            &owner,
            &name,
            delta.verified,
            &delta.records,
            Some(old.descriptor().file()),
        )
        .unwrap();
    assert_eq!(store.read(&owner, &name).unwrap().unwrap(), b"oldnew");
    // Same-length replacement must also reject: length alone is not identity.
    store.put(&owner, &name, b"NEW").unwrap();
    let root = engine.root(&owner);
    let objects = engine.object_count();
    assert!(matches!(
        store.publish_deferred_expected(
            &owner,
            &name,
            delta.verified,
            &delta.records,
            Some(old.descriptor().file())
        ),
        Err(PrincipalContentError::BatchPreconditionFailed)
    ));
    assert_eq!(engine.root(&owner), root);
    assert_eq!(engine.object_count(), objects);
    assert_eq!(store.read(&owner, &name).unwrap().unwrap(), b"NEW");
}

#[test]
fn exact_append_refuses_a_different_file_with_the_same_length() {
    let store =
        PrincipalContentStore::from_engine(Arc::new(InMemoryEngine::new(Blake3ObjectIdentityV1)));
    let owner = "alice".to_owned();
    let name = ContentName::new("file").unwrap();
    store.put(&owner, &name, b"old").unwrap();
    let original = store.open_read(&owner, &name).unwrap().unwrap();

    store.put(&owner, &name, b"new").unwrap();
    store
        .open_read(&owner, &name)
        .unwrap()
        .unwrap()
        .read()
        .unwrap();
    assert!(matches!(
        store.try_append_expected(&owner, &name, original.descriptor(), b"!"),
        Err(PrincipalContentError::BatchPreconditionFailed)
    ));
    assert_eq!(store.read(&owner, &name).unwrap().unwrap(), b"new");
}

#[test]
fn conditional_stream_replacement_keeps_a_same_length_peer_write() {
    assert_conditional_stream_replacement(None);
    assert_conditional_stream_replacement(Some(128));
}

fn assert_conditional_stream_replacement(quota: Option<u64>) {
    use std::io::{self, Read};

    struct OnRead<F, R>(Option<F>, R);
    impl<F: FnOnce(), R: Read> Read for OnRead<F, R> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if let Some(run) = self.0.take() {
                run();
            }
            self.1.read(buffer)
        }
    }

    let engine = Arc::new(InMemoryEngine::new(Blake3ObjectIdentityV1));
    let store = match quota {
        Some(limit) => PrincipalContentStore::from_engine_with_quota(
            Arc::clone(&engine),
            Arc::new(move |_: &String| Ok(Some(limit))),
        ),
        None => PrincipalContentStore::from_engine(Arc::clone(&engine)),
    };
    let owner = "alice".to_owned();
    let name = ContentName::new("file").unwrap();
    store.put(&owner, &name, b"base").unwrap();
    let held = store.open_read(&owner, &name).unwrap().unwrap();
    let expected = held.descriptor().file();
    store
        .put(&owner, &ContentName::new("other").unwrap(), b"unrelated")
        .unwrap();
    store
        .replace_streaming(&owner, &name, expected, &b"next"[..])
        .unwrap();

    let held = store.open_read(&owner, &name).unwrap().unwrap();
    let reader = OnRead(
        Some(|| {
            store.put(&owner, &name, b"peer").unwrap();
            assert_eq!(held.read().unwrap(), b"next");
        }),
        &b"lost"[..],
    );
    assert!(matches!(
        store.replace_streaming(&owner, &name, held.descriptor().file(), reader),
        Err(PrincipalContentError::BatchPreconditionFailed)
    ));
    assert_eq!(store.read(&owner, &name).unwrap().unwrap(), b"peer");
}

#[test]
fn quota_rejected_append_admits_no_delta_records_and_preserves_root() {
    let engine = Arc::new(InMemoryEngine::new(Blake3ObjectIdentityV1));
    let store = PrincipalContentStore::from_engine_with_quota(
        Arc::clone(&engine),
        Arc::new(|_: &String| Ok(Some(128))),
    );
    let owner = "alice".to_owned();
    let name = ContentName::new("file").unwrap();
    let old = build_content(&Blake3ObjectIdentityV1, ChunkingProfile::ASTRID_V1, b"old").unwrap();
    store.put(&owner, &name, b"old").unwrap();
    let delta = append_verified_content(
        &Blake3ObjectIdentityV1,
        &EngineSource::new(engine.as_ref(), &owner),
        old.verified_content(),
        &[42; 256],
    )
    .unwrap();
    let root = engine.root(&owner);
    let objects = engine.object_count();
    assert!(matches!(
        store.publish_deferred_expected(
            &owner,
            &name,
            delta.verified,
            &delta.records,
            Some(old.descriptor().file())
        ),
        Err(PrincipalContentError::QuotaExceeded { .. })
    ));
    assert_eq!(engine.root(&owner), root);
    assert_eq!(engine.object_count(), objects);
}

struct ConcurrentReplacement {
    inner: Arc<InMemoryEngine<String, Blake3ObjectIdentityV1>>,
    armed: std::sync::atomic::AtomicBool,
}

impl PrincipalProjectionEngine<String> for ConcurrentReplacement {
    fn identify_object(
        &self,
        record: &crate::storage_model::ObjectRecord,
    ) -> crate::storage_model::ObjectId {
        self.inner.identify_object(record)
    }

    fn stage_object(
        &self,
        record: crate::storage_model::ObjectRecord,
    ) -> Result<
        (
            crate::storage_model::ObjectId,
            crate::storage_model::InsertOutcome,
        ),
        crate::engine::PrincipalProjectionError,
    > {
        self.inner.stage_object(record)
    }

    fn current_root(
        &self,
        owner: &String,
    ) -> Result<Option<crate::storage_model::RootState>, crate::engine::PrincipalProjectionError>
    {
        self.inner.current_root(owner)
    }

    fn load_object(
        &self,
        id: crate::storage_model::ObjectId,
    ) -> Result<Option<crate::storage_model::ObjectRecord>, crate::engine::PrincipalProjectionError>
    {
        self.inner.load_object(id)
    }

    fn commit_root(
        &self,
        transaction: crate::engine::RootTransaction<String>,
    ) -> Result<crate::engine::CommitOutcome, crate::engine::PrincipalProjectionError> {
        if self.armed.swap(false, std::sync::atomic::Ordering::SeqCst) {
            PrincipalContentStore::from_engine(Arc::clone(&self.inner))
                .put(
                    transaction.principal(),
                    &ContentName::new("file").unwrap(),
                    b"NEW",
                )
                .unwrap();
        }
        self.inner.commit_root(transaction)
    }

    fn flush_projection(&self) -> Result<(), crate::engine::PrincipalProjectionError> {
        Ok(())
    }
}

#[test]
fn append_rechecks_expected_identity_after_root_cas_conflict() {
    let engine = Arc::new(ConcurrentReplacement {
        inner: Arc::new(InMemoryEngine::new(Blake3ObjectIdentityV1)),
        armed: std::sync::atomic::AtomicBool::new(false),
    });
    let store = PrincipalContentStore::from_engine(Arc::clone(&engine));
    let owner = "alice".to_owned();
    let name = ContentName::new("file").unwrap();
    let old = build_content(&Blake3ObjectIdentityV1, ChunkingProfile::ASTRID_V1, b"old").unwrap();
    store.put(&owner, &name, b"old").unwrap();
    let delta = append_verified_content(
        &Blake3ObjectIdentityV1,
        &EngineSource::new(engine.as_ref(), &owner),
        old.verified_content(),
        b"new",
    )
    .unwrap();
    engine
        .armed
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(matches!(
        store.publish_deferred_expected(
            &owner,
            &name,
            delta.verified,
            &delta.records,
            Some(old.descriptor().file())
        ),
        Err(PrincipalContentError::BatchPreconditionFailed)
    ));
    assert_eq!(store.read(&owner, &name).unwrap().unwrap(), b"NEW");
}
