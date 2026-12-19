use super::{
    AstridVolume, HostedFileVolume, TestIdentity, Utf8Codec, kv_transaction, limits, wal_policy,
};
use crate::engine::durable::representations::RepresentationStore;
use crate::engine::durable::{
    ARENA_FILE, DurableEngine, DurableError, File, ROOT_FILE, SharedIdentity, SharedPrincipalCodec,
    WAL_FILE, format::recover_arena,
};
use crate::storage_model::ObjectId;
use crate::volume::{VolumeMetadataMutation, VolumeRegion};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Debug)]
struct FailingSyncVolume {
    inner: Arc<dyn AstridVolume>,
    fail_next: AtomicBool,
}

impl AstridVolume for FailingSyncVolume {
    fn create_region(&self, region: &VolumeRegion, create_new: bool) -> io::Result<()> {
        self.inner.create_region(region, create_new)
    }

    fn region_exists(&self, region: &VolumeRegion) -> io::Result<bool> {
        self.inner.region_exists(region)
    }

    fn region_len(&self, region: &VolumeRegion) -> io::Result<u64> {
        self.inner.region_len(region)
    }

    fn read_region_at(
        &self,
        region: &VolumeRegion,
        offset: u64,
        bytes: &mut [u8],
    ) -> io::Result<usize> {
        self.inner.read_region_at(region, offset, bytes)
    }

    fn write_region_from(
        &self,
        region: &VolumeRegion,
        offset: u64,
        len: u64,
        payload: &mut dyn io::Read,
    ) -> io::Result<()> {
        self.inner.write_region_from(region, offset, len, payload)
    }

    fn set_region_len(&self, region: &VolumeRegion, len: u64) -> io::Result<()> {
        self.inner.set_region_len(region, len)
    }

    fn remove_region(&self, region: &VolumeRegion) -> io::Result<()> {
        self.inner.remove_region(region)
    }

    fn rename_region(&self, from: &VolumeRegion, to: &VolumeRegion) -> io::Result<()> {
        self.inner.rename_region(from, to)
    }

    fn replace_region(&self, from: &VolumeRegion, to: &VolumeRegion) -> io::Result<()> {
        self.inner.replace_region(from, to)
    }

    fn commit_metadata(&self, mutations: &[VolumeMetadataMutation]) -> io::Result<()> {
        self.inner.commit_metadata(mutations)
    }

    fn list_regions(&self, prefix: &str) -> io::Result<Vec<VolumeRegion>> {
        self.inner.list_regions(prefix)
    }

    fn sync(&self) -> io::Result<()> {
        if self.fail_next.swap(false, Ordering::SeqCst) {
            return Err(io::Error::other("injected replay arena sync failure"));
        }
        self.inner.sync()
    }
}

#[test]
fn arena_sync_failure_preserves_wal_before_replay_publication() {
    let directory = tempfile::tempdir().unwrap();
    let inner: Arc<dyn AstridVolume> =
        HostedFileVolume::open(directory.path().join("replay.volume")).unwrap();
    let engine = DurableEngine::open_volume(
        Arc::clone(&inner),
        TestIdentity,
        Utf8Codec,
        limits(),
        wal_policy(),
    )
    .unwrap();
    let (commit, transaction) = kv_transaction("alice", None, b"keep the committed WAL");
    engine.commit(transaction).unwrap();
    drop(engine);

    RepresentationStore::activate_volume(&inner, limits(), ObjectId::new([1; 32]), []).unwrap();
    let failing = Arc::new(FailingSyncVolume {
        inner,
        fail_next: AtomicBool::new(false),
    });
    let volume: Arc<dyn AstridVolume> = failing.clone();
    let snapshot = |name: &str| {
        let region = VolumeRegion::new(name).unwrap();
        let len = usize::try_from(volume.region_len(&region).unwrap()).unwrap();
        let mut bytes = vec![0; len];
        assert_eq!(volume.read_region_at(&region, 0, &mut bytes).unwrap(), len);
        bytes
    };
    let wal = snapshot(WAL_FILE);
    assert!(!wal.is_empty());
    let roots_before = snapshot(ROOT_FILE);

    for indexed in [false, true] {
        let wal_file = File::volume(Arc::clone(&volume), WAL_FILE, false).unwrap();
        let mut arena = File::volume(Arc::clone(&volume), ARENA_FILE, false).unwrap();
        let mut roots = File::volume(Arc::clone(&volume), ROOT_FILE, false).unwrap();
        let mut representations = RepresentationStore::open_volume(&volume, limits())
            .unwrap()
            .unwrap();
        let (mut index, _) = recover_arena(&mut arena, &TestIdentity, limits(), 0).unwrap();
        assert_eq!(index.contains_key(&commit), indexed);
        let old_index = index.clone();
        let arena_before = snapshot(ARENA_FILE);
        let mut validated = BTreeSet::new();
        let mut root_history = BTreeMap::new();
        failing.fail_next.store(true, Ordering::SeqCst);
        let result = super::super::replay::recover_wal(
            wal_file,
            &mut arena,
            &mut roots,
            &mut index,
            &mut validated,
            &mut root_history,
            Some(&mut representations),
            SharedIdentity::new(TestIdentity),
            SharedPrincipalCodec::new(Utf8Codec),
            limits(),
        );
        assert!(matches!(
            result,
            Err(DurableError::Io {
                operation: "flush WAL-replayed object arena",
                ..
            })
        ));
        assert_eq!(index, old_index);
        assert!(validated.is_empty());
        assert!(root_history.is_empty());
        assert_eq!(snapshot(ROOT_FILE), roots_before);
        assert_eq!(snapshot(WAL_FILE), wal);
        if indexed {
            assert_eq!(snapshot(ARENA_FILE), arena_before);
        }
        assert!(!representations.contains_direct(commit));
    }

    let recovered =
        DurableEngine::open_volume(volume, TestIdentity, Utf8Codec, limits(), wal_policy())
            .unwrap();
    assert_eq!(
        recovered.root(&"alice".to_owned()).unwrap().unwrap().commit,
        commit
    );
}
