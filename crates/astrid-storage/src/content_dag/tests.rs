use std::cell::Cell;
use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::hash::Hasher;

use crate::storage_model::{
    ModelError, ObjectClass, ObjectId, ObjectIdentity, ObjectKind, ObjectRecord, ObjectReference,
    ReferenceKind, ReferenceLabel,
};

use crate::content_dag::boundary::is_canonical_boundary;
use crate::content_dag::{
    CHUNK_TREE_FANOUT, CONTENT_LABEL, ChunkingProfile, ContentError, ContentReadError,
    ContentSource, ContentVerificationState, FILE_HEADER_BYTES, FORMAT_VERSION, build_content,
    describe_content, encode_file_header, open_content, read_content, read_content_range,
    read_opened_content, read_opened_content_and_verify, read_opened_content_range,
    read_opened_content_range_with_verification, read_verified_content_range,
};

#[derive(Clone, Copy)]
pub(super) struct TestIdentity;

impl ObjectIdentity for TestIdentity {
    fn identify(&self, record: &ObjectRecord) -> ObjectId {
        let mut identity = [0_u8; 32];
        for lane in 0..4_usize {
            let mut hasher = DefaultHasher::new();
            hasher.write_usize(lane);
            hasher.write(&record.kind().code().to_le_bytes());
            hasher.write(&record.format_version().get().to_le_bytes());
            hasher.write(&(record.canonical_bytes().len() as u128).to_le_bytes());
            hasher.write(record.canonical_bytes());
            hasher.write(&record.logical_bytes().to_le_bytes());
            hasher.write_u8(match record.class() {
                ObjectClass::Data => 0,
                ObjectClass::Metadata => 1,
            });
            hasher.write(&(record.references().len() as u128).to_le_bytes());
            for reference in record.references() {
                hasher.write(&(reference.label().as_bytes().len() as u128).to_le_bytes());
                hasher.write(reference.label().as_bytes());
                hasher.write(reference.target().as_bytes());
                hasher.write_u8(match reference.kind() {
                    ReferenceKind::Owns => 0,
                    ReferenceKind::Evidence => 1,
                    ReferenceKind::Lineage => 2,
                    ReferenceKind::Derived => 3,
                });
            }
            let start = lane.saturating_mul(8);
            identity[start..start.saturating_add(8)]
                .copy_from_slice(&hasher.finish().to_le_bytes());
        }
        ObjectId::new(identity)
    }
}

struct MapSource {
    records: BTreeMap<ObjectId, ObjectRecord>,
    loads: Cell<usize>,
    batch_loads: Cell<usize>,
}

impl MapSource {
    fn new(records: &[(ObjectId, ObjectRecord)]) -> Self {
        Self {
            records: records.iter().cloned().collect(),
            loads: Cell::new(0),
            batch_loads: Cell::new(0),
        }
    }
}

impl ContentSource for MapSource {
    type Error = Infallible;

    fn load_content_object(&self, id: ObjectId) -> Result<Option<ObjectRecord>, Self::Error> {
        self.loads.set(self.loads.get().saturating_add(1));
        Ok(self.records.get(&id).cloned())
    }

    fn load_content_objects(
        &self,
        ids: &[ObjectId],
    ) -> Result<Vec<Option<ObjectRecord>>, Self::Error> {
        self.batch_loads
            .set(self.batch_loads.get().saturating_add(1));
        self.loads.set(self.loads.get().saturating_add(ids.len()));
        Ok(ids.iter().map(|id| self.records.get(id).cloned()).collect())
    }
}

pub(super) fn deterministic_bytes(length: usize) -> Vec<u8> {
    let mut state = 0x4d59_5df4_d0f3_3173_u64;
    (0..length)
        .map(|_| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (state >> 37).to_le_bytes()[0]
        })
        .collect()
}

fn manual_content(profile: ChunkingProfile, chunks: &[Vec<u8>]) -> (ObjectId, MapSource) {
    assert_ne!(chunks.len(), 0);
    assert!(chunks.len() <= 128);
    let identity = TestIdentity;
    let mut records = BTreeMap::new();
    let mut children = Vec::new();
    for bytes in chunks {
        let record = ObjectRecord::new(
            ObjectKind::Chunk,
            FORMAT_VERSION,
            bytes.clone(),
            Vec::new(),
            0,
            ObjectClass::Data,
        )
        .unwrap();
        let id = identity.identify(&record);
        records.insert(id, record);
        children.push((id, bytes.len() as u64));
    }
    let content = if let [(only, _)] = children.as_slice() {
        *only
    } else {
        let logical_bytes = children
            .iter()
            .map(|(_, length)| length)
            .try_fold(0_u64, |total, length| total.checked_add(*length))
            .unwrap();
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&u16::try_from(children.len()).unwrap().to_le_bytes());
        bytes.extend_from_slice(&logical_bytes.to_le_bytes());
        bytes.extend_from_slice(&(children.len() as u64).to_le_bytes());
        let references = children
            .iter()
            .enumerate()
            .map(|(index, (id, length))| {
                bytes.extend_from_slice(&length.to_le_bytes());
                bytes.extend_from_slice(&1_u64.to_le_bytes());
                ObjectReference::owns(
                    ReferenceLabel::new(u16::try_from(index).unwrap().to_be_bytes().to_vec()),
                    *id,
                )
            })
            .collect();
        let tree = ObjectRecord::new(
            ObjectKind::ChunkTree,
            FORMAT_VERSION,
            bytes,
            references,
            0,
            ObjectClass::Metadata,
        )
        .unwrap();
        let id = identity.identify(&tree);
        records.insert(id, tree);
        id
    };
    let logical_bytes = chunks
        .iter()
        .map(Vec::len)
        .try_fold(0_u64, |total, length| total.checked_add(length as u64))
        .unwrap();
    let file = ObjectRecord::new(
        ObjectKind::File,
        FORMAT_VERSION,
        encode_file_header(profile, logical_bytes, chunks.len() as u64),
        vec![ObjectReference::owns(
            ReferenceLabel::new(CONTENT_LABEL.to_vec()),
            content,
        )],
        0,
        ObjectClass::Metadata,
    )
    .unwrap();
    let file_id = identity.identify(&file);
    records.insert(file_id, file);
    (
        file_id,
        MapSource {
            records,
            loads: Cell::new(0),
            batch_loads: Cell::new(0),
        },
    )
}

#[test]
fn empty_small_and_large_content_round_trip() {
    for bytes in [
        Vec::new(),
        b"hello principal store".to_vec(),
        deterministic_bytes(3 * 1024 * 1024),
    ] {
        let built = build_content(&TestIdentity, ChunkingProfile::ASTRID_V1, &bytes).unwrap();
        let source = MapSource::new(built.records());
        let descriptor = describe_content(&source, built.descriptor().file()).unwrap();
        assert_eq!(descriptor.logical_bytes(), bytes.len() as u64);
        assert_eq!(
            read_content(&source, built.descriptor().file()).unwrap(),
            bytes
        );
    }
}

#[test]
fn opened_content_reuses_the_validated_file_descriptor() {
    let built = build_content(&TestIdentity, ChunkingProfile::ASTRID_V1, &[]).unwrap();
    let source = MapSource::new(built.records());
    let opened = open_content(&source, built.descriptor().file()).unwrap();

    assert_eq!(source.loads.get(), 1);
    assert_eq!(read_opened_content(&source, opened).unwrap().len(), 0);
    assert_eq!(
        read_opened_content_range(&source, opened, 0, 0)
            .unwrap()
            .len(),
        0
    );
    assert_eq!(
        source.loads.get(),
        1,
        "repeated reads must not reload the immutable file descriptor"
    );
}

#[test]
fn verified_content_skips_only_redundant_boundary_reads() {
    let bytes = deterministic_bytes(8 * 1024 * 1024);
    let built = build_content(&TestIdentity, ChunkingProfile::ASTRID_V1, &bytes).unwrap();
    let offset = 4_000_000_u64;
    let length = 64 * 1024_u64;

    let validating_source = MapSource::new(built.records());
    let opened = open_content(&validating_source, built.descriptor().file()).unwrap();
    let validating = read_opened_content_range(&validating_source, opened, offset, length).unwrap();
    let validating_loads = validating_source.loads.get();

    let verified_source = MapSource::new(built.records());
    let verified =
        read_verified_content_range(&verified_source, built.verified_content(), offset, length)
            .unwrap();
    assert_eq!(verified, validating);
    assert!(
        verified_source.loads.get() < validating_loads,
        "verified range loaded {} objects; validating range loaded {validating_loads}",
        verified_source.loads.get()
    );
}

#[test]
fn range_verification_reuses_only_successfully_observed_tree_edges() {
    let bytes = deterministic_bytes(8 * 1024 * 1024);
    let built = build_content(&TestIdentity, ChunkingProfile::ASTRID_V1, &bytes).unwrap();
    let source = MapSource::new(built.records());
    let opened = open_content(&source, built.descriptor().file()).unwrap();
    let mut verification = ContentVerificationState::default();
    let offset = 4_000_000_u64;
    let length = 64 * 1024_u64;

    source.loads.set(0);
    let (first, delta) =
        read_opened_content_range_with_verification(&source, opened, &verification, offset, length)
            .unwrap();
    let first_loads = source.loads.get();
    assert!(!delta.is_empty());
    assert!(delta.boundary_count() > 0);
    verification.merge(delta);

    source.loads.set(0);
    let (second, delta) =
        read_opened_content_range_with_verification(&source, opened, &verification, offset, length)
            .unwrap();
    let start = usize::try_from(offset).unwrap();
    let end = usize::try_from(offset + length).unwrap();
    assert_eq!(first, bytes[start..end]);
    assert_eq!(second, first);
    assert!(delta.is_empty(), "known edges were redundantly revalidated");
    assert!(
        source.loads.get() < first_loads,
        "known range loaded {} objects; first validation loaded {first_loads}",
        source.loads.get()
    );
}

#[test]
fn failed_range_validation_returns_no_reusable_edge_proofs() {
    let profile = ChunkingProfile::fastcdc_v2020(64, 256, 1024, 0).unwrap();
    let (file, source) = manual_content(profile, &[vec![1; 63], vec![2; 962]]);
    let opened = open_content(&source, file).unwrap();
    let verification = ContentVerificationState::default();

    assert!(
        read_opened_content_range_with_verification(&source, opened, &verification, 62, 2,)
            .is_err()
    );
    assert_eq!(verification.boundary_count(), 0);
}

#[test]
fn range_verification_is_bound_to_the_exact_chunking_profile() {
    let first_profile = ChunkingProfile::fastcdc_v2020(64, 256, 1024, 0).unwrap();
    let second_profile = ChunkingProfile::fastcdc_v2020(64, 256, 1024, 1).unwrap();
    let right = vec![0x5a; 600];
    let left = (0_u16..=u16::MAX)
        .find_map(|nonce| {
            let mut state = u64::from(nonce).saturating_add(1);
            let candidate = (0..512)
                .map(|_| {
                    state = state
                        .wrapping_mul(6_364_136_223_846_793_005)
                        .wrapping_add(1_442_695_040_888_963_407);
                    (state >> 37).to_le_bytes()[0]
                })
                .collect::<Vec<_>>();
            (is_canonical_boundary(&candidate, &right[..2], first_profile)
                && !is_canonical_boundary(&candidate, &right[..2], second_profile))
            .then_some(candidate)
        })
        .expect("test data with profile-specific boundary");

    let (first_file, first_source) = manual_content(first_profile, &[left.clone(), right.clone()]);
    let first_opened = open_content(&first_source, first_file).unwrap();
    let mut verification = ContentVerificationState::default();
    let (_, delta) = read_opened_content_range_with_verification(
        &first_source,
        first_opened,
        &verification,
        500,
        24,
    )
    .unwrap();
    assert_eq!(delta.boundary_count(), 1);
    verification.merge(delta);

    let (second_file, second_source) = manual_content(second_profile, &[left, right]);
    let second_opened = open_content(&second_source, second_file).unwrap();
    assert!(
        read_opened_content_range_with_verification(
            &second_source,
            second_opened,
            &verification,
            500,
            24,
        )
        .is_err(),
        "evidence from another gear seed bypassed boundary validation"
    );
}

#[test]
fn malformed_content_cannot_mint_a_verification_token() {
    let profile = ChunkingProfile::fastcdc_v2020(64, 256, 1024, 0).unwrap();
    let (file, source) = manual_content(profile, &[vec![1; 63], vec![2; 962]]);
    let opened = open_content(&source, file).unwrap();

    assert!(read_opened_content_and_verify(&source, opened).is_err());
}

#[test]
fn a_chunk_slice_preserves_existing_output_and_count_overflow_is_atomic() {
    use super::chunk_range::{Chunk, Error, RangeOutput, emit};
    let record = ObjectRecord::new(
        ObjectKind::Chunk,
        FORMAT_VERSION,
        vec![9, 8, 7, 6],
        Vec::new(),
        0,
        ObjectClass::Data,
    )
    .unwrap();
    let chunk = Chunk::from_record(&record, FORMAT_VERSION, 4, 1, 0).unwrap();
    let mut bytes = vec![42];
    assert!(matches!(
        emit(&chunk, 20, 21, 99, &mut RangeOutput::Buffer(&mut bytes)),
        Ok(3)
    ));
    assert_eq!(bytes, [42, 8, 7, 6]);
    let mut count = RangeOutput::Count(usize::MAX - 2);
    assert!(matches!(
        emit(&chunk, 20, 21, 99, &mut count),
        Err(Error::Overflow)
    ));
    assert!(matches!(count, RangeOutput::Count(n) if n == usize::MAX - 2));
}

#[test]
fn exact_ranges_cross_chunk_and_tree_boundaries() {
    let bytes = deterministic_bytes(5 * 1024 * 1024);
    let built = build_content(&TestIdentity, ChunkingProfile::ASTRID_V1, &bytes).unwrap();
    let source = MapSource::new(built.records());
    for (offset, length) in [
        (0_u64, 1_u64),
        (15_997, 220_003),
        (2_000_000, 1_000_000),
        (bytes.len() as u64, 0),
    ] {
        let start = usize::try_from(offset).unwrap();
        let end = usize::try_from(offset + length).unwrap();
        assert_eq!(
            read_content_range(&source, built.descriptor().file(), offset, length).unwrap(),
            bytes[start..end]
        );
    }
}

#[test]
fn multi_chunk_ranges_use_the_source_batch_boundary() {
    let bytes = deterministic_bytes(5 * 1024 * 1024);
    let built = build_content(&TestIdentity, ChunkingProfile::ASTRID_V1, &bytes).unwrap();
    let source = MapSource::new(built.records());

    assert_eq!(
        read_verified_content_range(&source, built.verified_content(), 2_000_000, 1_000_000,)
            .unwrap(),
        bytes[2_000_000..3_000_000]
    );
    assert!(
        source.batch_loads.get() > 0,
        "multi-chunk traversal bypassed the source batch boundary"
    );
}

#[test]
fn range_reads_skip_unrelated_chunks() {
    let bytes = deterministic_bytes(8 * 1024 * 1024);
    let built = build_content(&TestIdentity, ChunkingProfile::ASTRID_V1, &bytes).unwrap();
    let source = MapSource::new(built.records());
    let selected = read_content_range(&source, built.descriptor().file(), 4_000_000, 32).unwrap();
    assert_eq!(selected, bytes[4_000_000..4_000_032]);
    assert!(
        source.loads.get() < built.records().len() / 4,
        "range read loaded {} of {} objects",
        source.loads.get(),
        built.records().len()
    );
}

#[test]
fn identical_and_repeated_content_reuses_objects() {
    let bytes = vec![0_u8; 2 * 1024 * 1024];
    let first = build_content(&TestIdentity, ChunkingProfile::ASTRID_V1, &bytes).unwrap();
    let second = build_content(&TestIdentity, ChunkingProfile::ASTRID_V1, &bytes).unwrap();
    assert_eq!(first, second);
    assert!(first.descriptor().chunk_count() > first.unique_chunks());
    assert_eq!(first.unique_chunks(), 1);
}

#[test]
fn insertion_reuses_the_unchanged_content_defined_chunks() {
    let original = deterministic_bytes(8 * 1024 * 1024);
    let mut edited = original.clone();
    edited.splice(3_000_000..3_000_000, [0x55; 4096]);
    let before = build_content(&TestIdentity, ChunkingProfile::ASTRID_V1, &original).unwrap();
    let after = build_content(&TestIdentity, ChunkingProfile::ASTRID_V1, &edited).unwrap();
    let before_chunks: BTreeSet<_> = before
        .records()
        .iter()
        .filter(|(_, record)| record.kind() == ObjectKind::Chunk)
        .map(|(id, _)| *id)
        .collect();
    let after_chunks: BTreeSet<_> = after
        .records()
        .iter()
        .filter(|(_, record)| record.kind() == ObjectKind::Chunk)
        .map(|(id, _)| *id)
        .collect();
    let shared = before_chunks.intersection(&after_chunks).count();
    assert!(
        shared.saturating_mul(100) >= before_chunks.len().saturating_mul(90),
        "only {shared} of {} original chunks survived a local insertion",
        before_chunks.len()
    );
}

#[test]
fn profile_identity_is_deterministic_and_seeded() {
    let bytes = deterministic_bytes(1024 * 1024);
    let first = build_content(&TestIdentity, ChunkingProfile::ASTRID_V1, &bytes).unwrap();
    let second = build_content(&TestIdentity, ChunkingProfile::ASTRID_V1, &bytes).unwrap();
    assert_eq!(first.descriptor(), second.descriptor());
    let boundaries: Vec<_> = fastcdc::v2020::FastCDC::with_level_and_seed(
        &bytes,
        16 * 1024,
        64 * 1024,
        256 * 1024,
        fastcdc::v2020::Normalization::Level1,
        0,
    )
    .map(|chunk| chunk.length)
    .collect();
    assert_eq!(
        boundaries,
        vec![
            94_129, 73_623, 28_537, 107_508, 87_622, 224_123, 45_882, 98_297, 40_690, 69_224,
            121_633, 57_308,
        ]
    );
    assert_eq!(first.descriptor().chunk_count(), boundaries.len() as u64);
    let seeded = ChunkingProfile::fastcdc_v2020(16 * 1024, 64 * 1024, 256 * 1024, 7).unwrap();
    let seeded_boundaries: Vec<_> = fastcdc::v2020::FastCDC::with_level_and_seed(
        &bytes,
        16 * 1024,
        64 * 1024,
        256 * 1024,
        fastcdc::v2020::Normalization::Level1,
        7,
    )
    .map(|chunk| chunk.length)
    .collect();
    assert_eq!(
        seeded_boundaries,
        vec![
            38_508, 66_500, 109_559, 79_560, 87_748, 95_882, 86_696, 53_024, 87_355, 46_926,
            103_947, 22_388, 92_486, 69_996, 8_001,
        ]
    );
    let alternate = build_content(&TestIdentity, seeded, &bytes).unwrap();
    assert_ne!(first.descriptor().file(), alternate.descriptor().file());
    assert_eq!(
        read_content(
            &MapSource::new(alternate.records()),
            alternate.descriptor().file()
        )
        .unwrap(),
        bytes
    );

    let zeros = build_content(
        &TestIdentity,
        ChunkingProfile::ASTRID_V1,
        &vec![0_u8; 1024 * 1024],
    )
    .unwrap();
    assert_eq!(zeros.descriptor().chunk_count(), 4);
    assert_eq!(zeros.unique_chunks(), 1);
}

#[test]
fn odd_minimum_profile_keeps_its_pre_freeze_boundaries() {
    let bytes = deterministic_bytes(4096);
    let profile = ChunkingProfile::fastcdc_v2020(65, 256, 1024, 0).unwrap();
    let boundaries: Vec<_> = fastcdc_v4::v2020::FastCDC::with_level_and_seed(
        &bytes,
        65,
        256,
        1024,
        fastcdc_v4::v2020::Normalization::Level1,
        0,
    )
    .map(|chunk| chunk.length)
    .collect();
    assert_eq!(
        boundaries,
        vec![
            75, 301, 295, 297, 568, 412, 123, 169, 324, 294, 76, 358, 283, 483, 38
        ]
    );

    let built = build_content(&TestIdentity, profile, &bytes).unwrap();
    assert_eq!(built.descriptor().chunk_count(), boundaries.len() as u64);
    assert_eq!(
        read_content(&MapSource::new(built.records()), built.descriptor().file()).unwrap(),
        bytes
    );

    // FastCDC's two-byte loop starts at floor(minimum / 2), so odd profiles
    // can canonically cut one byte below the declared minimum.
    let mut edge_bytes = vec![1_u8; 2048];
    edge_bytes[64] = 248;
    let edge_boundaries: Vec<_> = fastcdc_v4::v2020::FastCDC::with_level_and_seed(
        &edge_bytes,
        65,
        256,
        1024,
        fastcdc_v4::v2020::Normalization::Level1,
        0,
    )
    .map(|chunk| chunk.length)
    .collect();
    assert_eq!(edge_boundaries.first(), Some(&64));
    let edge = build_content(&TestIdentity, profile, &edge_bytes).unwrap();
    assert_eq!(
        read_content(&MapSource::new(edge.records()), edge.descriptor().file()).unwrap(),
        edge_bytes
    );
}

#[test]
fn whole_object_threshold_matches_the_measured_profile_policy() {
    let profile = ChunkingProfile::fastcdc_v2020(64, 256, 1024, 0).unwrap();
    for length in [1, 63, 64, 256, 1024] {
        let bytes = deterministic_bytes(length);
        let built = build_content(&TestIdentity, profile, &bytes).unwrap();
        assert_eq!(built.descriptor().chunk_count(), 1, "length {length}");
        assert_eq!(
            built
                .records()
                .iter()
                .filter(|(_, record)| record.kind() == ObjectKind::Chunk)
                .count(),
            1,
            "length {length}"
        );
    }
    let above_threshold =
        build_content(&TestIdentity, profile, &deterministic_bytes(1025)).unwrap();
    assert!(above_threshold.descriptor().chunk_count() > 1);

    let (file, source) = manual_content(profile, &[vec![1; 64], vec![2; 64]]);
    assert!(matches!(
        describe_content(&source, file),
        Err(ContentReadError::Content(ContentError::InvalidObject {
            object,
            detail: "file chunk count violates the whole-object threshold",
        })) if object == file
    ));
}

#[test]
fn declared_profile_bounds_reject_adversarial_chunk_shapes() {
    let profile = ChunkingProfile::fastcdc_v2020(64, 256, 1024, 0).unwrap();
    for chunks in [
        vec![vec![1; 63], vec![2; 962]],
        vec![vec![1; 64], vec![2; 1025]],
    ] {
        let (file, source) = manual_content(profile, &chunks);
        assert!(matches!(
            read_content(&source, file),
            Err(ContentReadError::Content(ContentError::InvalidObject {
                detail: "content shape violates the declared chunking profile",
                ..
            }))
        ));
        assert_eq!(
            source.loads.get(),
            2,
            "profile-invalid child metadata should fail before loading chunks"
        );
    }

    let expected = [vec![1; 1024], vec![2; 1]].concat();
    let (file, source) = manual_content(profile, &[vec![1; 1024], vec![2; 1]]);
    assert_eq!(read_content(&source, file).unwrap(), expected);
}

#[test]
fn alternate_in_bounds_fastcdc_cuts_are_rejected() {
    let profile = ChunkingProfile::fastcdc_v2020(64, 256, 1024, 0).unwrap();
    let bytes = deterministic_bytes(1025);
    let canonical = fastcdc::v2020::FastCDC::with_level_and_seed(
        &bytes,
        64,
        256,
        1024,
        fastcdc::v2020::Normalization::Level1,
        0,
    )
    .next()
    .unwrap()
    .length;
    let alternate = if canonical == 512 { 513 } else { 512 };
    let chunks = vec![bytes[..alternate].to_vec(), bytes[alternate..].to_vec()];
    let (file, source) = manual_content(profile, &chunks);

    assert!(matches!(
        read_content(&source, file),
        Err(ContentReadError::Content(ContentError::InvalidObject {
            detail: "chunk boundary violates the declared FastCDC profile",
            ..
        }))
    ));

    let (file, source) = manual_content(profile, &chunks);
    assert!(matches!(
        read_content_range(&source, file, alternate as u64 + 1, 1),
        Err(ContentReadError::Content(ContentError::InvalidObject {
            detail: "chunk boundary violates the declared FastCDC profile",
            ..
        }))
    ));
}

#[test]
fn malformed_and_missing_content_fail_closed() {
    let bytes = deterministic_bytes(1024 * 1024);
    let built = build_content(&TestIdentity, ChunkingProfile::ASTRID_V1, &bytes).unwrap();
    let mut source = MapSource::new(built.records());
    let missing = *source
        .records
        .iter()
        .find(|(_, record)| record.kind() == ObjectKind::Chunk)
        .unwrap()
        .0;
    source.records.remove(&missing);
    assert!(matches!(
        read_content(&source, built.descriptor().file()),
        Err(ContentReadError::Content(ContentError::MissingObject(id))) if id == missing
    ));

    let mut source = MapSource::new(built.records());
    let file = built.descriptor().file();
    let original = source.records.get(&file).unwrap();
    let mut header = original.canonical_bytes().to_vec();
    header[32..40].copy_from_slice(&(built.descriptor().chunk_count() + 1).to_le_bytes());
    let malformed = ObjectRecord::new(
        ObjectKind::File,
        original.format_version(),
        header,
        original.references().to_vec(),
        original.logical_bytes(),
        original.class(),
    )
    .unwrap();
    source.records.insert(file, malformed);
    assert!(matches!(
        read_content(&source, file),
        Err(ContentReadError::Content(
            ContentError::InvalidObject { object, .. }
        )) if object != file
    ));
}

#[test]
fn invalid_profiles_and_ranges_are_rejected() {
    assert!(matches!(
        ChunkingProfile::fastcdc_v2020(1024, 1024, 4096, 0),
        Err(ContentError::InvalidProfile(_))
    ));
    let bytes = b"range".to_vec();
    let built = build_content(&TestIdentity, ChunkingProfile::ASTRID_V1, &bytes).unwrap();
    let source = MapSource::new(built.records());
    assert!(matches!(
        read_content_range(&source, built.descriptor().file(), 4, 2),
        Err(ContentReadError::Content(
            ContentError::RangeOutOfBounds { .. }
        ))
    ));
}

#[test]
fn format_one_content_constants_are_stable() {
    let profile = ChunkingProfile::ASTRID_V1;
    assert_eq!(profile.minimum_bytes(), 16 * 1024);
    assert_eq!(profile.average_bytes(), 64 * 1024);
    assert_eq!(profile.maximum_bytes(), 256 * 1024);
    assert_eq!(profile.gear_seed(), 0);
    assert_eq!(CHUNK_TREE_FANOUT, 128);
    assert_eq!(FILE_HEADER_BYTES, 40);
}

#[test]
fn version_one_file_descriptor_matches_the_persisted_byte_layout() {
    let seed = 0x1716_1514_1312_1110;
    let logical = 0x2726_2524_2322_2120;
    let count = 0x3736_3534_3332_3130;
    let profile = ChunkingProfile::fastcdc_v2020(257, 1024, 65_538, seed).unwrap();
    let wire = [
        1, 1, 0, 1, 1, 1, 0, 0, 0, 4, 0, 0, 2, 0, 1, 0, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16,
        0x17, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35,
        0x36, 0x37,
    ];
    assert_eq!(encode_file_header(profile, logical, count), wire);
    let file = ObjectId::new([3; 32]);
    assert_eq!(
        super::decode_file_header(file, &wire).unwrap(),
        (profile, logical, count)
    );
    for index in 0..4 {
        let mut invalid = wire;
        invalid[index] ^= 1;
        assert!(matches!(super::decode_file_header(file, &invalid),
            Err(ContentError::InvalidObject { object, .. }) if object == file));
    }
}

#[test]
fn merged_final_fastcdc_chunks_are_rejected() {
    let profile = ChunkingProfile::ASTRID_V1;
    let bytes = deterministic_bytes(1024 * 1024);
    let mut chunks = Vec::new();
    for chunk in fastcdc::v2020::FastCDC::with_level_and_seed(
        &bytes,
        profile.minimum_bytes() as usize,
        profile.average_bytes() as usize,
        profile.maximum_bytes() as usize,
        fastcdc::v2020::Normalization::Level1,
        profile.gear_seed(),
    ) {
        chunks.push(bytes[chunk.offset..chunk.offset + chunk.length].to_vec());
    }
    let final_chunk = chunks.pop().unwrap();
    chunks.last_mut().unwrap().extend_from_slice(&final_chunk);
    assert!(chunks.last().unwrap().len() <= profile.maximum_bytes() as usize);
    let (file, source) = manual_content(profile, &chunks);

    assert!(matches!(
        read_content(&source, file),
        Err(ContentReadError::Content(ContentError::InvalidObject {
            detail: "final chunk violates the declared FastCDC profile",
            ..
        }))
    ));
}

#[test]
fn content_errors_preserve_typed_sources() {
    let content = ContentError::Model(ModelError::ArithmeticOverflow);
    let model_source = core::error::Error::source(&content).unwrap();
    assert_eq!(
        model_source.downcast_ref::<ModelError>(),
        Some(&ModelError::ArithmeticOverflow)
    );

    let read = ContentReadError::Source(content);
    let content_source = core::error::Error::source(&read).unwrap();
    assert!(content_source.downcast_ref::<ContentError>().is_some());
}

mod validation;

mod validation_profile;
