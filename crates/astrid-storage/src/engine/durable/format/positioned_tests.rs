//! Positional reconstruction uses real framing and instrumented media reads.

use std::cell::{Cell, RefCell};
use std::io::{Read, Seek, Write};
use std::ops::Range;

use super::*;
use super::{
    ARENA_FILE, ARENA_MAGIC, CHECKSUM_START, FRAME_HEADER_LEN, FRAME_HEADER_LEN_USIZE, File,
    SeekFrom, append_frame, read_frame_at,
};
use crate::engine::durable::media::StoreMetadata;

#[test]
fn shared_checksum_initial_state_preserves_frozen_frame_bytes() {
    for magic in [ARENA_MAGIC, *b"ASTRPM1\0", *b"ASTREP1\0"] {
        for length in [0_usize, 1, 64, 4096, 65_537] {
            let payload = vec![0x71; length];
            let declared = u64::try_from(length).unwrap();
            let mut original =
                blake3::Hasher::new_derive_key("astrid durable physical frame checksum v1");
            original.update(&magic);
            original.update(&FRAME_VERSION.to_le_bytes());
            original.update(&declared.to_le_bytes());
            original.update(&payload);
            assert_eq!(
                frame_checksum(magic, declared, &payload),
                *original.finalize().as_bytes()
            );
        }
    }
}

#[test]
fn prepared_frame_payload_keeps_its_allocation_and_validates_the_checksum() {
    let mut source = ObservedSource::new();
    let payload = [0x41; 23];
    let location = append_frame(&mut source, ARENA_MAGIC, &payload).unwrap();
    let buffer = vec![0_u8; 80];
    let allocation = buffer.as_ptr();
    let decode = |header: &[u8; 52]| {
        super::super::arena_frame::positioned_header(header, ARENA_MAGIC, FRAME_VERSION, 1024)
            .map_err(|_| ())
    };
    let validate = |header, bytes: &[u8]| {
        super::super::arena_frame::check_payload(header, ARENA_MAGIC, bytes, frame_checksum)
            .map_err(|_| ())
    };
    let (actual, checksum) =
        positional_read::frame_into(&source, location.offset, buffer, decode, validate)
            .ok()
            .unwrap();
    assert_eq!(actual, payload);
    assert_eq!(actual.as_ptr(), allocation);
    assert_eq!(checksum, location.checksum);
}

#[test]
fn prepared_span_reuses_the_full_buffer_across_different_read_sizes() {
    let mut source = ObservedSource::new();
    let payload: Vec<u8> = (0_u8..64).collect();
    source.write_all(&payload).unwrap();
    source.short_limit = 3;
    let mut scratch = vec![0xa5; payload.len()];
    let allocation = scratch.as_ptr();
    for (offset, size) in [(11_u64, 7_u64), (2, 40), (64, 0)] {
        let captured =
            positional_read::with_span_using(&source, offset, size, &mut scratch, |bytes, base| {
                Ok::<_, ()>((base, bytes.to_vec()))
            })
            .ok()
            .unwrap();
        assert_eq!(captured.0, offset);
        let start = usize::try_from(offset).unwrap();
        let end = start + usize::try_from(size).unwrap();
        assert_eq!(captured.1, payload[start..end]);
        assert_eq!(scratch.len(), payload.len());
        assert_eq!(scratch.as_ptr(), allocation);
    }
}

#[test]
fn prepared_span_grows_a_short_buffer_and_preserves_read_errors() {
    let mut source = ObservedSource::new();
    source.write_all(&[0x37; 32]).unwrap();
    let mut scratch = vec![0_u8; 2];
    let result = positional_read::with_span_using(&source, 4, 20, &mut scratch, |bytes, _| {
        Ok::<_, ()>(bytes.to_vec())
    });
    assert_eq!(result.ok().unwrap(), [0x37; 20]);
    assert_eq!(scratch.len(), 20);
    source.unreadable = Some(4..24);
    let result =
        positional_read::with_span_using(&source, 4, 20, &mut scratch, |_, _| Ok::<_, ()>(()));
    assert!(matches!(result, Err(positional_read::SpanError::Read(_))));
    assert_eq!(scratch.len(), 20);
}

pub(super) struct ObservedSource {
    pub(super) file: File,
    pub(super) reads: RefCell<Vec<(u64, usize)>>,
    pub(super) short_limit: usize,
    pub(super) unreadable: Option<Range<u64>>,
    pub(super) error_kind: io::ErrorKind,
    pub(super) interrupt_once: Cell<bool>,
}

impl ObservedSource {
    pub(super) fn new() -> Self {
        Self {
            file: File::native(tempfile::tempfile().unwrap()),
            reads: RefCell::new(Vec::new()),
            short_limit: usize::MAX,
            unreadable: None,
            error_kind: io::ErrorKind::Other,
            interrupt_once: Cell::new(false),
        }
    }

    fn read_frame(&self, offset: u64) -> Result<Vec<u8>, DurableError> {
        read_frame_at(
            self,
            ARENA_FILE,
            ARENA_MAGIC,
            offset,
            RecoveryLimits::process_addressable(),
        )
        .map(positioned::ValidatedFrame::into_payload)
    }
}

impl Read for ObservedSource {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.file.read(bytes)
    }
}
impl Write for ObservedSource {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.file.write(bytes)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}
impl Seek for ObservedSource {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        self.file.seek(position)
    }
}
impl DurableIo for ObservedSource {
    fn durable_metadata(&self) -> io::Result<StoreMetadata> {
        self.file.durable_metadata()
    }
    fn durable_set_len(&self, length: u64) -> io::Result<()> {
        self.file.durable_set_len(length)
    }
    fn durable_sync_data(&self) -> io::Result<()> {
        self.file.durable_sync_data()
    }

    fn durable_sync_repaired_tail(&self) -> io::Result<()> {
        self.file.durable_sync_repaired_tail()
    }

    fn durable_read_at(&self, bytes: &mut [u8], offset: u64) -> io::Result<usize> {
        self.reads.borrow_mut().push((offset, bytes.len()));
        if self.interrupt_once.replace(false) {
            return Err(io::Error::from(io::ErrorKind::Interrupted));
        }
        let length = bytes.len().min(self.short_limit);
        let end = offset.saturating_add(u64::try_from(length).unwrap());
        if self
            .unreadable
            .as_ref()
            .is_some_and(|range| offset < range.end && end > range.start)
        {
            return Err(io::Error::new(
                self.error_kind,
                "injected range read failure",
            ));
        }
        self.file.durable_read_at(&mut bytes[..length], offset)
    }
}

#[test]
fn descending_frames_read_only_the_requested_ranges() {
    let mut source = ObservedSource::new();
    let locations: Vec<_> = (0_u64..4096)
        .map(|value| append_frame(&mut source, ARENA_MAGIC, &value.to_le_bytes()).unwrap())
        .collect();
    for (value, location) in locations.iter().enumerate().rev() {
        let payload = read_frame_at(
            &source,
            ARENA_FILE,
            ARENA_MAGIC,
            location.offset,
            RecoveryLimits::process_addressable(),
        )
        .unwrap()
        .into_payload();
        assert_eq!(payload, u64::try_from(value).unwrap().to_le_bytes());
    }
    assert_eq!(
        source
            .reads
            .borrow()
            .iter()
            .map(|(_, length)| *length)
            .sum::<usize>(),
        locations.len() * (FRAME_HEADER_LEN_USIZE + 8),
    );
}

#[test]
fn boundary_headers_payloads_and_large_frames_use_the_same_validator() {
    for prefix in [
        TRANSFER_BUFFER_BYTES - 3,
        TRANSFER_BUFFER_BYTES - FRAME_HEADER_LEN_USIZE - 3,
    ] {
        for length in [0, 17, TRANSFER_BUFFER_BYTES - 1, TRANSFER_BUFFER_BYTES * 3] {
            let mut source = ObservedSource::new();
            source.write_all(&vec![0xa5; prefix]).unwrap();
            let expected = vec![0x39; length];
            let location = append_frame(&mut source, ARENA_MAGIC, &expected).unwrap();
            assert_eq!(
                read_frame_at(
                    &source,
                    ARENA_FILE,
                    ARENA_MAGIC,
                    location.offset,
                    RecoveryLimits::process_addressable(),
                )
                .unwrap()
                .into_payload(),
                expected
            );
            if length >= TRANSFER_BUFFER_BYTES {
                assert!(
                    source
                        .reads
                        .borrow()
                        .contains(&(location.offset + FRAME_HEADER_LEN, length,))
                );
            }
        }
    }
}

#[test]
fn short_reads_eof_and_sparse_offsets_terminate() {
    let mut source = ObservedSource::new();
    source.short_limit = 7;
    let far = u64::try_from(TRANSFER_BUFFER_BYTES).unwrap() * 1024 + 11;
    source.seek(SeekFrom::Start(far)).unwrap();
    // append_frame seeks to end, so extend the sparse file first.
    source.durable_set_len(far).unwrap();
    let location = append_frame(&mut source, ARENA_MAGIC, b"sparse frame").unwrap();
    assert_eq!(location.offset, far);
    assert_eq!(source.read_frame(far).unwrap(), b"sparse frame");
    let length = source.file.metadata().unwrap().len();
    for offset in [length - 1, length, length + 1, u64::MAX] {
        assert!(matches!(
            source.read_frame(offset),
            Err(DurableError::Io { .. })
        ));
    }
    source.durable_set_len(length - 1).unwrap();
    assert!(matches!(
        source.read_frame(far),
        Err(DurableError::Io { .. })
    ));
}

#[test]
fn sparse_active_frames_read_no_unrequested_history() {
    let mut source = ObservedSource::new();
    let first = append_frame(&mut source, ARENA_MAGIC, b"first").unwrap();
    let width = u64::try_from(TRANSFER_BUFFER_BYTES).unwrap();
    let far = width * 1024 + 11;
    source.durable_set_len(far).unwrap();
    let last = append_frame(&mut source, ARENA_MAGIC, b"last").unwrap();
    source.durable_set_len((far / width + 1) * width).unwrap();
    for (location, expected) in [(last, b"last".as_slice()), (first, b"first".as_slice())] {
        assert_eq!(
            read_frame_at(
                &source,
                ARENA_FILE,
                ARENA_MAGIC,
                location.offset,
                RecoveryLimits::process_addressable(),
            )
            .unwrap()
            .into_payload(),
            expected
        );
    }
    let reads = source.reads.borrow();
    assert_eq!(reads.len(), 4, "only each frame header and body are read");
    let requested_bytes: usize = reads.iter().map(|(_, length)| length).sum();
    assert_eq!(requested_bytes, FRAME_HEADER_LEN_USIZE * 2 + 9);
}

#[test]
fn failures_outside_requested_ranges_are_not_read() {
    for blocked in [0..1, 4096..4097] {
        let mut source = ObservedSource::new();
        source.durable_set_len(1024).unwrap();
        let location = append_frame(&mut source, ARENA_MAGIC, b"requested").unwrap();
        source.unreadable = Some(blocked);
        assert_eq!(source.read_frame(location.offset).unwrap(), b"requested");
        assert!(
            source
                .reads
                .borrow()
                .contains(&(location.offset, FRAME_HEADER_LEN_USIZE))
        );
    }
}

#[test]
fn requested_range_failures_remain_io_errors() {
    for kind in [io::ErrorKind::Other, io::ErrorKind::Interrupted] {
        let mut source = ObservedSource::new();
        let location = append_frame(&mut source, ARENA_MAGIC, b"requested").unwrap();
        source.short_limit = 7;
        source.unreadable = Some(FRAME_HEADER_LEN + 2..FRAME_HEADER_LEN + 3);
        source.error_kind = kind;
        let error = read_frame_at(
            &source,
            ARENA_FILE,
            ARENA_MAGIC,
            location.offset,
            RecoveryLimits::process_addressable(),
        )
        .unwrap_err();
        assert!(matches!(error, DurableError::Io { source, .. } if source.kind() == kind));
    }
}

#[test]
fn interrupted_requested_reads_propagate_and_allow_explicit_retry() {
    let mut source = ObservedSource::new();
    append_frame(&mut source, ARENA_MAGIC, b"requested").unwrap();
    source.interrupt_once.set(true);
    assert!(matches!(
        source.read_frame(0),
        Err(DurableError::Io { source, .. }) if source.kind() == io::ErrorKind::Interrupted
    ));
    assert_eq!(source.read_frame(0).unwrap(), b"requested");
}

#[test]
fn malformed_frames_and_limits_fail_closed() {
    for mutation in [0, 8, 10, CHECKSUM_START, FRAME_HEADER_LEN_USIZE] {
        let mut source = ObservedSource::new();
        append_frame(&mut source, ARENA_MAGIC, b"requested").unwrap();
        source
            .seek(SeekFrom::Start(u64::try_from(mutation).unwrap()))
            .unwrap();
        source.write_all(&[0xff]).unwrap();
        assert!(matches!(
            source.read_frame(0),
            Err(DurableError::Corrupt { .. })
        ));
    }
    let mut source = ObservedSource::new();
    append_frame(&mut source, ARENA_MAGIC, b"requested").unwrap();
    let mut limits = RecoveryLimits::process_addressable();
    limits.max_frame_bytes = 1;
    assert!(matches!(
        read_frame_at(&source, ARENA_FILE, ARENA_MAGIC, 0, limits),
        Err(DurableError::FrameTooLarge {
            declared: 9,
            limit: 1,
            ..
        })
    ));
}

#[test]
fn coalesced_read_checks_overflow_only_after_confirming_adjacency() {
    use crate::engine::durable::tests::TestIdentity;
    let source = ObservedSource::new();
    let id = ObjectId::new([0x51; 32]);
    let first = ArenaLocation {
        offset: 0,
        payload_len: 0,
        checksum: [0; 32],
    };
    let read = |offset| {
        let later = ArenaLocation {
            offset,
            payload_len: u64::MAX,
            ..first
        };
        visit_indexed_objects(
            &source,
            &[(id, later), (id, first)],
            FRAME_HEADER_LEN,
            &TestIdentity,
            RecoveryLimits::process_addressable(),
            |_, _, _, _| panic!("empty arena cannot deliver a record"),
        )
    };
    assert!(matches!(
        read(FRAME_HEADER_LEN),
        Err(DurableError::EncodingOverflow)
    ));
    assert!(source.reads.borrow().is_empty());
    assert!(read(FRAME_HEADER_LEN + 1).is_err());
    assert_eq!(*source.reads.borrow(), vec![(0, FRAME_HEADER_LEN_USIZE)]);
}

#[test]
fn coalesced_delivery_preserves_order_and_stops_at_the_first_failure() {
    use crate::engine::durable::tests::{TEST_IDENTITY_SCHEME, TestIdentity};
    use crate::storage_model::ObjectIdentity;

    let mut source = ObservedSource::new();
    let mut frames = Vec::new();
    for byte in 0..3 {
        let record = ObjectRecord::new(
            ObjectKind::Chunk,
            ObjectFormatVersion::V1,
            vec![byte],
            Vec::new(),
            1,
            ObjectClass::Data,
        )
        .unwrap();
        let id = TestIdentity.identify(&record);
        let payload = encode_object_frame(TEST_IDENTITY_SCHEME, id, &record).unwrap();
        let location = append_frame(&mut source, ARENA_MAGIC, &payload).unwrap();
        frames.push((id, location, record, payload));
    }
    let requests: Vec<_> = frames
        .iter()
        .rev()
        .map(|(id, loc, _, _)| (*id, *loc))
        .collect();
    let visit = |rows: &[(ObjectId, ArenaLocation)], reject_at: Option<usize>, target| {
        let mut seen = Vec::new();
        let outcome = visit_indexed_objects(
            &source,
            rows,
            target,
            &TestIdentity,
            RecoveryLimits::process_addressable(),
            |id, loc, record, payload| {
                seen.push((id, loc, record, payload.to_vec()));
                if reject_at == Some(seen.len()) {
                    return Err(DurableError::EncodingOverflow);
                }
                Ok(())
            },
        );
        (outcome, seen)
    };
    let (outcome, seen) = visit(&requests, None, u64::MAX);
    outcome.unwrap();
    assert_eq!(seen, frames);
    let duplicates = [requests[0], requests[2], requests[0], requests[1]];
    source.reads.borrow_mut().clear();
    let (outcome, seen) = visit(&duplicates, None, u64::MAX);
    outcome.unwrap();
    let mut expected = frames.clone();
    expected.push(frames[2].clone());
    assert_eq!(seen, expected);
    let last = &frames[2];
    let frame_len = FRAME_HEADER_LEN_USIZE.saturating_add(last.3.len());
    let batch_len = frames
        .iter()
        .map(|(_, _, _, payload)| FRAME_HEADER_LEN_USIZE.saturating_add(payload.len()))
        .sum();
    assert_eq!(
        *source.reads.borrow(),
        vec![(frames[0].1.offset, batch_len), (last.1.offset, frame_len)]
    );

    let (outcome, seen) = visit(&requests, Some(2), u64::MAX);
    assert!(matches!(outcome, Err(DurableError::EncodingOverflow)));
    assert_eq!(seen, frames[..2]);
    source.reads.borrow_mut().clear();
    let (outcome, seen) = visit(&requests, Some(2), 0);
    assert!(matches!(outcome, Err(DurableError::EncodingOverflow)));
    assert_eq!(seen, frames[..2]);
    let reads: Vec<_> = frames[..2]
        .iter()
        .map(|(_, loc, _, payload)| {
            (
                loc.offset,
                FRAME_HEADER_LEN_USIZE.saturating_add(payload.len()),
            )
        })
        .collect();
    assert_eq!(*source.reads.borrow(), reads);
    let mut wrong_identity = requests;
    wrong_identity[1].0 = frames[0].0;
    let (outcome, seen) = visit(&wrong_identity, None, u64::MAX);
    assert!(outcome.is_err());
    assert_eq!(seen, frames[..1]);
}

#[test]
fn partial_coalesced_read_propagates_io_error_before_delivery() {
    use crate::engine::durable::tests::TestIdentity;
    let mut source = ObservedSource::new();
    source.write_all(&[0; 7]).unwrap();
    let row = (
        ObjectId::new([0x51; 32]),
        ArenaLocation {
            offset: 0,
            payload_len: 4,
            checksum: [0; 32],
        },
    );
    source.short_limit = 7;
    source.unreadable = Some(7..8);
    source.error_kind = io::ErrorKind::PermissionDenied;
    let failure = visit_indexed_objects(
        &source,
        &[row],
        u64::MAX,
        &TestIdentity,
        RecoveryLimits::process_addressable(),
        |_, _, _, _| panic!("a partially filled span cannot deliver its first object"),
    );
    assert!(
        matches!(failure, Err(DurableError::Io { source, .. }) if source.kind() == io::ErrorKind::PermissionDenied)
    );
    assert_eq!(source.reads.borrow().len(), 2);
    assert_eq!(source.reads.borrow()[1].0, 7);
}

#[test]
fn indexed_object_hashes_frame_once_and_still_checks_index_and_object_identity() {
    use crate::engine::durable::tests::{TEST_IDENTITY_SCHEME, TestIdentity};
    use crate::storage_model::ObjectIdentity;
    let mut source = ObservedSource::new();
    let record = ObjectRecord::new(
        ObjectKind::Chunk,
        ObjectFormatVersion::V1,
        vec![0x42; 262_144],
        Vec::new(),
        262_144,
        ObjectClass::Data,
    )
    .unwrap();
    let id = TestIdentity.identify(&record);
    let payload = encode_object_frame(TEST_IDENTITY_SCHEME, id, &record).unwrap();
    let location = append_frame(&mut source, ARENA_MAGIC, &payload).unwrap();
    FRAME_CHECKSUM_PASSES.with(|passes| passes.set(0));
    assert_eq!(
        read_indexed_object(
            &source,
            id,
            location,
            &TestIdentity,
            RecoveryLimits::process_addressable()
        )
        .unwrap(),
        record
    );
    assert_eq!(
        FRAME_CHECKSUM_PASSES.with(Cell::get),
        1,
        "one immutable payload must not be rehashed to compare its verified digest with the index"
    );
    let mut wrong_index = location;
    wrong_index.checksum[0] ^= 1;
    assert!(
        read_indexed_object(
            &source,
            id,
            wrong_index,
            &TestIdentity,
            RecoveryLimits::process_addressable()
        )
        .is_err()
    );
    assert!(
        read_indexed_object(
            &source,
            ObjectId::new([0x99; 32]),
            location,
            &TestIdentity,
            RecoveryLimits::process_addressable()
        )
        .is_err()
    );
    let fake_id = ObjectId::new([0x77; 32]);
    let wrong_identity = encode_object_frame(TEST_IDENTITY_SCHEME, fake_id, &record).unwrap();
    let wrong_location = append_frame(&mut source, ARENA_MAGIC, &wrong_identity).unwrap();
    assert!(
        read_indexed_object(
            &source,
            id,
            wrong_location,
            &TestIdentity,
            RecoveryLimits::process_addressable()
        )
        .is_err(),
        "wire ID must match the index independently of canonical identity"
    );
    assert!(
        read_indexed_object(
            &source,
            fake_id,
            wrong_location,
            &TestIdentity,
            RecoveryLimits::process_addressable()
        )
        .is_err()
    );
}

#[test]
fn indexed_tail_hashes_frame_once_and_still_checks_index_checksum() {
    let mut source = ObservedSource::new();
    let location = append_frame(&mut source, ARENA_MAGIC, b"verified tail").unwrap();
    FRAME_CHECKSUM_PASSES.with(|passes| passes.set(0));
    verify_indexed_tail(&mut source, location, RecoveryLimits::process_addressable()).unwrap();
    assert_eq!(FRAME_CHECKSUM_PASSES.with(Cell::get), 1);
    let mut wrong_index = location;
    wrong_index.checksum[0] ^= 1;
    assert!(
        verify_indexed_tail(
            &mut source,
            wrong_index,
            RecoveryLimits::process_addressable()
        )
        .is_err()
    );
}

#[test]
fn indexed_tail_preserves_header_checksum_and_index_length_guards() {
    let mut source = ObservedSource::new();
    let location = append_frame(&mut source, ARENA_MAGIC, b"verified tail").unwrap();
    let mut wrong_length = location;
    wrong_length.payload_len = wrong_length.payload_len.strict_add(1);
    assert!(
        verify_indexed_tail(
            &mut source,
            wrong_length,
            RecoveryLimits::process_addressable()
        )
        .is_err()
    );
    source
        .seek(SeekFrom::Start(u64::try_from(CHECKSUM_START).unwrap()))
        .unwrap();
    source.write_all(&[location.checksum[0] ^ 1]).unwrap();
    assert!(
        verify_indexed_tail(&mut source, location, RecoveryLimits::process_addressable()).is_err()
    );
}

#[test]
fn indexed_identity_read_stays_inside_the_declared_frame() {
    use crate::engine::durable::tests::TEST_IDENTITY_SCHEME;

    let id = ObjectId::new([7; 32]);
    let mut identity = Vec::new();
    encode_identity(&mut identity, TEST_IDENTITY_SCHEME, id);
    let limits = RecoveryLimits::process_addressable();
    let mut arena = ObservedSource::new();
    let short = append_frame(&mut arena, ARENA_MAGIC, &identity[..identity.len() - 1]).unwrap();
    let exact = append_frame(&mut arena, ARENA_MAGIC, &identity).unwrap();

    assert!(matches!(
        verify_indexed_location(&mut arena, id, short, TEST_IDENTITY_SCHEME, limits),
        Err(DurableError::Corrupt { file: ARENA_FILE, offset, .. }) if offset == short.offset
    ));
    assert_eq!(
        arena.stream_position().unwrap(),
        short.offset + FRAME_HEADER_LEN
    );

    verify_indexed_location(&mut arena, id, exact, TEST_IDENTITY_SCHEME, limits).unwrap();
    assert_eq!(
        arena.stream_position().unwrap(),
        exact.offset + FRAME_HEADER_LEN + exact.payload_len
    );
}
