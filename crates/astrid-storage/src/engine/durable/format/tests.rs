//! Known-size reference decoding and unchanged canonical frame validation.
use super::*;
use crate::engine::durable::tests::TEST_IDENTITY_SCHEME;

fn references(count: usize) -> Vec<ObjectReference> {
    (0..count)
        .map(|index| {
            ObjectReference::owns(
                ReferenceLabel::new(u64::try_from(index).unwrap().to_be_bytes().to_vec()),
                ObjectId::new([7; 32]),
            )
        })
        .collect()
}

fn reference_bytes(references: &[ObjectReference]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for reference in references {
        let label = reference.label().as_bytes();
        bytes.extend_from_slice(&u64::try_from(label.len()).unwrap().to_le_bytes());
        bytes.extend_from_slice(label);
        encode_identity(&mut bytes, TEST_IDENTITY_SCHEME, reference.target());
        bytes.push(reference.kind().code());
    }
    bytes
}

#[test]
fn prepared_reference_slots_are_overwritten_and_transferred_to_the_record() {
    let expected = references(2);
    let bytes = reference_bytes(&expected);
    let spare = references(5);
    let allocation = spare.as_ptr();
    let mut cursor = 0;
    let rows = verified_record::reference_list_into(
        &bytes,
        &mut cursor,
        TEST_IDENTITY_SCHEME.into(),
        expected.len(),
        spare,
    )
    .ok()
    .unwrap();
    assert_eq!(rows, expected);
    assert_eq!(rows.as_ptr(), allocation);
    assert_eq!(cursor, bytes.len());
}

#[test]
fn prepared_reference_slots_do_not_hide_truncation_or_change_short_slot_fallback() {
    let expected = references(2);
    let bytes = reference_bytes(&expected);
    let mut cursor = 0;
    let rows = verified_record::reference_list_into(
        &bytes,
        &mut cursor,
        TEST_IDENTITY_SCHEME.into(),
        expected.len(),
        references(1),
    )
    .ok()
    .unwrap();
    assert_eq!(rows, expected);
    let mut cursor = 0;
    let truncated = &bytes[..bytes.len() - 1];
    assert!(
        verified_record::reference_list_into(
            truncated,
            &mut cursor,
            TEST_IDENTITY_SCHEME.into(),
            expected.len(),
            references(3),
        )
        .is_err()
    );
}

#[test]
fn prepared_indexed_decode_validates_bytes_before_transferring_slots() {
    let record = ObjectRecord::new(
        ObjectKind::Chunk,
        ObjectFormatVersion::V1,
        vec![0x41; 17],
        references(2),
        17,
        ObjectClass::Data,
    )
    .unwrap();
    let id = ObjectId::new([9; 32]);
    let payload = encode_object_frame(TEST_IDENTITY_SCHEME, id, &record).unwrap();
    let mut arena = Vec::new();
    let location = super::super::arena_frame::extend_batch(
        &mut arena,
        0,
        ARENA_MAGIC,
        FRAME_VERSION,
        &payload,
        frame_checksum,
    )
    .unwrap();
    let spare = references(4);
    let allocation = spare.as_ptr();
    let format = indexed_frame::Format {
        magic: ARENA_MAGIC,
        version: FRAME_VERSION,
        limit: u64::try_from(payload.len()).unwrap(),
        scheme: TEST_IDENTITY_SCHEME.into(),
    };
    let (decoded, returned) = indexed_frame::read_into(
        &arena,
        0,
        (id, location),
        format,
        frame_checksum,
        |_| *id.as_bytes(),
        spare,
    )
    .ok()
    .unwrap();
    assert_eq!(decoded, record);
    assert_eq!(returned, payload);
    assert_eq!(decoded.references().as_ptr(), allocation);
    arena[FRAME_HEADER_LEN_USIZE] ^= 1;
    assert!(matches!(
        indexed_frame::read_into(
            &arena,
            0,
            (id, location),
            format,
            frame_checksum,
            |_| *id.as_bytes(),
            references(2),
        ),
        Err(indexed_frame::Error::Envelope(_)),
    ));
}

#[test]
fn prepared_single_indexed_read_matches_the_default_point_reader() {
    let mut file = File::native(tempfile::tempfile().unwrap());
    let record = ObjectRecord::new(
        ObjectKind::Chunk,
        ObjectFormatVersion::V1,
        vec![0x53; 27],
        references(2),
        27,
        ObjectClass::Data,
    )
    .unwrap();
    let id = ObjectId::new([9; 32]);
    let payload = encode_object_frame(TEST_IDENTITY_SCHEME, id, &record).unwrap();
    let location = super::append_frame(&mut file, ARENA_MAGIC, &payload).unwrap();
    let buffer = vec![0_u8; payload.len() + 32];
    let allocation = buffer.as_ptr();
    let spare = references(3);
    let slots = spare.as_ptr();
    let format = indexed_frame::Format {
        magic: ARENA_MAGIC,
        version: FRAME_VERSION,
        limit: u64::try_from(payload.len()).unwrap(),
        scheme: TEST_IDENTITY_SCHEME.into(),
    };
    let (decoded, bytes) = indexed_frame::read_single_into(
        &file,
        (id, location),
        format,
        frame_checksum,
        |_| *id.as_bytes(),
        indexed_frame::PreparedRead {
            payload: buffer,
            references: spare,
        },
    )
    .ok()
    .unwrap();
    assert_eq!(decoded, record);
    assert_eq!(bytes, payload);
    assert_eq!(bytes.as_ptr(), allocation);
    assert_eq!(decoded.references().as_ptr(), slots);
    let ordinary = indexed_frame::read_single(&file, location, id, format, frame_checksum, |_| {
        *id.as_bytes()
    })
    .ok()
    .unwrap();
    assert_eq!(ordinary, (decoded, bytes));
}

#[test]
fn prepared_read_pool_moves_each_resource_once_then_falls_back() {
    let mut pool = indexed_frame::PreparedReads {
        entries: vec![
            indexed_frame::PreparedRead {
                payload: vec![1; 8],
                references: references(1),
            },
            indexed_frame::PreparedRead {
                payload: vec![2; 16],
                references: references(2),
            },
        ],
    };
    let first_payload = pool.entries[1].payload.as_ptr();
    let first_refs = pool.entries[1].references.as_ptr();
    let first = pool.take();
    assert_eq!(first.payload, [2; 16]);
    assert_eq!(first.payload.as_ptr(), first_payload);
    assert_eq!(first.references.as_ptr(), first_refs);
    assert_eq!(pool.entries.len(), 1);
    let second = pool.take();
    assert_eq!(second.payload, [1; 8]);
    assert_eq!(second.references.len(), 1);
    assert!(pool.entries.is_empty());
    let fallback = pool.take();
    assert_eq!(fallback.payload, [] as [u8; 0]);
    assert_eq!(fallback.references, [] as [ObjectReference; 0]);
    assert!(pool.entries.is_empty());
}

#[test]
fn stale_generation_does_not_consume_prepared_storage_or_read_media() {
    let file = File::native(tempfile::tempfile().unwrap());
    let reader = super::super::read_admission::Reader::recovered(file, 0);
    let location = ArenaLocation {
        offset: 0,
        payload_len: 32,
        checksum: [0; 32],
    };
    let buffer = vec![0_u8; 32];
    let allocation = buffer.as_ptr();
    let mut resources = indexed_frame::PreparedReads::open(vec![indexed_frame::PreparedRead {
        payload: buffer,
        references: references(1),
    }]);
    let result = indexed_frame::read_current_pooled(
        &reader,
        0,
        (ObjectId::new([0; 32]), location),
        indexed_frame::Format {
            magic: ARENA_MAGIC,
            version: FRAME_VERSION,
            limit: 1024,
            scheme: TEST_IDENTITY_SCHEME.into(),
        },
        frame_checksum,
        |_| panic!("stale generation must not decode"),
        &mut resources,
    );
    assert!(matches!(result, Ok(None)));
    assert_eq!(resources.entries.len(), 1);
    assert_eq!(resources.entries[0].payload.as_ptr(), allocation);
}

#[test]
fn preload_carries_owned_resources_across_distinct_frontier_waves() {
    use crate::engine::durable::journal_preload::{accept, preload_state};
    use std::collections::{BTreeMap, BTreeSet};
    let parent = ObjectId::new([1; 32]);
    let child = ObjectId::new([2; 32]);
    let location = ArenaLocation {
        offset: 0,
        payload_len: 0,
        checksum: [0; 32],
    };
    let parent_record = ObjectRecord::new(
        ObjectKind::Chunk,
        ObjectFormatVersion::V1,
        Vec::new(),
        vec![ObjectReference::owns(
            ReferenceLabel::new(b"child".to_vec()),
            child,
        )],
        0,
        ObjectClass::Data,
    )
    .unwrap();
    let child_record = ObjectRecord::new(
        ObjectKind::Chunk,
        ObjectFormatVersion::V1,
        Vec::new(),
        Vec::new(),
        0,
        ObjectClass::Data,
    )
    .unwrap();
    let source = BTreeMap::from([(parent, parent_record), (child, child_record)]);
    let index = BTreeMap::from([(parent, location), (child, location)]);
    let result = preload_state(
        &index,
        BTreeSet::from([parent]),
        vec![11_u8, 22],
        |mut resources, mut loaded, requested| {
            let resource = resources.pop().ok_or("resource reused or lost")?;
            let expected = if loaded.is_empty() { 22 } else { 11 };
            assert_eq!(resource, expected);
            assert_eq!(requested.len(), 1);
            let mut next = BTreeSet::new();
            for &(id, _) in requested {
                accept(&mut loaded, &mut next, id, source[&id].clone());
            }
            Ok::<_, &str>((resources, loaded, next))
        },
        vstd::prelude::Ghost::assume_new(),
    );
    let Ok((remaining, loaded)) = result else {
        panic!("both indexed waves must finish")
    };
    assert_eq!(remaining, [] as [u8; 0]);
    assert_eq!(loaded, source);
}

#[test]
fn known_reference_counts_do_not_retain_vector_growth_slack() {
    for count in [0, 1, 2, 3, 4, 5, 8, 16] {
        let expected = references(count);
        let bytes = reference_bytes(&expected);
        let mut reader = SliceReader::new(&bytes);
        let decoded = decode_references(&mut reader, TEST_IDENTITY_SCHEME, count).unwrap();
        assert_eq!(decoded, expected);
        assert_eq!(decoded.capacity(), count);
        assert_eq!(reader.remaining(), 0);
        let record = ObjectRecord::new(
            ObjectKind::Chunk,
            ObjectFormatVersion::V1,
            vec![3; 96],
            decoded,
            96,
            ObjectClass::Data,
        )
        .unwrap();
        let id = ObjectId::new([9; 32]);
        let frame = encode_object_frame(TEST_IDENTITY_SCHEME, id, &record).unwrap();
        let (actual_id, actual) = decode_object_frame(&frame, TEST_IDENTITY_SCHEME).unwrap();
        assert_eq!(actual_id, id);
        assert_eq!(actual, record);
        assert_eq!(
            encode_object_frame(TEST_IDENTITY_SCHEME, actual_id, &actual).unwrap(),
            frame
        );
    }
}

#[test]
fn reference_decoder_keeps_bounds_tags_and_canonical_order_checks() {
    let mut bytes = reference_bytes(&references(2));
    assert!(
        decode_references(
            &mut SliceReader::new(&bytes),
            TEST_IDENTITY_SCHEME,
            usize::MAX
        )
        .is_err()
    );
    bytes.pop();
    assert!(decode_references(&mut SliceReader::new(&bytes), TEST_IDENTITY_SCHEME, 2).is_err());
    let mut bytes = reference_bytes(&references(1));
    *bytes.last_mut().unwrap() = u8::MAX;
    assert!(decode_references(&mut SliceReader::new(&bytes), TEST_IDENTITY_SCHEME, 1).is_err());

    let mut expected = references(2);
    expected.reverse();
    let mut frame = encode_object_frame(
        TEST_IDENTITY_SCHEME,
        ObjectId::new([9; 32]),
        &ObjectRecord::new(
            ObjectKind::Chunk,
            ObjectFormatVersion::V1,
            vec![],
            references(2),
            0,
            ObjectClass::Data,
        )
        .unwrap(),
    )
    .unwrap();
    let suffix = reference_bytes(&expected);
    let offset = frame.len() - suffix.len();
    frame[offset..].copy_from_slice(&suffix);
    assert_eq!(
        decode_object_frame(&frame, TEST_IDENTITY_SCHEME),
        Err("non-canonical object references")
    );
    let mut frame = encode_object_frame(
        TEST_IDENTITY_SCHEME,
        ObjectId::new([9; 32]),
        &ObjectRecord::new(
            ObjectKind::Chunk,
            ObjectFormatVersion::V1,
            vec![],
            vec![],
            0,
            ObjectClass::Data,
        )
        .unwrap(),
    )
    .unwrap();
    frame.push(0);
    assert_eq!(
        decode_object_frame(&frame, TEST_IDENTITY_SCHEME),
        Err("trailing object-frame bytes")
    );
}

#[test]
fn canonical_labels_follow_byte_order_across_long_shared_prefixes() {
    let mut labels = vec![vec![], vec![0], vec![255]];
    for len in [1, 2, 15, 16, 17, 31, 32, 33, 63, 64, 127] {
        for last in [0, 1, 127, 255] {
            let mut value = vec![0x61; len];
            value.push(last);
            labels.push(value);
        }
    }
    for left in &labels {
        for right in &labels {
            let target = ObjectId::new([3; 32]);
            let refs = vec![
                ObjectReference::owns(ReferenceLabel::new(left.clone()), target),
                ObjectReference::owns(ReferenceLabel::new(right.clone()), target),
            ];
            let record = ObjectRecord::new(
                ObjectKind::Directory,
                ObjectFormatVersion::V1,
                vec![],
                refs,
                0,
                ObjectClass::Metadata,
            );
            assert_eq!(record.is_ok(), left < right);
        }
    }
}

#[test]
fn pending_wal_keeps_the_confirmed_frame_and_record_together() {
    use crate::engine::durable::tests::TestIdentity;
    use crate::storage_model::ObjectIdentity;
    use std::sync::Arc;

    let record = ObjectRecord::new(
        ObjectKind::Commit,
        ObjectFormatVersion::V1,
        vec![7, 5],
        references(3),
        312,
        ObjectClass::Metadata,
    )
    .unwrap();
    let id = TestIdentity.identify(&record);
    let bytes: Arc<[u8]> = encode_object_frame(TEST_IDENTITY_SCHEME, id, &record)
        .unwrap()
        .into();
    let (name, retained, decoded) = pending_object_frame(&bytes, id, &TestIdentity).unwrap();
    assert!(Arc::ptr_eq(&bytes, &retained));
    assert_eq!(name, id);
    assert_eq!(*decoded, record);
    let wrong = ObjectId::new([3; 32]);
    assert!(matches!(
        pending_object_frame(&bytes, wrong, &TestIdentity),
        Err(DurableError::Corrupt {
            detail: "WAL overlay object identity mismatch",
            ..
        })
    ));
    let wrong_frame = encode_object_frame(TEST_IDENTITY_SCHEME, wrong, &record)
        .unwrap()
        .into();
    assert!(matches!(
        pending_object_frame(&wrong_frame, wrong, &TestIdentity),
        Err(DurableError::Corrupt {
            detail: "WAL overlay object identity mismatch",
            ..
        })
    ));
    let mut trailing = bytes.to_vec();
    trailing.push(1);
    assert!(matches!(
        pending_object_frame(&trailing.into(), id, &TestIdentity),
        Err(DurableError::Corrupt {
            detail: "trailing object-frame bytes",
            ..
        })
    ));
}

#[test]
fn indexed_delivery_preserves_resources_and_stops_at_the_failing_row() {
    use std::cell::Cell;
    let first = ObjectId::new([1; 32]);
    let second = ObjectId::new([2; 32]);
    let location = ArenaLocation {
        offset: 0,
        payload_len: 0,
        checksum: [0; 32],
    };
    let rows = [(first, location), (second, location)];
    let record = ObjectRecord::new(
        ObjectKind::Chunk,
        ObjectFormatVersion::V1,
        Vec::new(),
        Vec::new(),
        0,
        ObjectClass::Data,
    )
    .unwrap();
    let reads = Cell::new(0usize);
    let accepts = Cell::new(0usize);
    let result = indexed_frame::deliver_state(
        &rows,
        vec![11_u8, 22],
        |mut resources, id, _| {
            reads.set(reads.get() + 1);
            assert_eq!(resources.pop(), Some(if id == first { 22 } else { 11 }));
            Ok::<_, &str>((resources, record.clone(), &[][..]))
        },
        |resources, _, _, _, _| {
            accepts.set(accepts.get() + 1);
            Ok(resources)
        },
    );
    let (remaining, _) = result.unwrap();
    assert_eq!(remaining, [] as [u8; 0]);
    assert_eq!((reads.get(), accepts.get()), (2, 2));

    reads.set(0);
    accepts.set(0);
    let result = indexed_frame::deliver_state(
        &rows,
        (),
        |state, _, _| {
            reads.set(reads.get() + 1);
            Ok::<_, &str>((state, record.clone(), &[][..]))
        },
        |(), _, _, _, _| {
            accepts.set(accepts.get() + 1);
            Err("visitor refused")
        },
    );
    assert!(matches!(result, Err("visitor refused")));
    assert_eq!((reads.get(), accepts.get()), (1, 1));

    reads.set(0);
    accepts.set(0);
    let result = indexed_frame::deliver(
        &rows,
        (),
        |_, _| {
            reads.set(reads.get() + 1);
            Err::<(ObjectRecord, &[u8]), _>("decode refused")
        },
        |state, _, _, _, _| {
            accepts.set(accepts.get() + 1);
            Ok(state)
        },
    );
    assert!(matches!(result, Err("decode refused")));
    assert_eq!((reads.get(), accepts.get()), (1, 0));
}
