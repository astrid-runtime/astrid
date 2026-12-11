//! Position-independent reads through recovered arena locations.

use std::collections::BTreeMap;

use super::positional_read::{SpanError, with_span};

use super::{
    ARENA_FILE, ARENA_MAGIC, ArenaLocation, DurableError, DurableIo, FRAME_HEADER_LEN,
    FRAME_VERSION, ObjectId, ObjectRecord, PersistentObjectIdentity, RecoveryLimits, corrupt,
    frame_checksum, io_error,
};

#[cfg(test)]
thread_local! {
    static LAST_BATCH_SPANS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub(in crate::engine::durable) fn read_indexed_object<I: PersistentObjectIdentity, F: DurableIo>(
    arena: &F,
    expected_id: ObjectId,
    location: ArenaLocation,
    identity: &I,
    limits: RecoveryLimits,
) -> Result<ObjectRecord, DurableError> {
    read_indexed_object_with_payload(arena, expected_id, location, identity, limits)
        .map(|(record, _)| record)
}

/// Read and verify one object while retaining its canonical frame payload.
///
/// Physical consumers use the returned payload to derive representation
/// identity without serializing the decoded record a second time.
pub(in crate::engine::durable) fn read_indexed_object_with_payload<
    I: PersistentObjectIdentity,
    F: DurableIo,
>(
    arena: &F,
    expected_id: ObjectId,
    location: ArenaLocation,
    identity: &I,
    limits: RecoveryLimits,
) -> Result<(ObjectRecord, Vec<u8>), DurableError> {
    use super::indexed_frame::{Format, read_single};
    read_single(
        arena,
        location,
        expected_id,
        Format {
            magic: ARENA_MAGIC,
            version: FRAME_VERSION,
            limit: limits.max_frame_bytes,
            scheme: identity.scheme().into(),
        },
        frame_checksum,
        |record| *identity.identify(record).as_bytes(),
    )
    .map_err(|error| single_read_error(location, limits, error))
}

/// Resolve the index entry only through the reader for the sampled generation.
pub(in crate::engine::durable) fn read_current_indexed_object<
    I: PersistentObjectIdentity,
    F: DurableIo,
>(
    reader: &super::read_admission::Reader<F>,
    generation: u64,
    expected_id: ObjectId,
    location: ArenaLocation,
    identity: &I,
    limits: RecoveryLimits,
) -> Result<Option<ObjectRecord>, DurableError> {
    use super::indexed_frame::{Format, read_current};
    read_current(
        reader,
        generation,
        location,
        expected_id,
        Format {
            magic: ARENA_MAGIC,
            version: FRAME_VERSION,
            limit: limits.max_frame_bytes,
            scheme: identity.scheme().into(),
        },
        frame_checksum,
        |record| *identity.identify(record).as_bytes(),
    )
    .map_err(|error| single_read_error(location, limits, error))
}

fn single_read_error(
    location: ArenaLocation,
    limits: RecoveryLimits,
    error: super::indexed_frame::SingleError<std::io::Error>,
) -> DurableError {
    use super::indexed_frame::SingleError;
    match error {
        SingleError::Read(error) => {
            super::positioned::frame_read_error(ARENA_FILE, location.offset, limits, error)
        },
        SingleError::Placement => corrupt(
            ARENA_FILE,
            location.offset,
            "indexed frame location no longer matches the arena",
        ),
        SingleError::Record(error) => record_error(location.offset, error),
    }
}

pub(in crate::engine::durable) fn read_indexed_objects<
    I: PersistentObjectIdentity,
    F: DurableIo,
>(
    arena: &F,
    requested: &[(ObjectId, ArenaLocation)],
    identity: &I,
    limits: RecoveryLimits,
) -> Result<BTreeMap<ObjectId, ObjectRecord>, DurableError> {
    let mut records = BTreeMap::new();
    visit_indexed_objects(
        arena,
        requested,
        FRAME_HEADER_LEN.saturating_add(limits.max_frame_bytes),
        identity,
        limits,
        |expected_id, _location, record, _payload| {
            super::indexed_frame::collect_record(&mut records, expected_id, record);
            Ok(())
        },
    )?;
    Ok(records)
}

pub(in crate::engine::durable) fn visit_indexed_objects<
    I: PersistentObjectIdentity,
    F: DurableIo,
>(
    arena: &F,
    requested: &[(ObjectId, ArenaLocation)],
    target_span_bytes: u64,
    identity: &I,
    limits: RecoveryLimits,
    mut accept: impl FnMut(ObjectId, ArenaLocation, ObjectRecord, &[u8]) -> Result<(), DurableError>,
) -> Result<(), DurableError> {
    let ordered = super::indexed_frame::ordered(requested);
    #[cfg(test)]
    let spans = std::cell::Cell::new(0_usize);
    super::indexed_frame::dispatch(
        &ordered,
        target_span_bytes,
        limits.max_frame_bytes,
        &mut accept,
        |visitor, rows, span_start, span_len| {
            #[cfg(test)]
            spans.set(spans.get().saturating_add(1));
            with_span(arena, span_start, span_len, |span, base| {
                super::indexed_frame::deliver(
                    rows,
                    visitor,
                    |id, location| decode_indexed_frame(span, base, id, location, identity, limits),
                    |visitor, id, location, record, payload| {
                        visitor(id, location, record, payload)?;
                        Ok(visitor)
                    },
                )
            })
            .map_err(|error| match error {
                SpanError::Capacity => DurableError::EncodingOverflow,
                SpanError::Read(error) => io_error(
                    "read coalesced durable frames",
                    super::positional_error(error),
                ),
                SpanError::Consumer(error) => error,
            })
        },
    )
    .map_err(|error| match error {
        super::indexed_frame::DispatchError::Limit(loc) => DurableError::FrameTooLarge {
            file: ARENA_FILE,
            offset: loc.offset,
            declared: loc.payload_len,
            limit: limits.max_frame_bytes,
        },
        super::indexed_frame::DispatchError::Overflow => DurableError::EncodingOverflow,
        super::indexed_frame::DispatchError::Visit(e) => e,
    })?;
    #[cfg(test)]
    LAST_BATCH_SPANS.set(spans.get());
    Ok(())
}

#[cfg(test)]
pub(in crate::engine::durable) fn last_batch_spans() -> usize {
    LAST_BATCH_SPANS.get()
}

#[cfg(test)]
pub(in crate::engine::durable) fn reset_last_batch_spans() {
    LAST_BATCH_SPANS.set(0);
}

fn decode_indexed_frame<'a, I: PersistentObjectIdentity>(
    span: &'a [u8],
    start: u64,
    expected_id: ObjectId,
    location: ArenaLocation,
    identity: &I,
    limits: RecoveryLimits,
) -> Result<(ObjectRecord, &'a [u8]), DurableError> {
    use super::arena_span::Error;
    use super::indexed_frame;
    indexed_frame::read(
        span,
        start,
        location,
        expected_id,
        indexed_frame::Format {
            magic: ARENA_MAGIC,
            version: FRAME_VERSION,
            limit: limits.max_frame_bytes,
            scheme: identity.scheme().into(),
        },
        frame_checksum,
        |record| *identity.identify(record).as_bytes(),
    )
    .map_err(|error| match error {
        indexed_frame::Error::Bounds => DurableError::EncodingOverflow,
        indexed_frame::Error::Record(error) => record_error(location.offset, error),
        indexed_frame::Error::Envelope(error) => {
            let detail = match error {
                Error::Truncated => "coalesced frame is truncated",
                Error::Magic => "frame magic mismatch",
                Error::Version => "unsupported frame version",
                Error::Reserved => "reserved header bytes are non-zero",
                Error::Limit(declared) => {
                    return DurableError::FrameTooLarge {
                        file: ARENA_FILE,
                        offset: location.offset,
                        declared,
                        limit: limits.max_frame_bytes,
                    };
                },
                Error::Length => "indexed frame length no longer matches the arena",
                Error::Payload => "coalesced frame payload is truncated",
                Error::Checksum => "indexed frame checksum no longer matches the arena",
            };
            corrupt(ARENA_FILE, location.offset, detail)
        },
    })
}

fn record_error(
    offset: u64,
    error: super::verified_record::Error<super::verified_record::BodyError>,
) -> DurableError {
    use super::verified_record::Error;
    corrupt(
        ARENA_FILE,
        offset,
        match error {
            Error::Decode(e) => super::body_error_detail(e),
            Error::Identifier => "indexed object identifier mismatch",
            Error::Identity => "indexed object identity does not match its canonical record",
        },
    )
}
