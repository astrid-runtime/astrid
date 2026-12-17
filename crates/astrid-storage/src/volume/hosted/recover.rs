//! Hosted volume recovery, commit snapshots, and the EOF durability footer.

#[cfg(test)]
use std::cell::Cell;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Seek, SeekFrom, Write};

use super::{
    CheckpointFormat, MAX_REGION_NAME_BYTES, METADATA_TRANSACTION_REGION, Operation,
    RECORD_FIXED_BYTES, RECORD_MAGIC, RegionState, VOLUME_MAGIC, VolumeRegion, invalid_transition,
    metadata_apply_error, metadata_decode_error, metadata_replay, overlay_extent, truncate_extents,
};

mod index;
mod paged_catalogue;
mod region_create;
mod snapshot;
use super::footer::{self, Boundary};
use super::metadata_wire::metadata_payload_fits;
use super::operation::is_commit_boundary;
use snapshot::decode_region_snapshot;
pub(super) use snapshot::{encode_region_snapshot, snapshot_bytes};

pub(super) use index::read_index_page;

const RECOVERY_BUFFER_BYTES: usize = 64 * 1024;
// This bounds one commit record/catalogue and its ordinary replay tail. It is
// a framing/allocation guard, not a ceiling on live extents: immutable index
// pages are verified separately. A checkpoint-local ownership set retains
// selected record offsets, bounded by disjoint committed physical page bytes;
// it is dropped before the recovered namespace is returned.
pub(super) const MAX_COMMIT_SNAPSHOT_BYTES: u64 = 16 * 1024 * 1024;
const SNAPSHOT_MAGIC: [u8; 8] = *b"ASTMAP1\0";
const FOOTER_MAGIC: [u8; 8] = footer::MAGIC;
pub(super) const FOOTER_BYTES: usize = footer::WIDTH;

#[cfg(test)]
thread_local! {
    static READ_HEADER_COUNT: Cell<usize> = const { Cell::new(0) };
    static READ_AT_COUNT: Cell<usize> = const { Cell::new(0) };
}

#[cfg(test)]
mod scan_tests;

#[cfg(test)]
pub(super) fn reset_read_header_count() {
    READ_HEADER_COUNT.with(|count| count.set(0));
}

#[cfg(test)]
pub(super) fn read_header_count() -> usize {
    READ_HEADER_COUNT.with(Cell::get)
}

#[derive(Debug)]
pub(super) struct Recovery {
    pub(super) checkpoint_format: CheckpointFormat,
    pub(super) regions: BTreeMap<VolumeRegion, RegionState>,
    pub(super) sequence: u64,
    pub(super) valid_len: u64,
    pub(super) durable_len: u64,
    pub(super) last_commit_offset: u64,
    pub(super) last_snapshot_end: u64,
    pub(super) footer_present: bool,
}

#[derive(Clone, Debug)]
struct RecordHeader {
    start: u64,
    total_len: u64,
    sequence: u64,
    operation: Operation,
    logical_offset: u64,
    checksum: [u8; 32],
    name: VolumeRegion,
    payload: footer::PayloadSpan,
}

pub(super) fn recover_container(file: &mut File) -> io::Result<Recovery> {
    if let Some(recovery) = recover_from_footer(file)? {
        return Ok(recovery);
    }
    advise_random_access(file);
    recover_from_headers(file)
}

pub(super) fn write_footer(
    mut file: &File,
    last_commit_offset: u64,
    durable_len: u64,
    sequence: u64,
) -> io::Result<()> {
    if last_commit_offset == 0 {
        return Err(invalid_transition("volume footer has no commit"));
    }
    footer::write(
        &mut file,
        &Boundary {
            checkpoint: last_commit_offset,
            end: durable_len,
            sequence,
        },
        footer_checksum,
    )
}

impl footer::Output for &File {
    type Error = io::Error;

    fn truncate(&mut self, end: u64) -> io::Result<()> {
        self.set_len(end)
    }

    fn seek_to(&mut self, end: u64) -> io::Result<()> {
        self.seek(SeekFrom::Start(end)).map(|_| ())
    }

    fn write_bytes(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.write_all(bytes)
    }
}

fn recover_from_footer(file: &File) -> io::Result<Option<Recovery>> {
    let physical_len = file.metadata()?.len();
    let Some(footer_offset) = footer::eof_footer_offset(physical_len) else {
        return Ok(None);
    };
    recover_footer_at(file, footer_offset, physical_len, true)
}

fn recover_footer_at(
    file: &File,
    footer_offset: u64,
    physical_len: u64,
    footer_present: bool,
) -> io::Result<Option<Recovery>> {
    let Some((boundary, (header, checkpoint_format, regions))) = footer::read_and_load_checkpoint(
        footer_offset,
        physical_len,
        VOLUME_MAGIC.len() as u64,
        |offset| footer::read_footer_bytes(&HostedPositionalFile(file), offset).map_err(read_error),
        footer_checksum,
        |offset, limit| read_checkpoint(file, offset, limit),
        |offset, header, payload: Vec<u8>| {
            let format = index::checkpoint_format(&payload);
            let regions = index::decode_checkpoint(file, &payload, offset, header.sequence)?;
            Ok((header, format, regions))
        },
    )?
    else {
        return Ok(None);
    };
    let (snapshot_end, regions) = footer::finish_checkpoint(
        &boundary,
        header.total_len,
        header.sequence,
        regions,
        |regions, sequence, start, end, expected| {
            replay_checkpoint_tail(file, regions, sequence, start, end, expected)
        },
    )
    .map_err(|error| match error {
        footer::CheckpointTailError::Tail(error) => error,
        footer::CheckpointTailError::Checkpoint(error) => match error {
            footer::CheckpointReplayError::Overflow => {
                io::Error::other("volume checkpoint end overflow")
            },
            footer::CheckpointReplayError::Extent => {
                invalid_transition("volume checkpoint extends past durable length")
            },
            footer::CheckpointReplayError::Sequence => {
                invalid_transition("volume footer sequence does not match checkpoint")
            },
        },
    })?;
    let Boundary {
        checkpoint: last_commit_offset,
        end: durable_len,
        sequence,
    } = boundary;
    Ok(Some(Recovery {
        checkpoint_format,
        regions,
        sequence,
        valid_len: durable_len,
        durable_len,
        last_commit_offset,
        last_snapshot_end: snapshot_end,
        footer_present,
    }))
}

fn recover_from_headers(file: &File) -> io::Result<Recovery> {
    let physical_len = file.metadata()?.len();
    let mut offset = VOLUME_MAGIC.len() as u64;
    let mut sequence = 0_u64;
    let mut write_buffer = vec![0; RECOVERY_BUFFER_BYTES];
    let mut regions = BTreeMap::new();
    let mut committed_sequence = 0_u64;
    let mut committed_offset = offset;
    let mut last_commit_offset = 0_u64;
    let mut last_snapshot_end = 0_u64;
    let mut checkpoint_format = CheckpointFormat::Legacy;
    while offset < physical_len {
        let remaining = physical_len.saturating_sub(offset);
        let mut marker = [0_u8; FOOTER_MAGIC.len()];
        if remaining >= FOOTER_MAGIC.len() as u64 {
            read_exact_at(file, offset, &mut marker)?;
        }
        match footer::classify_scan_entry(marker, remaining, RECORD_FIXED_BYTES as u64) {
            footer::ScanEntry::Footer => {
                if let Some(mut recovery) = recover_footer_at(file, offset, physical_len, false)? {
                    recovery.footer_present = false;
                    return Ok(recovery);
                }
                // An incomplete footer leaves the last applied Commit selected.
                break;
            },
            footer::ScanEntry::Short => break,
            footer::ScanEntry::Record => {},
        }
        let header = match read_header(file, offset, physical_len) {
            Ok(Some(header)) => header,
            Ok(None) => break,
            Err(_error) if can_discard_tail(file, offset, committed_offset, physical_len)? => {
                break;
            },
            Err(error) => return Err(error),
        };
        let progress = footer::recover_record_progress(
            sequence,
            header.sequence,
            offset,
            header.total_len,
            physical_len,
        )
        .map_err(|error| scan_progress_error(&error))?;
        let is_commit = header.operation == Operation::Commit;
        let applied = footer::apply_scan_record(
            regions,
            &header,
            &progress,
            (committed_offset, committed_sequence),
            is_commit,
            |header| read_scanned_payload(file, header, &mut write_buffer),
            |mut regions, header, payload| {
                apply_scanned_record(file, &mut regions, header, payload)?;
                Ok::<_, io::Error>(regions)
            },
        );
        let payload;
        (regions, (committed_offset, committed_sequence), payload) = match applied {
            Ok(result) => result,
            Err(footer::ScanApplyError::Payload(original, _))
                if can_discard_tail(file, offset, committed_offset, physical_len)? =>
            {
                regions = original;
                break;
            },
            Err(
                footer::ScanApplyError::Payload(_, error) | footer::ScanApplyError::Apply(error),
            ) => return Err(error),
        };
        sequence = progress.sequence;
        offset = progress.end;
        (checkpoint_format, last_commit_offset, last_snapshot_end) = footer::scanned_checkpoint(
            (checkpoint_format, last_commit_offset, last_snapshot_end),
            is_commit,
            payload.buffered(),
            header.start,
            progress.end,
            index::checkpoint_format,
        );
    }
    // A torn tail requires replay at the exact scanned commit boundary.
    let ((committed_offset, committed_sequence), regions) = footer::select_committed_namespace(
        regions,
        offset,
        (committed_offset, committed_sequence),
        |end, sequence| replay_committed_namespace(file, end, sequence),
    )?;
    Ok(Recovery {
        checkpoint_format,
        regions,
        sequence: committed_sequence,
        valid_len: committed_offset,
        durable_len: committed_offset,
        last_commit_offset,
        last_snapshot_end,
        footer_present: false,
    })
}

fn scan_progress_error(error: &footer::ProgressError) -> io::Error {
    match error {
        footer::ProgressError::Sequence => {
            invalid_transition("Astrid volume record sequence is not contiguous")
        },
        footer::ProgressError::Offset => io::Error::other("volume scan offset overflow"),
        footer::ProgressError::Extent => {
            invalid_transition("volume scan record exceeds its physical extent")
        },
    }
}

fn replay_committed_namespace(
    file: &File,
    committed_end: u64,
    committed_sequence: u64,
) -> io::Result<BTreeMap<VolumeRegion, RegionState>> {
    let write_buffer = std::cell::RefCell::new(vec![0; RECOVERY_BUFFER_BYTES]);
    let (sequence, regions, _) = footer::replay_committed_prefix(
        VOLUME_MAGIC.len() as u64,
        committed_end,
        BTreeMap::new(),
        |offset, end| {
            Ok(read_header(file, offset, end)?.map(|header| {
                let length = header.total_len;
                let sequence = header.sequence;
                (header, length, sequence)
            }))
        },
        |regions, header| {
            footer::load_and_apply_record(
                regions,
                &header,
                |selected| read_scanned_payload(file, selected, &mut write_buffer.borrow_mut()),
                |mut regions, selected, payload| {
                    apply_scanned_record(file, &mut regions, selected, payload)?;
                    Ok(regions)
                },
            )
            .map(|(regions, _)| regions)
            .map_err(|error| match error {
                footer::ScanApplyError::Payload(_, error)
                | footer::ScanApplyError::Apply(error) => error,
            })
        },
        |header| header.operation == Operation::Commit,
    )
    .map_err(|error| match error {
        footer::PrefixError::Read(error) | footer::PrefixError::Apply(error) => error,
        footer::PrefixError::Truncated => invalid_transition("truncated committed volume prefix"),
        footer::PrefixError::Terminal => {
            invalid_transition("committed volume prefix does not end in a Commit")
        },
        footer::PrefixError::Boundary(footer::TailError::Sequence) => {
            invalid_transition("non-contiguous committed volume prefix")
        },
        footer::PrefixError::Boundary(footer::TailError::Overflow) => {
            invalid_transition("committed volume prefix offset overflow")
        },
        footer::PrefixError::Boundary(footer::TailError::Extent) | footer::PrefixError::Overrun => {
            invalid_transition("committed volume prefix overrun")
        },
    })?;
    if !footer::tail_complete(committed_end, sequence, committed_end, committed_sequence) {
        return Err(invalid_transition(
            "replayed volume prefix disagrees with the scanned commit sequence",
        ));
    }
    Ok(regions)
}

fn apply_write_record(
    regions: &mut BTreeMap<VolumeRegion, RegionState>,
    header: &RecordHeader,
    payload: Option<&[u8]>,
    selected: footer::AuthenticatedWrite,
) -> io::Result<()> {
    let selected = footer::admitted_write_span(header.payload, selected, payload.is_some())
        .map_err(|error| match error {
            footer::TailWriteSpanError::Unexpected => {
                invalid_transition("write retained an unexpected payload")
            },
            error => tail_write_span_error(&error),
        })?;
    let region_state = region_create::select_recovered_region(regions, &header.name)
        .ok_or_else(|| invalid_transition("write before create"))?;
    region_create::apply_recovered_write(
        region_state.length,
        header.logical_offset,
        selected,
        || invalid_transition("write range overflow"),
        |start, end, physical, length| {
            if !region_create::install_first_recovered_extent(region_state, start, end, physical) {
                overlay_extent(&mut region_state.extents, start, end, physical);
                region_state.length = length;
            }
            Ok(())
        },
    )
}

fn apply_record(
    file: &File,
    regions: &mut BTreeMap<VolumeRegion, RegionState>,
    header: &RecordHeader,
    payload: Option<&[u8]>,
) -> io::Result<()> {
    match header.operation {
        Operation::Commit => {
            if !is_commit_boundary(
                header.operation,
                header.name.journal_bytes(),
                header.logical_offset,
            ) {
                return Err(invalid_transition("invalid volume commit boundary"));
            }
            footer::apply_commit_payload(
                regions,
                payload,
                header.start,
                header.sequence,
                |bytes, offset, sequence| index::decode_checkpoint(file, bytes, offset, sequence),
            )?;
        },
        Operation::Write => return Err(invalid_transition("write replay lacks checksum evidence")),
        Operation::Create => {
            if payload.is_some_and(|payload| !payload.is_empty())
                || !region_create::create_recovered_region(
                    regions,
                    header.name.clone(),
                    RegionState::default(),
                )
            {
                return Err(invalid_transition("invalid create"));
            }
        },
        Operation::Truncate => {
            if payload.is_some_and(|payload| !payload.is_empty()) {
                return Err(invalid_transition("truncate has payload"));
            }
            let region_state = region_create::select_recovered_region(regions, &header.name)
                .ok_or_else(|| invalid_transition("truncate before create"))?;
            truncate_extents(&mut region_state.extents, header.logical_offset);
            region_state.base_limit = super::reclaim_region::truncate_base(
                region_state.base_limit,
                header.logical_offset,
            );
            region_state.length = header.logical_offset;
        },
        Operation::Remove => {
            if payload.is_some_and(|payload| !payload.is_empty())
                || !region_create::remove_recovered_region(regions, &header.name)
            {
                return Err(invalid_transition("invalid remove"));
            }
        },
        Operation::Rename | Operation::Replace => {
            let payload =
                payload.ok_or_else(|| invalid_transition("missing region transition payload"))?;
            let destination =
                decode_region_key(payload, "region transition destination is not UTF-8")?;
            let replace = header.operation == Operation::Replace;
            super::region_move::move_region(regions, &header.name, destination, replace).map_err(
                |error| match error {
                    super::region_move::MoveError::Destination if replace => {
                        invalid_transition("replace destination is absent")
                    },
                    super::region_move::MoveError::Destination => {
                        invalid_transition("rename destination exists")
                    },
                    super::region_move::MoveError::Source => {
                        invalid_transition("region transition source is absent")
                    },
                },
            )?;
        },
        Operation::MetadataTransaction => {
            if header.name.as_str() != METADATA_TRANSACTION_REGION || header.logical_offset != 0 {
                return Err(invalid_transition("invalid metadata transaction envelope"));
            }
            let payload = payload
                .ok_or_else(|| invalid_transition("missing metadata transaction payload"))?;
            metadata_replay::apply_payload(regions, payload).map_err(|error| match error {
                metadata_replay::ReplayError::Decode(error) => metadata_decode_error(error),
                metadata_replay::ReplayError::Apply(error) => metadata_apply_error(&error),
            })?;
        },
        Operation::IndexPage => {
            index::validate_index_page(header, payload)?;
        },
    }
    Ok(())
}

fn read_header(file: &File, offset: u64, physical_len: u64) -> io::Result<Option<RecordHeader>> {
    let remaining = physical_len.saturating_sub(offset);
    if remaining < RECORD_FIXED_BYTES as u64 {
        return Ok(None);
    }
    #[cfg(test)]
    READ_HEADER_COUNT.with(|count| count.set(count.get().saturating_add(1)));
    let fixed = read_fixed_record(file, offset)?;
    if fixed[..RECORD_MAGIC.len()] != RECORD_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid Astrid volume record magic at {offset}"),
        ));
    }
    let Some((span, (sequence, operation, logical_offset, checksum))) =
        footer::decode_fixed_record(&fixed, offset, physical_len, MAX_REGION_NAME_BYTES)
    else {
        let total_len = u64::from_le_bytes(read_array::<8>(&fixed[8..16])?);
        return handle_bad_length(file, offset, physical_len, total_len, remaining);
    };
    let operation = Operation::decode(operation).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "unknown Astrid volume operation",
        )
    })?;
    let name = read_record_name(file, &span)?;
    Ok(Some(RecordHeader {
        start: span.start,
        total_len: span.total,
        sequence,
        operation,
        logical_offset,
        checksum,
        name,
        payload: span.payload(),
    }))
}

fn read_record_name(file: &File, span: &footer::RecordSpan) -> io::Result<VolumeRegion> {
    let bytes = footer::read_record_name(&HostedPositionalFile(file), span).map_err(read_error)?;
    decode_region_key(&bytes, "non-UTF-8 region name")
}

pub(super) fn decode_region_key(
    bytes: &[u8],
    utf8_error: &'static str,
) -> io::Result<VolumeRegion> {
    crate::volume::decode_region_text(
        bytes,
        || io::Error::new(io::ErrorKind::InvalidData, utf8_error),
        crate::volume::invalid_region_name,
    )
}

fn handle_bad_length(
    file: &File,
    offset: u64,
    physical_len: u64,
    total_len: u64,
    remaining: u64,
) -> io::Result<Option<RecordHeader>> {
    if total_len > remaining {
        if can_discard_tail(file, offset, offset, physical_len)? {
            return Ok(None);
        }
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid interior Astrid volume record length at {offset}"),
        ));
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        format!("invalid Astrid volume record length at {offset}"),
    ))
}

enum ScannedPayload {
    Write(footer::AuthenticatedWrite),
    Buffered(Option<Vec<u8>>),
}

impl ScannedPayload {
    fn buffered(&self) -> Option<&[u8]> {
        match self {
            Self::Write(_) => None,
            Self::Buffered(payload) => payload.as_deref(),
        }
    }
}

fn read_scanned_payload(
    file: &File,
    header: &RecordHeader,
    write_buffer: &mut [u8],
) -> io::Result<ScannedPayload> {
    if header.operation == Operation::Write {
        verify_tail_write_checksum(file, header, write_buffer).map(ScannedPayload::Write)
    } else {
        read_record_payload(file, header).map(ScannedPayload::Buffered)
    }
}

fn apply_scanned_record(
    file: &File,
    regions: &mut BTreeMap<VolumeRegion, RegionState>,
    header: &RecordHeader,
    payload: &ScannedPayload,
) -> io::Result<()> {
    match payload {
        ScannedPayload::Write(span) if header.operation == Operation::Write => {
            apply_write_record(regions, header, None, *span)
        },
        ScannedPayload::Write(_) => Err(tail_write_span_error(
            &footer::TailWriteSpanError::Unexpected,
        )),
        ScannedPayload::Buffered(payload) => {
            apply_record(file, regions, header, payload.as_deref())
        },
    }
}

fn read_record_payload(file: &File, header: &RecordHeader) -> io::Result<Option<Vec<u8>>> {
    let fits = if header.operation == Operation::Commit {
        header.payload.length <= MAX_COMMIT_SNAPSHOT_BYTES
    } else {
        metadata_payload_fits(header.payload.length)
    };
    footer::read_scan_payload(
        &HostedPositionalFile(file),
        header.payload,
        header.operation == Operation::Write,
        fits,
        |payload| verify_record_checksum(header, payload),
    )
    .map_err(|error| match error {
        footer::ScanPayloadError::Bound => {
            invalid_transition("Astrid volume metadata payload exceeds the recovery bound")
        },
        footer::ScanPayloadError::Read(footer::SelectedPayloadError::Length) => {
            invalid_transition("volume metadata payload too large")
        },
        footer::ScanPayloadError::Read(footer::SelectedPayloadError::Read(
            footer::PayloadReadError::Read(error),
        )) => read_error(error),
        footer::ScanPayloadError::Read(footer::SelectedPayloadError::Read(
            footer::PayloadReadError::Verify(error),
        )) => error,
    })
}

fn record_hasher(header: &RecordHeader) -> io::Result<blake3::Hasher> {
    let mut hasher = blake3::Hasher::new_derive_key("astrid volume record v1");
    let name = header.name.as_str().as_bytes();
    let name_len =
        u16::try_from(name.len()).map_err(|_| invalid_transition("region name too long"))?;
    footer::add_record_checksum_prefix(
        &mut hasher,
        header.sequence,
        header.operation as u8,
        name_len,
        header.logical_offset,
        header.payload.length,
        name,
    );
    Ok(hasher)
}

fn verify_record_checksum(header: &RecordHeader, payload: &[u8]) -> io::Result<()> {
    let mut hasher = record_hasher(header)?;
    hasher.update(payload);
    check_record_hash(header, hasher.finalize())
}

impl footer::PayloadHash for blake3::Hasher {
    fn add(&mut self, bytes: &[u8]) {
        self.update(bytes);
    }
}

fn verify_tail_write_checksum(
    file: &File,
    header: &RecordHeader,
    buffer: &mut [u8],
) -> io::Result<footer::AuthenticatedWrite> {
    let mut hasher = record_hasher(header)?;
    footer::verify_streamed_payload(
        &HostedPositionalFile(file),
        header.payload,
        buffer,
        &mut hasher,
        |context| check_record_hash(header, context.finalize()),
    )
    .map_err(|error| match error {
        footer::PayloadReadError::Read(error) => read_error(error),
        footer::PayloadReadError::Verify(error) => error,
    })
}

fn check_record_hash(header: &RecordHeader, hash: blake3::Hash) -> io::Result<()> {
    if hash.as_bytes() != &header.checksum {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Astrid volume record checksum mismatch",
        ));
    }
    Ok(())
}

fn read_checkpoint(
    file: &File,
    offset: u64,
    durable_len: u64,
) -> io::Result<Option<(RecordHeader, Vec<u8>)>> {
    let Some(header) = read_header(file, offset, durable_len)? else {
        return Ok(None);
    };
    if !is_commit_boundary(
        header.operation,
        header.name.journal_bytes(),
        header.logical_offset,
    ) {
        return Ok(None);
    }
    let payload = read_record_payload(file, &header)?.unwrap_or_default();
    if payload.is_empty() {
        return Ok(None);
    }
    Ok(Some((header, payload)))
}

fn tail_write_span_error(error: &footer::TailWriteSpanError) -> io::Error {
    invalid_transition(match error {
        footer::TailWriteSpanError::Missing => "checkpoint tail write lacks checksum evidence",
        footer::TailWriteSpanError::Unexpected => "checkpoint tail metadata carries write evidence",
        footer::TailWriteSpanError::Mismatch => {
            "checkpoint tail checksum evidence has a different payload span"
        },
    })
}

fn replay_checkpoint_tail(
    file: &File,
    regions: BTreeMap<VolumeRegion, RegionState>,
    sequence: u64,
    offset: u64,
    durable_len: u64,
    footer_sequence: u64,
) -> io::Result<BTreeMap<VolumeRegion, RegionState>> {
    let tail = durable_len
        .checked_sub(offset)
        .ok_or_else(|| io::Error::other("volume checkpoint tail underflow"))?;
    if tail > MAX_COMMIT_SNAPSHOT_BYTES {
        return Err(invalid_transition(
            "volume checkpoint tail exceeds format bound",
        ));
    }
    let write_buffer = std::cell::RefCell::new(vec![0_u8; RECOVERY_BUFFER_BYTES]);
    footer::replay_tail(
        offset,
        sequence,
        durable_len,
        footer_sequence,
        regions,
        |regions, offset, sequence, durable_len| {
            let remaining = durable_len.saturating_sub(offset);
            if remaining < RECORD_FIXED_BYTES as u64 {
                return Err(invalid_transition("truncated volume checkpoint tail"));
            }
            let Some(header) = read_header(file, offset, durable_len)? else {
                return Err(invalid_transition("truncated volume checkpoint tail"));
            };
            let applied = footer::replay_authenticated_record(
                &header,
                footer::TailRecordBounds {
                    offset,
                    previous: sequence,
                    length: header.total_len,
                    sequence: header.sequence,
                    limit: durable_len,
                    commits: header.operation == Operation::Commit,
                },
                regions,
                |selected| {
                    if selected.operation == Operation::Write {
                        verify_tail_write_checksum(file, selected, &mut write_buffer.borrow_mut())
                            .map(Some)
                    } else {
                        Ok(None)
                    }
                },
                |selected| read_record_payload(file, selected),
                |mut regions, record, authenticated, payload| {
                    let write_span = footer::select_tail_write_span(
                        record.operation == Operation::Write,
                        record.payload,
                        authenticated,
                    )
                    .map_err(|error| tail_write_span_error(&error))?;
                    if let Some(span) = write_span {
                        apply_write_record(&mut regions, record, payload.as_deref(), span)?;
                    } else {
                        apply_record(file, &mut regions, record, payload.as_deref())?;
                    }
                    Ok(regions)
                },
            )
            .map_err(|error| match error {
                footer::AuthenticatedReplayError::Boundary(footer::TailError::Sequence) => {
                    invalid_transition("Astrid volume record sequence is not contiguous")
                },
                footer::AuthenticatedReplayError::Boundary(footer::TailError::Overflow) => {
                    io::Error::other("volume checkpoint tail overflow")
                },
                footer::AuthenticatedReplayError::Boundary(footer::TailError::Extent) => {
                    invalid_transition("volume checkpoint tail record overruns durable length")
                },
                footer::AuthenticatedReplayError::Payload(footer::PayloadError::Snapshot) => {
                    invalid_transition("volume checkpoint tail contains a later snapshot")
                },
                footer::AuthenticatedReplayError::Payload(footer::PayloadError::Io(error))
                | footer::AuthenticatedReplayError::Apply(error) => error,
            })?;
            Ok((
                applied.end,
                applied.sequence,
                header.operation == Operation::Commit,
                applied.state,
            ))
        },
    )
    .map_err(|error| match error {
        footer::TailReplayError::Record(error) => error,
        footer::TailReplayError::Commit => {
            invalid_transition("volume checkpoint tail does not end at a commit")
        },
        footer::TailReplayError::Boundary => {
            invalid_transition("volume footer sequence does not match recovered tail")
        },
    })
}

#[cfg(test)]
pub(super) fn legacy_reader_accepts_terminal_snapshot(
    file: &File,
    last_commit_offset: u64,
    durable_len: u64,
    sequence: u64,
) -> io::Result<bool> {
    let Some(header) = read_header(file, last_commit_offset, durable_len)? else {
        return Ok(false);
    };
    if !is_commit_boundary(
        header.operation,
        header.name.journal_bytes(),
        header.logical_offset,
    ) || header.sequence != sequence
        || header.total_len != durable_len.saturating_sub(last_commit_offset)
    {
        return Ok(false);
    }
    let payload = read_record_payload(file, &header)?.unwrap_or_default();
    Ok(!payload.is_empty())
}

fn can_discard_tail(file: &File, failed: u64, committed_end: u64, end: u64) -> io::Result<bool> {
    if failed < committed_end {
        return Ok(false);
    }
    footer::scanned_uncommitted_tail(
        failed,
        committed_end,
        end,
        (vec![0_u8; RECOVERY_BUFFER_BYTES], RECORD_MAGIC),
        |offset, length, mut buffer| {
            read_exact_at(file, offset, &mut buffer[..length])?;
            Ok(buffer)
        },
        |candidate| physically_valid_record_at(file, candidate, end),
        vstd::prelude::Ghost::assume_new(),
    )
}

fn physically_valid_record_at(file: &File, offset: u64, end: u64) -> io::Result<bool> {
    footer::protects_suffix(
        offset,
        end,
        |offset, end| read_header_without_tail_scan(file, offset, end),
        |header| header.operation == Operation::Write,
        |header| read_record_payload(file, header),
    )
}

fn read_header_without_tail_scan(
    file: &File,
    offset: u64,
    physical_len: u64,
) -> io::Result<Option<RecordHeader>> {
    let remaining = physical_len.saturating_sub(offset);
    if remaining < RECORD_FIXED_BYTES as u64 {
        return Ok(None);
    }
    let fixed = read_fixed_record(file, offset)?;
    if fixed[..RECORD_MAGIC.len()] != RECORD_MAGIC {
        return Ok(None);
    }
    let Some((span, (sequence, operation, logical_offset, checksum))) =
        footer::decode_fixed_record(&fixed, offset, physical_len, MAX_REGION_NAME_BYTES)
    else {
        return Ok(None);
    };
    let name = footer::read_record_name(&HostedPositionalFile(file), &span).map_err(read_error)?;
    let Ok(name) = decode_region_key(&name, "non-UTF-8 region name") else {
        return Ok(None);
    };
    Ok(Some(RecordHeader {
        start: span.start,
        total_len: span.total,
        sequence,
        operation: match Operation::decode(operation) {
            Some(operation) => operation,
            None => return Ok(None),
        },
        logical_offset,
        checksum,
        name,
        payload: span.payload(),
    }))
}

fn footer_checksum(prefix: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key("astrid volume footer v1");
    hasher.update(prefix);
    *hasher.finalize().as_bytes()
}

fn read_array<const N: usize>(bytes: &[u8]) -> io::Result<[u8; N]> {
    bytes
        .try_into()
        .map_err(|_| invalid_transition("invalid volume record integer"))
}

struct HostedPositionalFile<'a>(&'a File);

impl crate::engine::hosted_positional::Media for HostedPositionalFile<'_> {
    type Error = io::Error;

    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> io::Result<usize> {
        #[cfg(test)]
        READ_AT_COUNT.with(|count| count.set(count.get().strict_add(1)));
        file_read_at(self.0, buffer, offset)
    }
}

fn read_fixed_record(file: &File, offset: u64) -> io::Result<[u8; RECORD_FIXED_BYTES]> {
    footer::read_fixed_record(&HostedPositionalFile(file), offset).map_err(read_error)
}

pub(super) fn read_exact_at(file: &File, offset: u64, buffer: &mut [u8]) -> io::Result<()> {
    crate::engine::hosted_positional::exact(&HostedPositionalFile(file), offset, buffer)
        .map_err(read_error)
}

fn read_error(error: crate::engine::hosted_positional::Error<io::Error>) -> io::Error {
    use crate::engine::hosted_positional::Error;
    match error {
        Error::Offset => io::Error::other("volume positional read offset overflow"),
        Error::Length => io::Error::other("volume positional read length overflow"),
        Error::Short => io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated Astrid volume record",
        ),
        Error::Io(error) => error,
    }
}

#[cfg(unix)]
fn file_read_at(file: &File, buffer: &mut [u8], offset: u64) -> io::Result<usize> {
    use std::os::unix::fs::FileExt as _;
    file.read_at(buffer, offset)
}

#[cfg(windows)]
fn file_read_at(file: &File, buffer: &mut [u8], offset: u64) -> io::Result<usize> {
    use std::os::windows::fs::FileExt as _;
    file.seek_read(buffer, offset)
}

#[cfg(not(any(unix, windows)))]
fn file_read_at(file: &File, buffer: &mut [u8], offset: u64) -> io::Result<usize> {
    use std::io::{Read, Seek};
    let mut clone = file.try_clone()?;
    clone.seek(SeekFrom::Start(offset))?;
    clone.read(buffer)
}

#[cfg(target_os = "linux")]
fn advise_random_access(file: &File) {
    use nix::fcntl::{PosixFadviseAdvice, posix_fadvise};
    let _ = posix_fadvise(file, 0, 0, PosixFadviseAdvice::POSIX_FADV_RANDOM);
}

#[cfg(target_vendor = "apple")]
fn advise_random_access(file: &File) {
    use nix::fcntl::{FcntlArg, fcntl};
    let _ = fcntl(file, FcntlArg::F_RDAHEAD(false));
}

#[cfg(not(any(target_os = "linux", target_vendor = "apple")))]
fn advise_random_access(_file: &File) {}
