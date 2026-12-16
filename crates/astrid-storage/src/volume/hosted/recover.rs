//! Hosted volume recovery, commit snapshots, and the EOF durability footer.

#[cfg(test)]
use std::cell::Cell;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Seek, SeekFrom, Write};

use super::{
    COMMIT_REGION, CheckpointFormat, Extent, MAX_REGION_NAME_BYTES, METADATA_TRANSACTION_REGION,
    Operation, RECORD_FIXED_BYTES, RECORD_MAGIC, RegionState, VOLUME_MAGIC, VolumeRegion,
    apply_metadata_mutations, decode_metadata_mutations, invalid_transition, overlay_extent,
    truncate_extents,
};

mod index;
mod region_create;
mod snapshot;
use super::footer::{self, Boundary};
use snapshot::decode_region_snapshot;
pub(super) use snapshot::{encode_region_snapshot, snapshot_bytes};

pub(super) use index::read_index_page;

const RECOVERY_BUFFER_BYTES: usize = 64 * 1024;
const MAX_METADATA_PAYLOAD_BYTES: u64 = 2 * 1024 * 1024;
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
    total_len: u64,
    sequence: u64,
    operation: Operation,
    logical_offset: u64,
    checksum: [u8; 32],
    name: VolumeRegion,
    payload_offset: u64,
    payload_len: u64,
}

pub(super) fn recover_container(file: &mut File) -> io::Result<Recovery> {
    if let Some(recovery) = recover_from_footer(file)? {
        return Ok(recovery);
    }
    advise_random_access(file);
    recover_from_headers(file)
}

pub(super) fn write_footer(
    file: &mut File,
    last_commit_offset: u64,
    durable_len: u64,
    sequence: u64,
) -> io::Result<()> {
    if last_commit_offset == 0 {
        return Err(invalid_transition("volume footer has no commit"));
    }
    footer::write(
        file,
        &Boundary {
            checkpoint: last_commit_offset,
            end: durable_len,
            sequence,
        },
        footer_checksum,
    )
}

impl footer::Output for File {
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
    if physical_len < FOOTER_BYTES as u64 {
        return Ok(None);
    }
    let footer_offset = physical_len
        .checked_sub(FOOTER_BYTES as u64)
        .ok_or_else(|| io::Error::other("volume footer offset underflow"))?;
    recover_footer_at(file, footer_offset, physical_len, true)
}

fn recover_footer_at(
    file: &File,
    footer_offset: u64,
    physical_len: u64,
    footer_present: bool,
) -> io::Result<Option<Recovery>> {
    let Some(Boundary {
        checkpoint: last_commit_offset,
        end: durable_len,
        sequence,
    }) = footer::read(
        footer_offset,
        physical_len,
        VOLUME_MAGIC.len() as u64,
        |offset| -> io::Result<[u8; FOOTER_BYTES]> {
            let mut bytes = [0_u8; FOOTER_BYTES];
            read_exact_at(file, offset, &mut bytes)?;
            Ok(bytes)
        },
        footer_checksum,
    )?
    else {
        return Ok(None);
    };
    let Some((header, payload)) = read_checkpoint(file, last_commit_offset, durable_len)? else {
        return Ok(None);
    };
    let checkpoint_format = index::checkpoint_format(&payload);
    let mut regions =
        index::decode_checkpoint(file, &payload, last_commit_offset, header.sequence)?;
    let snapshot_end = last_commit_offset
        .checked_add(header.total_len)
        .ok_or_else(|| io::Error::other("volume checkpoint end overflow"))?;
    if snapshot_end > durable_len {
        return Err(invalid_transition(
            "volume checkpoint extends past durable length",
        ));
    }
    if snapshot_end == durable_len {
        if header.sequence != sequence {
            return Err(invalid_transition(
                "volume footer sequence does not match checkpoint",
            ));
        }
    } else {
        replay_checkpoint_tail(
            file,
            &mut regions,
            header.sequence,
            snapshot_end,
            durable_len,
            sequence,
        )?;
    }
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
    let mut regions = BTreeMap::new();
    let mut committed_sequence = 0_u64;
    let mut committed_offset = offset;
    let mut last_commit_offset = 0_u64;
    let mut last_snapshot_end = 0_u64;
    let mut checkpoint_format = CheckpointFormat::Legacy;
    while offset < physical_len {
        if physical_len.saturating_sub(offset) >= FOOTER_MAGIC.len() as u64 {
            let mut marker = [0_u8; FOOTER_MAGIC.len()];
            read_exact_at(file, offset, &mut marker)?;
            if marker == FOOTER_MAGIC {
                if let Some(mut recovery) = recover_footer_at(file, offset, physical_len, false)? {
                    recovery.footer_present = false;
                    return Ok(recovery);
                }
                // A recognizable but damaged footer is an uncommitted tail;
                // the last Commit already captured the durable namespace.
                break;
            }
        }
        let remaining = physical_len.saturating_sub(offset);
        if remaining < RECORD_FIXED_BYTES as u64 {
            break;
        }
        let header = match read_header(file, offset, physical_len) {
            Ok(Some(header)) => header,
            Ok(None) => break,
            Err(_error)
                if offset >= committed_offset
                    && !has_physically_valid_record_after(
                        file,
                        offset.saturating_add(1),
                        physical_len,
                    )? =>
            {
                break;
            },
            Err(error) => return Err(error),
        };
        if header.sequence != sequence.saturating_add(1) {
            return Err(invalid_transition(
                "Astrid volume record sequence is not contiguous",
            ));
        }
        let payload = match read_record_payload(file, &header) {
            Ok(payload) => payload,
            Err(_error)
                if !has_physically_valid_record_after(
                    file,
                    offset.saturating_add(1),
                    physical_len,
                )? =>
            {
                break;
            },
            Err(error) => return Err(error),
        };
        apply_record(file, &mut regions, &header, payload.as_deref())?;
        sequence = header.sequence;
        offset = offset
            .checked_add(header.total_len)
            .ok_or_else(|| io::Error::other("volume scan offset overflow"))?;
        if header.operation == Operation::Commit {
            committed_sequence = sequence;
            committed_offset = offset;
            if let Some(payload) = payload.as_ref().filter(|bytes| !bytes.is_empty()) {
                checkpoint_format = index::checkpoint_format(payload);
                last_commit_offset = offset
                    .checked_sub(header.total_len)
                    .ok_or_else(|| io::Error::other("volume commit offset underflow"))?;
                last_snapshot_end = offset;
            }
        }
    }
    Ok(Recovery {
        checkpoint_format,
        // A torn/uncommitted tail is uncommon. Replay its validated committed
        // prefix once rather than cloning the entire extent namespace at each
        // commit. Both paths retain all framing and transition checks.
        regions: if offset == committed_offset {
            regions
        } else {
            replay_committed_namespace(file, committed_offset)?
        },
        sequence: committed_sequence,
        valid_len: committed_offset,
        durable_len: committed_offset,
        last_commit_offset,
        last_snapshot_end,
        footer_present: false,
    })
}

fn replay_committed_namespace(
    file: &File,
    committed_end: u64,
) -> io::Result<BTreeMap<VolumeRegion, RegionState>> {
    let mut regions = BTreeMap::new();
    let mut offset = VOLUME_MAGIC.len() as u64;
    let mut sequence = 0_u64;
    while offset < committed_end {
        let header = read_header(file, offset, committed_end)?
            .ok_or_else(|| invalid_transition("truncated committed volume prefix"))?;
        if header.sequence != sequence.saturating_add(1) {
            return Err(invalid_transition("non-contiguous committed volume prefix"));
        }
        let payload = read_record_payload(file, &header)?;
        apply_record(file, &mut regions, &header, payload.as_deref())?;
        sequence = header.sequence;
        offset = offset
            .checked_add(header.total_len)
            .ok_or_else(|| invalid_transition("committed volume prefix offset overflow"))?;
    }
    if offset != committed_end {
        return Err(invalid_transition("committed volume prefix overrun"));
    }
    Ok(regions)
}

fn apply_write_record(
    regions: &mut BTreeMap<VolumeRegion, RegionState>,
    header: &RecordHeader,
    payload: Option<&[u8]>,
) -> io::Result<()> {
    if payload.is_some() || header.payload_len == 0 {
        return Err(invalid_transition("write retained an unexpected payload"));
    }
    let region_state = region_create::select_recovered_region(regions, &header.name)
        .ok_or_else(|| invalid_transition("write before create"))?;
    region_create::apply_recovered_write(
        region_state.length,
        header.logical_offset,
        header.payload_len,
        header.payload_offset,
        || invalid_transition("write range overflow"),
        |start, end, physical, length| {
            overlay_extent(&mut region_state.extents, start, end, physical);
            region_state.length = length;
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
            if header.name.as_str() != COMMIT_REGION || header.logical_offset != 0 {
                return Err(invalid_transition("invalid volume commit boundary"));
            }
            if let Some(payload) = payload.filter(|payload| !payload.is_empty()) {
                if index::checkpoint_format(payload) == CheckpointFormat::Paged {
                    *regions = index::decode_checkpoint(
                        file,
                        payload,
                        header_start(header)?,
                        header.sequence,
                    )?;
                } else {
                    *regions = snapshot::decode_region_snapshot(payload, header_start(header)?)?;
                }
            }
        },
        Operation::Write => apply_write_record(regions, header, payload)?,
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
            let destination = String::from_utf8(payload.to_vec())
                .map_err(|_| invalid_transition("region transition destination is not UTF-8"))?;
            let destination = VolumeRegion::new(destination)?;
            if header.operation == Operation::Rename && regions.contains_key(&destination) {
                return Err(invalid_transition("rename destination exists"));
            }
            if header.operation == Operation::Replace && !regions.contains_key(&destination) {
                return Err(invalid_transition("replace destination is absent"));
            }
            let source = regions
                .remove(&header.name)
                .ok_or_else(|| invalid_transition("region transition source is absent"))?;
            regions.insert(destination, source);
        },
        Operation::MetadataTransaction => {
            if header.name.as_str() != METADATA_TRANSACTION_REGION || header.logical_offset != 0 {
                return Err(invalid_transition("invalid metadata transaction envelope"));
            }
            let payload = payload
                .ok_or_else(|| invalid_transition("missing metadata transaction payload"))?;
            let mutations = decode_metadata_mutations(payload)?;
            apply_metadata_mutations(regions, &mutations)?;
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
    let mut fixed = [0_u8; RECORD_FIXED_BYTES];
    read_exact_at(file, offset, &mut fixed)?;
    if fixed[..RECORD_MAGIC.len()] != RECORD_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid Astrid volume record magic at {offset}"),
        ));
    }
    let total_len = u64::from_le_bytes(read_array::<8>(&fixed[8..16])?);
    let name_length = usize::from(u16::from_le_bytes(read_array::<2>(&fixed[25..27])?));
    let payload_len = u64::from_le_bytes(read_array::<8>(&fixed[35..43])?);
    let declared = (RECORD_FIXED_BYTES as u64)
        .checked_add(name_length as u64)
        .and_then(|value| value.checked_add(payload_len));
    if total_len < RECORD_FIXED_BYTES as u64
        || declared != Some(total_len)
        || name_length == 0
        || name_length > MAX_REGION_NAME_BYTES
    {
        return handle_bad_length(file, offset, physical_len, total_len, remaining);
    }
    if total_len > remaining {
        return handle_bad_length(file, offset, physical_len, total_len, remaining);
    }
    let operation = Operation::decode(fixed[24])?;
    let name_offset = offset
        .checked_add(RECORD_FIXED_BYTES as u64)
        .ok_or_else(|| io::Error::other("volume region name offset overflow"))?;
    let mut name = vec![0_u8; name_length];
    read_exact_at(file, name_offset, &mut name)?;
    let name = String::from_utf8(name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 region name"))?;
    let name = VolumeRegion::new(name)?;
    let payload_offset = name_offset
        .checked_add(name_length as u64)
        .ok_or_else(|| io::Error::other("volume payload offset overflow"))?;
    Ok(Some(RecordHeader {
        total_len,
        sequence: u64::from_le_bytes(read_array::<8>(&fixed[16..24])?),
        operation,
        logical_offset: u64::from_le_bytes(read_array::<8>(&fixed[27..35])?),
        checksum: read_array::<32>(&fixed[43..75])?,
        name,
        payload_offset,
        payload_len,
    }))
}

fn handle_bad_length(
    file: &File,
    offset: u64,
    physical_len: u64,
    total_len: u64,
    remaining: u64,
) -> io::Result<Option<RecordHeader>> {
    if total_len > remaining
        && has_physically_valid_record_after(file, offset.saturating_add(1), physical_len)?
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid interior Astrid volume record length at {offset}"),
        ));
    }
    if total_len > remaining {
        return Ok(None);
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        format!("invalid Astrid volume record length at {offset}"),
    ))
}

fn read_record_payload(file: &File, header: &RecordHeader) -> io::Result<Option<Vec<u8>>> {
    if header.operation == Operation::Write {
        return Ok(None);
    }
    let max_payload = if header.operation == Operation::Commit {
        MAX_COMMIT_SNAPSHOT_BYTES
    } else {
        MAX_METADATA_PAYLOAD_BYTES
    };
    if header.payload_len > max_payload {
        return Err(invalid_transition(
            "Astrid volume metadata payload exceeds the recovery bound",
        ));
    }
    let length = usize::try_from(header.payload_len)
        .map_err(|_| invalid_transition("volume metadata payload too large"))?;
    let mut payload = vec![0_u8; length];
    read_exact_at(file, header.payload_offset, &mut payload)?;
    verify_record_checksum(header, &payload)?;
    Ok(Some(payload))
}

fn record_hasher(header: &RecordHeader) -> io::Result<blake3::Hasher> {
    let mut hasher = blake3::Hasher::new_derive_key("astrid volume record v1");
    hasher.update(&header.sequence.to_le_bytes());
    hasher.update(&[header.operation as u8]);
    let name = header.name.as_str().as_bytes();
    let name_len =
        u16::try_from(name.len()).map_err(|_| invalid_transition("region name too long"))?;
    hasher.update(&name_len.to_le_bytes());
    hasher.update(&header.logical_offset.to_le_bytes());
    hasher.update(&header.payload_len.to_le_bytes());
    hasher.update(name);
    Ok(hasher)
}

fn verify_record_checksum(header: &RecordHeader, payload: &[u8]) -> io::Result<()> {
    let mut hasher = record_hasher(header)?;
    hasher.update(payload);
    check_record_hash(header, hasher.finalize())
}

fn verify_tail_write_checksum(
    file: &File,
    header: &RecordHeader,
    buffer: &mut [u8],
) -> io::Result<()> {
    let mut hasher = record_hasher(header)?;
    let mut remaining = header.payload_len;
    let mut offset = header.payload_offset;
    while remaining > 0 {
        let length = usize::try_from(remaining.min(buffer.len() as u64))
            .map_err(|_| invalid_transition("volume checksum read length overflow"))?;
        read_exact_at(file, offset, &mut buffer[..length])?;
        hasher.update(&buffer[..length]);
        offset = offset
            .checked_add(length as u64)
            .ok_or_else(|| invalid_transition("volume checksum read offset overflow"))?;
        remaining = remaining.strict_sub(length as u64);
    }
    check_record_hash(header, hasher.finalize())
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
    if header.operation != Operation::Commit
        || header.name.as_str() != COMMIT_REGION
        || header.logical_offset != 0
    {
        return Ok(None);
    }
    let payload = read_record_payload(file, &header)?.unwrap_or_default();
    if payload.is_empty() {
        return Ok(None);
    }
    Ok(Some((header, payload)))
}

fn replay_checkpoint_tail(
    file: &File,
    regions: &mut BTreeMap<VolumeRegion, RegionState>,
    mut sequence: u64,
    mut offset: u64,
    durable_len: u64,
    footer_sequence: u64,
) -> io::Result<()> {
    let tail = durable_len
        .checked_sub(offset)
        .ok_or_else(|| io::Error::other("volume checkpoint tail underflow"))?;
    if tail > MAX_COMMIT_SNAPSHOT_BYTES {
        return Err(invalid_transition(
            "volume checkpoint tail exceeds format bound",
        ));
    }
    let mut last_was_commit = false;
    let mut write_buffer = vec![0_u8; RECOVERY_BUFFER_BYTES];
    while offset < durable_len {
        let remaining = durable_len.saturating_sub(offset);
        if remaining < RECORD_FIXED_BYTES as u64 {
            return Err(invalid_transition("truncated volume checkpoint tail"));
        }
        let Some(header) = read_header(file, offset, durable_len)? else {
            return Err(invalid_transition("truncated volume checkpoint tail"));
        };
        let (record_end, next_sequence) = footer::replay_record(
            &header,
            offset,
            sequence,
            header.total_len,
            header.sequence,
            durable_len,
            |record| {
                // Tail headers describe new state. Authenticate write bytes
                // as well as metadata before trusting their physical offsets.
                let payload = footer::tail_payload(
                    record,
                    record.operation == Operation::Commit,
                    |selected| {
                        if selected.operation == Operation::Write {
                            verify_tail_write_checksum(file, selected, &mut write_buffer)?;
                        }
                        Ok(())
                    },
                    |selected| read_record_payload(file, selected),
                )
                .map_err(|error| match error {
                    footer::PayloadError::Snapshot => {
                        invalid_transition("volume checkpoint tail contains a later snapshot")
                    },
                    footer::PayloadError::Io(error) => error,
                })?;
                apply_record(file, regions, record, payload.as_deref())
            },
        )
        .map_err(|error| match error {
            footer::ReplayError::Boundary(footer::TailError::Sequence) => {
                invalid_transition("Astrid volume record sequence is not contiguous")
            },
            footer::ReplayError::Boundary(footer::TailError::Overflow) => {
                io::Error::other("volume checkpoint tail overflow")
            },
            footer::ReplayError::Boundary(footer::TailError::Extent) => {
                invalid_transition("volume checkpoint tail record overruns durable length")
            },
            footer::ReplayError::Apply(error) => error,
        })?;
        sequence = next_sequence;
        last_was_commit = header.operation == Operation::Commit;
        offset = record_end;
    }
    if !last_was_commit {
        return Err(invalid_transition(
            "volume checkpoint tail does not end at a commit",
        ));
    }
    if !footer::tail_complete(offset, sequence, durable_len, footer_sequence) {
        return Err(invalid_transition(
            "volume footer sequence does not match recovered tail",
        ));
    }
    Ok(())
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
    if header.operation != Operation::Commit
        || header.name.as_str() != COMMIT_REGION
        || header.logical_offset != 0
        || header.sequence != sequence
        || header.total_len != durable_len.saturating_sub(last_commit_offset)
    {
        return Ok(false);
    }
    let payload = read_record_payload(file, &header)?.unwrap_or_default();
    Ok(!payload.is_empty())
}

fn has_physically_valid_record_after(file: &File, start: u64, end: u64) -> io::Result<bool> {
    let mut offset = start;
    let mut buffer = vec![0_u8; RECOVERY_BUFFER_BYTES].into_boxed_slice();
    while end.saturating_sub(offset) >= RECORD_MAGIC.len() as u64 {
        let length = usize::try_from(end.saturating_sub(offset).min(RECOVERY_BUFFER_BYTES as u64))
            .map_err(|_| invalid_transition("volume suffix scan length overflow"))?;
        read_exact_at(file, offset, &mut buffer[..length])?;
        for (position, magic) in buffer[..length].windows(RECORD_MAGIC.len()).enumerate() {
            if magic == RECORD_MAGIC {
                let candidate = offset
                    .checked_add(position as u64)
                    .ok_or_else(|| invalid_transition("volume suffix candidate offset overflow"))?;
                if physically_valid_record_at(file, candidate, end)? {
                    return Ok(true);
                }
            }
        }
        // Retain every possible start whose magic crosses the read boundary.
        // Candidate framing/checksum validation is unchanged: a valid later
        // record still makes interior corruption fatal instead of a torn tail.
        let consumed = length.strict_sub(RECORD_MAGIC.len().strict_sub(1));
        offset = offset
            .checked_add(consumed as u64)
            .ok_or_else(|| invalid_transition("volume suffix scan offset overflow"))?;
    }
    Ok(false)
}

fn physically_valid_record_at(file: &File, offset: u64, end: u64) -> io::Result<bool> {
    let Some(header) = read_header_without_tail_scan(file, offset, end)? else {
        return Ok(false);
    };
    if header.operation == Operation::Write {
        return Ok(true);
    }
    let Some(payload) = read_record_payload(file, &header)? else {
        return Ok(false);
    };
    let _ = payload;
    Ok(true)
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
    let mut fixed = [0_u8; RECORD_FIXED_BYTES];
    read_exact_at(file, offset, &mut fixed)?;
    if fixed[..RECORD_MAGIC.len()] != RECORD_MAGIC {
        return Ok(None);
    }
    let total_len = u64::from_le_bytes(read_array::<8>(&fixed[8..16])?);
    let name_length = usize::from(u16::from_le_bytes(read_array::<2>(&fixed[25..27])?));
    let payload_len = u64::from_le_bytes(read_array::<8>(&fixed[35..43])?);
    let declared = (RECORD_FIXED_BYTES as u64)
        .checked_add(name_length as u64)
        .and_then(|value| value.checked_add(payload_len));
    if total_len > remaining
        || declared != Some(total_len)
        || name_length == 0
        || name_length > MAX_REGION_NAME_BYTES
    {
        return Ok(None);
    }
    let name_offset = offset
        .checked_add(RECORD_FIXED_BYTES as u64)
        .ok_or_else(|| io::Error::other("volume region name offset overflow"))?;
    let mut name = vec![0_u8; name_length];
    read_exact_at(file, name_offset, &mut name)?;
    let Ok(name) = String::from_utf8(name) else {
        return Ok(None);
    };
    let Ok(name) = VolumeRegion::new(name) else {
        return Ok(None);
    };
    Ok(Some(RecordHeader {
        total_len,
        sequence: u64::from_le_bytes(read_array::<8>(&fixed[16..24])?),
        operation: match Operation::decode(fixed[24]) {
            Ok(operation) => operation,
            Err(_) => return Ok(None),
        },
        logical_offset: u64::from_le_bytes(read_array::<8>(&fixed[27..35])?),
        checksum: read_array::<32>(&fixed[43..75])?,
        name,
        payload_offset: name_offset
            .checked_add(name_length as u64)
            .ok_or_else(|| io::Error::other("volume payload offset overflow"))?,
        payload_len,
    }))
}

fn header_start(header: &RecordHeader) -> io::Result<u64> {
    let header_bytes = (RECORD_FIXED_BYTES as u64)
        .checked_add(header.name.as_str().len() as u64)
        .ok_or_else(|| io::Error::other("volume header length overflow"))?;
    header
        .payload_offset
        .checked_sub(header_bytes)
        .ok_or_else(|| io::Error::other("volume record header offset underflow"))
}

fn footer_checksum(prefix: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key("astrid volume footer v1");
    hasher.update(prefix);
    *hasher.finalize().as_bytes()
}

fn read_u16(bytes: &[u8], cursor: &mut usize) -> io::Result<u16> {
    Ok(u16::from_le_bytes(read_array::<2>(take(
        bytes, cursor, 2,
    )?)?))
}

fn read_u32(bytes: &[u8], cursor: &mut usize) -> io::Result<u32> {
    Ok(u32::from_le_bytes(read_array::<4>(take(
        bytes, cursor, 4,
    )?)?))
}

fn read_u64(bytes: &[u8], cursor: &mut usize) -> io::Result<u64> {
    Ok(u64::from_le_bytes(read_array::<8>(take(
        bytes, cursor, 8,
    )?)?))
}

fn take<'a>(bytes: &'a [u8], cursor: &mut usize, length: usize) -> io::Result<&'a [u8]> {
    let end = cursor
        .checked_add(length)
        .ok_or_else(|| invalid_transition("snapshot cursor overflow"))?;
    let value = bytes
        .get(*cursor..end)
        .ok_or_else(|| invalid_transition("truncated commit snapshot"))?;
    *cursor = end;
    Ok(value)
}

fn read_array<const N: usize>(bytes: &[u8]) -> io::Result<[u8; N]> {
    bytes
        .try_into()
        .map_err(|_| invalid_transition("invalid volume record integer"))
}

pub(super) fn read_exact_at(file: &File, offset: u64, buffer: &mut [u8]) -> io::Result<()> {
    let mut done = 0_usize;
    while done < buffer.len() {
        let read_offset = offset
            .checked_add(done as u64)
            .ok_or_else(|| io::Error::other("volume positional read offset overflow"))?;
        #[cfg(test)]
        READ_AT_COUNT.with(|count| count.set(count.get().strict_add(1)));
        let read = file_read_at(file, &mut buffer[done..], read_offset)?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated Astrid volume record",
            ));
        }
        done = done
            .checked_add(read)
            .ok_or_else(|| io::Error::other("volume positional read length overflow"))?;
    }
    Ok(())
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
