//! Stream a known-length payload as one ASTVOL1 Write record.
//!
//! Bounded payloads reuse slice append with the checksum in the first header.
//! Larger payloads hash while copying, then patch that header checksum slot.
//! The on-disk grammar is unchanged.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
#[cfg(test)]
use std::path::Path;

use super::record::{RECORD_CHECKSUM_OFFSET, encode_record_fixed_header};
use super::{
    ContainerState, HostedFileVolume, Operation, RECORD_FIXED_BYTES, VolumeRegion, overlay_extent,
};
#[cfg(test)]
use super::{RECORD_MAGIC, VOLUME_MAGIC};

/// Bounce buffer for payload copy and checksum. Not an operator policy knob:
/// it does not cap blob size or change the record grammar.
const STREAM_BUFFER_BYTES: usize = 64 * 1024;

#[cfg(test)]
std::thread_local! {
    static STREAM_COPY_BUFFER_CAPACITY: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

#[cfg(test)]
fn reset_stream_copy_buffer_capacity() {
    STREAM_COPY_BUFFER_CAPACITY.with(|cell| cell.set(0));
}

#[cfg(test)]
fn stream_copy_buffer_capacity() -> usize {
    STREAM_COPY_BUFFER_CAPACITY.with(core::cell::Cell::get)
}

pub(super) fn write_region_from(
    volume: &HostedFileVolume,
    region: &VolumeRegion,
    offset: u64,
    payload_len: u64,
    payload: &mut dyn Read,
) -> io::Result<()> {
    if payload_len == 0 {
        return Ok(());
    }
    let mut state = volume.state.lock();
    if !state.regions.contains_key(region) {
        return Err(io::Error::new(io::ErrorKind::NotFound, region.as_str()));
    }
    let end = offset
        .checked_add(payload_len)
        .ok_or_else(|| io::Error::other("volume write range overflow"))?;
    let (physical, _) = append_from(
        &mut state,
        Operation::Write,
        region,
        offset,
        payload_len,
        payload,
    )?;
    let region_state = state
        .regions
        .get_mut(region)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, region.as_str()))?;
    overlay_extent(&mut region_state.extents, offset, end, physical);
    region_state.length = region_state.length.max(end);
    Ok(())
}

pub(super) fn append_from(
    state: &mut ContainerState,
    operation: Operation,
    region: &VolumeRegion,
    offset: u64,
    payload_len: u64,
    payload: &mut dyn Read,
) -> io::Result<(u64, u64)> {
    append_from_with(
        state,
        operation,
        region,
        offset,
        payload_len,
        payload,
        super::recover::write_footer,
    )
}

pub(super) fn append_from_with(
    state: &mut ContainerState,
    operation: Operation,
    region: &VolumeRegion,
    offset: u64,
    payload_len: u64,
    payload: &mut dyn Read,
    footer_restore: impl FnOnce(&File, &super::footer::Boundary) -> io::Result<()>,
) -> io::Result<(u64, u64)> {
    if payload_len == 0 {
        return super::HostedFileVolume::append(state, operation, region, offset, &[]);
    }
    let start = state.valid_len;
    match append_from_inner(state, operation, region, offset, payload_len, payload) {
        Ok(result) => Ok(result),
        Err(error) => {
            state.flush_state = super::FlushState::Required;
            match HostedFileVolume::set_len_for_rollback(state, start) {
                Ok(()) => state.physical_tail = super::PhysicalTail::Exact,
                Err(_) => state.physical_tail = super::PhysicalTail::MayExceed,
            }
            let _ = state.file.seek(SeekFrom::Start(start));
            if super::footer::can_restore_footer(
                state.boundary_pending,
                state.last_commit_offset,
                start,
                state.durable_len,
            ) {
                // Restore marks MayExceed before any footer IO.
                state.physical_tail = super::PhysicalTail::MayExceed;
                // Preflight failures never reach prepare_append, so obligate the
                // next sync before a restore that may strip the durable footer.
                state.footer_pending = true;
                let _ = footer_restore(
                    &state.file,
                    &super::footer::Boundary {
                        checkpoint: state.last_commit_offset,
                        end: state.durable_len,
                        sequence: state.sequence,
                    },
                );
            }
            Err(error)
        },
    }
}

fn append_from_inner(
    state: &mut ContainerState,
    operation: Operation,
    region: &VolumeRegion,
    offset: u64,
    payload_len: u64,
    payload: &mut dyn Read,
) -> io::Result<(u64, u64)> {
    let next_sequence = state
        .sequence
        .checked_add(1)
        .ok_or_else(|| io::Error::other("Astrid volume sequence exhausted"))?;
    let name = region.as_str().as_bytes();
    let name_len = u16::try_from(name.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "region name too long"))?;
    let total_len = u64::try_from(RECORD_FIXED_BYTES)
        .ok()
        .and_then(|fixed| fixed.checked_add(u64::from(name_len)))
        .and_then(|total| total.checked_add(payload_len))
        .ok_or_else(|| io::Error::other("volume record length overflow"))?;
    // A bounded payload already fits in the existing bounce allocation. Reuse
    // the slice producer so its checksum is in the first header, rather than
    // seeking back to patch it. Keep this inside append_from_with's rollback
    // wrapper and after all record preflight checks, before consuming input.
    if payload_len <= STREAM_BUFFER_BYTES as u64 {
        let capacity = usize::try_from(payload_len)
            .map_err(|_| io::Error::other("volume stream copy length overflow"))?;
        let mut buffered = vec![0_u8; capacity];
        #[cfg(test)]
        STREAM_COPY_BUFFER_CAPACITY.with(|cell| cell.set(cell.get().max(buffered.len())));
        payload.read_exact(&mut buffered)?;
        return HostedFileVolume::append(state, operation, region, offset, &buffered);
    }

    let mut hasher = blake3::Hasher::new_derive_key("astrid volume record v1");
    super::footer::add_record_checksum_prefix(
        &mut hasher,
        next_sequence,
        operation as u8,
        name_len,
        offset,
        payload_len,
        name,
    );

    // Discard a previous physical tail only when the process-local proof says
    // one may exist. A failed stream leaves footer_pending set so the next sync
    // restores the prior durable footer.
    HostedFileVolume::prepare_append(state)?;
    let header = encode_record_fixed_header(
        total_len,
        next_sequence,
        operation,
        name_len,
        offset,
        payload_len,
        &[0_u8; 32],
    );
    super::record::write_record_prefix(&mut state.file, &header, name)?;
    let physical_payload = super::record::record_payload_start(
        state.valid_len,
        u64::try_from(RECORD_FIXED_BYTES).unwrap_or(u64::MAX),
        name_len,
    )
    .ok_or_else(|| io::Error::other("volume physical offset overflow"))?;
    copy_and_hash(&mut state.file, payload, payload_len, &mut hasher)?;
    let checksum = *hasher.finalize().as_bytes();
    let checksum_at = super::reclaim_region::checksum_slot(
        state.valid_len,
        u64::try_from(RECORD_FIXED_BYTES).unwrap_or(u64::MAX),
        RECORD_CHECKSUM_OFFSET,
        u64::try_from(checksum.len()).unwrap_or(u64::MAX),
    )
    .ok_or_else(|| io::Error::other("volume checksum offset overflow"))?;
    super::reclaim_region::patch_checksum(&mut state.file, checksum_at, &checksum)?;
    state.boundary_pending = false;
    state.valid_len = state
        .valid_len
        .checked_add(total_len)
        .ok_or_else(|| io::Error::other("volume length overflow"))?;
    state.sequence = next_sequence;
    state.physical_tail = super::PhysicalTail::Exact;
    Ok((physical_payload, payload_len))
}

impl super::reclaim_region::ChecksumWriter for File {
    type Error = io::Error;

    fn seek_checksum(&mut self, at: u64) -> io::Result<()> {
        self.seek(SeekFrom::Start(at)).map(|_| ())
    }

    fn write_checksum(&mut self, bytes: &[u8]) -> io::Result<()> {
        HostedFileVolume::write_append_bytes(self, bytes)
    }
}

fn copy_and_hash(
    destination: &mut std::fs::File,
    source: &mut dyn Read,
    payload_len: u64,
    hasher: &mut blake3::Hasher,
) -> io::Result<()> {
    let capacity = usize::try_from(payload_len.min(STREAM_BUFFER_BYTES as u64))
        .map_err(|_| io::Error::other("volume stream copy length overflow"))?;
    let mut buffer = vec![0_u8; capacity];
    #[cfg(test)]
    STREAM_COPY_BUFFER_CAPACITY.with(|cell| cell.set(cell.get().max(buffer.len())));
    let mut output = HashedOutput {
        destination,
        hasher,
    };
    super::reclaim_region::copy_stream(
        &mut ExactInput(source),
        &mut output,
        payload_len,
        &mut buffer,
    )
}

struct ExactInput<'a>(&'a mut dyn Read);

impl super::reclaim_region::StreamInput for ExactInput<'_> {
    type Error = io::Error;

    fn fill(&mut self, buffer: &mut [u8]) -> io::Result<()> {
        self.0.read_exact(buffer)
    }
}

struct HashedOutput<'a> {
    destination: &'a mut File,
    hasher: &'a mut blake3::Hasher,
}

impl super::reclaim_region::StreamOutput for HashedOutput<'_> {
    type Error = io::Error;

    fn hash(&mut self, bytes: &[u8]) {
        self.hasher.update(bytes);
    }

    fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        HostedFileVolume::write_append_bytes(self.destination, bytes)
    }
}

/// Test helper: `(region, payload_len)` for every on-disk Write record.
#[cfg(test)]
pub(crate) fn write_record_payloads(path: &Path) -> io::Result<Vec<(String, u64)>> {
    let mut file = std::fs::File::open(path)?;
    scan_write_record_payloads(&mut file)
}

#[cfg(test)]
impl HostedFileVolume {
    /// Inspect actual records through the live lock-owning handle.
    /// A separate Windows handle cannot read the locked byte range. Keep the
    /// volume mutex and restore the shared cursor before allowing further I/O.
    pub(crate) fn write_record_payloads(&self) -> io::Result<Vec<(String, u64)>> {
        let mut state = self.state.lock();
        let position = state.file.stream_position()?;
        let result = scan_write_record_payloads(&mut state.file);
        state.file.seek(SeekFrom::Start(position))?;
        result
    }
}

#[cfg(test)]
fn scan_write_record_payloads(file: &mut File) -> io::Result<Vec<(String, u64)>> {
    file.seek(SeekFrom::Start(0))?;
    let mut magic = [0_u8; 8];
    file.read_exact(&mut magic)?;
    if magic != VOLUME_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "volume magic mismatch",
        ));
    }
    let physical_len = file.metadata()?.len();
    let mut offset = u64::try_from(VOLUME_MAGIC.len())
        .map_err(|_| io::Error::other("volume magic length overflow"))?;
    let mut records = Vec::new();
    while offset.saturating_add(RECORD_FIXED_BYTES as u64) <= physical_len {
        file.seek(SeekFrom::Start(offset))?;
        let mut fixed = [0_u8; RECORD_FIXED_BYTES];
        file.read_exact(&mut fixed)?;
        if fixed[..8] != RECORD_MAGIC {
            break;
        }
        let total_len = u64::from_le_bytes(fixed[8..16].try_into().unwrap_or([0; 8]));
        let name_len = usize::from(u16::from_le_bytes(
            fixed[25..27].try_into().unwrap_or([0; 2]),
        ));
        let payload_len = u64::from_le_bytes(fixed[35..43].try_into().unwrap_or([0; 8]));
        let mut name = vec![0_u8; name_len];
        file.read_exact(&mut name)?;
        if fixed[24] == Operation::Write as u8 {
            let name = String::from_utf8(name)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 region name"))?;
            records.push((name, payload_len));
        }
        offset = offset
            .checked_add(total_len)
            .ok_or_else(|| io::Error::other("volume scan offset overflow"))?;
    }
    Ok(records)
}

#[cfg(test)]
mod tests;
