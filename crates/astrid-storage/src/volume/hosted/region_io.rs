//! Shared logical-region reader for normal I/O and explicit physical reclaim.

use std::fs::File;
use std::io;

use super::extent_index::{records::RecordReader, reference::ExtentRange, traversal};
use super::reclaim_region::{ExtentError, ExtentInput, extent_slice, fill_extent};
use super::{Extent, RegionState, overlapping_extents, recover};

pub(super) fn read(
    file: &File,
    region: &RegionState,
    offset: u64,
    buffer: &mut [u8],
) -> io::Result<usize> {
    if offset >= region.length || buffer.is_empty() {
        return Ok(0);
    }
    let wanted = usize::try_from(region.length.strict_sub(offset).min(buffer.len() as u64))
        .map_err(|_| io::Error::other("volume read length overflow"))?;
    let end = offset
        .checked_add(wanted as u64)
        .ok_or_else(|| io::Error::other("volume read range overflow"))?;
    buffer[..wanted].fill(0);
    let base_end = end.min(region.base_limit);
    if let Some(root) = region.root
        && offset < base_end
    {
        let reader = RecordReader::for_root(file, root)?;
        traversal::visit_range(
            &reader,
            root,
            ExtentRange::new(offset, base_end)?,
            &mut |entry| {
                copy_extent(
                    file,
                    entry.range().start(),
                    Extent {
                        logical_end: entry.range().end().min(base_end),
                        physical_offset: entry.physical().get(),
                    },
                    offset,
                    end,
                    &mut buffer[..wanted],
                )
            },
        )?;
    }
    for (start, extent) in overlapping_extents(region, offset, end) {
        copy_extent(file, start, extent, offset, end, &mut buffer[..wanted])?;
    }
    Ok(wanted)
}

fn copy_extent(
    file: &File,
    start: u64,
    extent: Extent,
    offset: u64,
    end: u64,
    buffer: &mut [u8],
) -> io::Result<()> {
    let Some((physical, destination, destination_end)) = extent_slice(
        start,
        extent.logical_end,
        extent.physical_offset,
        offset,
        end,
    )
    .map_err(|error| {
        io::Error::other(match error {
            ExtentError::Physical => "volume extent offset overflow",
            ExtentError::Destination => "volume destination offset overflow",
            ExtentError::Length => "volume extent length overflow",
            ExtentError::End => "volume destination range overflow",
        })
    })?
    else {
        return Ok(());
    };
    fill_extent(file, physical, destination, destination_end, buffer)
}

impl ExtentInput for File {
    type Error = io::Error;

    fn read(&self, at: u64, buffer: &mut [u8]) -> io::Result<()> {
        recover::read_exact_at(self, at, buffer)
    }
}
