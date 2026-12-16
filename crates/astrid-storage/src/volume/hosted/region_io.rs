//! Shared logical-region reader for normal I/O and explicit physical reclaim.

use std::fs::File;
use std::io;

use super::extent_index::{records::RecordReader, reference::ExtentRange, traversal};
use super::reclaim_region::{
    ExtentError, ExtentInput, OverlayRows, RegionLayers, apply_overlay, extent_slice, fill_extent,
    read_layers,
};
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
    read_layers(
        &RegionRead {
            file,
            region,
            offset,
            end,
        },
        &mut buffer[..wanted],
    )?;
    Ok(wanted)
}

struct RegionRead<'a> {
    file: &'a File,
    region: &'a RegionState,
    offset: u64,
    end: u64,
}

impl RegionLayers for RegionRead<'_> {
    type Error = io::Error;

    fn zero(&self, buffer: &mut [u8]) {
        buffer.fill(0);
    }

    fn base(&self, buffer: &mut [u8]) -> io::Result<()> {
        let base_end = self.end.min(self.region.base_limit);
        if let Some(root) = self.region.root
            && self.offset < base_end
        {
            let reader = RecordReader::for_root(self.file, root)?;
            traversal::visit_range(
                &reader,
                root,
                ExtentRange::new(self.offset, base_end)?,
                &mut |entry| {
                    copy_extent(
                        self.file,
                        entry.range().start(),
                        Extent {
                            logical_end: entry.range().end().min(base_end),
                            physical_offset: entry.physical().get(),
                        },
                        self.offset,
                        self.end,
                        buffer,
                    )
                },
            )?;
        }
        Ok(())
    }

    fn overlay(&self, buffer: &mut [u8]) -> io::Result<()> {
        let rows = overlapping_extents(self.region, self.offset, self.end);
        apply_overlay(self, &rows, buffer)
    }
}

impl OverlayRows<(u64, Extent)> for RegionRead<'_> {
    type Error = io::Error;

    fn apply(&self, row: &(u64, Extent), buffer: &mut [u8]) -> io::Result<()> {
        let (start, extent) = *row;
        copy_extent(self.file, start, extent, self.offset, self.end, buffer)
    }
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
