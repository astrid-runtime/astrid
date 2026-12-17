//! Shared logical-region reader for normal I/O and explicit physical reclaim.

use std::fs::File;
use std::io;

use super::extent_index::{records::RecordReader, reference::ExtentRange, traversal};
use super::reclaim_region::{
    CopyExtentError, ExtentError, ExtentInput, RegionLayers, apply_overlay, read_extent,
    read_layers, region_read_window,
};
use super::{Extent, RegionState, overlapping_extents, recover};

pub(super) fn read(
    file: &File,
    region: &RegionState,
    offset: u64,
    buffer: &mut [u8],
) -> io::Result<usize> {
    let Some((wanted, end)) = region_read_window(region.length, offset, buffer.len()) else {
        return Ok(0);
    };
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
        apply_overlay(self.file, &rows, self.offset, self.end, buffer).map_err(extent_error)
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
    read_extent(
        file,
        start,
        extent.logical_end,
        extent.physical_offset,
        offset,
        end,
        buffer,
    )
    .map_err(extent_error)
}

fn extent_error(error: CopyExtentError<io::Error>) -> io::Error {
    match error {
        CopyExtentError::Read(source) => source,
        CopyExtentError::Range(range) => io::Error::other(match range {
            ExtentError::Physical => "volume extent offset overflow",
            ExtentError::Destination => "volume destination offset overflow",
            ExtentError::Length => "volume extent length overflow",
            ExtentError::End => "volume destination range overflow",
        }),
    }
}

impl ExtentInput for File {
    type Error = io::Error;

    fn read(&self, at: u64, buffer: &mut [u8]) -> io::Result<()> {
        recover::read_exact_at(self, at, buffer)
    }
}
