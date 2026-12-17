//! Shared logical-region reader for normal I/O and explicit physical reclaim.

use std::fs::File;
use std::io;

use super::extent_index::{records::RecordReader, reference::ExtentRange, traversal};
use super::reclaim_region::{
    CopyExtentError, ExtentError, ExtentInput, RegionLayers, apply_overlay, paged_base_window,
    read_extent, read_layers, read_region_window,
};
use super::{Extent, RegionState, overlapping_extents, recover};

pub(super) fn read(
    file: &File,
    region: &RegionState,
    offset: u64,
    buffer: &mut [u8],
) -> io::Result<usize> {
    read_region_window(region.length, offset, buffer, |offset, end, part| {
        read_layers(
            &RegionRead {
                file,
                region,
                offset,
                end,
            },
            part,
        )
    })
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
        if let Some((root, base_end)) = paged_base_window(
            self.region.root,
            self.offset,
            self.end,
            self.region.base_limit,
        ) {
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
