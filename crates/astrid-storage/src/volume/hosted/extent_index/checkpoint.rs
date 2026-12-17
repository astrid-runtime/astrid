//! Region catalogue for a checkpoint whose extents live in immutable pages.

use std::collections::BTreeMap;
use std::io;

use super::checkpoint_wire as wire;
use crate::storage_fields::ReadError;

use super::super::{VolumeRegion, recover::MAX_COMMIT_SNAPSHOT_BYTES};
use super::reference::{PAGE_REFERENCE_BYTES, PageRef, RecordOffset, RecordSequence};

pub(in crate::volume::hosted) const CHECKPOINT_MAGIC: [u8; 8] = wire::CHECKPOINT_MAGIC;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::volume::hosted) struct RegionRoot {
    length: u64,
    root: Option<PageRef>,
}

impl RegionRoot {
    pub(in crate::volume::hosted) fn new(
        length: u64,
        root: Option<PageRef>,
        commit_offset: RecordOffset,
        commit_sequence: RecordSequence,
    ) -> io::Result<Self> {
        let region = Self { length, root };
        region.validate(commit_offset, commit_sequence)?;
        Ok(region)
    }

    pub(in crate::volume::hosted) fn length(self) -> u64 {
        self.length
    }

    pub(in crate::volume::hosted) fn root(self) -> Option<PageRef> {
        self.root
    }

    fn validate(self, offset: RecordOffset, sequence: RecordSequence) -> io::Result<()> {
        if let Some(root) = self.root {
            wire::admit_catalogue_root(
                (root.offset().get(), root.sequence().get()),
                super::INDEX_PAGE_RECORD_BYTES,
                (offset.get(), sequence.get()),
                root.range().end(),
                self.length,
            )
            .map_err(|error| match error {
                wire::CatalogueRootError::Order => {
                    invalid("extent-index child does not precede parent")
                },
                wire::CatalogueRootError::Range => {
                    invalid("extent-index root extends beyond its region")
                },
            })?;
        }
        Ok(())
    }
}

pub(in crate::volume::hosted) fn encode(
    regions: &BTreeMap<VolumeRegion, RegionRoot>,
    offset: RecordOffset,
    sequence: RecordSequence,
) -> io::Result<Vec<u8>> {
    let count = u32::try_from(regions.len())
        .map_err(|_| invalid("too many regions in extent-index checkpoint"))?;
    let size = encoded_size(regions)?;
    let mut bytes = Vec::with_capacity(size);
    bytes.extend_from_slice(&CHECKPOINT_MAGIC);
    bytes.extend_from_slice(&count.to_le_bytes());
    for (name, region) in regions {
        region.validate(offset, sequence)?;
        let name = name.as_str().as_bytes();
        let name_length = u16::try_from(name.len())
            .map_err(|_| invalid("extent-index region name is too long"))?;
        bytes.extend_from_slice(&name_length.to_le_bytes());
        bytes.extend_from_slice(name);
        bytes.extend_from_slice(&region.length.to_le_bytes());
        bytes.push(u8::from(region.root.is_some()));
        if let Some(root) = region.root {
            bytes.extend_from_slice(&root.encode());
        }
    }
    Ok(bytes)
}

fn encoded_size(regions: &BTreeMap<VolumeRegion, RegionRoot>) -> io::Result<usize> {
    let mut size = 12_usize;
    for (name, region) in regions {
        let reference_bytes = if region.root.is_some() {
            PAGE_REFERENCE_BYTES
        } else {
            0
        };
        size = size
            .checked_add(2 + 8 + 1)
            .and_then(|size| size.checked_add(name.as_str().len()))
            .and_then(|size| size.checked_add(reference_bytes))
            .ok_or_else(|| invalid("extent-index catalogue size overflow"))?;
        if u64::try_from(size)
            .ok()
            .is_none_or(|size| size > MAX_COMMIT_SNAPSHOT_BYTES)
        {
            return Err(invalid(
                "extent-index catalogue exceeds commit record bound",
            ));
        }
    }
    Ok(size)
}

/// Decodes the catalogue only. The reader must stream-verify every named tree
/// before installing the replacement namespace; root-only checking is not open.
pub(in crate::volume::hosted) fn decode(
    bytes: &[u8],
    offset: RecordOffset,
    sequence: RecordSequence,
) -> io::Result<BTreeMap<VolumeRegion, RegionRoot>> {
    let (count, first) = wire::read_catalogue_header(bytes, MAX_COMMIT_SNAPSHOT_BYTES)
        .ok_or_else(|| invalid("invalid extent-index checkpoint framing"))?;
    wire::decode_catalogue_rows(
        count,
        first,
        bytes.len(),
        BTreeMap::new(),
        |mut regions, cursor| {
            let row = wire::read_catalogue_row(bytes, cursor).map_err(|error| match error {
                wire::CatalogueRowError::Name(error)
                | wire::CatalogueRowError::Shape(wire::ShapeError::Read(error)) => {
                    wire_read_error(error)
                },
                wire::CatalogueRowError::Shape(wire::ShapeError::Flag) => {
                    invalid("invalid extent-index root flag")
                },
            })?;
            let name = crate::volume::decode_region_text(
                row.name,
                || invalid("extent-index region name is not UTF-8"),
                |_| invalid("invalid extent-index region name"),
            )?;
            if regions
                .last_key_value()
                .is_some_and(|(previous, _)| previous >= &name)
            {
                return Err(invalid(
                    "extent-index catalogue names are not ordered and unique",
                ));
            }
            let root = row.root.map(PageRef::decode).transpose()?;
            let region = RegionRoot::new(row.length, root, offset, sequence)?;
            regions.insert(name, region);
            Ok((regions, row.end))
        },
    )?
    .ok_or_else(|| invalid("extent-index checkpoint has trailing bytes"))
}

fn wire_read_error(error: ReadError) -> io::Error {
    match error {
        ReadError::Overflow(_) => invalid("extent-index checkpoint cursor overflow"),
        ReadError::Truncated => invalid("truncated extent-index checkpoint"),
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
#[path = "checkpoint_tests.rs"]
mod tests;
