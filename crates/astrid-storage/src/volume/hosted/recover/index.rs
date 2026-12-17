//! Extent-page record validation shares ASTREG1 framing and checksums.

use std::{cell::RefCell, collections::BTreeSet};

use super::super::extent_index::{
    INDEX_PAGE_RECORD_BYTES, INDEX_PAGE_REGION,
    checkpoint_wire::{decode_referenced_payload, page_record_start, read_referenced_page},
    codec::{PAGE_BYTES, Page},
    reference::{PageRef, RecordOffset, RecordSequence},
};
use super::super::extent_index::{checkpoint, records::RecordReader, traversal};
use super::{
    BTreeMap, CheckpointFormat, File, Operation, RECORD_FIXED_BYTES, RecordHeader, RegionState,
    VolumeRegion, decode_region_snapshot, invalid_transition, io, read_header, read_record_payload,
};

pub(super) fn checkpoint_format(payload: &[u8]) -> CheckpointFormat {
    if super::footer::has_checkpoint_magic(payload, checkpoint::CHECKPOINT_MAGIC) {
        CheckpointFormat::Paged
    } else {
        CheckpointFormat::Legacy
    }
}

pub(super) fn decode_checkpoint(
    file: &File,
    payload: &[u8],
    offset: u64,
    sequence: u64,
) -> io::Result<BTreeMap<VolumeRegion, RegionState>> {
    if checkpoint_format(payload) == CheckpointFormat::Legacy {
        return decode_region_snapshot(payload, offset);
    }
    let offset = RecordOffset::new(offset)?;
    let sequence = RecordSequence::new(sequence)?;
    let catalogue = checkpoint::decode(payload, offset, sequence)?;
    let reader = CheckpointPages {
        reader: RecordReader {
            file,
            published_before: offset,
            commit_sequence: sequence,
        },
        offsets: RefCell::new(BTreeSet::new()),
    };
    super::paged_catalogue::validate_catalogue(
        &catalogue,
        |region| {
            if let Some(root) = region.root() {
                traversal::verify_tree(&reader, root)?;
            }
            Ok(RegionState {
                length: region.length(),
                root: region.root(),
                base_limit: region.length(),
                extents: BTreeMap::new(),
            })
        },
        VolumeRegion::clone,
    )
}

// Regions own disjoint physical page records. Reuse within a region across
// successive checkpoints remains valid: ownership lasts for this checkpoint only.
// Fixed record intervals bound this transient set by committed physical bytes;
// neither page bodies nor a second runtime index survive namespace publication.
struct CheckpointPages<'a> {
    reader: RecordReader<'a>,
    offsets: RefCell<BTreeSet<u64>>,
}

impl CheckpointPages<'_> {
    fn claim(&self, start: RecordOffset) -> io::Result<()> {
        use super::paged_catalogue::{ClaimError, claim_page};

        claim_page(
            &mut self.offsets.borrow_mut(),
            start.get(),
            INDEX_PAGE_RECORD_BYTES,
            |offsets, start| {
                (
                    offsets.range(..=start).next_back().copied(),
                    offsets.range(start..).next().copied(),
                )
            },
        )
        .map_err(|error| match error {
            ClaimError::Overflow => invalid_transition("extent-index record interval overflow"),
            ClaimError::Overlap => invalid_transition("shared or overlapping extent-index page"),
        })
    }
}

impl traversal::PageReader for CheckpointPages<'_> {
    fn read_page(&self, reference: PageRef) -> io::Result<Page> {
        self.claim(reference.offset())?;
        traversal::PageReader::read_page(&self.reader, reference)
    }
}

pub(in crate::volume::hosted) fn read_index_page(
    file: &File,
    reference: PageRef,
    published_before: RecordOffset,
    commit_sequence: RecordSequence,
) -> io::Result<Page> {
    reference.require_before(published_before, commit_sequence)?;
    read_referenced_page(
        reference.offset().get(),
        reference.sequence().get(),
        reference.checksum(),
        |offset| {
            let header = read_header(file, offset, published_before.get())?
                .ok_or_else(|| invalid_transition("truncated extent-index record"))?;
            let sequence = header.sequence;
            let checksum = header.checksum;
            Ok((header, sequence, checksum))
        },
        |header| {
            require_envelope(&header)?;
            decode_referenced_payload(
                &header,
                |header| read_record_payload(file, header),
                |header, payload| validate_index_page(header, payload.as_deref()),
                |page| page.validate_reference(reference),
            )
        },
        || invalid_transition("extent-index record identity mismatch"),
    )
}

pub(super) fn validate_index_page(
    header: &RecordHeader,
    payload: Option<&[u8]>,
) -> io::Result<Page> {
    require_envelope(header)?;
    let payload = payload.ok_or_else(|| invalid_transition("missing extent-index page payload"))?;
    let page = Page::decode(payload)?;
    let offset = page_record_start(
        header.payload.offset,
        RECORD_FIXED_BYTES as u64,
        header.name.as_str().len() as u64,
    )
    .ok_or_else(|| invalid_transition("extent-index record position underflow"))?;
    page.reference(
        RecordOffset::new(offset)?,
        RecordSequence::new(header.sequence)?,
        header.checksum,
    )?;
    Ok(page)
}

fn require_envelope(header: &RecordHeader) -> io::Result<()> {
    if header.operation != Operation::IndexPage
        || header.name.as_str() != INDEX_PAGE_REGION
        || header.logical_offset != 0
        || header.payload.length != PAGE_BYTES as u64
    {
        return Err(invalid_transition("invalid extent-index record envelope"));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
