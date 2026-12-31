use std::collections::{BTreeMap, BTreeSet};

use crate::storage_model::{ObjectId, ObjectIdentity, ObjectRecord};
use fastcdc::v2020::{FastCDC, Normalization};
use fastcdc_v4::v2020::{FastCDC as FastCDCV4, Normalization as NormalizationV4};

use crate::content_dag::{
    CHUNK_TREE_FANOUT, ChunkingProfile, ContentDescriptor, ContentError, FORMAT_VERSION,
    OpenedContent, VerifiedContent, insert_record,
};

/// Canonical records produced for one file.
///
/// Records are sorted by identifier and contain no duplicates. The file
/// descriptor is the owning root of every returned record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuiltContent {
    verified: VerifiedContent,
    records: Vec<(ObjectId, ObjectRecord)>,
    unique_chunks: u64,
}

impl BuiltContent {
    /// Return the canonical file descriptor.
    #[must_use]
    pub const fn descriptor(&self) -> ContentDescriptor {
        self.verified.descriptor()
    }

    /// Return proof that the canonical builder validated every file boundary.
    #[must_use]
    pub const fn verified_content(&self) -> VerifiedContent {
        self.verified
    }

    /// Borrow every unique record required by the file closure.
    #[must_use]
    pub fn records(&self) -> &[(ObjectId, ObjectRecord)] {
        &self.records
    }

    /// Consume the build and return its unique records.
    #[must_use]
    pub fn into_records(self) -> Vec<(ObjectId, ObjectRecord)> {
        self.records
    }

    /// Return the number of distinct chunk objects.
    #[must_use]
    pub const fn unique_chunks(&self) -> u64 {
        self.unique_chunks
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Child {
    pub(super) id: ObjectId,
    pub(super) logical_bytes: u64,
    pub(super) chunk_count: u64,
}

/// Build a canonical content DAG from ordinary bytes.
///
/// The `FastCDC` gear fingerprint determines boundaries only; cryptographic
/// object identity is supplied by `identity` and covers every chunk byte and
/// structural field. Non-empty inputs at or below the profile maximum remain
/// one whole chunk; `FastCDC` engages only above that threshold.
///
/// # Errors
///
/// Returns a profile, length, collision, or object-model error without
/// producing a partial build.
pub fn build_content<I: ObjectIdentity>(
    identity: &I,
    profile: ChunkingProfile,
    source: &[u8],
) -> Result<BuiltContent, ContentError> {
    let logical_bytes = u64::try_from(source.len()).map_err(|_| ContentError::LengthOverflow)?;
    let mut records = BTreeMap::new();
    let mut chunks = Vec::new();
    let mut unique_chunks = BTreeSet::new();

    append_chunks(
        identity,
        profile,
        source,
        source.len() <= profile.maximum_bytes() as usize,
        &mut records,
        &mut chunks,
        &mut unique_chunks,
    )?;

    let chunk_count = u64::try_from(chunks.len()).map_err(|_| ContentError::LengthOverflow)?;
    let content = build_tree(identity, &mut records, chunks)?;
    let file = file_record(profile, logical_bytes, chunk_count, content)?;
    let file = insert_record(identity, &mut records, file)?;
    let descriptor = ContentDescriptor::new(file, logical_bytes, chunk_count, profile);
    Ok(BuiltContent {
        verified: VerifiedContent::new(OpenedContent::new(
            descriptor,
            content.map(|child| child.id),
        )),
        records: records.into_iter().collect(),
        unique_chunks: u64::try_from(unique_chunks.len())
            .map_err(|_| ContentError::LengthOverflow)?,
    })
}

pub(super) fn append_chunks<I: ObjectIdentity>(
    identity: &I,
    profile: ChunkingProfile,
    source: &[u8],
    whole_small_file: bool,
    records: &mut BTreeMap<ObjectId, ObjectRecord>,
    chunks: &mut Vec<Child>,
    unique_chunks: &mut BTreeSet<ObjectId>,
) -> Result<(), ContentError> {
    if !source.is_empty() {
        let maximum =
            usize::try_from(profile.maximum_bytes()).map_err(|_| ContentError::LengthOverflow)?;
        if whole_small_file {
            push_chunk(identity, records, chunks, unique_chunks, source)?;
        } else if profile.uses_legacy_fastcdc_v4() {
            let chunker = FastCDCV4::with_level_and_seed(
                source,
                usize::try_from(profile.minimum_bytes())
                    .map_err(|_| ContentError::LengthOverflow)?,
                usize::try_from(profile.average_bytes())
                    .map_err(|_| ContentError::LengthOverflow)?,
                maximum,
                NormalizationV4::Level1,
                profile.gear_seed(),
            );
            for chunk in chunker {
                let end = chunk
                    .offset
                    .checked_add(chunk.length)
                    .ok_or(ContentError::LengthOverflow)?;
                let bytes = source
                    .get(chunk.offset..end)
                    .ok_or(ContentError::LengthOverflow)?;
                push_chunk(identity, records, chunks, unique_chunks, bytes)?;
            }
        } else {
            let chunker = FastCDC::with_level_and_seed(
                source,
                usize::try_from(profile.minimum_bytes())
                    .map_err(|_| ContentError::LengthOverflow)?,
                usize::try_from(profile.average_bytes())
                    .map_err(|_| ContentError::LengthOverflow)?,
                maximum,
                Normalization::Level1,
                profile.gear_seed(),
            );
            for chunk in chunker {
                let end = chunk
                    .offset
                    .checked_add(chunk.length)
                    .ok_or(ContentError::LengthOverflow)?;
                let bytes = source
                    .get(chunk.offset..end)
                    .ok_or(ContentError::LengthOverflow)?;
                push_chunk(identity, records, chunks, unique_chunks, bytes)?;
            }
        }
    }

    Ok(())
}

fn push_chunk<I: ObjectIdentity>(
    identity: &I,
    records: &mut BTreeMap<ObjectId, ObjectRecord>,
    chunks: &mut Vec<Child>,
    unique_chunks: &mut BTreeSet<ObjectId>,
    bytes: &[u8],
) -> Result<(), ContentError> {
    let record = chunk_record(bytes)?;
    let id = insert_record(identity, records, record)?;
    unique_chunks.insert(id);
    chunks.push(Child {
        id,
        logical_bytes: u64::try_from(bytes.len()).map_err(|_| ContentError::LengthOverflow)?,
        chunk_count: 1,
    });
    Ok(())
}

pub(super) fn build_tree<I: ObjectIdentity>(
    identity: &I,
    records: &mut BTreeMap<ObjectId, ObjectRecord>,
    mut level: Vec<Child>,
) -> Result<Option<Child>, ContentError> {
    if level.is_empty() {
        return Ok(None);
    }
    if level.len() == 1 {
        return Ok(level.pop());
    }
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(CHUNK_TREE_FANOUT));
        for group in level.chunks(CHUNK_TREE_FANOUT) {
            next.push(build_tree_node(identity, records, group)?);
        }
        level = next;
    }
    Ok(level.pop())
}

fn build_tree_node<I: ObjectIdentity>(
    identity: &I,
    records: &mut BTreeMap<ObjectId, ObjectRecord>,
    children: &[Child],
) -> Result<Child, ContentError> {
    let (tree, logical_bytes, chunk_count) = tree_record(children)?;
    let id = insert_record(identity, records, tree)?;
    Ok(Child {
        id,
        logical_bytes,
        chunk_count,
    })
}

pub(super) fn chunk_record(bytes: &[u8]) -> Result<ObjectRecord, ContentError> {
    super::record_construction::chunk(FORMAT_VERSION, bytes.to_vec())
        .ok_or_else(|| crate::storage_model::ModelError::NonCanonicalReferences.into())
}

pub(super) fn tree_record(children: &[Child]) -> Result<(ObjectRecord, u64, u64), ContentError> {
    if children.len() > CHUNK_TREE_FANOUT {
        return Err(ContentError::LengthOverflow);
    }
    let ids: Vec<_> = children.iter().map(|child| child.id).collect();
    let rows: Vec<_> = children
        .iter()
        .map(|child| (child.logical_bytes, child.chunk_count))
        .collect();
    let (logical_bytes, chunk_count) = super::record_construction::compute_tree_totals(&rows)
        .ok_or(ContentError::LengthOverflow)?;
    let tree = super::record_construction::construct_staged_tree(
        FORMAT_VERSION,
        &ids,
        &rows,
        logical_bytes,
        chunk_count,
    )
    .ok_or(crate::storage_model::ModelError::NonCanonicalReferences)?;
    Ok((tree, logical_bytes, chunk_count))
}

pub(super) fn file_record(
    profile: ChunkingProfile,
    logical_bytes: u64,
    chunk_count: u64,
    content: Option<Child>,
) -> Result<ObjectRecord, ContentError> {
    let header = super::file_wire::Header {
        minimum: profile.minimum_bytes(),
        average: profile.average_bytes(),
        maximum: profile.maximum_bytes(),
        seed: profile.gear_seed(),
        logical: logical_bytes,
        chunks: chunk_count,
    };
    super::record_construction::file(FORMAT_VERSION, &header, content.map(|child| child.id))
        .ok_or_else(|| crate::storage_model::ModelError::NonCanonicalReferences.into())
}
