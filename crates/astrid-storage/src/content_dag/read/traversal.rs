use alloc::{sync::Arc, vec::Vec};

use crate::storage_model::{ObjectId, ObjectKind, ObjectRecord};

use crate::content_dag::{
    CHUNK_TREE_FANOUT, ChunkingProfile, ContentError, FORMAT_VERSION,
    boundary::{check_new_edge, check_right_boundary},
    file_wire,
};

use crate::content_dag::{
    child_range,
    chunk_range::{self, AdjacencyError, FirstChunk, LoadedChunk, TreeStep},
};

use super::{
    ContentReadError, ContentSource, ContentVerificationDelta, ContentVerificationState,
    VerifiedEdge,
};

mod output;
use output::RangeOutput;
#[cfg(test)]
pub(crate) use output::measurement;

#[derive(Clone, Copy)]
pub(super) enum BoundaryMode<'a> {
    Skip,
    Validate,
    Reuse(&'a ContentVerificationState),
}

/// Enumerate immutable chunk identities without loading their payloads.
/// The caller holds a full canonical-boundary proof and pins its source closure.
pub(in crate::content_dag) fn verified_chunks<S: ContentSource>(
    source: &S,
    verified: crate::content_dag::VerifiedContent,
) -> Result<Vec<crate::content_dag::build::Child>, ContentReadError<S::Error>> {
    let opened = verified.opened_content();
    let descriptor = opened.descriptor();
    let Some(root) = opened.content_root() else {
        return Ok(Vec::new());
    };
    let shape = ExpectedShape {
        logical_bytes: descriptor.logical_bytes(),
        chunk_count: descriptor.chunk_count(),
        tree_depth: child_range::canonical_tiers(descriptor.chunk_count()).0,
        profile: descriptor.profile(),
        ends_file: true,
    };
    let mut pending = vec![(root, shape)];
    let mut chunks = Vec::new();
    while let Some((object, shape)) = pending.pop() {
        if shape.tree_depth == 0 {
            chunks.push(crate::content_dag::build::Child {
                id: object,
                logical_bytes: shape.logical_bytes,
                chunk_count: 1,
            });
            continue;
        }
        let record = load(source, object)?;
        if record.kind() != ObjectKind::ChunkTree {
            return Err(ContentError::InvalidObject {
                object,
                detail: "expected verified chunk-tree object",
            }
            .into());
        }
        let children = decode_tree(object, &record, shape)?;
        let last = children.len().saturating_sub(1);
        for (index, (id, logical_bytes, chunk_count)) in children.into_iter().enumerate().rev() {
            pending.push((
                id,
                ExpectedShape {
                    logical_bytes,
                    chunk_count,
                    tree_depth: shape.tree_depth.strict_sub(1),
                    profile: shape.profile,
                    ends_file: shape.ends_file && index == last,
                },
            ));
        }
    }
    Ok(chunks)
}

pub(super) fn read_decoded_range<S: ContentSource>(
    source: &S,
    file: ObjectId,
    decoded: (ChunkingProfile, u64, u64, Option<ObjectId>),
    offset: u64,
    length: u64,
    boundary_mode: BoundaryMode<'_>,
) -> Result<(Vec<u8>, ContentVerificationDelta), ContentReadError<S::Error>> {
    super::super::file_wire::read_buffer(|mut bytes| {
        let delta = traverse_decoded_range(
            source,
            file,
            decoded,
            offset,
            length,
            boundary_mode,
            &mut RangeOutput::Buffer(&mut bytes),
        )?;
        Ok((bytes, delta))
    })
}

pub(super) fn validate_decoded_content<S: ContentSource>(
    source: &S,
    file: ObjectId,
    decoded: (ChunkingProfile, u64, u64, Option<ObjectId>),
) -> Result<(), ContentReadError<S::Error>> {
    traverse_decoded_range(
        source,
        file,
        decoded,
        0,
        decoded.1,
        BoundaryMode::Validate,
        &mut RangeOutput::Count(0),
    )
    .map(|_| ())
}

fn traverse_decoded_range<S: ContentSource>(
    source: &S,
    file: ObjectId,
    decoded: (ChunkingProfile, u64, u64, Option<ObjectId>),
    offset: u64,
    length: u64,
    boundary_mode: BoundaryMode<'_>,
    output: &mut RangeOutput<'_>,
) -> Result<ContentVerificationDelta, ContentReadError<S::Error>> {
    let (profile, logical_bytes, chunk_count, content) = decoded;
    let end = file_wire::range_end(offset, length, logical_bytes).ok_or(
        ContentError::RangeOutOfBounds {
            offset,
            length,
            file_length: logical_bytes,
        },
    )?;
    if length == 0 {
        return Ok(ContentVerificationDelta::default());
    }
    let capacity = usize::try_from(length).map_err(|_| ContentError::LengthOverflow)?;
    output.prepare(capacity)?;
    let content = content.ok_or(ContentError::InvalidObject {
        object: file,
        detail: "non-empty file has no content reference",
    })?;
    let shape = ExpectedShape {
        logical_bytes,
        chunk_count,
        tree_depth: child_range::canonical_tiers(chunk_count).0,
        profile,
        ends_file: true,
    };
    let mut boundaries = match boundary_mode {
        BoundaryMode::Skip => None,
        BoundaryMode::Validate => Some(BoundaryWindow::new(None)),
        BoundaryMode::Reuse(known) => Some(BoundaryWindow::new(Some(known))),
    };
    let root = child_range::load_range_root(content, shape, Vec::new(), |id| load(source, id))?;
    let mut traversal = RangeTraversal {
        range: RequestedRange { start: offset, end },
        output,
        boundaries: &mut boundaries,
    };
    append_loaded_range(source, root, &mut traversal)?;
    RangeOutput::publish_range(
        output,
        capacity,
        boundaries,
        |mut boundaries| {
            boundaries.validate_neighbors(source, content, shape, logical_bytes)?;
            Ok(boundaries)
        },
        || {
            ContentReadError::from(ContentError::InvalidObject {
                object: file,
                detail: "content tree reconstructed the wrong range length",
            })
        },
        BoundaryWindow::into_delta,
        ContentVerificationDelta::default(),
    )
}

type ExpectedShape = child_range::RangeShape<ChunkingProfile>;
type TraversalNode = child_range::RangeNode<Arc<ObjectRecord>, ChunkingProfile, Vec<TreeStep>>;

#[derive(Clone, Copy)]
struct RequestedRange {
    start: u64,
    end: u64,
}

struct RangeTraversal<'output, 'verification, 'buffer> {
    range: RequestedRange,
    output: &'output mut RangeOutput<'buffer>,
    boundaries: &'output mut Option<BoundaryWindow<'verification>>,
}

struct BoundaryWindow<'a> {
    known: Option<&'a ContentVerificationState>,
    delta: ContentVerificationDelta,
    first: Option<FirstChunk>,
    last: Option<LoadedChunk>,
}

impl<'a> BoundaryWindow<'a> {
    fn new(known: Option<&'a ContentVerificationState>) -> Self {
        Self {
            known,
            delta: ContentVerificationDelta::default(),
            first: None,
            last: None,
        }
    }

    fn into_delta(self) -> ContentVerificationDelta {
        self.delta
    }

    fn observe(
        &mut self,
        object: ObjectId,
        start: u64,
        bytes: &[u8],
        path: &[TreeStep],
        profile: ChunkingProfile,
    ) -> Result<(), ContentError> {
        if bytes.is_empty() {
            return Err(ContentError::InvalidObject {
                object,
                detail: "content chunk is empty",
            });
        }
        let previous = self.last.take();
        let (first, last) = chunk_range::advance_window(
            self.first.take(),
            previous.as_ref(),
            object,
            start,
            bytes,
            path.to_vec(),
            |previous, start, bytes, path| {
                chunk_range::observe_adjacent(
                    (previous.start, &previous.bytes, &previous.path),
                    (start, bytes, path),
                    |tree, index, prefix| {
                        self.validate_edge(
                            previous,
                            prefix,
                            VerifiedEdge::new(tree, index, profile),
                            profile,
                        )
                    },
                    |error| match error {
                        AdjacencyError::Overflow => ContentError::LengthOverflow,
                        AdjacencyError::Gap => ContentError::InvalidObject {
                            object,
                            detail: "content traversal skipped an overlapping chunk",
                        },
                        AdjacencyError::Inconsistent => ContentError::InvalidObject {
                            object,
                            detail: "adjacent chunks have inconsistent tree paths",
                        },
                        AdjacencyError::SharedPath => ContentError::InvalidObject {
                            object,
                            detail: "adjacent chunks do not diverge at a tree edge",
                        },
                    },
                )
            },
        )?;
        self.first = first;
        self.last = Some(last);
        Ok(())
    }

    fn validate_neighbors<S: ContentSource>(
        &mut self,
        source: &S,
        content: ObjectId,
        shape: ExpectedShape,
        logical_bytes: u64,
    ) -> Result<(), ContentReadError<S::Error>> {
        let first = self.first.take();
        let last = self.last.take();
        chunk_range::finish_window(
            self,
            first,
            last,
            |window, first| {
                window.validate_first(source, content, shape, &first)?;
                Ok(window)
            },
            |window, last| {
                window.validate_last(source, content, shape, logical_bytes, &last)?;
                Ok(window)
            },
            || {
                ContentReadError::from(ContentError::InvalidObject {
                    object: content,
                    detail: "non-empty range selected no content chunk",
                })
            },
            || {
                ContentReadError::from(ContentError::InvalidObject {
                    object: content,
                    detail: "non-empty range selected no final content chunk",
                })
            },
        )
        .map(|_| ())
    }

    fn validate_first<S: ContentSource>(
        &mut self,
        source: &S,
        content: ObjectId,
        shape: ExpectedShape,
        first: &FirstChunk,
    ) -> Result<(), ContentReadError<S::Error>> {
        if let Some(offset) = chunk_range::left_boundary(first.start) {
            let edge = edge_before(&first.path, content, shape.profile)?;
            if !self.is_verified(edge) {
                let previous = load_chunk_at_offset(source, content, shape, 0, offset, Vec::new())?;
                self.validate_edge(&previous, &first.prefix, edge, shape.profile)?;
            }
        }
        Ok(())
    }

    fn validate_last<S: ContentSource>(
        &mut self,
        source: &S,
        content: ObjectId,
        shape: ExpectedShape,
        logical_bytes: u64,
        last: &LoadedChunk,
    ) -> Result<(), ContentReadError<S::Error>> {
        let last_end = last.end().ok_or(ContentError::LengthOverflow)?;
        if let Some(offset) = check_right_boundary(
            last_end,
            logical_bytes,
            shape.chunk_count,
            &last.bytes,
            (
                shape.profile.minimum_bytes(),
                shape.profile.average_bytes(),
                shape.profile.maximum_bytes(),
                shape.profile.gear_seed(),
            ),
            ContentError::InvalidObject {
                object: last.object,
                detail: "final chunk violates the declared FastCDC profile",
            },
        )? {
            let edge = edge_after(&last.path, content, shape.profile)?;
            if !self.is_verified(edge) {
                let next = load_chunk_at_offset(source, content, shape, 0, offset, Vec::new())?;
                self.validate_edge(
                    last,
                    chunk_range::neighbor_prefix(&next.bytes),
                    edge,
                    shape.profile,
                )?;
            }
        }
        Ok(())
    }

    fn is_verified(&self, edge: VerifiedEdge) -> bool {
        self.known.is_some_and(|known| known.contains(edge))
            || self
                .delta
                .edges
                .get(&edge.domain)
                .is_some_and(|edges| edges & edge.mask() != 0)
    }

    fn validate_edge(
        &mut self,
        left: &LoadedChunk,
        right_prefix: &[u8],
        edge: VerifiedEdge,
        profile: ChunkingProfile,
    ) -> Result<(), ContentError> {
        if let Some(verified) = check_new_edge(
            edge,
            self.is_verified(edge),
            &left.bytes,
            right_prefix,
            (
                profile.minimum_bytes(),
                profile.average_bytes(),
                profile.maximum_bytes(),
                profile.gear_seed(),
            ),
            ContentError::InvalidObject {
                object: left.object,
                detail: "chunk boundary violates the declared FastCDC profile",
            },
        )? {
            self.delta.insert(verified);
        }
        Ok(())
    }
}

fn edge_before(
    path: &[TreeStep],
    object: ObjectId,
    profile: ChunkingProfile,
) -> Result<VerifiedEdge, ContentError> {
    chunk_range::neighbor_edge(path, false)
        .map(|(tree, index)| VerifiedEdge::new(tree, index, profile))
        .ok_or(ContentError::InvalidObject {
            object,
            detail: "non-initial chunk has no preceding tree edge",
        })
}

fn edge_after(
    path: &[TreeStep],
    object: ObjectId,
    profile: ChunkingProfile,
) -> Result<VerifiedEdge, ContentError> {
    chunk_range::neighbor_edge(path, true)
        .map(|(tree, index)| VerifiedEdge::new(tree, index, profile))
        .ok_or(ContentError::InvalidObject {
            object,
            detail: "non-final chunk has no following tree edge",
        })
}

fn append_loaded_range<S: ContentSource>(
    source: &S,
    node: TraversalNode,
    traversal: &mut RangeTraversal<'_, '_, '_>,
) -> Result<(), ContentReadError<S::Error>> {
    let kind = child_range::range_kind(&node.record, node.shape.tree_depth);
    child_range::dispatch_range(
        node,
        traversal,
        kind,
        append_chunk_range,
        |node, traversal| append_tree_range(source, node, traversal),
        |node, _, kind| {
            let detail = if matches!(kind, child_range::RangeKind::TerminalTree) {
                "chunk tree exceeds canonical depth"
            } else {
                "file content points to an unsupported object kind"
            };
            Err(ContentError::InvalidObject {
                object: node.object,
                detail,
            }
            .into())
        },
    )
}

fn append_chunk_range<E>(
    node: TraversalNode,
    traversal: &mut RangeTraversal<'_, '_, '_>,
) -> Result<(), ContentReadError<E>> {
    let TraversalNode {
        object,
        record,
        shape,
        base_offset,
        path,
    } = node;
    let written = chunk_range::emit_admitted(
        validate_chunk(object, &record, shape),
        base_offset,
        traversal.range.start,
        traversal.range.end,
        traversal.output,
        |bytes| {
            if let Some(boundaries) = traversal.boundaries.as_mut() {
                boundaries.observe(object, base_offset, bytes, &path, shape.profile)?;
            }
            Ok::<(), ContentError>(())
        },
    )?
    .map_err(|error| match error {
        chunk_range::Error::Overflow => ContentError::LengthOverflow,
        chunk_range::Error::Outside => ContentError::InvalidObject {
            object,
            detail: "chunk range exceeds payload",
        },
    })?;
    #[cfg(test)]
    measurement::observe(0, written);
    #[cfg(not(test))]
    let _ = written;
    Ok(())
}

fn append_tree_range<S: ContentSource>(
    source: &S,
    node: TraversalNode,
    traversal: &mut RangeTraversal<'_, '_, '_>,
) -> Result<(), ContentReadError<S::Error>> {
    let TraversalNode {
        object,
        record,
        shape,
        base_offset,
        path,
    } = node;
    let (child_count, loaded) = child_range::load_tree(
        &record,
        FORMAT_VERSION,
        &shape,
        (
            CHUNK_TREE_FANOUT,
            child_range::tree_capacity(shape.tree_depth.saturating_sub(1)),
            (shape.profile.minimum_bytes(), shape.profile.maximum_bytes()),
        ),
        (base_offset, (traversal.range.start, traversal.range.end)),
        |ids| source.load_shared_content_objects(&ids),
    )
    .map_err(|error| match error {
        child_range::TreeLoadError::Plan(child_range::PlanError::Tree(error)) => {
            ContentReadError::Content(tree_error(object, error))
        },
        child_range::TreeLoadError::Plan(child_range::PlanError::Overflow) => {
            ContentReadError::Content(ContentError::LengthOverflow)
        },
        child_range::TreeLoadError::Batch(child_range::LoadError::Source(error)) => {
            ContentReadError::Source(error)
        },
        child_range::TreeLoadError::Batch(child_range::LoadError::Length(object)) => {
            ContentReadError::Content(ContentError::InvalidObject {
                object,
                detail: "content source returned the wrong batch length",
            })
        },
        child_range::TreeLoadError::Batch(child_range::LoadError::Missing(object)) => {
            ContentReadError::Content(ContentError::MissingObject(object))
        },
    })?;
    child_range::descend_in_order(loaded, traversal, |traversal, visit, record| {
        let child_path = if traversal.boundaries.is_some() {
            let mut child_path = path.clone();
            child_path.push(TreeStep {
                tree: object,
                child_index: u16::try_from(visit.index)
                    .map_err(|_| ContentError::LengthOverflow)?,
                child_count,
            });
            child_path
        } else {
            Vec::new()
        };
        child_range::append_child(
            (visit, record),
            traversal,
            (shape.tree_depth, shape.ends_file, usize::from(child_count)),
            shape.profile,
            child_path,
            |traversal, node| {
                append_loaded_range(source, node, traversal)?;
                Ok(traversal)
            },
            || {
                ContentError::InvalidObject {
                    object,
                    detail: "invalid recursive chunk-tree child",
                }
                .into()
            },
        )
    })
    .map(|_| ())
}

fn load_chunk_at_offset<S: ContentSource>(
    source: &S,
    object: ObjectId,
    shape: ExpectedShape,
    base_offset: u64,
    target_offset: u64,
    path: Vec<TreeStep>,
) -> Result<LoadedChunk, ContentReadError<S::Error>> {
    let record = load(source, object)?;
    match record.kind() {
        ObjectKind::Chunk => {
            let chunk = validate_chunk(object, &record, shape)?;
            let end = base_offset
                .checked_add(shape.logical_bytes)
                .ok_or(ContentError::LengthOverflow)?;
            if target_offset < base_offset || target_offset >= end {
                return Err(ContentError::InvalidObject {
                    object,
                    detail: "chunk lookup offset is outside the payload",
                }
                .into());
            }
            Ok(LoadedChunk::retain(
                object,
                base_offset,
                chunk.bytes(),
                path,
            ))
        },
        ObjectKind::ChunkTree => {
            if shape.tree_depth == 0 {
                return Err(ContentError::InvalidObject {
                    object,
                    detail: "chunk tree exceeds canonical depth",
                }
                .into());
            }
            let children = decode_tree(object, &record, shape)?;
            let mut cursor = 0_u64;
            let child_count = children.len();
            for (index, (child, child_length, child_chunk_count)) in
                children.into_iter().enumerate()
            {
                let child_base = base_offset
                    .checked_add(cursor)
                    .ok_or(ContentError::LengthOverflow)?;
                let child_end = child_base
                    .checked_add(child_length)
                    .ok_or(ContentError::LengthOverflow)?;
                if target_offset >= child_base && target_offset < child_end {
                    let child_index =
                        u16::try_from(index).map_err(|_| ContentError::LengthOverflow)?;
                    let child_count_u16 =
                        u16::try_from(child_count).map_err(|_| ContentError::LengthOverflow)?;
                    let mut child_path = path;
                    child_path.push(TreeStep {
                        tree: object,
                        child_index,
                        child_count: child_count_u16,
                    });
                    return load_chunk_at_offset(
                        source,
                        child,
                        ExpectedShape {
                            logical_bytes: child_length,
                            chunk_count: child_chunk_count,
                            tree_depth: shape.tree_depth.saturating_sub(1),
                            profile: shape.profile,
                            ends_file: shape.ends_file && index.saturating_add(1) == child_count,
                        },
                        child_base,
                        target_offset,
                        child_path,
                    );
                }
                cursor = cursor
                    .checked_add(child_length)
                    .ok_or(ContentError::LengthOverflow)?;
            }
            Err(ContentError::InvalidObject {
                object,
                detail: "chunk lookup found no covering child",
            }
            .into())
        },
        _ => Err(ContentError::InvalidObject {
            object,
            detail: "file content points to an unsupported object kind",
        }
        .into()),
    }
}

pub(super) fn decode_file(
    object: ObjectId,
    record: &ObjectRecord,
) -> Result<(ChunkingProfile, u64, u64, Option<ObjectId>), ContentError> {
    file_wire::parse(record, FORMAT_VERSION, ChunkingProfile::fastcdc_v2020)
        .map_err(|error| error.at(object))
}

fn validate_chunk(
    object: ObjectId,
    record: &ObjectRecord,
    shape: ExpectedShape,
) -> Result<chunk_range::Chunk<'_>, ContentError> {
    chunk_range::Chunk::admit_range(
        record,
        FORMAT_VERSION,
        &shape,
        (shape.profile.minimum_bytes(), shape.profile.maximum_bytes()),
    )
    .map_err(|error| match error {
        chunk_range::AdmissionError::InvalidRecord => ContentError::InvalidObject {
            object,
            detail: "invalid chunk object",
        },
        chunk_range::AdmissionError::Profile(error) => profile_error(object, error),
    })
}

fn decode_tree(
    object: ObjectId,
    record: &ObjectRecord,
    shape: ExpectedShape,
) -> Result<Vec<(ObjectId, u64, u64)>, ContentError> {
    let child_capacity = child_range::tree_capacity(shape.tree_depth.saturating_sub(1));
    child_range::admit_tree(
        record,
        FORMAT_VERSION,
        &shape,
        CHUNK_TREE_FANOUT,
        child_capacity,
        (shape.profile.minimum_bytes(), shape.profile.maximum_bytes()),
    )
    .map_err(|error| tree_error(object, error))
}

fn tree_error(object: ObjectId, error: child_range::TreeError) -> ContentError {
    match error {
        child_range::TreeError::Record => ContentError::InvalidObject {
            object,
            detail: "invalid chunk-tree object",
        },
        child_range::TreeError::Header => ContentError::InvalidObject {
            object,
            detail: "chunk-tree header is inconsistent",
        },
        child_range::TreeError::Child(error) => tree_child_error(object, &error),
    }
}

fn tree_child_error(
    object: ObjectId,
    error: &child_range::ChildError<chunk_range::ProfileError>,
) -> ContentError {
    match error {
        child_range::ChildError::Overflow => ContentError::LengthOverflow,
        child_range::ChildError::Reference => ContentError::InvalidObject {
            object,
            detail: "chunk-tree child reference is non-canonical",
        },
        child_range::ChildError::Shape => ContentError::InvalidObject {
            object,
            detail: "chunk-tree child shape is non-canonical",
        },
        child_range::ChildError::Profile(error) => profile_error(object, *error),
        child_range::ChildError::Totals => ContentError::InvalidObject {
            object,
            detail: "chunk-tree child totals do not sum to header",
        },
    }
}

fn profile_error(object: ObjectId, error: chunk_range::ProfileError) -> ContentError {
    match error {
        chunk_range::ProfileError::Overflow => ContentError::LengthOverflow,
        chunk_range::ProfileError::Outside => ContentError::InvalidObject {
            object,
            detail: "content shape violates the declared chunking profile",
        },
    }
}

pub(super) fn load<S: ContentSource>(
    source: &S,
    object: ObjectId,
) -> Result<Arc<ObjectRecord>, ContentReadError<S::Error>> {
    file_wire::load_member(
        object,
        |object| {
            source
                .load_shared_content_object(object)
                .map_err(ContentReadError::Source)
        },
        |object| ContentError::MissingObject(object).into(),
    )
}
