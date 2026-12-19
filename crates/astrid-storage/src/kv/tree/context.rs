//! Path-copy operations over canonical KV pages.

use std::collections::BTreeMap;
use std::marker::PhantomData;

use crate::engine::{KvIdentitySession, KvProjectionEngine, RootTransaction};
use crate::storage_model::{ModelError, ObjectId, ObjectRecord};

use super::FORMAT_VERSION;
use super::delta::{Head, Projection, decode_head, mutation_payload_bytes};
use super::delta_writer::{self, DeltaPredecessor, RebaseBatch, RebaseHead, StageError};
use super::header::TreeHeader;
use super::node::{
    ChildPointer, INLINE_VALUE_MAX, LeafEntry, NODE_MAX_ENTRIES, NODE_MAX_RETAINED_BYTES, Node,
    NodeHandle, NodeTotals, ValueSlot, branch_record, leaf_record,
};
use crate::error::{StorageError, StorageResult};
use crate::kv::tree_error::{invalid, map_engine};

mod checkpoint;
mod range;
pub(super) mod value;

mod replacement;
use replacement::PreviousValue;
pub(super) use replacement::{Replacement, batch_condition_at, collect_batch_conditions};

pub(super) struct TreeContext<'a, P, E> {
    engine: &'a E,
    records: BTreeMap<ObjectId, ObjectRecord>,
    nodes: super::checkpoint_cache::Cache<'a, P>,
    identity_session: Option<KvIdentitySession<'a>>,
    marker: PhantomData<fn() -> P>,
}

impl<'a, P, E> TreeContext<'a, P, E>
where
    P: Ord,
    E: KvProjectionEngine<P>,
{
    pub(super) fn new(engine: &'a E, principal: &'a P) -> Self {
        Self {
            engine,
            records: BTreeMap::new(),
            nodes: super::checkpoint_cache::Cache::new(principal),
            identity_session: engine.kv_identity_session(),
            marker: PhantomData,
        }
    }

    #[cfg(test)]
    pub(super) fn height(&mut self, root: Option<ObjectId>) -> StorageResult<u32> {
        root.map_or(Ok(0), |root| {
            u32::from(self.node(root)?.node.level())
                .checked_add(1)
                .ok_or_else(arithmetic_overflow)
        })
    }

    pub(super) fn get(
        &mut self,
        root: Option<ObjectId>,
        key: &[u8],
    ) -> StorageResult<Option<Vec<u8>>> {
        self.resolve_checkpoint_value(root, key, Self::value_bytes)
    }

    pub(super) fn resolve_checkpoint_value(
        &mut self,
        tree: Option<ObjectId>,
        key: &[u8],
        resolve: impl FnOnce(&Self, &ValueSlot) -> StorageResult<Vec<u8>>,
    ) -> StorageResult<Option<Vec<u8>>> {
        super::related_selection::lookup_and_resolve(
            self,
            tree,
            key,
            Self::lookup_slot,
            |context, slot| resolve(context, slot),
        )
    }

    #[cfg(test)]
    pub(super) fn get_slot(
        &mut self,
        root: Option<ObjectId>,
        key: &[u8],
    ) -> StorageResult<Option<ValueSlot>> {
        Self::lookup_slot(self, root, key).map(|(_, slot)| slot)
    }

    /// Authoritative leaf lookup used by ordinary and certified point reads.
    fn lookup_slot<'context>(
        context: &'context mut Self,
        root: Option<ObjectId>,
        key: &[u8],
    ) -> StorageResult<(&'context mut Self, Option<ValueSlot>)> {
        use super::checkpoint_descent;
        checkpoint_descent::lookup_with_state(context, root, key, |context, object| {
            let handle = context.node(object)?;
            Ok((context, handle))
        })
        .map_err(|error| match error {
            checkpoint_descent::Error::Source(error) => error,
            checkpoint_descent::Error::Mismatch(object) => {
                invalid(object, "persistent KV child summary disagrees")
            },
            checkpoint_descent::Error::Branch(object) => {
                invalid(object, "invalid persistent KV branch descent")
            },
        })
    }

    pub(super) fn projected_get(
        &mut self,
        header: &TreeHeader<P>,
        key: &[u8],
    ) -> StorageResult<Option<Vec<u8>>> {
        super::related_selection::read_captured_projection(
            header,
            key,
            |header| &header.overlay,
            |header, key| {
                super::related_selection::read_checkpoint(
                    self,
                    header.tree,
                    header.boundary,
                    key,
                    |certificate| certificate.root(),
                    |context, _tree, key, certificate| {
                        context.read_certified_tree_value(header, key, certificate)
                    },
                    TreeContext::get,
                )
            },
        )
    }

    /// Live principal bound to this context.
    pub(super) fn principal(&self) -> &P {
        self.nodes.principal()
    }

    pub(super) fn build_sorted(
        &mut self,
        entries: Vec<(Vec<u8>, Vec<u8>)>,
    ) -> StorageResult<Option<ObjectId>> {
        if entries.windows(2).any(|pair| pair[0].0 >= pair[1].0) {
            return Err(StorageError::Serialization(
                "KV migration entries are not strictly ordered".to_owned(),
            ));
        }
        let entries = entries
            .into_iter()
            .map(|(key, bytes)| {
                Ok(LeafEntry {
                    key,
                    value: self.make_value(bytes)?,
                })
            })
            .collect::<StorageResult<Vec<_>>>()?;
        self.build_sorted_slots(entries)
    }

    pub(super) fn build_sorted_slots(
        &mut self,
        entries: Vec<LeafEntry>,
    ) -> StorageResult<Option<ObjectId>> {
        if entries.is_empty() {
            return Ok(None);
        }
        if entries.windows(2).any(|pair| pair[0].key >= pair[1].key) {
            return Err(StorageError::Serialization(
                "KV migration entries are not strictly ordered".to_owned(),
            ));
        }

        let leaves = self.pack_leaf_entries(entries)?;
        self.build_leaf_level(leaves)
    }

    fn pack_leaf_entries(&mut self, entries: Vec<LeafEntry>) -> StorageResult<Vec<NodeHandle>> {
        use super::checkpoint_pack::{self, Error};

        checkpoint_pack::pack(
            self,
            entries,
            |candidate| page_fits(leaf_record(candidate), candidate.len(), 1),
            |context: &mut Self, rows| {
                let leaf = context.make_leaf_page(rows)?;
                Ok((context, leaf))
            },
        )
        .map(|(_, leaves, _)| leaves)
        .map_err(|error| match error {
            Error::Source(error) => error,
            Error::MissingOverflow => {
                StorageError::Internal("KV bulk leaf lost its overflow entry".to_owned())
            },
        })
    }

    fn build_leaf_level(&mut self, leaves: Vec<NodeHandle>) -> StorageResult<Option<ObjectId>> {
        super::checkpoint_branch_writer::build_root(
            &mut *self,
            leaves,
            |children| page_fits(branch_record(children), children.len(), 2),
            branch_split,
            branch_record,
            Self::stage_branch,
            |reason| {
                use super::checkpoint_branch_writer::BuildError;
                match reason {
                    BuildError::MissingBranch => {
                        StorageError::Internal("KV bulk branch has an orphan child".to_owned())
                    },
                    BuildError::WrongKind => {
                        StorageError::Internal("KV bulk branch levels disagree".to_owned())
                    },
                    BuildError::MissingRoot => {
                        StorageError::Internal("KV bulk root is missing".to_owned())
                    },
                    BuildError::Mismatch => StorageError::Internal(
                        "staged KV branch does not match the encoded children".to_owned(),
                    ),
                }
            },
        )
        .map(|(_, root)| root)
    }

    pub(super) fn visit_entries(
        &mut self,
        root: Option<ObjectId>,
        mut visit: impl FnMut(&[u8], &[u8]) -> StorageResult<()>,
    ) -> StorageResult<()> {
        let Some(root) = root else {
            return Ok(());
        };
        let mut stack = vec![root];
        while let Some(object) = stack.pop() {
            match self.node(object)?.node {
                Node::Leaf(leaf) => {
                    for entry in leaf.entries {
                        let value = self.value_bytes(&entry.value)?;
                        visit(&entry.key, &value)?;
                    }
                },
                Node::Branch(branch) => {
                    for child in branch.children.iter().rev() {
                        self.validate_pointer(child)?;
                        stack.push(child.object);
                    }
                },
            }
        }
        Ok(())
    }

    pub(super) fn finish(
        mut self,
        header: TreeHeader<P>,
        tree: Option<ObjectId>,
    ) -> StorageResult<RootTransaction<P>> {
        let totals = tree.map_or(Ok(NodeTotals::default()), |tree| {
            Ok(self.node(tree)?.node.totals())
        })?;
        let head = self.stage_checkpoint(tree, totals)?;
        self.finish_head(header, head)
    }

    pub(super) fn apply_mutations(
        &mut self,
        header: &TreeHeader<P>,
        mut replacements: Vec<Replacement>,
    ) -> StorageResult<Projection> {
        replacements.sort_by(|left, right| left.key.cmp(&right.key));
        if replacements.is_empty()
            || replacements
                .windows(2)
                .any(|pair| pair[0].key == pair[1].key)
        {
            return Err(StorageError::Serialization(
                "KV mutation batch is empty or has duplicate keys".to_owned(),
            ));
        }
        let mut totals = NodeTotals {
            entries: header.entries,
            logical_bytes: header.logical_bytes,
            quota_bytes: header.quota_bytes,
        };
        let mut current = header.overlay.clone();
        let mut rows = replacement::DeltaRows::new(replacements);
        let mutations = loop {
            let stage = match rows.advance() {
                replacement::DeltaStep::Complete(mutations) => break mutations,
                replacement::DeltaStep::Stage(stage) => stage,
            };
            rows = stage.stage(|row| {
                let (key, previous, replacement) = row.into_parts();
                let (previous_len, unchanged) = if let Some(value) = current.get(&key) {
                    (value.as_ref().map(Vec::len), value == &replacement)
                } else {
                    match previous {
                        PreviousValue::Loaded {
                            previous_len,
                            unchanged,
                        } => (previous_len, unchanged),
                        PreviousValue::Unread => {
                            let value = self.projected_get(header, &key)?;
                            (value.as_ref().map(Vec::len), value == replacement)
                        },
                    }
                };
                totals = super::delta_totals::admit(
                    totals,
                    key.len(),
                    previous_len,
                    replacement.as_ref().map(Vec::len),
                    unchanged,
                )
                .map_err(|error| match error {
                    super::delta_totals::ReplayError::Unchanged => {
                        StorageError::Serialization("KV mutation batch contains a no-op".to_owned())
                    },
                    super::delta_totals::ReplayError::Accounting(_) => arithmetic_overflow(),
                })?;
                current.stage(key, replacement, |data| {
                    super::delta_mutation::encode(data, |bytes, length| {
                        self.spill_value(bytes.into(), length)
                    })
                })
            })?;
        };
        let head = super::delta_writer::stage(
            FORMAT_VERSION,
            &super::delta_writer::DeltaPredecessor {
                head: header.head,
                depth: header.delta_depth,
                bytes: header.delta_bytes,
            },
            &mutations,
            totals,
            super::delta::delta_encode_error,
            |record| self.insert(record),
        )?;
        let delta_bytes = header
            .delta_bytes
            .checked_add(mutation_payload_bytes(&mutations)?)
            .ok_or_else(arithmetic_overflow)?;
        Ok(Projection {
            head: Some(head),
            tree: header.tree,
            overlay: current,
            depth: header
                .delta_depth
                .checked_add(1)
                .ok_or_else(arithmetic_overflow)?,
            delta_bytes,
            totals,
            boundary: header
                .boundary
                .filter(|certificate| certificate.matches_tree(header.tree)),
        })
    }

    pub(super) fn finish_projection(
        self,
        header: TreeHeader<P>,
        projection: &Projection,
    ) -> StorageResult<RootTransaction<P>> {
        let head = projection.head.ok_or_else(|| {
            StorageError::Internal("KV projection mutation has no head".to_owned())
        })?;
        self.finish_head(header, head)
    }

    pub(super) fn rebase_checkpoint(
        mut self,
        base_head: Option<ObjectId>,
        header: TreeHeader<P>,
        tree: Option<ObjectId>,
        checkpoint_totals: NodeTotals,
        certificate: super::validation::ValidatedCheckpoint,
    ) -> StorageResult<Option<(RootTransaction<P>, Projection)>> {
        let mut tail = Vec::new();
        let mut cursor = header.head;
        while cursor != base_head {
            let Some(object) = cursor else {
                return Ok(None);
            };
            match decode_head(object, &self.record(object)?)? {
                Head::Delta {
                    previous,
                    mutations,
                    totals,
                    ..
                } => {
                    tail.push((mutations, totals));
                    cursor = previous;
                },
                Head::Checkpoint { .. } => return Ok(None),
            }
        }
        tail.reverse();

        let checkpoint = self.stage_checkpoint(tree, checkpoint_totals)?;
        let ((_, overlay), head) = delta_writer::rebase(
            (&mut self, super::overlay::OverlayMap::default()),
            checkpoint,
            checkpoint_totals,
            tail,
            |(context, mut overlay): (&mut Self, super::overlay::OverlayMap),
             prior: RebaseHead,
             (mutations, declared_totals): RebaseBatch| {
                let identity_session = context.identity_session;
                let engine = context.engine;
                let id = delta_writer::stage_rebased(
                    &mut context.records,
                    FORMAT_VERSION,
                    &DeltaPredecessor {
                        head: Some(prior.id),
                        depth: prior.depth,
                        bytes: prior.bytes,
                    },
                    &mutations,
                    declared_totals,
                    |record| match identity_session {
                        Some(session) => session.identify(record),
                        None => engine.identify_kv_object(record),
                    },
                )
                .map_err(|error| match error {
                    StageError::Encode(cause) => super::delta::delta_encode_error(&cause),
                    StageError::Collision(id) => {
                        map_engine(&ModelError::ObjectCollision(id).into())
                    },
                })?;
                for mutation in mutations {
                    let value = mutation
                        .value
                        .as_ref()
                        .map(|value| context.value_bytes(value))
                        .transpose()?;
                    overlay.insert(mutation.key, value);
                }
                Ok(((context, overlay), id))
            },
            arithmetic_overflow,
        )?;
        let projection = Projection {
            head: Some(head.id),
            tree,
            overlay,
            depth: head.depth,
            delta_bytes: head.bytes,
            totals: head.totals,
            boundary: Some(certificate).filter(|certificate| certificate.matches_tree(tree)),
        };
        let transaction = self.finish_projection(header, &projection)?;
        Ok(Some((transaction, projection)))
    }

    fn finish_head(
        self,
        header: TreeHeader<P>,
        head: ObjectId,
    ) -> StorageResult<RootTransaction<P>> {
        use crate::storage_model::header_writer::{StageError, stage_objects};
        let identity_session = self.identity_session;
        let engine = self.engine;
        let (records, commit) = stage_objects(
            self.records,
            header.preserved_state,
            header.preserved_commit,
            head,
            header.root,
            FORMAT_VERSION,
            |record| match identity_session {
                Some(session) => session.identify(record),
                None => engine.identify_kv_object(record),
            },
        )
        .map_err(|error| match error {
            StageError::State | StageError::Commit => {
                model_error(&ModelError::NonCanonicalReferences)
            },
            StageError::Insert(id) => map_engine(&ModelError::ObjectCollision(id).into()),
        })?;
        Ok(RootTransaction::from_staged(
            header.owner,
            header.root,
            commit,
            records,
            identity_session,
        ))
    }

    fn make_leaf_page(&mut self, entries: &[LeafEntry]) -> StorageResult<NodeHandle> {
        super::checkpoint_window::emit_leaf(
            self,
            entries,
            leaf_record,
            |context: &mut Self, record| {
                let leaf = context.insert_node(record)?;
                Ok((context, leaf))
            },
            || StorageError::Internal("staged KV leaf does not match the encoded rows".to_owned()),
        )
        .map(|(_, leaf)| leaf)
    }

    fn stage_branch(&mut self, record: &ObjectRecord) -> StorageResult<(&mut Self, NodeHandle)> {
        let branch = self.insert_node(record)?;
        Ok((self, branch))
    }

    fn validate_pointer(&mut self, pointer: &ChildPointer) -> StorageResult<()> {
        let actual = self.node(pointer.object)?.pointer();
        if actual != *pointer {
            return Err(invalid(
                pointer.object,
                "persistent KV child summary disagrees",
            ));
        }
        Ok(())
    }

    pub(super) fn node(&mut self, object: ObjectId) -> StorageResult<NodeHandle> {
        use super::checkpoint_cache::Error;
        let records = &self.records;
        let engine = self.engine;
        self.nodes
            .lookup(
                object,
                FORMAT_VERSION,
                |principal, id| {
                    Self::load_record(
                        records,
                        principal,
                        id,
                        ObjectRecord::owned_record,
                        |owner, address| engine.load_kv_object_for(owner, address),
                    )
                },
                |key| super::validation::validate_composite_key(object, key),
            )
            .map_err(|e| match e {
                Error::Load(e) => e,
                Error::Decode(e) => super::node::decode_error(object, e),
            })
    }

    pub(super) fn record(&self, object: ObjectId) -> StorageResult<ObjectRecord> {
        self.record_for(self.principal(), object)
    }

    fn record_for(&self, principal: &P, object: ObjectId) -> StorageResult<ObjectRecord> {
        Self::load_record(
            &self.records,
            principal,
            object,
            ObjectRecord::owned_record,
            |principal, id| self.engine.load_kv_object_for(principal, id),
        )
    }

    fn load_record<T>(
        records: &BTreeMap<ObjectId, ObjectRecord>,
        principal: &P,
        object: ObjectId,
        copy: impl FnOnce(&ObjectRecord) -> T,
        engine: impl FnOnce(&P, ObjectId) -> Result<Option<T>, crate::engine::KvProjectionError>,
    ) -> StorageResult<T> {
        super::record_source::load(records, principal, object, copy, engine)
            .map_err(Self::map_record_source_error)
    }

    fn map_record_source_error(
        error: super::record_source::Error<crate::engine::KvProjectionError>,
    ) -> StorageError {
        match error {
            super::record_source::Error::Source(error) => map_engine(&error),
            super::record_source::Error::Missing(id) => {
                map_engine(&ModelError::MissingObject(id).into())
            },
        }
    }

    fn insert_node(&mut self, record: &ObjectRecord) -> StorageResult<NodeHandle> {
        use super::checkpoint_stage::{self, Error};

        let identity_session = self.identity_session;
        let engine = self.engine;
        checkpoint_stage::stage_page(
            &mut self.records,
            &mut self.nodes,
            record,
            FORMAT_VERSION,
            |record| match identity_session {
                Some(session) => session.identify(record),
                None => engine.identify_kv_object(record),
            },
            super::validation::validate_composite_key,
        )
        .map_err(|error| match error {
            Error::Collision(id) => map_engine(&ModelError::ObjectCollision(id).into()),
            Error::Decode(id, error) => super::node::decode_error(id, error),
        })
    }

    fn stage_checkpoint(
        &mut self,
        tree: Option<ObjectId>,
        totals: NodeTotals,
    ) -> StorageResult<ObjectId> {
        let identity_session = self.identity_session;
        let engine = self.engine;
        super::projection_record::stage_checkpoint(
            &mut self.records,
            FORMAT_VERSION,
            super::ROOT_LABEL,
            tree,
            totals,
            |record| match identity_session {
                Some(session) => session.identify(record),
                None => engine.identify_kv_object(record),
            },
        )
        .map_err(|id| map_engine(&ModelError::ObjectCollision(id).into()))
    }

    pub(super) fn insert(&mut self, record: ObjectRecord) -> StorageResult<ObjectId> {
        let (id, record) =
            crate::engine::transaction_records::identify(record, |r| self.identify_record(r));
        self.stage_identified_record(id, record)
    }

    pub(super) fn identify_record(&self, record: &ObjectRecord) -> ObjectId {
        match self.identity_session {
            Some(session) => session.identify(record),
            None => self.engine.identify_kv_object(record),
        }
    }

    // Transaction-local staging only. Writers are insert after identify_record
    // and make_chunked_value immediately after build_content(self). A captured
    // session lets admission trust these identities; keep this set of callers closed.
    fn stage_identified_record(
        &mut self,
        object: ObjectId,
        record: ObjectRecord,
    ) -> StorageResult<ObjectId> {
        crate::engine::transaction_records::insert(&mut self.records, object, record)
            .map_err(|id| map_engine(&ModelError::ObjectCollision(id).into()))
    }
}

fn branch_split(children: &[ChildPointer]) -> StorageResult<Option<usize>> {
    if children.len() < 2 {
        return Err(StorageError::Serialization(
            "persistent KV branch underflow".to_owned(),
        ));
    }
    if page_fits(branch_record(children), children.len(), 2)? {
        return Ok(None);
    }
    best_split(children.len(), 2, |range| {
        branch_record(&children[range]).and_then(|record| page_retained(&record))
    })
    .map(Some)
}

fn page_retained(record: &ObjectRecord) -> StorageResult<u64> {
    record.retained_bytes().map_err(|error| model_error(&error))
}

fn page_fits(
    record: StorageResult<ObjectRecord>,
    slots: usize,
    minimum_slots: usize,
) -> StorageResult<bool> {
    if slots > NODE_MAX_ENTRIES {
        return Ok(false);
    }
    let retained = page_retained(&record?)?;
    Ok(retained <= NODE_MAX_RETAINED_BYTES || slots < minimum_slots.saturating_mul(2))
}

fn best_split(
    length: usize,
    minimum_slots: usize,
    mut retained: impl FnMut(std::ops::Range<usize>) -> StorageResult<u64>,
) -> StorageResult<usize> {
    let mut best = None::<(u64, usize)>;
    for split in minimum_slots..length {
        if split > NODE_MAX_ENTRIES || length.saturating_sub(split) > NODE_MAX_ENTRIES {
            continue;
        }
        let right_slots = length.saturating_sub(split);
        if right_slots < minimum_slots {
            continue;
        }
        let left = retained(0..split)?;
        let right = retained(split..length)?;
        let left_fits = left <= NODE_MAX_RETAINED_BYTES || split < minimum_slots.saturating_mul(2);
        let right_fits =
            right <= NODE_MAX_RETAINED_BYTES || right_slots < minimum_slots.saturating_mul(2);
        if !left_fits || !right_fits {
            continue;
        }
        let imbalance = left.abs_diff(right);
        if best.is_none_or(|candidate| (imbalance, split) < candidate) {
            best = Some((imbalance, split));
        }
    }
    best.map(|(_, split)| split)
        .ok_or_else(|| StorageError::Serialization("persistent KV page cannot split".to_owned()))
}

fn arithmetic_overflow() -> StorageError {
    StorageError::Internal("persistent KV tree arithmetic overflow".to_owned())
}

fn model_error(error: &crate::storage_model::ModelError) -> StorageError {
    StorageError::Serialization(error.to_string())
}
