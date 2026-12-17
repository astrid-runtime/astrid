//! Encode the exact ordered child pointers of a checkpoint branch.
#[cfg(verus_keep_ghost)]
use super::ReferenceKind;
use super::{
    ObjectClass, ObjectFormatVersion, ObjectId, ObjectKind, ObjectRecord, ObjectReference,
    checkpoint_branch::{Header, MAX_TREE_LEVEL, NODE_MAX_ENTRIES},
    checkpoint_header::{self, Kind},
    checkpoint_key_field,
    checkpoint_range::Child,
    checkpoint_reference::{self, Relation},
    checkpoint_summary,
    checkpoint_totals::NodeTotals,
};
use vstd::prelude::*;

verus! {

pub(super) type Pointer = Child<ObjectId, NodeTotals>;

pub(super) enum Error { Count, MixedLevels, Overflow, References }

pub(super) open spec fn child_wire(child: Pointer) -> Seq<u8> {
    crate::storage_words::word32(child.lower_bound.len() as u32)
        + child.lower_bound@ + child.totals.wire()
}

pub(super) open spec fn prefix(children: Seq<Pointer>, count: nat) -> Seq<u8>
    decreases count,
{
    if count == 0 { Seq::empty() }
    else { prefix(children, (count - 1) as nat) + child_wire(children[count - 1]) }
}

pub(super) open spec fn encoded(
    record: ObjectRecord, version: ObjectFormatVersion, children: Seq<Pointer>, header: Header,
) -> bool {
    let fields = record.contents();
    &&& fields.0 == ObjectKind::KvBranch && fields.1 == version.number()
    &&& fields.4 == 0 && fields.5 == ObjectClass::Metadata
    &&& 2 <= children.len() <= NODE_MAX_ENTRIES
    &&& header.count == children.len() && 0 < header.level <= MAX_TREE_LEVEL
    &&& (header.totals.entries as nat, header.totals.logical_bytes as nat,
        header.totals.quota_bytes as nat) == checkpoint_summary::counts(children, children.len())
    &&& fields.2 == checkpoint_header::wire(Kind::Branch, header) + prefix(children, children.len())
    &&& fields.3.len() == children.len()
    &&& forall|i: int| 0 <= i < children.len() ==> {
        &&& (#[trigger] children[i]).level as int + 1 == header.level
        &&& children[i].lower_bound@.len() <= u32::MAX
        &&& fields.3[i].fields() == (
            checkpoint_reference::wire(Relation::Child, i as usize),
            children[i].object, ReferenceKind::Owns,
        )
    }
}

pub(super) fn encode(children: &[Pointer], version: ObjectFormatVersion)
    -> (out: Result<ObjectRecord, Error>)
    ensures out matches Ok(record) ==> exists|header: Header|
        #[trigger] encoded(record, version, children@, header),
{
    if children.len() < 2 || children.len() > NODE_MAX_ENTRIES {
        return Err(Error::Count);
    }
    let child_level = children[0].level;
    let mut checked = 0usize;
    while checked < children.len()
        invariant
            checked <= children.len(), 2 <= children.len() <= NODE_MAX_ENTRIES,
            forall|i: int| 0 <= i < checked ==> (#[trigger] children@[i]).level == child_level,
        decreases children.len() - checked,
    {
        if children[checked].level != child_level {
            return Err(Error::MixedLevels);
        }
        checked = checked.saturating_add(1);
    }
    let Some(level) = child_level.checked_add(1) else { return Err(Error::Overflow); };
    if level > MAX_TREE_LEVEL {
        return Err(Error::Overflow);
    }
    let Some(totals) = checkpoint_summary::sum(children) else { return Err(Error::Overflow); };
    let header = Header { level, count: children.len(), totals };
    let mut canonical = Vec::new();
    if !checkpoint_header::append(&mut canonical, Kind::Branch, header) {
        return Err(Error::Overflow);
    }
    let mut references = Vec::<ObjectReference>::with_capacity(children.len());
    let mut index = 0usize;
    while index < children.len()
        invariant
            index <= children.len(), references.len() == index,
            2 <= children.len() <= NODE_MAX_ENTRIES,
            header.count == children.len(), 0 < header.level <= MAX_TREE_LEVEL,
            (header.totals.entries as nat, header.totals.logical_bytes as nat,
                header.totals.quota_bytes as nat) == checkpoint_summary::counts(children@, children.len() as nat),
            forall|i: int| 0 <= i < children.len() ==> (#[trigger] children@[i]).level as int + 1 == header.level,
            canonical@ == checkpoint_header::wire(Kind::Branch, header) + prefix(children@, index as nat),
            forall|i: int| 0 <= i < index ==>
                (#[trigger] children@[i]).lower_bound@.len() <= u32::MAX &&
                references@[i].fields() == (
                    checkpoint_reference::wire(Relation::Child, i as usize),
                    children@[i].object, ReferenceKind::Owns,
                ),
        decreases children.len() - index,
    {
        let child = &children[index];
        if !checkpoint_key_field::append(&mut canonical, &child.lower_bound) {
            return Err(Error::Overflow);
        }
        child.totals.append(&mut canonical);
        let Some(label) = checkpoint_reference::label(Relation::Child, index) else {
            return Err(Error::Overflow);
        };
        references.push(ObjectReference::owns(label, child.object));
        proof {
            reveal_with_fuel(prefix, 2);
            assert(canonical@ =~= checkpoint_header::wire(Kind::Branch, header)
                + prefix(children@, (index + 1) as nat));
        }
        index = index.saturating_add(1);
    }
    match ObjectRecord::from_fields(
        ObjectKind::KvBranch, version, canonical, references, 0, ObjectClass::Metadata,
    ) {
        Some(record) => {
            assert(encoded(record, version, children@, header));
            Ok(record)
        },
        None => Err(Error::References),
    }
}

}
