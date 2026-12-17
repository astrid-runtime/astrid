//! Encode the exact ordered child pointers of a checkpoint branch.
use super::{
    ObjectClass, ObjectFormatVersion, ObjectId, ObjectKind, ObjectRecord, ObjectReference,
    checkpoint_branch::{Header, MAX_TREE_LEVEL, NODE_MAX_ENTRIES},
    checkpoint_descent::Loaded,
    checkpoint_header::{self, Kind},
    checkpoint_key_field,
    checkpoint_page::Node,
    checkpoint_range::Child,
    checkpoint_reference::{self, Relation},
    checkpoint_summary,
    checkpoint_totals::NodeTotals,
};
#[cfg(verus_keep_ghost)]
use super::{ReferenceKind, checkpoint_cache::pointer};
use vstd::prelude::*;

verus! {

pub(super) type Pointer = Child<ObjectId, NodeTotals>;

pub(super) enum Error { Count, MixedLevels, Overflow, References }

pub(super) open spec fn child_images(children: Seq<Pointer>) -> Seq<(Seq<u8>, ObjectId, u16, NodeTotals)> {
    children.map(|i: int, child: Pointer| pointer(child))
}

fn same_totals(a: &NodeTotals, b: &NodeTotals) -> (same: bool)
    ensures same == (*a == *b),
{
    a.entries == b.entries && a.logical_bytes == b.logical_bytes && a.quota_bytes == b.quota_bytes
}

/// Check that the staged decoder returned the exact ordered child pointers.
pub(super) fn admit_branch(children: &[Pointer], page: Loaded) -> (out: Option<Loaded>)
    ensures out matches Some(branch) ==> branch == page && branch.node is Branch
        && child_images(branch.node->Branch_0.children@) == child_images(children@),
{
    let Node::Branch(branch) = &page.node else { return None; };
    if branch.children.len() != children.len() {
        return None;
    }
    let mut index = 0usize;
    while index < children.len()
        invariant index <= children.len(), branch.children.len() == children.len(),
            forall|i: int| 0 <= i < index ==>
                pointer(#[trigger] branch.children@[i]) == pointer(children@[i]),
        decreases children.len() - index,
    {
        let expected = &children[index];
        if !branch.children[index].matches(
            &expected.object, &expected.lower_bound, expected.level, &expected.totals,
            ObjectId::same, same_totals,
        ) {
            return None;
        }
        index = index.saturating_add(1);
    }
    assert(child_images(branch.children@) =~= child_images(children@));
    Some(page)
}

/// Carry the same record through staging and match the admitted branch to its input.
pub(super) fn emit_branch<S, E, Encode, Admit>(
    state: S, children: &[Pointer], encode: Encode, admit: Admit, mismatch: impl FnOnce() -> E,
) -> (out: Result<(S, Loaded), E>)
    where Encode: FnOnce(&[Pointer]) -> Result<ObjectRecord, E>,
        Admit: FnOnce(S, &ObjectRecord) -> Result<(S, Loaded), E>,
    requires encode.requires((children,)), mismatch.requires(()),
        forall|record: &ObjectRecord| #[trigger] admit.requires((state, record)),
    ensures out matches Ok((next, page)) ==> page.node is Branch
        && child_images(page.node->Branch_0.children@) == child_images(children@)
        && exists|record: &ObjectRecord, admitted: Loaded|
            #[trigger] encode.ensures((children,), Ok(*record))
            && #[trigger] admit.ensures((state, record), Ok((next, admitted)))
            && page == admitted,
{
    let record = encode(children)?;
    let (next, page) = admit(state, &record)?;
    let admitted = admit_branch(children, page).ok_or_else(mismatch)?;
    Ok((next, admitted))
}

pub(super) open spec fn carries(page: Loaded, children: Seq<Pointer>) -> bool {
    page.node is Branch && child_images(page.node->Branch_0.children@) == child_images(children)
}

pub(super) open spec fn packed(pages: Seq<Loaded>, children: Seq<Pointer>, split: Option<usize>) -> bool {
    match split {
        None => pages.len() == 1 && carries(pages[0], children),
        Some(cut) => pages.len() == 2 && 2 <= cut && cut as int + 2 <= children.len()
            && carries(pages[0], children.take(cut as int))
            && carries(pages[1], children.skip(cut as int)),
    }
}

/// Emit one branch or two adjacent branches without changing the child sequence.
pub(super) fn pack<S, E, Encode, Admit, Mismatch>(
    state: S, children: &[Pointer], split: Option<usize>,
    encode: Encode, admit: Admit, mismatch: Mismatch,
) -> (out: Result<(S, Vec<Loaded>), E>)
    where Encode: Fn(&[Pointer]) -> Result<ObjectRecord, E> + Copy,
        Admit: Fn(S, &ObjectRecord) -> Result<(S, Loaded), E> + Copy,
        Mismatch: Fn() -> E + Copy,
    requires forall|rows: &[Pointer]| #[trigger] encode.requires((rows,)), mismatch.requires(()),
        forall|s: S, record: &ObjectRecord| #[trigger] admit.requires((s, record)),
    ensures out matches Ok((_, pages)) ==> packed(pages@, children@, split),
{
    let mut pages = Vec::new();
    if let Some(cut) = split {
        if cut < 2 || children.len().saturating_sub(cut) < 2 {
            return Err(mismatch());
        }
        let left = vstd::slice::slice_subrange(children, 0, cut);
        let right = vstd::slice::slice_subrange(children, cut, children.len());
        let (state, first) = emit_branch(state, left, encode, admit, mismatch)?;
        let (state, second) = emit_branch(state, right, encode, admit, mismatch)?;
        pages.push(first);
        pages.push(second);
        assert(left@ =~= children@.take(cut as int));
        assert(right@ =~= children@.skip(cut as int));
        Ok((state, pages))
    } else {
        let (state, page) = emit_branch(state, children, encode, admit, mismatch)?;
        pages.push(page);
        Ok((state, pages))
    }
}

/// Repack only the last branch with the one remaining child of this level.
pub(super) fn append_orphan<S, E, Choose, Encode, Admit, Failure>(
    state: S, mut level: Vec<Loaded>, orphan: Pointer, select_split: Choose,
    encode: Encode, admit: Admit, failure: Failure,
) -> (out: Result<(S, Vec<Loaded>), E>)
    where Choose: FnOnce(&[Pointer]) -> Result<Option<usize>, E>,
        Encode: Fn(&[Pointer]) -> Result<ObjectRecord, E> + Copy,
        Admit: Fn(S, &ObjectRecord) -> Result<(S, Loaded), E> + Copy,
        Failure: Fn(OrphanError) -> E + Copy,
    requires forall|rows: &[Pointer]| #[trigger] select_split.requires((rows,)),
        forall|rows: &[Pointer]| #[trigger] encode.requires((rows,)),
        forall|s: S, record: &ObjectRecord| #[trigger] admit.requires((s, record)),
        forall|reason: OrphanError| #[trigger] failure.requires((reason,)),
    ensures out matches Ok((_, next)) ==> {
        let i = level@.len() as int - 1;
        &&& level@.len() > 0 && level@[i].node is Branch
        &&& next@.take(i) == level@.take(i)
        &&& exists|split: Option<usize>|
            #[trigger] packed(next@.skip(i), level@[i].node->Branch_0.children@.push(orphan), split)
    },
{
    let ghost original = level@;
    let previous = level.pop().ok_or_else(|| failure(OrphanError::MissingBranch))?;
    let Node::Branch(branch) = previous.node else { return Err(failure(OrphanError::WrongKind)); };
    let mut children = branch.children;
    children.push(orphan);
    let cut = select_split(&children)?;
    let (state, mut pages) = pack(state, &children, cut, encode, admit,
        || failure(OrphanError::Mismatch))?;
    let ghost added = pages@;
    level.append(&mut pages);
    proof {
        let i = original.len() as int - 1;
        assert(level@.take(i) =~= original.take(i));
        assert(level@.skip(i) =~= added);
        assert(packed(level@.skip(i), original[i].node->Branch_0.children@.push(orphan), cut));
    }
    Ok((state, level))
}

pub(super) enum OrphanError { MissingBranch, WrongKind, Mismatch }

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
