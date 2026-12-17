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
        Failure: Fn(BuildError) -> E + Copy,
    requires forall|rows: &[Pointer]| #[trigger] select_split.requires((rows,)),
        forall|rows: &[Pointer]| #[trigger] encode.requires((rows,)),
        forall|s: S, record: &ObjectRecord| #[trigger] admit.requires((s, record)),
        forall|reason: BuildError| #[trigger] failure.requires((reason,)),
    ensures out matches Ok((_, next)) ==> {
        let i = level@.len() as int - 1;
        &&& level@.len() > 0 && level@[i].node is Branch
        &&& next@.len() >= i
        &&& next@.take(i) == level@.take(i)
        &&& exists|split: Option<usize>|
            #[trigger] packed(next@.skip(i), level@[i].node->Branch_0.children@.push(orphan), split)
    },
{
    let ghost original = level@;
    let previous = level.pop().ok_or_else(|| failure(BuildError::MissingBranch))?;
    let Node::Branch(branch) = previous.node else { return Err(failure(BuildError::WrongKind)); };
    let mut children = branch.children;
    children.push(orphan);
    let cut = select_split(&children)?;
    let (state, mut pages) = pack(state, &children, cut, encode, admit,
        || failure(BuildError::Mismatch))?;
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

pub(super) enum BuildError { MissingBranch, WrongKind, Mismatch, MissingRoot }

pub(super) fn page_pointer(page: &Loaded) -> (out: Pointer)
    ensures pointer(out) == page_pointer_image(*page),
{
    let key = page.node.minimum_key();
    let mut lower_bound = Vec::with_capacity(key.len());
    lower_bound.extend_from_slice(key);
    Pointer {
        lower_bound,
        object: page.object,
        level: page.node.level(),
        totals: page.node.totals(),
    }
}

pub(super) open spec fn page_pointer_image(page: Loaded) -> (Seq<u8>, ObjectId, u16, NodeTotals) {
    (page.node.lower(), page.object, page.node.height(), page.node.summary())
}

pub(super) open spec fn page_children(page: Loaded) -> Seq<(Seq<u8>, ObjectId, u16, NodeTotals)> {
    match page.node {
        Node::Branch(branch) => child_images(branch.children@),
        Node::Leaf(_) => Seq::empty(),
    }
}

pub(super) open spec fn level_children(pages: Seq<Loaded>, count: nat)
    -> Seq<(Seq<u8>, ObjectId, u16, NodeTotals)>
    decreases count,
{
    if count == 0 { Seq::empty() } else {
        level_children(pages, (count - 1) as nat) + page_children(pages[count - 1])
    }
}

pub(super) open spec fn branch_level(pages: Seq<Loaded>) -> bool {
    forall|i: int| 0 <= i < pages.len() ==> page_children(#[trigger] pages[i]).len() >= 2
}

proof fn level_size(pages: Seq<Loaded>, count: nat)
    requires branch_level(pages), count <= pages.len(),
    ensures level_children(pages, count).len() >= 2 * count,
    decreases count,
{
    if count > 0 {
        level_size(pages, (count - 1) as nat);
        assert(page_children(pages[count - 1]).len() >= 2);
    }
}

proof fn extend_level(pages: Seq<Loaded>, page: Loaded)
    requires branch_level(pages), page_children(page).len() >= 2,
    ensures branch_level(pages.push(page)),
{
    assert forall|i: int| 0 <= i < pages.len() + 1 implies
        page_children(#[trigger] pages.push(page)[i]).len() >= 2 by {
        if i < pages.len() { assert(pages.push(page)[i] == pages[i]); }
    }
}

proof fn same_prefix(a: Seq<Loaded>, b: Seq<Loaded>, count: nat)
    requires count <= a.len(), count <= b.len(), a.take(count as int) == b.take(count as int),
    ensures level_children(a, count) == level_children(b, count),
    decreases count,
{
    if count > 0 {
        assert(a.take(count as int)[count - 1] == a[count - 1]);
        assert(b.take(count as int)[count - 1] == b[count - 1]);
        assert(a[count - 1] == b[count - 1]);
        assert(a.take(count as int - 1) =~= b.take(count as int - 1));
        same_prefix(a, b, (count - 1) as nat);
    }
}

proof fn append_page(before: Seq<Loaded>, page: Loaded)
    ensures level_children(before.push(page), before.len() + 1)
        == level_children(before, before.len()) + page_children(page),
{
    assert(before.push(page).take(before.len() as int) =~= before.take(before.len() as int));
    same_prefix(before.push(page), before, before.len());
}

proof fn repacked_level(before: Seq<Loaded>, after: Seq<Loaded>, orphan: Pointer, cut: Option<usize>)
    requires before.len() > 0, branch_level(before),
        before.len() - 1 <= after.len(),
        before.last().node is Branch,
        after.take(before.len() as int - 1) == before.take(before.len() as int - 1),
        packed(after.skip(before.len() as int - 1), before.last().node->Branch_0.children@.push(orphan), cut),
    ensures level_children(after, after.len()) == level_children(before, before.len()).push(pointer(orphan)),
        branch_level(after),
{
    let n = before.len() as int - 1;
    let children = before.last().node->Branch_0.children@.push(orphan);
    let tail = after.skip(n);
    same_prefix(after, before, n as nat);
    assert(child_images(children) =~= page_children(before.last()).push(pointer(orphan)));
    reveal_with_fuel(level_children, 3);
    if let Some(split) = cut {
        assert(tail.len() == 2 && after.len() == n + 2);
        assert(tail[0] == after[n] && tail[1] == after[n+1]);
        assert(after[n] == tail[0] && after[n+1] == tail[1]);
        assert(child_images(children.take(split as int)) + child_images(children.skip(split as int))
            =~= child_images(children));
        assert(level_children(after, after.len()) =~= level_children(before, before.len()).push(pointer(orphan)));
    } else {
        assert(tail.len() == 1 && after.len() == n + 1);
        assert(tail[0] == after[n]);
        assert(after[n] == tail[0]);
        assert(level_children(after, after.len()) =~= level_children(before, before.len()).push(pointer(orphan)));
    }
    assert forall|i: int| 0 <= i < after.len() implies
        page_children(#[trigger] after[i]).len() >= 2 by {
        if i < n {
            assert(after.take(n)[i] == after[i]);
            assert(before.take(n)[i] == before[i]);
        } else {
            assert(after[i] == tail[i - n]);
            assert(page_children(before.last()).len() >= 2);
            if let Some(split) = cut {
                if i == n {
                    assert(page_children(tail[0]) == child_images(children.take(split as int)));
                } else {
                    assert(page_children(tail[1]) == child_images(children.skip(split as int)));
                }
            }
        }
    }
}

/// Construct the parent level in order, including a final group of one.
pub(super) fn build_level<S, E, Fit, Choose, Encode, Admit, Failure>(
    mut state: S, pages: &[Loaded], fits: Fit, select_split: Choose,
    encode: Encode, admit: Admit, failure: Failure,
) -> (out: Result<(S, Vec<Loaded>), E>)
    where Fit: Fn(&[Pointer]) -> Result<bool, E>,
        Choose: FnOnce(&[Pointer]) -> Result<Option<usize>, E>,
        Encode: Fn(&[Pointer]) -> Result<ObjectRecord, E> + Copy,
        Admit: Fn(S, &ObjectRecord) -> Result<(S, Loaded), E> + Copy,
        Failure: Fn(BuildError) -> E + Copy,
    requires forall|rows: &[Pointer]| #[trigger] fits.requires((rows,)),
        forall|rows: &[Pointer]| #[trigger] select_split.requires((rows,)),
        forall|rows: &[Pointer]| #[trigger] encode.requires((rows,)),
        forall|s: S, record: &ObjectRecord| #[trigger] admit.requires((s, record)),
        forall|reason: BuildError| #[trigger] failure.requires((reason,)),
    ensures out matches Ok((_, next)) ==> branch_level(next@)
        && level_children(next@, next@.len()) == pages@.map(|i: int, p: Loaded| page_pointer_image(p))
        && next@.len() * 2 <= pages@.len()
        && ((next@.len() == 0) == (pages@.len() == 0)),
{
    let ghost input = pages@.map(|i: int, p: Loaded| page_pointer_image(p));
    let mut next = Vec::<Loaded>::new();
    let mut children = Vec::<Pointer>::new();
    let mut index = 0usize;
    while index < pages.len()
        invariant
            index <= pages.len(), input == pages@.map(|i: int, p: Loaded| page_pointer_image(p)),
            branch_level(next@),
            level_children(next@, next@.len()) + child_images(children@) == input.take(index as int),
            forall|rows: &[Pointer]| #[trigger] fits.requires((rows,)),
            forall|rows: &[Pointer]| #[trigger] encode.requires((rows,)),
            forall|s: S, record: &ObjectRecord| #[trigger] admit.requires((s, record)),
            forall|reason: BuildError| #[trigger] failure.requires((reason,)),
        decreases pages.len() - index,
    {
        let child = page_pointer(&pages[index]);
        let ghost before = children@;
        children.push(child);
        assert(child_images(children@) =~= child_images(before).push(input[index as int]));
        if children.len() >= 3 && !fits(&children)? {
            let child = children.pop().expect("candidate branch has at least three children");
            assert(children@ =~= before);
            let (new_state, page) = emit_branch(state, &children, encode, admit,
                || failure(BuildError::Mismatch))?;
            state = new_state;
            proof {
                assert(children@.len() >= 2);
                append_page(next@, page);
                extend_level(next@, page);
            }
            next.push(page);
            children.clear();
            children.push(child);
            assert(child_images(children@) =~= seq![input[index as int]]);
        }
        assert(input.take(index as int + 1) =~= input.take(index as int).push(input[index as int]));
        assert(level_children(next@, next@.len()) + child_images(children@) =~= input.take(index as int + 1));
        index = index.saturating_add(1);
    }
    assert(input.take(input.len() as int) =~= input);
    if children.len() == 1 {
        let child = children.pop().expect("one unpaired child remains");
        let ghost before = next@;
        let (state, next) = append_orphan(state, next, child, select_split, encode, admit, failure)?;
        proof {
            let n = before.len() as int - 1;
            let cut = choose|cut: Option<usize>|
                #[trigger] packed(next@.skip(n), before[n].node->Branch_0.children@.push(child), cut);
            repacked_level(before, next@, child, cut);
            level_size(next@, next@.len());
        }
        Ok((state, next))
    } else if !children.is_empty() {
        let (state, page) = emit_branch(state, &children, encode, admit, || failure(BuildError::Mismatch))?;
        proof {
            assert(children@.len() >= 2);
            append_page(next@, page);
            extend_level(next@, page);
        }
        next.push(page);
        proof { level_size(next@, next@.len()); }
        Ok((state, next))
    } else {
        proof { level_size(next@, next@.len()); }
        Ok((state, next))
    }
}

pub(super) open spec fn rooted(levels: Seq<Seq<Loaded>>, base: Seq<Loaded>, root: Loaded) -> bool {
    &&& levels.len() > 0 && levels.first() == base && levels.last() == seq![root]
    &&& forall|i: int| 0 <= i < levels.len() - 1 ==> {
        let lower = #[trigger] levels[i];
        let upper = levels[i+1];
        &&& lower.len() > upper.len() > 0
        &&& branch_level(upper)
        &&& level_children(upper, upper.len()) == lower.map(|j: int, page: Loaded| page_pointer_image(page))
    }
}

/// Build the root by composing the ordered child relation at each level.
pub(super) fn build_root<S, E, Fit, Choose, Encode, Admit, Failure>(
    mut state: S, mut pages: Vec<Loaded>, fits: Fit, select_split: Choose,
    encode: Encode, admit: Admit, failure: Failure,
) -> (out: Result<(S, Option<ObjectId>), E>)
    where Fit: Fn(&[Pointer]) -> Result<bool, E> + Copy,
        Choose: Fn(&[Pointer]) -> Result<Option<usize>, E> + Copy,
        Encode: Fn(&[Pointer]) -> Result<ObjectRecord, E> + Copy,
        Admit: Fn(S, &ObjectRecord) -> Result<(S, Loaded), E> + Copy,
        Failure: Fn(BuildError) -> E + Copy,
    requires forall|rows: &[Pointer]| #[trigger] fits.requires((rows,)),
        forall|rows: &[Pointer]| #[trigger] select_split.requires((rows,)),
        forall|rows: &[Pointer]| #[trigger] encode.requires((rows,)),
        forall|s: S, record: &ObjectRecord| #[trigger] admit.requires((s, record)),
        forall|reason: BuildError| #[trigger] failure.requires((reason,)),
    ensures out matches Ok((_, root)) ==> (root.is_none() == (pages@.len() == 0))
        && (root matches Some(id) ==> exists|levels: Seq<Seq<Loaded>>, final_page: Loaded|
            #[trigger] rooted(levels, pages@, final_page) && final_page.object == id),
{
    if pages.is_empty() {
        return Ok((state, None));
    }
    let ghost base = pages@;
    let ghost mut history = seq![base];
    while pages.len() > 1
        invariant
            pages@.len() > 0, history.len() > 0, history.first() == base, history.last() == pages@,
            forall|i: int| 0 <= i < history.len() - 1 ==> {
                let lower = #[trigger] history[i];
                let upper = history[i+1];
                &&& lower.len() > upper.len() > 0
                &&& branch_level(upper)
                &&& level_children(upper, upper.len()) == lower.map(|j: int, page: Loaded| page_pointer_image(page))
            },
            forall|rows: &[Pointer]| #[trigger] fits.requires((rows,)),
            forall|rows: &[Pointer]| #[trigger] select_split.requires((rows,)),
            forall|rows: &[Pointer]| #[trigger] encode.requires((rows,)),
            forall|s: S, record: &ObjectRecord| #[trigger] admit.requires((s, record)),
            forall|reason: BuildError| #[trigger] failure.requires((reason,)),
        decreases pages.len(),
    {
        let ghost earlier = history;
        let (next_state, next) = build_level(state, &pages, fits, select_split, encode, admit, failure)?;
        assert(0 < next@.len() < pages@.len());
        proof { history = history.push(next@); }
        state = next_state;
        pages = next;
    }
    let ghost top = pages@;
    let root = pages.pop().ok_or_else(|| failure(BuildError::MissingRoot))?;
    assert(top =~= seq![root]);
    assert(rooted(history, base, root));
    Ok((state, Some(root.object)))
}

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
