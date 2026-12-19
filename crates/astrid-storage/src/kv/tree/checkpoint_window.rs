//! Compare and join checkpoint leaf windows using their exact key and slot contents.
use super::{
    checkpoint_descent::Loaded, checkpoint_entries::Row, checkpoint_page::Node,
    checkpoint_value::ValueSlot, encoding,
};
use vstd::prelude::*;

verus! {

pub(super) open spec fn image(row: Row) -> (Seq<u8>, Result<Seq<u8>, (super::ObjectId, u64)>) {
    (row.key@, row.value.slot_view())
}

pub(super) open spec fn images(rows: Seq<Row>) -> Seq<(Seq<u8>, Result<Seq<u8>, (super::ObjectId, u64)>)> {
    rows.map(|i: int, row: Row| image(row))
}

fn copy_row(row: &Row) -> (copy: Row)
    ensures image(copy) == image(*row),
{
    let value = match &row.value {
        ValueSlot::Inline(data) => ValueSlot::Inline(data.clone()),
        ValueSlot::Spilled { object, length } => ValueSlot::Spilled { object: *object, length: *length },
    };
    Row { key: row.key.clone(), value }
}

fn extend(target: &mut Vec<Row>, rows: &[Row])
    ensures images(final(target)@) == images(old(target)@) + images(rows@),
{
    let ghost prior = images(target@);
    let mut index = 0;
    while index < rows.len()
        invariant index <= rows.len(),
            prior == images(old(target)@),
            images(target@) == prior + images(rows@).take(index as int),
        decreases rows.len() - index,
    {
        let copy = copy_row(&rows[index]);
        let ghost before = target@;
        target.push(copy);
        proof {
            assert(images(target@) =~= images(before).push(image(copy)));
            assert(images(rows@).take(index as int + 1) =~=
                images(rows@).take(index as int).push(image(rows@[index as int])));
        }
        index = index.saturating_add(1);
    }
}

/// Copy both adjacent windows in their original order for coalescing.
pub(super) fn join(left: &[Row], right: &[Row]) -> (out: Vec<Row>)
    ensures images(out@) == images(left@) + images(right@),
{
    let mut out = Vec::with_capacity(left.len().saturating_add(right.len()));
    extend(&mut out, left);
    extend(&mut out, right);
    out
}

fn same_slot(left: &ValueSlot, right: &ValueSlot) -> (same: bool)
    ensures same == (left.slot_view() == right.slot_view()),
{
    match (left, right) {
        (ValueSlot::Inline(a), ValueSlot::Inline(b)) =>
            matches!(encoding::bytewise_cmp(a, b), std::cmp::Ordering::Equal),
        (ValueSlot::Spilled { object: a, length: al }, ValueSlot::Spilled { object: b, length: bl }) =>
            a.same(b) && *al == *bl,
        _ => false,
    }
}

/// Reuse an existing leaf exactly when each selected key and slot agrees.
pub(super) fn same_rows(left: &[Row], right: &[Row]) -> (same: bool)
    ensures same == (images(left@) == images(right@)),
{
    if left.len() != right.len() {
        assert(images(left@).len() == left.len());
        assert(images(right@).len() == right.len());
        return false;
    }
    let mut index = 0;
    while index < left.len()
        invariant index <= left.len(), left.len() == right.len(),
            forall|i: int| 0 <= i < index ==> image(#[trigger] left@[i]) == image(right@[i]),
        decreases left.len() - index,
    {
        let a = &left[index];
        let b = &right[index];
        if !matches!(encoding::bytewise_cmp(&a.key, &b.key), std::cmp::Ordering::Equal)
            || !same_slot(&a.value, &b.value)
        {
            assert(images(left@)[index as int] != images(right@)[index as int]);
            return false;
        }
        index = index.saturating_add(1);
    }
    assert(images(left@) =~= images(right@));
    true
}


/// Check the admitted handle before handing it back to page construction.
pub(super) fn admit_leaf(rows: &[Row], page: Loaded) -> (out: Option<Loaded>)
    ensures out matches Some(leaf) ==> leaf == page && leaf.node is Leaf
        && images(leaf.node->Leaf_0.entries@) == images(rows@),
        match page.node {
        Node::Leaf(leaf) => out.is_some() == (images(leaf.entries@) == images(rows@)),
        Node::Branch(_) => out.is_none(),
    },
{
    let Node::Leaf(leaf) = &page.node else { return None; };
    if same_rows(&leaf.entries, rows) { Some(page) } else { None }
}

/// Carry the same state through encoding, staging and admission.
pub(super) fn emit_leaf<S, E, Encode, Admit>(
    state: S, rows: &[Row], encode: Encode, admit: Admit, mismatch: impl FnOnce() -> E,
) -> (out: Result<(S, Loaded), E>)
    where Encode: FnOnce(&[Row]) -> Result<super::ObjectRecord, E>,
        Admit: FnOnce(S, &super::ObjectRecord) -> Result<(S, Loaded), E>,
    requires encode.requires((rows,)), mismatch.requires(()),
        forall|record: &super::ObjectRecord| #[trigger] admit.requires((state, record)),
    ensures out matches Ok((next, page)) ==> page.node is Leaf
        && images(page.node->Leaf_0.entries@) == images(rows@)
        && exists|record: &super::ObjectRecord, admitted: Loaded|
            #[trigger] encode.ensures((rows,), Ok(*record))
            && #[trigger] admit.ensures((state, record), Ok((next, admitted)))
            && page == admitted,
{
    let record = encode(rows)?;
    let (next, page) = admit(state, &record)?;
    let admitted = admit_leaf(rows, page).ok_or_else(mismatch)?;
    Ok((next, admitted))
}

}
