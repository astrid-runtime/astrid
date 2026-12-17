//! Compare and join checkpoint leaf windows using their exact key and slot contents.
use super::{checkpoint_entries::Row, checkpoint_value::ValueSlot, encoding};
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

}
