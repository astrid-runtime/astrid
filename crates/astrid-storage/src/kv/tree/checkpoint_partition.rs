//! Stream resolved rows into the original checkpoint leaf windows.
use super::{
    ObjectId, checkpoint_entries::Row, checkpoint_range::Child, checkpoint_totals::NodeTotals,
    encoding,
};
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::std_specs::iter::IteratorSpec;

verus! {

pub(super) type Boundary = Child<ObjectId, NodeTotals>;

pub(super) open spec fn below_upper(row: Row, upper: Option<&[u8]>) -> bool {
    match upper {
        None => true,
        Some(bound) => encoding::below(row.key@, bound@),
    }
}

struct Partition {
    remaining: std::vec::IntoIter<Row>,
    pending: Option<Row>,
}

impl Partition {
    #[verifier::prophetic]
    spec fn rows(&self) -> Seq<Row> {
        match self.pending {
            None => IteratorSpec::remaining(&self.remaining),
            Some(row) => seq![row] + IteratorSpec::remaining(&self.remaining),
        }
    }

    fn new(rows: Vec<Row>) -> (out: Self)
        ensures out.rows() == rows@,
    {
        Self { remaining: rows.into_iter(), pending: None }
    }

    fn take_before(&mut self, upper: Option<&[u8]>) -> (out: Vec<Row>)
        ensures
            out@ + final(self).rows() == old(self).rows(),
            forall|i: int| 0 <= i < out.len() ==> #[trigger] below_upper(out@[i], upper),
            final(self).rows().len() > 0 ==> !below_upper(final(self).rows()[0], upper),
    {
        let ghost initial = self.rows();
        let mut rows = Vec::new();
        loop
            invariant initial == old(self).rows(),
                rows@ + self.rows() == initial,
                forall|i: int| 0 <= i < rows.len() ==> #[trigger] below_upper(rows@[i], upper),
            decreases usize::MAX - rows.len(),
        {
            let ghost before = self.rows();
            let next = match self.pending.take() {
                Some(row) => Some(row),
                None => self.remaining.next(),
            };
            let Some(row) = next else {
                assert(self.rows().len() == 0);
                assert(self.rows() =~= before);
                return rows;
            };
            assert(before =~= seq![row] + self.rows());
            let accepted = match upper {
                Some(bound) => matches!(encoding::bytewise_cmp(&row.key, bound), std::cmp::Ordering::Less),
                None => true,
            };
            if !accepted {
                self.pending = Some(row);
                assert(self.rows() =~= before);
                return rows;
            }
            rows.push(row);
            assert(rows@ + self.rows() =~= initial);
        }
    }
}

/// The right fence is the next old leaf's lower bound. The final leaf
/// takes all remaining rows.
fn upper_at(leaves: &[Boundary], index: usize) -> (out: Option<&[u8]>)
    requires index < leaves.len(),
    ensures if index as int + 1 < leaves.len() {
        out matches Some(bound) && bound@ == leaves@[index as int + 1].lower_bound@
    } else { out.is_none() },
{
    let next = index.saturating_add(1);
    if next < leaves.len() { Some(leaves[next].lower_bound.as_slice()) } else { None }
}


pub(super) open spec fn joined(windows: Seq<Vec<Row>>) -> Seq<Row>
    decreases windows.len(),
{
    if windows.len() == 0 {
        Seq::empty()
    } else {
        joined(windows.drop_last()) + windows.last()@
    }
}

pub(super) proof fn append_window(windows: Seq<Vec<Row>>, window: Vec<Row>)
    ensures joined(windows.push(window)) == joined(windows) + window@,
{
    reveal_with_fuel(joined, 2);
    assert(windows.push(window).drop_last() =~= windows);
}

/// Assign every input row to an original leaf window, in order.
pub(super) fn partition(rows: Vec<Row>, leaves: &[Boundary]) -> (out: Vec<Vec<Row>>)
    requires leaves.len() > 0,
    ensures
        out.len() == leaves.len(),
        joined(out@) == rows@,
        forall|i: int, j: int| 0 <= i < out.len() - 1 && 0 <= j < out@[i].len()
            ==> encoding::below((#[trigger] out@[i]@[j]).key@, leaves@[i + 1].lower_bound@),
{
    let ghost original = rows@;
    let mut remaining = Partition::new(rows);
    let mut windows = Vec::with_capacity(leaves.len());
    while windows.len() < leaves.len()
        invariant original == rows@, leaves.len() > 0, windows.len() <= leaves.len(),
            joined(windows@) + remaining.rows() == original,
            windows.len() == leaves.len() ==> remaining.rows().len() == 0,
            forall|i: int, j: int| 0 <= i < windows.len() && i + 1 < leaves.len()
                && 0 <= j < windows@[i].len()
                ==> encoding::below((#[trigger] windows@[i]@[j]).key@, leaves@[i + 1].lower_bound@),
        decreases leaves.len() - windows.len(),
    {
        let index = windows.len();
        let upper = upper_at(leaves, index);
        let window = remaining.take_before(upper);
        let ghost before = windows@;
        if upper.is_none() {
            assert(remaining.rows().len() == 0);
        }
        windows.push(window);
        proof {
            append_window(before, window);
            assert(joined(windows@) + remaining.rows() =~= original);
            assert forall|i: int, j: int| 0 <= i < windows.len() && i + 1 < leaves.len()
                && 0 <= j < windows@[i].len()
                implies encoding::below((#[trigger] windows@[i]@[j]).key@,
                    leaves@[i + 1].lower_bound@) by {
                if i == index {
                    assert(below_upper(window@[j], upper));
                } else {
                    assert(windows@[i] == before[i]);
                }
            }
        };
    }
    assert(joined(windows@) =~= rows@);
    windows
}

}
