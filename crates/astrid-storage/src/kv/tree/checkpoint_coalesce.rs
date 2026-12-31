//! Coalesce adjacent leaf pages while retaining the complete ordered row sequence.
use super::{
    ObjectId, checkpoint_branch::NODE_MAX_ENTRIES, checkpoint_descent::Loaded,
    checkpoint_entries::Row, checkpoint_page::Node, checkpoint_window,
};
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::std_specs::iter::IteratorSpec;

verus! {

pub(super) enum Error<E> { Source(E), Branch(ObjectId) }

pub(super) open spec fn leaf_images(page: Loaded)
    -> Seq<(Seq<u8>, Result<Seq<u8>, (ObjectId, u64)>)>
{
    match page.node {
        Node::Leaf(leaf) => checkpoint_window::images(leaf.entries@),
        Node::Branch(_) => Seq::empty(),
    }
}

pub(super) open spec fn row_images(pages: Seq<Loaded>)
    -> Seq<(Seq<u8>, Result<Seq<u8>, (ObjectId, u64)>)>
    decreases pages.len(),
{
    if pages.len() == 0 {
        Seq::empty()
    } else {
        row_images(pages.drop_last()) + leaf_images(pages.last())
    }
}

proof fn appended(pages: Seq<Loaded>, page: Loaded)
    ensures row_images(pages.push(page)) == row_images(pages) + leaf_images(page),
{
    reveal_with_fuel(row_images, 2);
    assert(pages.push(page).drop_last() =~= pages);
}

/// Preserve the ordered image of the input on every successful pass.
/// The emitter must return a leaf representing the exact rows it receives.
pub(super) fn coalesce<S, E, Fit, Emit>(
    initial: S, leaves: Vec<Loaded>, fits: Fit, emit: Emit,
) -> (out: Result<(S, Vec<Loaded>), Error<E>>)
    where Fit: Fn(&[Row]) -> Result<bool, E>,
        Emit: Fn(S, &[Row]) -> Result<(S, Loaded), E>,
    requires forall|rows: &[Row]| #[trigger] fits.requires((rows,)),
        forall|state: S, rows: &[Row]| #[trigger] emit.requires((state, rows)),
        forall|state: S, rows: &[Row], next: S, page: Loaded|
            #[trigger] emit.ensures((state, rows), Ok((next, page))) ==>
                page.node is Leaf && leaf_images(page) == checkpoint_window::images(rows@),
    ensures out matches Ok((_, pages)) ==> row_images(pages@) == row_images(leaves@),
{
    let mut state = initial;
    let mut packed: Vec<Loaded> = Vec::new();
    let ghost original = leaves@;
    let mut iter = leaves.into_iter();
    let ghost mut consumed = 0nat;
    loop
        invariant original == leaves@, consumed <= original.len(),
            IteratorSpec::remaining(&iter) == original.skip(consumed as int),
            row_images(packed@) == row_images(original.take(consumed as int)),
            forall|rows: &[Row]| #[trigger] fits.requires((rows,)),
            forall|s: S, rows: &[Row]| #[trigger] emit.requires((s, rows)),
            forall|s: S, rows: &[Row], next: S, page: Loaded|
                #[trigger] emit.ensures((s, rows), Ok((next, page))) ==>
                    page.node is Leaf && leaf_images(page) == checkpoint_window::images(rows@),
        decreases original.len() - consumed,
    {
        let Some(leaf) = iter.next() else {
            assert(consumed == original.len());
            assert(original.take(consumed as int) =~= leaves@);
            assert(row_images(packed@) == row_images(leaves@));
            return Ok((state, packed));
        };
        let ghost prior = packed@;
        proof {
            assert(leaf == original[consumed as int]);
            let prefix = original.take(consumed as int);
            consumed = consumed + 1;
            assert(original.take(consumed as int) =~= prefix.push(leaf));
            appended(prefix, leaf);
        }
        let Some(previous) = packed.last() else {
            packed.push(leaf);
            proof { appended(prior, leaf); }
            continue;
        };
        let (Node::Leaf(left), Node::Leaf(right)) = (&previous.node, &leaf.node) else {
            return Err(Error::Branch(leaf.object));
        };
        if left.entries.len().saturating_add(right.entries.len()) > NODE_MAX_ENTRIES {
            packed.push(leaf);
            proof { appended(prior, leaf); }
            continue;
        }
        let combined = checkpoint_window::join(&left.entries, &right.entries);
        let group = combined.as_slice();
        match fits(group) {
            Ok(true) => {
                let (next, merged) = match emit(state, group) {
                    Ok(pair) => pair,
                    Err(error) => return Err(Error::Source(error)),
                };
                assert(leaf_images(merged) == leaf_images(prior.last()) + leaf_images(leaf));
                packed.pop();
                packed.push(merged);
                proof {
                    assert(prior.drop_last().push(prior.last()) =~= prior);
                    appended(prior.drop_last(), prior.last());
                    appended(prior.drop_last(), merged);
                    assert(row_images(packed@) =~= row_images(prior) + leaf_images(leaf));
                }
                state = next;
            },
            Ok(false) => {
                packed.push(leaf);
                proof { appended(prior, leaf); };
            },
            Err(error) => return Err(Error::Source(error)),
        }
    }
}

}
