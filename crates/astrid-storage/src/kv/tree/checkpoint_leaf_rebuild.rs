//! Materialize each checkpoint window through the original leaf or a new pack.
use super::{
    ObjectId, checkpoint_descent::Loaded, checkpoint_entries::Row, checkpoint_page::Node,
    checkpoint_partition::Boundary, checkpoint_window,
};
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use {
    super::{
        checkpoint_coalesce::{leaf_images, row_images},
        checkpoint_partition,
    },
    vstd::std_specs::iter::IteratorSpec,
};

verus! {

pub(super) enum Error<E> { Source(E), Branch(ObjectId), WindowCount }

proof fn append_pages(prior: Seq<Loaded>, next: Seq<Loaded>)
    ensures row_images(prior + next) == row_images(prior) + row_images(next),
    decreases next.len(),
{
    reveal_with_fuel(row_images, 2);
    if next.len() != 0 {
        append_pages(prior, next.drop_last());
        assert((prior + next).drop_last() =~= prior + next.drop_last());
        assert(row_images(prior + next) =~= row_images(prior) + row_images(next));
    } else {
        assert(prior + next =~= prior);
    }
}

proof fn append_rows(left: Seq<Row>, right: Seq<Row>)
    ensures checkpoint_window::images(left + right) ==
        checkpoint_window::images(left) + checkpoint_window::images(right),
{
    assert(checkpoint_window::images(left + right) =~=
        checkpoint_window::images(left) + checkpoint_window::images(right));
}

fn materialize<S, E, Read, Pack>(
    state: S, source: ObjectId, window: Vec<Row>, read: Read, pack: Pack,
) -> (out: Result<(S, Vec<Loaded>), Error<E>>)
    where Read: Fn(S, ObjectId) -> Result<(S, Loaded), E> + Copy,
        Pack: Fn(S, Vec<Row>) -> Result<(S, Vec<Loaded>), E> + Copy,
    requires
        forall|s: S, id: ObjectId| #[trigger] read.requires((s, id)),
        forall|s: S, input: Vec<Row>| #[trigger] pack.requires((s, input)),
        forall|s: S, input: Vec<Row>, next: S, pages: Vec<Loaded>|
            #[trigger] pack.ensures((s, input), Ok((next, pages))) ==>
                row_images(pages@) == checkpoint_window::images(input@),
    ensures out matches Ok((_, pages)) ==> row_images(pages@) == checkpoint_window::images(window@),
{
    if window.is_empty() {
        let pages = Vec::new();
        proof {
            reveal_with_fuel(row_images, 2);
            assert(window@ =~= Seq::<Row>::empty());
            assert(row_images(pages@) == checkpoint_window::images(window@));
        }
        return Ok((state, pages));
    }
    let (state, original) = match read(state, source) {
        Ok(pair) => pair,
        Err(error) => return Err(Error::Source(error)),
    };
    let Node::Leaf(leaf) = &original.node else { return Err(Error::Branch(source)); };
    if checkpoint_window::same_rows(&leaf.entries, &window) {
        let pages = vec![original];
        proof {
            reveal_with_fuel(row_images, 2);
            assert(pages@ =~= seq![original]);
            assert(leaf_images(original) == checkpoint_window::images(window@));
        }
        Ok((state, pages))
    } else {
        match pack(state, window) {
            Ok((next, pages)) => {
                assert(pack.ensures((state, window), Ok((next, pages))));
                assert(row_images(pages@) == checkpoint_window::images(window@));
                Ok((next, pages))
            },
            Err(error) => Err(Error::Source(error)),
        }
    }
}

/// Pair each original leaf with its exact assigned window, preserving
/// the ordered row image regardless of whether its pages are reused.
pub(super) fn build<S, E, Read, Pack>(
    initial: S, leaves: &[Boundary], windows: Vec<Vec<Row>>, read: Read, pack: Pack,
) -> (out: Result<(S, Vec<Loaded>), Error<E>>)
    where Read: Fn(S, ObjectId) -> Result<(S, Loaded), E> + Copy,
        Pack: Fn(S, Vec<Row>) -> Result<(S, Vec<Loaded>), E> + Copy,
    requires
        forall|s: S, id: ObjectId| #[trigger] read.requires((s, id)),
        forall|s: S, input: Vec<Row>| #[trigger] pack.requires((s, input)),
        forall|s: S, input: Vec<Row>, next: S, pages: Vec<Loaded>|
            #[trigger] pack.ensures((s, input), Ok((next, pages))) ==>
                row_images(pages@) == checkpoint_window::images(input@),
    ensures out matches Ok((_, pages)) ==> windows.len() == leaves.len()
        && row_images(pages@) == checkpoint_window::images(checkpoint_partition::joined(windows@)),
{
    if leaves.len() != windows.len() {
        return Err(Error::WindowCount);
    }
    let mut state = initial;
    let mut rebuilt: Vec<Loaded> = Vec::new();
    let ghost original = windows@;
    let mut index = 0usize;
    let ghost mut processed = 0nat;
    let mut iter = windows.into_iter();
    loop
        invariant
            original == windows@, original.len() == leaves.len(), processed <= original.len(),
            index == processed,
            IteratorSpec::remaining(&iter) == original.skip(processed as int),
            row_images(rebuilt@) == checkpoint_window::images(
                checkpoint_partition::joined(original.take(processed as int)),
            ),
            forall|s: S, id: ObjectId| #[trigger] read.requires((s, id)),
            forall|s: S, input: Vec<Row>| #[trigger] pack.requires((s, input)),
            forall|s: S, input: Vec<Row>, next: S, pages: Vec<Loaded>|
                #[trigger] pack.ensures((s, input), Ok((next, pages))) ==>
                    row_images(pages@) == checkpoint_window::images(input@),
        decreases original.len() - processed,
    {
        let Some(window) = iter.next() else {
            assert(processed == original.len());
            assert(original.take(processed as int) =~= windows@);
            return Ok((state, rebuilt));
        };
        assert(window == original[processed as int]);
        let source = &leaves[index];
        let (next, mut pages) = materialize(state, source.object, window, read, pack)?;
        let ghost before = rebuilt@;
        let ghost emitted = pages@;
        rebuilt.append(&mut pages);
        proof {
            append_pages(before, emitted);
            let prefix = original.take(processed as int);
            processed = processed + 1;
            assert(original.take(processed as int) =~= prefix.push(window));
            checkpoint_partition::append_window(prefix, window);
            append_rows(checkpoint_partition::joined(prefix), window@);
        }
        state = next;
        index = index.saturating_add(1);
    }
}

}
