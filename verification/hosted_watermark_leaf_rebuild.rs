//! Preserve the folded mount watermark through the production leaf rebuild.
use vstd::prelude::*;
use crate::{ObjectId, checkpoint_coalesce as coalesce, checkpoint_descent::Loaded,
    checkpoint_entries::Row, checkpoint_leaf_rebuild as rebuild, checkpoint_partition as partition,
    checkpoint_window as window, hosted_mount_generation::mount_watermark_address};

verus! {

/// The selected slot reaches the same position in the rebuilt leaf stream.
/// Reusing windows, packing new pages and merging pages preserve that order.
fn rebuild_watermark_leaves<S, E, Read, Pack, Fit, Emit>(
    initial: S, rows: Vec<Row>, leaves: &[partition::Boundary], ordinal: usize,
    read: Read, pack: Pack, fits: Fit, emit: Emit, shape: E,
    Ghost(expected): Ghost<Seq<u8>>,
) -> (out: Result<(S, Vec<Loaded>), E>)
    where Read: Fn(S, ObjectId) -> Result<(S, Loaded), E> + Copy,
        Pack: Fn(S, Vec<Row>) -> Result<(S, Vec<Loaded>), E> + Copy,
        Fit: Fn(&[Row]) -> Result<bool, E>,
        Emit: Fn(S, &[Row]) -> Result<(S, Loaded), E>,
    requires !leaves.is_empty(), ordinal < rows.len(),
        window::image(rows@[ordinal as int]) == (mount_watermark_address(), Ok(expected)),
        forall|s: S, id: ObjectId| #[trigger] read.requires((s, id)),
        forall|s: S, input: Vec<Row>| #[trigger] pack.requires((s, input)),
        forall|s: S, input: Vec<Row>, next: S, pages: Vec<Loaded>|
            #[trigger] pack.ensures((s, input), Ok((next, pages))) ==>
                coalesce::row_images(pages@) == window::images(input@),
        forall|candidate: &[Row]| #[trigger] fits.requires((candidate,)),
        forall|s: S, input: &[Row]| #[trigger] emit.requires((s, input)),
        forall|s: S, input: &[Row], next: S, page: Loaded|
            #[trigger] emit.ensures((s, input), Ok((next, page))) ==>
                page.node is Leaf && coalesce::leaf_images(page) == window::images(input@),
    ensures out matches Ok((_, pages)) ==> {
        &&& coalesce::row_images(pages@) == window::images(rows@)
        &&& coalesce::row_images(pages@)[ordinal as int] == (mount_watermark_address(), Ok(expected))
    },
{
    let ghost source = rows@;
    let windows = partition::partition(rows, leaves);
    assert(partition::joined(windows@) == source);
    let (state, rebuilt) = match rebuild::build(initial, leaves, windows, read, pack) {
        Ok(result) => result,
        Err(rebuild::Error::Source(error)) => return Err(error),
        Err(_) => return Err(shape),
    };
    let (state, pages) = match coalesce::coalesce(state, rebuilt, fits, emit) {
        Ok(result) => result,
        Err(coalesce::Error::Source(error)) => return Err(error),
        Err(_) => return Err(shape),
    };
    assert(coalesce::row_images(pages@)[ordinal as int] == window::image(source[ordinal as int]));
    Ok((state, pages))
}

}
