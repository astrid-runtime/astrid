//! Byte and publication evidence for a native principal owner-root overwrite.
use crate::storage_callback;
use vstd::prelude::*;

verus! {

pub(super) open spec fn overwrite_bytes(original: Seq<u8>, patch: Seq<u8>, offset: int) -> Seq<u8> {
    let end = offset + patch.len();
    original.take(offset) + patch
        + original.skip(if end < original.len() { end } else { original.len() as int })
}

/// Materialize the selected overwrite using the production span planner.
pub(super) fn owner_overwrite_stream(
    original: &[u8], patch: &[u8], offset: usize, capacity: usize,
) -> (bytes: Vec<u8>)
    requires
        offset < original@.len(), patch@.len() > 0, capacity > 0,
        offset as int + patch@.len() <= usize::MAX,
    ensures bytes@ == overwrite_bytes(original@, patch@, offset as int),
{
    let old = original.len();
    let patch_end = offset + patch.len();
    let extent = if old > patch_end { old } else { patch_end };
    let ghost expected = original@.take(offset as int) + patch@
        + original@.skip(if patch_end < old { patch_end as int } else { old as int });
    let mut bytes = Vec::<u8>::new();
    while bytes.len() < extent
        invariant
            old == original@.len(),
            patch_end as int == offset as int + patch@.len(),
            offset < old, patch@.len() > 0, capacity > 0,
            extent == if old > patch_end { old } else { patch_end },
            expected == original@.take(offset as int) + patch@
                + original@.skip(if patch_end < old { patch_end as int } else { old as int }),
            bytes@.len() <= extent, bytes@ == expected.take(bytes@.len() as int),
        decreases extent - bytes.len(),
    {
        let at = bytes.len();
        let span = storage_callback::replacement_span(
            old as u64, extent as u64, offset as u64, patch.len(), at as u64, capacity,
        );
        let part = match span {
            storage_callback::ReplacementSpan::Patch(start, count) =>
                storage_callback::patch_bytes(patch, start, count),
            storage_callback::ReplacementSpan::Original(count) =>
                storage_callback::patch_bytes(original, at, count),
            _ => { assert(false); unreached() },
        };
        let ghost end = at as int + part@.len();
        proof {
            assert forall|i: int| 0 <= i < part@.len() implies
                part@[i] == expected[at as int + i] by {
                if at < offset {
                    assert(at as int + i < offset);
                } else if at < patch_end {
                    assert(offset <= at as int + i < patch_end);
                } else {
                    assert(patch_end <= at as int + i < old);
                }
            }
            assert(part@ =~= expected.subrange(at as int, end));
            assert(bytes@ + part@ =~= expected.take(end));
        }
        bytes.extend_from_slice(part);
    }
    assert(expected.len() == extent);
    assert(expected.take(extent as int) =~= expected);
    bytes
}

}
