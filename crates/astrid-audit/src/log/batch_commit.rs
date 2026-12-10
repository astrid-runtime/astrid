//! Recognize complete storage acknowledgements before publishing signed IDs.
use vstd::prelude::*;

verus! {

pub(super) fn complete(acknowledgements: &[bool], expected: usize) -> (committed: bool)
    ensures committed == (acknowledgements@.len() == expected
        && forall|i: int| 0 <= i < acknowledgements@.len() ==> #[trigger] acknowledgements@[i]),
{
    if acknowledgements.len() != expected {
        return false;
    }
    let mut index = 0;
    while index < acknowledgements.len()
        invariant
            index <= acknowledgements@.len(),
            expected == acknowledgements@.len(),
            forall|i: int| 0 <= i < index ==> #[trigger] acknowledgements@[i],
        decreases acknowledgements@.len() - index,
    {
        if !acknowledgements[index] {
            return false;
        }
        index = index.saturating_add(1);
    }
    true
}

}
