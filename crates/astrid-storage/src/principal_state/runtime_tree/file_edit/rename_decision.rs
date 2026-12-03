//! Recovery phases for a native rename with exact ordered catalog endpoints.
use vstd::prelude::*;

verus! {

#[derive(PartialEq, Eq)]
pub(super) enum Phase { Unchanged, Committed, Unexpected }

fn equal(a:Option<[u8;32]>,b:Option<[u8;32]>) -> (same:bool)
    ensures same == (a == b),
{
    match (a,b) {
        (None,None) => true,
        (Some(x),Some(y)) => {
            let same=x.as_slice()==y.as_slice();
            if same { assert(x =~= y); }
            same
        },
        _ => false,
    }
}

pub(super) fn classify(
    source:[u8;32], old_target:Option<[u8;32]>,
    current_source:Option<[u8;32]>, current_target:Option<[u8;32]>,
) -> (phase:Phase)
    ensures
        (phase == Phase::Unchanged) == (current_source == Some(source) && current_target == old_target),
        (phase == Phase::Committed) == (current_source.is_none() && current_target == Some(source)),
{
    if equal(current_source,Some(source)) && equal(current_target,old_target) {
        Phase::Unchanged
    } else if current_source.is_none() && equal(current_target,Some(source)) {
        Phase::Committed
    } else {
        Phase::Unexpected
    }
}

}
