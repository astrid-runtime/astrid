//! Recovery phases for a native rename with exact ordered catalog endpoints.
use vstd::prelude::*;

verus! {

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Phase { Unchanged, Committed, Unexpected }

/// Decide from the observed operands whether recovery can move the source.
pub(super) enum HostMove<H> { Move(H), AlreadyMoved, Unexpected }

pub(super) fn choose_host_move<H>(
    source: Option<(bool, H)>, target_unchanged: bool, target_is_source: bool,
) -> (decision: HostMove<H>)
    ensures
        (decision is AlreadyMoved) == (source.is_none() && target_is_source),
        (decision is Move) == (source matches Some((true, _)) && target_unchanged),
        decision matches HostMove::Move(handle) ==> source == Some((true, handle)),
{
    match source {
        Some((true, handle)) if target_unchanged => HostMove::Move(handle),
        None if target_is_source => HostMove::AlreadyMoved,
        _ => HostMove::Unexpected,
    }
}

/// Only the committed phase can invoke the native rename adapter.
pub(super) fn finish<P, E, Move: FnOnce(P) -> Result<bool, E>, Unexpected: FnOnce() -> E>(
    phase: Phase, paths: P, unexpected: Unexpected, apply: Move,
) -> (result: Result<bool, E>)
    requires phase == Phase::Committed ==> apply.requires((paths,)),
        phase == Phase::Unexpected ==> unexpected.requires(()),
    ensures match phase {
        Phase::Unchanged => result == Ok(false),
        Phase::Unexpected => result matches Err(error) && unexpected.ensures((), error),
        Phase::Committed => apply.ensures((paths,), result),
    },
{
    match phase {
        Phase::Unchanged => Ok(false),
        Phase::Unexpected => Err(unexpected()),
        Phase::Committed => apply(paths),
    }
}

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
