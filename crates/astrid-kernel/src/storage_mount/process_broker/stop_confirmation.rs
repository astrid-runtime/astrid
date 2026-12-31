//! A STOP acknowledgement does not establish that the provider has exited.
use vstd::prelude::*;

verus! {

pub(super) enum Confirmation {
    Rejected,
    Reaped,
    CheckEndpoint,
}

pub(super) fn after_wait(acknowledged: bool, reaped: bool) -> (next: Confirmation)
    ensures
        next is Rejected <==> !reaped,
        next is Reaped <==> reaped && acknowledged,
        next is CheckEndpoint <==> reaped && !acknowledged,
{
    if !reaped { Confirmation::Rejected }
    else if acknowledged { Confirmation::Reaped }
    else { Confirmation::CheckEndpoint }
}

}
