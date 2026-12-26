//! Transfer the exact staged-install request and shutdown permit together.
use vstd::prelude::*;

verus! {

pub(super) fn attach<Request, Permit>(
    request: Request,
    permit: Option<Permit>,
) -> (job: Option<(Request, Permit)>)
    ensures job == match permit {
        Some(permit) => Some((request, permit)),
        None => None,
    },
{
    let permit = permit?;
    Some((request, permit))
}

}
