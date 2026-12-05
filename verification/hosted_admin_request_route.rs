//! Check that a route keeps the original operation and target together.
use crate::admin_request_route::select;
use vstd::prelude::*;

verus! {

fn admit_original_admin_target(
    incoming: &str, canonical: &str, request: (u64, u64),
) -> (authorized_input: Option<(u64, u64)>)
    ensures authorized_input == if incoming@ == canonical@ { Some(request) } else { None },
{
    match select(incoming, canonical, request) {
        Ok(original) => Some(original),
        Err(_) => None,
    }
}

}
