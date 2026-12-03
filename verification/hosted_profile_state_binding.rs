//! Exercise the production profile writer gate with an explicit effect target.

use crate::profile_state_binding::{apply, same_binding};
use vstd::prelude::*;

verus! {

fn profile_write(
    principal: &u64,
    enabled: bool,
    admitted_uid: Option<&[u8]>,
    observed_uid: Option<&[u8]>,
    allow: bool,
) -> (command: Result<Option<(u64, bool)>, ()>)
    ensures
        !allow ==> command == Err(()),
        allow && same_binding(admitted_uid, observed_uid) ==> command == Ok(Some((*principal, enabled))),
        allow && !same_binding(admitted_uid, observed_uid) ==> command == Ok(None),
{
    apply(principal, enabled, admitted_uid, observed_uid,
        || -> (result: Result<(), ()>)
            ensures result == if allow { Ok(()) } else { Err(()) },
        { if allow { Ok(()) } else { Err(()) } },
        |owner: &u64, desired: bool| -> (result: (u64, bool))
            ensures result == (*owner, desired),
        { (*owner, desired) })
}

}
