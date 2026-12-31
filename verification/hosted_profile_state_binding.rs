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
    apply(principal, &enabled, admitted_uid, observed_uid,
        || -> (result: Result<(), ()>)
            ensures result == if allow { Ok(()) } else { Err(()) },
        { if allow { Ok(()) } else { Err(()) } },
        |owner: &u64, desired: &bool| -> (result: (u64, bool))
            ensures result == (*owner, *desired),
        { (*owner, *desired) })
}

// A compound delta is passed by reference so every operand stays attached to
// the exact authorization. The same gate handles scalar enabled-bit writes.
fn profile_delta<'a, P, Delta>(
    principal: &'a P,
    admitted: &'a Delta,
    admitted_uid: Option<&[u8]>,
    observed_uid: Option<&[u8]>,
    allow: bool,
) -> (effect: Result<Option<(&'a P, &'a Delta)>, ()>)
    ensures
        !allow ==> effect == Err(()),
        allow && same_binding(admitted_uid, observed_uid) ==>
            effect == Ok(Some((principal, admitted))),
        allow && !same_binding(admitted_uid, observed_uid) ==> effect == Ok(None),
{
    apply(principal, admitted, admitted_uid, observed_uid,
        || -> (result: Result<(), ()>)
            ensures result == if allow { Ok(()) } else { Err(()) },
        { if allow { Ok(()) } else { Err(()) } },
        |owner: &'a P, delta: &'a Delta| -> (result: (&'a P, &'a Delta))
            ensures result == (owner, delta),
        { (owner, delta) })
}

}
