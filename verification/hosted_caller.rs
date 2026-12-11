//! Caller disclosure composes invocation and device admission with the captured identity.
use vstd::prelude::*;

verus! {

fn caller_disclosure_requires_both_admissions(
    captured: Option<(u64, u64, u64)>, invocation_live: bool, device_live: bool, registered: Option<(u64, u64, u64)>,
) -> (out: Result<(Option<u64>, u64, u64), u8>)
    ensures out == if !invocation_live { Err(1) } else if !device_live || captured != registered { Err(2) } else {
        Ok(match captured {
            Some((principal, source, timestamp)) => (Some(principal), source, timestamp),
            None => (None, 0, 0),
        })
    },
{
    crate::guest_caller::disclose_caller(captured,
        || -> (out: Result<(), u8>) ensures out == if invocation_live { Ok(()) } else { Err(1) },
        { if invocation_live { Ok(()) } else { Err(1) } },
        |context: Option<(u64, u64, u64)>| -> (out: Result<(), u8>)
            ensures out == if device_live && context == registered { Ok(()) } else { Err(2) },
        { if device_live && context == registered { Ok(()) } else { Err(2) } },
        |context: Option<(u64, u64, u64)>| -> (out: (Option<u64>, u64, u64))
            ensures out == match context {
                Some((principal, source, timestamp)) => (Some(principal), source, timestamp),
                None => (None, 0, 0),
            },
        {
            match context {
                Some((principal, source, timestamp)) => (Some(principal), source, timestamp),
                None => (None, 0, 0),
            }
        },
    )
}

}
