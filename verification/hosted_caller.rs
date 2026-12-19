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

/// Returning a Store erases its caller before the next invocation installs a context.
fn reused_store_discloses_only_the_new_caller(
    previous: Option<(u64, u64, u64)>, next: Option<(u64, u64, u64)>,
) -> (out: (Option<(u64, u64, u64)>, Result<(Option<u64>, u64, u64), u8>))
    ensures out.0.is_none(), out.1 == Ok(match next {
        Some((principal, source, timestamp)) => (Some(principal), source, timestamp),
        None => (None, 0, 0),
    }),
{
    let mut slot = previous;
    crate::caller_slot::replace(&mut slot, None);
    let cleared = slot;
    crate::caller_slot::replace(&mut slot, next);
    (cleared, caller_disclosure_requires_both_admissions(slot, true, true, next))
}

/// Receive preserves the outer caller or selects precisely the message and its authority.
fn receive_caller_authority(
    outer: Option<u64>, message: u64, interceptor: bool, hosted: bool, audit: bool,
    invalid_stamp: bool, system_runtime: bool, different_principal: bool,
    has_publisher: bool, wrong_owner_uid: bool,
) -> (out: (Option<u64>, Option<bool>))
    ensures out == if interceptor {
        (outer, None)
    } else if hosted && audit {
        (None, Some(false))
    } else {
        (Some(message), Some(!invalid_stamp && (system_runtime || !different_principal)
            && (!has_publisher || !wrong_owner_uid)))
    },
{
    use crate::guest_recv_authority::{select, publisher_allowed, RecvAuthority};
    let mut slot = outer;
    match select(interceptor, hosted, audit) {
        RecvAuthority::Preserve => (slot, None),
        RecvAuthority::Restrict => {
            crate::caller_slot::replace(&mut slot, None);
            (slot, Some(false))
        },
        RecvAuthority::FromPublisher => {
            let allowed = publisher_allowed(
                invalid_stamp, system_runtime, different_principal, has_publisher, wrong_owner_uid);
            crate::caller_slot::replace(&mut slot, Some(message));
            (slot, Some(allowed))
        },
    }
}

/// The owner comparison uses the lookup result for the exact parsed publisher.
fn received_publisher_uses_exact_uid(
    publisher: Option<u64>, owner: u64, alias: u64, registered_uid: u64,
) -> (out: (Option<u64>, bool))
    ensures out == match publisher {
        None => (None, true),
        Some(parsed) if parsed == alias => (Some(registered_uid), registered_uid == owner),
        Some(_) => (None, false),
    },
{
    use crate::guest_recv_authority::{publisher_allowed, publisher_uid};
    let uid = publisher_uid(publisher,
        |parsed: u64| -> (out: Option<u64>)
            ensures out == if parsed == alias { Some(registered_uid) } else { None },
        { if parsed == alias { Some(registered_uid) } else { None } },
    );
    (uid, publisher_allowed(false, true, false, publisher.is_some(), uid != Some(owner)))
}

}
