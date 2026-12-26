//! Observe the exact signed owner at the management admission boundary.
use vstd::prelude::*;

verus! {
/// Parse only the principal stamped on the incoming envelope.
pub(super) fn parse_stamped_caller<P,E,Parse>(
    raw:Option<&str>, missing:E, parse:Parse,
) -> (out:Result<P,E>)
    where Parse:FnOnce(&str) -> Result<P,E>,
    requires raw matches Some(alias) ==> parse.requires((alias,)),
    ensures match raw {
        Some(alias) => parse.ensures((alias,),out),
        None => out == Err(missing),
    },
{
    let alias = raw.ok_or(missing)?;
    parse(alias)
}

/// Preserve a captured transport UID and look up an alias only when it is absent.
#[expect(clippy::option_option, reason = "distinguish non-mount admission from a mount without a UID")]
pub(super) fn capture_mount<P, U, Lookup>(
    mount_operation: bool, caller: &P, expected: Option<U>, lookup: Lookup,
) -> (out: Option<Option<U>>)
    where Lookup: FnOnce(&P) -> Option<U>,
    requires mount_operation && expected.is_none() ==> lookup.requires((caller,)),
    ensures
        !mount_operation ==> out.is_none(),
        mount_operation && expected.is_some() ==> out == Some(expected),
        mount_operation && expected.is_none() ==> (out matches Some(uid) && lookup.ensures((caller,), uid)),
{
    if !mount_operation {
        return None;
    }
    Some(match expected {
        Some(uid) => Some(uid),
        None => lookup(caller),
    })
}

/// Use a captured mount requester for admission, falling back to transport provenance.
#[expect(clippy::option_option, reason = "preserve mount capture with no directory UID")]
pub(super) fn mount_admission_uid<U>(captured:Option<Option<U>>,transport:Option<U>) -> (out:Option<U>)
    ensures out==match captured { Some(Some(uid))=>Some(uid), _=>transport },
{
    match captured {
        Some(Some(uid)) => Some(uid),
        _ => transport,
    }
}

/// Capture mount custody and derive the policy lookup's UID in one step.
#[expect(clippy::option_option, reason = "retain admission capture for the subsequent mount effect")]
pub(super) fn capture_for_management<P, U: Copy, Lookup>(
    mount_operation: bool, caller: &P, expected: Option<U>, lookup: Lookup,
) -> (out: (Option<Option<U>>, Option<U>))
    where Lookup: FnOnce(&P) -> Option<U>,
    requires mount_operation && expected.is_none() ==> lookup.requires((caller,)),
    ensures
        !mount_operation ==> out == (None, expected),
        mount_operation && expected.is_some() ==> out == (Some(expected), expected),
        mount_operation && expected.is_none() ==> (
            out.0 == Some(out.1) && lookup.ensures((caller,), out.1)
        ),
{
    let captured = capture_mount(mount_operation, caller, expected, lookup);
    (captured, mount_admission_uid(captured, expected))
}

/// Use the captured mount attribution for both audit sinks.
#[expect(clippy::option_option, reason = "an explicitly captured absent owner must not fall back")]
pub(super) fn mount_audit_attribution<U: Copy>(
    captured: Option<Option<U>>, transport: Option<U>,
) -> (out: (Option<Option<U>>, Option<U>))
    ensures out.0 == captured,
        out.1 == match captured { Some(owner) => owner, None => transport },
{
    (captured, match captured { Some(owner) => owner, None => transport })
}

pub(super) fn check<P,U,F>(caller:&P, expected:Option<U>, observe:F) -> (accepted:bool)
    where F:FnOnce(&P,U)->bool,
    requires expected matches Some(uid) ==> observe.requires((caller,uid)),
    ensures match expected {
        Some(uid) => observe.ensures((caller,uid),accepted),
        None => accepted,
    },
{
    match expected {
        Some(uid) => observe(caller,uid),
        None => true,
    }
}
/// A policy approval still needs a live principal and the original binding.
pub(super) fn finish_management<P,U,Observe>(
    caller:&P,expected:Option<U>,retiring:bool,observe:Observe,
) -> (out:Result<(),bool>)
    where Observe:FnOnce(&P,U)->bool,
    requires !retiring ==> (expected matches Some(uid) ==> observe.requires((caller,uid))),
    ensures
        retiring ==> out==Err(true),
        !retiring ==> match expected {
            Some(uid) => observe.ensures((caller,uid),out.is_ok()) && out!=Err(true),
            None => out==Ok(()),
        },
{
    if retiring { return Err(true); }
    if !check(caller,expected,observe) { return Err(false); }
    Ok(())
}

/// Reuse the captured UID only for the target named at admission.
pub(super) fn target<P,U,F>(requested:&P, captured:&P, uid:U, matches:F) -> (owner:Option<U>)
    where F:FnOnce(&P,&P)->bool,
    requires matches.requires((requested,captured)),
    ensures matches.ensures((requested,captured),owner.is_some()),
        owner matches Some(selected) ==> selected == uid,
{
    if matches(requested,captured) { Some(uid) } else { None }
}
/// Resolve a durable effect owner without dropping its captured constraint.
pub(super) fn resolve<P,U,T,F>(caller:&P, expected:Option<U>, lookup:F) -> (owner:T)
    where F:FnOnce(&P,Option<U>)->T,
    requires lookup.requires((caller,expected)),
    ensures lookup.ensures((caller,expected),owner),
{
    lookup(caller,expected)
}
}
