//! Select only the acknowledgement corresponding to this request.
use vstd::prelude::*;

verus! {
pub(super) struct CallerBinding<'a> {
    pub(super) same_owner: bool,
    pub(super) key: Option<&'a str>,
    pub(super) uid: Option<&'a [u8; 32]>,
    pub(super) generation: Option<u128>,
}

pub(super) struct RetiredBinding<'a> {
    pub(super) alias: &'a str,
    pub(super) uid: &'a [u8; 32],
    pub(super) generation: Option<u128>,
}

pub(super) open spec fn matches_retirement(
    caller: &CallerBinding, alias: &str, key: &str, retired: Option<RetiredBinding>,
) -> bool {
    caller.same_owner && (caller.key matches Some(k) && k@ == key@)
        && (retired matches Some(r) && r.alias@ == alias@ && r.generation == caller.generation
            && (caller.uid matches Some(uid) ==> uid@ == r.uid@))
}

fn confirms(
    caller: &CallerBinding, alias: &str, key: &str, retired: Option<RetiredBinding>,
) -> (ok: bool)
    ensures ok == matches_retirement(caller, alias, key, retired),
{
    let Some(retired) = retired else { return false; };
    let Some(caller_key) = caller.key else { return false; };
    if !caller.same_owner || caller_key != key || retired.alias != alias {
        return false;
    }
    match (caller.generation, retired.generation) {
        (Some(expected), Some(received)) if expected == received => {},
        (None, None) => {},
        _ => return false,
    }
    if let Some(uid) = caller.uid {
        if uid.as_slice() != retired.uid.as_slice() { return false; }
        assert(uid@ =~= retired.uid@);
    }
    true
}

/// A known issuance must be covered even if the wall clock moved backward.
fn standalone_epoch(now: Option<u64>, issued: Option<u64>) -> (cutoff: u64)
    ensures cutoff == match (now, issued) {
        (None, _) => u64::MAX,
        (Some(clock), Some(floor)) => if clock >= floor { clock } else { floor },
        (Some(clock), None) => clock,
    },
{
    let Some(clock) = now else { return u64::MAX; };
    match issued {
        Some(floor) if floor > clock => floor,
        _ => clock,
    }
}

/// The original request and target retained from a matching kernel response.
pub(super) struct Retirement<'a, P, T> {
    request: T,
    owner: &'a P,
    key: &'a str,
    self_retired: bool,
}

impl<'a, P, T> Retirement<'a, P, T> {
    pub(super) closed spec fn binding(&self) -> (T, &'a P, &'a str, bool) {
        (self.request, self.owner, self.key, self.self_retired)
    }

    pub(super) fn bind(
        request: T, target: (&'a P, &'a str), target_alias: &str,
        caller: &CallerBinding, retired_key: &str, retired: Option<RetiredBinding>,
    ) -> (out: Option<Self>)
        ensures
            out.is_some() == (retired_key@ == target.1@),
            out matches Some(r) ==>
                r.binding().0 == request && r.binding().1 == target.0 && r.binding().2 == target.1
                && r.binding().3 == matches_retirement(caller, target_alias, target.1, retired),
    {
        if retired_key != target.1 { return None; }
        let self_retired = confirms(caller, target_alias, target.1, retired);
        Some(Self { request, owner: target.0, key: target.1, self_retired })
    }

    pub(super) fn target(&self) -> (target: (&'a P, &'a str))
        ensures target == (self.binding().1, self.binding().2),
    {
        (self.owner, self.key)
    }

    pub(super) fn needs_self_ack(&self) -> (needs_ack: bool)
        ensures needs_ack == self.binding().3,
    {
        self.self_retired
    }

    /// Use the original issuance only when the receipt identifies this caller.
    pub(super) fn standalone_cutoff(&self, now: Option<u64>, issued: u64) -> (cutoff: u64)
        ensures cutoff == match now {
            None => u64::MAX,
            Some(clock) => if self.binding().3 && issued > clock { issued } else { clock },
        },
    {
        let admitted = if self.self_retired { Some(issued) } else { None };
        standalone_epoch(now, admitted)
    }

    /// A failed fence observation cannot release a request marker.
    pub(super) fn finish<E>(self, fenced: Result<(), E>) -> (out: Result<Option<T>, E>)
        ensures out == match fenced {
            Ok(()) => Ok(if self.binding().3 { Some(self.binding().0) } else { None }),
            Err(error) => Err(error),
        },
    {
        fenced?;
        Ok(if self.self_retired { Some(self.request) } else { None })
    }
}

pub(super) fn select<T, R, S, E>(
    expected: &T, completed: Option<T>, same_request: S, empty: E,
) -> (out: Option<R>)
    where S: FnOnce(&T, &T) -> bool, E: FnOnce() -> R,
    requires completed matches Some(ticket) ==> same_request.requires((expected, &ticket)),
        empty.requires(()),
    ensures
        completed.is_none() ==> out.is_none(),
        completed matches Some(ticket) ==> same_request.ensures((expected, &ticket), out.is_some()),
        out matches Some(response) ==> empty.ensures((), response),
{
    let ticket = completed?;
    if same_request(expected, &ticket) { Some(empty()) } else { None }
}
}
