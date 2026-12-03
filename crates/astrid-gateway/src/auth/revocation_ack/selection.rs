//! Select only the acknowledgement corresponding to this request.
use vstd::prelude::*;

verus! {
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
        request: T, target: (&'a P, &'a str), same_owner: bool,
        caller_key: Option<&str>, retired_key: &str, kernel_confirmed_self: bool,
    ) -> (out: Option<Self>)
        ensures
            out.is_some() == (retired_key@ == target.1@),
            out matches Some(r) ==>
                r.binding().0 == request && r.binding().1 == target.0 && r.binding().2 == target.1
                && r.binding().3 == (same_owner && kernel_confirmed_self
                    && (caller_key matches Some(key) && key@ == target.1@)),
    {
        if retired_key != target.1 { return None; }
        let self_retired = same_owner && kernel_confirmed_self
            && match caller_key { Some(key) => key == target.1, None => false };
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
