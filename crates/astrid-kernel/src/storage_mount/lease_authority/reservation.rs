//! A lease preparation can publish only once and only before retirement.
use vstd::prelude::*;

verus! {

pub(crate) enum Reservation<R> { Preparing(R), Closed }

impl<R> Reservation<R> {
    pub(crate) fn requester(&self) -> (requester: Option<&R>)
        ensures match self {
            Self::Preparing(value) => requester == Some(value),
            Self::Closed => requester.is_none(),
        },
    {
        match self { Self::Preparing(value) => Some(value), Self::Closed => None }
    }

    pub(crate) fn retire(&mut self, affected: bool)
        ensures *final(self) == if affected { Self::Closed } else { *old(self) },
    {
        if affected { *self = Self::Closed; }
    }

    pub(crate) fn claim_publication(&mut self) -> (admitted: bool)
        ensures
            *final(self) == Self::Closed,
            admitted == (*old(self) is Preparing),
    {
        let admitted = matches!(self, Self::Preparing(_));
        *self = Self::Closed;
        admitted
    }
}

/// A stable disable has the same retirement scope as delete. If the alias
/// changed, a captured registered UID cannot retire its management replacement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RequesterRetirement {
    AliasAndCaptured,
    Captured,
}

impl RequesterRetirement {
    pub(crate) fn for_disable(
        captured: Option<[u8; 32]>,
        observed: Option<[u8; 32]>,
    ) -> (scope: Self)
        ensures (scope is AliasAndCaptured) == match (captured, observed) {
            (Some(original), Some(current)) => original@ == current@,
            (None, None) => true,
            _ => false,
        },
    {
        if matches!((captured, observed), (None, None))
            || super::requester::same_requester(captured, observed)
        {
            Self::AliasAndCaptured
        } else {
            Self::Captured
        }
    }

    /// Write the alias-keyed profile only for the binding the caller captured.
    pub(crate) fn admit_profile_save<T, F: FnOnce() -> T>(
        captured: Option<[u8; 32]>,
        observed: Option<[u8; 32]>,
        save: F,
    ) -> (result: Option<T>)
        requires save.requires(()),
        ensures
            result.is_some() == match (captured, observed) {
                (Some(original), Some(current)) => original@ == current@,
                (None, None) => true,
                _ => false,
            },
            result matches Some(value) ==> save.ensures((), value),
    {
        match Self::for_disable(captured, observed) {
            Self::AliasAndCaptured => Some(save()),
            Self::Captured => None,
        }
    }
}

pub(crate) enum RequesterKey<'a> { Registered([u8; 32]), Management(&'a str) }

impl RequesterKey<'_> {
    pub(crate) fn retires(
        self,
        alias: &str,
        uid: Option<[u8; 32]>,
        scope: RequesterRetirement,
    ) -> (affected: bool)
        ensures affected == match self {
            Self::Registered(id) => match uid { Some(current) => current@ == id@, None => false },
            Self::Management(name) => name@ == alias@ && (scope is AliasAndCaptured || uid.is_none()),
        },
    {
        match self {
            Self::Registered(id) => super::requester::same_requester(Some(id), uid),
            Self::Management(name) => name == alias
                && (matches!(scope, RequesterRetirement::AliasAndCaptured) || uid.is_none()),
        }
    }
}

}
