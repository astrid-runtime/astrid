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

    /// Claim only the preparation selected for the issued lease.
    pub(crate) fn claim_matching_publication(&mut self, matches_scope: bool) -> (admitted: bool)
        ensures
            admitted == (matches_scope && *old(self) is Preparing),
            *final(self) == if matches_scope { Self::Closed } else { *old(self) },
    {
        matches_scope && self.claim_publication()
    }

    /// Release the selected lease to publication only after a valid claim.
    pub(crate) fn publish_matching<L>(
        &mut self, matches_scope: bool, lease: L,
    ) -> (published: Option<L>)
        ensures
            published == if matches_scope && *old(self) is Preparing { Some(lease) } else { None },
            *final(self) == if matches_scope { Self::Closed } else { *old(self) },
    {
        if self.claim_matching_publication(matches_scope) { Some(lease) } else { None }
    }

    /// Transfer the selected lease to the installation adapter once.
    pub(crate) fn publish_and_install<L, Install>(
        &mut self, matches_scope: bool, lease: L, install: Install,
    ) -> (installed: bool)
        where Install: FnOnce(L),
        requires matches_scope && *old(self) is Preparing ==> install.requires((lease,)),
        ensures
            installed == (matches_scope && *old(self) is Preparing),
            installed ==> install.ensures((lease,), ()),
            *final(self) == if matches_scope { Self::Closed } else { *old(self) },
    {
        let Some(published) = self.publish_matching(matches_scope, lease) else { return false; };
        install(published);
        true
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

/// Install the selected allocation in the live registry before handing the
/// same allocation to the listener startup adapter.
pub(crate) fn install_before_start<L, Insert, Start>(
    lease: L, insert: Insert, start: Start,
)
    where Insert: FnOnce(&L), Start: FnOnce(L),
    requires
        insert.requires((&lease,)),
        insert.ensures((&lease,), ()) ==> start.requires((lease,)),
    ensures insert.ensures((&lease,), ()), start.ensures((lease,), ()),
{
    insert(&lease);
    start(lease);
}

/// A failed bind has no owned endpoint. Only its directory cleanup runs.
pub(crate) fn finish_endpoint_bind<L, E, Cleanup>(
    bound: Result<L, E>, cleanup: Cleanup,
) -> (candidate: Result<L, E>)
    where Cleanup: FnOnce(&E),
    requires match bound { Err(ref error) => cleanup.requires((error,)), Ok(_) => true },
    ensures
        candidate == bound,
        match bound { Err(ref error) => cleanup.ensures((error,), ()), Ok(_) => true },
{
    if let Err(ref error) = bound {
        cleanup(error);
    }
    bound
}

/// A publication candidate exists only after the private endpoint and its
/// manifest are prepared. Rollback consumes the exact bound handle.
pub(crate) fn prepare_publication<L, P, E, Write, Rollback>(
    bound: Result<L, E>, write: Write, rollback: Rollback,
) -> (candidate: Result<(L, P), E>)
    where Write: FnOnce() -> Result<P, E>, Rollback: FnOnce(L),
    requires match bound {
        Err(_) => true,
        Ok(listener) => write.requires(()) && rollback.requires((listener,)),
    },
    ensures match bound {
        Err(error) => candidate == Err(error),
        Ok(listener) => match candidate {
            Ok((selected, manifest)) => selected == listener && write.ensures((), Ok(manifest)),
            Err(error) => write.ensures((), Err(error)) && rollback.ensures((listener,), ()),
        },
    },
{
    let listener = bound?;
    match write() {
        Ok(manifest) => Ok((listener, manifest)),
        Err(error) => {
            rollback(listener);
            Err(error)
        },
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
    /// A disable can acknowledge the drain only if all observations agree.
    pub(crate) fn stable_through_drain(
        self, observed: Option<[u8; 32]>, after: Option<[u8; 32]>,
    ) -> (stable: bool)
        ensures stable == (self is AliasAndCaptured && match (observed, after) {
            (Some(before), Some(current)) => before@ == current@,
            (None, None) => true,
            _ => false,
        }),
    {
        matches!(self, Self::AliasAndCaptured)
            && matches!(Self::for_disable(observed, after), Self::AliasAndCaptured)
    }

    /// Acknowledge only after complete cleanup and a stable requester binding.
    pub(crate) fn finish_disable<E>(
        self, observed: Option<[u8; 32]>, after: Option<[u8; 32]>,
        cleanup: Result<(), E>, changed: E,
    ) -> (result: Result<(), E>)
        ensures result == match cleanup {
            Err(error) => Err(error),
            Ok(()) => if self is AliasAndCaptured && match (observed, after) {
                (Some(before), Some(current)) => before@ == current@,
                (None, None) => true,
                _ => false,
            } { Ok(()) } else { Err(changed) },
        },
    {
        cleanup?;
        if self.stable_through_drain(observed, after) {
            Ok(())
        } else {
            Err(changed)
        }
    }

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


}

pub(crate) enum RequesterKey<'a> { Registered([u8; 32]), Management(&'a str) }

impl RequesterKey<'_> {
    /// Hand the live lease to the sealing adapter only when it is selected.
    pub(crate) fn seal_matching<L, Seal: FnOnce(&L)>(
        self, alias: &str, uid: Option<[u8; 32]>, scope: RequesterRetirement,
        lease: L, seal: Seal,
    ) -> (retired: Option<L>)
        requires seal.requires((&lease,)),
        ensures
            retired.is_some() == match self {
                Self::Registered(id) => uid matches Some(current) && current@ == id@,
                Self::Management(name) => name@ == alias@ && (scope is AliasAndCaptured || uid.is_none()),
            },
            retired.is_some() ==> retired == Some(lease) && seal.ensures((&lease,), ()),
    {
        if self.retires(alias, uid, scope) {
            seal(&lease);
            Some(lease)
        } else { None }
    }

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
