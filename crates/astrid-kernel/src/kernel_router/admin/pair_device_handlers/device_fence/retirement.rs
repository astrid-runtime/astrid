//! Retain the retirement subject until both independent fences are ready.
use vstd::prelude::*;

verus! {

pub(super) struct LiveFence<T> {
    subject: T,
    requested: u64,
}

pub(super) struct NativeDurable<T> {
    live: LiveFence<T>,
}

impl<T> LiveFence<T> {
    pub(super) closed spec fn binding(&self) -> (T, u64) {
        (self.subject, self.requested)
    }

    pub(super) fn publish<E, F>(subject: T, requested: u64, publish: F) -> (out: Result<Self, E>)
        where F: FnOnce(&T, u64) -> Result<(), E>,
        requires publish.requires((&subject, requested)),
        ensures match out {
            Ok(live) => live.binding() == (subject, requested)
                && publish.ensures((&subject, requested), Ok(())),
            Err(error) => publish.ensures((&subject, requested), Err(error)),
        },
    {
        publish(&subject, requested)?;
        Ok(Self { subject, requested })
    }

    pub(super) fn native_persisted<E>(self, result: Result<(), E>) -> (out: Result<NativeDurable<T>, E>)
        ensures match result {
            Ok(()) => out matches Ok(ready) && ready.binding() == self.binding(),
            Err(error) => out == Err(error),
        },
    {
        result?;
        Ok(NativeDurable { live: self })
    }
}

impl<T> NativeDurable<T> {
    pub(super) closed spec fn binding(&self) -> (T, u64) {
        self.live.binding()
    }

    pub(super) fn record<'a, R, F>(&'a self, write: F) -> (out: R)
        where F: FnOnce(&'a T, u64) -> R,
        requires write.requires((&self.binding().0, self.binding().1)),
        ensures write.ensures((&self.binding().0, self.binding().1), out),
    {
        write(&self.live.subject, self.live.requested)
    }

    pub(super) fn finish<E, F>(self, durable: Result<u64, E>, publish: F) -> (out: Result<T, E>)
        where F: FnOnce(&T, u64) -> Result<(), E>,
        requires durable matches Ok(epoch) ==> publish.requires((&self.binding().0, epoch)),
        ensures match durable {
            Err(error) => out == Err(error),
            Ok(epoch) => match out {
                Ok(subject) => subject == self.binding().0
                    && publish.ensures((&self.binding().0, epoch), Ok(())),
                Err(error) => publish.ensures((&self.binding().0, epoch), Err(error)),
            },
        },
    {
        publish(&self.live.subject, durable?)?;
        Ok(self.live.subject)
    }
}

/// Authorize removal only with the alias and UID that completed the fences.
#[allow(clippy::ifs_as_logical_ops, reason = "retain the explicit Verus proof terms")]
pub(super) fn same_owner<'a, P, U, A, B>(
    fenced: (&'a P, &'a U), admitted: Option<&'a (P,U)>, alias_eq: A, uid_eq: B,
) -> (allowed: bool)
    where A: FnOnce(&'a P,&'a P)->bool, B: FnOnce(&'a U,&'a U)->bool,
    requires admitted matches Some(target) ==> alias_eq.requires((fenced.0,&target.0))
        && uid_eq.requires((fenced.1,&target.1)),
    ensures match admitted {
        None => !allowed,
        Some(target) => exists |alias_matches: bool|
            #[trigger] alias_eq.ensures((fenced.0,&target.0),alias_matches)
            && (if alias_matches { uid_eq.ensures((fenced.1,&target.1),allowed) } else { !allowed }),
    },
{
    match admitted {
        Some(target) => {
            let alias_matches = alias_eq(fenced.0,&target.0);
            assert(alias_eq.ensures((fenced.0,&target.0),alias_matches));
            if alias_matches { uid_eq(fenced.1,&target.1) } else { false }
        },
        None => false,
    }
}

}
