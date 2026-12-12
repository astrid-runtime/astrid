//! The state protected by the native audit admission ticket mutex.
use vstd::prelude::*;

verus! {

#[derive(Clone)]
pub(super) enum AdmitState {
    Pending,
    Durable,
    Failed(String),
    Abandoned,
}

impl AdmitState {
    /// Only the first settlement may replace the pending state.
    pub(super) fn settle(&self, result: Result<(), String>) -> (next: Option<Self>)
        ensures next == if self is Pending {
            Some(match result { Ok(()) => Self::Durable, Err(error) => Self::Failed(error) })
        } else { None },
    {
        match self {
            Self::Pending => Some(match result {
                Ok(()) => Self::Durable,
                Err(error) => Self::Failed(error),
            }),
            _ => None,
        }
    }

    /// A timeout races the writer under the same mutex.
    pub(super) fn abandon(&self) -> (next: Option<Self>)
        ensures next == if self is Pending { Some(Self::Abandoned) } else { None },
    {
        match self {
            Self::Pending => Some(Self::Abandoned),
            _ => None,
        }
    }
}

pub(super) enum BatchOutcome<E> {
    Complete,
    WrongCount,
    Failed(E),
}

/// Require exactly one successful append result per submitted slot.
pub(super) fn batch_outcome<T, E>(results: Vec<Result<T, E>>, expected: usize)
    -> (outcome: BatchOutcome<E>)
    ensures
        (outcome is WrongCount) == (results@.len() != expected),
        (outcome is Complete) == (results@.len() == expected
            && forall|i: int| 0 <= i < results@.len() ==> (#[trigger] results@[i]).is_ok()),
{
    if results.len() != expected {
        return BatchOutcome::WrongCount;
    }
    let ghost original = results@;
    for result in iter: results
        invariant iter.seq() == original, original.len() == expected,
            forall|i: int| 0 <= i < iter.index() ==> (#[trigger] original[i]).is_ok(),
    {
        if let Err(error) = result {
            assert(original[iter.index()].is_err());
            return BatchOutcome::Failed(error);
        }
    }
    BatchOutcome::Complete
}

/// Advance the HTTP recovery page only after every expected append succeeds.
pub(super) fn reconcile_page<T,E,C,Wrong:FnOnce()->E>(
    results:Vec<Result<T,E>>,expected:usize,cursor:C,wrong:Wrong,
) -> (out:Result<Option<C>,E>)
    requires results@.len() != expected ==> wrong.requires(()),
    ensures
        out.is_ok() == (results@.len() == expected
            && forall|i:int| 0 <= i < results@.len() ==> (#[trigger] results@[i]).is_ok()),
        out matches Ok(next) ==> next == Some(cursor),
        results@.len() != expected ==> (out matches Err(error) && wrong.ensures((),error)),
{
    match batch_outcome(results,expected) {
        BatchOutcome::Complete => Ok(Some(cursor)),
        BatchOutcome::WrongCount => Err(wrong()),
        BatchOutcome::Failed(error) => Err(error),
    }
}

/// Carry the selected log from native reconciliation to producer construction.
#[cfg(not(target_family = "wasm"))]
pub(crate) struct PreparedAudit<L>(L);

#[cfg(not(target_family = "wasm"))]
impl<L> PreparedAudit<L> {
    pub(crate) closed spec fn log(&self) -> L { self.0 }

    pub(crate) fn after_reconcile<E>(log:L,reconciled:Result<(),E>) -> (out:Result<Self,E>)
        ensures match reconciled {
            Err(error) => out == Err(error),
            Ok(()) => out matches Ok(ready) && ready.log() == log,
        },
    {
        reconciled?;
        Ok(Self(log))
    }

    pub(crate) fn into_log(self) -> (log:L)
        ensures log == self.log(),
    { self.0 }
}

/// Only a durable append can acknowledge a completion. A retry can keep the
/// record while releasing its original waiter.
pub(super) fn completion_ack<T, Notify: FnOnce(T)>(
    observer: Option<T>, durable: bool, notify: Notify,
) -> (selected: bool)
    requires
        forall|waiter: T| durable && observer == Some(waiter) ==> notify.requires((waiter,)),
    ensures
        selected == (durable && observer.is_some()),
        forall|waiter: T| selected && observer == Some(waiter) ==> notify.ensures((waiter,), ()),
{
    if !durable { return false; }
    let Some(waiter) = observer else { return false; };
    notify(waiter);
    true
}

}
