//! Keep the authenticated caller across a suspended response body poll.
use vstd::prelude::*;

verus! {
pub(super) struct FramePoll<'a, C> {
    caller: &'a C,
}

impl<'a, C> FramePoll<'a, C> {
    pub(super) closed spec fn subject(self) -> &'a C { self.caller }

    pub(super) fn begin<F: FnOnce(&C) -> bool>(caller: &'a C, check: F) -> (out: Option<Self>)
        requires check.requires((caller,)),
        ensures check.ensures((caller,), out.is_some()),
            out matches Some(poll) ==> poll.subject() == caller,
    {
        if check(caller) { Some(Self { caller }) } else { None }
    }

    pub(super) fn release<T, F: FnOnce(&C) -> bool>(self, frame: T, check: F) -> (out: Option<T>)
        requires check.requires((self.subject(),)),
        ensures check.ensures((self.subject(),), out.is_some()),
            out matches Some(sent) ==> sent == frame,
    {
        if check(self.caller) { Some(frame) } else { None }
    }
}

/// One body poll, including the pending result that hands control back to the executor.
pub(super) enum BodyStep<T> {
    Pending,
    Closed,
    Denied,
    Frame(T),
}

/// Drive a single native poll. A denial is distinct from clean exhaustion of the source.
pub(super) fn drive<C, T, B, N, A>(caller: &C, before: B, next: N, after: A) -> (out: BodyStep<T>)
    where B: FnOnce(&C) -> bool, N: FnOnce() -> BodyStep<T>, A: FnOnce(&C) -> bool,
    requires before.requires((caller,)), next.requires(()), after.requires((caller,)),
    ensures exists|admitted: bool| #[trigger] before.ensures((caller,), admitted)
        && (if !admitted { out is Denied } else {
            exists|step: BodyStep<T>| #[trigger] next.ensures((), step) && match step {
                BodyStep::Pending => out is Pending,
                BodyStep::Closed => out is Closed,
                BodyStep::Denied => out is Denied,
                BodyStep::Frame(frame) => exists|live: bool| #[trigger] after.ensures((caller,), live)
                    && out == if live { BodyStep::Frame(frame) } else { BodyStep::Denied },
            }
        }),
{
    let Some(poll) = FramePoll::begin(caller, before) else { return BodyStep::Denied; };
    let step = next();
    assert(next.ensures((), step));
    match step {
        BodyStep::Frame(frame) => match poll.release(frame, after) {
            Some(frame) => BodyStep::Frame(frame),
            None => BodyStep::Denied,
        },
        other => other,
    }
}
/// Only a first refusal caused by contention may defer the pending frame.
pub(super) fn retry_contention(contended: bool, first_attempt: bool, retained: bool)
    -> (retry: bool)
    ensures retry == (contended && first_attempt && retained),
{
    contended && first_attempt && retained
}

/// A deferred frame must recheck its original caller before another handoff.
pub(super) fn resume_frame<C,T,Live>(caller:&C, frame:T, live:Live)
    -> (step:BodyStep<T>)
    where Live:FnOnce(&C)->bool,
    requires live.requires((caller,)),
    ensures
        step matches BodyStep::Frame(retained) ==> retained==frame && live.ensures((caller,),true),
        step is Denied ==> live.ensures((caller,),false),
        step is Frame || step is Denied,
{
    if live(caller) { BodyStep::Frame(frame) } else { BodyStep::Denied }
}

}
