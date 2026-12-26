//! Sequence the four steps of a replacement route handoff.

use vstd::prelude::*;

verus! {

pub(super) fn handoff<P, N, State, Retire, Cancel, Resume, Publish>(
    previous: P,
    replacement: N,
    retire: Retire,
    cancel: Cancel,
    resume: Resume,
    publish: Publish,
) -> (out: (P, N, State))
    where
        Retire: FnOnce(&P) -> State,
        Cancel: FnOnce(&P, State) -> State,
        Resume: FnOnce(&N, State) -> State,
        Publish: FnOnce(&N, State) -> State,
    requires
        retire.requires((&previous,)),
        forall|r: State| #[trigger] retire.ensures((&previous,), r)
            ==> cancel.requires((&previous, r)),
        forall|r: State, c: State| #[trigger] cancel.ensures((&previous, r), c)
            ==> resume.requires((&replacement, c)),
        forall|c: State, v: State| #[trigger] resume.ensures((&replacement, c), v)
            ==> publish.requires((&replacement, v)),
    ensures
        out.0 == previous,
        out.1 == replacement,
        exists|r: State, c: State, v: State|
            retire.ensures((&previous,), r)
                && cancel.ensures((&previous, r), c)
                && resume.ensures((&replacement, c), v)
                && publish.ensures((&replacement, v), out.2),
{
    let retired = retire(&previous);
    let ghost retire_result = retired;
    let cancelled = cancel(&previous, retired);
    let ghost cancel_result = cancelled;
    let resumed = resume(&replacement, cancelled);
    let ghost resume_result = resumed;
    let published = publish(&replacement, resumed);
    assert(retire.ensures((&previous,), retire_result));
    assert(cancel.ensures((&previous, retire_result), cancel_result));
    assert(resume.ensures((&replacement, cancel_result), resume_result));
    assert(publish.ensures((&replacement, resume_result), published));
    (previous, replacement, published)
}

/// Construct the restart hook using the handle returned by publication.
pub(super) fn notify_installed<'a, N, R, Notify: FnOnce(&'a N) -> R>(
    installed: &'a N, notify: Notify,
) -> (out: R)
    requires notify.requires((installed,)),
    ensures notify.ensures((installed,), out),
{
    notify(installed)
}

}
