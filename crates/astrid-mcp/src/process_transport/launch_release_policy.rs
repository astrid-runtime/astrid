//! Order the native launch release after publication of the selected scope.

use vstd::prelude::*;

verus! {

/// The one-byte affirmative release on the otherwise unused MCP stdin.
pub const LINUX_LAUNCH_RELEASE: u8 = 1;

/// The one-byte acknowledgment that the trusted gate holds the selected file.
pub const LINUX_LAUNCH_READY: u8 = 2;

pub(crate) struct GateReady {
    _private: (),
}

/// Turn an exact protocol acknowledgment into permission to proceed.
pub(crate) fn accept_ready<E>(byte: u8, invalid: E) -> (out: Result<GateReady, E>)
    ensures match out {
        Ok(_) => byte == LINUX_LAUNCH_READY,
        Err(error) => error == invalid && byte != LINUX_LAUNCH_READY,
    },
{
    if byte == LINUX_LAUNCH_READY {
        Ok(GateReady { _private: () })
    } else {
        Err(invalid)
    }
}

pub(crate) enum WriteAttempt<E> {
    Interrupted,
    Returned(Result<usize, E>),
}

pub(crate) enum ReleaseError<E> {
    Incomplete,
    Io(E),
}

pub(crate) trait ReleaseSink<E> {
    spec fn writes(&self) -> Seq<(u8, WriteAttempt<E>)>;

    fn write_byte(&mut self, byte: u8) -> (attempt: WriteAttempt<E>)
        ensures final(self).writes() == old(self).writes().push((byte, attempt));
}

pub(crate) open spec fn completed_write<E>(
    events: Seq<(u8, WriteAttempt<E>)>,
    result: Result<(), ReleaseError<E>>,
) -> bool {
    &&& events.len() > 0
    &&& forall|i: int| 0 <= i < events.len() - 1 ==>
        #[trigger] events[i] == (LINUX_LAUNCH_RELEASE, WriteAttempt::Interrupted)
    &&& events.last().0 == LINUX_LAUNCH_RELEASE
    &&& match events.last().1 {
        WriteAttempt::Interrupted => false,
        WriteAttempt::Returned(Ok(n)) =>
            result == if n == 1 { Ok(()) } else { Err(ReleaseError::Incomplete) },
        WriteAttempt::Returned(Err(e)) => result == Err(ReleaseError::Io(e)),
    }
}

// The kernel can interrupt an arbitrary number of consecutive writes.
#[verifier::exec_allows_no_decreases_clause]
pub(crate) fn write_release<E, W: ReleaseSink<E>>(
    sink: &mut W,
) -> (out: Result<(), ReleaseError<E>>)
    ensures
        final(sink).writes().take(old(sink).writes().len() as int) == old(sink).writes(),
        completed_write(final(sink).writes().skip(old(sink).writes().len() as int), out),
{
    let ghost start = sink.writes();
    loop
        invariant
            start == old(sink).writes(),
            start.len() <= sink.writes().len(),
            sink.writes().take(start.len() as int) == start,
            forall|i: int| start.len() <= i < sink.writes().len() ==>
                #[trigger] sink.writes()[i] == (LINUX_LAUNCH_RELEASE, WriteAttempt::Interrupted),
    {
        let ghost previous = sink.writes();
        let attempt = sink.write_byte(LINUX_LAUNCH_RELEASE);
        assert(sink.writes().take(start.len() as int) =~= start);
        let ghost tail = sink.writes().skip(start.len() as int);
        assert(tail =~= previous.skip(start.len() as int).push((LINUX_LAUNCH_RELEASE, attempt)));
        let out = match attempt {
            WriteAttempt::Interrupted => {
                assert forall|i: int| start.len() <= i < sink.writes().len() implies
                    #[trigger] sink.writes()[i] == (LINUX_LAUNCH_RELEASE, WriteAttempt::Interrupted) by {
                    if i < previous.len() {
                        assert(sink.writes()[i] == previous[i]);
                    }
                }
                continue;
            },
            WriteAttempt::Returned(Ok(1)) => Ok(()),
            WriteAttempt::Returned(Ok(_)) => Err(ReleaseError::Incomplete),
            WriteAttempt::Returned(Err(e)) => Err(ReleaseError::Io(e)),
        };
        assert forall|i: int| 0 <= i < tail.len() - 1 implies
            #[trigger] tail[i] == (LINUX_LAUNCH_RELEASE, WriteAttempt::Interrupted) by {
            assert(tail[i] == previous[i + start.len()]);
        }
        assert(completed_write(tail, out));
        return out;
    }
}

#[cfg(verus_keep_ghost)]
pub(crate) enum Step<S, E> {
    Publish(S, Result<(), E>),
    Release(S, Result<(), E>),
}

pub(crate) trait Launch<S, E> {
    spec fn history(&self) -> Seq<Step<S, E>>;

    fn publish(&mut self, scope: &S) -> (out: Result<(), E>)
        ensures final(self).history() == old(self).history().push(Step::Publish(*scope, out));

    fn release(&mut self, scope: &S) -> (out: Result<(), E>)
        ensures final(self).history() == old(self).history().push(Step::Release(*scope, out));
}

pub(crate) fn publish_then_release<S, E, L: Launch<S, E>, B: FnOnce(&S) -> Result<(), E>>(
    launch: &mut L,
    scope: &S,
    _ready: GateReady,
    bind: B,
) -> (out: Result<(), E>)
    requires bind.requires((scope,)),
    ensures exists|bound: Result<(), E>| #[trigger] bind.ensures((scope,), bound)
        && match bound {
            Err(error) => out == Err(error) && final(launch).history() == old(launch).history(),
            Ok(()) => final(launch).history() == old(launch).history().push(Step::Publish(*scope, out))
                && out.is_err()
                || final(launch).history() == old(launch).history()
                    .push(Step::Publish(*scope, Ok(()))).push(Step::Release(*scope, out)),
        },
{
    bind(scope)?;
    launch.publish(scope)?;
    launch.release(scope)
}

/// Admit the exact parked process only at a live lifetime observation.
pub(crate) fn release_if_live<P, R, E, F: FnOnce(P) -> Result<R, E>>(
    process: P,
    live: bool,
    stopped: E,
    release: F,
) -> (out: Result<R, E>)
    requires live ==> release.requires((process,)),
    ensures if live { release.ensures((process,), out) } else { out == Err(stopped) },
{
    if live {
        release(process)
    } else {
        Err(stopped)
    }
}

}
