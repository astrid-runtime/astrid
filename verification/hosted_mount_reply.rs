//! Native mount callback reply binding, framing, and expiry.

#[path = "hosted_mount_reply_expiry.rs"]
mod hosted_mount_reply_expiry;

use crate::storage_callback;
use vstd::prelude::*;

verus! {

fn mount_reply_retains_backend_error<E>(error: E) -> (reply: Result<(), E>)
    ensures reply == Err(error),
{
    storage_callback::render_result(Err::<(), E>(error),
        |value: ()| -> (result: Result<(), E>) ensures result == Ok(value) { Ok(value) },
        |error: E| -> (result: Result<(), E>) ensures result == Err(error) { Err(error) },
    )
}

fn mount_reply_writer_receives_dispatch_lease<L, R>(lease: L, reply: R)
    -> (parts: (L, R))
    ensures parts == (lease, reply),
{
    storage_callback::BoundReply::new(lease, reply).into_parts()
}

// The bound reply selects the matching native serializer without changing
// the correlated response supplied to it.
fn bound_refusal_selects_exact_wire_serializer(
    listener: u64, reply: crate::mount_wire_reply::StorageFilesystemReply,
    version: crate::mount_wire_reply::StorageFilesystemReplyVersion, request: String,
    v1: Result<Vec<u8>,u8>, v2: Result<Vec<u8>,u8>,
) -> (out: (u64, Result<Vec<u8>,u8>))
    requires crate::lease_model::exact_credential_refusal(reply, version, request),
    ensures out == (listener, match version {
        crate::mount_wire_reply::StorageFilesystemReplyVersion::V1 => v1,
        crate::mount_wire_reply::StorageFilesystemReplyVersion::V2 => v2,
    }),
{
    use crate::mount_wire_reply::{StorageFilesystemReply,StorageFilesystemResponseV1,StorageFilesystemResponseV2};
    let (bound, envelope) = mount_reply_writer_receives_dispatch_lease(listener,reply);
    let encoded = envelope.serialize_with(
        |frame: StorageFilesystemResponseV1| -> (bytes: Result<Vec<u8>,u8>)
            requires envelope == StorageFilesystemReply::V1(frame)
            ensures bytes == v1
        { v1 },
        |frame: StorageFilesystemResponseV2| -> (bytes: Result<Vec<u8>,u8>)
            requires envelope == StorageFilesystemReply::V2(frame)
            ensures bytes == v2
        { v2 },
    );
    (bound,encoded)
}

// A framing failure or a serializer error cannot produce a frame. Success
// binds the bytes from the selected serializer to the computed prefix.
fn bound_refusal_frames_selected_serializer_output(
    listener: u64, reply: crate::mount_wire_reply::StorageFilesystemReply,
    version: crate::mount_wire_reply::StorageFilesystemReplyVersion, request: String,
    v1: Result<Vec<u8>,u8>, v2: Result<Vec<u8>,u8>, limit: usize,
) -> (out: Result<(u64,[u8;4],Vec<u8>),u8>)
    requires crate::lease_model::exact_credential_refusal(reply, version, request),
    ensures match if version is V1 { v1 } else { v2 } {
        Err(error) => out == Err(error),
        Ok(body) => if body@.len() > limit || body@.len() > u32::MAX as int {
            out == Err(0)
        } else {
            out matches Ok((bound,prefix,framed)) && bound == listener
                && body@ == framed@ && prefix@ == storage_callback::frame_prefix(body@.len() as u32)
        },
    },
{
    let (bound, encoded) = bound_refusal_selects_exact_wire_serializer(
        listener,reply,version,request,v1,v2,
    );
    let body = encoded?;
    match storage_callback::prepare_reply_frame(body,limit) {
        Ok((prefix,framed)) => Ok((bound,prefix,framed)),
        Err(_) => Err(0),
    }
}

fn v1_v2_mount_reply_expiry_policy_agrees(
    outcome: crate::mount_wire_reply::StorageFilesystemOutcomeV1, stale: &str,
) -> (requires_live: bool)
    ensures requires_live == !(outcome matches crate::mount_wire_reply::StorageFilesystemOutcomeV1::Failure(error)
        && error.code@ == "stale-lease"@ && error.message@ == stale@),
{
    let original = outcome.requires_live_lease(stale);
    let converted = outcome.into_v2(|_| String::new()).requires_live_lease(stale);
    assert(converted == original);
    converted
}

fn v2_mount_reply_preserves_written_length(length: u64)
    -> (reply: crate::mount_wire_reply::StorageFilesystemOutcomeV2)
    ensures reply == crate::mount_wire_reply::StorageFilesystemOutcomeV2::Success(
        crate::mount_wire_reply::StorageFilesystemSuccessV2::Written(length)),
{
    use crate::mount_wire_reply::*;
    StorageFilesystemOutcomeV1::Success(StorageFilesystemSuccessV1::Written(length))
        .into_v2(|_| String::new())
}

// The transport cannot claim body bytes were written while the prefix
// remains the only offered slice, even if the combined frame is larger.
fn first_mount_reply_write_rejects_overrun<'a>(
    prefix: &'a [u8; 4], body: &'a [u8], written: usize,
) -> (result: Result<storage_callback::ReplyCursor<'a>, storage_callback::ReplyWriteError>)
    requires written > 4,
    ensures result matches Err(storage_callback::ReplyWriteError::Overrun),
{
    storage_callback::ReplyCursor::new(prefix, body).accept_write(written)
}

// An accepted count consumes the leading bytes of the slice offered to the
// transport. Resume from the checked suffix on each subsequent write.
pub(super) fn mount_reply_write_trace(prefix: &[u8; 4], body: &[u8], counts: &[usize])
    -> (result: Option<(bool, Ghost<Seq<u8>>)>)
    ensures result matches Some((complete, sent)) ==>
        sent@ == (prefix@ + body@).take(sent@.len() as int)
            && sent@.len() <= prefix@.len() + body@.len()
            && (complete <==> sent@ == prefix@ + body@),
{
    let mut cursor = storage_callback::ReplyCursor::new(prefix, body);
    let ghost frame = prefix@ + body@;
    let ghost mut sent = Seq::<u8>::empty();
    for index in 0..counts.len()
        invariant sent + cursor.remaining() == frame,
    {
        let offered = cursor.next()?;
        let count = counts[index];
        let ghost previous = cursor.remaining();
        let Ok(advanced) = cursor.accept_write(count) else { return None; };
        assert(count <= offered.len());
        assert(offered@.len() == offered.len());
        assert(offered@.len() <= previous.len());
        assert(offered@ == previous.take(offered.len() as int));
        assert forall|i: int| 0 <= i < count implies offered@[i] == previous[i] by {
            assert(offered@[i] == previous.take(offered.len() as int)[i]);
            assert(previous.take(offered.len() as int)[i] == previous[i]);
        }
        assert(offered@.take(count as int) =~= previous.take(count as int));
        assert(previous.take(count as int) + advanced.remaining() =~= previous);
        proof {
            sent = sent + offered@.take(count as int);
            assert(sent + advanced.remaining() =~= frame);
        }
        cursor = advanced;
    }
    let complete = cursor.next().is_none();
    if complete {
        assert(sent =~= frame);
    }
    assert(sent =~= frame.take(sent.len() as int));
    Some((complete, Ghost(sent)))
}

// One transcript entry for each synchronous wake, including Pending and a
// waiter dropped before polling. The native adapters supply these observations.
struct MountReplyRenewal {
    within_idle: bool,
    now: Option<u64>,
    next: Option<(u64,u64)>,
}

pub(crate) struct MountReplyWake<T> {
    renewals: Vec<MountReplyRenewal>,
    cutoff: u64,
    cancelled: bool,
    sealed: bool,
    within_idle: bool,
    now: Option<u64>,
    ready: Option<Result<T,u8>>,
}

impl<T> MountReplyWake<T> {
    pub(crate) closed spec fn seals(&self) -> bool {
        self.sealed
    }

    pub(crate) closed spec fn completion(&self) -> Option<Result<T,u8>> {
        self.ready
    }

    pub(crate) closed spec fn permits(&self) -> bool {
        !self.cancelled && !self.sealed && (storage_callback::ClockObservation {
            within_idle: self.within_idle, now: self.now, expires:self.cutoff,
        }).valid()
    }
}

// Apply all intervening renewals to the same deadline. The native
// adapter supplies the clock comparisons and replacement cutoffs.
fn renew_mount_reply_deadline(
    deadline:&mut storage_callback::IdleDeadline<u64>, renewals:&[MountReplyRenewal],
)
    ensures final(deadline).monotonic.is_some() ==> old(deadline).monotonic.is_some(),
{
    for i in 0..renewals.len()
        invariant deadline.monotonic.is_some() ==> old(deadline).monotonic.is_some(),
    {
        let renewal = &renewals[i];
        deadline.renew(renewal.within_idle,renewal.now,
            || -> (next:Option<(u64,u64)>) ensures next == renewal.next { renewal.next });
    }
}

// Use the production live-reply policy with the same deadline sampler as
// the native mutex adapter. The caller supplies the clock and I/O observations.
fn route_live_mount_reply_poll<T, Poll: FnOnce() -> T>(
    deadline: storage_callback::IdleDeadline<u64>,
    within_idle: bool, now: Option<u64>, poll: Poll,
) -> (out: Option<T>)
    requires poll.requires(()),
    ensures
        out.is_some() == (deadline.monotonic.is_some() && (storage_callback::ClockObservation {
            within_idle, now, expires: deadline.epoch_secs,
        }).valid()),
        out matches Some(value) ==> poll.ensures((), value),
{
    storage_callback::poll_reply(
        true,
        poll,
        |selected: Poll| -> (out: Option<T>)
            requires selected.requires(()),
            ensures
                out.is_some() == (deadline.monotonic.is_some() && (storage_callback::ClockObservation {
                    within_idle, now, expires: deadline.epoch_secs,
                }).valid()),
                out matches Some(value) ==> selected.ensures((), value),
        {
            let mut deadline = deadline;
            deadline.sample_then_poll(
                |_: Option<u64>| -> (reading: (bool, Option<u64>))
                    ensures reading == (within_idle, now),
                { (within_idle, now) },
                selected,
            )
        },
    )
}

// The work fence wraps the sample and synchronous transport operation.
fn poll_mount_reply_wake<T:Copy>(
    gate:&crate::runtime_work_state::State,
    deadline:storage_callback::IdleDeadline<u64>, wake:&MountReplyWake<T>,
) -> (out:Option<(Option<Result<T,u8>>,storage_callback::IdleDeadline<u64>)>)
    ensures out.is_some() == (!gate.parts().0 && wake.permits()
        && wake.cutoff == deadline.epoch_secs && deadline.monotonic.is_some()),
        out matches Some((ready,held)) ==> !gate.parts().0 && wake.permits()
        && deadline.monotonic.is_some() && held.monotonic == deadline.monotonic
        && held.epoch_secs == deadline.epoch_secs && ready == wake.ready,
{
    if wake.cancelled || wake.sealed || wake.cutoff != deadline.epoch_secs { return None; }
    let observed = gate.while_open(|| -> (out:Option<Option<(Option<Result<T,u8>>,storage_callback::IdleDeadline<u64>)>>)
        ensures (out matches Some(Some(_))) == (wake.permits()
            && wake.cutoff == deadline.epoch_secs && deadline.monotonic.is_some()),
            out matches Some(Some((ready,held))) ==> wake.permits()
            && deadline.monotonic.is_some() && held.monotonic == deadline.monotonic
            && held.epoch_secs == deadline.epoch_secs && ready == wake.ready,
    {
        let observed = route_live_mount_reply_poll(
            storage_callback::IdleDeadline {
                monotonic: deadline.monotonic, epoch_secs: deadline.epoch_secs,
            },
            wake.within_idle, wake.now,
            || -> (observed:Option<Result<T,u8>>) ensures observed == wake.ready { wake.ready },
        )?;
        // A successful sample preserves both deadline fields.
        Some(Some((observed,deadline)))
    });
    storage_callback::complete_selected_reply_poll(
        observed,
        || -> (denied:Option<(Option<Result<T,u8>>,storage_callback::IdleDeadline<u64>)>)
            ensures denied.is_none()
        { None },
    )
}

// Count only return values from consumed write observations. A Pending poll
// contributes no bytes. A terminal observation is excluded by the caller.
pub(crate) closed spec fn reply_progress(writes: Seq<MountReplyWake<usize>>, consumed: nat) -> nat
    recommends consumed <= writes.len(),
    decreases consumed,
{
    if consumed == 0 { 0 } else {
        reply_progress(writes, (consumed - 1) as nat)
        + match writes[consumed - 1].ready {
            Some(Ok(count)) => count as nat,
            _ => 0,
        }
    }
}

pub(crate) proof fn empty_reply_progress(writes: Seq<MountReplyWake<usize>>)
    ensures reply_progress(writes, 0) == 0,
{}

// Each wake is gated before it can advance the cursor. The flush uses the
// same gate and deadline even if earlier wakes had already sent every byte.
pub(crate) fn flush_mount_reply_wakes(
    gate: &mut crate::runtime_work_state::State,
    initial_deadline: storage_callback::IdleDeadline<u64>,
    prefix: &[u8; 4], body: &[u8], writes: &[MountReplyWake<usize>], flushes: &[MountReplyWake<()>],
) -> (result: (Result<bool,u8>,Ghost<Seq<u8>>, Ghost<nat>))
    ensures
        result.1@ == (prefix@ + body@).take(result.1@.len() as int),
        result.1@.len() <= (prefix@ + body@).len(),
        result.2@ <= writes@.len(),
        result.1@.len() == reply_progress(writes@, result.2@),
        forall|i: int| 0 <= i < result.2@ ==> (#[trigger] writes@[i]).permits(),
        final(gate).parts().0
            && !old(gate).parts().0
            && (forall|i: int| 0 <= i < writes@.len() ==> !#[trigger] writes@[i].seals())
                ==> result.1@ == prefix@ + body@ && result.2@ == writes@.len(),
        result.0 == Ok(true) ==> result.2@ == writes@.len(),
        result.0 == Ok(true) ==> {
            &&& result.1@ == prefix@ + body@
            &&& !old(gate).parts().0 && !final(gate).parts().0
            &&& initial_deadline.monotonic.is_some()
            &&& flushes@.len() > 0
            &&& forall|i: int| 0 <= i < flushes@.len() ==>
                (#[trigger] flushes@[i]).permits()
                && flushes@[i].completion() == if i + 1 == flushes@.len() { Some(Ok(())) } else { None }
            &&& forall|i: int| 0 <= i < writes@.len()
                ==> (#[trigger] writes@[i]).permits()
                    && !(writes@[i].completion() matches Some(Err(_)))
        },
        result.0 matches Err(error) ==>
            (exists|i:int| 0 <= i < writes@.len()
                && (#[trigger] writes@[i]).permits() && writes@[i].completion() == Some(Err(error)))
            || (exists|i:int| 0 <= i < flushes@.len()
                && (#[trigger] flushes@[i]).permits() && flushes@[i].completion() == Some(Err(error))),
{
    let mut cursor = storage_callback::ReplyCursor::new(prefix,body);
    let mut deadline = initial_deadline;
    let ghost frame = prefix@ + body@;
    let ghost initially_open = !gate.parts().0;
    let ghost mut sent = Seq::<u8>::empty();
    for i in 0..writes.len()
        invariant
            sent + cursor.remaining() == frame,
            frame == prefix@ + body@,
            sent == frame.take(sent.len() as int),
            sent.len() <= frame.len(),
            sent.len() == reply_progress(writes@, i as nat),
            !gate.parts().0 || i == 0,
            initially_open == !old(gate).parts().0,
            initially_open ==> !gate.parts().0,
            deadline.monotonic.is_some() || i == 0,
            deadline.monotonic.is_some() ==> initial_deadline.monotonic.is_some(),
            !gate.parts().0 ==> !old(gate).parts().0,
            forall|j: int| 0 <= j < i ==> (#[trigger] writes@[j]).permits()
                    && !(writes@[j].ready matches Some(Err(_))),
    {
        let wake = &writes[i];
        renew_mount_reply_deadline(&mut deadline,wake.renewals.as_slice());
        if wake.cancelled { return (Ok(false),Ghost(sent),Ghost(i as nat)); }
        if wake.sealed {
            assert(writes@[i as int].seals());
            assert(!(forall|j: int| 0 <= j < writes@.len() ==> !#[trigger] writes@[j].seals()));
            gate.close();
        }
        let Some(offered) = cursor.next() else { return (Ok(false),Ghost(sent),Ghost(i as nat)); };
        let Some((count,held)) = poll_mount_reply_wake(gate,deadline,wake)
        else { return (Ok(false),Ghost(sent),Ghost(i as nat)); };
        deadline = held;
        assert(!wake.sealed);
        assert(wake.permits());
        if let Some(count) = count {
            let count = match count {
                Ok(count) => count,
                Err(error) => return (Err(error),Ghost(sent),Ghost(i as nat)),
            };
            let ghost previous = cursor.remaining();
            let Ok(advanced) = cursor.accept_write(count) else { return (Ok(false),Ghost(sent),Ghost(i as nat)); };
            assert(count <= offered.len());
            assert(offered@.len() == offered.len());
            assert(offered@.len() <= previous.len());
            assert(offered@ == previous.take(offered.len() as int));
            assert forall|j: int| 0 <= j < count implies offered@[j] == previous[j] by {
                assert(offered@[j] == previous.take(offered.len() as int)[j]);
                assert(previous.take(offered.len() as int)[j] == previous[j]);
            }
            assert(offered@.take(count as int) =~= previous.take(count as int));
            assert(previous.take(count as int) + advanced.remaining() =~= previous);
            proof {
                sent = sent + offered@.take(count as int);
                assert(sent + advanced.remaining() =~= frame);
                assert(sent.len() <= frame.len());
                assert(sent =~= frame.take(sent.len() as int));
            }
            cursor = advanced;
        }
        assert(writes@[i as int] == *wake);
        assert(sent.len() == reply_progress(writes@, (i + 1) as nat));
    }
    if cursor.next().is_some() { return (Ok(false),Ghost(sent),Ghost(writes.len() as nat)); }
    assert(sent =~= frame);
    assert(sent =~= (prefix@ + body@).take(sent.len() as int));
    for i in 0..flushes.len()
        invariant
            sent == prefix@ + body@,
            sent.len() == reply_progress(writes@, writes.len() as nat),
            sent == (prefix@ + body@).take(sent.len() as int),
            !gate.parts().0 ==> !old(gate).parts().0,
            deadline.monotonic.is_some() ==> initial_deadline.monotonic.is_some(),
            forall|j: int| 0 <= j < writes@.len()
                ==> (#[trigger] writes@[j]).permits()
                    && !(writes@[j].ready matches Some(Err(_))),
            forall|j: int| 0 <= j < i ==> (#[trigger] flushes@[j]).permits()
                && flushes@[j].ready.is_none(),
    {
        let flush = &flushes[i];
        renew_mount_reply_deadline(&mut deadline,flush.renewals.as_slice());
        if flush.cancelled { return (Ok(false),Ghost(sent),Ghost(writes.len() as nat)); }
        if flush.sealed { gate.close(); }
        let Some((ready,held)) = poll_mount_reply_wake(gate,deadline,flush)
        else { return (Ok(false),Ghost(sent),Ghost(writes.len() as nat)); };
        deadline = held;
        assert(!flush.sealed);
        assert(flush.permits());
        if let Some(completed) = ready {
            let value = match completed {
                Ok(value) => value,
                Err(error) => return (Err(error),Ghost(sent),Ghost(writes.len() as nat)),
            };
            assert(value == ());
            assert(completed == Ok(value));
            assert(flush.ready == Some(completed));
            assert(flushes@[i as int] == *flush);
            if i + 1 != flushes.len() { return (Ok(false),Ghost(sent),Ghost(writes.len() as nat)); }
            assert(!gate.parts().0 && !old(gate).parts().0);
            assert(deadline.monotonic.is_some() && initial_deadline.monotonic.is_some());
            assert(flushes@.len() == flushes.len());
            assert(flushes@[i as int].ready == Some(Ok(())));
            assert forall|j: int| 0 <= j < flushes@.len() implies
                (#[trigger] flushes@[j]).permits()
                    && flushes@[j].ready == if j + 1 == flushes@.len() { Some(Ok(())) } else { None } by {
                if j == i {
                    assert(flushes@[j] == *flush);
                } else {
                    assert(j < i);
                    assert(flushes@[j].ready.is_none());
                }
            }
            assert(sent == prefix@ + body@);
            assert(0 < flushes@.len());
            assert forall|j: int| 0 <= j < writes@.len() implies
                (#[trigger] writes@[j]).permits() && !(writes@[j].ready matches Some(Err(_))) by {
                assert(writes@[j].permits());
            }
            return (Ok(true),Ghost(sent),Ghost(writes.len() as nat));
        }
    }
    (Ok(false),Ghost(sent),Ghost(writes.len() as nat))
}

// Compose version-selected serialization and checked frame preparation with
// the writer's complete trace. The flush belongs to the same bound listener.
fn bound_restart_refusal_flushes_exact_frame<Flush>(
    listener: u64, reply: crate::mount_wire_reply::StorageFilesystemReply,
    version: crate::mount_wire_reply::StorageFilesystemReplyVersion,
    request: String, v1: Result<Vec<u8>,u8>, v2: Result<Vec<u8>,u8>,
    counts: &[usize], limit: usize, gate: &crate::runtime_work_state::State, flush: Flush,
) -> (result: Result<Option<(u64, Ghost<Seq<u8>>)>,u8>)
    where Flush: FnOnce(u64) -> u64,
    requires crate::lease_model::exact_credential_refusal(reply, version, request),
        !gate.parts().0 ==> flush.requires((listener,)),
    ensures match if version is V1 { v1 } else { v2 } {
        Err(error) => result == Err(error),
        Ok(body) => if body@.len() > limit || body@.len() > u32::MAX as int {
            result == Err(0)
        } else {
            result matches Ok(flushed)
                && (gate.parts().0 ==> flushed.is_none())
                && (flushed matches Some((observed, sent)) ==>
                    !gate.parts().0
                    && sent@ == storage_callback::frame_prefix(body@.len() as u32) + body@
                    && flush.ensures((listener,), observed))
        },
    },
{
    let (bound,prefix,body) = bound_refusal_frames_selected_serializer_output(
        listener,reply,version,request,v1,v2,limit,
    )?;
    if gate.while_open(|| ()).is_none() { return Ok(None); }
    let observed = mount_reply_flush_requires_complete_frame(&prefix, body.as_slice(), counts, gate,
        || -> (value: u64)
            requires bound == listener, flush.requires((listener,))
            ensures flush.ensures((listener,), value)
        { flush(bound) });
    if let Some((value,sent)) = observed {
        assert(sent@ == prefix@ + body@);
        assert(flush.ensures((listener,), value));
    }
    Ok(observed)
}

// A credential refusal takes the live-deadline branch in either wire
// version. A complete frame is insufficient to poll the transport at expiry.
fn expired_mount_refusal_cannot_flush<R, Flush>(
    prefix: &[u8; 4], body: &[u8], counts: &[usize],
    gate: &crate::runtime_work_state::State,
    deadline: &mut storage_callback::IdleDeadline<u64>,
    now: Option<u64>, stale: &str, v2: bool, flush: Flush,
) -> (result: Option<R>)
    where Flush: FnOnce() -> R,
    ensures result.is_none(),
        final(deadline).epoch_secs == old(deadline).epoch_secs,
{
    let Some((complete, _)) = mount_reply_write_trace(prefix, body, counts) else {
        return None;
    };
    if !complete || gate.while_open(|| ()).is_none() { return None; }

    let refusal = crate::mount_wire_reply::StorageFilesystemOutcomeV1::unauthorized_credential();
    let requires_live = if v2 {
        v1_v2_mount_reply_expiry_policy_agrees(refusal, stale)
    } else {
        refusal.requires_live_lease(stale)
    };
    if requires_live {
        // The native adapter owns the work mutex and supplies the clock sample.
        deadline.observe_then_poll(false, now, flush)
    } else {
        // This is the native transport's ungated arm for the fixed stale notice.
        assert(false);
        None
    }
}

// The first admitted poll can make partial progress. A later observation
// still controls the next transport poll and cannot refresh the deadline.
fn reply_partial_progress_cannot_bypass_later_expiry(
    prefix: &[u8;4], body: &[u8], progress: usize,
    open: &crate::runtime_work_state::State,
    deadline: &mut storage_callback::IdleDeadline<u64>,
    first_now: Option<u64>, later_now: Option<u64>,
) -> (out: (Ghost<Seq<u8>>, Option<u64>))
    requires !open.parts().0, 0 < progress < 4,
        old(deadline).monotonic.is_some(),
        (storage_callback::ClockObservation {
            within_idle: true, now: first_now, expires: old(deadline).epoch_secs,
        }).valid(),
    ensures out.0@ == (prefix@ + body@).skip(progress as int), out.1.is_none(),
        final(deadline).epoch_secs == old(deadline).epoch_secs,
        final(deadline).monotonic.is_none(),
{
    // The initial live observation admits a write that leaves a prefix suffix.
    let is_open = open.while_open(|| ());
    assert(is_open.is_some());
    let first = deadline.observe_then_poll(true,first_now,
        || -> (written: usize) ensures written == progress { progress },
    );
    assert(first == Some(progress));
    let accepted = first.unwrap();
    let Ok(cursor) = storage_callback::ReplyCursor::new(prefix,body).accept_write(accepted) else {
        assert(false);
        return (Ghost(Seq::empty()),None);
    };
    let ghost remaining = cursor.remaining();
    assert(remaining.len() > 0);
    let is_open = open.while_open(|| ());
    assert(is_open.is_some());
    let later = deadline.observe_then_poll(false,later_now,|| 2u64);
    (Ghost(remaining),later)
}

// Once the complete prefix is sent, the next admitted write advances by
// the reported body count. Expiry then prevents polling the body suffix.
fn reply_body_progress_cannot_bypass_later_expiry(
    prefix: &[u8;4], body: &[u8], progress: usize,
    open: &crate::runtime_work_state::State,
    deadline: &mut storage_callback::IdleDeadline<u64>,
    prefix_now: Option<u64>, body_now: Option<u64>, expired_now: Option<u64>,
) -> (out: (Ghost<Seq<u8>>, Option<u64>))
    requires !open.parts().0, 0 < progress < body@.len(),
        old(deadline).monotonic.is_some(),
        (storage_callback::ClockObservation {
            within_idle: true, now: prefix_now, expires: old(deadline).epoch_secs,
        }).valid(),
        (storage_callback::ClockObservation {
            within_idle: true, now: body_now, expires: old(deadline).epoch_secs,
        }).valid(),
    ensures out.0@ == body@.skip(progress as int), out.1.is_none(),
        final(deadline).epoch_secs == old(deadline).epoch_secs,
        final(deadline).monotonic.is_none(),
{
    let is_open = open.while_open(|| ());
    assert(is_open.is_some());
    let first = deadline.observe_then_poll(true,prefix_now,
        || -> (written: usize) ensures written == 4 { 4 },
    );
    let Ok(cursor) = storage_callback::ReplyCursor::new(prefix,body).accept_write(first.unwrap()) else {
        assert(false);
        return (Ghost(Seq::empty()),None);
    };
    assert(cursor.remaining() =~= body@);
    let Some(offered) = cursor.next() else {
        assert(false);
        return (Ghost(Seq::empty()),None);
    };
    assert(offered@ == body@.take(offered.len() as int));
    let is_open = open.while_open(|| ());
    assert(is_open.is_some());
    let second = deadline.observe_then_poll(true,body_now,
        || -> (written: usize) ensures written == progress { progress },
    );
    let accepted = second.unwrap();
    let Ok(cursor) = cursor.accept_write(accepted) else {
        assert(false);
        return (Ghost(Seq::empty()),None);
    };
    let ghost remaining = cursor.remaining();
    let is_open = open.while_open(|| ());
    assert(is_open.is_some());
    let later = deadline.observe_then_poll(false,expired_now,|| 2u64);
    (Ghost(remaining),later)
}

// An exact fixed stale notice can finish a frame on an expired lease
// only while the listener gate is open. A similar notice remains gated.
fn expired_mount_notice_flushes_only_if_fixed(
    prefix: &[u8;4], body: &[u8], counts: &[usize],
    gate: &crate::runtime_work_state::State,
    code: String, message: String, stale: &str, v2: bool,
) -> (out: Option<(u64, Ghost<Seq<u8>>)>)
    ensures out matches Some((marker,sent)) ==>
        marker == 1 && !gate.parts().0 && code@ == "stale-lease"@ && message@ == stale@
        && sent@ == prefix@ + body@,
        gate.parts().0 || code@ != "stale-lease"@ || message@ != stale@ ==> out.is_none(),
{
    use crate::mount_wire_reply::{StorageFilesystemFailureV1,StorageFilesystemOutcomeV1};
    let notice = StorageFilesystemOutcomeV1::Failure(StorageFilesystemFailureV1 {code,message});
    let requires_live = if v2 {
        v1_v2_mount_reply_expiry_policy_agrees(notice,stale)
    } else {
        notice.requires_live_lease(stale)
    };
    let (complete,sent) = mount_reply_write_trace(prefix,body,counts)?;
    if !complete { return None; }
    let observed = gate.while_open(|| -> (result: Option<u64>)
        ensures result == if requires_live { None } else { Some(1u64) }
    {
        storage_callback::poll_reply(requires_live,
            || -> (marker: u64) ensures marker == 1 { 1 },
            |_| -> (blocked: Option<u64>) ensures blocked.is_none() { None },
        )
    });
    let marker = storage_callback::finish_reply_poll(observed)?;
    Some((marker,sent))
}

/// A committed receipt still needs a bound, live flush after the full frame.
fn flush_committed_mount_reply(
    gate:&crate::runtime_work_state::State, lease:u64, request:u64,
    row:(u64,Result<crate::commit_outcome::CommitOutcome,u64>), selected:u64,
    interrupted:bool, live_at_flush:bool, extent:u64, stale_message:&str,
    prefix:&[u8;4],body:&[u8],counts:&[usize],
) -> (out:Option<((u64,u64,crate::RootState,u64),Ghost<Seq<u8>>)>)
    ensures out matches Some((ack,sent)) ==>
        !gate.parts().0 && live_at_flush && !interrupted && selected == row.0
        && (row.1 matches Ok(receipt) && ack == (lease,request,receipt.binding().0,extent))
        && sent@ == prefix@ + body@,
        gate.parts().0 || !live_at_flush || interrupted || selected != row.0 || row.1.is_err()
            ==> out.is_none(),
{
    let (complete,sent) = mount_reply_write_trace(prefix,body,counts)?;
    if !complete { return None; }
    let ack = crate::lease_model::replay::poll_committed_mount_reply(
        gate,lease,request,row,selected,interrupted,live_at_flush,extent,stale_message,
    )?;
    Some((ack,sent))
}

// Select the decoded journal owner's entry from the retained startup table.
fn recovered_mount_owner_root<P:Ord,D:Fn(&[u8])->Option<P>,C:Fn(&P)->Vec<u8>>(
    loaded:&crate::hosted_recovered_roots::Loaded<P>, name:&[u8], decode:D, recode:C,
    Ghost(owner):Ghost<P>,
) -> (root:Option<crate::RootState>)
    requires
        vstd::std_specs::btree::btree_map_inv(&loaded.roots),
        vstd::laws_cmp::obeys_cmp::<P>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<P>(),
        decode.requires((name,)), recode.requires((&owner,)),
        forall|decoded:Option<P>| #[trigger] decode.ensures((name,),decoded) ==> decoded == Some(owner),
        forall|bytes:Vec<u8>| #[trigger] recode.ensures((&owner,),bytes) ==> bytes@ == name@,
        loaded.roots@ == loaded.history@.map_values(|entry:(crate::RootState,u64)| entry.0),
    ensures root == if loaded.history@.contains_key(owner) {
        Some(loaded.history@[owner].0)
    } else { None },
{
    let Some(key) = crate::journal_history::principal(name,decode,recode) else {
        assert(false);
        unreached()
    };
    match loaded.roots.get(&key) {
        Some(root) => Some(*root),
        None => None,
    }
}

// Frame headers consume bytes even when the payload is empty. Two entries
// in a contiguous scan therefore cannot name the same physical offset.
proof fn mount_scan_offsets_increase(
    calls:Seq<crate::frame_scan::Call>, first:int, last:int,
)
    requires 0 <= first <= last < calls.len(),
        forall|i:int| 0 <= i < calls.len() ==> (#[trigger] calls[i]).0
            == crate::frame_scan::boundary(calls,i as nat,0),
    ensures first < last ==> calls[first].0 < calls[last].0,
    decreases last-first,
{
    if first < last {
        mount_scan_offsets_increase(calls,first,last-1);
        assert(calls[last].0 as int == calls[last-1].0 as int + 52 + calls[last-1].1.len());
    }
}

proof fn select_mount_scan_frame(calls:Seq<crate::frame_scan::Call>,at:u64,body:Seq<u8>)
    -> (index:int)
    requires
        exists|i:int| 0 <= i < calls.len() && (#[trigger] calls[i]).0 == at
            && calls[i].1 == body,
        forall|i:int| 0 <= i < calls.len() ==> (#[trigger] calls[i]).0
            == crate::frame_scan::boundary(calls,i as nat,0),
    ensures 0 <= index < calls.len(), calls[index] == (at,body),
        forall|i:int| 0 <= i < calls.len() && (#[trigger] calls[i]).0 == at ==> i == index,
{
    let index = choose|i:int| 0 <= i < calls.len() && (#[trigger] calls[i]).0 == at
        && calls[i].1 == body;
    assert forall|i:int| 0 <= i < calls.len() && (#[trigger] calls[i]).0 == at
        implies i == index by {
        if i < index {
            mount_scan_offsets_increase(calls,i,index);
        } else if index < i {
            mount_scan_offsets_increase(calls,index,i);
        }
    }
    index
}

// Re-read the selected startup frame at its recorded physical offset.
fn reread_mount_journal_frame<R:crate::frame_repair::FrameReader,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy>(
    reader:&mut R,at:u64,end:u64,limit:u64,hash:H,
    Ghost(call):Ghost<crate::frame_scan::Call>,
) -> (out:Result<crate::frame_repair::ScannedFrame,crate::frame_repair::FrameError<R::Error>>)
    requires
        old(reader).position() == at, end == old(reader).image().len(), call.0 == at,
        crate::frame_scan::authentic(
            old(reader).image(),call.0,call.1,crate::arena_frame::ROOT_MAGIC,
            crate::arena_frame::FRAME_VERSION,limit,hash,
        ),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((crate::arena_frame::ROOT_MAGIC,n,b)),
        forall|a:&[u8],b:&[u8],d:[u8;32],e:[u8;32]| a@==b@ &&
            #[trigger] hash.ensures((crate::arena_frame::ROOT_MAGIC,call.1.len() as u64,a),d) &&
            #[trigger] hash.ensures((crate::arena_frame::ROOT_MAGIC,call.1.len() as u64,b),e) ==> d==e,
    ensures final(reader).target() == old(reader).target(),
        final(reader).image() == old(reader).image(),
        out matches Ok(frame) ==> frame.body@ == call.1
            && frame.end == at as int + 52 + call.1.len()
            && final(reader).position() == frame.end,
        out matches Err(error) ==> error is Io,
{
    use crate::arena_frame::{self,ROOT_MAGIC,FRAME_VERSION};
    let ghost image = reader.image();
    let ghost (body,sum) = choose|body:&[u8],sum:[u8;32]|
        body@ == call.1 && #[trigger] hash.ensures((ROOT_MAGIC,call.1.len() as u64,body),sum)
        && image.subrange(at as int,at as int+52+call.1.len())
            == arena_frame::header_bytes(ROOT_MAGIC,FRAME_VERSION,call.1.len() as u64,sum)+call.1;
    let ghost loc = crate::ArenaLocation {
        offset:at,payload_len:call.1.len() as u64,checksum:sum,
    };
    assert(arena_frame::hashed(hash,ROOT_MAGIC,call.1,sum));
    crate::hosted_acknowledged_root::scan_written(
        reader,at,end,limit,ROOT_MAGIC,hash,Ghost(loc),Ghost(call.1),
    )
}

/// Build, serialize and frame a written reply before admitting its flush.
#[verifier::rlimit(60)]
fn flush_serialized_mount_write<P:Ord,V1,V2,R:crate::frame_repair::FrameReader,
    D:Fn(&[u8])->Option<P>,C:Fn(&P)->Vec<u8>,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy>(
    gate:&mut crate::runtime_work_state::State,
    deadline:storage_callback::IdleDeadline<u64>,lease:u64,correlation:u64,
    row:(u64,Result<crate::commit_outcome::CommitOutcome,u64>),selected:u64,
    interrupted:bool,extent:u64,
    held:crate::ObjectId, observed:Option<crate::ObjectId>,
    prior:crate::RootState,loaded:&crate::hosted_recovered_roots::Loaded<P>,
    Ghost(owner):Ghost<P>,
    decode:D,recode:C,
    reader:&mut R,issued:Option<crate::hosted_acknowledged_root::JournalCommit>,
    scan_limit:u64,hash:H,
    journal:Option<(&[u8],&[u8],crate::root_wire::Scheme)>,
    Ghost(scan):Ghost<(Seq<crate::frame_scan::Call>,Seq<Map<P,(crate::RootState,u64)>>,Seq<u8>)>,
    version:crate::mount_wire_reply::StorageFilesystemReplyVersion,request:String,
    v1:V1,v2:V2,limit:usize,writes:&[MountReplyWake<usize>],flushes:&[MountReplyWake<()>],
) -> (out:(Result<Option<(u64,u64,crate::RootState,u64)>,u8>,Ghost<Seq<u8>>,Result<Option<crate::root_transition::Replay>,crate::frame_repair::FrameError<R::Error>>,Ghost<nat>))
    where V1:FnOnce(crate::mount_wire_reply::StorageFilesystemResponseV1)->Result<Vec<u8>,u8>,
        V2:FnOnce(crate::mount_wire_reply::StorageFilesystemResponseV2)->Result<Vec<u8>,u8>,
    requires
        vstd::std_specs::btree::btree_map_inv(&loaded.roots),
        vstd::laws_cmp::obeys_cmp::<P>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<P>(),
        loaded.roots@ == loaded.history@.map_values(|entry:(crate::RootState,u64)| entry.0),
        forall|name:&[u8]| #[trigger] decode.requires((name,)),
        recode.requires((&owner,)),
        forall|name:&[u8],key:Option<P>| #[trigger] decode.ensures((name,),key)
            && (journal matches Some((_,expected,_)) && name@ == expected@) ==> key == Some(owner),
        forall|bytes:Vec<u8>| #[trigger] recode.ensures((&owner,),bytes)
            && journal.is_some() ==> bytes@ == journal.unwrap().1@,
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((crate::arena_frame::ROOT_MAGIC,n,b)),
        forall|n:u64,a:&[u8],b:&[u8],d:[u8;32],e:[u8;32]| a@==b@ &&
            #[trigger] hash.ensures((crate::arena_frame::ROOT_MAGIC,n,a),d) &&
            #[trigger] hash.ensures((crate::arena_frame::ROOT_MAGIC,n,b),e) ==> d==e,
        journal.is_some() ==> issued.is_some() && row.1 == Ok(issued.unwrap().outcome),
        journal matches Some((body,_,scheme)) ==> {
            let at = issued.unwrap().offset;
            &&& old(reader).target() == issued.unwrap().target@
            &&& old(reader).image() == scan.2
            &&& loaded.journal@ == Some((old(reader).target(),scan.2))
            &&& loaded.end == scan.2.len()
            &&& old(reader).position() == at
            &&& crate::hosted_journal_scan::reconstructs(
                scan.0,scan.1,loaded.history@,scan.2,loaded.end,scan_limit,scheme,decode,recode,hash,
            )
            &&& exists|i:int| 0 <= i < scan.0.len() && (#[trigger] scan.0[i]).0 == at
                && scan.0[i].1 == body@
        },
        journal matches Some((body,name,scheme)) && row.1 matches Ok(receipt) ==>
            name.len() < u64::MAX && body@ == issued.unwrap().payload@
            && issued.unwrap().payload@ == crate::journal_transition::wire(
                name@,scheme,Some(prior),receipt.binding().0,
            ),
        forall|frame:crate::mount_wire_reply::StorageFilesystemResponseV1|
            #[trigger] v1.requires((frame,)),
        forall|frame:crate::mount_wire_reply::StorageFilesystemResponseV2|
            #[trigger] v2.requires((frame,)),
    ensures
        out.3@ <= writes@.len(),
        out.1@.len() == reply_progress(writes@, out.3@),
        forall|i:int| 0 <= i < out.3@ ==> (#[trigger] writes@[i]).permits(),
        out.0 matches Ok(Some(_)) ==> out.3@ == writes@.len(),
        final(reader).target() == old(reader).target(),
        final(reader).image() == old(reader).image(),
        out.2 matches Err(error) ==> error is Io,
        out.2 matches Ok(replay) ==> (replay.is_some() == (journal.is_some() && selected == row.0 && observed == Some(held)
            && (row.1 matches Ok(receipt)
                && receipt.binding().0.generation.value() as int == prior.generation.value() as int + 1))),
        out.2 matches Ok(Some(_)) ==> (journal matches Some((body,_,_))
            && loaded.journal@ == Some((final(reader).target(),scan.2))
            && body@ == issued.unwrap().payload@
            && crate::frame_scan::authentic(
                scan.2,issued.unwrap().offset,body@,crate::arena_frame::ROOT_MAGIC,
                crate::arena_frame::FRAME_VERSION,scan_limit,hash,
            )),
        out.2 matches Ok(Some(_)) ==> (journal matches Some((body,_,_))
            && forall|i:int| 0 <= i < scan.0.len() && (#[trigger] scan.0[i]).0 == issued.unwrap().offset
                ==> scan.0[i].1 == body@),
        out.2 matches Ok(Some(decision)) ==> {
            let recovered = if loaded.history@.contains_key(owner) {
                Some(loaded.history@[owner].0)
            } else { None };
            &&& (decision is Apply) == (recovered == Some(prior))
            &&& (decision is AlreadyPublished) == (recovered == Some(row.1.unwrap().binding().0))
            &&& (decision is Conflict) == (recovered != Some(prior)
                && recovered != Some(row.1.unwrap().binding().0))
        },
        out.0 matches Ok(Some(ack)) ==> {
        &&& !old(gate).parts().0 && !final(gate).parts().0
        &&& !interrupted && selected == row.0
        &&& deadline.monotonic.is_some()
        &&& flushes@.len() > 0
        &&& forall|i: int| 0 <= i < flushes@.len() ==>
            (#[trigger] flushes@[i]).permits()
            && flushes@[i].ready == if i + 1 == flushes@.len() { Some(Ok(())) } else { None }
        &&& forall|i:int| 0 <= i < writes@.len()
            ==> (#[trigger] writes@[i]).permits() && !(writes@[i].ready matches Some(Err(_)))
        &&& row.1 matches Ok(receipt) && ack == (lease,correlation,receipt.binding().0,extent)
    },
        out.1@.len() > 0 ==> {
        &&& !interrupted && selected == row.0 && row.1.is_ok()
        &&& exists|body:Vec<u8>| #![trigger storage_callback::frame_prefix(body@.len() as u32)]
            ({
                let frame = storage_callback::frame_prefix(body@.len() as u32) + body@;
                out.1@ == frame.take(out.1@.len() as int) && out.1@.len() <= frame.len()
                    && (out.0 matches Ok(Some(_)) ==> out.1@ == frame)
                    && body@.len() <= limit && body@.len() <= u32::MAX
            })
            && match version {
                crate::mount_wire_reply::StorageFilesystemReplyVersion::V1 =>
                    v1.ensures((crate::mount_wire_reply::StorageFilesystemResponseV1 {
                        protocol_version:crate::mount_wire_reply::STORAGE_FILESYSTEM_PROTOCOL_V1,
                        request_id:request,
                        outcome:crate::mount_wire_reply::StorageFilesystemOutcomeV1::Success(
                            crate::mount_wire_reply::StorageFilesystemSuccessV1::Written(extent)),
                    },),Ok(body)),
                crate::mount_wire_reply::StorageFilesystemReplyVersion::V2 =>
                    v2.ensures((crate::mount_wire_reply::StorageFilesystemResponseV2 {
                        protocol_version:crate::mount_wire_reply::STORAGE_FILESYSTEM_PROTOCOL_V2,
                        request_id:request,
                        outcome:crate::mount_wire_reply::StorageFilesystemOutcomeV2::Success(
                            crate::mount_wire_reply::StorageFilesystemSuccessV2::Written(extent)),
                    },),Ok(body)),
            }
    },
        out.0 matches Ok(Some(_)) ==> out.1@.len() >= 4,
        interrupted || selected != row.0 || row.1.is_err()
            ==> out.0 == Ok(None) && out.1@.len() == 0,
{
    use crate::mount_wire_reply::{
        StorageFilesystemOutcomeV1,StorageFilesystemReply,StorageFilesystemSuccessV1,
    };
    // Replay consumes durable storage state independently of reply delivery.
    let replay = if selected == row.0 {
        match (row.1,journal,issued) {
            (Ok(receipt),Some((body,name,scheme)),Some(committed)) => {
                assert(loaded.journal@ == Some((reader.target(),scan.2)));
                let at = committed.offset;
                let ghost frame_index = select_mount_scan_frame(scan.0,at,body@);
                proof {
                    assert(crate::frame_scan::authentic(
                        scan.2,at,body@,crate::arena_frame::ROOT_MAGIC,
                        crate::arena_frame::FRAME_VERSION,scan_limit,hash,
                    ));
                }
                let frame = reread_mount_journal_frame(
                    reader,at,loaded.end,scan_limit,hash,Ghost(scan.0[frame_index]),
                );
                match frame {
                    Err(error) => Err(error),
                    Ok(frame) => {
                        let decoded = crate::hosted_acknowledged_root::parse_written(
                            frame.body.as_slice(),name,scheme,Some(prior),receipt.root(),
                        );
                        let recovered = recovered_mount_owner_root(
                            loaded,decoded.principal.as_slice(),decode,recode,Ghost(owner),
                        );
                        Ok(crate::lease_model::replay::mount_root_replay_preserves_the_admitted_transition(
                            held,observed,decoded.expected.unwrap(),receipt,recovered,
                        ))
                    },
                }
            },
            _ => Ok(None),
        }
    } else {
        Ok(None)
    };
    let Some(Ok(receipt)) = crate::lease_model::replay::poll_mount_receipt(selected,row,interrupted)
    else { return (Ok(None),Ghost(Seq::empty()),replay,Ghost(0nat)); };
    let root = receipt.root();
    let ack = storage_callback::acknowledge_write(Ok::<_,u64>(root),extent,
        |committed:crate::RootState,n:u64| -> (out:(crate::RootState,u64))
            ensures out == (committed,n),
        { (committed,n) },
    );
    let Ok((root,written)) = ack else { assert(false); unreached() };
    let reply = StorageFilesystemReply::for_request(
        version,request,StorageFilesystemOutcomeV1::Success(StorageFilesystemSuccessV1::Written(written)),
        |_| String::new(),
    );
    let bound = storage_callback::BoundReply::new(lease,reply);
    let storage_callback::EncodedReply {
        lease:listener,requires_live,prefix,body:framed,
    } = match storage_callback::encode_reply_frame(bound,"stale-lease",v1,v2,limit) {
        Ok(frame) => frame,
        Err(storage_callback::EncodeReplyError::Serialize(error)) =>
            return (Err(error),Ghost(Seq::empty()),replay,Ghost(0nat)),
        Err(storage_callback::EncodeReplyError::Frame(_)) =>
            return (Err(0),Ghost(Seq::empty()),replay,Ghost(0nat)),
    };
    assert(requires_live);
    let (flushed,sent,consumed) = flush_mount_reply_wakes(gate,deadline,&prefix,framed.as_slice(),writes,flushes);
    let ghost frame = storage_callback::frame_prefix(framed@.len() as u32) + framed@;
    assert(frame == prefix@ + framed@);
    assert(sent@ == frame.take(sent@.len() as int));
    let outcome = match flushed {
        Ok(true) => Ok(Some((listener,correlation,root,written))),
        Ok(false) => Ok(None),
        Err(error) => Err(error),
    };
    (outcome,sent,replay,consumed)
}

fn callback_frame_prefix_round_trips(length: usize, limit: usize) -> (accepted: Option<usize>)
    ensures accepted == if length <= limit && length as int <= u32::MAX as int {
        Some(length)
    } else { None },
{
    let Ok(prefix) = storage_callback::reply_frame_prefix(length, limit) else { return None; };
    let accepted = storage_callback::request_frame_length(prefix, limit);
    assert(storage_callback::frame_prefix(length as u32) == prefix@);
    assert((length as u32) as usize == length);
    accepted
}

}

#[path = "hosted_mount_reply_sealed_flush.rs"]
mod sealed_flush;
use sealed_flush::mount_reply_flush_requires_complete_frame;
