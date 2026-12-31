//! Result-bearing mount replies after the lease deadline has closed.
use crate::runtime_work_state::State;
use crate::storage_callback::{self, IdleDeadline};
use vstd::prelude::*;

verus! {

// Route one result-bearing transport poll through the live-lease check.
fn route_live_reply_poll<Poll: FnOnce() -> u64>(live: bool, poll: Poll) -> (routed: Option<u64>)
    requires live ==> poll.requires(()),
    ensures
        routed.is_some() == live,
        routed matches Some(value) ==> poll.ensures((), value),
{
    storage_callback::poll_reply(
        true,
        poll,
        |selected: Poll| -> (out: Option<u64>)
            requires live ==> selected.requires(()),
            ensures
                out.is_some() == live,
                out matches Some(value) ==> selected.ensures((), value),
        { if live { Some(selected()) } else { None } },
    )
}

// The native reply poll samples the deadline inside the open-gate call and
// routes a result-bearing transport poll through the live-lease check. The
// deadline travels by value because this Verus release rejects closures that
// capture a mutable reference. A sealed gate returns without sampling.
//
// Once the deadline has closed, every later clock sample withholds the
// transport poll, which becomes the adapter's terminal denial. The poll
// carries a false precondition, so verifying this theorem shows that no
// later sample can reach it.
fn closed_lease_withholds_every_result_bearing_poll(
    gate: &State,
    deadline: &mut IdleDeadline<u64>,
    denial: u64,
    samples: &[(bool, Option<u64>)],
) -> (refused: usize)
    requires old(deadline).monotonic.is_none(),
    ensures
        refused == samples.len(),
        final(deadline).monotonic.is_none(),
        final(deadline).epoch_secs == old(deadline).epoch_secs,
{
    use crate::storage_callback::{finish_reply_poll, transport_poll_result};
    let ghost initial_epoch = deadline.epoch_secs;
    let mut refused = 0;
    let mut i = 0;
    while i < samples.len()
        invariant
            i <= samples.len(),
            refused == i,
            deadline.monotonic.is_none(),
            deadline.epoch_secs == initial_epoch,
        decreases samples.len() - i,
    {
        let (within_idle, now) = samples[i];
        let cutoff = deadline.monotonic;
        let expires = deadline.epoch_secs;
        let probed = gate.while_open(
            || -> (out: (Option<u64>, IdleDeadline<u64>))
                requires cutoff.is_none(),
                ensures out.0.is_none(), out.1.monotonic.is_none(), out.1.epoch_secs == expires,
            {
                let mut sampled = IdleDeadline { monotonic: cutoff, epoch_secs: expires };
                let live = sampled.observe(within_idle, now);
                assert(!live);
                let routed = route_live_reply_poll(
                    live,
                    || -> (out: u64) requires false { denial },
                );
                (routed, sampled)
            },
        );
        let observed = match probed {
            Some((routed, sampled)) => {
                *deadline = sampled;
                Some(routed)
            },
            None => None,
        };
        let held = finish_reply_poll(observed);
        assert(held.is_none());
        let result = transport_poll_result(held, || -> (out: u64) ensures out == denial {
            denial
        });
        assert(result == denial);
        refused += 1;
        i += 1;
    }
    refused
}

// A live lease with an open gate routes exactly one result-bearing poll and
// leaves its deadline open. The terminal denial is not produced.
fn live_lease_routes_one_result_bearing_poll<Poll: FnOnce() -> u64>(
    gate: &State,
    deadline: &mut IdleDeadline<u64>,
    cutoff: u64,
    expires: u64,
    now: u64,
    poll: Poll,
    denial: u64,
) -> (result: u64)
    requires
        !gate.parts().0,
        old(deadline).monotonic == Some(cutoff),
        old(deadline).epoch_secs == expires,
        now <= expires,
        poll.requires(()),
    ensures
        poll.ensures((), result),
        final(deadline).monotonic == Some(cutoff),
        final(deadline).epoch_secs == expires,
{
    use crate::storage_callback::{finish_reply_poll, transport_poll_result};
    let probed = gate.while_open(
        || -> (out: (Option<u64>, IdleDeadline<u64>))
            ensures
                out.0 matches Some(value) && poll.ensures((), value),
                out.1.monotonic == Some(cutoff),
                out.1.epoch_secs == expires,
        {
            let mut sampled = IdleDeadline { monotonic: Some(cutoff), epoch_secs: expires };
            let live = sampled.observe(true, Some(now));
            assert(live);
            let routed = route_live_reply_poll(live, poll);
            (routed, sampled)
        },
    );
    let Some((routed, sampled)) = probed else {
        assert(false);
        return denial;
    };
    *deadline = sampled;
    let held = finish_reply_poll(Some(routed));
    transport_poll_result(held, || -> (out: u64) ensures out == denial { denial })
}

// Once sealed, the gate withholds even the fixed stale notice. The
// precondition on the probe rules out sampling or polling on this path.
fn sealed_gate_withholds_mount_reply(gate: &State, denial: u64) -> (result: u64)
    requires gate.parts().0,
    ensures result == denial,
{
    let observed = gate.while_open(
        || -> (out: Option<u64>) requires false { None },
    );
    let held = storage_callback::finish_reply_poll(observed);
    storage_callback::transport_poll_result(held, || -> (out: u64) ensures out == denial {
        denial
    })
}

// After a short accepted write, expiry withholds every attempt to send
// the remaining frame. The already-reported progress remains the cursor.
fn expired_reply_keeps_the_unsent_frame<'a>(
    cursor: storage_callback::ReplyCursor<'a>,
    written: usize,
    gate: &State,
    deadline: &mut IdleDeadline<u64>,
    samples: &[(bool, Option<u64>)],
) -> (out: Option<(storage_callback::ReplyCursor<'a>, usize)>)
    requires
        0 < written < cursor.offered_len(),
        old(deadline).monotonic.is_none(),
    ensures
        out matches Some((remaining, refused))
            && remaining.remaining() == cursor.remaining().skip(written as int)
            && remaining.offered_len() == cursor.offered_len() - written
            && refused == samples.len(),
        final(deadline).monotonic.is_none(),
        final(deadline).epoch_secs == old(deadline).epoch_secs,
{
    let Ok(remaining) = cursor.accept_write(written) else {
        assert(false);
        return None;
    };
    let refused = closed_lease_withholds_every_result_bearing_poll(gate, deadline, 0, samples);
    Some((remaining, refused))
}

// A write already admitted before retirement can make short progress.
// After sealing, even a still-live clock cannot authorize its suffix.
fn sealed_reply_keeps_the_unsent_frame<'a>(
    cursor: storage_callback::ReplyCursor<'a>,
    written: usize,
    gate: &State,
    denial: u64,
) -> (out: Option<(storage_callback::ReplyCursor<'a>, u64)>)
    requires
        0 < written < cursor.offered_len(),
        gate.parts().0,
    ensures
        out matches Some((remaining, status))
            && remaining.remaining() == cursor.remaining().skip(written as int)
            && remaining.offered_len() == cursor.offered_len() - written
            && status == denial,
{
    let Ok(remaining) = cursor.accept_write(written) else {
        assert(false);
        return None;
    };
    let status = sealed_gate_withholds_mount_reply(gate, denial);
    Some((remaining, status))
}

// Prove the same interleaving at any cursor position, including a partial
// prefix. The count is admitted under the gate, then accounted for locally.
fn seal_after_one_live_reply_segment<'a>(
    cursor: storage_callback::ReplyCursor<'a>,
    written: usize,
    gate: &mut State,
    deadline: &mut IdleDeadline<u64>,
    cutoff: u64,
    expires: u64,
    now: u64,
    denial: u64,
    seal_before_accounting: bool,
) -> (out: Option<(storage_callback::ReplyCursor<'a>, u64)>)
    requires
        !old(gate).parts().0,
        old(deadline).monotonic == Some(cutoff),
        old(deadline).epoch_secs == expires,
        now <= expires,
        0 < written <= cursor.offered_len(), cursor.remaining().len() > 0,
    ensures
        out matches Some((remaining, status))
            && remaining.remaining() == cursor.remaining().skip(written as int)
            && status == denial,
        final(gate).parts() == (true, old(gate).parts().1),
        final(deadline).monotonic == Some(cutoff),
        final(deadline).epoch_secs == expires,
{
    let Some(offered) = cursor.next() else {
        assert(false);
        return None;
    };
    let count = live_lease_routes_one_result_bearing_poll(
        gate, deadline, cutoff, expires, now,
        || -> (accepted: u64)
            requires written <= offered.len(),
            ensures accepted == written,
        { written as u64 },
        denial,
    );
    if seal_before_accounting {
        gate.close();
    }
    let Ok(remaining) = cursor.accept_write(count as usize) else {
        assert(false);
        return None;
    };
    if !seal_before_accounting {
        gate.close();
    }
    Some((remaining, sealed_gate_withholds_mount_reply(gate, denial)))
}

spec fn accepted_reply_bytes(progress: Seq<Option<usize>>, count: nat) -> nat
    decreases count,
{
    if count == 0 { 0 } else {
        accepted_reply_bytes(progress, (count - 1) as nat)
            + progress[count as int - 1].unwrap_or(0) as nat
    }
}

// Account for a prefix of live transport polls. Pending consumes a poll
// without advancing the cursor. Zero and overrun terminate the trace.
fn seal_after_reply_poll_trace<'a>(
    original: storage_callback::ReplyCursor<'a>,
    progress: &[Option<usize>],
    gate: &mut State,
    deadline: &mut IdleDeadline<u64>,
    cutoff: u64,
    expires: u64,
    now: u64,
    denial: u64,
) -> (out: (storage_callback::ReplyCursor<'a>, usize, usize, u64))
    requires
        !old(gate).parts().0,
        old(deadline).monotonic == Some(cutoff),
        old(deadline).epoch_secs == expires,
        now <= expires,
    ensures
        out.1 <= original.remaining().len(),
        out.0.remaining() == original.remaining().skip(out.1 as int),
        out.2 <= progress.len(),
        out.1 == accepted_reply_bytes(progress@, out.2 as nat),
        out.3 == denial,
        final(gate).parts() == (true, old(gate).parts().1),
        final(deadline).monotonic == Some(cutoff),
        final(deadline).epoch_secs == expires,
{
    let mut cursor = original;
    let mut written = 0usize;
    let mut index = 0usize;
    while index < progress.len()
        invariant
            index <= progress.len(),
            written <= original.remaining().len(),
            written == accepted_reply_bytes(progress@, index as nat),
            cursor.remaining() == original.remaining().skip(written as int),
            !gate.parts().0, gate.parts().1 == old(gate).parts().1,
            deadline.monotonic == Some(cutoff), deadline.epoch_secs == expires,
            now <= expires,
        decreases progress.len() - index,
    {
        let Some(offered) = cursor.next() else { break; };
        let outcome = progress[index];
        let polled = live_lease_routes_one_result_bearing_poll(
            gate, deadline, cutoff, expires, now,
            || -> (accepted: u64)
                ensures accepted == outcome.unwrap_or(0),
            { outcome.unwrap_or(0) as u64 },
            denial,
        ) as usize;
        if outcome.is_none() {
            assert(accepted_reply_bytes(progress@, (index + 1) as nat) == written);
            index += 1;
            continue;
        }
        let accepted = polled;
        if accepted == 0 || accepted > offered.len() { break; }
        let Some(total) = written.checked_add(accepted) else { break; };
        let Ok(advanced) = cursor.accept_write(accepted) else {
            assert(false);
            return unreached();
        };
        assert(advanced.remaining() =~= original.remaining().skip(total as int));
        cursor = advanced;
        assert(accepted_reply_bytes(progress@, (index + 1) as nat) == total);
        written = total;
        index += 1;
    }
    gate.close();
    (cursor, written, index, sealed_gate_withholds_mount_reply(gate, denial))
}

// Both writes poll while live. Seal may interleave with local accounting
// of the body count, but the next transport poll is denied either way.
fn seal_after_live_prefix_and_body_write(
    prefix: &[u8; 4],
    body: &[u8],
    gate: &mut State,
    deadline: &mut IdleDeadline<u64>,
    cutoff: u64,
    expires: u64,
    now: u64,
    denial: u64,
    seal_before_accounting: bool,
) -> (out: Option<(Ghost<Seq<u8>>, u64)>)
    requires
        !old(gate).parts().0,
        old(deadline).monotonic == Some(cutoff),
        old(deadline).epoch_secs == expires,
        now <= expires,
        body@.len() > 1,
    ensures
        out matches Some((suffix, status)) && suffix@ == body@.skip(1) && status == denial,
        final(gate).parts() == (true, old(gate).parts().1),
        final(deadline).monotonic == Some(cutoff),
        final(deadline).epoch_secs == expires,
{
    let cursor = storage_callback::ReplyCursor::new(prefix, body);
    let Some(prefix_slice) = cursor.next() else {
        assert(false);
        return None;
    };
    assert(prefix_slice@ =~= prefix@);
    let prefix_written = live_lease_routes_one_result_bearing_poll(
        gate, deadline, cutoff, expires, now,
        || -> (out: u64)
            requires prefix_slice@ == prefix@,
            ensures out == 4,
        { prefix_slice.len() as u64 },
        denial,
    );
    let Ok(cursor) = cursor.accept_write(prefix_written as usize) else {
        assert(false);
        return None;
    };
    assert(cursor.offered_len() == body@.len());
    let Some((cursor, status)) = seal_after_one_live_reply_segment(
        cursor, 1, gate, deadline, cutoff, expires, now, denial, seal_before_accounting,
    ) else {
        assert(false);
        return None;
    };
    assert(cursor.remaining() == body@.skip(1));
    Some((Ghost(cursor.remaining()), status))
}

}
