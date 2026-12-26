//! Compose partial transport progress with the mount lease fence.
use crate::runtime_work_state::State;
use vstd::prelude::*;

verus! {

// A successful prefix poll accepted by the transport does not authorize
// another poll for the body after this lease's fence has closed.
fn seal_between_reply_polls<T, U, P: FnOnce() -> T, B: FnOnce() -> U>(
    state: &mut State, prefix: P, body: B,
) -> (result: Option<T>)
    requires !old(state).parts().0, prefix.requires(()),
    ensures final(state).parts() == (true, old(state).parts().1),
        result matches Some(value) && prefix.ensures((), value),
{
    let prefix_result = state.while_open(prefix);
    state.close();
    let body_result = state.while_open(body);
    assert(body_result.is_none());
    prefix_result
}

// Exercise the actual frame cursor with a partially accepted prefix, then
// close the same work gate before offering another part or flushing.
fn seal_after_mount_reply_progress<T, W, F>(
    state: &mut State, prefix: &[u8; 4], body: &[u8], written: usize,
    write: W, flush: F,
) -> (result: Option<(Option<T>, Option<T>)>)
    where W: FnOnce(&[u8]) -> T, F: FnOnce() -> T,
    requires !old(state).parts().0, 0 < written <= 4,
        forall|bytes: &[u8]| write.requires((bytes,)),
    ensures final(state).parts() == (true, old(state).parts().1),
        result == Some((None, None)),
{
    let cursor = crate::storage_callback::ReplyCursor::new(prefix, body);
    assert(cursor.offered_len() == 4);
    let advanced = cursor.advance(written);
    state.close();
    let remaining = advanced?.next();
    let write_result = match remaining {
        Some(bytes) => state.while_open(|| write(bytes)),
        None => None,
    };
    let flush_result = state.while_open(flush);
    Some((write_result, flush_result))
}

// A write result belongs to the exact slice offered while the gate was
// held. Sealing before local cursor accounting does not discard that result.
fn account_mount_write_across_seal<'a, Write, Next>(
    gate: &mut State, cursor: crate::storage_callback::ReplyCursor<'a>,
    write: Write, next: Next, seal_before_accounting: bool,
) -> (out: Option<crate::storage_callback::ReplyCursor<'a>>)
    where Write: FnOnce(&'a [u8]) -> usize, Next: FnOnce() -> (),
    requires
        !old(gate).parts().0,
        forall|bytes: &'a [u8]| bytes@ == cursor.remaining().take(cursor.offered_len() as int)
            && bytes@.len() == cursor.offered_len() ==> write.requires((bytes,)),
    ensures
        final(gate).parts() == (true, old(gate).parts().1),
        cursor.remaining().len() > 0 ==> exists|bytes: &'a [u8], count: usize|
            #[trigger] write.ensures((bytes,), count)
            && bytes@ == cursor.remaining().take(cursor.offered_len() as int)
            && bytes@.len() == cursor.offered_len()
            && out.is_some() == (0 < count <= bytes@.len()),
        out matches Some(advanced) ==> exists|bytes: &'a [u8], count: usize|
            #[trigger] write.ensures((bytes,), count)
            && bytes@ == cursor.remaining().take(cursor.offered_len() as int)
            && bytes@.len() == cursor.offered_len()
            && 0 < count <= bytes@.len() <= cursor.remaining().len()
            && advanced.remaining() == cursor.remaining().skip(count as int),
{
    let advanced = match cursor.next() {
        None => {
            gate.close();
            None
        },
        Some(offered) => {
            let written = gate.while_open(|| -> (count: usize)
                ensures write.ensures((offered,), count)
            { write(offered) }).unwrap();
            if seal_before_accounting {
                gate.close();
            }
            let advanced = cursor.accept_write(written).ok();
            proof {
                assert(advanced.is_some() == (0 < written <= offered@.len()));
                assert(exists|bytes: &'a [u8], count: usize|
                    #[trigger] write.ensures((bytes,), count)
                    && bytes@ == cursor.remaining().take(cursor.offered_len() as int)
                    && bytes@.len() == cursor.offered_len()
                    && advanced.is_some() == (0 < count <= bytes@.len())) by {
                    assert(write.ensures((offered,), written));
                }
            }
            if !seal_before_accounting {
                gate.close();
            }
            advanced
        },
    };
    let denied = gate.while_open(next);
    assert(denied.is_none());
    advanced
}


// Preserve the accepted prefix when the selected socket closes during
// revocation. The returned bytes describe transport admission before close.
fn close_mount_reply_after_accounting<'a, Write, Close>(
    callbacks: &mut State, connections: &mut State,
    accepted: crate::hosted_mount_listener::AcceptedMountStream,
    cursor: crate::storage_callback::ReplyCursor<'a>,
    write: Write, close: Close, seal_before_accounting: bool,
) -> (out: (Ghost<Seq<u8>>, Option<u64>))
    where Write: FnOnce(u64, &'a [u8]) -> usize, Close: FnOnce(u64) -> u64,
    requires
        !old(callbacks).parts().0,
        !old(connections).parts().0,
        old(connections).parts().1 > 0,
        close.requires((accepted.binding().0,)),
        forall|closed: u64| #[trigger] close.ensures((accepted.binding().0,), closed)
            ==> closed == accepted.binding().0,
        forall|bytes: &'a [u8]| bytes@ == cursor.remaining().take(cursor.offered_len() as int)
            && bytes@.len() == cursor.offered_len() ==> write.requires((accepted.binding().0, bytes)),
    ensures
        final(callbacks).parts() == (true, old(callbacks).parts().1),
        final(connections).parts().0,
        final(connections).parts().1 as int == old(connections).parts().1 as int - 1,
        out.1.is_some() == (old(callbacks).parts().1 == 0 && old(connections).parts().1 == 1),
        out.1 matches Some(closed) ==> closed == accepted.binding().0
            && close.ensures((accepted.binding().0,), closed),
        out.0@ == cursor.remaining().take(out.0@.len() as int),
        out.0@.len() > 0 ==> exists|bytes: &'a [u8], count: usize|
            #[trigger] write.ensures((accepted.binding().0, bytes), count)
            && 0 < count <= bytes@.len()
            && out.0@ == bytes@.take(count as int),
{
    broadcast use vstd::seq::group_seq_lemmas;
    let (stream, _) = accepted.into_parts();
    let poll = |bytes: &'a [u8]| -> (count: usize)
        requires bytes@ == cursor.remaining().take(cursor.offered_len() as int)
            && bytes@.len() == cursor.offered_len(),
        ensures write.ensures((stream, bytes), count),
    { write(stream, bytes) };
    let advanced = account_mount_write_across_seal(
        callbacks, cursor, poll, || (), seal_before_accounting,
    );
    let sent = if let Some(rest) = advanced {
        let ghost prefix = cursor.remaining().take(cursor.remaining().len() - rest.remaining().len());
        proof {
            let (bytes, count) = choose|bytes: &'a [u8], count: usize|
                #[trigger] poll.ensures((bytes,), count)
                && bytes@ == cursor.remaining().take(cursor.offered_len() as int)
                && bytes@.len() == cursor.offered_len()
                && 0 < count <= bytes@.len() <= cursor.remaining().len()
                && rest.remaining() == cursor.remaining().skip(count as int);
            assert(write.ensures((stream, bytes), count));
            let ghost remaining = cursor.remaining();
            assert(rest.remaining().len() == remaining.len() - count);
            assert(prefix =~= remaining.take(count as int));
            assert(prefix.len() == count);
            assert forall|index: int| 0 <= index < count implies prefix[index] == bytes@[index] by {
                assert(prefix[index] == remaining[index]);
                assert(bytes@[index] == remaining[index]);
            }
            assert(prefix =~= bytes@.take(count as int));
            assert(prefix =~= cursor.remaining().take(prefix.len() as int));
        }
        Ghost(prefix)
    } else {
        assert(Seq::<u8>::empty() =~= cursor.remaining().take(0));
        Ghost(Seq::<u8>::empty())
    };
    connections.close();
    let receipt = crate::hosted_mount_listener::close_sealed_mount_reply_connection(
        callbacks, connections, stream, close,
    );
    (sent, receipt)
}


// Close the selected stream after a sequence of guarded writes and flush
// observations. Accepted progress survives the terminal transition.
fn close_live_mount_reply_trace<Close>(
    callbacks: &mut State, connections: &mut State,
    accepted: crate::hosted_mount_listener::AcceptedMountStream,
    deadline: crate::storage_callback::IdleDeadline<u64>,
    frame: &crate::storage_callback::EncodedReply<u64>,
    writes: &[crate::hosted_mount_reply::MountReplyWake<usize>],
    flushes: &[crate::hosted_mount_reply::MountReplyWake<()>],
    close: Close,
) -> (out: (Result<bool, u8>, Ghost<Seq<u8>>, Ghost<nat>, Option<u64>))
    where Close: FnOnce(u64) -> u64,
    requires
        !old(connections).parts().0,
        old(connections).parts().1 > 0,
        frame.requires_live,
        frame.lease == accepted.binding().1,
        close.requires((accepted.binding().0,)),
        forall|closed: u64| #[trigger] close.ensures((accepted.binding().0,), closed)
            ==> closed == accepted.binding().0,
    ensures
        final(callbacks).parts().0,
        final(connections).parts().0,
        final(connections).parts().1 as int == old(connections).parts().1 as int - 1,
        close.ensures((accepted.binding().0,), accepted.binding().0),
        out.3.is_some() == (final(callbacks).parts().1 == 0 && old(connections).parts().1 == 1),
        out.3 matches Some(closed) ==> closed == accepted.binding().0
            && close.ensures((accepted.binding().0,), closed),
        out.1@.len() <= (frame.prefix@ + frame.body@).len(),
        out.1@ == (frame.prefix@ + frame.body@).take(out.1@.len() as int),
        out.2@ <= writes@.len(),
        out.1@.len() == crate::hosted_mount_reply::reply_progress(writes@, out.2@),
        forall|i: int| 0 <= i < out.2@ ==> (#[trigger] writes@[i]).permits(),
        out.0 == Ok(true) ==> out.1@ == frame.prefix@ + frame.body@
            && out.2@ == writes@.len(),
{
    let (stream, _) = accepted.into_parts();
    let (flushed, bytes, consumed) = crate::hosted_mount_reply::flush_mount_reply_wakes(
        callbacks, deadline, &frame.prefix, frame.body.as_slice(), writes, flushes,
    );
    callbacks.close();
    connections.close();
    let drained = crate::hosted_mount_listener::close_sealed_mount_reply_connection(
        callbacks, connections, stream, close,
    );
    (flushed, bytes, consumed, drained)
}


spec fn mount_peer_bytes(chunks: Seq<Seq<u8>>, count: nat) -> Seq<u8>
    recommends count <= chunks.len(),
    decreases count,
{
    if count == 0 {
        Seq::empty()
    } else {
        mount_peer_bytes(chunks, (count - 1) as nat) + chunks[(count - 1) as int]
    }
}

proof fn concatenate_mount_peer_reads(
    frame: Seq<u8>, chunks: Seq<Seq<u8>>, offsets: Seq<int>, count: nat,
)
    requires
        count <= chunks.len(),
        offsets.len() == chunks.len() + 1,
        forall|i: int| 0 <= i < offsets.len() ==> 0 <= #[trigger] offsets[i] <= frame.len(),
        forall|i: int| 0 <= i < chunks.len() ==> {
            let chunk = #[trigger] chunks[i];
            &&& offsets[i + 1] == offsets[i] + chunk.len()
            &&& chunk == frame.subrange(offsets[i], offsets[i + 1])
        },
    ensures
        offsets[0] <= offsets[count as int],
        mount_peer_bytes(chunks, count) == frame.subrange(offsets[0], offsets[count as int]),
    decreases count,
{
    broadcast use vstd::seq::group_seq_lemmas;
    if count == 0 {
        assert(frame.subrange(offsets[0], offsets[0]) =~= Seq::<u8>::empty());
    } else {
        let last = (count - 1) as nat;
        concatenate_mount_peer_reads(frame, chunks, offsets, last);
        assert(offsets[count as int] == offsets[last as int] + chunks[last as int].len());
        assert(chunks[last as int] == frame.subrange(offsets[last as int], offsets[count as int]));
        assert(frame.subrange(offsets[0], offsets[last as int]) + chunks[last as int]
            =~= frame.subrange(offsets[0], offsets[count as int]));
    }
}

// Compose arbitrary peer read fragmentation with the admitted frame prefix.
// The native adapter supplies the successful reads and terminal EOF offset.
proof fn closed_mount_peer_reads_prefix_then_eof(
    admitted: Seq<u8>, frame: Seq<u8>, chunks: Seq<Seq<u8>>,
    offsets: Seq<int>, eof: bool,
)
    requires
        admitted.len() <= frame.len(),
        admitted == frame.take(admitted.len() as int),
        offsets.len() == chunks.len() + 1,
        forall|i: int| 0 <= i < offsets.len() ==> 0 <= #[trigger] offsets[i] <= admitted.len(),
        forall|i: int| 0 <= i < chunks.len() ==> {
            let bytes = #[trigger] chunks[i];
            &&& bytes.len() > 0
            &&& offsets[i + 1] == offsets[i] + bytes.len()
            &&& bytes == admitted.subrange(offsets[i], offsets[i + 1])
        },
        eof ==> offsets[chunks.len() as int] == admitted.len(),
    ensures
        forall|i: int| 0 <= i < chunks.len() ==>
            #[trigger] chunks[i] == frame.subrange(offsets[i], offsets[i + 1]),
        eof ==> frame.subrange(offsets[0], offsets[chunks.len() as int])
            == admitted.skip(offsets[0]),
{
    broadcast use vstd::seq::group_seq_lemmas;
    assert forall|i: int| 0 <= i < chunks.len() implies
        #[trigger] chunks[i] == frame.subrange(offsets[i], offsets[i + 1]) by {
        assert(chunks[i] == admitted.subrange(offsets[i], offsets[i + 1]));
        assert(admitted.subrange(offsets[i], offsets[i + 1])
            =~= frame.subrange(offsets[i], offsets[i + 1]));
    }
    if eof {
        assert(admitted.skip(offsets[0]) =~= frame.subrange(offsets[0], admitted.len() as int));
    }
}

// Correlate the peer observation with the stream closed by the sender.
// The adapter supplies ordered reads, the existing read cursor and the EOF offset.
// A retained peer can have already consumed bytes before the replacement starts.
spec fn mount_peer_drained(
    stream: u64, peer: u64, admitted: Seq<u8>,
    chunks: Seq<Seq<u8>>, offsets: Seq<int>,
) -> bool {
    &&& stream == peer
    &&& offsets.len() == chunks.len() + 1
    &&& offsets[chunks.len() as int] == admitted.len()
    &&& forall|i: int| 0 <= i < offsets.len() ==> 0 <= #[trigger] offsets[i] <= admitted.len()
    &&& forall|i: int| 0 <= i < chunks.len() ==> {
        let bytes = #[trigger] chunks[i];
        &&& bytes.len() > 0
        &&& offsets[i + 1] == offsets[i] + bytes.len()
        &&& bytes == admitted.subrange(offsets[i], offsets[i + 1])
    }
}

spec fn mount_peer_reads_before_restart(
    admitted: Seq<u8>, before: Seq<Seq<u8>>, before_offsets: Seq<int>,
) -> bool {
    &&& before_offsets.len() == before.len() + 1
    &&& before_offsets[0] == 0
    &&& forall|i: int| 0 <= i < before_offsets.len() ==>
        0 <= #[trigger] before_offsets[i] <= admitted.len()
    &&& forall|i: int| 0 <= i < before.len() ==> {
        let bytes = #[trigger] before[i];
        &&& before_offsets[i + 1] == before_offsets[i] + bytes.len()
        &&& bytes == admitted.subrange(before_offsets[i], before_offsets[i + 1])
    }
}

// The same peer may consume bytes on either side of a daemon restart.
// The adapter preserves its cursor across boot. Ordered reads ending at
// EOF reconstruct the admitted prefix, even if either read window is empty.
proof fn mount_peer_reads_across_restart(
    admitted: Seq<u8>, before: Seq<Seq<u8>>, before_offsets: Seq<int>,
    after: Seq<Seq<u8>>, after_offsets: Seq<int>, stream: u64, peer: u64,
)
    requires
        mount_peer_reads_before_restart(admitted, before, before_offsets),
        mount_peer_drained(stream, peer, admitted, after, after_offsets),
        before_offsets[before.len() as int] == after_offsets[0],
    ensures
        stream == peer,
        mount_peer_bytes(before, before.len()) + mount_peer_bytes(after, after.len())
            == admitted,
{
    broadcast use vstd::seq::group_seq_lemmas;
    concatenate_mount_peer_reads(admitted, before, before_offsets, before.len());
    concatenate_mount_peer_reads(admitted, after, after_offsets, after.len());
    let split = after_offsets[0];
    assert(admitted.subrange(0, split) + admitted.subrange(split, admitted.len() as int)
        =~= admitted);
}

fn close_mount_reply_with_peer_eof<Close>(
    callbacks: &mut State, connections: &mut State,
    accepted: crate::hosted_mount_listener::AcceptedMountStream,
    deadline: crate::storage_callback::IdleDeadline<u64>,
    frame: &crate::storage_callback::EncodedReply<u64>,
    writes: &[crate::hosted_mount_reply::MountReplyWake<usize>],
    flushes: &[crate::hosted_mount_reply::MountReplyWake<()>],
    close: Close, Ghost(peer): Ghost<u64>, Ghost(chunks): Ghost<Seq<Seq<u8>>>,
    Ghost(offsets): Ghost<Seq<int>>, Ghost(before): Ghost<Seq<Seq<u8>>>,
    Ghost(before_offsets): Ghost<Seq<int>>,
) -> (out: (Result<bool, u8>, Ghost<Seq<u8>>, Ghost<nat>, Option<u64>))
    where Close: FnOnce(u64) -> u64,
    requires
        !old(connections).parts().0,
        old(connections).parts().1 > 0,
        frame.requires_live,
        frame.lease == accepted.binding().1,
        close.requires((accepted.binding().0,)),
        forall|closed: u64| #[trigger] close.ensures((accepted.binding().0,), closed)
            ==> closed == accepted.binding().0,
    ensures
        final(callbacks).parts().0,
        final(connections).parts().0,
        final(connections).parts().1 as int == old(connections).parts().1 as int - 1,
        out.1@.len() == crate::hosted_mount_reply::reply_progress(writes@, out.2@),
        mount_peer_reads_before_restart(out.1@, before, before_offsets)
            && before_offsets[before.len() as int] == offsets[0]
            && mount_peer_drained(accepted.binding().0, peer, out.1@, chunks, offsets)
            ==> mount_peer_bytes(before, before.len()) + mount_peer_bytes(chunks, chunks.len())
                == out.1@ && close.ensures((accepted.binding().0,), peer),
        mount_peer_drained(accepted.binding().0, peer, out.1@, chunks, offsets)
            ==> {
                let wire = frame.prefix@ + frame.body@;
                &&& close.ensures((accepted.binding().0,), peer)
                &&& wire.subrange(offsets[0], offsets[chunks.len() as int])
                    == out.1@.skip(offsets[0])
                &&& mount_peer_bytes(chunks, chunks.len()) == out.1@.skip(offsets[0])
                &&& forall|i: int| 0 <= i < chunks.len() ==>
                    #[trigger] chunks[i] == wire.subrange(offsets[i], offsets[i + 1])
            },
{
    broadcast use vstd::seq::group_seq_lemmas;
    let ghost stream = accepted.binding().0;
    let result = close_live_mount_reply_trace(
        callbacks, connections, accepted, deadline, frame, writes, flushes, close,
    );
    proof {
        if mount_peer_drained(stream, peer, result.1@, chunks, offsets) {
            let wire = frame.prefix@ + frame.body@;
            assert(result.1@.len() <= wire.len());
            closed_mount_peer_reads_prefix_then_eof(result.1@, wire, chunks, offsets, true);
            assert forall|i: int| 0 <= i < offsets.len() implies
                0 <= #[trigger] offsets[i] <= wire.len() by {
                assert(0 <= offsets[i] <= result.1@.len());
            }
            assert forall|i: int| 0 <= i < chunks.len() implies {
                let chunk = #[trigger] chunks[i];
                &&& chunk == wire.subrange(offsets[i], offsets[i + 1])
                &&& offsets[i + 1] == offsets[i] + chunk.len()
            } by {
                assert(offsets[i + 1] == offsets[i] + chunks[i].len());
            }
            concatenate_mount_peer_reads(wire, chunks, offsets, chunks.len());
            if mount_peer_reads_before_restart(result.1@, before, before_offsets)
                && before_offsets[before.len() as int] == offsets[0] {
                mount_peer_reads_across_restart(
                    result.1@, before, before_offsets, chunks, offsets, stream, peer,
                );
            }
        }
    }
    result
}


}
