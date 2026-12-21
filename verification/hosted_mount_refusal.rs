//! Compose mount refusal admission with the native wire envelope and frame.
use crate::runtime_work_state::State;
use vstd::prelude::*;

verus! {

// The refusal branch receives the same permit the gate minted for this lease.
fn read_only_reply_tracks_fresh_lease_admission<'a>(
    gate: &mut State, lease: u64, live: bool, renewed: bool, stale: &'a str,
) -> (reply: (&'static str, &'a str))
    ensures
        (reply.0@ == "read-only"@) == (!old(gate).parts().0 && old(gate).parts().1 < usize::MAX && live && renewed),
        reply.0@ == "read-only"@ || reply.0@ == "stale-lease"@,
        reply.0@ == "stale-lease"@ ==> reply.1@ == stale@,
        reply.0@ == "read-only"@ ==> reply.1@ == "storage mount lease is read-only"@,
        final(gate).parts().0 == old(gate).parts().0,
        final(gate).parts().1 as int == old(gate).parts().1 as int
            + if !old(gate).parts().0 && old(gate).parts().1 < usize::MAX && live { 1int } else { 0int },
{
    let minted = super::mount_gate_mints_only_the_selected_permit(gate,live,lease);
    crate::storage_lease_requester::renew_read_only_reply(
        &lease,
        stale,
        |_selected: &u64| -> (permit: Option<u64>)
            ensures permit == minted
        { minted },
        |selected: &u64, permit: &u64| -> (result: bool)
            requires *selected == *permit
            ensures result == renewed
        { renewed },
    )
}

// Both wire versions preserve the selected refusal and require a live
// deadline exactly when the fresh admission and renewal succeeded.
fn read_only_refusal_retains_wire_policy(
    gate: &mut State, lease: u64, live: bool, renewed: bool, stale: &str,
    request: String, version: crate::mount_wire_reply::StorageFilesystemReplyVersion,
) -> (out: (crate::mount_wire_reply::StorageFilesystemReply, bool))
    ensures
        out.1 == (!old(gate).parts().0 && old(gate).parts().1 < usize::MAX && live && renewed),
        out.1 == out.0.needs_live_lease(stale),
        match version {
            crate::mount_wire_reply::StorageFilesystemReplyVersion::V1 =>
                out.0 matches crate::mount_wire_reply::StorageFilesystemReply::V1(frame)
                    && frame.request_id == request && frame.outcome is Failure,
            crate::mount_wire_reply::StorageFilesystemReplyVersion::V2 =>
                out.0 matches crate::mount_wire_reply::StorageFilesystemReply::V2(frame)
                    && frame.request_id == request && frame.outcome is Failure,
        },
{
    use crate::mount_wire_reply::{StorageFilesystemOutcomeV1, StorageFilesystemReply};
    let (code,message) = read_only_reply_tracks_fresh_lease_admission(gate,lease,live,renewed,stale);
    let outcome = StorageFilesystemOutcomeV1::fixed_mount_refusal(code,message);
    let reply = StorageFilesystemReply::for_request(version,request,outcome,|_| String::new());
    let requires_live = reply.requires_live_lease(stale);
    (reply,requires_live)
}

// The successful frame carries the original lease and the serializer
// output for the selected version and correlated request.
fn encode_read_only_callback_refusal<V1,V2>(
    gate:&mut State, lease:u64, live:bool, renewed:bool, stale:&str,
    request:String, version:crate::mount_wire_reply::StorageFilesystemReplyVersion,
    limit:usize, v1:V1, v2:V2,
) -> (out:Result<crate::storage_callback::EncodedReply<u64>,crate::storage_callback::EncodeReplyError<u8>>)
    where V1:FnOnce(crate::mount_wire_reply::StorageFilesystemResponseV1)->Result<Vec<u8>,u8>,
        V2:FnOnce(crate::mount_wire_reply::StorageFilesystemResponseV2)->Result<Vec<u8>,u8>,
    requires
        forall|frame:crate::mount_wire_reply::StorageFilesystemResponseV1|
            #[trigger] v1.requires((frame,)),
        forall|frame:crate::mount_wire_reply::StorageFilesystemResponseV2|
            #[trigger] v2.requires((frame,)),
    ensures out matches Ok(encoded) ==> {
        &&& encoded.lease == lease
        &&& encoded.requires_live == (!old(gate).parts().0
            && old(gate).parts().1 < usize::MAX && live && renewed)
        &&& encoded.body@.len() <= limit && encoded.body@.len() <= u32::MAX
        &&& encoded.prefix@ == crate::storage_callback::frame_prefix(encoded.body@.len() as u32)
        &&& match version {
            crate::mount_wire_reply::StorageFilesystemReplyVersion::V1 =>
                exists|frame:crate::mount_wire_reply::StorageFilesystemResponseV1|
                    #[trigger] v1.ensures((frame,),Ok(encoded.body))
                    && frame.request_id == request && frame.outcome is Failure,
            crate::mount_wire_reply::StorageFilesystemReplyVersion::V2 =>
                exists|frame:crate::mount_wire_reply::StorageFilesystemResponseV2|
                    #[trigger] v2.ensures((frame,),Ok(encoded.body))
                    && frame.request_id == request && frame.outcome is Failure,
        }
    },
{
    use crate::storage_callback::{BoundReply,encode_reply_frame};
    let (reply,_) = read_only_refusal_retains_wire_policy(gate,lease,live,renewed,stale,request,version);
    encode_reply_frame(BoundReply::new(lease,reply),stale,v1,v2,limit)
}

// A transport poll receives the current slice of the selected frame on
// its issuing lease. The stale notice bypasses only the deadline check.
fn poll_encoded_refusal_slice<R, Poll, Deny>(
    gate:&State, deadline:&mut crate::storage_callback::IdleDeadline<u64>,
    frame:&crate::storage_callback::EncodedReply<u64>,
    cursor:&crate::storage_callback::ReplyCursor<'_>,
    within_idle:bool, now:Option<u64>, poll:Poll, deny:Deny,
) -> (out:R)
    where Poll:FnOnce(u64,&[u8])->R, Deny:FnOnce()->R,
    requires
        cursor.remaining().len() > 0,
        cursor.remaining().len() <= (frame.prefix@ + frame.body@).len(),
        cursor.remaining() == (frame.prefix@ + frame.body@).skip(
            ((frame.prefix@ + frame.body@).len() - cursor.remaining().len()) as int),
        forall|offered:&[u8]|
            offered@ == cursor.remaining().take(cursor.offered_len() as int)
                ==> #[trigger] poll.requires((frame.lease,offered)),
        deny.requires(()),
    ensures
        final(deadline).epoch_secs == old(deadline).epoch_secs,
        (gate.parts().0 || !frame.requires_live) ==>
            final(deadline).monotonic == old(deadline).monotonic,
        gate.parts().0 ==> deny.ensures((),out),
        !gate.parts().0 && !frame.requires_live ==>
            (exists|offered:&[u8]| offered@ == cursor.remaining().take(cursor.offered_len() as int) && #[trigger] poll.ensures((frame.lease,offered),out)),
        !gate.parts().0 && frame.requires_live ==> {
            let live = old(deadline).monotonic.is_some()
                && (crate::storage_callback::ClockObservation {
                    within_idle, now, expires:old(deadline).epoch_secs,
                }).valid();
            &&& final(deadline).monotonic == if live { old(deadline).monotonic } else { None }
            &&& if live { (exists|offered:&[u8]| offered@ == cursor.remaining().take(cursor.offered_len() as int) && #[trigger] poll.ensures((frame.lease,offered),out)) }
                else { deny.ensures((),out) }
        },
{
    use crate::storage_callback::{finish_reply_poll,transport_poll_result};
    let offered = cursor.next().unwrap();
    assert(offered@ == cursor.remaining().take(cursor.offered_len() as int));
    // The native actor holds the work mutex across the guarded callback.
    let open = gate.while_open(|| ()).is_some();
    let observed = if !open { None } else if frame.requires_live {
        Some(deadline.sample_then_poll(
            |_:Option<u64>| -> (sample:(bool,Option<u64>))
                ensures sample == (within_idle,now)
            { (within_idle,now) },
            || -> (value:R)
                ensures poll.ensures((frame.lease,offered),value)
            { poll(frame.lease,offered) },
        ))
    } else {
        Some(Some(poll(frame.lease,offered)))
    };
    transport_poll_result(finish_reply_poll(observed),deny)
}

// After prefix progress, the next poll offers the unsent prefix or, once
// the prefix is complete, the entire body. The same authority gate applies.
fn poll_refusal_after_prefix_progress<R, Poll, Deny>(
    gate:&State, deadline:&mut crate::storage_callback::IdleDeadline<u64>,
    frame:&crate::storage_callback::EncodedReply<u64>, accepted:usize,
    within_idle:bool, now:Option<u64>, poll:Poll, deny:Deny,
) -> (out:R)
    where Poll:FnOnce(u64,&[u8])->R, Deny:FnOnce()->R,
    requires 0 < accepted <= 4,
        accepted == 4 ==> frame.body@.len() > 0,
        deny.requires(()),
        forall|offered:&[u8]| offered@ == (if accepted < 4 { frame.prefix@.skip(accepted as int) } else { frame.body@ })
            ==> #[trigger] poll.requires((frame.lease,offered)),
    ensures gate.parts().0 ==> deny.ensures((),out),
        !gate.parts().0 && !frame.requires_live ==>
            exists|offered:&[u8]| #[trigger] poll.ensures((frame.lease,offered),out)
                && offered@ == (if accepted < 4 { frame.prefix@.skip(accepted as int) } else { frame.body@ }),
{
    use crate::storage_callback::ReplyCursor;
    let cursor = ReplyCursor::new(&frame.prefix,frame.body.as_slice());
    let Ok(remaining) = cursor.accept_write(accepted) else { assert(false); unreached() };
    let ghost all_bytes = frame.prefix@ + frame.body@;
    assert(remaining.remaining() == all_bytes.skip(accepted as int));
    assert(remaining.remaining().len() == all_bytes.len() - accepted);
    assert(remaining.offered_len() == if accepted < 4 { (4 - accepted) as nat } else { frame.body@.len() });
    assert(remaining.remaining().take(remaining.offered_len() as int)
        =~= (if accepted < 4 { frame.prefix@.skip(accepted as int) } else { frame.body@ }));
    poll_encoded_refusal_slice(gate,deadline,frame,&remaining,within_idle,now,poll,deny)
}


// The body cursor retains only unaccepted bytes. Expiry and sealing
// still govern the next poll after a previously authorized short write.
fn poll_refusal_after_body_progress<R, Poll, Deny>(
    gate:&State, deadline:&mut crate::storage_callback::IdleDeadline<u64>,
    frame:&crate::storage_callback::EncodedReply<u64>, accepted:usize,
    within_idle:bool, now:Option<u64>, poll:Poll, deny:Deny,
) -> (out:R)
    where Poll:FnOnce(u64,&[u8])->R, Deny:FnOnce()->R,
    requires 0 < accepted < frame.body@.len(),
        deny.requires(()),
        forall|offered:&[u8]| offered@ == frame.body@.skip(accepted as int)
            ==> #[trigger] poll.requires((frame.lease,offered)),
    ensures
        final(deadline).epoch_secs == old(deadline).epoch_secs,
        gate.parts().0 ==> deny.ensures((),out),
        !gate.parts().0 ==> {
            let live = old(deadline).monotonic.is_some()
                && (crate::storage_callback::ClockObservation {
                    within_idle, now, expires:old(deadline).epoch_secs,
                }).valid();
            if !frame.requires_live || live {
                exists|offered:&[u8]| #[trigger] poll.ensures((frame.lease,offered),out)
                    && offered@ == frame.body@.skip(accepted as int)
            } else {
                deny.ensures((),out)
            }
        },
{
    use crate::storage_callback::ReplyCursor;
    let cursor = ReplyCursor::new(&frame.prefix,frame.body.as_slice());
    let Ok(body) = cursor.accept_write(4) else { assert(false); unreached() };
    assert(body.remaining() =~= frame.body@);
    let Ok(suffix) = body.accept_write(accepted) else { assert(false); unreached() };
    let ghost all_bytes = frame.prefix@ + frame.body@;
    assert(suffix.remaining() =~= all_bytes.skip(4 + accepted as int));
    assert(suffix.remaining().len() == all_bytes.len() - (4 + accepted as int));
    assert(suffix.offered_len() == suffix.remaining().len());
    assert(suffix.remaining() == frame.body@.skip(accepted as int));
    assert(suffix.remaining().take(suffix.offered_len() as int)
        =~= frame.body@.skip(accepted as int));
    poll_encoded_refusal_slice(gate,deadline,frame,&suffix,within_idle,now,poll,deny)
}


// Completion of the exact frame is necessary but the flush itself
// still requires authority. A denied flush cannot produce a receipt.
fn flush_encoded_mount_refusal<R, Flush>(
    gate:&State, deadline:&mut crate::storage_callback::IdleDeadline<u64>,
    frame:&crate::storage_callback::EncodedReply<u64>, counts:&[usize],
    within_idle:bool, now:Option<u64>, flush:Flush,
) -> (out:Option<(R,Ghost<Seq<u8>>)>)
    where Flush:FnOnce(u64)->R,
    requires flush.requires((frame.lease,)),
    ensures
        final(deadline).epoch_secs == old(deadline).epoch_secs,
        gate.parts().0 ==> out.is_none(),
        out matches Some((result,flushed)) ==> flushed@ == frame.prefix@ + frame.body@
            && !gate.parts().0
            && (!frame.requires_live || old(deadline).monotonic.is_some()
                && (crate::storage_callback::ClockObservation {
                    within_idle, now, expires:old(deadline).epoch_secs,
                }).valid())
            && flush.ensures((frame.lease,),result),
{
    use crate::storage_callback::finish_reply_poll;
    let Some((complete,sent)) = crate::hosted_mount_reply::mount_reply_write_trace(
        &frame.prefix,frame.body.as_slice(),counts,
    ) else { return None; };
    if !complete { return None; }
    assert(sent@ == frame.prefix@ + frame.body@);
    let open = gate.while_open(|| ()).is_some();
    let observed = if !open { None } else if frame.requires_live {
        Some(deadline.sample_then_poll(
            |_:Option<u64>| -> (sample:(bool,Option<u64>))
                ensures sample == (within_idle,now)
            { (within_idle,now) },
            || -> (result:R) ensures flush.ensures((frame.lease,),result)
            { flush(frame.lease) },
        ))
    } else {
        Some(Some(flush(frame.lease)))
    };
    let result = finish_reply_poll(observed)?;
    Some((result,sent))
}


// Fixed stale notices still need an open gate at every successful write
// and at flush. The observations come from the native work mutex.
fn flush_stale_refusal_after_gated_writes<R, Flush>(
    gate:&State, deadline:&mut crate::storage_callback::IdleDeadline<u64>,
    frame:&crate::storage_callback::EncodedReply<u64>, writes:&[(bool,usize)], flush:Flush,
) -> (out:Option<(R,Ghost<Seq<u8>>)>)
    where Flush:FnOnce(u64)->R,
    requires !frame.requires_live, flush.requires((frame.lease,)),
    ensures
        final(deadline).epoch_secs == old(deadline).epoch_secs,
        gate.parts().0 ==> out.is_none(),
        out matches Some((value,bytes)) ==> !gate.parts().0
            && bytes@ == frame.prefix@ + frame.body@
            && (forall|i:int| 0 <= i < writes@.len() ==> (#[trigger] writes@[i]).0)
            && flush.ensures((frame.lease,),value),
{
    let mut counts = Vec::new();
    for i in 0..writes.len()
        invariant
            counts@.len() == i,
            forall|j:int| 0 <= j < i ==> (#[trigger] writes@[j]).0
                && counts@[j] == writes@[j].1,
    {
        let (open,accepted) = writes[i];
        if !open { return None; }
        counts.push(accepted);
    }
    flush_encoded_mount_refusal(gate,deadline,frame,counts.as_slice(),false,None,flush)
}


// For an encoded refusal that requires liveness, replay all write and
// flush observations through the same gate, deadline and frame cursor.
fn flush_live_refusal_after_gated_writes(
    gate:&mut State, deadline:crate::storage_callback::IdleDeadline<u64>,
    frame:&crate::storage_callback::EncodedReply<u64>,
    writes:&[crate::hosted_mount_reply::MountReplyWake<usize>],
    flushes:&[crate::hosted_mount_reply::MountReplyWake<()>],
) -> (out:(Result<Option<u64>,u8>,Ghost<Seq<u8>>,Ghost<nat>))
    requires frame.requires_live,
    ensures
        out.1@ == (frame.prefix@ + frame.body@).take(out.1@.len() as int),
        out.1@.len() <= (frame.prefix@ + frame.body@).len(),
        out.2@ <= writes@.len(),
        out.1@.len() == crate::hosted_mount_reply::reply_progress(writes@,out.2@),
        forall|i:int| 0 <= i < out.2@ ==> (#[trigger] writes@[i]).permits(),
        out.0 matches Ok(Some(lease)) ==> {
            &&& lease == frame.lease
            &&& out.2@ == writes@.len()
            &&& out.1@ == frame.prefix@ + frame.body@
            &&& !old(gate).parts().0 && !final(gate).parts().0
            &&& deadline.monotonic.is_some()
            &&& flushes@.len() > 0
            &&& forall|i:int| 0 <= i < flushes@.len() ==> (#[trigger] flushes@[i]).permits()
        },
{
    let (flushed,bytes,consumed) = crate::hosted_mount_reply::flush_mount_reply_wakes(
        gate,deadline,&frame.prefix,frame.body.as_slice(),writes,flushes,
    );
    let outcome = match flushed {
        Ok(true) => Ok(Some(frame.lease)),
        Ok(false) => Ok(None),
        Err(error) => Err(error),
    };
    (outcome,bytes,consumed)
}


// End-to-end ordinary read-only refusal from the selected wire encoder
// through every modeled transport observation on the same gate.
fn encode_and_flush_live_mount_refusal<V1,V2>(
    gate:&mut State, deadline:crate::storage_callback::IdleDeadline<u64>,
    lease:u64, live:bool, renewed:bool, stale:&str, request:String,
    version:crate::mount_wire_reply::StorageFilesystemReplyVersion,
    limit:usize, v1:V1, v2:V2,
    writes:&[crate::hosted_mount_reply::MountReplyWake<usize>],
    flushes:&[crate::hosted_mount_reply::MountReplyWake<()>],
) -> (out:(Result<Option<u64>,Result<crate::storage_callback::EncodeReplyError<u8>,u8>>,
    Ghost<Seq<u8>>,Ghost<nat>))
    where V1:FnOnce(crate::mount_wire_reply::StorageFilesystemResponseV1)->Result<Vec<u8>,u8>,
        V2:FnOnce(crate::mount_wire_reply::StorageFilesystemResponseV2)->Result<Vec<u8>,u8>,
    requires
        forall|frame:crate::mount_wire_reply::StorageFilesystemResponseV1| #[trigger] v1.requires((frame,)),
        forall|frame:crate::mount_wire_reply::StorageFilesystemResponseV2| #[trigger] v2.requires((frame,)),
    ensures
        out.2@ <= writes@.len(),
        out.1@.len() == crate::hosted_mount_reply::reply_progress(writes@,out.2@),
        forall|i:int| 0 <= i < out.2@ ==> (#[trigger] writes@[i]).permits(),
        out.0 matches Err(Ok(_)) ==> out.2@ == 0 && out.1@ == Seq::<u8>::empty(),
        out.0 matches Ok(Some(receipt)) ==> {
        &&& receipt == lease && live && renewed && !old(gate).parts().0 && !final(gate).parts().0
        &&& flushes@.len() > 0
        &&& forall|i:int| 0 <= i < writes@.len() ==> (#[trigger] writes@[i]).permits()
        &&& forall|i:int| 0 <= i < flushes@.len() ==> (#[trigger] flushes@[i]).permits()
        },
        out.1@.len() > 0 ==> {
        &&& live && renewed && !old(gate).parts().0
        &&& match version {
            crate::mount_wire_reply::StorageFilesystemReplyVersion::V1 =>
                exists|frame:crate::mount_wire_reply::StorageFilesystemResponseV1,body:Vec<u8>|
                    #[trigger] v1.ensures((frame,),Ok(body)) && frame.request_id == request
                    && frame.outcome is Failure && body@.len() <= limit && body@.len() <= u32::MAX
                    && {
                        let frame_bytes = crate::storage_callback::frame_prefix(body@.len() as u32) + body@;
                        &&& out.1@.len() <= frame_bytes.len()
                        &&& out.1@ == frame_bytes.take(out.1@.len() as int)
                        &&& if out.0 matches Ok(Some(_)) { out.1@ == frame_bytes } else { true }
                    },
            crate::mount_wire_reply::StorageFilesystemReplyVersion::V2 =>
                exists|frame:crate::mount_wire_reply::StorageFilesystemResponseV2,body:Vec<u8>|
                    #[trigger] v2.ensures((frame,),Ok(body)) && frame.request_id == request
                    && frame.outcome is Failure && body@.len() <= limit && body@.len() <= u32::MAX
                    && {
                        let frame_bytes = crate::storage_callback::frame_prefix(body@.len() as u32) + body@;
                        &&& out.1@.len() <= frame_bytes.len()
                        &&& out.1@ == frame_bytes.take(out.1@.len() as int)
                        &&& if out.0 matches Ok(Some(_)) { out.1@ == frame_bytes } else { true }
                    },
        }
    },
{
    proof { crate::hosted_mount_reply::empty_reply_progress(writes@); }
    let frame = match encode_read_only_callback_refusal(gate,lease,live,renewed,stale,request,version,limit,v1,v2) {
        Ok(frame) => frame,
        Err(error) => return (Err(Ok(error)),Ghost(Seq::empty()),Ghost(0nat)),
    };
    if !frame.requires_live { return (Ok(None),Ghost(Seq::empty()),Ghost(0nat)); }
    let (outcome,bytes,consumed) = flush_live_refusal_after_gated_writes(gate,deadline,&frame,writes,flushes);
    let ghost framed = crate::storage_callback::frame_prefix(frame.body@.len() as u32) + frame.body@;
    assert(bytes@ == framed.take(bytes@.len() as int));
    assert(bytes@.len() <= framed.len());
    match outcome {
        Ok(receipt) => (Ok(receipt),bytes,consumed),
        Err(error) => (Err(Err(error)),bytes,consumed),
    }
}


// The stream owner supplies the allocation identity comparison used by
// the native actor. A matching decision preserves the entire bound reply.
fn mount_connection_reply_uses_exact_lease<R,S>(
    connection:u64, stream:S, issuing:u64, reply:R,
) -> (out:Option<(S,crate::storage_callback::BoundReply<u64,R>)>)
    ensures
        out.is_some() == (connection == issuing),
        out matches Some((chosen,bound)) ==> chosen == stream && bound.binding() == (connection,reply),
{
    use crate::storage_callback::{BoundReply,select_connection_reply};
    let bound = BoundReply::new(issuing,reply);
    let selected = select_connection_reply(&connection,stream,bound,
        |held:&u64, issued:&u64| -> (same:bool)
            ensures same == (*held == *issued)
        { *held == *issued })?;
    let (chosen, bound) = selected.into_parts();
    assert(chosen == stream && bound.binding() == (connection,reply));
    Some((chosen, bound))
}


// Serialization can only follow selection of the accepted stream.
// Success keeps that stream paired with the frame for the issuing lease.
fn encode_selected_mount_connection_reply<S,V1,V2>(
    connection:u64, stream:S, issuing:u64,
    reply:crate::mount_wire_reply::StorageFilesystemReply, stale:&str,
    limit:usize, v1:V1, v2:V2,
) -> (out:Option<Result<(S,crate::storage_callback::EncodedReply<u64>),crate::storage_callback::EncodeReplyError<u8>>>)
    where V1:FnOnce(crate::mount_wire_reply::StorageFilesystemResponseV1)->Result<Vec<u8>,u8>,
        V2:FnOnce(crate::mount_wire_reply::StorageFilesystemResponseV2)->Result<Vec<u8>,u8>,
    requires connection == issuing ==> match reply {
        crate::mount_wire_reply::StorageFilesystemReply::V1(frame) => v1.requires((frame,)),
        crate::mount_wire_reply::StorageFilesystemReply::V2(frame) => v2.requires((frame,)),
    },
    ensures
        out.is_some() == (connection == issuing),
        out matches Some(Ok((chosen,encoded))) ==> chosen == stream
            && encoded.lease == issuing
            && encoded.requires_live == reply.needs_live_lease(stale)
            && encoded.body@.len() <= limit
            && encoded.body@.len() <= u32::MAX as int
            && encoded.prefix@ == crate::storage_callback::frame_prefix(encoded.body@.len() as u32)
            && match reply {
                crate::mount_wire_reply::StorageFilesystemReply::V1(frame) => v1.ensures((frame,),Ok(encoded.body)),
                crate::mount_wire_reply::StorageFilesystemReply::V2(frame) => v2.ensures((frame,),Ok(encoded.body)),
            },
{
    use crate::storage_callback::{BoundReply,select_connection_reply};
    let selected = select_connection_reply(&connection,stream,BoundReply::new(issuing,reply),
        |held:&u64, issued:&u64| -> (same:bool)
            ensures same == (*held == *issued)
        { *held == *issued })?;
    let encoded = selected.encode(stale,v1,v2,limit);
    Some(match encoded {
        Ok(frame) => Ok(frame.into_parts()),
        Err(error) => Err(error),
    })
}


// A live reply receipt identifies the same stream selected before encoding.
// A foreign issuer or failed encoder accounts for no transport observations.
fn finish_selected_live_mount_reply<S,V1,V2>(
    gate:&mut State, deadline:crate::storage_callback::IdleDeadline<u64>,
    connection:u64, stream:S, issuing:u64,
    reply:crate::mount_wire_reply::StorageFilesystemReply, stale:&str,
    limit:usize, v1:V1, v2:V2,
    writes:&[crate::hosted_mount_reply::MountReplyWake<usize>],
    flushes:&[crate::hosted_mount_reply::MountReplyWake<()>],
) -> (out:(Result<Option<(S,u64)>,Result<crate::storage_callback::EncodeReplyError<u8>,u8>>,
    Ghost<Seq<u8>>, Ghost<nat>))
    where V1:FnOnce(crate::mount_wire_reply::StorageFilesystemResponseV1)->Result<Vec<u8>,u8>,
        V2:FnOnce(crate::mount_wire_reply::StorageFilesystemResponseV2)->Result<Vec<u8>,u8>,
    requires
        reply.needs_live_lease(stale),
        connection == issuing ==> match reply {
            crate::mount_wire_reply::StorageFilesystemReply::V1(frame) => v1.requires((frame,)),
            crate::mount_wire_reply::StorageFilesystemReply::V2(frame) => v2.requires((frame,)),
        },
    ensures
        connection != issuing ==> (out.0 matches Ok(None))
            && out.1@ == Seq::<u8>::empty() && out.2@ == 0,
        out.0 matches Err(Ok(_)) ==> out.1@ == Seq::<u8>::empty() && out.2@ == 0,
        out.2@ <= writes@.len(),
        out.1@.len() == crate::hosted_mount_reply::reply_progress(writes@,out.2@),
        forall|i:int| 0 <= i < out.2@ ==> (#[trigger] writes@[i]).permits(),
        out.0 matches Ok(Some((selected,lease))) ==> selected == stream
            && lease == issuing && connection == issuing
            && out.2@ == writes@.len() && !old(gate).parts().0 && !final(gate).parts().0
            && flushes@.len() > 0
            && (forall|i:int| 0 <= i < flushes@.len() ==> (#[trigger] flushes@[i]).permits()),
{
    proof { crate::hosted_mount_reply::empty_reply_progress(writes@); }
    let (selected,frame) = match encode_selected_mount_connection_reply(
        connection,stream,issuing,reply,stale,limit,v1,v2,
    ) {
        None => return (Ok(None),Ghost(Seq::empty()),Ghost(0nat)),
        Some(Err(error)) => return (Err(Ok(error)),Ghost(Seq::empty()),Ghost(0nat)),
        Some(Ok(selection)) => selection,
    };
    let (outcome,bytes,consumed) = flush_live_refusal_after_gated_writes(
        gate,deadline,&frame,writes,flushes,
    );
    match outcome {
        Ok(Some(receipt)) => (Ok(Some((selected,receipt))),bytes,consumed),
        Ok(None) => (Ok(None),bytes,consumed),
        Err(transport_error) => (Err(Err(transport_error)),bytes,consumed),
    }
}



// The replacement can emit a freshly framed refusal to its own stream.
// The native accept adapter supplies distinct stream instances across boot.
// Those identities are independent of reusable OS descriptor numbers.
fn replacement_mount_refusal_uses_only_its_fresh_stream<V1,V2>(
    gate:&mut State, deadline:crate::storage_callback::IdleDeadline<u64>,
    kernel:Option<u64>, stream:u64, connection:u64, permit:Option<u64>,
    retired:u64, retired_stream:u64, replacement:u64,
    request:String, operation:crate::storage_filesystem::StorageFilesystemOperationV1,
    credential:u64, digest:[u8; 32], previous:u64, previous_digest:[u8; 32],
    version:crate::mount_wire_reply::StorageFilesystemReplyVersion,
    stale:&str, limit:usize, v1:V1, v2:V2,
    writes:&[crate::hosted_mount_reply::MountReplyWake<usize>],
    flushes:&[crate::hosted_mount_reply::MountReplyWake<()>],
) -> (out:(Result<Option<(u64,u64)>,Result<crate::storage_callback::EncodeReplyError<u8>,u8>>,
    Ghost<Seq<u8>>, Ghost<nat>))
    where V1:FnOnce(crate::mount_wire_reply::StorageFilesystemResponseV1)->Result<Vec<u8>,u8>,
        V2:FnOnce(crate::mount_wire_reply::StorageFilesystemResponseV2)->Result<Vec<u8>,u8>,
    requires
        retired != replacement,
        stream != retired_stream,
        digest@ != previous_digest@,
        forall|frame:crate::mount_wire_reply::StorageFilesystemResponseV1| #[trigger] v1.requires((frame,)),
        forall|frame:crate::mount_wire_reply::StorageFilesystemResponseV2| #[trigger] v2.requires((frame,)),
    ensures
        (connection != replacement || kernel.is_none() || permit != Some(connection))
            ==> (out.0 matches Ok(None))
            && out.1@ == Seq::<u8>::empty() && out.2@ == 0,
        out.0 matches Ok(Some((selected,lease))) ==> selected == stream
            && selected != retired_stream
            && lease == replacement && connection == replacement
            && kernel.is_some() && permit == Some(replacement),
        out.1@.len() == crate::hosted_mount_reply::reply_progress(writes@,out.2@),
{
    proof { crate::hosted_mount_reply::empty_reply_progress(writes@); }
    let Some(accepted) = crate::hosted_mount_listener::bind_accepted_mount_stream(
        kernel,stream,connection,permit,
    ) else {
        return (Ok(None),Ghost(Seq::empty()),Ghost(0nat));
    };
    let (stream, connection) = accepted.into_parts();
    let (issuing, reply) = crate::lease_model::replacement_mount_replies_to_old_credential_with_exact_refusal(
        request,replacement,operation,credential,digest,previous,previous_digest,version,
    );
    assert(crate::lease_model::exact_credential_refusal(reply,version,request));
    assert(reply.needs_live_lease(stale));
    finish_selected_live_mount_reply(
        gate,deadline,connection,stream,issuing,reply,stale,limit,v1,v2,writes,flushes,
    )
}


}
