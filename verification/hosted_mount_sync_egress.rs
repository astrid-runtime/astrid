//! Carry a single observed sync reply through the native FIFO and guarded writer.

use super::{SyncSocketEvent, complete_dequeued_sync_reply, enqueue_selected_sync_reply};
use super::sync_reply_delivery::{
    MountFlushPoll, MountWritePoll, flush_completed, write_prefix_authorized,
    write_prefix_bytes, write_prefix_segment_bounded,
};
use crate::native_delivery_queue::DeliveryQueue;
use vstd::prelude::*;

verus! {

fn deliver_observed_sync_reply<Payload, Frame, Match, Project, Encode>(
    queue: &mut DeliveryQueue<SyncSocketEvent<Payload>>,
    observed: SyncSocketEvent<Payload>, publisher: Option<u64>, owner: u128,
    matches: Match, ahead: usize, charge: usize, slots: usize, budget: usize,
    schedule: &[bool], arrivals: Vec<(SyncSocketEvent<Payload>, usize, bool)>,
    captured: Option<&[u8; 32]>, current: Option<&[u8; 32]>, require_uid: bool,
    project: Project, encode: Encode, writes: &[MountWritePoll], flushes: &[MountFlushPoll],
) -> (delivery: Option<(Vec<u8>, usize, usize)>)
    where Match: FnOnce(&SyncSocketEvent<Payload>) -> bool,
        Project: FnOnce(&SyncSocketEvent<Payload>) -> Result<Frame, u8>,
        Encode: FnOnce(Frame) -> Result<Vec<u8>, u8>,
    requires old(queue).contents().len() == ahead, ahead < usize::MAX,
        matches.requires((&observed,)), project.requires((&observed,)),
        forall|frame: Frame| #[trigger] project.ensures((&observed,), Ok(frame))
            ==> encode.requires((frame,)),
    ensures delivery matches Some((bytes, used, flushed)) ==>
        !final(queue).terminal()
        && publisher.is_some() && observed.stamp == publisher
        && observed.recipient.0 == Some(owner)
        && (match captured {
            Some(uid) => (current matches Some(live) && live@ == uid@)
                && (observed.recipient.1 matches Some(target) ==> target@ == uid@),
            None => !require_uid && observed.recipient.1.is_none(),
        })
        && (exists|frame: Frame| #[trigger] project.ensures((&observed,), Ok(frame))
            && #[trigger] encode.ensures((frame,), Ok(bytes)))
        && write_prefix_authorized(writes@, used as int)
        && write_prefix_segment_bounded(writes@, used as int, bytes@.len() as int + 4)
        && write_prefix_bytes(writes@, used as int) == bytes@.len() + 4
        && flush_completed(flushes@, flushed as int),
{
    let dequeued = enqueue_selected_sync_reply(
        queue, observed, publisher, owner, matches, ahead, charge, slots, budget, schedule, arrivals,
    )?;
    complete_dequeued_sync_reply(
        dequeued, owner, captured, current, require_uid, project, encode, writes, flushes,
    )
}

}
