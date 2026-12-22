//! Carry a single observed sync reply through the native FIFO and guarded writer.

use super::{
    SyncSocketEvent, complete_dequeued_sync_reply, enqueue_selected_sync_reply,
    offer_sync_event_to_its_kernel_bus, serialize_mount_sync_reply, sync_queue_recipient,
};
use super::sync_reply_delivery::{
    MountFlushPoll, MountWritePoll, flush_completed, write_prefix_authorized,
    write_prefix_bytes, write_prefix_segment_bounded,
};
use crate::native_delivery_queue::DeliveryQueue;
use vstd::prelude::*;

verus! {

// The same serialized, stamped event goes to broadcast and to the registry.
fn publish_serialized_sync_to_kernel_bus<Payload, Bus, Guard, Receipt, Error, Encode, Send, Notify>(
    requested: u128, joined: Result<Result<u128, u8>, u8>, request_id: Option<u64>,
    owner: Option<u128>, uid: Option<[u8; 32]>, encode: Encode, bus: &Bus,
    principal: Vec<u8>, device: Option<Vec<u8>>, registration: Option<u128>,
    configured: Option<u64>, publisher: u64, public_transport: bool, guard: Option<Guard>,
    sequence: u64, send: Send, notify: Notify,
) -> (serialized: bool)
    where Encode: FnOnce((Option<u64>, Result<u128, u8>)) -> Result<Payload, Error>,
        Send: FnOnce(&Bus, &SyncSocketEvent<Payload>) -> Receipt,
        Notify: FnOnce(&SyncSocketEvent<Payload>, &Bus),
    requires
        forall|body: Result<u128,u8>| encode.requires(((request_id, body),)),
        forall|event: SyncSocketEvent<Payload>|
            send.requires((bus, &event)) && notify.requires((&event, bus)),
    ensures serialized && configured == Some(publisher) && public_transport && guard.is_some()
        ==> exists|event: SyncSocketEvent<Payload>,
                   receipt: Receipt, body: Result<u128,u8>|
            #[trigger] send.ensures((bus, &event), receipt)
            && #[trigger] notify.ensures((&event, bus), ())
            && #[trigger] encode.ensures(((request_id, body),), Ok(event.body.1))
            && event.body.0@ == "astrid.v1.admin.response.storage.mount.sync"@
            && event.body.2 == principal && event.body.3 == device && event.body.4 == registration
            && event.recipient == (owner, uid) && event.stamp == configured && event.sequence == sequence
            && body == match joined {
                Ok(Ok(id)) => if id == requested { Ok(id) } else { Err(1) },
                Ok(Err(error)) => Err(error),
                Err(_) => Err(2),
            },
{
    use crate::hosted_mount_revoke_reply::MountReplyEvent;
    let ghost ready = configured == Some(publisher) && public_transport && guard.is_some();
    let offer = |recipient: (Option<u128>, Option<[u8; 32]>), payload: Payload|
        ensures ready ==> exists|event: SyncSocketEvent<Payload>, receipt: Receipt|
            #[trigger] send.ensures((bus, &event), receipt)
            && #[trigger] notify.ensures((&event, bus), ())
            && event.body.1 == payload
            && event.body.0@ == "astrid.v1.admin.response.storage.mount.sync"@
            && event.body.2 == principal && event.body.3 == device && event.body.4 == registration
            && event.recipient == recipient
            && event.stamp == configured && event.sequence == sequence,
    {
        let offered = MountReplyEvent {
            body: ("astrid.v1.admin.response.storage.mount.sync".to_owned(), payload, principal, device, registration),
            recipient,
            stamp: None,
            sequence: 0,
        };
        let send_and_notify = |selected_bus: &Bus, event: SyncSocketEvent<Payload>|
            -> (receipt: Receipt)
            requires selected_bus == bus,
            ensures send.ensures((bus, &event), receipt) && notify.ensures((&event, bus), ()),
        {
            let receipt = send(selected_bus, &event);
            crate::bus_publication::notify_observers(&event, selected_bus, notify);
            receipt
        };
        let result = offer_sync_event_to_its_kernel_bus(
            bus, offered, configured, publisher, public_transport, guard, sequence, send_and_notify,
        );
        proof {
            if let Some(receipt) = &result {
                let event = choose|event: SyncSocketEvent<Payload>|
                    #[trigger] send_and_notify.ensures((bus, event), *receipt)
                    && event.body.1 == payload
                    && event.body.0@ == "astrid.v1.admin.response.storage.mount.sync"@
                    && event.body.2 == principal && event.body.3 == device && event.body.4 == registration
                    && event.recipient == recipient
                    && event.stamp == configured && event.sequence == sequence;
                assert(send.ensures((bus, &event), *receipt));
                assert(notify.ensures((&event, bus), ()));
            }
        }
        assert(ready ==> result.is_some());
    };
    let serialized = serialize_mount_sync_reply(requested, joined, request_id, owner, uid, encode, offer);
    proof {
        if serialized && ready {
            let (payload, body) = choose|payload: Payload, body: Result<u128,u8>|
                #[trigger] offer.ensures(((owner, uid), payload), ())
                && #[trigger] encode.ensures(((request_id, body),), Ok(payload))
                && body == match joined {
                    Ok(Ok(id)) => if id == requested { Ok(id) } else { Err(1) },
                    Ok(Err(error)) => Err(error),
                    Err(_) => Err(2),
                };
            let (event, receipt) = choose|event: SyncSocketEvent<Payload>, receipt: Receipt|
                #[trigger] send.ensures((bus, &event), receipt)
                && #[trigger] notify.ensures((&event, bus), ())
                && event.body.1 == payload
                && event.body.0@ == "astrid.v1.admin.response.storage.mount.sync"@
                && event.body.2 == principal && event.body.3 == device && event.body.4 == registration
                && event.recipient == (owner, uid)
                && event.stamp == configured && event.sequence == sequence;
            assert(encode.ensures(((request_id, body),), Ok(event.body.1)));
            assert(send.ensures((bus, &event), receipt));
        }
    }
    serialized
}

fn deliver_observed_sync_reply<Payload, Frame, Bus, Receipt, Notify, Observe, Match, Project, Encode>(
    queue: &mut DeliveryQueue<SyncSocketEvent<Payload>>,
    Ghost(published): Ghost<SyncSocketEvent<Payload>>, bus: &Bus, receipt: &Receipt,
    notify: &Notify, observe: Observe, publisher: Option<u64>, owner: u128,
    client: &crate::native_recipient::Address<'_>,
    matches: Match, ahead: usize, charge: usize, slots: usize, budget: usize,
    schedule: &[bool], arrivals: Vec<(SyncSocketEvent<Payload>, usize, bool)>,
    captured: Option<&[u8; 32]>, current: Option<&[u8; 32]>, require_uid: bool,
    project: Project, encode: Encode, writes: &[MountWritePoll], flushes: &[MountFlushPoll],
) -> (delivery: Option<(Vec<u8>, usize, usize)>)
    where Notify: FnOnce(&SyncSocketEvent<Payload>, &Bus),
        Observe: FnOnce(&Receipt) -> Option<SyncSocketEvent<Payload>>,
        Match: FnOnce(&SyncSocketEvent<Payload>) -> bool,
        Project: FnOnce(&SyncSocketEvent<Payload>) -> Result<Frame, u8>,
        Encode: FnOnce(Frame) -> Result<Vec<u8>, u8>,
    requires old(queue).contents().len() == ahead, ahead < usize::MAX,
        notify.ensures((&published, bus), ()), observe.requires((receipt,)),
        forall|event: SyncSocketEvent<Payload>| #[trigger] observe.ensures((receipt,), Some(event))
            ==> event == published,
        matches.requires((&published,)), project.requires((&published,)),
        forall|frame: Frame| #[trigger] project.ensures((&published,), Ok(frame))
            ==> encode.requires((frame,)),
    ensures delivery matches Some((bytes, used, flushed)) ==>
        notify.ensures((&published, bus), ()) && observe.ensures((receipt,), Some(published))
        && published.body.0@ == "astrid.v1.admin.response.storage.mount.sync"@
        && !final(queue).terminal() && sync_queue_recipient(published, client)
        && publisher.is_some() && published.stamp == publisher
        && published.recipient.0 == Some(owner)
        && (match captured {
            Some(uid) => (current matches Some(live) && live@ == uid@)
                && (published.recipient.1 matches Some(target) ==> target@ == uid@),
            None => !require_uid && published.recipient.1.is_none(),
        })
        && (exists|frame: Frame| #[trigger] project.ensures((&published,), Ok(frame))
            && #[trigger] encode.ensures((frame,), Ok(bytes)))
        && write_prefix_authorized(writes@, used as int)
        && write_prefix_segment_bounded(writes@, used as int, bytes@.len() as int + 4)
        && write_prefix_bytes(writes@, used as int) == bytes@.len() + 4
        && flush_completed(flushes@, flushed as int),
{
    let observed = observe(receipt)?;
    assert(observed == published);
    let dequeued = enqueue_selected_sync_reply(
        queue, observed, publisher, owner, matches, client,
        ahead, charge, slots, budget, schedule, arrivals,
    )?;
    complete_dequeued_sync_reply(
        dequeued, owner, captured, current, require_uid, project, encode, writes, flushes,
    )
}

}
