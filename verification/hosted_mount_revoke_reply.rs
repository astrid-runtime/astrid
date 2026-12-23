//! Bind explicit native mount revocation results to the correlated reply.
use super::hosted_mount_sync_worker::{SyncSocketEvent, complete_dequeued_sync_reply};
use crate::hosted_mount_admission::hosted_mount_registry_history::reply_delivery::{
    MountFlushPoll, MountWritePoll, flush_completed, write_prefix_authorized,
    write_prefix_bytes, write_prefix_segment_bounded,
};
use vstd::prelude::*;

verus! {

// A delivery path can render success only for the requested mount ID.
// An error from retirement is carried through the receipt identity check.
fn verify_explicit_mount_reply_receipt<Reply, Render, Refuse>(
    requested: u128, retired: Result<u128, String>, wrong_receipt: String,
    render: Render, refuse: Refuse,
) -> (reply: Reply)
    where Render: FnOnce(u128) -> Reply, Refuse: FnOnce(String) -> Reply,
    requires
        retired == Ok(requested) ==> render.requires((requested,)),
        retired matches Ok(id) && id != requested ==> refuse.requires((wrong_receipt,)),
        retired matches Err(error) ==> refuse.requires((error,)),
    ensures match retired {
        Ok(id) if id == requested => render.ensures((requested,), reply),
        Ok(_) => refuse.ensures((wrong_receipt,), reply),
        Err(error) => refuse.ensures((error,), reply),
    },
{
    let checked = crate::mount_shutdown::check_retirement(
        &requested, retired,
        |receipt: &u128| -> (subject: u128) ensures subject == *receipt { *receipt },
        || -> (error: String) ensures error == wrong_receipt { wrong_receipt },
    );
    crate::mount_retirement::render_management_result(checked, render, refuse)
}

// Carry the checked management result into the same request-correlated
// envelope that production sends to the serializer.
fn correlate_explicit_mount_retirement_reply<'request, Body, Envelope, Render, Refuse, Wrap>(
    requested: u128, retired: Result<u128, String>, wrong_receipt: String,
    request_id: Option<&'request str>, render: Render, refuse: Refuse, wrap: Wrap,
) -> (envelope: Envelope)
    where Render: FnOnce(u128) -> Body, Refuse: FnOnce(String) -> Body,
        Wrap: FnOnce(Option<&'request str>, Body, Option<()>) -> Envelope,
    requires
        retired == Ok(requested) ==> render.requires((requested,)),
        retired matches Ok(id) && id != requested ==> refuse.requires((wrong_receipt,)),
        retired matches Err(error) ==> refuse.requires((error,)),
        forall|body: Body| wrap.requires((request_id, body, None)),
    ensures exists|body: Body| #[trigger] wrap.ensures((request_id, body, None), envelope)
        && match retired {
            Ok(id) if id == requested => render.ensures((requested,), body),
            Ok(_) => refuse.ensures((wrong_receipt,), body),
            Err(error) => refuse.ensures((error,), body),
        },
{
    let body = verify_explicit_mount_reply_receipt(requested, retired, wrong_receipt, render, refuse);
    let envelope = crate::admin_request_route::wrap_terminal_reply(request_id, body, None, wrap);
    proof {
        assert(exists|rendered: Body| #[trigger] wrap.ensures((request_id, rendered, None), envelope)
            && match retired {
                Ok(id) if id == requested => render.ensures((requested,), rendered),
                Ok(_) => refuse.ensures((wrong_receipt,), rendered),
                Err(error) => refuse.ensures((error,), rendered),
            }) by {
            assert(wrap.ensures((request_id, body, None), envelope));
        }
    }
    envelope
}

// The bus offer carries the event constructed from this revoke's serialized envelope.
fn publish_explicit_mount_retirement_reply<'request, Body, Envelope, Payload, Recipient, Error, Bus, Guard, Receipt, Render, Refuse, Wrap, Encode, Make, Send>(
    requested: u128, retired: Result<u128, String>, wrong_receipt: String,
    request_id: Option<&'request str>, render: Render, refuse: Refuse, wrap: Wrap,
    encode: Encode, make: Make, bus: &Bus, configured: Option<u64>, publisher: u64,
    public_transport: bool, guard: Option<Guard>, allocated_sequence: u64, send: Send,
) -> (sent: bool)
    where Render: FnOnce(u128) -> Body, Refuse: FnOnce(String) -> Body,
        Wrap: FnOnce(Option<&'request str>, Body, Option<()>) -> Envelope,
        Encode: FnOnce(Envelope) -> Result<Payload, Error>,
        Make: FnOnce(Payload) -> MountReplyEvent<Payload, Recipient>,
        Send: FnOnce(&Bus, MountReplyEvent<Payload, Recipient>) -> Receipt,
    requires
        retired == Ok(requested) ==> render.requires((requested,)),
        retired matches Ok(id) && id != requested ==> refuse.requires((wrong_receipt,)),
        retired matches Err(error) ==> refuse.requires((error,)),
        forall|body: Body| wrap.requires((request_id, body, None)),
        forall|value: Envelope| encode.requires((value,)),
        forall|payload: Payload| make.requires((payload,)),
        forall|event: MountReplyEvent<Payload, Recipient>| send.requires((bus, event)),
        forall|payload: Payload, event: MountReplyEvent<Payload, Recipient>|
            #[trigger] make.ensures((payload,), event) ==> event.body == payload,
    ensures
        sent ==> exists|body: Body, envelope: Envelope, payload: Payload, event: MountReplyEvent<Payload, Recipient>|
            #[trigger] wrap.ensures((request_id, body, None), envelope)
            && #[trigger] encode.ensures((envelope,), Ok(payload))
            && #[trigger] make.ensures((payload,), event)
            && event.body == payload
            && (configured == Some(publisher) && public_transport && guard.is_some() ==>
                mount_reply_broadcast_evidence(bus, event, configured, allocated_sequence, send))
            && match retired {
                Ok(id) if id == requested => render.ensures((requested,), body),
                Ok(_) => refuse.ensures((wrong_receipt,), body),
                Err(error) => refuse.ensures((error,), body),
            },
        !sent ==> exists|body: Body, envelope: Envelope, error: Error|
            #[trigger] wrap.ensures((request_id, body, None), envelope)
            && #[trigger] encode.ensures((envelope,), Err(error)),
{
    let envelope = correlate_explicit_mount_retirement_reply(
        requested, retired, wrong_receipt, request_id, render, refuse, wrap,
    );
    let offer = |event: MountReplyEvent<Payload, Recipient>|
        requires forall|candidate: MountReplyEvent<Payload, Recipient>| send.requires((bus, candidate)),
        ensures configured == Some(publisher) && public_transport && guard.is_some() ==>
            mount_reply_broadcast_evidence(bus, event, configured, allocated_sequence, send),
    {
        let (receipt, Ghost(queued)) = broadcast_explicit_mount_reply(
            bus, event, configured, publisher, public_transport, guard, allocated_sequence, send,
        );
        proof {
            if configured == Some(publisher) && public_transport && guard.is_some() {
                let observed = receipt.unwrap();
                let queued = queued.unwrap();
                assert(mount_reply_broadcast_evidence(bus, event, configured, allocated_sequence, send)) by {
                    assert(send.ensures((bus, queued), observed));
                }
            }
        }
    };
    let publish = |payload: Payload|
        requires make.requires((payload,)), forall|event: MountReplyEvent<Payload, Recipient>| offer.requires((event,)),
        ensures exists|event: MountReplyEvent<Payload, Recipient>| #[trigger] make.ensures((payload,), event)
            && #[trigger] offer.ensures((event,), ()),
    {
        crate::hosted_broker_reply::reply_recipient::publish_reply_event(payload, make, offer);
    };
    let sent = crate::kernel_reply_serialization::publish_serialized_reply(envelope, encode, publish);
    proof {
        let body = choose|body: Body| #[trigger] wrap.ensures((request_id, body, None), envelope)
            && match retired {
                Ok(id) if id == requested => render.ensures((requested,), body),
                Ok(_) => refuse.ensures((wrong_receipt,), body),
                Err(error) => refuse.ensures((error,), body),
            };
        if sent {
            let payload = choose|payload: Payload| #[trigger] encode.ensures((envelope,), Ok(payload))
                && #[trigger] publish.ensures((payload,), ());
            assert(publish.ensures((payload,), ()));
            let event = choose|event: MountReplyEvent<Payload, Recipient>| #[trigger] make.ensures((payload,), event)
                && #[trigger] offer.ensures((event,), ());
            assert(exists|rendered: Body, framed: Envelope, value: Payload, offered: MountReplyEvent<Payload, Recipient>|
                #[trigger] wrap.ensures((request_id, rendered, None), framed)
                && #[trigger] encode.ensures((framed,), Ok(value))
                && #[trigger] make.ensures((value,), offered)
                && offered.body == value
                && (configured == Some(publisher) && public_transport && guard.is_some() ==>
                    mount_reply_broadcast_evidence(bus, offered, configured, allocated_sequence, send))
                && match retired {
                    Ok(id) if id == requested => render.ensures((requested,), rendered),
                    Ok(_) => refuse.ensures((wrong_receipt,), rendered),
                    Err(error) => refuse.ensures((error,), rendered),
                }) by {
                assert(wrap.ensures((request_id, body, None), envelope));
                assert(encode.ensures((envelope,), Ok(payload)));
                assert(make.ensures((payload,), event) && offer.ensures((event,), ()));
                if configured == Some(publisher) && public_transport && guard.is_some() {
                    assert(mount_reply_broadcast_evidence(bus, event, configured, allocated_sequence, send));
                }
            }
        } else {
            let error = choose|error: Error| #[trigger] encode.ensures((envelope,), Err(error));
            assert(exists|rendered: Body, framed: Envelope, failure: Error|
                #[trigger] wrap.ensures((request_id, rendered, None), framed)
                && #[trigger] encode.ensures((framed,), Err(failure))) by {
                assert(wrap.ensures((request_id, body, None), envelope));
                assert(encode.ensures((envelope,), Err(error)));
            }
        }
    }
    sent
}

// The permanent bus observer uses the default accept-all filter. Carry the
// publication input through subscriber dispatch and the bus-aware callback.
pub(super) fn notify_permanent_mount_observer<'event, 'bus, Event, Bus, Notify, Observed>(
    event: &'event Event, bus: &'bus Bus, notify: Notify,
) -> (out: Observed)
    where Notify: FnOnce(&'event Event, &'bus Bus) -> Observed,
    requires notify.requires((event, bus)),
    ensures notify.ensures((event, bus), out),
{
    crate::bus_publication::notify_observers(
        event, bus,
        |published: &'event Event, publisher: &'bus Bus| -> (out: Observed)
            requires published == event, publisher == bus,
            ensures notify.ensures((event, bus), out),
        {
            let observed = crate::bus_publication::notify_subscriber(
                published,
                |_: &'event Event| -> (accepted: bool)
                    ensures accepted
                { true },
                |accepted: &'event Event| -> (out: Observed)
                    requires accepted == event,
                    ensures notify.ensures((event, bus), out),
                { crate::bus_publication::notify_observers(accepted, publisher, notify) },
            );
            match observed {
                Some(output) => output,
                None => { assert(false); unreached() },
            }
        },
    )
}

/// Bind the selected stream's retirement outcome to its terminal reply envelope.
fn publish_retirement_after_selected_stream_closes<'request, Close, Payload, Error, Bus, Guard, Receipt, Encode, Make, Send, Notify, Registry, Route, Routed>(
    callbacks: &crate::runtime_work_state::State,
    connections: &mut crate::runtime_work_state::State,
    accepted: crate::hosted_mount_listener::AcceptedMountStream,
    close: Close, requested: u128, allocation: (u128, u64),
    listener: u64, listener_exit: &Result<(), ()>, endpoint: Option<crate::mount_retirement::EndpointAbsent<u64>>,
    current: Option<u64>, cleanup: Result<(), String>, removed: bool, absent: bool,
    drain_error: String, replaced: String, removal_error: (String, String), wrong_receipt: String, registry_guard: (u64, u64, String),
    request_id: Option<&'request str>, encode: Encode, make: Make, recipient: (Option<u128>, Option<[u8; 32]>),
    bus: &Bus, configured: Option<u64>, publisher: u64, public_transport: bool,
    guard: Option<Guard>, sequence: u64, send: Send, notify: Notify, registry: Option<Registry>, route: Route,
) -> (out: (bool, Ghost<(Option<&'request str>, Result<u128, String>, Option<()>)>))
    where Close: FnOnce(u64) -> u64,
        Encode: FnOnce((Option<&'request str>, Result<u128, String>, Option<()>)) -> Result<Payload, Error>,
        Make: FnOnce(Payload, (Option<u128>, Option<[u8; 32]>)) -> SyncSocketEvent<Payload>,
        Send: FnOnce(&Bus, &SyncSocketEvent<Payload>) -> Receipt,
        Notify: FnOnce(&SyncSocketEvent<Payload>, &Bus, &Receipt),
        Route: FnOnce(Registry, &SyncSocketEvent<Payload>) -> Routed,
    requires callbacks.parts().0, old(connections).parts().0, old(connections).parts().1 > 0,
        allocation.1 == accepted.binding().1, close.requires((accepted.binding().0,)),
        forall|closed: u64| #[trigger] close.ensures((accepted.binding().0,), closed)
            ==> closed == accepted.binding().0,
        forall|body: Result<u128, String>| encode.requires(((request_id, body, None),)),
        forall|body: Result<u128, String>, payload: Payload|
            #[trigger] encode.ensures(((request_id, body, None),), Ok(payload))
            ==> make.requires((payload, recipient)),
        forall|payload: Payload, event: SyncSocketEvent<Payload>|
            #[trigger] make.ensures((payload, recipient), event)
            ==> event.body.1 == payload && event.recipient == recipient
            && vstd::utf8::encode_utf8(event.body.0@) == b"astrid.v1.admin.response.storage.mount.revoke"@,
        forall|event: SyncSocketEvent<Payload>| send.requires((bus, &event)),
        forall|event: SyncSocketEvent<Payload>|
            registry.is_some() ==> #[trigger] route.requires((registry.unwrap(), &event)),
        forall|event: SyncSocketEvent<Payload>, receipt: Receipt|
            #[trigger] send.ensures((bus, &event), receipt)
            ==> notify.requires((&event, bus, &receipt)),
    ensures out.0 ==> exists|payload: Payload, event: SyncSocketEvent<Payload>|
            #[trigger] encode.ensures((out.1@,), Ok(payload))
            && #[trigger] make.ensures((payload, recipient), event)
            && event.body.1 == payload && event.recipient == recipient
            && vstd::utf8::encode_utf8(event.body.0@) == b"astrid.v1.admin.response.storage.mount.revoke"@
            && (configured == Some(publisher) && public_transport && guard.is_some()
                ==> mount_reply_observer_evidence(bus, event, configured, sequence, send, notify, registry, route)),
        out.0 && configured == Some(publisher) && public_transport && guard.is_some()
            ==> exists|offered: SyncSocketEvent<Payload>, queued: SyncSocketEvent<Payload>, receipt: Receipt|
                #[trigger] mount_reply_handoff(bus, offered, queued, configured, sequence, &send, &notify, receipt)
                && #[trigger] encode.ensures((out.1@,), Ok(offered.body.1))
                && #[trigger] make.ensures((offered.body.1, recipient), offered)
                && serialized_revoke_handoff(bus, out.1@, offered, queued, configured, sequence, &encode, &send, &notify, receipt),
        !out.0 ==> exists|error: Error| #[trigger] encode.ensures((out.1@,), Err(error)),
        final(connections).parts().0,
        final(connections).parts().1 as int == old(connections).parts().1 as int - 1,
        out.1@.0 == request_id && out.1@.2.is_none(),
        out.1@.1 == if callbacks.parts().1 != 0 || old(connections).parts().1 != 1
            || listener != accepted.binding().1 || listener_exit.is_ok()
            || (endpoint matches Some(observed) && observed.subject() != allocation.1) {
            Err(drain_error)
        } else if registry_guard.0 != registry_guard.1 {
            Err(registry_guard.2)
        } else {
            match current {
                None => if requested == allocation.0 { Ok(requested) } else { Err(wrong_receipt) },
                Some(other) if other != accepted.binding().1 => Err(replaced),
                Some(_) => match cleanup {
                    Err(error) => Err(error),
                    Ok(()) => if !removed {
                        Err(removal_error.0)
                    } else if !absent {
                        Err(removal_error.1)
                    } else if requested == allocation.0 {
                        Ok(requested)
                    } else {
                        Err(wrong_receipt)
                    },
                },
            }
        },
        out.1@.1.is_ok() ==> requested == allocation.0 && registry_guard.0 == registry_guard.1
            && (endpoint matches Some(observed) ==> observed.subject() == allocation.1)
            && close.ensures((accepted.binding().0,), accepted.binding().0),
{
    let (id, selected) = crate::mount_retirement::retirement_subject(
        &allocation,
        |lease: &(u128, u64)| -> (id: u128) ensures id == lease.0 { lease.0 },
    );
    let endpoint_matches = match endpoint {
        Some(observed) => crate::mount_retirement::endpoint_matches_lease(
            observed, selected.1,
            |actual: u64, expected: u64| -> (matched: bool) ensures matched == (actual == expected)
            { actual == expected },
        ),
        None => true,
    };
    let retired = crate::hosted_mount_listener::retire_after_closing_selected_mount_reply(
        callbacks, connections, accepted, close, id, selected.1, selected.1,
        listener, listener_exit, endpoint_matches, current, cleanup, removed, absent,
        drain_error, replaced, removal_error, registry_guard,
    );
    let terminal = correlate_explicit_mount_retirement_reply(
        requested, retired, wrong_receipt, request_id,
        |id: u128| -> (body: Result<u128, String>) ensures body == Ok(id) { Ok(id) },
        |err: String| -> (body: Result<u128, String>) ensures body == Err(err) { Err(err) },
        |id: Option<&'request str>, result: Result<u128, String>, self_retirement: Option<()>|
            -> (envelope: (Option<&'request str>, Result<u128, String>, Option<()>))
            ensures envelope == (id, result, self_retirement),
        { (id, result, self_retirement) },
    );
    let ghost published = terminal;
    let offer = |payload: Payload|
        requires make.requires((payload, recipient)),
        ensures exists|event: SyncSocketEvent<Payload>|
            #[trigger] make.ensures((payload, recipient), event)
            && event.body.1 == payload && event.recipient == recipient
            && vstd::utf8::encode_utf8(event.body.0@) == b"astrid.v1.admin.response.storage.mount.revoke"@
            && (configured == Some(publisher) && public_transport && guard.is_some()
                ==> mount_reply_observer_evidence(bus, event, configured, sequence, send, notify, registry, route)),
    {
        let event = make(payload, recipient);
        let ghost offered = event;
        let send_and_notify = |publisher_bus: &Bus, stamped: SyncSocketEvent<Payload>|
            -> (result: (Receipt, Option<Routed>))
            requires publisher_bus == bus,
            ensures send.ensures((bus, &stamped), result.0)
                && notify.ensures((&stamped, bus, &result.0), ())
                && (vstd::utf8::encode_utf8(stamped.body.0@)
                    == b"astrid.v1.admin.response.storage.mount.revoke"@
                    && stamped.stamp == configured && configured.is_some()
                    ==> result.1.is_some() == registry.is_some())
                && (result.1 matches Some(routed) ==> registry matches Some(live)
                    && route.ensures((live, &stamped), routed)),
        {
            let receipt = send(publisher_bus, &stamped);
            let routed = notify_permanent_mount_observer(
                &stamped, publisher_bus,
                |observed: &SyncSocketEvent<Payload>, observed_bus: &Bus|
                    -> (routed: Option<Routed>)
                    requires observed == &stamped, observed_bus == bus,
                    ensures notify.ensures((observed, observed_bus, &receipt), ())
                        && (vstd::utf8::encode_utf8(observed.body.0@)
                            == b"astrid.v1.admin.response.storage.mount.revoke"@
                            && observed.stamp == configured && configured.is_some()
                            ==> routed.is_some() == registry.is_some())
                        && (routed matches Some(output) ==> registry matches Some(live)
                            && route.ensures((live, observed), output)),
                {
                    notify(observed, observed_bus, &receipt);
                    if crate::native_topic_policy::requires_mount_reply_publisher(observed.body.0.as_str().as_bytes()) {
                        route_observed_mount_revoke(observed, configured, registry, route)
                    } else {
                        None
                    }
                },
            );
            (receipt, routed)
        };
        let (receipt, Ghost(queued)) = broadcast_explicit_mount_reply(
            bus, event, configured, publisher, public_transport, guard, sequence, send_and_notify,
        );
        proof {
            if configured == Some(publisher) && public_transport && guard.is_some() {
                let queued = queued.unwrap();
                let (receipt, routed) = receipt.unwrap();
                assert(send_and_notify.ensures((bus, queued), (receipt, routed)));
                assert(send.ensures((bus, &queued), receipt));
                assert(notify.ensures((&queued, bus, &receipt), ()));
                assert(registry.is_some() ==> route.ensures((registry.unwrap(), &queued), routed.unwrap()));
                assert(mount_reply_handoff(bus, offered, queued, configured, sequence, &send, &notify, receipt));
                assert(mount_reply_observer_evidence(bus, offered, configured, sequence, send, notify, registry, route));
            }
            assert(make.ensures((payload, recipient), offered));
        }
    };
    let sent = crate::kernel_reply_serialization::publish_serialized_reply(terminal, encode, offer);
    proof {
        if sent {
            let payload = choose|payload: Payload| #[trigger] encode.ensures((published,), Ok(payload))
                && #[trigger] offer.ensures((payload,), ());
            let event = choose|event: SyncSocketEvent<Payload>|
                #[trigger] make.ensures((payload, recipient), event)
                && event.body.1 == payload && event.recipient == recipient
                && vstd::utf8::encode_utf8(event.body.0@) == b"astrid.v1.admin.response.storage.mount.revoke"@
                && (configured == Some(publisher) && public_transport && guard.is_some()
                    ==> mount_reply_observer_evidence(bus, event, configured, sequence, send, notify, registry, route));
            assert(make.ensures((payload, recipient), event));
            if configured == Some(publisher) && public_transport && guard.is_some() {
                let (queued, receipt) = choose|queued: SyncSocketEvent<Payload>, receipt: Receipt|
                    #[trigger] mount_reply_handoff(bus, event, queued, configured, sequence, &send, &notify, receipt)
                    && (registry matches Some(live) ==> exists|output: Routed|
                        #[trigger] route.ensures((live, &queued), output));
                assert(encode.ensures((published,), Ok(event.body.1)));
                assert(serialized_revoke_handoff(bus, published, event, queued, configured, sequence, &encode, &send, &notify, receipt));
            }
        }
    }
    (sent, Ghost(published))
}

// Refine the IPC reply broadcast after the audit and private-transport
// classifiers. The final sender supplies the enqueue observation.
pub(crate) struct MountReplyEvent<Body, Recipient> {
    pub(crate) body: Body,
    pub(crate) recipient: Recipient,
    pub(crate) stamp: Option<u64>,
    pub(crate) sequence: u64,
}

// This witness is produced by the guarded publication and required by the
// client theorem. It ties the receiver-visible event to one bus enqueue.
spec fn mount_reply_handoff<Payload, Bus, Receipt, Send, Notify>(
    bus: &Bus, offered: SyncSocketEvent<Payload>, queued: SyncSocketEvent<Payload>,
    configured: Option<u64>, sequence: u64, send: &Send, notify: &Notify, receipt: Receipt,
) -> bool
    where Send: FnOnce(&Bus, &SyncSocketEvent<Payload>) -> Receipt,
        Notify: FnOnce(&SyncSocketEvent<Payload>, &Bus, &Receipt),
{
    send.ensures((bus, &queued), receipt)
        && notify.ensures((&queued, bus, &receipt), ())
        && queued.body == offered.body && queued.recipient == offered.recipient
        && queued.stamp == configured && queued.sequence == sequence
}

// The caller of the delivery proof uses the terminal value, stamped event,
// and enqueue receipt witnessed together by the publisher.
spec fn serialized_revoke_handoff<'request, Payload, Error, Bus, Receipt, Encode, Send, Notify>(
    bus: &Bus, terminal: (Option<&'request str>, Result<u128, String>, Option<()>),
    offered: SyncSocketEvent<Payload>, observed: SyncSocketEvent<Payload>,
    configured: Option<u64>, sequence: u64, encode: &Encode, send: &Send, notify: &Notify, receipt: Receipt,
) -> bool
    where Encode: FnOnce((Option<&'request str>, Result<u128, String>, Option<()>)) -> Result<Payload, Error>,
        Send: FnOnce(&Bus, &SyncSocketEvent<Payload>) -> Receipt,
        Notify: FnOnce(&SyncSocketEvent<Payload>, &Bus, &Receipt),
{
    terminal.2.is_none()
        && encode.ensures((terminal,), Ok(offered.body.1))
        && vstd::utf8::encode_utf8(offered.body.0@) == b"astrid.v1.admin.response.storage.mount.revoke"@
        && mount_reply_handoff(bus, offered, observed, configured, sequence, send, notify, receipt)
}

spec fn mount_reply_observer_evidence<Payload, Bus, Receipt, Send, Notify, Registry, Route, Routed>(
    bus: &Bus, offered: SyncSocketEvent<Payload>, configured: Option<u64>,
    sequence: u64, send: Send, notify: Notify, registry: Option<Registry>, route: Route,
) -> bool
    where Send: FnOnce(&Bus, &SyncSocketEvent<Payload>) -> Receipt,
        Notify: FnOnce(&SyncSocketEvent<Payload>, &Bus, &Receipt),
        Route: FnOnce(Registry, &SyncSocketEvent<Payload>) -> Routed,
{
    exists|queued: SyncSocketEvent<Payload>, receipt: Receipt|
        #[trigger] mount_reply_handoff(bus, offered, queued, configured, sequence, &send, &notify, receipt)
        && (registry matches Some(live) ==> exists|output: Routed|
            #[trigger] route.ensures((live, &queued), output))
}

// The native observer checks the envelope's topic and bus provenance before
// upgrading the weak registry reference and forwarding that same envelope.
fn route_observed_mount_revoke<'event, Payload, Registry, Route, Routed>(
    event: &'event SyncSocketEvent<Payload>,
    configured: Option<u64>,
    registry: Option<Registry>, route: Route,
) -> (out: Option<Routed>)
    where Route: FnOnce(Registry, &'event SyncSocketEvent<Payload>) -> Routed,
    requires crate::native_topic_policy::requires_mount_reply_publisher_spec(
        vstd::utf8::encode_utf8(event.body.0@),
    ),
        registry matches Some(live) ==> route.requires((live, event)),
    ensures
        out.is_some() == (configured.is_some() && event.stamp == configured && registry.is_some()),
        out matches Some(routed) ==> (registry matches Some(live) && route.ensures((live, event), routed)),
{
    let select_registry = |selected: &'event SyncSocketEvent<Payload>|
        -> (routed: Option<Routed>)
        requires selected == event,
        ensures match registry {
            Some(live) => routed matches Some(output) && route.ensures((live, event), output),
            None => routed.is_none(),
        },
    {
        crate::native_topic_policy::route_to_live_registry(selected, registry, route)
    };
    let result = crate::native_topic_policy::select_observed_mount_reply(
        event,
        |observed: &'event SyncSocketEvent<Payload>|
            -> (topic: Option<&'event [u8]>)
            ensures topic matches Some(name) && name@ == vstd::utf8::encode_utf8(observed.body.0@),
        { Some(observed.body.0.as_str().as_bytes()) },
        |observed: &SyncSocketEvent<Payload>| -> (allowed: bool)
            ensures allowed == (configured.is_some() && observed.stamp == configured),
        {
            crate::kernel_reply_stamp::select(
                configured.as_ref(), observed.stamp.as_ref(),
                |expected: &u64, actual: &u64| -> (same: bool)
                    ensures same == (*expected == *actual),
                { *expected == *actual },
            ).is_some()
        },
    );
    assert(crate::native_topic_policy::requires_mount_reply_publisher_spec(
        vstd::utf8::encode_utf8(event.body.0@),
    ));
    let Some(selected) = result else { return None; };
    select_registry(selected)
}

// Consume a registry handoff only for the addressed native connection. The
// queue may terminate before delivery, even after the recipient is admitted.
fn dequeue_routed_mount_revoke<Payload>(
    queue: &mut crate::native_delivery_queue::DeliveryQueue<SyncSocketEvent<Payload>>,
    routed: SyncSocketEvent<Payload>,
    topic: &str, configured: Option<u64>, owner: u128,
    client: &crate::native_recipient::Address<'_>,
    ahead: usize, charge: usize, slots: usize, budget: usize,
    schedule: &[bool], arrivals: Vec<(SyncSocketEvent<Payload>, usize, bool)>,
) -> (out: (Option<SyncSocketEvent<Payload>>, Ghost<bool>))
    requires topic@ == "astrid.v1.admin.response.storage.mount.revoke"@,
        old(queue).contents().len() == ahead, ahead < usize::MAX,
    ensures out.0 matches Some(reply) ==> out.1@ && reply == routed
            && reply.body.0@ == topic@
            && configured.is_some() && reply.stamp == configured && reply.recipient.0 == Some(owner)
            && super::hosted_mount_sync_worker::sync_queue_recipient(reply, client)
            && !final(queue).terminal(),
        !out.1@ ==> out.0.is_none() && final(queue).contents() == old(queue).contents()
            && final(queue).retained() == old(queue).retained()
            && final(queue).terminal() == old(queue).terminal(),
{
    super::hosted_mount_sync_worker::enqueue_selected_mount_reply(
        queue, routed, topic, configured, owner,
        |_: &SyncSocketEvent<Payload>| -> (matched: bool)
            ensures matched
        { true },
        client, ahead, charge, slots, budget, schedule, arrivals,
    )
}

// Only a reply dequeued for this connection can supply the projected wire
// fields. The completed frame requires the live write authority at each step.
fn write_routed_mount_revoke<Payload, Frame, Build, Encode>(
    queue: &mut crate::native_delivery_queue::DeliveryQueue<SyncSocketEvent<Payload>>,
    routed: SyncSocketEvent<Payload>,
    topic: &str, configured: Option<u64>, owner: u128,
    client: &crate::native_recipient::Address<'_>,
    ahead: usize, charge: usize, slots: usize, budget: usize,
    schedule: &[bool], arrivals: Vec<(SyncSocketEvent<Payload>, usize, bool)>,
    captured: Option<&[u8; 32]>, current: Option<&[u8; 32]>, require_uid: bool,
    build: Build, encode: Encode, writes: &[MountWritePoll], flushes: &[MountFlushPoll],
) -> (out: Option<(Vec<u8>, usize, usize, [u8; 4])>)
    where Build: FnOnce(&String, &Payload, u128, Option<&Vec<u8>>, Option<u128>) -> Frame,
        Encode: FnOnce(Frame) -> Result<Vec<u8>, u8>,
    requires topic@ == "astrid.v1.admin.response.storage.mount.revoke"@,
        old(queue).contents().len() == ahead, ahead < usize::MAX,
        build.requires((&routed.body.0, &routed.body.1, routed.body.5,
            Some(&routed.body.2), routed.recipient.0)),
        forall|frame: Frame| #[trigger] build.ensures((&routed.body.0, &routed.body.1,
            routed.body.5, Some(&routed.body.2), routed.recipient.0), frame)
            ==> encode.requires((frame,)),
    ensures out matches Some((bytes, used, flushed, prefix)) ==>
        routed.body.0@ == topic@ && configured.is_some() && routed.stamp == configured
        && routed.recipient.0 == Some(owner)
        && super::hosted_mount_sync_worker::sync_queue_recipient(routed, client)
        && !final(queue).terminal()
        && (match captured {
            Some(uid) => (current matches Some(live) && live@ == uid@)
                && (routed.recipient.1 matches Some(target) ==> target@ == uid@),
            None => !require_uid && routed.recipient.1.is_none(),
        })
        && (exists|frame: Frame| #[trigger] build.ensures((&routed.body.0, &routed.body.1,
            routed.body.5, Some(&routed.body.2), routed.recipient.0), frame)
            && #[trigger] encode.ensures((frame,), Ok(bytes)))
        && write_prefix_authorized(writes@, used as int)
        && write_prefix_segment_bounded(writes@, used as int, bytes@.len() as int + 4)
        && write_prefix_bytes(writes@, used as int) == bytes@.len() + 4
        && crate::native_frame_segments::declared(prefix@) == bytes.len()
        && flush_completed(flushes@, flushed as int),
{
    let ghost observed = routed;
    let (dequeued, _) = dequeue_routed_mount_revoke(
        queue, routed, topic, configured, owner, client,
        ahead, charge, slots, budget, schedule, arrivals,
    );
    let selected = dequeued?;
    let project = |event: &SyncSocketEvent<Payload>| -> (projected: Result<Frame, u8>)
        requires *event == observed,
        ensures projected matches Ok(frame)
            && build.ensures((&event.body.0, &event.body.1, event.body.5,
                Some(&event.body.2), event.recipient.0), frame),
    {
        let payload = crate::native_frame_segments::select_wire_payload(
            Some(&event.body.1),
            |raw: &Payload| -> (preserved: &Payload) ensures preserved == raw { raw },
            || -> (fallback: Result<&Payload, u8>) requires false { Err(0) },
        )?;
        let fields = crate::native_frame_segments::wire_fields(
            &event.body.0, payload, event.body.5, Some(&event.body.2), event.recipient.0,
        );
        Ok(crate::native_frame_segments::build_wire_object(fields, build))
    };
    complete_dequeued_sync_reply(
        selected, owner, captured, current, require_uid, project, encode, writes, flushes,
    )
}

// Run the client reader against the exact receipt from the guarded writer.
fn read_written_mount_revoke<'wire, Body: Copy, Decode, Write>(
    write: Write, frame: &'wire [u8], chunks: &[&[u8]], limit: usize,
    expected_id: &str, decode: Decode, writes: &[MountWritePoll], flushes: &[MountFlushPoll],
) -> (out: (Option<Body>, Ghost<Option<(Vec<u8>, usize, usize, [u8; 4])>>))
    where Write: FnOnce() -> Option<(Vec<u8>, usize, usize, [u8; 4])>,
        Decode: FnOnce(&'wire [u8]) -> Result<(&'wire str, Option<&'wire str>, Body), ()>,
    requires write.requires(()),
        forall|bytes: &'wire [u8]| decode.requires((bytes,)),
        forall|receipt: Option<(Vec<u8>,usize,usize,[u8;4])>| #[trigger] write.ensures((), receipt)
            ==> match receipt {
                Some((bytes, used, flushed, prefix)) =>
                    write_prefix_authorized(writes@, used as int)
                    && write_prefix_segment_bounded(writes@, used as int, bytes@.len() as int + 4)
                    && write_prefix_bytes(writes@, used as int) == bytes@.len() + 4
                    && crate::native_frame_segments::declared(prefix@) == bytes.len()
                    && flush_completed(flushes@, flushed as int),
                None => true,
            },
    ensures write.ensures((), out.1@),
        out.0 matches Some(reply) ==> out.1@ matches Some(written)
            && exists|body: &'wire [u8], topic: &'wire str, echoed: Option<&'wire str>|
                #[trigger] decode.ensures((body,), Ok((topic, echoed, reply)))
                && topic@ == "astrid.v1.admin.response.storage.mount.revoke"@
                && (echoed matches Some(id) && id@ == expected_id@)
                && body@ == written.0@ && frame.len() >= 4 && frame@ == written.3@ + body@
                && body.len() <= crate::native_frame_segments::RAW_NATIVE_BODY_LIMIT
                && crate::native_frame_segments::declared(frame@) == body.len()
                && crate::hosted_mount_admission::hosted_mount_registry_history::reply_delivery::mount_body_observed(chunks@, body@)
                && flush_completed(flushes@, written.2 as int),
{
    super::hosted_mount_sync_worker::sync_egress::read_mount_writer_result(
        write, frame, chunks, limit,
        "astrid.v1.admin.response.storage.mount.revoke", expected_id, decode, writes, flushes,
    )
}

// Tie a successful client read to the event selected by the observer and
// routed through the live registry.
fn deliver_observed_mount_revoke<'wire, 'request, Payload, Bus, Receipt, Send, Notify, Registry: Copy, Route, Frame, Build, Encode, Decode, Serialize, SerializeError>(
    queue: &mut crate::native_delivery_queue::DeliveryQueue<SyncSocketEvent<Payload>>,
    observed: SyncSocketEvent<Payload>, offered: Ghost<SyncSocketEvent<Payload>>,
    bus: &Bus, publication_receipt: &Receipt, sequence: u64, send: &Send, notify: &Notify,
    registry: Option<Registry>, route: Route,
    terminal: Ghost<(Option<&'request str>, Result<u128, String>, Option<()>)>,
    serialize: &Serialize,
    topic: &str, configured: Option<u64>, owner: u128,
    client: &crate::native_recipient::Address<'_>,
    ahead: usize, charge: usize, slots: usize, budget: usize,
    schedule: &[bool], arrivals: Vec<(SyncSocketEvent<Payload>, usize, bool)>,
    captured: Option<&[u8; 32]>, current: Option<&[u8; 32]>, require_uid: bool,
    build: Build, encode: Encode, writes: &[MountWritePoll], flushes: &[MountFlushPoll],
    wire: &'wire [u8], chunks: &[&[u8]], limit: usize, expected_id: &str, decode: Decode,
) -> (out: (Option<Result<u128, &'wire str>>, Ghost<bool>))
    where Send: FnOnce(&Bus, &SyncSocketEvent<Payload>) -> Receipt,
        Notify: FnOnce(&SyncSocketEvent<Payload>, &Bus, &Receipt),
        Route: FnOnce(Registry, &SyncSocketEvent<Payload>) -> SyncSocketEvent<Payload>,
        Build: FnOnce(&String, &Payload, u128, Option<&Vec<u8>>, Option<u128>) -> Frame,
        Encode: FnOnce(Frame) -> Result<Vec<u8>, u8>,
        Decode: FnOnce(&'wire [u8]) -> Result<(&'wire str, Option<&'wire str>, Result<u128, &'wire str>), ()>,
        Serialize: FnOnce((Option<&'request str>, Result<u128, String>, Option<()>))
            -> Result<Payload, SerializeError>,
    requires terminal@.0 == Some(expected_id),
        serialized_revoke_handoff(bus, terminal@, offered@, observed, configured, sequence, serialize, send, notify, *publication_receipt),
        registry.is_some() ==> route.requires((registry.unwrap(), &observed)),
        forall|selected: SyncSocketEvent<Payload>|
            #[trigger] route.ensures((registry.unwrap(), &observed), selected)
                ==> selected == observed,
        topic@ == "astrid.v1.admin.response.storage.mount.revoke"@,
        old(queue).contents().len() == ahead, ahead < usize::MAX,
        build.requires((&observed.body.0, &observed.body.1, observed.body.5,
            Some(&observed.body.2), observed.recipient.0)),
        forall|frame: Frame| #[trigger] build.ensures((&observed.body.0, &observed.body.1,
            observed.body.5, Some(&observed.body.2), observed.recipient.0), frame)
            ==> encode.requires((frame,)),
        forall|body: &'wire [u8]| decode.requires((body,)),
        forall|frame: Frame, encoded: Vec<u8>, body: &'wire [u8],
               topic: &'wire str, echoed: Option<&'wire str>, decoded: Result<u128, &'wire str>|
            #[trigger] build.ensures((&observed.body.0, &observed.body.1,
                observed.body.5, Some(&observed.body.2), observed.recipient.0), frame)
            && #[trigger] encode.ensures((frame,), Ok(encoded))
            && body@ == encoded@
            && #[trigger] decode.ensures((body,), Ok((topic, echoed, decoded)))
            ==> match (decoded, terminal@.1) {
                (Ok(actual), Ok(expected)) => actual == expected,
                (Err(actual), Err(expected)) => actual@ == expected@,
                _ => false,
            },
    ensures out.1@ == (registry.is_some() && configured.is_some() && observed.stamp == configured),
        !out.1@ ==> out.0.is_none() && final(queue).contents() == old(queue).contents()
            && final(queue).retained() == old(queue).retained()
            && final(queue).terminal() == old(queue).terminal(),
        out.0 matches Some(reply) ==>
        (match (reply, terminal@.1) {
            (Ok(actual), Ok(expected)) => actual == expected,
            (Err(actual), Err(expected)) => actual@ == expected@,
            _ => false,
        })
        && registry.is_some() && route.ensures((registry.unwrap(), &observed), observed) &&
        mount_reply_handoff(bus, offered@, observed, configured, sequence, send, notify, *publication_receipt)
        && observed.body.0@ == topic@ && configured.is_some() && observed.stamp == configured
        && observed.recipient.0 == Some(owner)
        && super::hosted_mount_sync_worker::sync_queue_recipient(observed, client)
        && (match captured {
            Some(uid) => (current matches Some(live) && live@ == uid@)
                && (observed.recipient.1 matches Some(target) ==> target@ == uid@),
            None => !require_uid && observed.recipient.1.is_none(),
        })
        && exists|frame: Frame, encoded: Vec<u8>, body: &'wire [u8],
                  response_topic: &'wire str, echoed: Option<&'wire str>|
            #[trigger] build.ensures((&observed.body.0, &observed.body.1,
                observed.body.5, Some(&observed.body.2), observed.recipient.0), frame)
            && #[trigger] encode.ensures((frame,), Ok(encoded))
            && #[trigger] decode.ensures((body,), Ok((response_topic, echoed, reply)))
            && response_topic@ == topic@
            && (echoed matches Some(id) && id@ == expected_id@)
            && wire.len() >= 4 && wire@.skip(4) == body@ && body@ == encoded@,
{
    let Some(live) = registry else { return (None, Ghost(false)); };
    let Some(routed) = route_observed_mount_revoke(&observed, configured, Some(live), route)
        else { return (None, Ghost(false)); };
    let written = write_routed_mount_revoke(
        queue, routed, topic, configured, owner, client,
        ahead, charge, slots, budget, schedule, arrivals, captured, current, require_uid,
        build, encode, writes, flushes,
    );
    let ghost completed = written;
    let receipt = || -> (out: Option<(Vec<u8>, usize, usize, [u8; 4])>)
        ensures out == completed
    { written };
    let (reply, Ghost(delivered)) = read_written_mount_revoke(
        receipt, wire, chunks, limit, expected_id, decode, writes, flushes,
    );
    assert(delivered == completed);
    (reply, Ghost(true))
}

// Bind the first post-restart refusal to the exact mount acknowledged by the native client.
fn restart_after_correlated_revoke<'request, 'wire, Payload, Bus, Receipt, Serialize, SerializeError,
    Send, Notify, Decode, Source, Pending, Table, Lease, NewPending, NewLive, PendingEmpty, LiveEmpty, Lookup, Authorize>(
    requested: u128, acknowledged: u128,
    terminal: Ghost<(Option<&'request str>, Result<u128, String>, Option<()>)>,
    offered: Ghost<SyncSocketEvent<Payload>>, observed: Ghost<SyncSocketEvent<Payload>>,
    bus: &Bus, receipt: &Receipt, configured: Option<u64>, sequence: u64,
    serialize: &Serialize, send: &Send, notify: &Notify,
    decoded_bytes: Ghost<&'wire [u8]>, decoded_topic: Ghost<&'wire str>,
    echoed: Ghost<Option<&'wire str>>, request_id: &str, decode: &Decode,
    source: &Source, new_pending: NewPending, new_live: NewLive,
    pending_empty: PendingEmpty, live_empty: LiveEmpty,
    lookup: Lookup, authorize: Authorize, missing: String, revoke_missing: String, stale: String,
) -> (out: Option<(Result<Lease, String>, Result<Lease, String>)>)
    where Serialize: FnOnce((Option<&'request str>, Result<u128, String>, Option<()>))
            -> Result<Payload, SerializeError>,
        Send: FnOnce(&Bus, &SyncSocketEvent<Payload>) -> Receipt,
        Notify: FnOnce(&SyncSocketEvent<Payload>, &Bus, &Receipt),
        Decode: FnOnce(&'wire [u8]) -> Result<(&'wire str, Option<&'wire str>, Result<u128, &'wire str>), ()>,
        NewPending: FnOnce(&Source) -> Pending, NewLive: FnOnce(&Source) -> Table,
        PendingEmpty: FnOnce(&Pending) -> bool,
        LiveEmpty: FnOnce(&Table) -> bool,
        Lookup: FnOnce(&Table, &u128) -> Option<Lease>,
        Authorize: FnOnce(Lease) -> Result<Lease, String>,
    requires terminal@.0 == Some(request_id), terminal@.1 == Ok(requested),
        serialized_revoke_handoff(bus, terminal@, offered@, observed@, configured, sequence,
            serialize, send, notify, *receipt),
        decoded_topic@@ == "astrid.v1.admin.response.storage.mount.revoke"@,
        echoed@ matches Some(id) && id@ == request_id@,
        decode.ensures((decoded_bytes@,), Ok((decoded_topic@, echoed@, Ok(acknowledged)))),
        acknowledged == requested,
        new_pending.requires((source,)), new_live.requires((source,)),
        forall|pending: Pending| #[trigger] new_pending.ensures((source,), pending)
            ==> pending_empty.requires((&pending,)),
        forall|live: Table| #[trigger] new_live.ensures((source,), live)
            ==> live_empty.requires((&live,)),
        forall|live: Table| #[trigger] new_live.ensures((source,), live)
            && #[trigger] live_empty.ensures((&live,), true)
            ==> lookup.requires((&live, &requested)),
        forall|live: Table, entry: Lease| #[trigger] new_live.ensures((source,), live)
            && #[trigger] live_empty.ensures((&live,), true)
            ==> !#[trigger] lookup.ensures((&live, &requested), Some(entry)),
    ensures out matches Some(refused) ==>
        refused == (Err(missing), Err(revoke_missing))
        && exists|pending: Pending, live: Table|
            #[trigger] new_pending.ensures((source,), pending)
            && #[trigger] new_live.ensures((source,), live)
            && pending_empty.ensures((&pending,), true) && live_empty.ensures((&live,), true)
            && lookup.ensures((&live, &requested), None),
{
    let (pending, live) = crate::storage_lease_requester::initialize_mount_tables_from_source(
        source, new_pending, new_live, pending_empty, live_empty,
    )?;
    assert(new_pending.ensures((source,), pending));
    assert(new_live.ensures((source,), live));
    let selected = crate::storage_lease_requester::resolve_from_live_table(
        &live, &acknowledged, lookup, authorize,
    );
    assert(selected == Ok(None));
    Some(crate::hosted_mount_admission::refuse_missing_mount_management(
        selected, missing, revoke_missing, stale,
    ))
}
// Carry the acknowledged mount identity through later publications, not
// just the first lookup in the empty table. The recovered allocator floor
// must cover the retired mount's sequence.
fn replacements_after_correlated_revoke<'request, 'wire, Payload, Bus, Receipt, Serialize, SerializeError, Send, Notify, Decode, Read, Commit>(
    acknowledged: u128,
    terminal: Ghost<(Option<&'request str>, Result<u128, String>, Option<()>)>,
    offered: Ghost<SyncSocketEvent<Payload>>, observed: Ghost<SyncSocketEvent<Payload>>,
    bus: &Bus, receipt: &Receipt, configured: Option<u64>, sequence: u64,
    serialize: &Serialize, send: &Send, notify: &Notify,
    decoded_bytes: Ghost<&'wire [u8]>, decoded_topic: Ghost<&'wire str>,
    echoed: Ghost<Option<&'wire str>>, request_id: &str, decode: &Decode,
    retired_sequence: u64, recovered_floor: u64,
    watermark_history: Ghost<Seq<(u64, u64)>>, watermark_indices: Ghost<(int, int)>,
    admissions: &[(u64, u128, u64, bool)],
    recovered: &crate::hosted_recovered_roots::Loaded<u64>, system: u64,
    namespace: u64, component: crate::ObjectId, read: Read,
    first_allocation: u64, first_pending: bool, registry_check: Result<(), u8>,
    observed_row: (u64, u64), commit: Commit,
    root: Ghost<crate::RootState>, committed_row: Ghost<Seq<u8>>,
    arena: Ghost<(
        Seq<u8>, Map<crate::ObjectId, crate::ArenaLocation>, crate::root_wire::Scheme,
        crate::ObjectId, crate::ObjectId,
    )>,
    missing: String, revoke_missing: String, stale: String,
) -> (out: Result<(Option<u128>, usize, u64, Result<u64, String>, Result<u64, String>, Ghost<bool>), u8>)
    where Serialize: FnOnce((Option<&'request str>, Result<u128, String>, Option<()>))
            -> Result<Payload, SerializeError>,
        Send: FnOnce(&Bus, &SyncSocketEvent<Payload>) -> Receipt,
        Notify: FnOnce(&SyncSocketEvent<Payload>, &Bus, &Receipt),
        Decode: FnOnce(&'wire [u8]) -> Result<(&'wire str, Option<&'wire str>, Result<u128, &'wire str>), ()>,
        Read: FnOnce(crate::RootState, crate::ObjectId, Vec<u8>) -> Result<Option<Vec<u8>>, u8>,
        Commit: FnOnce(Vec<u8>, Vec<u8>) -> Result<bool, u8>,
    requires
        namespace < (1u64 << 58),
        (((acknowledged >> 80) << 10) | ((acknowledged >> 66) & 0x3ff)) == namespace as u128,
        forall|expected: Vec<u8>, replacement: Vec<u8>|
            crate::mount_watermark_codec::decoded_mount_watermark(expected@) == Some(observed_row)
            && crate::mount_watermark_codec::decoded_mount_watermark(replacement@)
                == Some((observed_row.0, (observed_row.1 + 1) as u64))
            ==> #[trigger] commit.requires((expected, replacement)),
        crate::hosted_recovered_roots::retained(recovered, arena@.0, arena@.1, arena@.2),
        crate::header_graph::state_edge(recovered.records@[root@.commit])
            matches Some(edge) && edge.fields() == (b"state"@, arena@.3, crate::ReferenceKind::Owns),
        crate::header_graph::kv_edge(recovered.records@[arena@.3])
            matches Some(edge) && edge.fields() == (b"kv"@, arena@.4, crate::ReferenceKind::Owns),
        vstd::laws_cmp::obeys_cmp::<u64>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
        recovered.roots@.get(system) == Some(root@), component == arena@.4,
        crate::mount_watermark_codec::decoded_mount_watermark(committed_row@)
            == Some((namespace, recovered_floor)),
        recovered.history@.get(system) matches Some(entry) && entry.0 == root@,
        forall|key: Vec<u8>| key@ == crate::hosted_mount_generation::mount_watermark_address()
            ==> #[trigger] read.requires((root@, component, key)),
        forall|key: Vec<u8>, row: Vec<u8>| key@ == crate::hosted_mount_generation::mount_watermark_address()
            && #[trigger] read.ensures((root@, component, key), Ok(Some(row)))
            ==> row@ == committed_row@,
        terminal@.0 == Some(request_id), terminal@.1 == Ok(acknowledged),
        serialized_revoke_handoff(bus, terminal@, offered@, observed@, configured, sequence,
            serialize, send, notify, *receipt),
        decoded_topic@@ == "astrid.v1.admin.response.storage.mount.revoke"@,
        echoed@ matches Some(id) && id@ == request_id@,
        decode.ensures((decoded_bytes@,), Ok((decoded_topic@, echoed@, Ok(acknowledged)))),
        0 <= watermark_indices@.0 <= watermark_indices@.1 < watermark_history@.len(),
        watermark_history@[watermark_indices@.0] == (namespace, retired_sequence),
        watermark_history@[watermark_indices@.1] == (namespace, recovered_floor),
        forall|i: int| 0 <= i < watermark_history@.len() - 1 ==> {
            &&& (#[trigger] watermark_history@[i]).0 == watermark_history@[i + 1].0
            &&& watermark_history@[i].1 <= watermark_history@[i + 1].1
        },
        (acknowledged & 0x3fff_ffff_ffff_ffff) | (((acknowledged >> 64) & 3) << 62)
            == retired_sequence as u128,
        forall|i: int| 0 <= i < admissions.len() ==>
            ((admissions@[i].1 & 0x3fff_ffff_ffff_ffff)
                | (((admissions@[i].1 >> 64) & 3) << 62)) == admissions@[i].0 as u128,
    ensures out matches Ok((first, consumed, floor_after_reservation, managed, revoked, committed)) ==>
        consumed <= admissions.len()
        && floor_after_reservation >= recovered_floor >= retired_sequence
        && (first.is_some() ==> committed@)
        && (committed@ ==> floor_after_reservation == (observed_row.1 + 1) as u64)
        && (!committed@ ==> floor_after_reservation == recovered_floor),
        out matches Ok((first, consumed, floor_after_reservation, managed, revoked, committed)) ==>
        managed == Err(missing) && revoked == Err(revoke_missing)
        && (first matches Some(id) ==> id != acknowledged && observed_row.0 == namespace
            && observed_row.1 >= recovered_floor
            && exists|expected: Vec<u8>, replacement: Vec<u8>|
                #[trigger] commit.ensures((expected, replacement), Ok(true))
                && crate::mount_watermark_codec::decoded_mount_watermark(expected@) == Some(observed_row)
                && crate::mount_watermark_codec::decoded_mount_watermark(replacement@)
                    == Some((observed_row.0, (observed_row.1 + 1) as u64)))
        && exists|key: Vec<u8>, row: Vec<u8>|
            key@ == crate::hosted_mount_generation::mount_watermark_address()
            && #[trigger] read.ensures((root@, component, key), Ok(Some(row)))
            && row@ == committed_row@,
{
    let floor = crate::hosted_mount_generation::read_mount_sequence_at_root(
        recovered, system, namespace, recovered_floor, component, 1u8, 2u8, read,
        root, committed_row, arena,
    )?;
    let retained_floor = crate::hosted_mount_generation::recover_mount_sequence_from_history(
        namespace, retired_sequence, floor, watermark_history, watermark_indices,
    );
    let (mut live, installed_floor) = crate::hosted_mount_id_history::install_cold_mount_table(retained_floor);
    registry_check?;
    let installed = crate::hosted_mount_generation::RecoveredMountFloor {
        namespace, sequence: installed_floor,
    };
    let reserved = installed.reserve(observed_row, 4u8, 3u8, commit)?;
    let first = match reserved {
        Some(id) => {
            assert(id != acknowledged);
            let published = crate::hosted_mount_id_history::publish_mount_without_reviving_retired_id(
                &mut live, acknowledged, id, first_allocation, first_pending,
            );
            if published { Some(id) } else { None }
        },
        None => None,
    };
    let frontier = if reserved.is_some() {
        observed_row.1.checked_add(1).ok_or(3u8)?
    } else {
        installed_floor
    };
    let (consumed, _) = crate::hosted_mount_id_history::publish_ordered_mount_replacements(
        &mut live, acknowledged, retired_sequence, frontier, admissions,
    );
    let (managed, revoked) = crate::hosted_mount_id_history::refuse_retired_management(
        &live, &acknowledged, missing, revoke_missing, stale,
    );
    Ok((first, consumed, frontier, managed, revoked, Ghost(reserved.is_some())))
}

spec fn mount_reply_broadcast_evidence<Payload, Recipient, Bus, Receipt, Send>(
    bus: &Bus, offered: MountReplyEvent<Payload, Recipient>, configured: Option<u64>,
    allocated_sequence: u64, send: Send,
) -> bool
    where Send: FnOnce(&Bus, MountReplyEvent<Payload, Recipient>) -> Receipt,
{
    exists|queued: MountReplyEvent<Payload, Recipient>, receipt: Receipt|
        #[trigger] send.ensures((bus, queued), receipt)
        && queued.body == offered.body && queued.recipient == offered.recipient
        && queued.stamp == configured && queued.sequence == allocated_sequence
}

pub(crate) fn broadcast_explicit_mount_reply<Body, Recipient, Bus, Guard, Receipt, Send>(
    bus: &Bus, offered: MountReplyEvent<Body, Recipient>, configured: Option<u64>,
    publisher: u64, public_transport: bool, guard: Option<Guard>,
    allocated_sequence: u64, send: Send,
) -> (result: (Option<Receipt>, Ghost<Option<MountReplyEvent<Body, Recipient>>>))
    where Send: FnOnce(&Bus, MountReplyEvent<Body, Recipient>) -> Receipt,
    requires forall|event: MountReplyEvent<Body, Recipient>| send.requires((bus, event)),
    ensures
        (configured != Some(publisher) || !public_transport || guard.is_none()) ==> result.0.is_none(),
        configured == Some(publisher) && public_transport && guard.is_some() ==> result.0.is_some(),
        match (result.0, result.1@) {
            (Some(receipt), Some(event)) => send.ensures((bus, event), receipt)
                && event.body == offered.body && event.recipient == offered.recipient
                && event.stamp == configured && event.sequence == allocated_sequence,
            (None, None) => true,
            _ => false,
        },
{
    let (stamp, admitted) = crate::kernel_reply_stamp::prepare_ipc(
        configured.as_ref(), Some(&publisher),
        |expected: &u64, actual: &u64| -> (same: bool)
            ensures same == (*expected == *actual),
        { *expected == *actual },
    );
    if !admitted || !public_transport {
        return (None, Ghost(None));
    }
    assert(configured == Some(publisher));
    let mut prepared = offered;
    prepared.stamp = stamp.copied();
    let Some((mut event, held)) = crate::bus_publication::admit(prepared, guard)
    else { return (None, Ghost(None)); };
    assert(guard.is_some());
    crate::bus_publication::stamp_sequence(&mut event.sequence, allocated_sequence);
    let ghost queued = event;
    let receipt = crate::bus_publication::broadcast(bus, event, held,
        |sender: &Bus, submitted: MountReplyEvent<Body, Recipient>, _: &Guard| -> (out: Receipt)
            requires send.requires((sender, submitted)), ensures send.ensures((sender, submitted), out),
        { send(sender, submitted) });
    (Some(receipt), Ghost(Some(queued)))
}
}
