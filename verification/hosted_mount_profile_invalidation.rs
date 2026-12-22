//! Show that cache invalidation cuts off the in-flight load for the same caller.

use super::{profile_policy_snapshot, restart_begin_profile_load, restart_publish_loaded_profile};
use crate::hosted_mount_admission::hosted_mount_registry_history::reply_delivery;
use std::collections::BTreeMap;
use vstd::prelude::*;
use vstd::std_specs::btree::btree_map_inv;

#[path = "../crates/astrid-core/src/kernel_api/mount_admin_suffix.rs"]
mod mount_admin_suffix;
use mount_admin_suffix::mount_suffix;

verus! {

/// Invalidation removes both caller rows and leaves every other caller intact.
fn invalidate_then_refuse_load(
    profiles:BTreeMap<u64,u64>, loads:BTreeMap<u64,u64>, caller:u64, ticket:u64, loaded:u64,
) -> (out:(BTreeMap<u64,u64>,BTreeMap<u64,u64>,Option<u64>))
    requires btree_map_inv(&profiles), btree_map_inv(&loads),
        vstd::laws_cmp::obeys_cmp::<u64>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
    ensures btree_map_inv(&out.0), btree_map_inv(&out.1),
        out.0@ == profiles@.remove(caller), out.1@ == loads@.remove(caller),
        out.2.is_none(),
{
    let ghost before_profiles = profiles@;
    let ghost before_loads = loads@;
    let (profiles,loads) = profile_policy_snapshot::invalidate_profile(
        (profiles,loads),&caller,
        |held:(BTreeMap<u64,u64>,BTreeMap<u64,u64>), alias:&u64|
            -> (next:(BTreeMap<u64,u64>,BTreeMap<u64,u64>))
            requires btree_map_inv(&held.0), btree_map_inv(&held.1), *alias == caller,
                held.0@ == before_profiles, held.1@ == before_loads,
            ensures btree_map_inv(&next.0), btree_map_inv(&next.1),
                next.0@ == before_profiles.remove(caller), next.1@ == before_loads,
        {
            let (mut profiles,loads) = held;
            profiles.remove(alias);
            (profiles,loads)
        },
        |held:(BTreeMap<u64,u64>,BTreeMap<u64,u64>), alias:&u64|
            -> (next:(BTreeMap<u64,u64>,BTreeMap<u64,u64>))
            requires btree_map_inv(&held.0), btree_map_inv(&held.1), *alias == caller,
                held.0@ == before_profiles.remove(caller), held.1@ == before_loads,
            ensures btree_map_inv(&next.0), btree_map_inv(&next.1),
                next.0@ == before_profiles.remove(caller), next.1@ == before_loads.remove(caller),
        {
            let (profiles,mut loads) = held;
            loads.remove(alias);
            (profiles,loads)
        },
        Ghost(|held:(BTreeMap<u64,u64>,BTreeMap<u64,u64>)| btree_map_inv(&held.0)
            && btree_map_inv(&held.1) && held.0@ == before_profiles.remove(caller)
            && held.1@ == before_loads),
        Ghost(|held:(BTreeMap<u64,u64>,BTreeMap<u64,u64>)| btree_map_inv(&held.0)
            && btree_map_inv(&held.1) && held.0@ == before_profiles.remove(caller)
            && held.1@ == before_loads.remove(caller)),
    );
    let refused = restart_publish_loaded_profile(&profiles,&loads,caller,ticket,loaded);
    (profiles,loads,refused)
}

/// A fresh allocation for the same alias cannot revive the retained ticket.
/// The allocator supplies a distinct identity while the old ticket is held.
fn replace_invalidated_load(
    profiles:BTreeMap<u64,u64>, loads:BTreeMap<u64,u64>, caller:u64,
    retired:u64, allocated:u64, old_profile:u64, new_profile:u64,
) -> (out:(Option<u64>,Option<u64>))
    requires btree_map_inv(&profiles), btree_map_inv(&loads),
        vstd::laws_cmp::obeys_cmp::<u64>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
        loads@.get(caller) == Some(retired), retired != allocated,
    ensures out == (None,Some(new_profile)),
{
    let (profiles,mut loads,_) =
        invalidate_then_refuse_load(profiles,loads,caller,retired,old_profile);
    let replacement = restart_begin_profile_load(&loads,caller,allocated);
    loads.insert(caller,replacement);
    let stale = restart_publish_loaded_profile(&profiles,&loads,caller,retired,old_profile);
    let current = restart_publish_loaded_profile(&profiles,&loads,caller,replacement,new_profile);
    (stale,current)
}

/// The storage and codec adapters supply the bytes and their decode outcome.
pub(crate) type RestartProfileDocument<'a,P> = Result<Option<(&'a String,Result<P,u8>)>,u8>;

pub(crate) open spec fn document_result<P>(
    persisted:RestartProfileDocument<'_,P>, fallback:Result<P,u8>,
) -> Result<P,u8> {
    match persisted {
        Ok(Some((_,decoded))) => decoded,
        Ok(None) => fallback,
        Err(error) => Err(error),
    }
}

/// Observed read for one concrete entry of a captured profiles directory.
pub(crate) struct RestartProfileEntry<'a,P> {
    pub(crate) directory:u64,
    pub(crate) filename:&'a String,
    pub(crate) document:RestartProfileDocument<'a,P>,
}

impl<'a,P> RestartProfileEntry<'a,P> {
    pub(crate) open spec fn at(&self,directory:u64,owner:&str) -> bool {
        self.directory == directory && self.filename@ == owner@ + ".toml"@
    }
}

pub(super) fn select_restart_profile_document<'a,P:Copy>(
    directory:u64,owner:&str,entry:&RestartProfileEntry<'a,P>,wrong_entry:u8,
) -> (out:RestartProfileDocument<'a,P>)
    ensures out == if entry.at(directory,owner) { entry.document } else { Err(wrong_entry) },
{
    let filename = crate::profile_name::filename(owner);
    if entry.directory != directory || &filename != entry.filename {
        return Err(wrong_entry);
    }
    entry.document
}

fn read_required_document<P:Copy>(
    path:&u64, persisted:RestartProfileDocument<'_,P>, missing:u8,
) -> (out:Result<P,u8>)
    ensures out == document_result(persisted,Err(missing)),
{
    crate::document_io::load(path,
        |_:&u64| -> (text:Result<String,u8>)
            ensures match persisted {
                Ok(Some((source,_))) => text matches Ok(content) && content@ == source@,
                Ok(None) => text == Err(missing),
                Err(error) => text == Err(error),
            },
        {
            match persisted {
                Ok(Some((source,_))) => Ok(source.clone()),
                Ok(None) => Err(missing),
                Err(error) => Err(error),
            }
        },
        |text:&str| -> (result:Result<P,u8>)
            requires persisted matches Ok(Some((source,_))) && text@ == source@,
            ensures result == document_result(persisted,Err(missing)),
        { if let Ok(Some((_,result))) = persisted { result } else { Err(missing) } },
    )
}

fn read_compatible_document<P:Copy>(
    path:&u64, persisted:RestartProfileDocument<'_,P>, fallback:P, missing:u8,
) -> (out:Result<P,u8>)
    ensures out == document_result(persisted,Ok(fallback)),
{
    crate::document_io::load_or_default(path,
        |_:&u64| -> (text:Result<Option<String>,u8>)
            ensures match persisted {
                Ok(Some((source,_))) => text matches Ok(Some(content)) && content@ == source@,
                Ok(None) => text == Ok(None),
                Err(error) => text == Err(error),
            },
        {
            match persisted {
                Ok(Some((source,_))) => Ok(Some(source.clone())),
                Ok(None) => Ok(None),
                Err(error) => Err(error),
            }
        },
        |text:&str| -> (result:Result<P,u8>)
            requires persisted matches Ok(Some((source,_))) && text@ == source@,
            ensures result == document_result(persisted,Ok(fallback)),
        { if let Ok(Some((_,result))) = persisted { result } else { Err(missing) } },
        || -> (result:P) ensures result == fallback, { fallback },
    )
}

/// Select the caller's reader, then decode the selected document.
pub(super) fn restart_read_profile<P:Copy>(
    caller:u64, default_caller:u64, persisted:RestartProfileDocument<'_,P>,
    fallback:P, missing:u8,
) -> (out:Result<P,u8>)
    ensures out == document_result(persisted,if caller == default_caller { Ok(fallback) } else { Err(missing) }),
{
    profile_policy_snapshot::read_profile_for(
        &caller,
        |alias:&u64| -> (is_default:bool)
            requires *alias == caller,
            ensures is_default == (caller == default_caller),
        { *alias == default_caller },
        |alias:&u64| -> (loaded:Result<P,u8>)
            requires caller == default_caller, *alias == caller,
            ensures loaded == document_result(persisted,Ok(fallback)),
        { read_compatible_document(alias,persisted,fallback,missing) },
        |alias:&u64| -> (loaded:Result<P,u8>)
            requires caller != default_caller, *alias == caller,
            ensures loaded == document_result(persisted,Err(missing)),
        { read_required_document(alias,persisted,missing) },
        Ghost(caller == default_caller),
        Ghost(|loaded:Result<P,u8>| loaded ==
            document_result(persisted,if caller == default_caller { Ok(fallback) } else { Err(missing) })),
    )
}

pub(super) fn read_and_publish_restart_entry<'a>(
    miss:&super::RestartProfileLoad<'a>,caller:u64,default_caller:u64,
    directory:u64,owner:Option<&str>,ticket:u64,denied:u8,
) -> (out:Option<&'a super::RestartProfile<'a>>)
    requires btree_map_inv(&miss.profiles), btree_map_inv(&miss.loads),
        vstd::laws_cmp::obeys_cmp::<u64>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
    ensures out == match owner {
        Some(owner) if miss.persisted.at(directory,owner) && miss.loads@.get(caller) == Some(ticket) =>
            match document_result(miss.persisted.document,
                if caller == default_caller { Ok(miss.loaded) } else { Err(denied) }) {
                Ok(profile) => Some(miss.profiles@.get(caller).unwrap_or(profile)),
                Err(_) => None,
            },
        _ => None,
    },
{
    let owner = owner?;
    let persisted = select_restart_profile_document(directory,owner,&miss.persisted,denied);
    let profile = restart_read_profile(caller,default_caller,persisted,miss.loaded,denied).ok()?;
    restart_publish_loaded_profile(&miss.profiles,&miss.loads,caller,ticket,profile)
}

/// Use the same caller parser boundary as the native management router.
pub(super) fn resolve_routed_profile_alias(
    admission:&super::RestartMountAdmission<'_>, caller:u64, signed_alias:&str,
) -> (out:Result<(),u8>)
    requires btree_map_inv(&admission.profile_aliases),
        vstd::laws_cmp::obeys_cmp::<u64>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
    ensures out.is_ok() == (admission.profile_aliases@.get(caller) matches Some(alias) && alias@ == signed_alias@),
{
    crate::management_caller_uid::parse_stamped_caller(Some(signed_alias),admission.denied,
        |raw:&str| -> (parsed:Result<(),u8>)
            requires raw == signed_alias,
            ensures parsed.is_ok() == (admission.profile_aliases@.get(caller) matches Some(alias) && alias@ == raw@),
        {
            let Some(alias) = admission.profile_aliases.get(&caller) else { return Err(admission.denied); };
            if *alias != raw { return Err(admission.denied); }
            Ok(())
        },
    )
}

pub(in crate) open spec fn restart_device_matches(
    session:super::RestartSession<'_>, observed:Option<(&str,&str,Option<u128>)>,
) -> bool {
    match observed {
        Some((alias,key,generation)) => session.4@ == alias@
            && (session.2 matches Some(stamped) && stamped@ == key@)
            && session.3 == generation,
        None => session.2.is_none() && session.3.is_none(),
    }
}

/// Captured capacity and the later observation under the bus publication lock.
pub(crate) struct RestartPublication {
    pub(crate) reserved:bool,
    pub(crate) delivery:Option<u64>,
    pub(crate) handoff:Option<(u64,bool)>,
    pub(crate) delivery_required:bool,
    pub(crate) inbox_required:bool,
    pub(crate) route_live:bool,
    pub(crate) broadcast_has_receivers:bool,
}

impl RestartPublication {
    pub(crate) open spec fn ready(&self) -> bool {
        self.reserved && self.broadcast_has_receivers && (self.delivery.is_some() || !self.delivery_required)
            && (self.delivery.is_none() || self.route_live)
            && match self.handoff {
                Some((_,closed)) => !closed,
                None => !self.inbox_required,
            }
    }
}

#[derive(Clone,Copy,PartialEq,Eq)]
pub(crate) enum RestartMountOperation { Status, Sync, Revoke }

impl RestartMountOperation {
    pub(crate) open spec fn suffix(self) -> Seq<char> {
        match self {
            Self::Status => mount_suffix!(status)@,
            Self::Sync => mount_suffix!(sync)@,
            Self::Revoke => mount_suffix!(revoke)@,
        }
    }

    pub(super) fn topic_suffix(self) -> (out:&'static str)
        ensures out@ == self.suffix(),
    {
        match self {
            Self::Status => mount_suffix!(status),
            Self::Sync => mount_suffix!(sync),
            Self::Revoke => mount_suffix!(revoke),
        }
    }
}

/// Follow the decoded handler's own admission path on a missing lease.
pub(super) fn refuse_decoded_mount(
    operation:RestartMountOperation, lookup:Result<Option<u64>,u8>, missing:u8,
) -> (out:Result<(),u8>)
    requires lookup.is_err() || lookup == Ok(None),
    ensures out == match lookup { Err(error) => Err(error), Ok(_) => Err(missing) },
{
    match operation {
        RestartMountOperation::Status => crate::storage_lease_requester::require_live_entry(
            lookup,|| -> (out:u8) ensures out == missing, { missing },missing,
            |_:&u64| -> (out:bool) requires false, { false },
        ).map(|_| ()),
        RestartMountOperation::Sync => crate::storage_lease_requester::begin_sync(
            lookup,|| -> (out:u8) ensures out == missing, { missing },missing,
            |_:&u64| -> (out:bool) requires false, { false },
            |_:&u64| -> (out:Option<()>) requires false, { None },
            || -> (out:u8) requires false, { missing },
        ).map(|_| ()),
        RestartMountOperation::Revoke => crate::mount_retirement::seal_retirement_target(
            lookup,|| -> (out:u8) ensures out == missing, { missing },
            |_:&u64| requires false, {},
        ).map(|_| ()),
    }
}

/// A refused lookup yields a management error body through the production renderer.
pub(super) fn render_restart_refusal(outcome:Result<(),u8>, error:u8) -> (body:Result<u64,u8>)
    requires outcome == Err(error),
    ensures body == Err(error),
{
    crate::mount_retirement::render_management_result(
        outcome,
        |_:()| -> (reply:Result<u64,u8>) requires false, { Ok(0) },
        |reason:u8| -> (reply:Result<u64,u8>) ensures reply == Err(reason), { Err(reason) },
    )
}

/// The mount refusal is a terminal admin response with no device retirement.
pub(super) fn wrap_restart_refusal(correlation: Option<String>, body: Result<u64,u8>)
    -> (envelope: (Option<String>,Result<u64,u8>,Option<()>))
    ensures envelope == (correlation,body,None),
{
    crate::admin_request_route::wrap_terminal_reply(
        correlation,body,None,
        |id: Option<String>, reply: Result<u64,u8>, retirement: Option<()>|
            -> (out: (Option<String>,Result<u64,u8>,Option<()>))
            ensures out == (id,reply,retirement),
        { (id,reply,retirement) },
    )
}

pub(crate) type RestartReplyEvent<Payload> = (String,Payload,super::RestartReplyRecipient);

pub(in crate) open spec fn restart_refusal_publication<Payload,Error,Encode,Offer>(
    decoded: Result<(RestartMountOperation,u128,Option<&str>),u8>, denied: u8,
    recipient: super::RestartReplyRecipient, encode: Encode, offer: Offer, sent: bool,
) -> bool
    where Encode: FnOnce((Option<String>,Result<u64,u8>,Option<()>)) -> Result<Payload,Error>,
        Offer: FnOnce(RestartReplyEvent<Payload>),
{
    exists|reply: super::RestartTerminalReply| #[trigger] restart_reply_for(decoded,denied,reply)
        && reply.2 == recipient && if sent {
            exists|payload: Payload| #[trigger] encode.ensures((reply.1,),Ok(payload))
                && #[trigger] offer.ensures(((reply.0,payload,recipient),),())
        } else {
            exists|error: Error| #[trigger] encode.ensures((reply.1,),Err(error))
        }
}

pub(in crate) open spec fn restart_reply_for(
    decoded: Result<(RestartMountOperation,u128,Option<&str>),u8>, denied: u8,
    reply: super::RestartTerminalReply,
) -> bool {
    decoded matches Ok((operation,_,request_id))
        && reply.0@ == "astrid.v1.admin.response."@ + operation.suffix()
        && super::reply_id_matches(request_id,&reply.1.0)
        && reply.1.1 == Err(denied) && reply.1.2.is_none()
}

/// Offer only the serializer's output, on the selected reply topic.
pub(in crate) fn publish_selected_restart_refusal<Payload,Error,Encode,Offer>(
    reply: super::RestartTerminalReply,
    Ghost(decoded): Ghost<Result<(RestartMountOperation,u128,Option<&str>),u8>>, Ghost(denied): Ghost<u8>,
    encode: Encode, offer: Offer,
) -> (sent: bool)
    where Encode: FnOnce((Option<String>,Result<u64,u8>,Option<()>)) -> Result<Payload,Error>,
        Offer: FnOnce(RestartReplyEvent<Payload>),
    requires restart_reply_for(decoded,denied,reply),
        encode.requires((reply.1,)),
        forall|event: RestartReplyEvent<Payload>| offer.requires((event,)),
    ensures restart_refusal_publication(decoded,denied,reply.2,encode,offer,sent),
{
    let (topic,envelope,recipient) = reply;
    let send = |payload: Payload|
        ensures offer.ensures(((topic,payload,recipient),),()),
    {
        use crate::hosted_broker_reply::reply_recipient::{publish_reply_event,stamp_reply_recipient};
        let make = |value: Payload| -> (event: RestartReplyEvent<Payload>)
            ensures event == (topic,value,recipient),
        {
            let (mut owner,mut uid) = (None,None);
            stamp_reply_recipient(&mut owner,&mut uid,recipient);
            (topic,value,(owner,uid))
        };
        publish_reply_event(payload,make,offer);
        proof {
            let event = choose|event: RestartReplyEvent<Payload>| #[trigger] make.ensures((payload,),event)
                && #[trigger] offer.ensures((event,),());
            assert(event == (topic,payload,recipient));
        }
    };
    let sent = crate::kernel_reply_serialization::publish_serialized_reply(envelope,encode,send);
    proof {
        if sent {
            let payload = choose|payload: Payload| #[trigger] encode.ensures((envelope,),Ok(payload))
                && #[trigger] send.ensures((payload,),());
            assert(offer.ensures(((topic,payload,recipient),),()));
        }
        assert(restart_refusal_publication(decoded,denied,reply.2,encode,offer,sent)) by {
            assert(restart_reply_for(decoded,denied,reply));
        }
    }
    sent
}

pub(crate) type RestartBusEvent<Payload> =
    crate::hosted_mount_revoke_reply::MountReplyEvent<RestartReplyEvent<Payload>,()>;

pub(crate) open spec fn restart_bus_offer<Payload,Bus,Receipt,Send>(
    bus: &Bus, event: RestartReplyEvent<Payload>, configured: Option<u64>,
    sequence: u64, send: Send,
) -> bool
    where Send: FnOnce(&Bus,RestartBusEvent<Payload>) -> Receipt,
{
    exists|queued: RestartBusEvent<Payload>, receipt: Receipt|
        #[trigger] send.ensures((bus,queued),receipt)
        && queued.body == event && queued.stamp == configured && queued.sequence == sequence
}

pub(crate) fn offer_restart_event<Payload,Bus,Guard,Receipt,Send>(
    bus: &Bus, event: RestartReplyEvent<Payload>, configured: Option<u64>, publisher: u64,
    public_transport: bool, guard: Option<Guard>, sequence: u64, send: Send,
) -> (accepted: bool)
    where Send: FnOnce(&Bus,RestartBusEvent<Payload>) -> Receipt,
    requires forall|event: RestartBusEvent<Payload>| send.requires((bus,event)),
    ensures accepted == (configured == Some(publisher) && public_transport && guard.is_some()),
        accepted ==> restart_bus_offer(bus,event,configured,sequence,send),
{
    use crate::hosted_mount_revoke_reply::{MountReplyEvent,broadcast_explicit_mount_reply};
    let offered = MountReplyEvent { body: event, recipient: (), stamp: None, sequence: 0 };
    let (receipt,Ghost(queued)) = broadcast_explicit_mount_reply(
        bus,offered,configured,publisher,public_transport,guard,sequence,send,
    );
    proof {
        if receipt.is_some() && queued.is_some() {
            let result = receipt->Some_0;
            let enqueued = queued->Some_0;
            assert(restart_bus_offer(bus,event,configured,sequence,send)) by {
                assert(send.ensures((bus,enqueued),result));
            }
        }
    }
    receipt.is_some()
}

pub(crate) open spec fn restart_refusal_bus_publication<Payload,Error,Encode,Bus,Receipt,Send>(
    decoded: Result<(RestartMountOperation,u128,Option<&str>),u8>, denied: u8,
    recipient: super::RestartReplyRecipient, encode: Encode, sent: bool,
    bus: &Bus, configured: Option<u64>, sequence: u64, send: Send,
) -> bool
    where Encode: FnOnce((Option<String>,Result<u64,u8>,Option<()>)) -> Result<Payload,Error>,
        Send: FnOnce(&Bus,RestartBusEvent<Payload>) -> Receipt,
{
    exists|reply: super::RestartTerminalReply| #[trigger] restart_reply_for(decoded,denied,reply)
        && reply.2 == recipient && if sent {
            exists|payload: Payload| #[trigger] encode.ensures((reply.1,),Ok(payload))
                && restart_bus_offer(bus,(reply.0,payload,recipient),configured,sequence,send)
        } else {
            exists|error: Error| #[trigger] encode.ensures((reply.1,),Err(error))
        }
}

pub(crate) fn broadcast_selected_restart_refusal<Payload,Error,Encode,Bus,Guard,Receipt,Send>(
    reply: super::RestartTerminalReply,
    Ghost(decoded): Ghost<Result<(RestartMountOperation,u128,Option<&str>),u8>>, Ghost(denied): Ghost<u8>,
    encode: Encode, bus: &Bus, route: (Option<u64>,u64,bool,Option<Guard>,u64), send: Send,
) -> (sent: bool)
    where Encode: FnOnce((Option<String>,Result<u64,u8>,Option<()>)) -> Result<Payload,Error>,
        Send: FnOnce(&Bus,RestartBusEvent<Payload>) -> Receipt,
    requires restart_reply_for(decoded,denied,reply), encode.requires((reply.1,)),
        forall|event: RestartBusEvent<Payload>| send.requires((bus,event)),
    ensures route.0 == Some(route.1) && route.2 && route.3.is_some()
        ==> restart_refusal_bus_publication(decoded,denied,reply.2,encode,sent,bus,route.0,route.4,send),
{
    let (configured,publisher,public_transport,guard,sequence) = route;
    let offer = |event: RestartReplyEvent<Payload>|
        ensures configured == Some(publisher) && public_transport && guard.is_some()
            ==> restart_bus_offer(bus,event,configured,sequence,send),
    {
        let _ = offer_restart_event(bus,event,configured,publisher,public_transport,guard,sequence,send);
    };
    let sent = publish_selected_restart_refusal(reply,Ghost(decoded),Ghost(denied),encode,offer);
    proof {
        if configured == Some(publisher) && public_transport && guard.is_some() {
            let witness = choose|selected: super::RestartTerminalReply| #[trigger] restart_reply_for(decoded,denied,selected)
                && selected.2 == reply.2 && if sent {
                    exists|payload: Payload| #[trigger] encode.ensures((selected.1,),Ok(payload))
                        && #[trigger] offer.ensures(((selected.0,payload,selected.2),),())
                } else {
                    exists|error: Error| #[trigger] encode.ensures((selected.1,),Err(error))
                };
            if sent {
                let payload = choose|payload: Payload| #[trigger] encode.ensures((witness.1,),Ok(payload))
                    && #[trigger] offer.ensures(((witness.0,payload,witness.2),),());
                assert(restart_bus_offer(bus,(witness.0,payload,witness.2),configured,sequence,send));
            }
            assert(restart_refusal_bus_publication(decoded,denied,reply.2,encode,sent,bus,configured,sequence,send)) by {
                assert(restart_reply_for(decoded,denied,witness));
            }
        }
    }
    sent
}

/// Select the same queued reply for the native connection before writer admission.
pub(crate) fn select_restart_reply_for_socket<Payload,Receipt,Observe,Match>(
    Ghost(queued): Ghost<RestartBusEvent<Payload>>, receipt: Receipt,
    observe: Observe, matches: Match,
    expected_topic: &str, configured: Option<u64>, socket_owner: u128,
    captured_uid: Option<&[u8;32]>, live_uid: Option<&[u8;32]>, require_uid: bool,
) -> (out: Option<RestartBusEvent<Payload>>)
    where Observe: FnOnce(&Receipt) -> Option<RestartBusEvent<Payload>>,
        Match: FnOnce(&RestartBusEvent<Payload>) -> bool,
    requires observe.requires((&receipt,)),
        forall|observed: RestartBusEvent<Payload>| #[trigger] observe.ensures((&receipt,),Some(observed))
            ==> observed == queued && matches.requires((&observed,)),
    ensures out matches Some(event) ==> event == queued
        && observe.ensures((&receipt,),Some(event))
        && matches.ensures((&event,),true) && event.body.0@ == expected_topic@
        && crate::native_topic_policy::requires_mount_reply_publisher_spec(vstd::utf8::encode_utf8(event.body.0@))
        && configured.is_some() && event.stamp == configured && event.body.2.0 == Some(socket_owner)
        && match captured_uid {
            Some(uid) => (live_uid matches Some(current) && current@ == uid@)
                && (event.body.2.1 matches Some(target) ==> target@ == uid@),
            None => !require_uid && event.body.2.1.is_none(),
        },
{
    let observed = observe(&receipt)?;
    let event = crate::bus_publication::matching_event(observed,matches)?;
    let topic = event.body.0.as_str();
    if topic != expected_topic || !crate::native_topic_policy::requires_mount_reply_publisher(topic.as_bytes()) {
        return None;
    }
    let admitted = crate::native_topic_policy::admits_mount_reply(
        &event,topic.as_bytes(),
        |candidate: &RestartBusEvent<Payload>| -> (authentic: bool)
            ensures authentic == (configured.is_some() && candidate.stamp == configured),
        {
            crate::kernel_reply_stamp::select(
                configured.as_ref(),candidate.stamp.as_ref(),
                |expected: &u64,actual: &u64| -> (same: bool)
                    ensures same == (*expected == *actual),
                { *expected == *actual },
            ).is_some()
        },
    );
    if !admitted || !crate::native_recipient::management_owner(event.body.2.0,socket_owner) {
        return None;
    }
    if !crate::native_transport_identity::allows(captured_uid,live_uid,event.body.2.1.as_ref(),require_uid) {
        return None;
    }
    Some(event)
}

/// Observe the event only through the receipt returned by its guarded broadcast.
pub(crate) fn broadcast_and_select_restart_reply<Payload,Bus,Guard,Receipt,Send,Observe,Match>(
    bus: &Bus, event: RestartReplyEvent<Payload>, route: (Option<u64>,u64,bool,Option<Guard>,u64),
    send: Send, observe: Observe, matches: Match, expected_topic: &str, socket_owner: u128,
    captured_uid: Option<&[u8;32]>, live_uid: Option<&[u8;32]>, require_uid: bool,
) -> (out: Option<RestartBusEvent<Payload>>)
    where Send: FnOnce(&Bus,RestartBusEvent<Payload>) -> Receipt,
        Observe: FnOnce(&Receipt) -> Option<RestartBusEvent<Payload>>,
        Match: FnOnce(&RestartBusEvent<Payload>) -> bool,
    requires forall|queued: RestartBusEvent<Payload>| send.requires((bus,queued)),
        forall|queued: RestartBusEvent<Payload>,receipt: &Receipt|
            #[trigger] send.ensures((bus,queued),*receipt) ==> observe.requires((receipt,)),
        forall|queued: RestartBusEvent<Payload>,receipt: &Receipt,observed: RestartBusEvent<Payload>|
            #[trigger] send.ensures((bus,queued),*receipt)
                 && #[trigger] observe.ensures((receipt,),Some(observed))
            ==> observed == queued && matches.requires((&observed,)),
    ensures out matches Some(selected) ==> selected.body == event
        && selected.stamp == route.0 && selected.sequence == route.4
        && route.0 == Some(route.1) && route.2 && route.3.is_some()
        && selected.body.0@ == expected_topic@ && selected.body.2.0 == Some(socket_owner)
        && crate::native_topic_policy::requires_mount_reply_publisher_spec(vstd::utf8::encode_utf8(selected.body.0@))
        && match captured_uid {
            Some(uid) => (live_uid matches Some(current) && current@ == uid@)
                && (selected.body.2.1 matches Some(target) ==> target@ == uid@),
            None => !require_uid && selected.body.2.1.is_none(),
        }
        && exists|receipt: Receipt| #[trigger] send.ensures((bus,selected),receipt)
            && #[trigger] observe.ensures((&receipt,),Some(selected))
            && matches.ensures((&selected,),true),
{
    use crate::hosted_mount_revoke_reply::{MountReplyEvent,broadcast_explicit_mount_reply};
    let (configured,publisher,public_transport,guard,sequence) = route;
    let offered = MountReplyEvent { body: event, recipient: (), stamp: None, sequence: 0 };
    let (receipt,Ghost(queued)) = broadcast_explicit_mount_reply(
        bus,offered,configured,publisher,public_transport,guard,sequence,send,
    );
    let receipt = receipt?;
    let ghost queued = queued->Some_0;
    let ghost observed_receipt = receipt;
    let selected = select_restart_reply_for_socket(
        Ghost(queued),receipt,observe,matches,expected_topic,configured,socket_owner,
        captured_uid,live_uid,require_uid,
    );
    proof {
        if selected.is_some() {
            let event = selected->Some_0;
            assert(exists|receipt: Receipt| #[trigger] send.ensures((bus,event),receipt)
                && #[trigger] observe.ensures((&receipt,),Some(event))
                && matches.ensures((&event,),true)) by {
                assert(send.ensures((bus,event),observed_receipt));
            }
        }
    }
    selected
}

/// Queue the selected bus event and recheck its recipient at writer dequeue.
pub(crate) fn dequeue_restart_reply<Payload,Bus,Guard,Receipt,Send,Observe,Match>(
    bus: &Bus, event: RestartReplyEvent<Payload>, route: (Option<u64>,u64,bool,Option<Guard>,u64),
    send: Send, observe: Observe, matches: Match, expected_topic: &str, socket_owner: u128,
    captured_uid: Option<&[u8;32]>, selection_uid: Option<&[u8;32]>, writer_uid: Option<&[u8;32]>, require_uid: bool,
    queue: &mut crate::native_delivery_queue::DeliveryQueue<RestartBusEvent<Payload>>,
    ahead: usize, charge: usize, slots: usize, budget: usize, schedule: &[bool],
    mut arrivals: Vec<(RestartBusEvent<Payload>,usize,bool)>,
) -> (out: Option<RestartBusEvent<Payload>>)
    where Send: FnOnce(&Bus,RestartBusEvent<Payload>) -> Receipt,
        Observe: FnOnce(&Receipt) -> Option<RestartBusEvent<Payload>>,
        Match: FnOnce(&RestartBusEvent<Payload>) -> bool,
    requires old(queue).contents().len() == ahead,
        forall|queued: RestartBusEvent<Payload>| send.requires((bus,queued)),
        forall|queued: RestartBusEvent<Payload>,receipt: &Receipt|
            #[trigger] send.ensures((bus,queued),*receipt) ==> observe.requires((receipt,)),
        forall|queued: RestartBusEvent<Payload>,receipt: &Receipt,observed: RestartBusEvent<Payload>|
            #[trigger] send.ensures((bus,queued),*receipt)
                 && #[trigger] observe.ensures((receipt,),Some(observed))
            ==> observed == queued && matches.requires((&observed,)),
    ensures final(queue).terminal() ==> out.is_none(),
        out matches Some(reply) ==> reply.body == event
        && reply.body.0@ == expected_topic@ && reply.body.2.0 == Some(socket_owner)
        && reply.stamp == route.0 && reply.sequence == route.4
        && route.0 == Some(route.1) && route.2 && route.3.is_some()
        && !final(queue).terminal()
        && match captured_uid {
            Some(uid) => (writer_uid matches Some(current) && current@ == uid@)
                && (reply.body.2.1 matches Some(target) ==> target@ == uid@),
            None => !require_uid && reply.body.2.1.is_none(),
        }
        && exists|receipt: Receipt| #[trigger] send.ensures((bus,reply),receipt)
            && #[trigger] observe.ensures((&receipt,),Some(reply))
            && matches.ensures((&reply,),true),
{
    use crate::native_delivery_queue::{Receipt as QueueReceipt,Selection};
    let selected = broadcast_and_select_restart_reply(
        bus,event,route,send,observe,matches,expected_topic,socket_owner,captured_uid,selection_uid,require_uid,
    )?;
    let ghost target = selected;
    if !queue.enqueue(selected,charge,slots,budget,false) { return None; }
    let mut remaining = ahead;
    let mut step = 0;
    while remaining > 0 || (step < schedule.len() && schedule[step])
        invariant !queue.terminal(), remaining <= ahead, step <= schedule.len(),
            remaining < queue.contents().len(), queue.contents()[remaining as int] == (target,charge),
        decreases schedule.len() - step, remaining,
    {
        let ghost pending = queue.contents();
        let arrival = if step < schedule.len() {
            let next = schedule[step];
            step += 1;
            next
        } else {
            false
        };
        if arrival {
            let Some((event,bytes,overflow)) = arrivals.pop() else { return None; };
            if !queue.enqueue(event,bytes,slots,budget,overflow) {
                assert(queue.terminal() && queue.contents().len() == 0);
                return None;
            }
            assert(queue.contents()[remaining as int] == pending[remaining as int]);
        } else {
            assert(remaining > 0);
            let received = queue.receive();
            assert(received matches QueueReceipt::Event(_));
            assert(queue.contents()[remaining - 1] == pending[remaining as int]);
            remaining -= 1;
        }
    }
    assert(remaining == 0);
    match queue.receive_selected(
        |reply: &RestartBusEvent<Payload>| -> (allowed: bool)
            ensures allowed ==> reply.body.2.0 == Some(socket_owner)
                && match captured_uid {
                    Some(uid) => (writer_uid matches Some(current) && current@ == uid@)
                        && (reply.body.2.1 matches Some(target) ==> target@ == uid@),
                    None => !require_uid && reply.body.2.1.is_none(),
                },
        {
            crate::native_recipient::management_owner(reply.body.2.0,socket_owner)
                && crate::native_transport_identity::allows(captured_uid,writer_uid,reply.body.2.1.as_ref(),require_uid)
        },
    ) {
        Selection::Event(reply) => Some(reply),
        _ => None,
    }
}

/// Encode the exact dequeued event and complete its guarded native frame.
pub(crate) fn write_dequeued_restart_reply<Payload,Encode>(
    event: RestartBusEvent<Payload>, owner: u128, captured_uid: Option<&[u8;32]>,
    current_uid: Option<&[u8;32]>, require_uid: bool, encode: Encode,
    writes: &[reply_delivery::MountWritePoll],
    flushes: &[reply_delivery::MountFlushPoll],
) -> (completed: Option<(Vec<u8>,usize,usize)>)
    where Encode: FnOnce(&RestartBusEvent<Payload>) -> Option<Vec<u8>>,
    requires encode.requires((&event,)),
    ensures completed matches Some((bytes,used,flushed)) ==>
        event.body.2.0 == Some(owner)
        && (match captured_uid {
            Some(uid) => (current_uid matches Some(current) && current@ == uid@)
                && (event.body.2.1 matches Some(target) ==> target@ == uid@),
            None => !require_uid && event.body.2.1.is_none(),
        })
        && encode.ensures((&event,),Some(bytes))
        && reply_delivery::write_prefix_authorized(writes@,used as int)
        && reply_delivery::write_prefix_segment_bounded(writes@,used as int,bytes@.len() as int + 4)
        && reply_delivery::write_prefix_bytes(writes@,used as int) == bytes@.len() + 4
        && reply_delivery::flush_completed(flushes@,flushed as int),
{
    use reply_delivery::{write_scoped_mount_reply,flush_scoped_mount_reply};
    if !crate::native_recipient::management_owner(event.body.2.0,owner)
        || !crate::native_transport_identity::allows(captured_uid,current_uid,event.body.2.1.as_ref(),require_uid)
    {
        return None;
    }
    let bytes = encode(&event)?;
    let (prefix,body) = crate::native_frame_segments::prepare_wire_body(bytes.as_slice())?;
    let (frame,used) = write_scoped_mount_reply(&prefix,body,writes)?;
    let flushed = flush_scoped_mount_reply(&frame,flushes)?;
    assert(body@ == bytes@);
    Some((bytes,used,flushed))
}

/// Only the exact bus event released by the native queue can complete a frame.
pub(crate) fn dequeue_and_write_restart_reply<Payload,Bus,Guard,Receipt,Send,Observe,Match,Encode>(
    bus: &Bus, event: RestartReplyEvent<Payload>, route: (Option<u64>,u64,bool,Option<Guard>,u64),
    send: Send, observe: Observe, matches: Match, expected_topic: &str, socket_owner: u128,
    captured_uid: Option<&[u8;32]>, selection_uid: Option<&[u8;32]>, dequeue_uid: Option<&[u8;32]>,
    current_uid: Option<&[u8;32]>, require_uid: bool,
    queue: &mut crate::native_delivery_queue::DeliveryQueue<RestartBusEvent<Payload>>,
    ahead: usize, charge: usize, slots: usize, budget: usize, schedule: &[bool],
    arrivals: Vec<(RestartBusEvent<Payload>,usize,bool)>, encode: Encode,
    writes: &[reply_delivery::MountWritePoll], flushes: &[reply_delivery::MountFlushPoll],
) -> (out: Option<(Vec<u8>,usize,usize)>)
    where Send: FnOnce(&Bus,RestartBusEvent<Payload>) -> Receipt,
        Observe: FnOnce(&Receipt) -> Option<RestartBusEvent<Payload>>,
        Match: FnOnce(&RestartBusEvent<Payload>) -> bool,
        Encode: FnOnce(&RestartBusEvent<Payload>) -> Option<Vec<u8>>,
    requires old(queue).contents().len() == ahead,
        forall|queued: RestartBusEvent<Payload>| send.requires((bus,queued)),
        forall|queued: &RestartBusEvent<Payload>| encode.requires((queued,)),
        forall|queued: RestartBusEvent<Payload>,receipt: &Receipt|
            #[trigger] send.ensures((bus,queued),*receipt) ==> observe.requires((receipt,)),
        forall|queued: RestartBusEvent<Payload>,receipt: &Receipt,observed: RestartBusEvent<Payload>|
            #[trigger] send.ensures((bus,queued),*receipt)
                 && #[trigger] observe.ensures((receipt,),Some(observed))
            ==> observed == queued && matches.requires((&observed,)),
    ensures final(queue).terminal() ==> out.is_none(),
        out matches Some((bytes,used,flushed)) ==>
        route.0 == Some(route.1) && route.2 && route.3.is_some()
        && !final(queue).terminal()
        && reply_delivery::write_prefix_authorized(writes@,used as int)
        && reply_delivery::write_prefix_segment_bounded(writes@,used as int,bytes@.len() as int + 4)
        && reply_delivery::write_prefix_bytes(writes@,used as int) == bytes@.len() + 4
        && reply_delivery::flush_completed(flushes@,flushed as int)
        && exists|frame: RestartBusEvent<Payload>,receipt: Receipt|
            #[trigger] send.ensures((bus,frame),receipt)
            && #[trigger] observe.ensures((&receipt,),Some(frame))
            && #[trigger] encode.ensures((&frame,),Some(bytes))
            && matches.ensures((&frame,),true)
            && frame.body == event && frame.body.0@ == expected_topic@
            && frame.stamp == route.0 && frame.sequence == route.4
            && frame.body.2.0 == Some(socket_owner)
            && match captured_uid {
                Some(uid) => (current_uid matches Some(current) && current@ == uid@)
                    && (frame.body.2.1 matches Some(target) ==> target@ == uid@),
                None => !require_uid && frame.body.2.1.is_none(),
            },
{
    let dequeued = dequeue_restart_reply(
        bus,event,route,send,observe,matches,expected_topic,socket_owner,captured_uid,selection_uid,
        dequeue_uid,require_uid,queue,ahead,charge,slots,budget,schedule,arrivals,
    )?;
    let ghost frame = dequeued;
    let output = write_dequeued_restart_reply(
        dequeued,socket_owner,captured_uid,current_uid,require_uid,encode,writes,flushes,
    )?;
    proof {
        let receipt = choose|receipt: Receipt| #[trigger] send.ensures((bus,frame),receipt)
            && #[trigger] observe.ensures((&receipt,),Some(frame))
            && matches.ensures((&frame,),true);
        assert(encode.ensures((&frame,),Some(output.0)));
    }
    Some(output)
}

/// Read exactly the completed frame body before decoding and correlating it.
pub(crate) fn read_flushed_restart_reply<'a,Body,Decode>(
    written: (Vec<u8>,usize,usize), frame: &'a [u8], limit: usize, chunks: &[&[u8]],
    expected_topic: &str, expected_id: &str, decode: Decode,
) -> (out: Option<Body>)
    where Decode: FnOnce(&'a [u8]) -> Result<(&'a str,Option<&'a str>,Body),()>,
    requires forall|body: &'a [u8]| decode.requires((body,)),
    ensures out matches Some(reply) ==> exists|body: &'a [u8],topic: &'a str,id: Option<&'a str>|
        #[trigger] decode.ensures((body,),Ok((topic,id,reply)))
        && topic@ == expected_topic@ && (id matches Some(value) && value@ == expected_id@)
        && frame@.skip(4) == body@ && body@ == written.0@
        && reply_delivery::mount_body_observed(chunks@,body@),
{
    use crate::native_frame_segments::{Incoming,incoming};
    let Incoming::Complete { body, consumed } = incoming(frame,limit) else { return None; };
    if consumed != frame.len() || body != written.0.as_slice() { return None; }
    assert(body@ =~= written.0@);
    let body = reply_delivery::complete_mount_reply_read(body,written.0.len(),chunks)?;
    let (topic,id,reply) = crate::native_admin_reply::decode_frame(body,decode).ok()?;
    if topic != expected_topic { return None; }
    let selected = crate::native_admin_reply::select_body(expected_id,id,reply)?;
    proof {
        assert(exists|observed: &'a [u8],route: &'a str,correlation: Option<&'a str>|
            #[trigger] decode.ensures((observed,),Ok((route,correlation,selected)))
            && route@ == expected_topic@ && (correlation matches Some(value) && value@ == expected_id@)
            && frame@.skip(4) == observed@ && observed@ == written.0@
            && reply_delivery::mount_body_observed(chunks@,observed@)) by {
            assert(decode.ensures((body,),Ok((topic,id,reply))));
        }
    }
    Some(selected)
}

/// Carry the request and host-selected metadata through the modeled subscription.
pub(super) fn route_retired_mount_event<'a>(
    actual_topic: &'a str, expected_topic: &str, requested: u128,
    session: &super::RestartSession<'a>, observed: Option<(&str,&str,Option<u128>)>, sequence: u64, subscribed: bool, device_live: bool, reserved: &RestartPublication, decoded: Result<(RestartMountOperation,u128,Option<&'a str>),u8>, wrong_route: u8,
) -> (out: Result<((RestartMountOperation,u128,Option<&'a str>),super::RestartSession<'a>,u64),u8>)
    ensures out == if restart_device_matches(*session,observed) && (observed.is_none() || device_live)
        && reserved.ready() && subscribed && !crate::admin_request_route::response_topic(vstd::utf8::encode_utf8(actual_topic@))
        && actual_topic@ == expected_topic@ {
        match decoded {
            Ok((operation,id,request_id)) if expected_topic@ == "astrid.v1.admin."@ + operation.suffix() =>
                Ok(((operation,id,request_id),*session,sequence)),
            Err(error) => Err(error),
            _ => Err(wrong_route),
        }
    } else { Err(wrong_route) },
{
    let device = crate::native_transport_identity::admit_ingress_device(
        session.2.is_none() && session.3.is_none(),observed,
        |device:&(&str,&str,Option<u128>)| -> (matched:bool)
            ensures matched == restart_device_matches(*session,Some(*device)),
        {
            crate::native_transport_identity::matches_session(
                session.4,session.2,session.3,device.0,device.1,device.2,
            )
        },
        wrong_route,
    )?;
    let envelope = crate::native_transport_identity::bind_ingress(
        (actual_topic,requested),session,
        |selected: &super::RestartSession<'a>| -> (stamp: super::RestartSession<'a>)
            ensures stamp == *selected,
        {
            let host = crate::native_transport_identity::ingress_authority(
                selected.4,selected.1,selected.2,selected.3,
            );
            let (mut alias,mut uid,mut key,mut generation) = (None,None,None,None);
            crate::native_transport_identity::stamp_ingress(
                host,&mut alias,&mut uid,&mut key,&mut generation,
            );
            // The modeled route retains the borrowed alias represented by
            // the owned string stored in the native envelope.
            assert(alias matches Some(name) && name@ == selected.4@);
            (selected.0,uid,key,generation,selected.4,selected.5)
        },
    );
    if !reserved.reserved { return Err(wrong_route); }
    let Some((delivery,handoff)) = crate::delivery_commit::recheck(
        reserved.delivery,reserved.handoff,reserved.delivery_required,reserved.inbox_required,
    ) else { return Err(wrong_route); };
    let routes = crate::delivery_commit::route_guards(
        delivery.as_ref(),
        |route:&u64| -> (out:Result<Option<u64>,u8>)
            ensures out == if reserved.route_live { Ok(Some(*route)) } else { Err(wrong_route) },
        { if reserved.route_live { Ok(Some(*route)) } else { Err(wrong_route) } },
        || -> (out:Option<u64>) ensures out.is_none(), { None },
    )?;
    let guard = crate::native_transport_identity::ingress_commit_guard(
        device,
        |device:(&str,&str,Option<u128>)| -> (out:Option<((&str,&str,Option<u128>),bool)>)
            ensures out == if device_live { Some((device,false)) } else { None },
        {
            crate::device_session_phase::retain_live_session(
                &device,
                |selected:&(&str,&str,Option<u128>)| -> (view:((&str,&str,Option<u128>),bool))
                    requires *selected == device,
                    ensures view == (*selected,!device_live),
                { (*selected,!device_live) },
                |view:&((&str,&str,Option<u128>),bool)| -> (retired:bool)
                    ensures retired == view.1,
                { view.1 },
            )
        },
    );
    let Some((envelope,held)) = crate::bus_publication::admit(envelope,guard)
        else { return Err(wrong_route); };
    let mut stamped = 0u64;
    crate::bus_publication::stamp_sequence(&mut stamped,sequence);
    let event = crate::bus_publication::broadcast(
        &(delivery,handoff),(stamped,envelope),(held,routes),
        |sender: &(Option<u64>,Option<u64>), event: (u64,((&str,u128),super::RestartSession<'a>))|
            -> (queued: Result<(u64,((&str,u128),super::RestartSession<'a>)),u8>)
            requires *sender == (delivery,handoff),
            ensures queued == if reserved.broadcast_has_receivers { Ok(event) } else { Err(wrong_route) },
        { if reserved.broadcast_has_receivers { Ok(event) } else { Err(wrong_route) } },
    )?;
    let Some((delivered,((topic,id),stamp))) = crate::bus_publication::matching_event(
        event,
        |_: &(u64,((&str,u128),super::RestartSession<'a>))| -> (matched: bool)
            ensures matched == subscribed,
        { subscribed },
    ) else { return Err(wrong_route); };
    if crate::admin_request_route::is_response(topic) { return Err(wrong_route); }
    let request = crate::admin_request_route::decode(&id,
        |body:&u128| -> (out:Result<(RestartMountOperation,u128,Option<&'a str>),u8>)
            requires *body == requested,
            ensures out == decoded,
        { decoded },
    );
    if request.is_err() && topic != expected_topic { return Err(wrong_route); }
    let (operation,request,request_id) = request?;
    let canonical = crate::admin_request_route::expected_topic(operation.topic_suffix());
    if canonical.as_str() != expected_topic { return Err(wrong_route); }
    let Ok((request,stamp,delivered)) = crate::admin_request_route::select(topic,canonical.as_str(),((operation,request,request_id),stamp,delivered))
        else { return Err(wrong_route); };
    Ok((request,stamp,delivered))
}


}
