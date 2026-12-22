//! Lookup against the native transport's exact topics and topic prefixes.

use vstd::prelude::*;

verus! {

pub(super) open spec fn accepts(rule: Seq<u8>, topic: Seq<u8>, prefix: bool) -> bool {
    if prefix { rule.is_prefix_of(topic) } else { rule == topic }
}

fn accepts_rule(rule: &[u8], topic: &[u8], prefix: bool) -> (accepted: bool)
    ensures accepted == accepts(rule@, topic@, prefix),
{
    if rule.len() > topic.len() || (!prefix && rule.len() != topic.len()) { return false; }
    let (candidate, _) = topic.split_at(rule.len());
    if candidate != rule { return false; }
    assert(candidate@ =~= rule@);
    if !prefix { assert(topic@ =~= rule@); }
    true
}

#[expect(clippy::arithmetic_side_effects, reason = "Verus proves i is below the slice length before each increment")]
fn listed(rules: &[&[u8]], topic: &[u8], prefix: bool) -> (found: bool)
    ensures found == (exists|i: int| 0 <= i < rules.len() &&
        accepts(#[trigger] rules@[i]@, topic@, prefix)),
{
    let mut i = 0;
    while i < rules.len()
        invariant i <= rules.len(),
            forall|j: int| 0 <= j < i ==> !accepts(#[trigger] rules@[j]@, topic@, prefix),
        decreases rules.len() - i,
    {
        if accepts_rule(rules[i], topic, prefix) { return true; }
        i += 1;
    }
    false
}

pub(super) open spec fn requires_mount_reply_publisher_spec(topic: Seq<u8>) -> bool {
    topic == b"astrid.v1.admin.response.storage.mount.status"@
        || topic == b"astrid.v1.admin.response.storage.mount.sync"@
        || topic == b"astrid.v1.admin.response.storage.mount.revoke"@
}

/// Mount management replies cross the native queue only from the kernel bus.
pub(super) fn requires_mount_reply_publisher(topic: &[u8]) -> (required: bool)
    ensures required == requires_mount_reply_publisher_spec(topic@),
{
    accepts_rule(b"astrid.v1.admin.response.storage.mount.status", topic, false)
        || accepts_rule(b"astrid.v1.admin.response.storage.mount.sync", topic, false)
        || accepts_rule(b"astrid.v1.admin.response.storage.mount.revoke", topic, false)
}

/// Admit protected mount replies only after checking their observed bus provenance.
pub(super) fn admits_mount_reply<E, Provenance>(
    event: &E, topic: &[u8], provenance: Provenance,
) -> (allowed: bool)
    where Provenance: FnOnce(&E) -> bool,
    requires provenance.requires((event,)),
    ensures
        !requires_mount_reply_publisher_spec(topic@) ==> allowed,
        requires_mount_reply_publisher_spec(topic@) ==> provenance.ensures((event,), allowed),
{
    !requires_mount_reply_publisher(topic) || provenance(event)
}

/// Release the very event whose publisher was checked to native routing.
pub(super) fn select_mount_reply<'a,E,Provenance>(
    event: &'a E, topic: Option<&[u8]>, provenance: Provenance,
) -> (out: Option<&'a E>)
    where Provenance: FnOnce(&E) -> bool,
    requires provenance.requires((event,)),
    ensures out.is_some() ==> out == Some(event),
        (topic matches Some(name) && requires_mount_reply_publisher_spec(name@))
            ==> provenance.ensures((event,),out.is_some()),
        !(topic matches Some(name) && requires_mount_reply_publisher_spec(name@))
            ==> out == Some(event),
{
    let Some(name) = topic else { return Some(event); };
    if admits_mount_reply(event,name,provenance) { Some(event) } else { None }
}

/// Read the routing topic from the event whose publisher is checked.
pub(super) fn select_observed_mount_reply<'a, E, Topic, Provenance>(
    event: &'a E, topic_of: Topic, provenance: Provenance,
) -> (out: Option<&'a E>)
    where Topic: FnOnce(&'a E) -> Option<&'a [u8]>,
        Provenance: FnOnce(&E) -> bool,
    requires topic_of.requires((event,)), provenance.requires((event,)),
    ensures out.is_some() ==> out == Some(event),
        exists|topic: Option<&'a [u8]>| #[trigger] topic_of.ensures((event,), topic)
            && (topic matches Some(name) && requires_mount_reply_publisher_spec(name@)
                ==> provenance.ensures((event,), out.is_some()))
            && (!(topic matches Some(name) && requires_mount_reply_publisher_spec(name@))
                ==> out == Some(event)),
{
    let topic = topic_of(event);
    let selected = select_mount_reply(event, topic, provenance);
    proof {
        assert(topic_of.ensures((event,), topic));
    }
    selected
}

/// Route only the observed event selected by its topic and publisher.
pub(super) fn route_observed_mount_reply<'a, E, Topic, Provenance, Route, Output>(
    event: &'a E, topic_of: Topic, provenance: Provenance, route: Route,
) -> (out: Option<Output>)
    where Topic: FnOnce(&'a E) -> Option<&'a [u8]>,
        Provenance: FnOnce(&E) -> bool, Route: FnOnce(&'a E) -> Output,
    requires topic_of.requires((event,)), provenance.requires((event,)), route.requires((event,)),
    ensures out matches Some(output) ==> route.ensures((event,), output)
        && exists|topic: Option<&'a [u8]>| #[trigger] topic_of.ensures((event,), topic)
            && ((topic matches Some(name) && requires_mount_reply_publisher_spec(name@))
                ==> provenance.ensures((event,), true)),
{
    let selected = select_observed_mount_reply(event, topic_of, provenance)?;
    let output = route(selected);
    proof {
        assert(route.ensures((event,), output));
    }
    Some(output)
}

/// Pass the selected envelope to the live registry, if it still exists.
pub(super) fn route_to_live_registry<'a, E, Registry, Route, Output>(
    event: &'a E, registry: Option<Registry>, route: Route,
) -> (out: Option<Output>)
    where Route: FnOnce(Registry, &'a E) -> Output,
    requires registry matches Some(live) ==> route.requires((live, event)),
    ensures match registry {
        Some(live) => out matches Some(output) && route.ensures((live, event), output),
        None => out.is_none(),
    },
{
    let live = registry?;
    Some(route(live, event))
}

/// Prepare the same envelope that passed the connection's delivery checks.
pub(super) fn admit_queue_event<E, Admit, Prepare, Queued>(
    event: E, admit: Admit, prepare: Prepare,
) -> (out: Option<Queued>)
    where Admit: FnOnce(&E) -> bool,
        Prepare: FnOnce(E) -> Queued,
    requires admit.requires((&event,)),
        admit.ensures((&event,), true) ==> prepare.requires((event,)),
    ensures out matches Some(queued) ==> admit.ensures((&event,), true)
        && prepare.ensures((event,), queued),
{
    let admitted = admit(&event);
    let ghost checked = event;
    let out = if admitted { Some(prepare(event)) } else { None };
    assert(admit.ensures((&checked,), admitted));
    out
}

/// Mount replies retain their authenticated envelope at queue admission.
pub(super) fn prepare_routed_event<E, Preserve, Rewrite>(
    event: E, preserve: Preserve, rewrite: Rewrite,
) -> (queued: E)
    where Preserve: FnOnce(&E) -> bool, Rewrite: FnOnce(E) -> E,
    requires preserve.requires((&event,)),
        preserve.ensures((&event,), false) ==> rewrite.requires((event,)),
    ensures exists|preserved: bool| #[trigger] preserve.ensures((&event,), preserved)
        && (if preserved { queued == event } else { rewrite.ensures((event,), queued) }),
{
    let preserved = preserve(&event);
    let ghost original = event;
    let queued = if preserved { event } else { rewrite(event) };
    proof { assert(preserve.ensures((&original,), preserved)); }
    queued
}

/// Mount replies use the connection owner, regardless of any active turn.
pub(super) fn mount_reply_owner(
    topic: &[u8], stamp: Option<u128>, connection: u128,
) -> (allowed: Option<bool>)
    ensures allowed == if requires_mount_reply_publisher_spec(topic@) {
        Some(stamp == Some(connection))
    } else { None },
{
    if !requires_mount_reply_publisher(topic) { return None; }
    Some(stamp == Some(connection))
}

/// Only chat stream frames may enter the wire-payload reconciliation path.
pub(super) fn reconciles_stream(topic: &[u8]) -> (reconciles: bool)
    ensures reconciles == (topic@ == b"agent.v1.response"@ || topic@ == b"agent.v1.stream.delta"@),
{
    accepts_rule(b"agent.v1.response", topic, false)
        || accepts_rule(b"agent.v1.stream.delta", topic, false)
}

/// Only a guest-produced kernel response requires a live producer ticket.
pub(super) fn requires_guest_response_ticket(guest_origin: bool, topic: &[u8]) -> (required: bool)
    ensures required == (guest_origin && b"astrid.v1.response."@.is_prefix_of(topic@)),
{
    guest_origin && accepts_rule(b"astrid.v1.response.", topic, true)
}

pub(super) fn ingress(blocked: bool, capsule: bool, control: bool) -> (allowed: bool)
    ensures allowed == (!blocked && (capsule || control)),
{
    !blocked && (capsule || control)
}

pub(super) fn exact(rules: &[&[u8]], topic: &[u8]) -> (found: bool)
    ensures found == (exists|i: int| 0 <= i < rules.len() && #[trigger] rules@[i]@ == topic@),
{
    listed(rules, topic, false)
}

pub(super) fn under(rules: &[&[u8]], topic: &[u8]) -> (found: bool)
    ensures found == (exists|i: int| 0 <= i < rules.len() && (#[trigger] rules@[i]@).is_prefix_of(topic@)),
{
    listed(rules, topic, true)
}

}
