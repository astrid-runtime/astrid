//! Tests for the `astrid:ipc` host implementation: audit-scope self-scoping,
//! `publish-as` host-derived principal enforcement (issue #45/#852), and
//! per-device `device_key_id` stamping for cap-gate scope attenuation.
//!
//! Split out of `ipc.rs` to stay under the 1000-line CI cap; included via
//! `#[path]` so `super::*` resolves to the parent `ipc` module and reaches its
//! private items (`AUDIT_TOPIC`, `pattern_covers_audit`, `publish_inner`).

use super::*;
use crate::engine::wasm::bindings::astrid::ipc::host::Host as IpcHost;
use crate::engine::wasm::test_fixtures::minimal_host_state;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn subscription_drop_preserves_unrelated_entries_and_quota() {
    const RESPONSE_TOPIC: &str = "provider.v1.response";

    let rt = tokio::runtime::Handle::current();
    let mut state = host_state_for(rt, "alice", false, &[AUDIT_TOPIC, RESPONSE_TOPIC]);
    let selected = IpcHost::subscribe(&mut state, AUDIT_TOPIC.to_owned()).unwrap();
    let peer = IpcHost::subscribe(&mut state, RESPONSE_TOPIC.to_owned()).unwrap();
    let unrelated = state.resource_table.push("keep").unwrap();
    let selected_rep = selected.rep();

    HostSubscription::drop(&mut state, Resource::new_own(unrelated.rep())).unwrap();
    assert_eq!(state.resource_table.get(&unrelated).unwrap(), &"keep");
    HostSubscription::drop(&mut state, Resource::new_borrow(selected_rep)).unwrap();
    assert_eq!(state.subscription_count, 2);
    publish_audit(&state.event_bus, "alice");
    assert_eq!(drained_principals(&mut state, &selected), ["alice"]);

    HostSubscription::drop(&mut state, selected).unwrap();
    assert_eq!(state.subscription_count, 1);
    HostSubscription::drop(&mut state, Resource::new_own(selected_rep)).unwrap();
    assert_eq!(state.subscription_count, 1);
    publish_response(&state.event_bus, RESPONSE_TOPIC, "alice");
    assert_eq!(drained_principals(&mut state, &peer), ["alice"]);
    HostSubscription::drop(&mut state, peer).unwrap();
    assert_eq!(state.subscription_count, 0);
    assert_eq!(state.resource_table.delete(unrelated).unwrap(), "keep");
    assert!(state.resource_table.is_empty());
}

#[test]
fn audit_topic_literal_pinned() {
    // The capsule-local `AUDIT_TOPIC` must stay byte-equal to the
    // kernel's sole publisher (`astrid_kernel::kernel_router::AUDIT_TOPIC`)
    // and the gateway SSE consumer (`astrid-gateway`'s
    // `events::AUDIT_TOPIC`). The capsule cannot import the kernel
    // constant without a dependency cycle, so this pins the literal the
    // capsule routes against. If the kernel ever renames the topic,
    // `pattern_covers_audit` would otherwise silently stop recognising
    // audit subscriptions and leave them on the unscoped firehose default
    // for the renamed topic — exactly the drift the doc comment promises
    // is guarded. The separate firehose capability identifier is checked
    // against registry revision 1 by `tests::secondary_enforcement_ids_are_registered`.
    assert_eq!(AUDIT_TOPIC, "astrid.v1.audit.entry");
}

// ── pattern_covers_audit (route-layer matcher, NOT topic_matches) ──

#[test]
fn pattern_covers_audit_via_route_matcher() {
    // Exact + audit-subtree wildcard + broad superset all COVER the
    // audit topic via the route matcher's trailing-suffix branch.
    assert!(pattern_covers_audit("astrid.v1.audit.entry"));
    assert!(pattern_covers_audit("astrid.v1.audit.*"));
    // The wildcard-superset bypass the route matcher closes: the
    // capsule's own topic_matches CANNOT see this coverage, but the
    // route matcher (what the bus routes with) DOES.
    assert!(pattern_covers_audit("astrid.v1.*"));
    assert!(pattern_covers_audit("astrid.*"));

    // Non-audit patterns are not covered by the audit-firehose rule. They may
    // still be scoped by the invocation-local waiter rule (#1476).
    assert!(!pattern_covers_audit("astrid.v1.request.*"));
    assert!(!pattern_covers_audit("astrid.v1.session.*"));
    assert!(!pattern_covers_audit("astrid.v1.audit"));
    assert!(!pattern_covers_audit("user.prompt"));
}

/// Build a routed publish on `bus` for an audit entry attributed to
/// `principal` (mirrors the kernel's `record_admin_audit` shape: topic
/// `astrid.v1.audit.entry`, `with_principal`).
fn publish_audit(bus: &astrid_events::EventBus, principal: &str) {
    let msg = InternalIpcMessage::new(
        Topic::from_raw(AUDIT_TOPIC),
        IpcPayload::RawJson(serde_json::json!({ "principal": principal })),
        uuid::Uuid::nil(),
    )
    .with_principal(principal.to_string());
    bus.publish(AstridEvent::Ipc {
        metadata: EventMetadata::new("test_kernel"),
        message: msg,
    });
}

/// Drain the subscription's delivered messages and collect the
/// `Verified` principal strings.
fn polled_principals_once(state: &mut HostState, sub: &Resource<Subscription>) -> Vec<String> {
    let envelope = HostSubscription::poll(state, Resource::new_borrow(sub.rep()))
        .expect("poll should succeed");
    envelope
        .messages
        .iter()
        .map(|m| match &m.principal {
            PrincipalAttribution::Verified(p) | PrincipalAttribution::Claimed(p) => p.clone(),
            PrincipalAttribution::System => "<system>".to_string(),
        })
        .collect()
}

fn drained_principals(state: &mut HostState, sub: &Resource<Subscription>) -> Vec<String> {
    let mut principals = Vec::new();
    loop {
        let next = polled_principals_once(state, sub);
        if next.is_empty() {
            break;
        }
        principals.extend(next);
    }
    principals
}

fn host_state_for(
    rt: tokio::runtime::Handle,
    owner: &str,
    firehose: bool,
    subscribe_acl: &[&str],
) -> HostState {
    let mut state = minimal_host_state(rt);
    state.principal = astrid_core::PrincipalId::new(owner).expect("valid principal");
    state.audit_firehose = firehose;
    state.ipc_subscribe_patterns = subscribe_acl.iter().map(|s| (*s).to_string()).collect();
    state
}

fn set_interceptor_principal(state: &mut HostState, principal: &str) {
    state.system_runtime = true;
    state.interceptor_active = true;
    state.caller_context = Some(
        InternalIpcMessage::new(
            Topic::from_raw("test.v1.request"),
            IpcPayload::RawJson(serde_json::json!({})),
            uuid::Uuid::new_v4(),
        )
        .with_principal(principal.to_string()),
    );
}

fn publish_response(bus: &astrid_events::EventBus, topic: &str, principal: &str) {
    let message = InternalIpcMessage::new(
        Topic::from_raw(topic),
        IpcPayload::RawJson(serde_json::json!({ "for": principal })),
        uuid::Uuid::new_v4(),
    )
    .with_principal(principal.to_string());
    bus.publish(AstridEvent::Ipc {
        metadata: EventMetadata::new("test_provider"),
        message,
    });
}

#[tokio::test]
async fn interceptor_created_waiters_are_scoped_to_effective_principals() {
    let rt = tokio::runtime::Handle::current();
    let mut alice = host_state_for(rt.clone(), "default", false, &["provider.v1.response"]);
    let mut bob = host_state_for(rt, "default", false, &["provider.v1.response"]);
    bob.event_bus = alice.event_bus.clone();
    set_interceptor_principal(&mut alice, "alice");
    set_interceptor_principal(&mut bob, "bob");

    // Both invocation-local waiters use the same static response topic at the
    // same time, matching the context-compaction failure in #1476.
    let alice_waiter =
        IpcHost::subscribe(&mut alice, "provider.v1.response".to_string()).expect("alice waiter");
    let bob_waiter =
        IpcHost::subscribe(&mut bob, "provider.v1.response".to_string()).expect("bob waiter");

    let bus = alice.event_bus.clone();
    publish_response(&bus, "provider.v1.response", "bob");
    publish_response(&bus, "provider.v1.response", "alice");
    bus.publish(AstridEvent::Ipc {
        metadata: EventMetadata::new("kernel"),
        message: InternalIpcMessage::new(
            Topic::from_raw("provider.v1.response"),
            IpcPayload::RawJson(serde_json::json!({ "for": "system" })),
            uuid::Uuid::new_v4(),
        ),
    });

    assert_eq!(drained_principals(&mut alice, &alice_waiter), ["alice"]);
    assert_eq!(drained_principals(&mut bob, &bob_waiter), ["bob"]);
}

#[tokio::test]
async fn interceptor_created_waiter_keeps_same_principal_delivery() {
    let rt = tokio::runtime::Handle::current();
    let mut alice = host_state_for(rt, "default", false, &["provider.v1.response"]);
    set_interceptor_principal(&mut alice, "alice");
    let bus = alice.event_bus.clone();
    let waiter =
        IpcHost::subscribe(&mut alice, "provider.v1.response".to_string()).expect("alice waiter");

    publish_response(&bus, "provider.v1.response", "alice");
    publish_response(&bus, "provider.v1.response", "alice");

    assert_eq!(drained_principals(&mut alice, &waiter), ["alice", "alice"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_subscription_uses_shared_runtime_publication_gate() {
    let rt = tokio::runtime::Handle::current();
    let mut state = host_state_for(rt, "alice", false, &[AUDIT_TOPIC]);
    state.route_admission_gate = astrid_events::RouteAdmissionGate::staged();
    let gate = state.route_admission_gate.clone();
    let bus = state.event_bus.clone();
    let sub = IpcHost::subscribe(&mut state, AUDIT_TOPIC.to_string())
        .expect("staged runtime may establish its route");

    publish_audit(&bus, "alice");
    assert!(
        drained_principals(&mut state, &sub).is_empty(),
        "prepared runtime must not receive external events before publication"
    );

    gate.publish();
    publish_audit(&bus, "alice");
    assert_eq!(drained_principals(&mut state, &sub), ["alice"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn persistent_subscription_drops_foreign_principal_messages() {
    let rt = tokio::runtime::Handle::current();
    // Principal runtimes are isolated per owner: a persistent run-loop
    // subscription admits the owner plus system events only. A message from
    // a foreign principal must be refused at route admission, never reach
    // the guest, and never retarget the host's invocation context.
    let mut state = host_state_for(
        rt,
        "default",
        false,
        &["cli.v1.command.run.*", "session.v1.request.list"],
    );
    assert_eq!(state.principal, astrid_core::PrincipalId::default());
    let bus = state.event_bus.clone();

    // Faithful to the adversarial run loop: two subscriptions.
    let session_sub = IpcHost::subscribe(&mut state, "session.v1.request.list".to_string())
        .expect("subscribe session allowed");
    let run_sub = IpcHost::subscribe(&mut state, "cli.v1.command.run.*".to_string())
        .expect("subscribe run allowed");

    // A same-principal session request is admitted and installs the owner's
    // invocation context.
    let sess = InternalIpcMessage::new(
        Topic::from_raw("session.v1.request.list"),
        IpcPayload::RawJson(serde_json::json!({"correlation_id":"deadbeef"})),
        uuid::Uuid::nil(),
    )
    .with_principal("default".to_string());
    bus.publish(AstridEvent::Ipc {
        metadata: EventMetadata::new("kernel"),
        message: sess,
    });
    // recv is async; use poll to drain deterministically (same install path).
    let _ = HostSubscription::poll(&mut state, Resource::new_borrow(session_sub.rep()))
        .expect("poll session ok");
    assert_eq!(
        state.effective_principal(),
        astrid_core::PrincipalId::default()
    );

    // A foreign principal's command on a pattern the run loop also watches
    // must never be delivered by the owner-scoped route.
    let msg = InternalIpcMessage::new(
        Topic::from_raw("cli.v1.command.run.astrid-capsule-adversarial"),
        IpcPayload::RawJson(serde_json::json!({"req_id":"abc","command":"adversarial-elicit"})),
        uuid::Uuid::nil(),
    )
    .with_principal("agent-user".to_string());
    bus.publish(AstridEvent::Ipc {
        metadata: EventMetadata::new("cli"),
        message: msg,
    });

    let env = HostSubscription::poll(&mut state, Resource::new_borrow(run_sub.rep()))
        .expect("poll run ok");
    assert!(
        env.messages.is_empty(),
        "foreign-principal message must not reach a principal-owned run loop"
    );
    assert_eq!(
        state.effective_principal(),
        astrid_core::PrincipalId::default(),
        "dropped foreign message must not retarget invocation context"
    );
}

#[tokio::test]
async fn persistent_subscription_delivers_and_stamps_owner_principal() {
    let rt = tokio::runtime::Handle::current();
    let mut state = host_state_for(rt, "agent-user", false, &["cli.v1.command.run.*"]);

    let run_sub = IpcHost::subscribe(&mut state, "cli.v1.command.run.*".to_string())
        .expect("subscribe run allowed");
    let bus = state.event_bus.clone();

    let msg = InternalIpcMessage::new(
        Topic::from_raw("cli.v1.command.run.astrid-capsule-adversarial"),
        IpcPayload::RawJson(serde_json::json!({"req_id":"abc","command":"adversarial-elicit"})),
        uuid::Uuid::nil(),
    )
    .with_principal("agent-user".to_string());
    bus.publish(AstridEvent::Ipc {
        metadata: EventMetadata::new("cli"),
        message: msg,
    });

    let env = HostSubscription::poll(&mut state, Resource::new_borrow(run_sub.rep()))
        .expect("poll run ok");
    assert_eq!(env.messages.len(), 1, "owner message must be delivered");
    assert_eq!(
        state.effective_principal(),
        astrid_core::PrincipalId::new("agent-user").unwrap(),
        "delivered owner message must stamp the invocation context"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn subscribe_audit_default_is_scoped_regression() {
    // THE bug regression. A capsule with audit_firehose=false and the
    // audit topic in its ACL, owner=alice, must receive ONLY alice's
    // entries — bob's leak on today's unconditional firehose default.
    let rt = tokio::runtime::Handle::current();
    let mut state = host_state_for(rt, "alice", false, &["astrid.v1.audit.entry"]);
    let bus = state.event_bus.clone();

    let sub = IpcHost::subscribe(&mut state, AUDIT_TOPIC.to_string())
        .expect("subscribe should be allowed by the ACL");

    for _ in 0..5 {
        publish_audit(&bus, "alice");
    }
    for _ in 0..5 {
        publish_audit(&bus, "bob");
    }

    let got = drained_principals(&mut state, &sub);
    assert_eq!(got.len(), 5, "only alice's five entries are delivered");
    assert!(
        got.iter().all(|p| p == "alice"),
        "no foreign-principal audit entry may leak, got: {got:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn subscribe_wildcard_superset_is_scoped() {
    // A broad `astrid.v1.*` subscription (covers audit) by a
    // non-firehose capsule is still scoped — closes the wildcard bypass.
    let rt = tokio::runtime::Handle::current();
    let mut state = host_state_for(rt, "alice", false, &["astrid.v1.*"]);
    let bus = state.event_bus.clone();

    let sub = IpcHost::subscribe(&mut state, "astrid.v1.*".to_string())
        .expect("subscribe should be allowed by the ACL");

    publish_audit(&bus, "alice");
    publish_audit(&bus, "bob");

    let got = drained_principals(&mut state, &sub);
    assert!(
        got.iter().all(|p| p == "alice"),
        "wildcard superset must not leak bob's audit entry, got: {got:?}"
    );
    assert_eq!(got.len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn subscribe_firehose_holder_unscoped() {
    // audit_firehose=true ⇒ unscoped: both alice and bob delivered.
    let rt = tokio::runtime::Handle::current();
    let mut state = host_state_for(rt, "alice", true, &["astrid.v1.audit.entry"]);
    let bus = state.event_bus.clone();

    let sub = IpcHost::subscribe(&mut state, AUDIT_TOPIC.to_string())
        .expect("subscribe should be allowed by the ACL");

    publish_audit(&bus, "alice");
    publish_audit(&bus, "bob");

    let got = drained_principals(&mut state, &sub);
    assert_eq!(got.len(), 2, "firehose holder receives both principals");
    assert!(got.iter().any(|p| p == "alice"));
    assert!(got.iter().any(|p| p == "bob"));
}

#[tokio::test]
async fn audit_firehose_holder_remains_unscoped_during_interceptor() {
    let rt = tokio::runtime::Handle::current();
    let mut state = host_state_for(rt, "default", true, &[AUDIT_TOPIC]);
    set_interceptor_principal(&mut state, "alice");
    let bus = state.event_bus.clone();

    let sub = IpcHost::subscribe(&mut state, AUDIT_TOPIC.to_string())
        .expect("firehose subscription should be allowed");
    publish_audit(&bus, "alice");
    publish_audit(&bus, "bob");

    let got = drained_principals(&mut state, &sub);
    assert_eq!(got.len(), 2, "explicit firehose authority remains unscoped");
    assert!(got.iter().any(|principal| principal == "alice"));
    assert!(got.iter().any(|principal| principal == "bob"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn principal_route_admits_owner_and_system_but_rejects_peer() {
    // Principal runtimes scope every route to their immutable owner, not only
    // audit routes. Cross-principal fan-in belongs to an explicit System
    // runtime (or the separately-granted audit firehose).
    let rt = tokio::runtime::Handle::current();
    let mut state = host_state_for(rt, "alice", false, &["astrid.v1.session.*"]);
    let bus = state.event_bus.clone();

    let sub = IpcHost::subscribe(&mut state, "astrid.v1.session.*".to_string())
        .expect("subscribe should be allowed by the ACL");

    // Publish session events from two principals.
    for who in ["alice", "bob"] {
        let msg = InternalIpcMessage::new(
            Topic::from_raw("astrid.v1.session.update"),
            IpcPayload::RawJson(serde_json::json!({})),
            uuid::Uuid::nil(),
        )
        .with_principal(who.to_string());
        bus.publish(AstridEvent::Ipc {
            metadata: EventMetadata::new("test"),
            message: msg,
        });
    }
    bus.publish(AstridEvent::Ipc {
        metadata: EventMetadata::new("kernel"),
        message: InternalIpcMessage::new(
            Topic::from_raw("astrid.v1.session.update"),
            IpcPayload::RawJson(serde_json::json!({})),
            uuid::Uuid::nil(),
        ),
    });

    let got = drained_principals(&mut state, &sub);
    assert_eq!(
        got,
        vec!["alice", "<system>"],
        "principal route must admit owner and kernel while rejecting peers"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn subscription_poll_returns_single_principal_envelope() {
    // HostState installs one invocation context per returned envelope. If a
    // single poll batches messages from different principals, the later
    // message executes under the first message's KV/env/secret/publish context.
    let rt = tokio::runtime::Handle::current();
    let mut state = host_state_for(rt, "alice", false, &["astrid.v1.session.*"]);
    state.system_runtime = true;
    let bus = state.event_bus.clone();

    let sub = IpcHost::subscribe(&mut state, "astrid.v1.session.*".to_string())
        .expect("subscribe should be allowed by the ACL");

    for who in ["alice", "bob"] {
        let msg = InternalIpcMessage::new(
            Topic::from_raw("astrid.v1.session.update"),
            IpcPayload::RawJson(serde_json::json!({})),
            uuid::Uuid::nil(),
        )
        .with_principal(who.to_string());
        bus.publish(AstridEvent::Ipc {
            metadata: EventMetadata::new("test"),
            message: msg,
        });
    }

    let first = polled_principals_once(&mut state, &sub);
    assert_eq!(
        first.len(),
        1,
        "one poll envelope must not mix principal contexts"
    );
    let second = polled_principals_once(&mut state, &sub);
    assert_eq!(
        second.len(),
        1,
        "the next principal remains available through a subsequent poll"
    );
    assert_ne!(
        first[0], second[0],
        "the test setup should exercise cross-principal fan-in"
    );
}

#[tokio::test]
async fn subscribe_rejects_non_terminal_wildcard() {
    // Regression guard for the daemon-down crash (capsule-cli #25). The cli
    // run loop tried to runtime-subscribe to a multi-wildcard pattern; the
    // syntactic gate returned InvalidInput, run() returned Err before
    // signal_ready, and the whole daemon went unreachable (the cli owns the
    // socket). The patterns are even DECLARED in the subscribe ACL here — the
    // gate rejects them regardless, so a manifest can declare a [subscribe]
    // pattern a runtime subscribe can never use. Pin it: a `*` that is not the
    // final segment is rejected; the single trailing `*` the fix kept works.
    let rt = tokio::runtime::Handle::current();
    let acl = &[
        "astrid.v1.admin.response.*",
        "astrid.v1.admin.response.*.*",
        "astrid.v1.admin.response.*.*.*",
    ];
    let mut state = host_state_for(rt, "default", false, acl);

    assert!(
        matches!(
            IpcHost::subscribe(&mut state, "astrid.v1.admin.response.*.*".to_string()),
            Err(ErrorCode::InvalidInput)
        ),
        "a non-terminal wildcard must be rejected even when declared in the ACL",
    );
    assert!(
        matches!(
            IpcHost::subscribe(&mut state, "astrid.v1.admin.response.*.*.*".to_string()),
            Err(ErrorCode::InvalidInput)
        ),
        "a deeper multi-wildcard must be rejected too",
    );
    assert!(
        IpcHost::subscribe(&mut state, "astrid.v1.admin.response.*".to_string()).is_ok(),
        "the single trailing wildcard the fix kept must be subscribable",
    );
}

// ── publish-as principal enforcement (issue #45/#852) ──

/// The self-stamp fix: when the source connection carries a kernel-verified
/// principal (recorded by the framed read that pulled the frame), `publish-as`
/// stamps THAT principal and ignores the capsule-supplied name. A socket
/// client that authenticated as `claude` but names `default` (admin) on the
/// wire cannot escalate — the kernel-bound identity wins.
#[tokio::test]
async fn publish_as_verified_principal_overrides_claimed_name() {
    let rt = tokio::runtime::Handle::current();
    let mut state = minimal_host_state(rt);
    state.has_uplink_capability = true;
    state.system_runtime = true;
    state.ipc_publish_patterns = vec!["client.v1.*".to_string()];
    state.ipc_subscribe_patterns = vec!["client.v1.*".to_string()];
    // The framed read recorded the connection's verified principal.
    state.ingress_publication = crate::engine::wasm::host_state::IngressPublication::from_frame(
        br#"{"topic":"client.v1.connect","payload":{}}"#,
    );
    state.ingress_principal = Some(astrid_core::PrincipalId::new("claude").unwrap());
    let request_owner = astrid_events::ipc::RequestOwnerId::generate();
    state.ingress_request_owner = Some(request_owner);
    let mut bus_receiver = state.event_bus.subscribe_topic("client.v1.connect");

    let sub = IpcHost::subscribe(&mut state, "client.v1.connect".to_string())
        .expect("subscribe allowed by ACL");

    // The client lies on the wire: it names `default`.
    IpcHost::publish_as(
        &mut state,
        "client.v1.connect".to_string(),
        "{}".to_string(),
        "default".to_string(),
    )
    .await
    .expect("publish_as should succeed");

    assert_eq!(
        drained_principals(&mut state, &sub),
        vec!["claude".to_string()],
        "the verified principal must override the claimed name (no escalation)"
    );
    let event = bus_receiver.try_recv().expect("one published message");
    let AstridEvent::Ipc { message, .. } = &*event else {
        panic!("expected an Ipc event");
    };
    assert_eq!(
        message.request_owner,
        Some(request_owner),
        "publish-as must carry the authenticated connection owner"
    );
}

/// An UNAUTHENTICATED (unbound) connection is stamped with the reserved
/// no-capability `anonymous` identity, NOT the principal it claimed — an
/// unproven claim earns no privilege (issue #45/#852). This is the residual
/// self-stamp #932 left for unbound connections, now closed: a client that
/// did not authenticate cannot act as `default` (or any named principal).
#[tokio::test]
async fn publish_as_unbound_connection_is_stamped_anonymous() {
    let rt = tokio::runtime::Handle::current();
    let mut state = minimal_host_state(rt);
    state.has_uplink_capability = true;
    state.system_runtime = true;
    state.ipc_publish_patterns = vec!["client.v1.*".to_string()];
    state.ipc_subscribe_patterns = vec!["client.v1.*".to_string()];
    // No in-flight verified principal (an unbound connection).
    assert_eq!(state.ingress_principal, None);

    let sub = IpcHost::subscribe(&mut state, "client.v1.connect".to_string())
        .expect("subscribe allowed by ACL");

    // The client claims `default` (admin) without having authenticated.
    IpcHost::publish_as(
        &mut state,
        "client.v1.connect".to_string(),
        "{}".to_string(),
        "default".to_string(),
    )
    .await
    .expect("publish_as should succeed");

    assert_eq!(
        drained_principals(&mut state, &sub),
        vec![astrid_core::principal::PrincipalId::anonymous().to_string()],
        "an unauthenticated connection's claim earns no privilege — stamped anonymous"
    );
}

// ── publish-as device-scope stamping (per-device cap attenuation) ──

/// Drain ONE internal message off a raw bus subscription and return its
/// host-derived `device_key_id`. The guest WIT translation (`to_wit_message`)
/// drops `device_key_id`, so the stamping must be observed on the internal
/// `IpcMessage` the kernel cap-gate actually reads — subscribe straight on
/// the bus, not through `IpcHost::subscribe`.
fn first_device_binding(
    receiver: &mut astrid_events::EventReceiver,
) -> (Option<String>, Option<uuid::Uuid>) {
    let event = receiver.try_recv().expect("one published message");
    match &*event {
        AstridEvent::Ipc { message, .. } => (
            message.device_key_id.clone(),
            message.device_registration_id,
        ),
        _ => panic!("expected an Ipc event"),
    }
}

#[tokio::test]
async fn publish_as_refuses_a_device_stamp_without_a_session() {
    let rt = tokio::runtime::Handle::current();
    let mut state = minimal_host_state(rt);
    state.has_uplink_capability = true;
    state.ipc_publish_patterns = vec!["client.v1.*".to_string()];
    // The framed read recorded the connection's verified principal AND the
    // device key_id that authenticated it.
    state.ingress_publication = crate::engine::wasm::host_state::IngressPublication::from_frame(
        br#"{"topic":"client.v1.connect","payload":{}}"#,
    );
    state.ingress_principal = Some(astrid_core::PrincipalId::new("claude").unwrap());
    state.ingress_device_key_id = Some("dev-abc123".to_string());

    let mut receiver = state.event_bus.subscribe_topic("client.v1.connect");

    let result = IpcHost::publish_as(
        &mut state,
        "client.v1.connect".to_string(),
        "{}".to_string(),
        "default".to_string(),
    )
    .await;
    assert!(matches!(result, Err(ErrorCode::CapabilityDenied)));
    assert!(receiver.try_recv().is_none());
}

/// An unbound (unauthenticated) connection carries no device key_id, so
/// `publish_as` stamps `None` — the anonymous principal already fails closed
/// on every capability check, and a missing device id is the unattenuated
/// (full-principal) default the kernel reads as "no device floor".
#[tokio::test]
async fn publish_as_unbound_stamps_no_device_key_id() {
    let rt = tokio::runtime::Handle::current();
    let mut state = minimal_host_state(rt);
    state.has_uplink_capability = true;
    state.ipc_publish_patterns = vec!["client.v1.*".to_string()];
    assert_eq!(state.ingress_device_key_id, None);

    let mut receiver = state.event_bus.subscribe_topic("client.v1.connect");

    IpcHost::publish_as(
        &mut state,
        "client.v1.connect".to_string(),
        "{}".to_string(),
        "default".to_string(),
    )
    .await
    .expect("publish_as should succeed");

    let (device_key_id, registration) = first_device_binding(&mut receiver);
    assert_eq!(registration, None);
    assert_eq!(
        device_key_id, None,
        "an unbound connection must not stamp a device key_id"
    );
}

/// A self-triggered capsule publish has no caller device to inherit. An
/// unrelated `ingress_device_key_id` belongs only to `publish_as` forwarding.
#[tokio::test]
async fn self_triggered_publish_stamps_no_device_key_id() {
    let rt = tokio::runtime::Handle::current();
    let mut state = minimal_host_state(rt);
    state.ipc_publish_patterns = vec!["capsule.v1.*".to_string()];
    state.ingress_device_key_id = Some("dev-abc123".to_string());

    let mut receiver = state.event_bus.subscribe_topic("capsule.v1.ping");

    IpcHost::publish(&mut state, "capsule.v1.ping".to_string(), "{}".to_string())
        .await
        .expect("publish should succeed");

    let (device_key_id, registration) = first_device_binding(&mut receiver);
    assert_eq!(registration, None);
    assert_eq!(
        device_key_id, None,
        "a publish without caller context must not borrow forwarding state"
    );
}

/// Device attenuation is authority provenance, so it must survive a capsule
/// fan-out hop just like principal and transport origin.
#[tokio::test]
async fn publish_inherits_device_key_id_from_caller_context() {
    let rt = tokio::runtime::Handle::current();
    let mut state = minimal_host_state(rt);
    state.ipc_publish_patterns = vec!["capsule.v1.*".to_string()];
    let generation = uuid::Uuid::new_v4();
    let mut caller = caller_with_origin(astrid_events::ipc::MessageOrigin::LocalSocket)
        .with_device_key_id("dev-abc123");
    caller.device_registration_id = Some(generation);
    state.caller_context = Some(caller);

    let mut receiver = state.event_bus.subscribe_topic("capsule.v1.ping");
    IpcHost::publish(&mut state, "capsule.v1.ping".to_string(), "{}".to_string())
        .await
        .expect("publish should succeed");

    let (device_key_id, registration) = first_device_binding(&mut receiver);
    assert_eq!(device_key_id.as_deref(), Some("dev-abc123"));
    assert_eq!(registration, Some(generation));
}

#[tokio::test]
async fn publish_inherits_authenticated_request_owner_from_caller_context() {
    let rt = tokio::runtime::Handle::current();
    let mut state = minimal_host_state(rt);
    state.ipc_publish_patterns = vec!["capsule.v1.*".to_string()];
    let owner = astrid_events::ipc::RequestOwnerId::generate();
    state.caller_context = Some(
        caller_with_origin(astrid_events::ipc::MessageOrigin::LocalSocket)
            .with_request_owner(owner),
    );

    let mut receiver = state.event_bus.subscribe_topic("capsule.v1.ping");
    IpcHost::publish(&mut state, "capsule.v1.ping".to_string(), "{}".to_string())
        .await
        .expect("publish should succeed");

    let event = receiver.try_recv().expect("one published message");
    let AstridEvent::Ipc { message, .. } = &*event else {
        panic!("expected an Ipc event");
    };
    assert_eq!(message.request_owner, Some(owner));
}

#[tokio::test]
async fn fanout_preserves_transport_uid_and_refuses_a_rebound_alias() {
    use astrid_core::{PrincipalId, PrincipalUid};
    use astrid_events::ipc::MessageOrigin;

    for origin in [MessageOrigin::LocalSocket, MessageOrigin::RemoteGateway] {
        let mut state = minimal_host_state(tokio::runtime::Handle::current());
        state.ipc_publish_patterns = vec!["capsule.v1.*".to_owned()];
        let principal = PrincipalId::new("fanout-owner").unwrap();
        let original = PrincipalUid::from_bytes([11; 32]);
        state
            .principal_directory
            .register(principal.clone(), original)
            .unwrap();
        let mut caller = caller_with_origin(origin).with_principal(principal.as_str());
        caller.transport_principal_uid = Some(*original.as_bytes());
        let mut receiver = state.event_bus.subscribe_topic("capsule.v1.ping");

        for _ in 0..2 {
            state.caller_context = Some(caller);
            IpcHost::publish(&mut state, "capsule.v1.ping".to_owned(), "{}".to_owned())
                .await
                .expect("bound transport caller can publish");
            let event = receiver.try_recv().expect("one fan-out message");
            let AstridEvent::Ipc { message, .. } = &*event else {
                panic!("expected IPC event");
            };
            assert_eq!(message.transport_principal_uid, Some(*original.as_bytes()));
            assert_eq!(message.origin, origin);
            caller = message.clone();
        }

        let directory = state.principal_directory.clone();
        let count = state.io_semaphore.available_permits().try_into().unwrap();
        let held = state
            .io_semaphore
            .clone()
            .acquire_many_owned(count)
            .await
            .unwrap();
        state.caller_context = Some(caller);
        let racing = {
            let mut forward = std::pin::pin!(IpcHost::publish(
                &mut state,
                "capsule.v1.ping".to_owned(),
                "{}".to_owned(),
            ));
            tokio::select! {
                biased;
                outcome = &mut forward => panic!("publication bypassed delivery admission: {outcome:?}"),
                () = std::future::ready(()) => {}
            }
            directory
                .rename(
                    original,
                    &principal,
                    PrincipalId::new("previous-fanout-owner").unwrap(),
                )
                .unwrap();
            directory
                .register(principal, PrincipalUid::from_bytes([12; 32]))
                .unwrap();
            drop(held);
            forward.await
        };
        assert!(matches!(racing, Err(ErrorCode::CapabilityDenied)));
        let stale =
            IpcHost::publish(&mut state, "capsule.v1.ping".to_owned(), "{}".to_owned()).await;
        assert!(matches!(stale, Err(ErrorCode::CapabilityDenied)));
        assert!(receiver.try_recv().is_none());
    }
}

#[tokio::test]
async fn invalid_caller_stamp_denies_publication_before_quota_or_delivery() {
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    state.ipc_publish_patterns = vec!["capsule.v1.*".to_owned()];
    state.caller_context = Some(
        caller_with_origin(astrid_events::ipc::MessageOrigin::LocalSocket)
            .with_principal("invalid@caller"),
    );
    let mut receiver = state.event_bus.subscribe_topic("capsule.v1.ping");
    let result = IpcHost::publish(&mut state, "capsule.v1.ping".to_owned(), "{}".to_owned()).await;
    assert!(matches!(result, Err(ErrorCode::CapabilityDenied)));
    assert!(receiver.try_recv().is_none());
}

/// Pull the `origin` off the first published message.
fn first_origin(receiver: &mut astrid_events::EventReceiver) -> astrid_events::ipc::MessageOrigin {
    let event = receiver.try_recv().expect("one published message");
    match &*event {
        AstridEvent::Ipc { message, .. } => message.origin,
        _ => panic!("expected an Ipc event"),
    }
}

/// Build a caller-context message carrying a given transport `origin`, as the
/// dispatcher installs per invocation.
fn caller_with_origin(origin: astrid_events::ipc::MessageOrigin) -> astrid_events::ipc::IpcMessage {
    astrid_events::ipc::IpcMessage::new(
        astrid_events::ipc::Topic::from_raw("in.flight"),
        astrid_events::ipc::IpcPayload::Connect,
        uuid::Uuid::nil(),
    )
    .with_principal("default")
    .with_origin(origin)
}

/// THE no-elevation invariant: a fan-out capsule re-publishing on behalf of a
/// `RemoteGateway`-originated request must PRESERVE that origin — it can never
/// be silently elevated to `LocalSocket` by the fresh `InternalIpcMessage` the
/// fan-out builds. This is what stops a remote API caller's request, flowing
/// through react → openai-compat, from earning local-operator privilege at the
/// egress site.
#[tokio::test]
async fn publish_preserves_remote_gateway_origin_through_fanout() {
    let rt = tokio::runtime::Handle::current();
    let mut state = minimal_host_state(rt);
    state.ipc_publish_patterns = vec!["capsule.v1.*".to_string()];
    // The in-flight request arrived over the gateway HTTP listener.
    state.caller_context = Some(caller_with_origin(
        astrid_events::ipc::MessageOrigin::RemoteGateway,
    ));

    let mut receiver = state.event_bus.subscribe_topic("capsule.v1.ping");
    IpcHost::publish(&mut state, "capsule.v1.ping".to_string(), "{}".to_string())
        .await
        .expect("publish should succeed");

    assert_eq!(
        first_origin(&mut receiver),
        astrid_events::ipc::MessageOrigin::RemoteGateway,
        "a RemoteGateway request re-published by a fan-out capsule must stay \
         RemoteGateway — never elevated to LocalSocket"
    );
}

/// END-TO-END anti-forge invariant lock: a `RemoteGateway`-stamped request that
/// flows through the REAL fan-out hop chain (gateway stamp → fan-out capsule's
/// `publish` inherits caller_context.origin → `publish_inner` carries it onto
/// the republished bus message → the downstream capsule's dispatcher installs
/// that message as its `caller_context`) must be observed AS `RemoteGateway` at
/// the egress consent site — so `consent_local_egress` DECLINES (fail-closed)
/// and a remote API caller can never reach a loopback/private endpoint.
///
/// This closes the loop the bus-level propagation tests leave open: they prove
/// the origin survives ONE publish; this proves the surviving origin, fed back
/// into a downstream `HostState` exactly as the dispatcher does, makes the
/// consent gate refuse. It pins the whole `dispatcher → caller_context.origin →
/// publish_inner → downstream caller_context → consent_local_egress` chain
/// against any future republish that resets origin to `System`/`LocalSocket`.
#[tokio::test(flavor = "multi_thread")]
async fn remote_gateway_origin_survives_fanout_and_consent_declines() {
    use std::sync::Arc;

    use astrid_approval::AllowanceStore;

    let rt = tokio::runtime::Handle::current();

    // ── Hop 1: the gateway-originated request enters fan-out capsule A
    // (react stand-in). The dispatcher installed a RemoteGateway caller_context.
    let mut react = minimal_host_state(rt.clone());
    react.ipc_publish_patterns = vec!["capsule.v1.*".to_string()];
    react.caller_context = Some(caller_with_origin(
        astrid_events::ipc::MessageOrigin::RemoteGateway,
    ));

    // Capsule A re-publishes downstream (react → openai-compat) over the REAL
    // publish path. Subscribe first to capture the republished message verbatim.
    let mut downstream = react.event_bus.subscribe_topic("capsule.v1.infer");
    IpcHost::publish(&mut react, "capsule.v1.infer".to_string(), "{}".to_string())
        .await
        .expect("fan-out publish should succeed");

    // The republished bus message — exactly what the kernel routes to capsule B.
    let republished = match &*downstream.try_recv().expect("one republished message") {
        AstridEvent::Ipc { message, .. } => message.clone(),
        other => panic!("expected an Ipc event, got {other:?}"),
    };
    assert_eq!(
        republished.origin,
        astrid_events::ipc::MessageOrigin::RemoteGateway,
        "publish_inner must carry the RemoteGateway origin onto the republished \
         message — never reset it to the System default"
    );

    // ── Hop 2: the dispatcher installs the republished message as capsule B's
    // (openai-compat stand-in) caller_context, exactly as it does per invocation.
    let mut openai_compat = minimal_host_state(rt);
    openai_compat.allowance_store = Some(Arc::new(AllowanceStore::new()));
    openai_compat.caller_context = Some(republished);

    // The egress site reads the inherited origin and refuses consent: a remote
    // caller can neither see nor grant a local-egress prompt. fail-closed.
    assert_eq!(
        openai_compat.effective_origin(),
        astrid_events::ipc::MessageOrigin::RemoteGateway,
        "the downstream egress site must observe RemoteGateway after the hop"
    );
    let permitted =
        tokio::task::block_in_place(|| openai_compat.consent_local_egress("127.0.0.1", 1234));
    assert!(
        !permitted,
        "a RemoteGateway request that fanned out through a republish must be \
         DECLINED at the egress consent gate — it must never be silently \
         elevated to a local-operator grant across the hop"
    );
}

/// A guest `publish` with no in-flight caller context (a run-loop's
/// self-triggered / load-time publish) is `System` — the fail-closed,
/// non-local floor. A guest can never name an origin.
#[tokio::test]
async fn publish_without_caller_context_is_system_origin() {
    let rt = tokio::runtime::Handle::current();
    let mut state = minimal_host_state(rt);
    state.ipc_publish_patterns = vec!["capsule.v1.*".to_string()];
    assert!(state.caller_context.is_none());

    let mut receiver = state.event_bus.subscribe_topic("capsule.v1.ping");
    IpcHost::publish(&mut state, "capsule.v1.ping".to_string(), "{}".to_string())
        .await
        .expect("publish should succeed");

    assert_eq!(
        first_origin(&mut receiver),
        astrid_events::ipc::MessageOrigin::System,
        "a no-caller publish must default to System, not inherit a stale origin"
    );
}

/// A `publish_as` forward off a BOUND local-socket connection stamps
/// `LocalSocket` — the positive operator signal the egress gate keys on.
#[tokio::test]
async fn publish_as_bound_connection_stamps_local_socket_origin() {
    let rt = tokio::runtime::Handle::current();
    let mut state = minimal_host_state(rt);
    state.has_uplink_capability = true;
    state.ipc_publish_patterns = vec!["client.v1.*".to_string()];
    // The framed read off a bound connection recorded LocalSocket.
    state.ingress_publication = crate::engine::wasm::host_state::IngressPublication::from_frame(
        br#"{"topic":"client.v1.connect","payload":{}}"#,
    );
    state.ingress_principal = Some(astrid_core::PrincipalId::new("claude").unwrap());
    state.ingress_origin = Some(astrid_events::ipc::MessageOrigin::LocalSocket);

    let mut receiver = state.event_bus.subscribe_topic("client.v1.connect");
    IpcHost::publish_as(
        &mut state,
        "client.v1.connect".to_string(),
        "{}".to_string(),
        "default".to_string(),
    )
    .await
    .expect("publish_as should succeed");

    assert_eq!(
        first_origin(&mut receiver),
        astrid_events::ipc::MessageOrigin::LocalSocket,
        "a publish_as forward off a bound connection must stamp LocalSocket"
    );
}

/// A `publish_as` forward off an UNBOUND connection has `ingress_origin = None`,
/// so it stamps `System` (fail-closed, non-local) — an unauthenticated local
/// forward earns no local-operator privilege.
#[tokio::test]
async fn publish_as_unbound_connection_stamps_system_origin() {
    let rt = tokio::runtime::Handle::current();
    let mut state = minimal_host_state(rt);
    state.has_uplink_capability = true;
    state.ipc_publish_patterns = vec!["client.v1.*".to_string()];
    assert_eq!(state.ingress_origin, None);

    let mut receiver = state.event_bus.subscribe_topic("client.v1.connect");
    IpcHost::publish_as(
        &mut state,
        "client.v1.connect".to_string(),
        "{}".to_string(),
        "default".to_string(),
    )
    .await
    .expect("publish_as should succeed");

    assert_eq!(
        first_origin(&mut receiver),
        astrid_events::ipc::MessageOrigin::System,
        "an unbound publish_as forward must stamp System (non-local), not LocalSocket"
    );
}

#[tokio::test]
async fn retired_principal_cannot_publish_after_view_release() {
    let rt = tokio::runtime::Handle::current();
    let mut state = minimal_host_state(rt);
    state.ipc_publish_patterns = vec!["capsule.v1.*".to_string()];
    let principal = astrid_core::PrincipalId::new("retired-worker").unwrap();
    assert!(crate::engine::wasm::install_principal_overlays_sync(
        &mut state,
        Some(&principal)
    ));
    crate::engine::wasm::cancel_principal_token(
        &state.principal_cancel_tokens,
        &state.cancel_token,
        &principal,
    );

    assert!(matches!(
        IpcHost::publish(&mut state, "capsule.v1.effect".into(), "{}".into()).await,
        Err(ErrorCode::CapabilityDenied)
    ));
}

#[tokio::test]
async fn unresolved_invocation_profile_cannot_publish() {
    let rt = tokio::runtime::Handle::current();
    let mut state = minimal_host_state(rt);
    state.ipc_publish_patterns = vec!["capsule.v1.*".to_string()];
    state.invocation_profile_authorized = false;

    assert!(matches!(
        IpcHost::publish(&mut state, "capsule.v1.effect".into(), "{}".into()).await,
        Err(ErrorCode::CapabilityDenied)
    ));
}

#[tokio::test]
async fn worker_stores_fan_out_guest_subscribe() {
    // N run-loop workers each call ipc::subscribe on the same topic. The bus
    // keys routes by subscription_rep, so a publish must reach every worker
    // rather than being stolen by the first.
    let rt = tokio::runtime::Handle::current();
    let mut worker_a = host_state_for(rt.clone(), "owner", false, &["worker.v1.event"]);
    let mut worker_b = host_state_for(rt, "owner", false, &["worker.v1.event"]);
    worker_b.event_bus = worker_a.event_bus.clone();
    worker_b.capsule_uuid = worker_a.capsule_uuid;
    worker_b.route_admission_gate = worker_a.route_admission_gate.clone();

    let a = IpcHost::subscribe(&mut worker_a, "worker.v1.event".to_string()).expect("worker a");
    let b = IpcHost::subscribe(&mut worker_b, "worker.v1.event".to_string()).expect("worker b");
    publish_response(&worker_a.event_bus, "worker.v1.event", "owner");

    assert_eq!(drained_principals(&mut worker_a, &a), ["owner"]);
    assert_eq!(drained_principals(&mut worker_b, &b), ["owner"]);
}
