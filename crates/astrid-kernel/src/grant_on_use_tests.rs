//! Tests for the grant-on-first-use consent handler (issue #998).
//!
//! These drive the real handler through a `test_kernel_with_home` fixture:
//! seed a principal's on-disk profile WITHOUT the capsule, publish a
//! `GrantRequired` on `astrid.v1.approval`, then publish the consent response
//! on the per-request response topic, and assert the on-disk grant set
//! converges (or does not) per the decision.

use std::sync::Arc;
use std::time::{Duration, Instant};

use astrid_core::dirs::AstridHome;
use astrid_core::principal::PrincipalId;
use astrid_core::profile::PrincipalProfile;
use astrid_events::ipc::{IpcMessage, IpcPayload, RequestOwnerId, Topic};
use astrid_events::{AstridEvent, EventMetadata};

use super::is_approved;
use crate::Kernel;

/// Build a kernel rooted at a fresh tempdir and spawn the grant-on-use handler.
/// Returns the tempdir (kept alive), the home, and the kernel.
async fn fixture() -> (tempfile::TempDir, AstridHome, Arc<Kernel>) {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = AstridHome::from_path(dir.path());
    let kernel = crate::test_kernel_with_home(home.clone()).await;
    drop(crate::grant_on_use::spawn_grant_on_use_handler(Arc::clone(
        &kernel,
    )));
    (dir, home, kernel)
}

/// Write a principal profile to disk so `require_principal_exists` passes.
fn seed_profile(home: &AstridHome, principal: &str, capsules: &[&str]) {
    let pid = PrincipalId::new(principal).expect("valid principal");
    let profile = PrincipalProfile {
        capsules: capsules.iter().map(|c| (*c).to_string()).collect(),
        ..PrincipalProfile::default()
    };
    let path = PrincipalProfile::path_for(home, &pid);
    std::fs::create_dir_all(path.parent().unwrap()).expect("mkdir profiles");
    profile.save_to_path(&path).expect("save profile");
}

/// Read a principal's persisted capsule grant set straight off disk (bypassing
/// any cache), so we observe what `save_to_path` actually wrote.
fn on_disk_capsules(home: &AstridHome, principal: &str) -> Vec<String> {
    let pid = PrincipalId::new(principal).expect("valid principal");
    let path = PrincipalProfile::path_for(home, &pid);
    if !path.exists() {
        return Vec::new();
    }
    PrincipalProfile::load_from_path(&path)
        .expect("load profile")
        .capsules
}

fn test_request_owner() -> RequestOwnerId {
    static OWNER: std::sync::OnceLock<RequestOwnerId> = std::sync::OnceLock::new();
    *OWNER.get_or_init(RequestOwnerId::generate)
}

/// Publish a `GrantRequired` exactly as the dispatcher would.
fn publish_grant_required(kernel: &Kernel, request_id: &str, principal: &str, capsule_id: &str) {
    let request_owner = test_request_owner();
    let payload = IpcPayload::GrantRequired {
        request_id: request_id.to_string(),
        request_owner: request_owner.to_string(),
        principal: principal.to_string(),
        capsule_id: capsule_id.to_string(),
    };
    let alias = PrincipalId::new(principal).unwrap();
    let uid = kernel
        .principal_directory
        .uid_for(&alias)
        .unwrap_or_else(|_| {
            let uid = astrid_core::PrincipalUid::from_bytes([principal.as_bytes()[0]; 32]);
            kernel.principal_directory.register(alias, uid).unwrap();
            uid
        });
    let message = IpcMessage::new(Topic::approval_request(), payload, uuid::Uuid::nil())
        .with_principal(principal)
        .with_request_owner(request_owner);
    kernel.event_bus.publish(AstridEvent::Ipc {
        message,
        metadata: EventMetadata::new("test-dispatcher").with_grant_principal_uid(uid),
    });
}

/// Publish a consent response on the per-request response topic as a specific
/// principal (the ACL-authorized path the broker/uplink uses).
fn publish_response_as_owner(
    kernel: &Kernel,
    request_id: &str,
    principal: &str,
    request_owner: RequestOwnerId,
    decision: &str,
) {
    let topic = Topic::approval_response(request_id);
    let payload = IpcPayload::ApprovalResponse {
        request_id: request_id.to_string(),
        decision: decision.to_string(),
        reason: None,
    };
    let message = IpcMessage::new(topic, payload, uuid::Uuid::nil())
        .with_principal(principal.to_string())
        .with_request_owner(request_owner);
    kernel.event_bus.publish(AstridEvent::Ipc {
        message,
        metadata: EventMetadata::new("test-broker"),
    });
}

fn publish_response_as(kernel: &Kernel, request_id: &str, principal: &str, decision: &str) {
    publish_response_as_owner(
        kernel,
        request_id,
        principal,
        test_request_owner(),
        decision,
    );
}

/// Publish a consent response for the common principal used by most tests.
fn publish_response(kernel: &Kernel, request_id: &str, decision: &str) {
    publish_response_as(kernel, request_id, "x", decision);
}

/// Poll the on-disk grant set until it contains `capsule` or the deadline
/// elapses. Returns whether the capsule landed.
async fn wait_for_grant(home: &AstridHome, principal: &str, capsule: &str) -> bool {
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(2))
        .expect("deadline overflow");
    while Instant::now() < deadline {
        if on_disk_capsules(home, principal)
            .iter()
            .any(|c| c == capsule)
        {
            return true;
        }
        astrid_runtime::time::sleep(Duration::from_millis(20)).await;
    }
    false
}

/// Give the observer task time to see the `GrantRequired` and subscribe to the
/// response topic before the response is published (avoids the publish/subscribe
/// race the handler is designed around).
async fn settle() {
    tokio::task::yield_now().await;
    astrid_runtime::time::sleep(Duration::from_millis(100)).await;
}

/// A response published immediately after the request must not be lost before
/// the handler creates correlation state. The ordered observer consumes both
/// events in publication order without requiring an artificial settle delay.
#[tokio::test]
async fn immediate_response_after_request_is_not_lost() {
    let (_dir, home, kernel) = fixture().await;
    seed_profile(&home, "x", &[]);

    let rid = "rid-immediate-response";
    publish_grant_required(&kernel, rid, "x", "cap");
    publish_response(&kernel, rid, "approve");

    assert!(
        wait_for_grant(&home, "x", "cap").await,
        "the ordered correlation loop must retain an immediate response"
    );
}

/// Assert the grant does NOT land within a bounded window — for deny / timeout /
/// uncorrelated cases, where convergence to "no grant" is the post-condition.
async fn assert_no_grant(home: &AstridHome, principal: &str, capsule: &str) {
    // Long enough that an erroneous grant would have flushed to disk, far short
    // of the 60s response timeout so the test stays fast.
    astrid_runtime::time::sleep(Duration::from_millis(400)).await;
    assert!(
        !on_disk_capsules(home, principal)
            .iter()
            .any(|c| c == capsule),
        "{principal} must NOT have been granted {capsule}"
    );
}

#[test]
fn approve_set_matches_host_approval() {
    // The exact approve set replicated from host/approval.rs::decision_from_str.
    assert!(is_approved("approve"));
    assert!(is_approved("approve_session"));
    assert!(is_approved("approve_always"));
    // Everything else — deny, unknown, empty — is NOT an approve.
    assert!(!is_approved("deny"));
    assert!(!is_approved("reject"));
    assert!(!is_approved(""));
    assert!(!is_approved("APPROVE"));
}

fn observe_grant_result(
    bus: &astrid_events::EventBus,
    request: &str,
) -> tokio::sync::mpsc::UnboundedReceiver<AstridEvent> {
    let (send, recv) = tokio::sync::mpsc::unbounded_channel();
    let topic = Topic::grant_result(request);
    bus.observe_native_grant_results(move |event| {
        if let AstridEvent::Ipc { message, .. } = event
            && message.topic == topic
        {
            let _ = send.send(event.clone());
        }
    });
    recv
}

/// Test #2: APPROVE grants the capsule end-to-end. After the response the
/// principal's persisted grant set contains the capsule, the cache was
/// invalidated, and `is_capsule_allowed` reflects the new grant.
#[tokio::test]
async fn approve_grants_capsule_end_to_end() {
    let (_dir, home, kernel) = fixture().await;
    seed_profile(&home, "x", &[]);

    let rid = "rid-approve-1";
    let mut completion = observe_grant_result(&kernel.event_bus, rid);
    publish_grant_required(&kernel, rid, "x", "cap");
    settle().await;
    publish_response(&kernel, rid, "approve");

    assert!(
        wait_for_grant(&home, "x", "cap").await,
        "APPROVE must grant `cap` to principal `x`"
    );

    let completion = astrid_runtime::time::timeout(Duration::from_secs(2), completion.recv())
        .await
        .expect("grant result timeout")
        .expect("grant result event");
    let AstridEvent::Ipc { message, .. } = &completion else {
        panic!("grant result must be IPC");
    };
    assert_eq!(message.source_id, uuid::Uuid::nil());
    assert_eq!(message.principal.as_deref(), Some("x"));
    assert_eq!(message.request_owner, Some(test_request_owner()));
    assert!(matches!(
        &message.payload,
        IpcPayload::GrantResult {
            request_id,
            request_owner,
            principal,
            capsule_id,
            granted: true,
        } if request_id == rid
            && request_owner == &test_request_owner().to_string()
            && principal == "x"
            && capsule_id == "cap"
    ));

    // The cache reflects the grant (it was invalidated on the grant path).
    let pid = PrincipalId::new("x").unwrap();
    let resolved = kernel.profile_cache.resolve(&pid).expect("resolve profile");
    assert!(
        resolved.capsules.iter().any(|c| c == "cap"),
        "profile cache must reflect the granted capsule after invalidation"
    );

    // And the access resolver now allows the principal/capsule pair.
    let access_resolver = astrid_capsule::CapsuleAccessResolver::new(
        Arc::clone(&kernel.profile_cache),
        Arc::clone(&kernel.groups),
    );
    let capsule_id = astrid_capsule::capsule::CapsuleId::new("cap").expect("capsule id");
    assert!(
        access_resolver.is_capsule_allowed(Some("x"), &capsule_id),
        "is_capsule_allowed must be true for the freshly granted capsule"
    );
}

/// Test #3a: DENY → no grant.
#[tokio::test]
async fn deny_does_not_grant() {
    let (_dir, home, kernel) = fixture().await;
    seed_profile(&home, "x", &[]);

    let rid = "rid-deny-1";
    publish_grant_required(&kernel, rid, "x", "cap");
    settle().await;
    publish_response(&kernel, rid, "deny");

    assert_no_grant(&home, "x", "cap").await;
}

/// Test #3a': an unknown decision string is treated as a deny → no grant.
#[tokio::test]
async fn unknown_decision_does_not_grant() {
    let (_dir, home, kernel) = fixture().await;
    seed_profile(&home, "x", &[]);

    let rid = "rid-unknown-1";
    publish_grant_required(&kernel, rid, "x", "cap");
    settle().await;
    publish_response(&kernel, rid, "maybe-later");

    assert_no_grant(&home, "x", "cap").await;
}

/// Test #3b: no response at all → no grant (relies on the bounded awaiter; we
/// assert no grant shortly after, well before the 60s timeout).
#[tokio::test]
async fn no_response_does_not_grant() {
    let (_dir, home, kernel) = fixture().await;
    seed_profile(&home, "x", &[]);

    let rid = "rid-noresp-1";
    publish_grant_required(&kernel, rid, "x", "cap");
    settle().await;
    // Deliberately publish NO response.

    assert_no_grant(&home, "x", "cap").await;
}

/// Test #3c: a response on a `request_id` that was never emitted as a
/// `GrantRequired` drives no grant (no correlation exists).
#[tokio::test]
async fn uncorrelated_response_does_not_grant() {
    let (_dir, home, kernel) = fixture().await;
    seed_profile(&home, "x", &[]);

    // No GrantRequired was ever published for this request id.
    publish_response(&kernel, "rid-never-emitted", "approve");

    assert_no_grant(&home, "x", "cap").await;
}

/// Test #4: SECURITY — the grant target is the correlated principal, not any
/// field the response could supply. `ApprovalResponse` carries only
/// `{request_id, decision, reason}` — there is no principal field, so the target
/// is structurally un-spoofable: it is fixed by the `request_id → (principal,
/// capsule)` correlation captured from the kernel-observed `GrantRequired`.
///
/// We assert the correlation-keyed behaviour: a `GrantRequired` for `x` plus a
/// `GrantRequired` for `y` on a DIFFERENT request id; when only `x`'s response
/// arrives, `x` is granted and `y` is NOT.
#[tokio::test]
async fn grant_lands_on_correlated_principal_only() {
    let (_dir, home, kernel) = fixture().await;
    seed_profile(&home, "x", &[]);
    seed_profile(&home, "y", &[]);

    let rid_x = "rid-x";
    let rid_y = "rid-y";
    publish_grant_required(&kernel, rid_x, "x", "cap");
    publish_grant_required(&kernel, rid_y, "y", "cap");
    settle().await;

    // Only x's consent arrives.
    publish_response(&kernel, rid_x, "approve");

    assert!(
        wait_for_grant(&home, "x", "cap").await,
        "x's response must grant x"
    );
    assert!(
        !on_disk_capsules(&home, "y").iter().any(|c| c == "cap"),
        "y must NOT be granted when only x's response arrives (correlation-keyed)"
    );
}

/// SECURITY: a response stamped for a different principal is ignored even if
/// it has the right request id and an approving decision.
#[tokio::test]
async fn cross_principal_response_does_not_grant() {
    let (_dir, home, kernel) = fixture().await;
    seed_profile(&home, "x", &[]);

    let rid = "rid-cross-principal";
    publish_grant_required(&kernel, rid, "x", "cap");
    settle().await;
    publish_response_as(&kernel, rid, "y", "approve");

    assert_no_grant(&home, "x", "cap").await;
}

/// SECURITY: two sessions authenticated as the same principal remain distinct.
/// A response from the wrong connection owner cannot grant the request.
#[tokio::test]
async fn same_principal_wrong_request_owner_does_not_grant() {
    let (_dir, home, kernel) = fixture().await;
    seed_profile(&home, "x", &[]);

    let rid = "rid-cross-owner";
    publish_grant_required(&kernel, rid, "x", "cap");
    settle().await;
    publish_response_as_owner(&kernel, rid, "x", RequestOwnerId::generate(), "approve");

    assert_no_grant(&home, "x", "cap").await;
}

/// Test #5: SECURITY — the handler reacts ONLY to a correctly-topic'd
/// `ApprovalResponse` on `astrid.v1.approval.response.<rid>`. A "response"
/// delivered to a DIFFERENT topic, or a non-`ApprovalResponse` payload on the
/// response topic, drives no grant. Response authenticity rides on the
/// publish-ACL for that topic (only the uplink/broker may publish there), which
/// the handler trusts without a separate provenance check — exactly as
/// `host/approval.rs` does; this asserts the kernel's half of that guarantee.
#[tokio::test]
async fn response_on_wrong_topic_does_not_grant() {
    let (_dir, home, kernel) = fixture().await;
    seed_profile(&home, "x", &[]);

    let rid = "rid-wrongtopic";
    publish_grant_required(&kernel, rid, "x", "cap");
    settle().await;

    // Publish an "approve" ApprovalResponse, but on the WRONG topic (the
    // broadcast approval topic, not the per-request response topic). The
    // per-request awaiter is subscribed to `...response.<rid>` only, so it
    // never observes this — no grant.
    let payload = IpcPayload::ApprovalResponse {
        request_id: rid.to_string(),
        decision: "approve".to_string(),
        reason: None,
    };
    let message = IpcMessage::new(Topic::approval_request(), payload, uuid::Uuid::nil());
    kernel.event_bus.publish(AstridEvent::Ipc {
        message,
        metadata: EventMetadata::new("test-forger"),
    });

    assert_no_grant(&home, "x", "cap").await;
}

/// Test #5': a non-`ApprovalResponse` payload on the correct response topic is
/// ignored — the handler matches only `ApprovalResponse`.
#[tokio::test]
async fn non_approval_payload_on_response_topic_does_not_grant() {
    let (_dir, home, kernel) = fixture().await;
    seed_profile(&home, "x", &[]);

    let rid = "rid-wrongpayload";
    publish_grant_required(&kernel, rid, "x", "cap");
    settle().await;

    // Right topic, wrong payload type — must not be honoured as consent.
    let topic = Topic::approval_response(rid);
    let payload = IpcPayload::Custom {
        data: serde_json::json!({ "decision": "approve" }),
    };
    let message = IpcMessage::new(topic, payload, uuid::Uuid::nil());
    kernel.event_bus.publish(AstridEvent::Ipc {
        message,
        metadata: EventMetadata::new("test-forger"),
    });

    assert_no_grant(&home, "x", "cap").await;
}

/// SECURITY: a `GrantRequired` published from a NON-kernel source (the host
/// stamps every capsule publish with the capsule's own non-nil UUID) is ignored,
/// even with a valid approve. `from_json_value` would let a capsule holding
/// `astrid.v1.approval` publish-ACL craft a typed `GrantRequired` with an
/// attacker-chosen target; the observer honours only kernel-originated signals
/// (nil `source_id`, which a capsule cannot forge), so no grant lands.
#[tokio::test]
async fn grant_required_from_non_kernel_source_does_not_grant() {
    let (_dir, home, kernel) = fixture().await;
    seed_profile(&home, "x", &[]);
    let uid = astrid_core::PrincipalUid::from_bytes([4; 32]);
    kernel
        .principal_directory
        .register(PrincipalId::new("x").unwrap(), uid)
        .unwrap();

    let rid = "rid-forged-source";
    // A capsule-style (non-nil) source_id — what the host would stamp on a
    // capsule's publish; the kernel dispatcher always uses nil.
    let payload = IpcPayload::GrantRequired {
        request_id: rid.to_string(),
        request_owner: test_request_owner().to_string(),
        principal: "x".to_string(),
        capsule_id: "cap".to_string(),
    };
    let message = IpcMessage::new(
        Topic::approval_request(),
        payload,
        uuid::Uuid::from_u128(0x1234_5678),
    )
    .with_principal("x")
    .with_request_owner(test_request_owner());
    kernel.event_bus.publish(AstridEvent::Ipc {
        message,
        metadata: EventMetadata::new("test-malicious-capsule").with_grant_principal_uid(uid),
    });
    settle().await;
    // Even a valid approve on the attacker-known response topic must not grant,
    // because the GrantRequired was never honoured (non-kernel source).
    publish_response(&kernel, rid, "approve");

    assert_no_grant(&home, "x", "cap").await;
}

/// Fail-closed: an APPROVE for a principal with NO profile on disk is a no-op,
/// never a create. (`require_principal_exists` rejects it.)
#[tokio::test]
async fn approve_for_nonexistent_principal_does_not_create() {
    let (_dir, home, kernel) = fixture().await;
    // Deliberately do NOT seed any profile for `ghost`.

    let rid = "rid-ghost";
    publish_grant_required(&kernel, rid, "ghost", "cap");
    settle().await;
    publish_response_as(&kernel, rid, "ghost", "approve");

    astrid_runtime::time::sleep(Duration::from_millis(400)).await;
    let pid = PrincipalId::new("ghost").unwrap();
    let path = PrincipalProfile::path_for(&home, &pid);
    assert!(
        !path.exists(),
        "a grant for a non-existent principal must NOT materialize a profile"
    );
}

/// Idempotent: an APPROVE for a capsule the principal ALREADY holds leaves the
/// grant set unchanged (no duplicate) and does not error.
#[tokio::test]
async fn approve_already_granted_is_idempotent() {
    let (_dir, home, kernel) = fixture().await;
    seed_profile(&home, "x", &["cap"]);

    let rid = "rid-idem";
    publish_grant_required(&kernel, rid, "x", "cap");
    settle().await;
    publish_response(&kernel, rid, "approve");

    astrid_runtime::time::sleep(Duration::from_millis(400)).await;
    let caps = on_disk_capsules(&home, "x");
    assert_eq!(
        caps.iter().filter(|c| c.as_str() == "cap").count(),
        1,
        "an already-granted capsule must not be duplicated"
    );
}

/// Wait until the kernel audit sink has accepted `records` host records, drain
/// it (its writer coalesces over seconds), then return the principal's audit
/// chain once `done` holds. Bounded generously: the fixtures are slow under
/// parallel load.
async fn drained_entries(
    kernel: &Kernel,
    principal: &str,
    records: u64,
    done: impl Fn(&[astrid_audit::AuditEntry]) -> bool,
) -> Vec<astrid_audit::AuditEntry> {
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(20))
        .expect("deadline overflow");
    while kernel.audit_sink.health().accepted < records && Instant::now() < deadline {
        astrid_runtime::time::sleep(Duration::from_millis(20)).await;
    }
    // The writer appends on its own runtime; do not block this one's worker.
    tokio::task::block_in_place(|| kernel.audit_sink.shutdown());
    let pid = PrincipalId::new(principal).expect("valid principal");
    loop {
        let entries = kernel
            .audit_log
            .get_principal_entries(&kernel.session_id, Some(&pid))
            .await
            .expect("principal entries");
        if done(&entries) || Instant::now() >= deadline {
            return entries;
        }
        astrid_runtime::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The grant-on-use decision and the applied capsule grant are on the
/// principal's audit chain; the decision carries the prompt's request id.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn approve_is_audited_as_request_decision_and_grant() {
    use astrid_audit::{ApprovalScope, AuditAction};

    let (_dir, home, kernel) = fixture().await;
    seed_profile(&home, "x", &[]);

    let rid = "rid-audit-1";
    publish_grant_required(&kernel, rid, "x", "cap");
    settle().await;
    publish_response(&kernel, rid, "approve");
    assert!(wait_for_grant(&home, "x", "cap").await);

    // The decision is committed before the grant result is published, and
    // the grant change appended after it. (The prompt itself is committed by
    // the dispatcher, which this test bypasses.)
    let entries = drained_entries(&kernel, "x", 0, |entries| {
        entries
            .iter()
            .any(|e| matches!(e.action, AuditAction::CapabilityChanged { .. }))
    })
    .await;
    let decision = entries.iter().position(|e| matches!(
        &e.action,
        AuditAction::ApprovalGranted { request_id: Some(id), scope: ApprovalScope::Always, via: Some(via), .. }
            if id == rid && via == "user"
    ));
    let grant = entries.iter().position(|e| {
        matches!(
            &e.action,
            AuditAction::CapabilityChanged { kind, granted, via, .. }
                if kind == "capsule" && granted == &["cap".to_owned()] && via == "grant_on_use"
        )
    });
    let (Some(decision), Some(grant)) = (decision, grant) else {
        panic!("decision {decision:?} and grant {grant:?} must both be recorded");
    };
    assert!(
        decision < grant,
        "the approval precedes the grant it caused"
    );
}

#[tokio::test]
async fn terminal_grant_audit_keeps_the_original_uid_across_alias_reassignment() {
    use astrid_audit::{AuditAction, EntryV2Config, KeyRole};
    use astrid_core::PrincipalUid;

    let (_dir, home, kernel) = fixture().await;
    let alias = PrincipalId::new("x").unwrap();
    let original = PrincipalUid::from_bytes([1; 32]);
    let replacement = PrincipalUid::from_bytes([2; 32]);
    seed_profile(&home, alias.as_str(), &[]);
    kernel
        .principal_directory
        .register(alias.clone(), original)
        .unwrap();
    kernel
        .audit_log
        .enable_entry_v2(EntryV2Config {
            audit_key: Arc::new(astrid_crypto::KeyPair::generate()),
            genesis_roles: vec![(KeyRole::AuditV1, Arc::clone(&kernel.runtime_key))],
            principals: Some(Arc::new(kernel.principal_directory.clone())),
        })
        .await
        .unwrap();

    let request = "grant-audit-original-owner";
    let directory = kernel.principal_directory.clone();
    let reassigned = alias.clone();
    kernel.event_bus.observe_native_grant_results(move |event| {
        let AstridEvent::Ipc { message, .. } = event else {
            return;
        };
        if message.topic.grant_result_request_id() == Some(request) {
            directory
                .rename(original, &reassigned, PrincipalId::new("former-x").unwrap())
                .unwrap();
            directory.register(reassigned.clone(), replacement).unwrap();
        }
    });

    let pending = |capsule: &str| super::PendingGrant {
        principal: alias.to_string(),
        principal_uid: original,
        origin: astrid_events::ipc::MessageOrigin::System,
        device: astrid_events::ipc::DeviceStamp::default().into(),
        request_owner: test_request_owner(),
        capsule_id: capsule.into(),
        deadline: astrid_runtime::time::Instant::now(),
        _permit: Arc::new(tokio::sync::Semaphore::new(1))
            .try_acquire_owned()
            .unwrap(),
    };
    super::complete_grant(&kernel, request, pending("cap"), None).await;
    assert_eq!(
        kernel.principal_directory.uid_for(&alias).unwrap(),
        replacement
    );
    super::complete_grant(&kernel, "reassigned-grant", pending("other"), None).await;
    assert_eq!(on_disk_capsules(&home, alias.as_str()), ["cap"]);

    let entries = kernel
        .audit_log
        .get_principal_entries(&kernel.session_id, Some(&alias))
        .await
        .unwrap();
    assert_eq!(entries.len(), 2);
    assert!(matches!(
        &entries[1].action,
        AuditAction::CapabilityChanged { granted, .. } if granted == &["cap".to_owned()]
    ));
    let former_alias = PrincipalId::new("former-x").unwrap();
    let denied = kernel
        .audit_log
        .get_principal_entries(&kernel.session_id, Some(&former_alias))
        .await
        .unwrap();
    assert_eq!(denied.len(), 1);
    assert!(matches!(
        &denied[0].action,
        AuditAction::ApprovalDenied { request_id: Some(id), reason: Some(reason), .. }
            if id == "reassigned-grant"
                && reason == "grant could not be applied to the original principal"
    ));
    for chain in [&entries, &denied] {
        for (index, entry) in chain.iter().enumerate() {
            let seal = entry.v2.as_ref().unwrap();
            assert_eq!(seal.principal_uid, Some(original));
            assert_eq!(seal.seq, u64::try_from(index).unwrap() + 1);
        }
    }
    assert!(
        kernel
            .audit_log
            .verify_chain(&kernel.session_id)
            .await
            .unwrap()
            .valid
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn buffered_grant_denial_and_timeout_sign_the_offer_uid() {
    use astrid_audit::{AuditAction, EntryV2Config, KeyRole};
    use astrid_core::PrincipalUid;

    let (_dir, _home, kernel) = fixture().await;
    let alias = PrincipalId::new("x").unwrap();
    let original = PrincipalUid::from_bytes([7; 32]);
    let current = PrincipalUid::from_bytes([8; 32]);
    kernel
        .principal_directory
        .register(alias.clone(), current)
        .unwrap();
    kernel
        .audit_log
        .enable_entry_v2(EntryV2Config {
            audit_key: Arc::new(astrid_crypto::KeyPair::generate()),
            genesis_roles: vec![(KeyRole::AuditV1, Arc::clone(&kernel.runtime_key))],
            principals: Some(Arc::new(kernel.principal_directory.clone())),
        })
        .await
        .unwrap();

    let permit = Arc::new(tokio::sync::Semaphore::new(2));
    let pending = |deadline| super::PendingGrant {
        principal: alias.to_string(),
        principal_uid: original,
        origin: astrid_events::ipc::MessageOrigin::System,
        device: astrid_events::ipc::DeviceStamp::default().into(),
        request_owner: test_request_owner(),
        capsule_id: "cap".into(),
        deadline,
        _permit: Arc::clone(&permit).try_acquire_owned().unwrap(),
    };
    let now = astrid_runtime::time::Instant::now();
    let mut grants = std::collections::HashMap::from([
        ("denied".to_owned(), pending(now + Duration::from_secs(10))),
        ("expired".to_owned(), pending(now)),
    ]);
    let response = IpcMessage::new(
        Topic::approval_response("denied"),
        IpcPayload::ApprovalResponse {
            request_id: "denied".into(),
            decision: "deny".into(),
            reason: None,
        },
        uuid::Uuid::nil(),
    )
    .with_principal(alias.as_str())
    .with_request_owner(test_request_owner());
    super::handle_grant_response(
        &kernel,
        &mut grants,
        &response,
        &EventMetadata::new("test"),
        "denied",
        "deny",
    );
    super::expire_pending(&kernel, &mut grants);
    assert!(grants.is_empty());

    let entries = drained_entries(&kernel, alias.as_str(), 2, |_| true).await;
    assert_eq!(entries.len(), 2);
    for (entry, expected) in entries.iter().zip(["denied", "expired"]) {
        assert!(
            matches!(&entry.action, AuditAction::ApprovalDenied { request_id: Some(id), .. } if id == expected)
        );
        assert_eq!(entry.v2.as_ref().unwrap().principal_uid, Some(original));
    }
    assert!(
        kernel
            .audit_log
            .verify_chain(&kernel.session_id)
            .await
            .unwrap()
            .valid
    );
}

/// A denied grant-on-use prompt records the denial and no grant.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deny_is_audited_without_a_grant() {
    use astrid_audit::AuditAction;

    let (_dir, home, kernel) = fixture().await;
    seed_profile(&home, "x", &[]);

    let rid = "rid-audit-deny";
    publish_grant_required(&kernel, rid, "x", "cap");
    settle().await;
    publish_response(&kernel, rid, "deny");
    assert_no_grant(&home, "x", "cap").await;

    let entries = drained_entries(&kernel, "x", 1, |_| true).await;
    assert!(entries.iter().any(|e| matches!(
        &e.action,
        AuditAction::ApprovalDenied { request_id: Some(id), reason: Some(reason), .. }
            if id == rid && reason == "user"
    )));
    assert!(
        !entries
            .iter()
            .any(|e| matches!(e.action, AuditAction::CapabilityChanged { .. }))
    );
}

#[tokio::test]
async fn queued_grant_refuses_alias_reassigned_before_profile_write() {
    let (_dir, home, kernel) = fixture().await;
    let alias = PrincipalId::new("x").unwrap();
    let former_alias = PrincipalId::new("former-x").unwrap();
    let original = astrid_core::PrincipalUid::from_bytes([1; 32]);
    let replacement = astrid_core::PrincipalUid::from_bytes([2; 32]);
    seed_profile(&home, "x", &[]);
    seed_profile(&home, "former-x", &[]);
    kernel
        .principal_directory
        .register(alias.clone(), original)
        .unwrap();

    let writer = kernel.admin_write_lock.lock().await;
    let mut grant = std::pin::pin!(super::grant_capsule(
        &kernel,
        alias.as_str(),
        original,
        "cap",
        astrid_events::ipc::DeviceStamp::default(),
        None,
    ));
    assert!(
        std::future::poll_fn(|cx| std::task::Poll::Ready(grant.as_mut().poll(cx)))
            .await
            .is_pending()
    );
    kernel
        .principal_directory
        .rename(original, &alias, former_alias)
        .unwrap();
    kernel
        .principal_directory
        .register(alias.clone(), replacement)
        .unwrap();
    drop(writer);

    assert_eq!(grant.await, None);
    assert_eq!(on_disk_capsules(&home, "x").len(), 0);
    assert_eq!(on_disk_capsules(&home, "former-x").len(), 0);
}

#[tokio::test]
async fn queued_device_grant_refuses_retirement_with_the_registration_still_on_disk() {
    use astrid_core::profile::{AuthMethod, DeviceKey, DeviceKeyId, DeviceScope};
    use astrid_events::ipc::DeviceStamp;

    let (_dir, home, kernel) = fixture().await;
    let principal = PrincipalId::default();
    let uid = kernel.principal_directory.uid_for(&principal).unwrap();
    let device = DeviceKey::new("ab".repeat(32), DeviceScope::Full, None, 0);
    let key = DeviceKeyId::new(device.key_id.clone()).unwrap();
    let registration = device.registration_id;
    let mut profile = PrincipalProfile::load_required(&home, &principal).unwrap();
    if !profile.auth.methods.contains(&AuthMethod::Keypair) {
        profile.auth.methods.push(AuthMethod::Keypair);
    }
    profile.auth.public_keys.push(device);
    profile.save(&home, &principal).unwrap();
    let stamp = DeviceStamp {
        fingerprint: Some(key.as_str()),
        registration: registration.map(Into::into),
    };
    let writer = kernel.admin_write_lock.lock().await;
    let mut grant = std::pin::pin!(super::grant_capsule(
        &kernel,
        principal.as_str(),
        uid,
        "new-capsule",
        stamp,
        None,
    ));
    assert!(
        std::future::poll_fn(|cx| std::task::Poll::Ready(grant.as_mut().poll(cx)))
            .await
            .is_pending()
    );
    kernel
        .native_device_fences
        .publish(uid, &key, stamp.registration)
        .unwrap()
        .persist(kernel.kv.as_ref())
        .await
        .unwrap();
    drop(writer);

    assert_eq!(grant.await, None);
    let recovered = PrincipalProfile::load_required(&home, &principal).unwrap();
    assert!(
        recovered
            .active_registration(&key, stamp.registration)
            .is_some()
    );
    assert!(
        !recovered
            .capsules
            .iter()
            .any(|capsule| capsule == "new-capsule")
    );
}

#[tokio::test]
async fn different_device_generation_cannot_consume_a_hosted_grant_offer() {
    use astrid_events::ipc::MessageOrigin;

    let (_dir, _home, kernel) = fixture().await;
    let principal = PrincipalId::default();
    let uid = kernel.principal_directory.uid_for(&principal).unwrap();
    let request_id = "bound-device-offer";
    let owner = test_request_owner();
    let registration = uuid::Uuid::new_v4();
    let mut offer = IpcMessage::new(
        Topic::approval_request(),
        IpcPayload::GrantRequired {
            request_id: request_id.into(),
            request_owner: owner.to_string(),
            principal: principal.to_string(),
            capsule_id: "new-capsule".into(),
        },
        uuid::Uuid::nil(),
    )
    .with_principal(principal.as_str())
    .with_request_owner(owner)
    .with_origin(MessageOrigin::LocalSocket);
    offer.device_key_id = Some("abcdef0123456789".into());
    offer.device_registration_id = Some(registration);
    let mut pending = std::collections::HashMap::new();
    let inflight = Arc::new(tokio::sync::Semaphore::new(1));
    super::process_event(
        &kernel,
        &inflight,
        &mut pending,
        &AstridEvent::Ipc {
            metadata: EventMetadata::new("test-dispatcher").with_grant_principal_uid(uid),
            message: offer,
        },
    );

    let mut response = IpcMessage::new(
        Topic::approval_response(request_id),
        IpcPayload::ApprovalResponse {
            request_id: request_id.into(),
            decision: "deny".into(),
            reason: None,
        },
        uuid::Uuid::nil(),
    )
    .with_principal(principal.as_str())
    .with_request_owner(owner)
    .with_origin(MessageOrigin::LocalSocket);
    response.device_key_id = Some("abcdef0123456789".into());
    response.device_registration_id = Some(registration);
    response.transport_principal_uid = Some(*uid.as_bytes());
    let session = kernel
        .device_sessions
        .challenge(principal)
        .unwrap()
        .bind(
            astrid_core::profile::DeviceKeyId::new("abcdef0123456789".to_owned()).unwrap(),
            Some(registration.to_string().parse().unwrap()),
        )
        .unwrap();
    let metadata = EventMetadata::new("test-local").with_native_grant_reply(&response, &session);

    let mut wrong_generation = response.clone();
    wrong_generation.device_registration_id = Some(uuid::Uuid::new_v4());
    super::handle_grant_response(
        &kernel,
        &mut pending,
        &wrong_generation,
        &metadata,
        request_id,
        "deny",
    );
    assert!(pending.contains_key(request_id));

    let mut changed_decision = response.clone();
    changed_decision.payload = IpcPayload::ApprovalResponse {
        request_id: request_id.into(),
        decision: "approve".into(),
        reason: None,
    };
    super::handle_grant_response(
        &kernel,
        &mut pending,
        &changed_decision,
        &metadata,
        request_id,
        "approve",
    );
    assert!(pending.contains_key(request_id));

    super::handle_grant_response(
        &kernel,
        &mut pending,
        &response,
        &metadata,
        request_id,
        "deny",
    );
    assert!(!pending.contains_key(request_id));
}

#[tokio::test]
async fn queued_device_grant_refuses_closed_original_session() {
    use astrid_core::profile::{AuthMethod, DeviceKey, DeviceKeyId, DeviceScope};
    use astrid_events::ipc::DeviceStamp;

    let (_dir, home, kernel) = fixture().await;
    let principal = PrincipalId::default();
    let uid = kernel.principal_directory.uid_for(&principal).unwrap();
    let device = DeviceKey::new("ab".repeat(32), DeviceScope::Full, None, 0);
    let key = DeviceKeyId::new(device.key_id.clone()).unwrap();
    let registration = device.registration_id;
    let mut profile = PrincipalProfile::load_required(&home, &principal).unwrap();
    if !profile.auth.methods.contains(&AuthMethod::Keypair) {
        profile.auth.methods.push(AuthMethod::Keypair);
    }
    profile.auth.public_keys.push(device);
    profile.save(&home, &principal).unwrap();
    let stamp = DeviceStamp {
        fingerprint: Some(key.as_str()),
        registration: registration.map(Into::into),
    };
    let session = kernel
        .device_sessions
        .challenge(principal.clone())
        .unwrap()
        .bind(key.clone(), registration)
        .unwrap();
    let responder = astrid_events::GrantReplyAuthority::Native(session.defer_effect());
    let request_id = "original-session-result";
    let mut completion = observe_grant_result(&kernel.event_bus, request_id);
    let owner = test_request_owner();
    let pending = super::PendingGrant {
        principal: principal.to_string(),
        principal_uid: uid,
        origin: astrid_events::ipc::MessageOrigin::LocalSocket,
        device: stamp.into(),
        request_owner: owner,
        capsule_id: "new-capsule".into(),
        deadline: astrid_runtime::time::Instant::now(),
        _permit: Arc::new(tokio::sync::Semaphore::new(1))
            .try_acquire_owned()
            .unwrap(),
    };
    let writer = kernel.admin_write_lock.lock().await;
    let mut grant = std::pin::pin!(super::complete_grant(
        &kernel,
        request_id,
        pending,
        Some(&responder),
    ));
    assert!(
        std::future::poll_fn(|cx| std::task::Poll::Ready(grant.as_mut().poll(cx)))
            .await
            .is_pending()
    );
    drop(session);
    let _replacement = kernel
        .device_sessions
        .challenge(principal.clone())
        .unwrap()
        .bind(key.clone(), registration)
        .unwrap();
    drop(writer);
    grant.await;
    let result = completion.try_recv().expect("published terminal result");
    let AstridEvent::Ipc { message, .. } = &result else {
        panic!("grant result must be IPC");
    };
    assert_eq!(message.transport_principal_uid, Some(*uid.as_bytes()));
    assert_eq!(message.device_stamp(), stamp);
    assert_eq!(message.request_owner, Some(owner));
    assert!(matches!(
        &message.payload,
        IpcPayload::GrantResult { request_id: actual, granted: false, .. } if actual == request_id
    ));
    assert!(
        !on_disk_capsules(&home, principal.as_str())
            .iter()
            .any(|capsule| capsule == "new-capsule")
    );
}
