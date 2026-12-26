use super::*;

fn response_identity_matches(
    principal: &str,
    owner: astrid_events::ipc::RequestOwnerId,
    event: &AstridEvent,
) -> bool {
    let AstridEvent::Ipc { message, .. } = event else {
        return false;
    };
    let IpcPayload::ApprovalResponse { request_id, .. } = &message.payload else {
        return false;
    };
    checked_response(principal, owner, request_id, event).is_some()
}

pub(super) fn persistent_test_state(home: &std::path::Path) -> HostState {
    let mut state =
        crate::engine::wasm::test_fixtures::minimal_host_state(tokio::runtime::Handle::current());
    state.profile_cache = Some(std::sync::Arc::new(
        crate::profile_cache::PrincipalProfileCache::with_home(
            astrid_core::dirs::AstridHome::from_path(home),
        ),
    ));
    state.workspace_root = home.join("workspace");
    state.hosted_workspace_root = state.workspace_root.clone();
    state
}

pub(super) async fn answer_action_request(
    mut state: HostState,
    decision: &'static str,
) -> Result<ApprovalResponse, ErrorCode> {
    let owner = install_request_owner(&mut state);
    let bus = state.event_bus.clone();
    let receiver = bus.subscribe_topic(Topic::approval_request().as_str());
    let task = tokio::task::spawn_blocking(move || {
        approval::Host::request_approval(
            &mut state,
            approval_request("git push", "git push origin main"),
        )
    });
    let (id, principal, request_owner) = await_approval_request(receiver).await;
    assert_eq!(request_owner, owner);
    publish_approval_reply(
        &bus,
        &id,
        principal.as_deref(),
        Some(request_owner),
        decision,
    );
    task.await.expect("host task")
}

/// Drive one approval round trip for `request` and return the host so later
/// calls can reuse it, the guest's result, and the family and resource
/// exactly as the prompt published them.
pub(super) async fn answer_request_and_show_prompt(
    mut state: HostState,
    request: ApprovalRequest,
    decision: &'static str,
) -> (
    HostState,
    Result<ApprovalResponse, ErrorCode>,
    (String, String),
) {
    let owner = install_request_owner(&mut state);
    let bus = state.event_bus.clone();
    let receiver = bus.subscribe_topic(Topic::approval_request().as_str());
    let task = tokio::task::spawn_blocking(move || {
        let result = approval::Host::request_approval(&mut state, request);
        (state, result)
    });
    let (id, principal, request_owner, shown) = await_approval_prompt(receiver).await;
    assert_eq!(request_owner, owner);
    publish_approval_reply(
        &bus,
        &id,
        principal.as_deref(),
        Some(request_owner),
        decision,
    );
    let (state, result) = task.await.expect("host task");
    (state, result, shown)
}

#[tokio::test]
async fn always_survives_fresh_host_cache_and_store() {
    let home = tempfile::tempdir().unwrap();
    let result = answer_action_request(persistent_test_state(home.path()), "approve_always")
        .await
        .unwrap();
    assert_eq!(result.decision, ApprovalDecision::ApprovedAlways);

    let mut fresh = persistent_test_state(home.path());
    assert!(
        check_persisted_allowance(&fresh, &PrincipalId::default(), "git push origin other")
            .unwrap()
    );
    // A completely new host/cache/store must finish without an approval responder.
    let response = tokio::task::spawn_blocking(move || {
        approval::Host::request_approval(
            &mut fresh,
            approval_request("git push", "git push origin main"),
        )
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(response.decision, ApprovalDecision::Allowance);

    let mut other_workspace = persistent_test_state(home.path());
    other_workspace.workspace_root = home.path().join("other");
    other_workspace.hosted_workspace_root = other_workspace.workspace_root.clone();
    assert!(
        !check_persisted_allowance(
            &other_workspace,
            &PrincipalId::default(),
            "git push origin main"
        )
        .unwrap()
    );
    let other = PrincipalId::new("other").unwrap();
    let astrid_home = astrid_core::dirs::AstridHome::from_path(home.path());
    astrid_core::profile::PrincipalProfile::default()
        .save_to_path(&astrid_home.profile_path(&other))
        .unwrap();
    assert!(!check_persisted_allowance(&other_workspace, &other, "git push origin main").unwrap());
    assert!(
        !check_persisted_allowance(
            &persistent_test_state(home.path()),
            &PrincipalId::default(),
            "git pull origin main"
        )
        .unwrap()
    );
}

pub(super) fn native_workspace_test_state(home: &std::path::Path) -> HostState {
    use crate::engine::wasm::host_state::{PrincipalMount, PrincipalMountLocation};
    let mut state = persistent_test_state(home);
    state.workspace_root.clear();
    state.hosted_workspace_root.clear();
    state.workspace = Some(PrincipalMount {
        location: PrincipalMountLocation::AstridFilesystem,
        vfs: state.vfs.clone(),
        handle: state.vfs_root_handle.clone(),
    });
    state
}

#[tokio::test]
async fn native_workspace_always_persists_without_a_host_path() {
    let home = tempfile::tempdir().unwrap();
    let response =
        answer_action_request(native_workspace_test_state(home.path()), "approve_always")
            .await
            .unwrap();
    assert_eq!(response.decision, ApprovalDecision::ApprovedAlways);
    let native = native_workspace_test_state(home.path());
    assert!(
        check_persisted_allowance(&native, &PrincipalId::default(), "git push origin main")
            .unwrap()
    );
    let hosted = persistent_test_state(home.path());
    assert!(
        !check_persisted_allowance(&hosted, &PrincipalId::default(), "git push origin main")
            .unwrap()
    );
    let mut empty_hosted = persistent_test_state(home.path());
    empty_hosted.workspace_root.clear();
    empty_hosted.hosted_workspace_root.clear();
    assert!(
        !check_persisted_allowance(
            &empty_hosted,
            &PrincipalId::default(),
            "git push origin main"
        )
        .unwrap()
    );
}

#[tokio::test]
async fn hosted_approval_does_not_authorize_native_workspace() {
    let home = tempfile::tempdir().unwrap();
    answer_action_request(persistent_test_state(home.path()), "approve_always")
        .await
        .unwrap();
    assert!(
        !check_persisted_allowance(
            &native_workspace_test_state(home.path()),
            &PrincipalId::default(),
            "git push origin main"
        )
        .unwrap()
    );
}

#[tokio::test]
async fn only_persistent_approval_can_change_the_saved_profile() {
    for decision in ["approve", "approve_session", "deny", "unknown", ""] {
        let home = tempfile::tempdir().unwrap();
        let mut state = persistent_test_state(home.path());
        state.allowance_store = Some(std::sync::Arc::new(AllowanceStore::new()));
        answer_action_request(state, decision).await.unwrap();
        assert!(
            !check_persisted_allowance(
                &persistent_test_state(home.path()),
                &PrincipalId::default(),
                "git push origin main"
            )
            .unwrap()
        );
    }
}

/// Control characters stop `trim()` from seeing the padding around a family.
const HIDDEN_PADDING_ACTION: &str = "\0\u{2003}git push \0";

#[tokio::test]
async fn hidden_padding_action_keeps_the_session_allowance_on_the_shown_family() {
    let home = tempfile::tempdir().unwrap();
    let mut state = persistent_test_state(home.path());
    state.allowance_store = Some(std::sync::Arc::new(AllowanceStore::new()));
    let (state, result, (action, resource)) = answer_request_and_show_prompt(
        state,
        approval_request(HIDDEN_PADDING_ACTION, "git push origin main"),
        "approve_session",
    )
    .await;
    assert_eq!(result.unwrap().decision, ApprovalDecision::ApprovedSession);
    assert_eq!(action, "git push");
    assert_eq!(resource, "git push origin main");

    // Another family still prompts; observing the prompt proves it.
    let (mut state, result, (action, _)) =
        answer_request_and_show_prompt(state, approval_request("git status", "git status"), "deny")
            .await;
    assert_eq!(action, "git status");
    assert_eq!(result.unwrap().decision, ApprovalDecision::Denied);

    // Keep the bus alive while the host is owned by the blocking task, or the
    // closed channel resolves the wait below immediately.
    let bus = state.event_bus.clone();
    let mut request_rx = state
        .event_bus
        .subscribe_topic(Topic::approval_request().as_str());
    let response = tokio::task::spawn_blocking(move || {
        approval::Host::request_approval(
            &mut state,
            approval_request("git push", "git push origin other"),
        )
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(response.decision, ApprovalDecision::Allowance);
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(50), request_rx.recv())
            .await
            .is_err(),
        "the session allowance must cover the family the prompt showed"
    );
    drop(bus);
}

#[tokio::test]
async fn hidden_padding_action_remembers_only_the_shown_family() {
    let home = tempfile::tempdir().unwrap();
    let (_, result, (action, resource)) = answer_request_and_show_prompt(
        persistent_test_state(home.path()),
        approval_request(HIDDEN_PADDING_ACTION, "git push origin main"),
        "approve_always",
    )
    .await;
    assert_eq!(result.unwrap().decision, ApprovalDecision::ApprovedAlways);
    assert_eq!(action, "git push");
    assert_eq!(resource, "git push origin main");

    let fresh = persistent_test_state(home.path());
    let principal = PrincipalId::default();
    assert!(
        check_persisted_allowance(&fresh, &principal, "git push origin other").unwrap(),
        "the remembered grant must cover the family the prompt showed"
    );
    for other in ["git pull origin main", "gitpush origin main", "git status"] {
        assert!(
            !check_persisted_allowance(&fresh, &principal, other).unwrap(),
            "the remembered grant must not cover {other}"
        );
    }
}

#[tokio::test]
async fn whitespace_only_action_cannot_be_remembered() {
    let home = tempfile::tempdir().unwrap();
    let mut state = persistent_test_state(home.path());
    let session_store = std::sync::Arc::new(AllowanceStore::new());
    state.allowance_store = Some(session_store.clone());
    let mut watch = state
        .event_bus
        .subscribe_topic(Topic::approval_request().as_str());
    let (state, result) = tokio::task::spawn_blocking(move || {
        let result = approval::Host::request_approval(
            &mut state,
            approval_request("\0\u{2003}\0", "anything at all"),
        );
        (state, result)
    })
    .await
    .expect("host task");
    assert!(matches!(result, Err(ErrorCode::InvalidInput)));
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(50), watch.recv())
            .await
            .is_err(),
        "a whitespace-only family must not publish a prompt"
    );
    assert!(
        !check_persisted_allowance(&state, &PrincipalId::default(), "anything at all").unwrap()
    );
    assert_eq!(session_store.count(), 0);
}

#[tokio::test]
async fn always_without_persistence_never_reports_success() {
    let state =
        crate::engine::wasm::test_fixtures::minimal_host_state(tokio::runtime::Handle::current());
    assert!(matches!(
        answer_action_request(state, "approve_always").await,
        Err(ErrorCode::StoreUnavailable)
    ));
}

#[tokio::test]
async fn failed_profile_write_never_reports_always() {
    let home = tempfile::tempdir().unwrap();
    let mut state = persistent_test_state(home.path());
    let owner = install_request_owner(&mut state);
    let bus = state.event_bus.clone();
    let receiver = bus.subscribe_topic(Topic::approval_request().as_str());
    let task = tokio::task::spawn_blocking(move || {
        approval::Host::request_approval(
            &mut state,
            approval_request("git push", "git push origin main"),
        )
    });
    let (id, principal, request_owner) = await_approval_request(receiver).await;
    assert_eq!(request_owner, owner);
    // Make the destination unwritable after the initial profile lookup and
    // before the operator decision. This drives the real host failure path.
    let root = astrid_core::dirs::AstridHome::from_path(home.path());
    std::fs::create_dir_all(root.profile_path(&PrincipalId::default())).unwrap();
    publish_approval_reply(
        &bus,
        &id,
        principal.as_deref(),
        Some(request_owner),
        "approve_always",
    );
    assert!(matches!(
        task.await.unwrap(),
        Err(ErrorCode::StoreUnavailable)
    ));
}

#[test]
fn check_allowance_matches_command_pattern() {
    let store = AllowanceStore::new();
    let keypair = KeyPair::generate();
    let allowance = Allowance {
        id: AllowanceId::new(),
        principal: PrincipalId::default(),
        action_pattern: AllowancePattern::CommandPattern {
            command: "git push *".into(),
        },
        created_at: Timestamp::now(),
        expires_at: None,
        max_uses: None,
        uses_remaining: None,
        session_only: true,
        workspace_root: None,
        signature: keypair.sign(b"test"),
    };
    store.add_allowance(allowance).unwrap();

    assert!(check_allowance(
        &store,
        &PrincipalId::default(),
        "git push origin main",
        None
    ));
    assert!(!check_allowance(
        &store,
        &PrincipalId::default(),
        "git status",
        None
    ));
}

#[test]
fn check_allowance_returns_false_on_empty_store() {
    let store = AllowanceStore::new();
    assert!(!check_allowance(
        &store,
        &PrincipalId::default(),
        "git push origin main",
        None
    ));
}

#[test]
fn create_allowance_approve_session() {
    let store = AllowanceStore::new();
    create_allowance_from_decision(
        &store,
        &PrincipalId::default(),
        "git push",
        "approve_session",
        None,
        "test",
    )
    .unwrap();
    assert_eq!(store.count(), 1);
    assert!(check_allowance(
        &store,
        &PrincipalId::default(),
        "git push origin main",
        None
    ));
}

#[test]
fn create_allowance_approve_always() {
    let store = AllowanceStore::new();
    create_allowance_from_decision(
        &store,
        &PrincipalId::default(),
        "docker run",
        "approve_always",
        None,
        "test",
    )
    .unwrap();
    assert_eq!(store.count(), 1);
    assert!(check_allowance(
        &store,
        &PrincipalId::default(),
        "docker run my-image",
        None
    ));
}

#[test]
fn create_allowance_simple_approve_does_nothing() {
    let store = AllowanceStore::new();
    create_allowance_from_decision(
        &store,
        &PrincipalId::default(),
        "git push",
        "approve",
        None,
        "test",
    )
    .unwrap();
    assert_eq!(store.count(), 0);
}

#[test]
fn create_allowance_deny_does_nothing() {
    let store = AllowanceStore::new();
    create_allowance_from_decision(
        &store,
        &PrincipalId::default(),
        "git push",
        "deny",
        None,
        "test",
    )
    .unwrap();
    assert_eq!(store.count(), 0);
}

#[test]
fn create_allowance_garbage_decision_does_nothing() {
    let store = AllowanceStore::new();
    create_allowance_from_decision(
        &store,
        &PrincipalId::default(),
        "git push",
        "garbage",
        None,
        "test",
    )
    .unwrap();
    assert_eq!(store.count(), 0);
    create_allowance_from_decision(
        &store,
        &PrincipalId::default(),
        "git push",
        "",
        None,
        "test",
    )
    .unwrap();
    assert_eq!(store.count(), 0);
}

#[test]
fn check_allowance_with_special_characters() {
    let store = AllowanceStore::new();
    let keypair = KeyPair::generate();
    let allowance = Allowance {
        id: AllowanceId::new(),
        principal: PrincipalId::default(),
        action_pattern: AllowancePattern::CommandPattern {
            command: "git push *".into(),
        },
        created_at: Timestamp::now(),
        expires_at: None,
        max_uses: None,
        uses_remaining: None,
        session_only: true,
        workspace_root: None,
        signature: keypair.sign(b"test"),
    };
    store.add_allowance(allowance).unwrap();

    assert!(!check_allowance(
        &store,
        &PrincipalId::default(),
        "git status; rm -rf /",
        None
    ));
    assert!(check_allowance(
        &store,
        &PrincipalId::default(),
        "git push --force origin main",
        None
    ));
}

#[test]
fn escape_glob_metacharacters_preserves_normal_chars() {
    assert_eq!(escape_glob_metacharacters("git push"), "git push");
    assert_eq!(
        escape_glob_metacharacters("npm install @types/react"),
        "npm install @types/react"
    );
    assert_eq!(escape_glob_metacharacters("my-tool_v2.0"), "my-tool_v2.0");
}

#[test]
fn escape_glob_metacharacters_escapes_wildcards() {
    assert_eq!(escape_glob_metacharacters("*"), "\\*");
    assert_eq!(escape_glob_metacharacters("git *"), "git \\*");
    assert_eq!(escape_glob_metacharacters("git[status]"), "git\\[status\\]");
    assert_eq!(escape_glob_metacharacters("cmd?"), "cmd\\?");
}

#[test]
fn create_allowance_with_wildcard_in_action_is_not_overly_broad() {
    let store = AllowanceStore::new();
    create_allowance_from_decision(
        &store,
        &PrincipalId::default(),
        "*",
        "approve_session",
        None,
        "test",
    )
    .unwrap();
    assert_eq!(store.count(), 1);
    assert!(!check_allowance(
        &store,
        &PrincipalId::default(),
        "git push origin main",
        None
    ));
}

#[test]
fn create_allowance_empty_action() {
    let store = AllowanceStore::new();
    create_allowance_from_decision(
        &store,
        &PrincipalId::default(),
        "",
        "approve_session",
        None,
        "test",
    )
    .unwrap();
    assert_eq!(store.count(), 0);
    assert!(!check_allowance(
        &store,
        &PrincipalId::default(),
        "git push",
        None
    ));
}

#[test]
fn approve_once_does_not_create_allowance() {
    let store = AllowanceStore::new();
    create_allowance_from_decision(
        &store,
        &PrincipalId::default(),
        "git push",
        "approve",
        None,
        "test",
    )
    .unwrap();
    assert_eq!(store.count(), 0);
    assert!(!check_allowance(
        &store,
        &PrincipalId::default(),
        "git push origin main",
        None
    ));
}

pub(super) fn approval_response_event(
    request_id: &str,
    principal: Option<&str>,
    request_owner: Option<astrid_events::ipc::RequestOwnerId>,
    decision: &str,
) -> AstridEvent {
    let topic = Topic::approval_response(request_id);
    let mut message = IpcMessage::new(
        topic,
        IpcPayload::ApprovalResponse {
            request_id: request_id.to_string(),
            decision: decision.to_string(),
            reason: None,
        },
        Uuid::nil(),
    );
    if let Some(principal) = principal {
        message = message.with_principal(principal);
    }
    if let Some(owner) = request_owner {
        message = message.with_request_owner(owner);
    }
    AstridEvent::Ipc {
        message,
        metadata: astrid_events::EventMetadata::default(),
    }
}

#[test]
fn approval_response_identity_match_is_exact() {
    let request_id = "approval-principal-match";
    let owner = astrid_events::ipc::RequestOwnerId::generate();
    let other_owner = astrid_events::ipc::RequestOwnerId::generate();
    let same = approval_response_event(request_id, Some("agent-alice"), Some(owner), "approve");
    let other_principal =
        approval_response_event(request_id, Some("agent-bob"), Some(owner), "approve");
    let other_owner = approval_response_event(
        request_id,
        Some("agent-alice"),
        Some(other_owner),
        "approve",
    );
    let none = approval_response_event(request_id, Some("agent-alice"), None, "approve");

    let accepted =
        checked_response("agent-alice", owner, request_id, &same).expect("matching reply");
    assert!(std::ptr::eq(accepted, &same));
    assert!(checked_response("agent-alice", owner, "different-request", &same).is_none());
    assert!(!response_identity_matches(
        "agent-alice",
        owner,
        &other_principal
    ));
    assert!(!response_identity_matches(
        "agent-alice",
        owner,
        &other_owner
    ));
    assert!(!response_identity_matches("agent-alice", owner, &none));
}

pub(super) fn publish_approval_reply(
    bus: &astrid_events::EventBus,
    request_id: &str,
    principal: Option<&str>,
    request_owner: Option<astrid_events::ipc::RequestOwnerId>,
    decision: &str,
) {
    bus.publish(approval_response_event(
        request_id,
        principal,
        request_owner,
        decision,
    ));
}

#[tokio::test]
async fn approval_wait_times_out_after_wrong_principal_reply() {
    let bus = astrid_events::EventBus::with_capacity(64);
    let request_id = "approval-wrong-principal-timeout";
    let owner = astrid_events::ipc::RequestOwnerId::generate();
    let mut rx = bus.subscribe_topic(Topic::approval_response(request_id).as_str());
    publish_approval_reply(&bus, request_id, Some("agent-bob"), Some(owner), "approve");

    let result = await_matching_approval_response(
        &mut rx,
        "agent-alice",
        owner,
        "test",
        request_id,
        std::time::Duration::from_millis(100),
    )
    .await;

    assert!(
        result.is_none(),
        "wrong-principal reply must not satisfy approval wait"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn approval_wait_mismatch_flood_does_not_extend_deadline() {
    let bus = astrid_events::EventBus::with_capacity(128);
    let request_id = "approval-mismatch-flood";
    let owner = astrid_events::ipc::RequestOwnerId::generate();
    let mut rx = bus.subscribe_topic(Topic::approval_response(request_id).as_str());

    let pub_bus = bus.clone();
    let publisher = tokio::spawn(async move {
        for _ in 0..50 {
            publish_approval_reply(
                &pub_bus,
                request_id,
                Some("agent-bob"),
                Some(owner),
                "approve",
            );
            tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        }
    });

    let budget = std::time::Duration::from_millis(150);
    let start = std::time::Instant::now();
    let result =
        await_matching_approval_response(&mut rx, "agent-alice", owner, "test", request_id, budget)
            .await;
    let elapsed = start.elapsed();

    publisher.abort();

    assert!(
        result.is_none(),
        "wrong-principal approval flood must not satisfy the waiter"
    );
    assert!(
        elapsed < budget * 5,
        "wrong-principal approval flood must not extend the deadline; took {elapsed:?}"
    );
}

#[tokio::test]
async fn approval_wait_ignores_wrong_principal_then_accepts_matching_reply() {
    let bus = astrid_events::EventBus::with_capacity(64);
    let request_id = "approval-wrong-then-right";
    let owner = astrid_events::ipc::RequestOwnerId::generate();
    let wrong_owner = astrid_events::ipc::RequestOwnerId::generate();
    let mut rx = bus.subscribe_topic(Topic::approval_response(request_id).as_str());
    publish_approval_reply(
        &bus,
        request_id,
        Some("agent-alice"),
        Some(wrong_owner),
        "approve",
    );
    publish_approval_reply(&bus, request_id, Some("agent-bob"), Some(owner), "approve");
    publish_approval_reply(
        &bus,
        request_id,
        Some("agent-alice"),
        Some(owner),
        "approve",
    );

    let event = await_matching_approval_response(
        &mut rx,
        "agent-alice",
        owner,
        "test",
        request_id,
        std::time::Duration::from_secs(1),
    )
    .await
    .expect("matching approval reply should be accepted");

    assert!(response_identity_matches("agent-alice", owner, &event));
}

#[tokio::test]
async fn concurrent_approval_waiters_keep_correlation_and_principal_scopes() {
    let bus = astrid_events::EventBus::with_capacity(128);
    let mut rx_alice = bus.subscribe_topic(Topic::approval_response("approval-alice").as_str());
    let mut rx_bob = bus.subscribe_topic(Topic::approval_response("approval-bob").as_str());
    let alice_owner = astrid_events::ipc::RequestOwnerId::generate();
    let bob_owner = astrid_events::ipc::RequestOwnerId::generate();

    let alice = await_matching_approval_response(
        &mut rx_alice,
        "agent-alice",
        alice_owner,
        "test",
        "approval-alice",
        std::time::Duration::from_secs(1),
    );
    let bob = await_matching_approval_response(
        &mut rx_bob,
        "agent-bob",
        bob_owner,
        "test",
        "approval-bob",
        std::time::Duration::from_secs(1),
    );

    publish_approval_reply(
        &bus,
        "approval-alice",
        Some("agent-alice"),
        Some(bob_owner),
        "approve",
    );
    publish_approval_reply(
        &bus,
        "approval-bob",
        Some("agent-bob"),
        Some(alice_owner),
        "approve",
    );
    publish_approval_reply(
        &bus,
        "approval-alice",
        Some("agent-alice"),
        Some(alice_owner),
        "approve",
    );
    publish_approval_reply(
        &bus,
        "approval-bob",
        Some("agent-bob"),
        Some(bob_owner),
        "deny",
    );

    let (alice, bob) = tokio::join!(alice, bob);
    let alice = alice.expect("alice approval should resolve");
    let bob = bob.expect("bob approval should resolve");

    assert!(response_identity_matches(
        "agent-alice",
        alice_owner,
        &alice
    ));
    assert!(response_identity_matches("agent-bob", bob_owner, &bob));
}

pub(super) fn approval_request(action: &str, resource: &str) -> ApprovalRequest {
    ApprovalRequest {
        action: action.to_string(),
        target_resource: resource.to_string(),
    }
}

#[tokio::test]
async fn request_approval_without_authenticated_owner_fails_closed() {
    use crate::engine::wasm::test_fixtures::minimal_host_state;

    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    let mut request_rx = state
        .event_bus
        .subscribe_topic(Topic::approval_request().as_str());

    let response = <HostState as approval::Host>::request_approval(
        &mut state,
        approval_request("run", "run payment"),
    )
    .expect("unattributed approval should be denied, not trap");

    assert_eq!(response.decision, ApprovalDecision::Denied);
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(50), request_rx.recv())
            .await
            .is_err(),
        "unattributed approval must not be broadcast"
    );
}

pub(super) fn install_request_owner(state: &mut HostState) -> astrid_events::ipc::RequestOwnerId {
    let owner = astrid_events::ipc::RequestOwnerId::generate();
    state.caller_context = Some(
        IpcMessage::new(
            Topic::from_raw("test.request"),
            IpcPayload::RawJson(serde_json::Value::Null),
            Uuid::nil(),
        )
        .with_principal("default")
        .with_request_owner(owner),
    );
    owner
}

pub(super) async fn await_approval_request(
    rx: astrid_events::EventReceiver,
) -> (String, Option<String>, astrid_events::ipc::RequestOwnerId) {
    let (request_id, principal, owner, _) = await_approval_prompt(rx).await;
    (request_id, principal, owner)
}

/// Observe the next approval prompt and return its reply address together
/// with the family and resource it shows.
async fn await_approval_prompt(
    mut rx: astrid_events::EventReceiver,
) -> (
    String,
    Option<String>,
    astrid_events::ipc::RequestOwnerId,
    (String, String),
) {
    let event = tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv())
        .await
        .expect("approval request observed")
        .expect("bus open");
    let AstridEvent::Ipc { message, .. } = &*event else {
        panic!("expected IPC approval request");
    };
    let IpcPayload::ApprovalRequired {
        request_id,
        request_owner,
        action,
        resource,
        ..
    } = &message.payload
    else {
        panic!("expected ApprovalRequired payload");
    };
    let owner = message
        .request_owner
        .expect("request owner must be stamped");
    assert_eq!(request_owner, &owner.to_string());
    (
        request_id.clone(),
        message.principal.clone(),
        owner,
        (action.clone(), resource.clone()),
    )
}

#[tokio::test]
async fn request_approval_stamps_principal_and_ignores_wrong_responder() {
    use crate::engine::wasm::test_fixtures::minimal_host_state;

    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    let owner = install_request_owner(&mut state);
    let bus = state.event_bus.clone();
    let request_rx = bus.subscribe_topic(Topic::approval_request().as_str());

    let approval_handle = tokio::task::spawn_blocking(move || {
        let result = <HostState as approval::Host>::request_approval(
            &mut state,
            approval_request("run", "run payment"),
        );
        (result, state)
    });

    let (request_id, request_principal, request_owner) = await_approval_request(request_rx).await;
    assert_eq!(request_owner, owner);
    assert_eq!(
        request_principal.as_deref(),
        Some("default"),
        "approval request must be stamped with the originating principal"
    );

    publish_approval_reply(
        &bus,
        &request_id,
        Some("default"),
        Some(astrid_events::ipc::RequestOwnerId::generate()),
        "approve",
    );
    publish_approval_reply(&bus, &request_id, Some("agent-bob"), Some(owner), "approve");
    publish_approval_reply(&bus, &request_id, Some("default"), Some(owner), "approve");

    let (result, _state) = approval_handle.await.expect("approval thread joined");
    let response = result.expect("matching approval response should be accepted");
    assert_eq!(response.decision, ApprovalDecision::Approved);
}

#[tokio::test]
async fn request_approval_accepts_same_principal_deny() {
    use crate::engine::wasm::test_fixtures::minimal_host_state;

    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    let owner = install_request_owner(&mut state);
    let bus = state.event_bus.clone();
    let request_rx = bus.subscribe_topic(Topic::approval_request().as_str());

    let approval_handle = tokio::task::spawn_blocking(move || {
        let result = <HostState as approval::Host>::request_approval(
            &mut state,
            approval_request("delete", "delete workspace"),
        );
        (result, state)
    });

    let (request_id, request_principal, request_owner) = await_approval_request(request_rx).await;
    assert_eq!(request_owner, owner);
    publish_approval_reply(
        &bus,
        &request_id,
        request_principal.as_deref(),
        Some(owner),
        "deny",
    );

    let (result, _state) = approval_handle.await.expect("approval thread joined");
    let response = result.expect("matching deny response should be accepted");
    assert_eq!(response.decision, ApprovalDecision::Denied);
}

#[tokio::test]
async fn request_approval_cancel_token_unblocks_wait() {
    use crate::engine::wasm::test_fixtures::minimal_host_state;

    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    install_request_owner(&mut state);
    let cancel = state.cancel_token.clone();
    let request_rx = state
        .event_bus
        .subscribe_topic(Topic::approval_request().as_str());

    let approval_handle = tokio::task::spawn_blocking(move || {
        let result = <HostState as approval::Host>::request_approval(
            &mut state,
            approval_request("delete", "delete workspace"),
        );
        (result, state)
    });

    let (_request_id, request_principal, _request_owner) = await_approval_request(request_rx).await;
    assert_eq!(request_principal.as_deref(), Some("default"));

    let start = std::time::Instant::now();
    cancel.cancel();
    let (result, _state) = approval_handle.await.expect("approval thread joined");

    assert!(
        matches!(result, Err(ErrorCode::Timeout)),
        "expected timeout after cancellation, got {result:?}"
    );
    assert!(
        start.elapsed() < std::time::Duration::from_secs(5),
        "cancellation should unblock approval promptly"
    );
}

// --- sanitize_action_for_pattern tests ---

#[test]
fn sanitize_action_preserves_shell_fragments() {
    assert_eq!(
        sanitize_action_for_pattern("python -c 'print(\"hello\")'", "test"),
        "python -c 'print(\"hello\")'"
    );
    assert_eq!(
        sanitize_action_for_pattern("awk '{print $1}' file.txt", "test"),
        "awk '{print $1}' file.txt"
    );
    assert_eq!(
        sanitize_action_for_pattern("bash -c 'echo $HOME'", "test"),
        "bash -c 'echo $HOME'"
    );
    assert_eq!(
        sanitize_action_for_pattern("g++ main.cpp", "test"),
        "g++ main.cpp"
    );
    assert_eq!(
        sanitize_action_for_pattern("npm install @types/react", "test"),
        "npm install @types/react"
    );
    assert_eq!(
        sanitize_action_for_pattern("docker run ubuntu:latest", "test"),
        "docker run ubuntu:latest"
    );
}

#[test]
fn sanitize_action_preserves_glob_chars_for_escaping() {
    assert_eq!(sanitize_action_for_pattern("*", "test"), "*");
    assert_eq!(sanitize_action_for_pattern("git *", "test"), "git *");
    assert_eq!(sanitize_action_for_pattern("cmd?", "test"), "cmd?");
    assert_eq!(
        sanitize_action_for_pattern("git[status]", "test"),
        "git[status]"
    );
}

#[test]
fn sanitize_action_strips_control_characters() {
    assert_eq!(sanitize_action_for_pattern("git\0push", "test"), "gitpush");
    assert_eq!(sanitize_action_for_pattern("git\rpush", "test"), "gitpush");
    assert_eq!(
        sanitize_action_for_pattern("git\x1b[31mpush", "test"),
        "git[31mpush"
    );
    assert_eq!(sanitize_action_for_pattern("git\tpush", "test"), "gitpush");
    assert_eq!(sanitize_action_for_pattern("git\npush", "test"), "gitpush");
}

#[test]
fn sanitize_action_truncates_long_strings() {
    let long_action = "a".repeat(500);
    let sanitized = sanitize_action_for_pattern(&long_action, "test");
    assert_eq!(sanitized.chars().count(), MAX_ACTION_LEN);
}

#[test]
fn sanitize_action_exact_limit_no_change() {
    let action = "a".repeat(MAX_ACTION_LEN);
    let sanitized = sanitize_action_for_pattern(&action, "test");
    assert_eq!(sanitized, action);
    assert_eq!(sanitized.chars().count(), MAX_ACTION_LEN);
}

#[test]
fn sanitize_action_truncates_multibyte_chars() {
    let action = "a".repeat(200) + &"\u{0100}".repeat(100);
    assert_eq!(action.chars().count(), 300);
    let sanitized = sanitize_action_for_pattern(&action, "test");
    assert_eq!(sanitized.chars().count(), MAX_ACTION_LEN);
    assert!(sanitized.starts_with(&"a".repeat(200)));
}

#[test]
fn sanitize_action_trims_whitespace() {
    assert_eq!(
        sanitize_action_for_pattern("\0\u{2003}git push \0", "test"),
        "git push"
    );
    assert_eq!(
        sanitize_action_for_pattern("  git push  ", "test"),
        "git push"
    );
}

#[test]
fn sanitize_action_trims_whitespace_exposed_by_truncation() {
    let action = format!("\0git push{}\0", " ".repeat(MAX_ACTION_LEN));
    assert_eq!(sanitize_action_for_pattern(&action, "test"), "git push");
}

#[test]
fn sanitize_action_trims_whitespace_at_the_truncation_boundary() {
    let boundary = format!("\0{} git push\0", "a".repeat(MAX_ACTION_LEN - 1));
    assert_eq!(
        sanitize_action_for_pattern(&boundary, "test"),
        "a".repeat(MAX_ACTION_LEN - 1)
    );
}

#[test]
fn sanitize_action_rejects_an_invisible_family() {
    assert_eq!(sanitize_action_for_pattern("\0\u{200B}\0", "test"), "");
    assert_eq!(sanitize_action_for_pattern("\u{FEFF}", "test"), "");
    assert_eq!(sanitize_action_for_pattern("\u{202E}\u{200B}", "test"), "");
    assert_eq!(sanitize_action_for_pattern("\u{E0020}", "test"), "");
    assert_eq!(sanitize_action_for_pattern("\u{FE0F}", "test"), "");
    assert_eq!(sanitize_action_for_pattern("\u{200B} \u{200B}", "test"), "");
    assert_eq!(sanitize_action_for_pattern("\u{3164}", "test"), "");
    assert_eq!(sanitize_action_for_pattern("*", "test"), "*");
    // Braille blank is a visible symbol, not default-ignorable.
    assert_eq!(sanitize_action_for_pattern("\u{2800}", "test"), "\u{2800}");
    assert_eq!(
        sanitize_action_for_pattern("\u{200B}git status", "test"),
        "\u{200B}git status"
    );
}

#[test]
fn invisible_family_stores_no_session_allowance() {
    for action in ["\0\u{200B}\0", "\u{E0020}", "\u{200B} \u{200B}"] {
        let store = AllowanceStore::new();
        create_allowance_from_decision(
            &store,
            &PrincipalId::default(),
            action,
            "approve_session",
            None,
            "test",
        )
        .unwrap();
        assert_eq!(store.count(), 0, "{action:?}");
    }
}

#[tokio::test]
async fn invisible_family_is_rejected_before_a_prompt() {
    for action in ["\0\u{200B}\0", "\u{E0020}", "\u{200B} \u{200B}"] {
        let home = tempfile::tempdir().unwrap();
        let mut state = persistent_test_state(home.path());
        let store = std::sync::Arc::new(AllowanceStore::new());
        state.allowance_store = Some(store.clone());
        let mut watch = state
            .event_bus
            .subscribe_topic(Topic::approval_request().as_str());
        let (_state, result) = tokio::task::spawn_blocking(move || {
            let result = approval::Host::request_approval(
                &mut state,
                approval_request(action, "\u{200B} anything"),
            );
            (state, result)
        })
        .await
        .expect("host task");
        assert!(
            matches!(result, Err(ErrorCode::InvalidInput)),
            "{action:?} must be rejected before a prompt"
        );
        assert_eq!(store.count(), 0, "{action:?}");
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), watch.recv())
                .await
                .is_err(),
            "{action:?} must not publish a prompt"
        );
    }
}

#[test]
fn create_allowance_whitespace_padded_action() {
    let store = AllowanceStore::new();
    create_allowance_from_decision(
        &store,
        &PrincipalId::default(),
        "  git push  ",
        "approve_session",
        None,
        "test",
    )
    .unwrap();
    assert_eq!(store.count(), 1);
    assert!(check_allowance(
        &store,
        &PrincipalId::default(),
        "git push origin main",
        None
    ));
    assert!(!check_allowance(
        &store,
        &PrincipalId::default(),
        "git status",
        None
    ));
}

#[test]
fn create_allowance_combined_attack() {
    let store = AllowanceStore::new();
    let attack = "git\0 *\x1b[31m";
    create_allowance_from_decision(
        &store,
        &PrincipalId::default(),
        attack,
        "approve_session",
        None,
        "test",
    )
    .unwrap();
    assert_eq!(store.count(), 1);
    assert!(!check_allowance(
        &store,
        &PrincipalId::default(),
        "git push origin main",
        None
    ));
    assert!(!check_allowance(
        &store,
        &PrincipalId::default(),
        "git status",
        None
    ));
}

#[test]
fn create_allowance_null_byte_attack() {
    let store = AllowanceStore::new();
    create_allowance_from_decision(
        &store,
        &PrincipalId::default(),
        "git\0push",
        "approve_session",
        None,
        "test",
    )
    .unwrap();
    assert_eq!(store.count(), 1);
    assert!(!check_allowance(
        &store,
        &PrincipalId::default(),
        "git push origin main",
        None
    ));
    assert!(check_allowance(
        &store,
        &PrincipalId::default(),
        "gitpush something",
        None
    ));
}

// --- sanitize_guest_field tests ---

#[test]
fn sanitize_guest_field_strips_control_chars() {
    let mut s = "git push\x1b[31m origin".to_string();
    sanitize_guest_field(&mut s, MAX_RESOURCE_LEN, "resource", "test");
    assert_eq!(s, "git push[31m origin");
}

#[test]
fn sanitize_guest_field_truncates_resource() {
    let mut s = "a".repeat(2000);
    sanitize_guest_field(&mut s, MAX_RESOURCE_LEN, "resource", "test");
    assert_eq!(s.chars().count(), MAX_RESOURCE_LEN);
}

#[test]
fn sanitize_guest_field_resource_exact_limit() {
    let original = "a".repeat(MAX_RESOURCE_LEN);
    let mut s = original.clone();
    sanitize_guest_field(&mut s, MAX_RESOURCE_LEN, "resource", "test");
    assert_eq!(s, original);
}

#[test]
fn sanitize_guest_field_truncates_multibyte() {
    let mut s = "a".repeat(500) + &"\u{0100}".repeat(600);
    assert_eq!(s.chars().count(), 1100);
    sanitize_guest_field(&mut s, MAX_RESOURCE_LEN, "resource", "test");
    assert_eq!(s.chars().count(), MAX_RESOURCE_LEN);
    assert!(s.starts_with(&"a".repeat(500)));
}

#[test]
fn sanitize_guest_field_trims_whitespace() {
    let mut s = "  git push origin  ".to_string();
    sanitize_guest_field(&mut s, MAX_RESOURCE_LEN, "resource", "test");
    assert_eq!(s, "git push origin");
}

#[test]
fn sanitize_guest_field_combined_attack() {
    let mut s = format!("{}\x1b[31m{}", "A".repeat(1000), "B".repeat(1000));
    sanitize_guest_field(&mut s, MAX_RESOURCE_LEN, "resource", "test");
    assert_eq!(s.chars().count(), MAX_RESOURCE_LEN);
    assert!(s.chars().all(|c| !c.is_control()));
}

#[test]
fn sanitize_guest_field_empty_string() {
    let mut s = String::new();
    sanitize_guest_field(&mut s, MAX_RESOURCE_LEN, "resource", "test");
    assert!(s.is_empty());
}

#[tokio::test]
async fn principal_retirement_during_approval_prevents_persistent_grant() {
    let dir = tempfile::tempdir().unwrap();
    let mut state = persistent_test_state(dir.path());
    let owner = install_request_owner(&mut state);
    let principal = state.effective_principal();
    let tracker = std::sync::Arc::new(crate::engine::wasm::PrincipalInvocationTracker::default());
    state.principal_invocations = Some(tracker.clone());
    let bus = state.event_bus.clone();
    let requests = bus.subscribe_topic(Topic::approval_request().as_str());
    let task = tokio::task::spawn_blocking(move || {
        approval::Host::request_approval(
            &mut state,
            approval_request("git push", "git push origin main"),
        )
    });
    let (id, _, _) = await_approval_request(requests).await;
    tracker.retire(&principal);
    bus.publish(approval_response_event(
        &id,
        Some(principal.as_str()),
        Some(owner),
        "approve_always",
    ));
    assert!(matches!(
        task.await.unwrap(),
        Err(ErrorCode::StoreUnavailable)
    ));
    let fresh = persistent_test_state(dir.path());
    assert!(!check_persisted_allowance(&fresh, &principal, "git push origin main").unwrap());
}

#[tokio::test]
async fn transformed_display_text_requires_a_new_approval() {
    for durable in [false, true] {
        let home = tempfile::tempdir().unwrap();
        let mut state = persistent_test_state(home.path());
        let principal = state.effective_principal();
        if durable {
            // The durable grant is the only store under test.
            state.allowance_store = None;
            state
                .profile_cache
                .as_ref()
                .unwrap()
                .persist_command_always(&principal, "list", state.hosted_workspace_root.to_str())
                .unwrap();
        } else {
            let store = AllowanceStore::new();
            create_allowance_from_decision(
                &store,
                &principal,
                "list",
                "approve_session",
                Some(state.workspace_root.clone()),
                "test",
            )
            .unwrap();
            state.allowance_store = Some(std::sync::Arc::new(store));
        }
        for resource in [
            "list items ".to_owned(),
            format!("list {}", "a".repeat(MAX_RESOURCE_LEN)),
        ] {
            let response =
                approval::Host::request_approval(&mut state, approval_request("list", &resource))
                    .unwrap();
            assert_eq!(response.decision, ApprovalDecision::Denied);
        }
        let exact =
            approval::Host::request_approval(&mut state, approval_request("list", "list items"))
                .unwrap();
        assert_eq!(exact.decision, ApprovalDecision::Allowance);
    }
}
