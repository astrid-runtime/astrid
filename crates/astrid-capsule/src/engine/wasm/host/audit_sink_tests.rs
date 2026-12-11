//! Producer-side tests for the per-action host-audit seam.
//!
//! Drives the fs/net/process audit helpers against a recording sink double
//! and asserts each reports the expected principal, event variant, and
//! outcome. The assertions pin the contract the kernel-side sink relies on:
//! the principal is the host's `effective_principal` (never guest data), and
//! denials are reported exactly once as `Denied`.

use std::sync::{Arc, Mutex};

use astrid_core::PrincipalId;

use crate::audit_sink::{HostAuditEvent, HostAuditOutcome, HostAuditSink};
use crate::engine::wasm::host_state::HostState;
use crate::engine::wasm::test_fixtures::minimal_host_state;

/// An owned, comparable snapshot of a reported event.
#[derive(Debug, Clone, PartialEq, Eq)]
enum CapturedEvent {
    FileRead(String),
    FileProbe(String),
    FileWrite(String, Option<astrid_crypto::ContentHash>),
    FileDelete(String),
    NetConnect(String, u16),
    NetLookup(String),
    NetBind(String),
    NetAccept(String, String),
    ProcessSpawn(String),
    /// Events with their own dedicated tests.
    Other,
}

impl CapturedEvent {
    fn from(event: HostAuditEvent<'_>) -> Self {
        match event {
            HostAuditEvent::FileRead { path } => Self::FileRead(path.to_owned()),
            HostAuditEvent::FileProbe { path } => Self::FileProbe(path.to_owned()),
            HostAuditEvent::FileWrite { path, content_hash } => {
                Self::FileWrite(path.to_owned(), content_hash)
            },
            HostAuditEvent::FileDelete { path } => Self::FileDelete(path.to_owned()),
            HostAuditEvent::NetConnect { host, port } => Self::NetConnect(host.to_owned(), port),
            HostAuditEvent::NetLookup { host } => Self::NetLookup(host.to_owned()),
            HostAuditEvent::NetBind { addr } => Self::NetBind(addr.to_owned()),
            HostAuditEvent::ProcessSpawn { command } => Self::ProcessSpawn(command.to_owned()),
            HostAuditEvent::NetAccept {
                local_addr,
                peer_addr,
            } => Self::NetAccept(local_addr.to_owned(), peer_addr.to_owned()),
            HostAuditEvent::HttpRequest(_)
            | HostAuditEvent::HttpResponse(_)
            | HostAuditEvent::ToolCall { .. }
            | HostAuditEvent::ApprovalRequested { .. }
            | HostAuditEvent::ApprovalDecided(_) => Self::Other,
        }
    }
}

/// An owned tag of a reported outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
enum CapturedOutcome {
    Allowed,
    Failed(String),
    Denied(String),
}

impl CapturedOutcome {
    fn from(outcome: HostAuditOutcome<'_>) -> Self {
        match outcome {
            HostAuditOutcome::Allowed => Self::Allowed,
            HostAuditOutcome::Failed(e) => Self::Failed(e.to_owned()),
            HostAuditOutcome::Denied(r) => Self::Denied(r.to_owned()),
        }
    }
}

/// Test double that records every reported call.
#[derive(Default)]
struct RecordingSink {
    records: Mutex<Vec<(PrincipalId, CapturedEvent, CapturedOutcome)>>,
}

impl HostAuditSink for RecordingSink {
    fn record(
        &self,
        principal: &PrincipalId,
        event: HostAuditEvent<'_>,
        outcome: HostAuditOutcome<'_>,
    ) {
        self.records.lock().expect("sink mutex").push((
            principal.clone(),
            CapturedEvent::from(event),
            CapturedOutcome::from(outcome),
        ));
    }
}

impl RecordingSink {
    fn snapshot(&self) -> Vec<(PrincipalId, CapturedEvent, CapturedOutcome)> {
        self.records.lock().expect("sink mutex").clone()
    }
}

/// Build a `HostState` with a recording sink installed under a known
/// principal. Returns the state and a handle to the sink for assertions.
fn state_with_sink(rt: tokio::runtime::Handle) -> (HostState, Arc<RecordingSink>) {
    let sink = Arc::new(RecordingSink::default());
    let mut state = minimal_host_state(rt);
    state.principal = PrincipalId::new("alice").expect("valid principal");
    state.audit_sink = Some(sink.clone() as Arc<dyn HostAuditSink>);
    (state, sink)
}

#[tokio::test]
async fn audit_fs_reports_read_write_delete() {
    let (state, sink) = state_with_sink(tokio::runtime::Handle::current());
    let alice = PrincipalId::new("alice").unwrap();

    super::fs::audit_fs(&state, "read-file", "/w/r", &Ok::<(), ()>(()));
    super::fs::audit_fs(&state, "write-file", "/w/w", &Ok::<(), ()>(()));
    super::fs::audit_fs(&state, "unlink", "/w/d", &Ok::<(), ()>(()));

    let records = sink.snapshot();
    assert_eq!(records.len(), 3, "fs ops must each report once");
    assert_eq!(
        records[0],
        (
            alice.clone(),
            CapturedEvent::FileRead("/w/r".into()),
            CapturedOutcome::Allowed
        )
    );
    assert_eq!(
        records[1],
        (
            alice.clone(),
            CapturedEvent::FileWrite("/w/w".into(), None),
            CapturedOutcome::Allowed
        )
    );
    assert_eq!(
        records[2],
        (
            alice,
            CapturedEvent::FileDelete("/w/d".into()),
            CapturedOutcome::Allowed
        )
    );
}

#[tokio::test]
async fn audit_fs_reports_failure() {
    let (state, sink) = state_with_sink(tokio::runtime::Handle::current());
    let alice = PrincipalId::new("alice").unwrap();

    super::fs::audit_fs(&state, "read-file", "/w/missing", &Err::<(), _>("nope"));

    let records = sink.snapshot();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].0, alice);
    assert_eq!(records[0].1, CapturedEvent::FileRead("/w/missing".into()));
    assert!(
        matches!(records[0].2, CapturedOutcome::Failed(_)),
        "errored fs op must report Failed, got {:?}",
        records[0].2
    );
}

#[tokio::test]
async fn audit_net_reports_connect() {
    let (state, sink) = state_with_sink(tokio::runtime::Handle::current());
    let alice = PrincipalId::new("alice").unwrap();

    super::net::audit_net_connect(&state, "example.com", 443, &Ok::<(), ()>(()));

    let records = sink.snapshot();
    assert_eq!(records.len(), 1);
    assert_eq!(
        records[0],
        (
            alice,
            CapturedEvent::NetConnect("example.com".into(), 443),
            CapturedOutcome::Allowed
        )
    );
}

#[tokio::test]
async fn audit_net_accept_carries_host_observed_endpoints() {
    let (state, sink) = state_with_sink(tokio::runtime::Handle::current());
    let alice = PrincipalId::new("alice").unwrap();

    super::net::audit_net_accept(
        &state,
        "127.0.0.1:8788",
        "127.0.0.1:49152",
        &Ok::<(), ()>(()),
    );

    assert_eq!(
        sink.snapshot(),
        vec![(
            alice,
            CapturedEvent::NetAccept("127.0.0.1:8788".into(), "127.0.0.1:49152".into()),
            CapturedOutcome::Allowed,
        )]
    );
}

#[tokio::test]
async fn audit_net_reports_bind_denied() {
    // A denied socket bind (capsule lacks `net_bind`) currently leaves no
    // trace; the producer must report the typed NetBind event as Denied so
    // the rejection lands on the chain.
    let (state, sink) = state_with_sink(tokio::runtime::Handle::current());
    let alice = PrincipalId::new("alice").unwrap();

    super::net::record_net_denied(
        &state,
        HostAuditEvent::NetBind {
            addr: "unix:cli-socket",
        },
        "no net_bind capability",
    );

    let records = sink.snapshot();
    assert_eq!(records.len(), 1, "denied bind must report exactly once");
    assert_eq!(records[0].0, alice);
    assert_eq!(
        records[0].1,
        CapturedEvent::NetBind("unix:cli-socket".into())
    );
    assert!(
        matches!(records[0].2, CapturedOutcome::Denied(_)),
        "denied bind must report Denied, got {:?}",
        records[0].2
    );
}

#[tokio::test]
async fn oversized_spawn_stdin_reports_one_failed_audit() {
    use crate::engine::wasm::bindings::astrid::process1_1_0::host::{
        ErrorCode, Host, SpawnRequest,
    };
    let (mut state, sink) = state_with_sink(tokio::runtime::Handle::current());
    let result = state.spawn(SpawnRequest {
        cmd: "must-not-execute".into(),
        args: vec![],
        stdin: Some(vec![0; 4 * 1024 * 1024 + 1]),
        env: vec![],
        cwd: None,
        limits: None,
        file_injections: vec![],
        label: None,
        keep_stdin_open: None,
        overflow: None,
        log_ring_bytes: None,
        exit_retention_ms: None,
        idle_timeout_ms: None,
        max_lifetime_ms: None,
    });
    assert!(matches!(result, Err(ErrorCode::TooLarge)));
    assert_eq!(
        sink.snapshot(),
        vec![(
            PrincipalId::new("alice").unwrap(),
            CapturedEvent::ProcessSpawn("must-not-execute".into()),
            CapturedOutcome::Failed("ErrorCode::TooLarge".into()),
        )]
    );
}

#[tokio::test]
async fn cancelled_process_launches_report_one_failed_audit_each() {
    use crate::engine::wasm::bindings::astrid::process1_1_0::host::{
        ErrorCode, Host, SpawnRequest,
    };
    let (mut state, sink) = state_with_sink(tokio::runtime::Handle::current());
    let cancel = tokio_util::sync::CancellationToken::new();
    state.invocation_cancel_token = Some(cancel.clone());
    cancel.cancel();
    let request = || SpawnRequest {
        cmd: "must-not-execute".into(),
        args: vec![],
        stdin: None,
        env: vec![],
        cwd: None,
        limits: None,
        file_injections: vec![],
        label: None,
        keep_stdin_open: None,
        overflow: None,
        log_ring_bytes: None,
        exit_retention_ms: None,
        idle_timeout_ms: None,
        max_lifetime_ms: None,
    };
    assert!(matches!(state.spawn(request()), Err(ErrorCode::Cancelled)));
    assert!(matches!(
        state.spawn_background(request()),
        Err(ErrorCode::Cancelled)
    ));
    assert!(matches!(
        state.spawn_persistent(request()),
        Err(ErrorCode::Cancelled)
    ));
    assert_eq!(
        sink.snapshot(),
        vec![
            (
                PrincipalId::new("alice").unwrap(),
                CapturedEvent::ProcessSpawn("must-not-execute".into()),
                CapturedOutcome::Failed("ErrorCode::Cancelled".into()),
            );
            3
        ]
    );
}

#[tokio::test]
async fn refused_process_profile_audits_the_actual_denial() {
    use crate::engine::wasm::bindings::astrid::process1_1_0::host::{
        ErrorCode, Host, SpawnRequest,
    };
    let (mut state, sink) = state_with_sink(tokio::runtime::Handle::current());
    state.invocation_profile_authorized = false;
    let request = SpawnRequest {
        cmd: "must-not-execute".into(),
        args: vec![],
        stdin: None,
        env: vec![],
        cwd: None,
        limits: None,
        file_injections: vec![],
        label: None,
        keep_stdin_open: None,
        overflow: None,
        log_ring_bytes: None,
        exit_retention_ms: None,
        idle_timeout_ms: None,
        max_lifetime_ms: None,
    };
    assert!(matches!(
        state.spawn(request),
        Err(ErrorCode::CapabilityDenied)
    ));
    assert_eq!(sink.snapshot().len(), 1);
    assert!(matches!(
        &sink.snapshot()[0].2,
        CapturedOutcome::Denied(reason) if reason.contains("invocation profile denied")
    ));
}

#[tokio::test]
async fn audit_process_reports_spawn() {
    let (state, sink) = state_with_sink(tokio::runtime::Handle::current());
    let alice = PrincipalId::new("alice").unwrap();

    super::process::audit_process(&state, "astrid:process/host.spawn", "ls", &Ok::<(), ()>(()));

    let records = sink.snapshot();
    assert_eq!(records.len(), 1);
    assert_eq!(
        records[0],
        (
            alice,
            CapturedEvent::ProcessSpawn("ls".into()),
            CapturedOutcome::Allowed
        )
    );
}

#[tokio::test]
async fn audit_process_reports_spawn_variants() {
    // spawn-background and spawn-persistent are also sensitive exec seams and
    // must reach the chain, not just `spawn`. Regression: an
    // `op.ends_with("spawn")` check silently dropped both variants.
    let (state, sink) = state_with_sink(tokio::runtime::Handle::current());
    let alice = PrincipalId::new("alice").unwrap();

    super::process::audit_process(
        &state,
        "astrid:process/host.spawn-background",
        "server",
        &Ok::<(), ()>(()),
    );
    super::process::audit_process(
        &state,
        "astrid:process/host.spawn-persistent",
        "daemon",
        &Ok::<(), ()>(()),
    );

    let records = sink.snapshot();
    assert_eq!(records.len(), 2, "both spawn variants must reach the sink");
    assert_eq!(
        records[0],
        (
            alice.clone(),
            CapturedEvent::ProcessSpawn("server".into()),
            CapturedOutcome::Allowed
        )
    );
    assert_eq!(
        records[1],
        (
            alice,
            CapturedEvent::ProcessSpawn("daemon".into()),
            CapturedOutcome::Allowed
        )
    );
}

#[tokio::test]
async fn audit_fs_reports_denied() {
    // A security-gate denial must reach the sink as `Denied` — today the
    // gate early-returns before any audit envelope, leaving denials with
    // no trace. The producer must report the typed event + Denied outcome.
    let (state, sink) = state_with_sink(tokio::runtime::Handle::current());
    let alice = PrincipalId::new("alice").unwrap();

    super::fs::record_fs_denied(
        &state,
        HostAuditEvent::FileRead {
            path: "/etc/secret",
        },
        "gate",
    );

    let records = sink.snapshot();
    assert_eq!(records.len(), 1, "denial must report exactly once");
    assert_eq!(records[0].0, alice);
    assert_eq!(records[0].1, CapturedEvent::FileRead("/etc/secret".into()));
    assert!(
        matches!(records[0].2, CapturedOutcome::Denied(_)),
        "denied fs op must report Denied, got {:?}",
        records[0].2
    );
}

/// End-to-end through a PUBLIC host fn: a denying capability checker must make
/// `connect-tcp` fail closed AND land a `Denied` `NetConnect` on the sink.
///
/// The other tests call the `record_*` producers directly; this one drives the
/// whole `net::Host::connect_tcp` gate path (validate → gate deny → record →
/// early return) to prove the denial audit is actually wired into the host fn,
/// not just reachable in isolation. A denied connect never touches the network
/// (the gate rejects before any socket effect), so no real TCP is attempted.
///
/// `multi_thread` flavour: `connect_tcp` resolves its gate check through
/// `bounded_block_on`, which uses `block_in_place` + `block_on` and therefore
/// requires a multi-threaded runtime.
#[tokio::test(flavor = "multi_thread")]
async fn connect_tcp_denial_lands_on_the_chain() {
    use crate::engine::wasm::bindings::astrid::net::host::Host as _;
    use std::sync::Arc as StdArc;

    let (mut state, sink) = state_with_sink(tokio::runtime::Handle::current());
    state.security = Some(StdArc::new(crate::security::DenyAllGate));
    let alice = PrincipalId::new("alice").unwrap();

    let result = state.connect_tcp("example.com".to_string(), 443);
    assert!(
        result.is_err(),
        "a gate-denied connect must fail closed, got {result:?}"
    );

    let records = sink.snapshot();
    assert_eq!(
        records.len(),
        1,
        "denied connect via the host fn must record exactly once"
    );
    assert_eq!(records[0].0, alice);
    assert_eq!(
        records[0].1,
        CapturedEvent::NetConnect("example.com".into(), 443)
    );
    assert!(
        matches!(records[0].2, CapturedOutcome::Denied(_)),
        "gate-denied connect must report Denied, got {:?}",
        records[0].2
    );
}

/// Sink double for fail-closed admission: records `admit` calls and either
/// admits or refuses them.
struct AdmittingSink {
    inner: RecordingSink,
    admits: Mutex<Vec<CapturedEvent>>,
    refuse: bool,
}

impl HostAuditSink for AdmittingSink {
    fn record(
        &self,
        principal: &PrincipalId,
        event: HostAuditEvent<'_>,
        outcome: HostAuditOutcome<'_>,
    ) {
        self.inner.record(principal, event, outcome);
    }

    fn admit(
        &self,
        _principal: &PrincipalId,
        event: HostAuditEvent<'_>,
    ) -> Result<(), crate::audit_sink::HostAuditRefusal> {
        self.admits
            .lock()
            .expect("admits mutex")
            .push(CapturedEvent::from(event));
        if self.refuse {
            Err(crate::audit_sink::HostAuditRefusal::new("log unavailable"))
        } else {
            Ok(())
        }
    }
}

fn state_with_admitting_sink(refuse: bool) -> (HostState, Arc<AdmittingSink>) {
    let sink = Arc::new(AdmittingSink {
        inner: RecordingSink::default(),
        admits: Mutex::new(Vec::new()),
        refuse,
    });
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    state.principal = PrincipalId::new("alice").expect("valid principal");
    state.audit_sink = Some(sink.clone() as Arc<dyn HostAuditSink>);
    (state, sink)
}

#[tokio::test(flavor = "multi_thread")]
async fn lookup_host_audit_admission_and_completion_use_the_requested_hostname() {
    use crate::engine::wasm::bindings::astrid::net::host::{ErrorCode, Host as _};

    let event = CapturedEvent::NetLookup("1.1.1.1".into());
    let (mut state, sink) = state_with_admitting_sink(false);
    assert!(state.lookup_host("1.1.1.1".into()).is_ok());
    assert_eq!(
        sink.admits.lock().unwrap().as_slice(),
        std::slice::from_ref(&event)
    );
    assert_eq!(
        sink.inner.snapshot(),
        [(
            PrincipalId::new("alice").unwrap(),
            event.clone(),
            CapturedOutcome::Allowed
        )]
    );

    let (mut state, sink) = state_with_admitting_sink(true);
    assert!(matches!(
        state.lookup_host("1.1.1.1".into()),
        Err(ErrorCode::Unknown(ref message)) if message == super::util::AUDIT_UNAVAILABLE
    ));
    assert_eq!(*sink.admits.lock().unwrap(), [event]);
    assert!(sink.inner.snapshot().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn lookup_host_audits_manifest_denial_without_requesting_admission() {
    use crate::engine::wasm::bindings::astrid::net::host::{ErrorCode, Host as _};

    let (mut state, sink) = state_with_admitting_sink(false);
    state.security = Some(Arc::new(crate::security::DenyAllGate));
    assert!(matches!(
        state.lookup_host("1.1.1.1".into()),
        Err(ErrorCode::CapabilityDenied)
    ));
    assert!(sink.admits.lock().unwrap().is_empty());
    assert!(matches!(
        sink.inner.snapshot().as_slice(),
        [(principal, CapturedEvent::NetLookup(host), CapturedOutcome::Denied(_))]
            if principal.as_str() == "alice" && host == "1.1.1.1"
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn cancelled_lookup_host_does_not_wait_for_manifest_capacity() {
    use crate::engine::wasm::bindings::astrid::net::host::{ErrorCode, Host as _};

    let (mut state, sink) = state_with_admitting_sink(false);
    state.security = Some(Arc::new(crate::security::AllowAllGate));
    let slots = Arc::new(tokio::sync::Semaphore::new(0));
    state.blocking_semaphore = slots.clone();
    state.install_invocation_cancel_token(Some(&PrincipalId::new("alice").unwrap()));
    let instance_cancel = state.cancel_token.clone();
    let cancel = state.effective_cancel_token();
    let principal = state.effective_principal();
    let invocations = Arc::new(crate::engine::wasm::PrincipalInvocationTracker::default());
    state.principal_invocations = Some(Arc::clone(&invocations));
    let lookup = tokio::task::spawn_blocking(move || state.lookup_host("1.1.1.1".into()));
    let span = std::time::Duration::from_secs(5);
    let admitted = tokio::time::timeout(span, async {
        while invocations.active(&principal) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await;
    cancel.cancel();
    let stopped = tokio::time::timeout(span, lookup).await;
    if stopped.is_err() {
        // Permit the blocking worker to exit even when the regression fails.
        slots.add_permits(1);
    }
    assert!(matches!(stopped.unwrap().unwrap(), Err(ErrorCode::Closed)));
    admitted.expect("lookup must hold principal admission before cancellation");
    assert!(!instance_cancel.is_cancelled());
    assert!(sink.admits.lock().unwrap().is_empty());
    assert!(matches!(
        sink.inner.snapshot().as_slice(),
        [(principal, CapturedEvent::NetLookup(host), CapturedOutcome::Denied(reason))]
            if principal.as_str() == "alice" && host == "1.1.1.1"
                && reason == "cancelled while waiting for manifest authorization"
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn lookup_host_audit_records_cancelled_resolution_as_failed() {
    use crate::engine::wasm::bindings::astrid::net::host::{ErrorCode, Host as _};

    let (mut state, sink) = state_with_admitting_sink(false);
    let slots = Arc::new(tokio::sync::Semaphore::new(0));
    state.blocking_semaphore = slots.clone();
    let cancel = state.effective_cancel_token();
    let lookup = tokio::task::spawn_blocking(move || state.lookup_host("1.1.1.1".into()));
    let span = std::time::Duration::from_secs(5);
    let admitted = tokio::time::timeout(span, async {
        while sink.admits.lock().unwrap().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await;
    cancel.cancel();
    let stopped = tokio::time::timeout(span, lookup).await;
    if stopped.is_err() {
        slots.add_permits(1);
    }
    admitted.unwrap();
    assert!(matches!(stopped.unwrap().unwrap(), Err(ErrorCode::Closed)));
    assert!(matches!(
        sink.inner.snapshot().as_slice(),
        [(principal, CapturedEvent::NetLookup(host), CapturedOutcome::Failed(_))]
            if principal.as_str() == "alice" && host == "1.1.1.1"
    ));
}

/// A gated connect asks for admission before it touches the network, and
/// reports its outcome afterwards.
#[tokio::test(flavor = "multi_thread")]
async fn connect_tcp_is_admitted_before_the_effect() {
    use crate::engine::wasm::bindings::astrid::net::host::Host as _;

    let (mut state, sink) = state_with_admitting_sink(false);
    // Loopback is refused by the egress airlock after admission, so no real
    // connection is made.
    let result = state.connect_tcp("127.0.0.1".to_string(), 9);
    assert!(result.is_err(), "loopback connect is airlocked: {result:?}");
    assert_eq!(
        *sink.admits.lock().expect("admits"),
        [CapturedEvent::NetConnect("127.0.0.1".into(), 9)]
    );
    let records = sink.inner.snapshot();
    assert_eq!(records.len(), 1, "the outcome is still recorded");
    assert!(matches!(records[0].2, CapturedOutcome::Failed(_)));
}

/// A refused admission fails the call before any effect, without leaking the
/// kernel-side reason to the guest; the host fn records nothing itself.
#[tokio::test(flavor = "multi_thread")]
async fn refused_admission_fails_the_call_before_the_effect() {
    use crate::engine::wasm::bindings::astrid::net::host::{ErrorCode, Host as _};

    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener");
    listener.set_nonblocking(true).expect("nonblocking");
    let port = listener.local_addr().expect("addr").port();
    let (mut state, sink) = state_with_admitting_sink(true);

    let result = state.connect_tcp("127.0.0.1".to_string(), port);
    assert!(
        matches!(&result, Err(ErrorCode::Unknown(detail)) if detail == "audit unavailable"),
        "{result:?}"
    );
    let bound = state.bind_tcp("127.0.0.1".to_string(), 0);
    assert!(
        matches!(&bound, Err(ErrorCode::Unknown(detail)) if detail == "audit unavailable"),
        "{bound:?}"
    );
    assert_eq!(
        *sink.admits.lock().expect("admits"),
        [
            CapturedEvent::NetConnect("127.0.0.1".into(), port),
            CapturedEvent::NetBind("tcp:127.0.0.1:0".into()),
        ]
    );
    assert!(
        sink.inner.snapshot().is_empty(),
        "the sink records a refusal itself"
    );
    assert!(
        matches!(listener.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock),
        "no connection was attempted"
    );
}

/// `write-file` reports the BLAKE3 of the bytes it wrote, so the signed
/// `FileWrite` entry commits to the content and not only the path.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn write_file_reports_the_content_hash() {
    use crate::engine::wasm::bindings::astrid::fs::host::Host as _;

    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().canonicalize().expect("canonical root");
    let (mut state, sink) = state_with_sink(tokio::runtime::Handle::current());
    let vfs = astrid_vfs::HostVfs::new();
    let handle = astrid_capabilities::DirHandle::new();
    vfs.register_dir(handle.clone(), root.clone())
        .await
        .expect("register workspace");
    let vfs: Arc<dyn astrid_vfs::Vfs> = Arc::new(vfs);
    state.workspace = Some(crate::engine::wasm::host_state::PrincipalMount {
        location: crate::engine::wasm::host_state::PrincipalMountLocation::Native(root.clone()),
        vfs: Arc::clone(&vfs),
        handle: handle.clone(),
    });
    state.vfs = vfs;
    state.vfs_root_handle = handle;
    state.workspace_root.clone_from(&root);
    state.hosted_workspace_root.clone_from(&root);
    state.invocation_profile_authorized = true;

    let result = tokio::task::spawn_blocking(move || {
        let result = state.write_file("note.txt".into(), b"hello".to_vec());
        (state, result)
    })
    .await
    .expect("join");
    result.1.expect("write succeeds");

    let records = sink.snapshot();
    assert_eq!(records.len(), 1, "{records:?}");
    let CapturedEvent::FileWrite(path, content_hash) = &records[0].1 else {
        panic!("unexpected event {:?}", records[0].1);
    };
    assert!(path.ends_with("note.txt"), "{path}");
    assert_eq!(
        *content_hash,
        Some(astrid_crypto::ContentHash::hash(b"hello"))
    );
}

/// A sink without attribution support is handed back unchanged, so engines
/// can bind every sink the same way.
#[test]
fn attribute_sink_falls_back_to_the_unattributed_sink() {
    let sink: Arc<dyn HostAuditSink> = Arc::new(RecordingSink::default());
    let bound = crate::audit_sink::attribute_sink(
        &sink,
        crate::audit_sink::HostAuditActor {
            capsule_id: "fetcher".into(),
            wasm_hash: None,
        },
    );
    assert!(Arc::ptr_eq(&sink, &bound));
}
