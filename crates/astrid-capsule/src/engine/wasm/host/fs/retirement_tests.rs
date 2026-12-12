//! Principal retirement between audit admission and native filesystem completion.
use super::{ErrorCode, HostAuditEvent, HostAuditOutcome, fs::Host};
use crate::audit_sink::{HostAuditRefusal, HostAuditSink};
use crate::engine::wasm::{
    PrincipalInvocationTracker,
    host_state::{PrincipalMount, PrincipalMountLocation},
    test_fixtures::minimal_host_state,
};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

struct RetireBeforeWrite {
    tracker: Arc<PrincipalInvocationTracker>,
    path: std::path::PathBuf,
    completed: AtomicBool,
}

impl HostAuditSink for RetireBeforeWrite {
    fn admit(
        &self,
        principal: &astrid_core::PrincipalId,
        event: HostAuditEvent<'_>,
    ) -> Result<(), HostAuditRefusal> {
        assert!(
            matches!(event, HostAuditEvent::FileWrite { path, content_hash: Some(digest) }
                if std::path::Path::new(path) == self.path
                    && digest == astrid_crypto::ContentHash::hash(b"admitted"))
        );
        assert_eq!(std::fs::read(&self.path).unwrap(), b"before");
        self.tracker.retire(principal);
        assert_eq!(self.tracker.active(principal), 1);
        assert!(self.tracker.begin(principal).is_none());
        Ok(())
    }
    fn record(
        &self,
        principal: &astrid_core::PrincipalId,
        event: HostAuditEvent<'_>,
        outcome: HostAuditOutcome<'_>,
    ) {
        assert!(
            matches!(event, HostAuditEvent::FileWrite { path, content_hash: Some(digest) }
                if std::path::Path::new(path) == self.path
                    && digest == astrid_crypto::ContentHash::hash(b"admitted"))
        );
        assert!(matches!(outcome, HostAuditOutcome::Allowed));
        assert_eq!(std::fs::read(&self.path).unwrap(), b"admitted");
        assert_eq!(self.tracker.active(principal), 1);
        self.completed.store(true, Ordering::Release);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admitted_write_retains_its_principal_through_native_completion() {
    let root = tempfile::tempdir().unwrap();
    let root_path = root.path().canonicalize().unwrap();
    let path = root_path.join("item");
    std::fs::write(&path, b"before").unwrap();
    let handle = astrid_capabilities::DirHandle::new();
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    state.workspace_root = root_path.clone();
    state.workspace = Some(PrincipalMount {
        location: PrincipalMountLocation::Native(root_path.clone()),
        vfs: Arc::new(
            astrid_vfs::HostVfs::with_registered_dir(handle.clone(), &root_path).unwrap(),
        ),
        handle,
    });
    let tracker = Arc::new(PrincipalInvocationTracker::default());
    let observer = Arc::new(RetireBeforeWrite {
        tracker: Arc::clone(&tracker),
        path,
        completed: AtomicBool::new(false),
    });
    state.principal_invocations = Some(Arc::clone(&tracker));
    state.audit_sink = Some(observer.clone());
    state
        .write_file("item".to_owned(), b"admitted".to_vec())
        .unwrap();
    assert!(observer.completed.load(Ordering::Acquire));
    assert_eq!(tracker.active(&state.effective_principal()), 0);
    assert!(matches!(
        state.write_file("item".to_owned(), b"late".to_vec()),
        Err(ErrorCode::CapabilityDenied)
    ));
    assert_eq!(std::fs::read(&observer.path).unwrap(), b"admitted");
}

struct RetireBeforeRead {
    tracker: Arc<PrincipalInvocationTracker>,
    completed: AtomicBool,
}

impl HostAuditSink for RetireBeforeRead {
    fn admit(
        &self,
        principal: &astrid_core::PrincipalId,
        event: HostAuditEvent<'_>,
    ) -> Result<(), HostAuditRefusal> {
        assert!(matches!(event, HostAuditEvent::FileRead { .. }));
        self.tracker.retire(principal);
        assert_eq!(self.tracker.active(principal), 1);
        assert!(self.tracker.begin(principal).is_none());
        Ok(())
    }

    fn record(
        &self,
        principal: &astrid_core::PrincipalId,
        event: HostAuditEvent<'_>,
        outcome: HostAuditOutcome<'_>,
    ) {
        assert!(matches!(event, HostAuditEvent::FileRead { .. }));
        assert!(matches!(outcome, HostAuditOutcome::Allowed));
        assert_eq!(self.tracker.active(principal), 1);
        self.completed.store(true, Ordering::Release);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admitted_read_retains_its_principal_through_native_completion() {
    let root = tempfile::tempdir().unwrap();
    let root_path = root.path().canonicalize().unwrap();
    std::fs::write(root_path.join("item"), b"admitted").unwrap();
    let handle = astrid_capabilities::DirHandle::new();
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    state.workspace_root = root_path.clone();
    state.workspace = Some(PrincipalMount {
        location: PrincipalMountLocation::Native(root_path.clone()),
        vfs: Arc::new(
            astrid_vfs::HostVfs::with_registered_dir(handle.clone(), &root_path).unwrap(),
        ),
        handle,
    });
    let tracker = Arc::new(PrincipalInvocationTracker::default());
    let observer = Arc::new(RetireBeforeRead {
        tracker: Arc::clone(&tracker),
        completed: AtomicBool::new(false),
    });
    state.principal_invocations = Some(Arc::clone(&tracker));
    state.audit_sink = Some(observer.clone());

    assert_eq!(state.read_file("item".to_owned()).unwrap(), b"admitted");
    assert!(observer.completed.load(Ordering::Acquire));
    assert_eq!(tracker.active(&state.effective_principal()), 0);
    assert!(matches!(
        state.read_file("item".to_owned()),
        Err(ErrorCode::CapabilityDenied)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn audit_admission_refusal_prevents_guest_filesystem_effects() {
    use std::sync::atomic::AtomicUsize;

    #[derive(Default)]
    struct Refuse(AtomicUsize);

    impl HostAuditSink for Refuse {
        fn admit(
            &self,
            _principal: &astrid_core::PrincipalId,
            _event: HostAuditEvent<'_>,
        ) -> Result<(), HostAuditRefusal> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Err(HostAuditRefusal::new("fixture audit unavailable"))
        }

        fn record(
            &self,
            _principal: &astrid_core::PrincipalId,
            _event: HostAuditEvent<'_>,
            _outcome: HostAuditOutcome<'_>,
        ) {
            panic!("the refusing sink owns its refusal record");
        }
    }

    fn assert_refused<T>(result: Result<T, ErrorCode>) {
        assert!(matches!(result, Err(ErrorCode::Unknown(reason)) if reason == "audit unavailable"));
    }

    let root = tempfile::tempdir().unwrap();
    let path = root.path().canonicalize().unwrap();
    std::fs::write(path.join("item"), b"original").unwrap();
    let handle = astrid_capabilities::DirHandle::new();
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    state.workspace_root = path.clone();
    state.workspace = Some(PrincipalMount {
        location: PrincipalMountLocation::Native(path.clone()),
        vfs: Arc::new(astrid_vfs::HostVfs::with_registered_dir(handle.clone(), &path).unwrap()),
        handle,
    });
    let sink = Arc::new(Refuse::default());
    state.audit_sink = Some(sink.clone());

    assert_refused(state.read_file("item".into()));
    assert_refused(state.write_file("item".into(), b"replacement".to_vec()));
    assert_refused(state.fs_unlink("item".into()));
    assert_refused(state.fs_mkdir("single".into()));
    assert_refused(state.fs_mkdir_all("nested/child".into()));

    assert_eq!(sink.0.load(Ordering::Relaxed), 5);
    assert_eq!(std::fs::read(path.join("item")).unwrap(), b"original");
    assert!(!path.join("single").exists());
    assert!(!path.join("nested").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn device_drain_waits_for_a_started_vfs_operation_after_caller_abort() {
    use super::{FsAccess, admit_vfs, resolve_guest_path, with_vfs_operation};
    use crate::engine::wasm::test_fixtures::register_stream_caller;
    use std::{future::ready, time::Duration};
    use tokio::{sync::oneshot, time::timeout};

    let root = tempfile::tempdir().unwrap();
    let path = root.path().canonicalize().unwrap();
    std::fs::write(path.join("item"), b"metadata subject").unwrap();
    let handle = astrid_capabilities::DirHandle::new();
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    state.workspace_root = path.clone();
    state.workspace = Some(PrincipalMount {
        location: PrincipalMountLocation::Native(path.clone()),
        vfs: Arc::new(astrid_vfs::HostVfs::with_registered_dir(handle.clone(), &path).unwrap()),
        handle,
    });
    let key = register_stream_caller(&mut state, &path);
    let principal = state.effective_principal();
    let sessions = state.device_sessions.clone();
    let (started, observe_start) = oneshot::channel();
    let (release, wait_for_release) = oneshot::channel();
    let (completed, mut observe_completion) = oneshot::channel();
    let bound = Duration::from_secs(5);

    let caller = tokio::spawn(async move {
        let access = FsAccess::Probe;
        let resolved = resolve_guest_path(&state, "item", access).unwrap();
        let selected = admit_vfs(&state, &resolved, access).unwrap();
        with_vfs_operation(
            &state,
            access,
            &resolved.gate_path,
            &selected,
            |target| async move {
                started.send(()).unwrap();
                wait_for_release.await.unwrap();
                let stat = target.stat().await.unwrap();
                completed.send(stat.size).unwrap();
            },
        )
        .unwrap();
    });
    timeout(bound, observe_start).await.unwrap().unwrap();
    caller.abort();

    let mut retirement = std::pin::pin!(sessions.retire(&principal, &key));
    tokio::select! {
        biased;
        result = &mut retirement => panic!("device drain finished before the admitted operation: {result:?}"),
        () = ready(()) => {}
    }

    release.send(()).unwrap();
    timeout(bound, retirement).await.unwrap().unwrap();
    assert_eq!(observe_completion.try_recv().unwrap(), 16);
    match timeout(bound, caller).await.unwrap() {
        Ok(()) => {},
        Err(error) => assert!(error.is_cancelled(), "{error}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn strict_mkdir_requires_the_parent_on_the_admitted_mount() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().canonicalize().unwrap();
    let handle = astrid_capabilities::DirHandle::new();
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    state.workspace_root = path.clone();
    state.workspace = Some(PrincipalMount {
        location: PrincipalMountLocation::Native(path.clone()),
        vfs: Arc::new(astrid_vfs::HostVfs::with_registered_dir(handle.clone(), &path).unwrap()),
        handle,
    });

    assert!(matches!(
        state.fs_mkdir("parent/child".into()),
        Err(ErrorCode::NotFound)
    ));
    assert!(!path.join("parent").exists());

    state.fs_mkdir("parent".into()).unwrap();
    state.fs_mkdir("parent/child".into()).unwrap();
    assert!(path.join("parent/child").is_dir());

    state.fs_mkdir_all("recursive/child".into()).unwrap();
    assert!(path.join("recursive/child").is_dir());
}

#[tokio::test]
async fn unsupported_guest_filesystem_calls_leave_files_and_handles_unchanged() {
    use super::fs::{HostFileHandle, OpenMode};
    use wasmtime::component::Resource;

    fn refused<T>(result: Result<T, ErrorCode>, operation: &str) {
        assert!(
            matches!(result, Err(ErrorCode::Unknown(message)) if message.starts_with(operation))
        );
    }

    let temporary = tempfile::tempdir().unwrap();
    let root = temporary.path().canonicalize().unwrap();
    std::fs::write(root.join("original"), b"original contents").unwrap();
    let handle = astrid_capabilities::DirHandle::new();
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    state.workspace_root = root.clone();
    state.workspace = Some(PrincipalMount {
        location: PrincipalMountLocation::Native(root.clone()),
        vfs: Arc::new(astrid_vfs::HostVfs::with_registered_dir(handle.clone(), &root).unwrap()),
        handle,
    });
    let original = || "original".to_owned();
    let target = || "target".to_owned();
    for mode in [
        OpenMode::Read,
        OpenMode::Write,
        OpenMode::Append,
        OpenMode::ReadWrite,
    ] {
        refused(state.fs_open(original(), mode), "fs-open:");
    }
    refused(state.fs_stat_symlink(original()), "fs-stat-symlink:");
    refused(
        state.fs_append(original(), b"append".to_vec()),
        "fs-append:",
    );
    refused(state.fs_copy(original(), target()), "fs-copy:");
    refused(state.fs_rename(original(), target()), "fs-rename:");
    refused(state.fs_remove_dir_all(original()), "fs-remove-dir-all:");
    refused(state.fs_canonicalize(original()), "fs-canonicalize:");
    refused(state.fs_read_link(original()), "fs-read-link:");
    refused(state.fs_hard_link(original(), target()), "fs-hard-link:");

    let supplied_handle = || Resource::new_borrow(0);
    refused(
        state.read_at(supplied_handle(), 0, 1),
        "FileHandle.read-at:",
    );
    refused(
        state.write_at(supplied_handle(), 0, vec![1]),
        "FileHandle.write-at:",
    );
    refused(state.sync_data(supplied_handle()), "FileHandle.sync-data:");
    refused(state.sync_all(supplied_handle()), "FileHandle.sync-all:");
    refused(state.stat(supplied_handle()), "FileHandle.stat:");
    refused(state.set_len(supplied_handle(), 0), "FileHandle.set-len:");

    assert_eq!(
        std::fs::read(root.join("original")).unwrap(),
        b"original contents"
    );
    assert!(!root.join("target").exists());
    assert!(state.resource_table.is_empty());

    // A stub representation is not a handle into the host's resource table.
    let unrelated = state.resource_table.push(String::from("retained")).unwrap();
    HostFileHandle::drop(&mut state, Resource::new_own(unrelated.rep())).unwrap();
    assert_eq!(state.resource_table.get(&unrelated).unwrap(), "retained");
}
