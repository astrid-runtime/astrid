//! `astrid:fs@1.0.0` host implementation.
//!
//! Path-based ops route through the workspace / home / tmp VFS bundles
//! after passing the per-principal security gate. The FileHandle resource
//! is stubbed in `file_handle.rs` pending the dedicated handle-lifecycle
//! port-back.
//!
//! Live surface (the most-used legacy fns ported to typed errors):
//!
//! - fs-exists, fs-mkdir, fs-mkdir-all, fs-readdir, fs-stat, fs-unlink, read-file,
//!   write-file
//!
//! Stubbed (planned for follow-ups; all return Unknown so capsules can
//! handle them as transient failures):
//!
//! - fs-open + FileHandle resource (positional pread/pwrite, fsync, etc.)
//! - fs-stat-symlink, fs-append, fs-copy, fs-rename,
//!   fs-remove-dir-all, fs-canonicalize, fs-read-link, fs-hard-link
//!
//! Audit: every path-based op emits `astrid.audit.fs` per call
//! (capsule + principal + op + path). Workspace/tmp operations record their
//! resolved physical path; durable home operations record the canonical
//! logical `home://<relative>` spelling because no host path exists.

mod access;
#[cfg(test)]
mod component_tests;
mod file_handle;
mod physical;
mod refusal;
mod resolve;
#[cfg(test)]
mod retirement_tests;

use wasmtime::component::Resource;

use crate::audit_sink::{HostAuditEvent, HostAuditOutcome};
use crate::engine::wasm::bindings::astrid::fs::host::{
    self as fs, Datetime, ErrorCode, FileHandle, FileStat, FileType, OpenMode,
};
use crate::engine::wasm::host::util;
use crate::engine::wasm::host_state::HostState;
use resolve::{ResolvedPath, ResolvedVfsPath, admit_vfs};

/// Audit envelope for path-based fs operations.
///
/// Emits the off-by-default `astrid.audit.fs` observability line AND, when a
/// per-action [`HostAuditSink`](crate::audit_sink::HostAuditSink)
/// is installed, reports a typed event onto the kernel's signed audit chain.
/// The op string maps to an event class: content/metadata reads →
/// [`FileRead`], mutations → [`FileWrite`], removals → [`FileDelete`]. Ops
/// that don't clearly map (e.g. `fs-open`) skip the sink rather than invent a
/// variant.
pub(crate) fn audit_fs<T, E: std::fmt::Debug>(
    state: &HostState,
    op: &str,
    path: &str,
    result: &Result<T, E>,
) {
    audit_fs_content(state, op, path, None, result);
}

/// [`audit_fs`] for a write that carried content: `content_hash` is the BLAKE3
/// of the bytes written and is recorded on the `FileWrite` entry.
pub(crate) fn audit_fs_content<T, E: std::fmt::Debug>(
    state: &HostState,
    op: &str,
    path: &str,
    content_hash: Option<astrid_crypto::ContentHash>,
    result: &Result<T, E>,
) {
    let capsule_id = state.capsule_id.as_str();
    let principal = state.effective_principal();
    match result {
        Ok(_) => tracing::debug!(
            target: "astrid.audit.fs",
            %capsule_id,
            %principal,
            fn = op,
            path,
            "audit",
        ),
        Err(e) => tracing::debug!(
            target: "astrid.audit.fs",
            %capsule_id,
            %principal,
            fn = op,
            path,
            error = ?e,
            "audit",
        ),
    }

    let Some(sink) = state.audit_sink.as_ref() else {
        return;
    };
    let Some(event) = fs_event_for_op(op, path, content_hash) else {
        return;
    };
    let err_buf;
    let outcome = match result {
        Ok(_) => HostAuditOutcome::Allowed,
        Err(e) => {
            err_buf = format!("{e:?}");
            HostAuditOutcome::Failed(&err_buf)
        },
    };
    sink.record(&principal, event, outcome);
}

/// Map a path-based fs op string to its typed audit event class. Returns
/// `None` for ops with no clear fs-effect mapping (handle-based ops, no-op
/// stubs) so the sink is skipped rather than fed a guessed variant.
fn fs_event_for_op<'a>(
    op: &str,
    path: &'a str,
    content_hash: Option<astrid_crypto::ContentHash>,
) -> Option<HostAuditEvent<'a>> {
    // `op` is a fully-qualified WIT path (`astrid:fs/host.read-file`) or a
    // bare verb in tests (`read-file`); match on the trailing verb so both
    // forms classify identically.
    let verb = op.rsplit('.').next().unwrap_or(op);
    match verb {
        "read-file" => Some(HostAuditEvent::FileRead { path }),
        "fs-readdir" | "readdir" | "fs-stat" | "stat" | "fs-exists" | "exists" => {
            Some(HostAuditEvent::FileProbe { path })
        },
        "write-file" | "fs-mkdir" | "mkdir" | "fs-mkdir-all" => {
            Some(HostAuditEvent::FileWrite { path, content_hash })
        },
        "fs-unlink" | "unlink" | "remove" | "remove-dir" => {
            Some(HostAuditEvent::FileDelete { path })
        },
        _ => None,
    }
}

/// Report a denied path-based fs operation to the per-action audit sink.
///
/// The security gate (`gate_read`/`gate_write`) rejects a call before any
/// fs effect runs and early-returns, so the success-path [`audit_fs`] is
/// never reached on the deny path — this is the only audit report a denied
/// fs call makes, ensuring exactly-once recording. The `event` is the typed
/// [`HostAuditEvent`] describing the attempted access; `reason` is the
/// gate's rejection reason.
pub(crate) fn record_fs_denied(
    state: &HostState,
    event: crate::audit_sink::HostAuditEvent<'_>,
    reason: &str,
) {
    if let Some(sink) = state.audit_sink.as_ref() {
        sink.record(
            &state.effective_principal(),
            event,
            HostAuditOutcome::Denied(reason),
        );
    }
}

/// Write-ahead admission for a gated fs effect (fail-closed classes only).
/// The kernel records a refusal itself; the guest sees a generic `unknown`.
fn admit<T>(state: &HostState, event: HostAuditEvent<'_>, target: T) -> Result<T, ErrorCode> {
    let admission = util::admit_effect(state, event)
        .map_err(|_| ErrorCode::Unknown(util::AUDIT_UNAVAILABLE.to_owned()));
    access::admit_audited_target(admission, target)
}

/// Map a path-resolution error into an `ErrorCode`. Boundary escapes and
/// missing principal mounts are flagged separately so the audit log can
/// distinguish "user mistyped a path" from "tried to escape the VFS."
fn map_resolve_err(e: String) -> ErrorCode {
    if e.contains("escapes root boundary") || e.contains("escaped canonical root") {
        ErrorCode::BoundaryEscape
    } else if e.contains("not available") || e.contains("not mounted") {
        ErrorCode::CapabilityDenied
    } else {
        ErrorCode::InvalidPath
    }
}

/// Map a VFS error into an ErrorCode. Preserve native not-found and
/// permission-denied kinds even when the VFS operation wrapped them in the
/// coarse `Io` variant, so guests can safely distinguish optional inputs from
/// real I/O failures.
fn map_vfs_err(e: astrid_vfs::VfsError) -> ErrorCode {
    use access::{BackendFailure, GuestFailure};
    use astrid_vfs::VfsError;
    let failure = match e {
        VfsError::NotFound(_) => BackendFailure::NotFound,
        VfsError::PermissionDenied(_) => BackendFailure::PermissionDenied,
        VfsError::SandboxViolation(_) => BackendFailure::SandboxViolation,
        VfsError::InvalidHandle => BackendFailure::InvalidHandle,
        VfsError::NotSupported(msg) => BackendFailure::Other(format!("not supported: {msg}")),
        VfsError::Io(io) => match io.kind() {
            std::io::ErrorKind::NotFound => BackendFailure::NotFound,
            std::io::ErrorKind::PermissionDenied => BackendFailure::PermissionDenied,
            _ => BackendFailure::Other(io.to_string()),
        },
    };
    match failure.classify() {
        GuestFailure::NotFound => ErrorCode::NotFound,
        GuestFailure::Access => ErrorCode::Access,
        GuestFailure::BoundaryEscape => ErrorCode::BoundaryEscape,
        GuestFailure::InvalidPath => ErrorCode::InvalidPath,
        GuestFailure::Unknown(message) => ErrorCode::Unknown(message),
    }
}

#[cfg(test)]
mod error_mapping_tests {
    use super::*;

    #[test]
    fn native_not_found_and_permission_denied_remain_typed() {
        let not_found =
            astrid_vfs::VfsError::Io(std::io::Error::from(std::io::ErrorKind::NotFound));
        let denied =
            astrid_vfs::VfsError::Io(std::io::Error::from(std::io::ErrorKind::PermissionDenied));

        assert!(matches!(map_vfs_err(not_found), ErrorCode::NotFound));
        assert!(matches!(map_vfs_err(denied), ErrorCode::Access));
    }

    #[test]
    fn unrelated_native_io_errors_remain_unknown() {
        let error =
            astrid_vfs::VfsError::Io(std::io::Error::from(std::io::ErrorKind::UnexpectedEof));

        assert!(matches!(map_vfs_err(error), ErrorCode::Unknown(_)));
    }
}

/// Run the file-read security gate; returns CapabilityDenied on rejection.
///
/// On rejection the denial is reported to the per-action audit sink as a
/// `FileRead`-`Denied` event before the early return — the deny path never
/// reaches the success-path [`audit_fs`], so this is the single record for a
/// denied read (exactly-once). The audited path is the resolved physical
/// path the gate evaluated.
fn gate_read(
    state: &HostState,
    physical: &std::path::Path,
) -> Result<Option<crate::engine::wasm::PrincipalInvocationGuard>, ErrorCode> {
    gate_read_path(state, &physical.to_string_lossy())
}

fn gate_read_path(
    state: &HostState,
    gate_path: &str,
) -> Result<Option<crate::engine::wasm::PrincipalInvocationGuard>, ErrorCode> {
    let operation = state
        .begin_host_operation()
        .map_err(|()| ErrorCode::CapabilityDenied)?;
    if let Some(gate) = state.security.clone() {
        let capsule_id = state.capsule_id.as_str().to_owned();
        let p = gate_path.to_owned();
        let home = (!gate_path.starts_with(resolve::HOME_SCHEME))
            .then(|| state.effective_home_root_buf())
            .flatten();
        let check = util::bounded_block_on(
            &state.runtime_handle,
            &state.blocking_semaphore,
            async move { gate.check_file_read(&capsule_id, &p, home.as_deref()).await },
        );
        if let Err(reason) = check {
            let path = gate_path;
            record_fs_denied(state, HostAuditEvent::FileRead { path }, &reason);
            return Err(ErrorCode::CapabilityDenied);
        }
    }
    Ok(operation)
}

/// The mutation a write-gated fs op represents. Every mutation and removal
/// funnels through the one `check_file_write` gate, so this selects the typed
/// event recorded on denial — preserving the attempted effect on the audit
/// chain instead of always recording a write.
#[derive(Clone, Copy)]
enum WriteKind {
    /// A create or write (`write-file`, `mkdir`, `mkdir-all`).
    Write,
    /// A removal (`unlink`).
    Delete,
}

/// Run the file-write security gate; returns CapabilityDenied on rejection.
///
/// On rejection the denial is reported to the per-action audit sink before the
/// early return (exactly-once, same rationale as [`gate_read`]). `kind`
/// selects the recorded event: a denied `unlink` is audited as
/// `FileDelete`-`Denied`, a denied `write`/`mkdir` as `FileWrite`-`Denied`.
fn gate_write(
    state: &HostState,
    physical: &std::path::Path,
    kind: WriteKind,
) -> Result<Option<crate::engine::wasm::PrincipalInvocationGuard>, ErrorCode> {
    gate_write_path(state, &physical.to_string_lossy(), kind)
}

fn gate_write_path(
    state: &HostState,
    gate_path: &str,
    kind: WriteKind,
) -> Result<Option<crate::engine::wasm::PrincipalInvocationGuard>, ErrorCode> {
    let operation = state
        .begin_host_operation()
        .map_err(|()| ErrorCode::CapabilityDenied)?;
    if let Some(gate) = state.security.clone() {
        let capsule_id = state.capsule_id.as_str().to_owned();
        let p = gate_path.to_owned();
        let home = (!gate_path.starts_with(resolve::HOME_SCHEME))
            .then(|| state.effective_home_root_buf())
            .flatten();
        let check = util::bounded_block_on(
            &state.runtime_handle,
            &state.blocking_semaphore,
            async move {
                gate.check_file_write(&capsule_id, &p, home.as_deref())
                    .await
            },
        );
        if let Err(reason) = check {
            let path = gate_path;
            let event = match kind {
                WriteKind::Write => HostAuditEvent::FileWrite {
                    path,
                    content_hash: None,
                },
                WriteKind::Delete => HostAuditEvent::FileDelete { path },
            };
            record_fs_denied(state, event, &reason);
            return Err(ErrorCode::CapabilityDenied);
        }
    }
    Ok(operation)
}

type FsAccess = access::Access<astrid_crypto::ContentHash>;

impl FsAccess {
    fn event(self, path: &str) -> HostAuditEvent<'_> {
        match self {
            Self::Probe => HostAuditEvent::FileProbe { path },
            Self::Read => HostAuditEvent::FileRead { path },
            Self::Write(content_hash) => HostAuditEvent::FileWrite { path, content_hash },
            Self::Delete => HostAuditEvent::FileDelete { path },
        }
    }

    fn device_denied(self, state: &HostState, path: &str) -> ErrorCode {
        record_fs_denied(
            state,
            self.event(path),
            "caller device registration is unavailable",
        );
        ErrorCode::CapabilityDenied
    }
}

fn resolve_guest_path(
    state: &HostState,
    path: &str,
    access: FsAccess,
) -> Result<ResolvedPath, ErrorCode> {
    let _device = state
        .begin_device_operation()
        .map_err(|()| access.device_denied(state, path))?;
    resolve::resolve_path(state, path).map_err(map_resolve_err)
}

fn with_vfs_operation<'a, F: Future>(
    state: &HostState,
    access: FsAccess,
    path: &str,
    admitted: &'a ResolvedVfsPath,
    start: impl FnOnce(&'a ResolvedVfsPath) -> F,
) -> Result<F::Output, ErrorCode> {
    util::bounded_block_on(&state.runtime_handle, &state.blocking_semaphore, async {
        let admission = state
            .begin_device_operation()
            .map_err(|()| access.device_denied(state, path));
        let (device, operation) = access::admit_device_operation(admission, admitted, start)?;
        // The synchronous bridge drives the admitted backend future to completion
        // even if the outer task is aborted. Keep the drain receiver through
        // that wait, including joins with native blocking workers.
        let result = operation.await;
        drop(device);
        Ok(result)
    })
}

/// Resolve and read-authorize a VFS path exposed to a sandboxed native child.
pub(super) fn authorize_process_read_path(
    state: &HostState,
    raw_path: &str,
) -> Result<std::path::PathBuf, ErrorCode> {
    let resolved = resolve_guest_path(state, raw_path, FsAccess::Read)?;
    let Some(physical) = resolved.physical else {
        return Err(ErrorCode::CapabilityDenied);
    };
    let _operation = gate_read(state, &physical)?;
    Ok(physical)
}

/// Write-authorize an already-resolved physical process path before adding it
/// to the native sandbox's writable roots.
pub(super) fn authorize_process_write_path(
    state: &HostState,
    physical: &std::path::Path,
) -> Result<(), ErrorCode> {
    let _operation = gate_write(state, physical, WriteKind::Write)?;
    Ok(())
}

/// Convert a VFS metadata record into the WIT `FileStat`. The VFS only
/// exposes size / is_dir / mtime today; created/accessed timestamps and
/// POSIX mode bits land as defaults until the VFS surfaces them.
fn to_file_stat(meta: &astrid_vfs::VfsMetadata) -> FileStat {
    let stat = access::guest_file_stat(meta.is_dir, meta.is_file, meta.size, meta.mtime);
    let kind = match stat.kind {
        access::MetadataKind::Directory => FileType::Directory,
        access::MetadataKind::Regular => FileType::Regular,
        access::MetadataKind::Unknown => FileType::TypeUnknown,
    };
    let datetime = |(seconds, nanoseconds)| Datetime {
        seconds,
        nanoseconds,
    };
    FileStat {
        size: stat.size,
        kind,
        mode: stat.mode,
        modified: stat.modified.map(datetime),
        created: stat.created.map(datetime),
        accessed: stat.accessed.map(datetime),
    }
}

impl fs::Host for HostState {
    fn fs_open(
        &mut self,
        _path: String,
        _mode: OpenMode,
    ) -> Result<Resource<FileHandle>, ErrorCode> {
        // FileHandle resource lifecycle (positional pread/pwrite, fsync,
        // set-len) lands in a follow-up. Capsules calling fs-open today
        // see `unknown("not yet implemented")` and can fall back to
        // read-file / write-file.
        refusal::refuse(refusal::Unsupported::FsOpen)
            .map_err(|reason| ErrorCode::Unknown(reason.to_owned()))
    }

    fn fs_exists(&mut self, path: String) -> Result<bool, ErrorCode> {
        let access = FsAccess::Probe;
        let resolved = resolve_guest_path(self, &path, access)?;
        let vfs_path = admit_vfs(self, &resolved, access)?;
        let exists = with_vfs_operation(
            self,
            access,
            &resolved.gate_path,
            &vfs_path,
            ResolvedVfsPath::exists,
        )??;
        let result: Result<bool, ErrorCode> = Ok(exists);
        audit_fs(
            self,
            "astrid:fs/host.fs-exists",
            &resolved.gate_path,
            &result,
        );
        result
    }

    fn fs_mkdir(&mut self, path: String) -> Result<(), ErrorCode> {
        let access = FsAccess::Write(None);
        let resolved = resolve_guest_path(self, &path, access)?;
        let vfs_path = admit_vfs(self, &resolved, access)?;
        let vfs_path = admit(self, access.event(&resolved.gate_path), vfs_path)?;

        // Strict-create semantics per `astrid:fs@1.0.0` (fs-mkdir
        // distinguished from fs-mkdir-all by failing when an
        // intermediate parent is missing). The underlying VFS
        // `mkdir()` is `create_dir_all`-based for every impl
        // (host/overlay/worktree), so without this guard fs-mkdir
        // would silently create missing parents and fail-open against
        // the contract (Gemini #752 finding). Pre-check the parent
        // exists; the only TOCTOU window is between this check and
        // the mkdir call, which leaves the operation no less strict
        // than POSIX `mkdir(2)` against a concurrent mutator.
        let parent_exists = match vfs_path.mkdir_parent() {
            Some(parent) => Some(with_vfs_operation(
                self,
                access,
                &resolved.gate_path,
                &vfs_path,
                |path| path.mkdir_parent_exists(parent),
            )?),
            None => None,
        };
        let vfs_path =
            match access::admit_mkdir_parent(vfs_path, parent_exists, ErrorCode::NotFound) {
                Ok(path) => path,
                Err(error) => {
                    let result = Err(error);
                    audit_fs(
                        self,
                        "astrid:fs/host.fs-mkdir",
                        &resolved.gate_path,
                        &result,
                    );
                    return result;
                },
            };

        let result = with_vfs_operation(
            self,
            access,
            &resolved.gate_path,
            &vfs_path,
            ResolvedVfsPath::mutate,
        )?
        .map_err(map_vfs_err);
        audit_fs(
            self,
            "astrid:fs/host.fs-mkdir",
            &resolved.gate_path,
            &result,
        );
        result
    }

    fn fs_mkdir_all(&mut self, path: String) -> Result<(), ErrorCode> {
        // Same VFS call as `fs_mkdir` — every VFS impl already routes
        // through the host's `std::fs::create_dir_all`, so the
        // recursive semantics are already there. The WIT contract
        // distinguishes the two only by whether the call is idempotent
        // (`fs-mkdir-all`) or strict (`fs-mkdir`): see
        // `wit/host/fs@1.0.0.wit`. Tightening `fs-mkdir` to non-
        // recursive is a separate behaviour change; this commit only
        // unstubs the idempotent variant the capsule contract
        // promises.
        let access = FsAccess::Write(None);
        let resolved = resolve_guest_path(self, &path, access)?;
        let vfs_path = admit_vfs(self, &resolved, access)?;
        let vfs_path = admit(self, access.event(&resolved.gate_path), vfs_path)?;
        let result = with_vfs_operation(
            self,
            access,
            &resolved.gate_path,
            &vfs_path,
            ResolvedVfsPath::mutate,
        )?
        .map_err(map_vfs_err);
        audit_fs(
            self,
            "astrid:fs/host.fs-mkdir-all",
            &resolved.gate_path,
            &result,
        );
        result
    }

    fn fs_readdir(&mut self, path: String) -> Result<Vec<String>, ErrorCode> {
        let access = FsAccess::Probe;
        let resolved = resolve_guest_path(self, &path, access)?;
        let vfs_path = admit_vfs(self, &resolved, access)?;
        let result = with_vfs_operation(
            self,
            access,
            &resolved.gate_path,
            &vfs_path,
            ResolvedVfsPath::readdir,
        )?;
        audit_fs(
            self,
            "astrid:fs/host.fs-readdir",
            &resolved.gate_path,
            &result,
        );
        result
    }

    fn fs_stat(&mut self, path: String) -> Result<FileStat, ErrorCode> {
        let access = FsAccess::Probe;
        let resolved = resolve_guest_path(self, &path, access)?;
        let vfs_path = admit_vfs(self, &resolved, access)?;
        let result = with_vfs_operation(
            self,
            access,
            &resolved.gate_path,
            &vfs_path,
            ResolvedVfsPath::stat,
        )?;
        audit_fs(self, "astrid:fs/host.fs-stat", &resolved.gate_path, &result);
        result
    }

    fn fs_stat_symlink(&mut self, _path: String) -> Result<FileStat, ErrorCode> {
        refusal::refuse(refusal::Unsupported::FsStatSymlink)
            .map_err(|reason| ErrorCode::Unknown(reason.to_owned()))
    }

    fn fs_unlink(&mut self, path: String) -> Result<(), ErrorCode> {
        let access = FsAccess::Delete;
        let resolved = resolve_guest_path(self, &path, access)?;
        let vfs_path = admit_vfs(self, &resolved, access)?;
        let vfs_path = admit(self, access.event(&resolved.gate_path), vfs_path)?;
        let result = with_vfs_operation(
            self,
            access,
            &resolved.gate_path,
            &vfs_path,
            ResolvedVfsPath::mutate,
        )?
        .map_err(map_vfs_err);
        audit_fs(
            self,
            "astrid:fs/host.fs-unlink",
            &resolved.gate_path,
            &result,
        );
        result
    }

    fn read_file(&mut self, path: String) -> Result<Vec<u8>, ErrorCode> {
        let access = FsAccess::Read;
        let resolved = resolve_guest_path(self, &path, access)?;
        let vfs_path = admit_vfs(self, &resolved, access)?;
        let vfs_path = admit(self, access.event(&resolved.gate_path), vfs_path)?;
        let result = with_vfs_operation(self, access, &resolved.gate_path, &vfs_path, |path| {
            path.read_file(util::MAX_GUEST_PAYLOAD_LEN)
        })?
        .map_err(map_vfs_err);
        // Recheck the returned bytes because the file may grow after stat.
        let result = access::disclose_guest_read(result, util::MAX_GUEST_PAYLOAD_LEN, || {
            ErrorCode::TooLarge
        });
        audit_fs(
            self,
            "astrid:fs/host.read-file",
            &resolved.gate_path,
            &result,
        );
        result
    }

    fn write_file(&mut self, path: String, content: Vec<u8>) -> Result<(), ErrorCode> {
        if content.len() as u64 > util::MAX_GUEST_PAYLOAD_LEN {
            return Err(ErrorCode::TooLarge);
        }
        let access = FsAccess::Write(None);
        let resolved = resolve_guest_path(self, &path, access)?;
        let vfs_path = admit_vfs(self, &resolved, access)?;
        let payload = access::bind_write_payload(&content, astrid_crypto::ContentHash::hash);
        let content_hash = Some(payload.digest);
        let access = FsAccess::Write(content_hash);
        let (vfs_path, payload) =
            admit(self, access.event(&resolved.gate_path), (vfs_path, payload))?;
        let result = with_vfs_operation(self, access, &resolved.gate_path, &vfs_path, |path| {
            access::dispatch_write_payload(path, payload, ResolvedVfsPath::write_file)
        })?
        .map_err(map_vfs_err);
        audit_fs_content(
            self,
            "astrid:fs/host.write-file",
            &resolved.gate_path,
            content_hash,
            &result,
        );
        result
    }

    fn fs_append(&mut self, _path: String, _content: Vec<u8>) -> Result<(), ErrorCode> {
        refusal::refuse(refusal::Unsupported::FsAppend)
            .map_err(|reason| ErrorCode::Unknown(reason.to_owned()))
    }

    fn fs_copy(&mut self, _src: String, _dst: String) -> Result<(), ErrorCode> {
        refusal::refuse(refusal::Unsupported::FsCopy)
            .map_err(|reason| ErrorCode::Unknown(reason.to_owned()))
    }

    fn fs_rename(&mut self, _src: String, _dst: String) -> Result<(), ErrorCode> {
        refusal::refuse(refusal::Unsupported::FsRename)
            .map_err(|reason| ErrorCode::Unknown(reason.to_owned()))
    }

    fn fs_remove_dir_all(&mut self, _path: String) -> Result<u64, ErrorCode> {
        refusal::refuse(refusal::Unsupported::FsRemoveDirAll)
            .map_err(|reason| ErrorCode::Unknown(reason.to_owned()))
    }

    fn fs_canonicalize(&mut self, _path: String) -> Result<String, ErrorCode> {
        refusal::refuse(refusal::Unsupported::FsCanonicalize)
            .map_err(|reason| ErrorCode::Unknown(reason.to_owned()))
    }

    fn fs_read_link(&mut self, _path: String) -> Result<String, ErrorCode> {
        refusal::refuse(refusal::Unsupported::FsReadLink)
            .map_err(|reason| ErrorCode::Unknown(reason.to_owned()))
    }

    fn fs_hard_link(&mut self, _src: String, _link_path: String) -> Result<(), ErrorCode> {
        refusal::refuse(refusal::Unsupported::FsHardLink)
            .map_err(|reason| ErrorCode::Unknown(reason.to_owned()))
    }
}
