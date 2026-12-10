//! Path resolution for the `astrid:fs@1.0.0` host: turn a raw guest
//! path (with possible `cwd://`, `home://`, `/tmp/`, or implicit
//! workspace scheme) into a gate spelling, optional physical path, relative
//! VFS path, and target.  Workspace/tmp retain physical canonicalization;
//! storage-backed `home://` is a logical namespace and never touches host
//! paths.

use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use crate::engine::wasm::host_state::HostState;
use crate::engine::wasm::mount_selection::{LogicalRoot, VfsTarget};

/// URI scheme prefix for the principal's home directory.
pub(super) const HOME_SCHEME: &str = "home://";

/// URI scheme prefix for the daemon's current working directory.
pub(super) const CWD_SCHEME: &str = "cwd://";
/// Logical scheme used for the path-free canonical Astrid workspace.
#[cfg(test)]
const WORKSPACE_SCHEME: &str = "workspace://";

/// Path prefix that maps to the principal's tmp directory.
pub(super) const TMP_PREFIX: &str = "/tmp/";

/// Strip leading absolute slashes or prefixes (e.g. `C:\`) so the path
/// can be joined to a confined root.
fn make_relative(requested: &str) -> &Path {
    let path = Path::new(requested);
    let mut components = path.components();
    while let Some(c) = components.clone().next() {
        if matches!(c, Component::RootDir | Component::Prefix(_)) {
            components.next();
        } else {
            break;
        }
    }
    components.as_path()
}

/// Result of resolving a path to a physical absolute location on disk.
pub(super) struct ResolvedPhysical {
    pub(super) physical: PathBuf,
    pub(super) relative: PathBuf,
}

impl super::physical::PhysicalPath<&std::ffi::OsStr> for PathBuf {
    fn append(&mut self, name: &std::ffi::OsStr) {
        self.push(name);
    }

    fn relative(&self, root: &Self) -> Option<Self> {
        self.strip_prefix(root).ok().map(Path::to_path_buf)
    }
}

impl ResolvedPhysical {
    fn into_target(self, target: VfsTarget) -> ResolvedPath {
        ResolvedPath {
            gate_path: self.physical.to_string_lossy().into_owned(),
            physical: Some(self.physical),
            relative: self.relative,
            target,
        }
    }
}

/// Compute the true physical absolute path for the security gate by
/// canonicalizing the existing prefix and appending only absent children.
pub(super) fn resolve_physical_absolute(
    root: &Path,
    requested: &str,
) -> Result<ResolvedPhysical, String> {
    let canonical_root = root
        .canonicalize()
        .map_err(|error| format!("cannot resolve filesystem root {}: {error}", root.display()))?;
    let joined = canonical_root.join(make_relative(requested));
    let mut existing = joined.as_path();
    let mut missing = Vec::new();
    let ancestor = loop {
        match std::fs::symlink_metadata(existing) {
            Ok(_) => {
                break existing.canonicalize().map_err(|error| {
                    format!(
                        "cannot resolve existing path {}: {error}",
                        existing.display()
                    )
                })?;
            },
            Err(error)
                if error.kind() == std::io::ErrorKind::NotFound && existing != canonical_root =>
            {
                let name = existing.file_name().ok_or_else(|| {
                    format!("cannot resolve missing path component in {requested}")
                })?;
                missing.push(name);
                existing = existing
                    .parent()
                    .ok_or_else(|| format!("path escapes root boundary: {requested}"))?;
            },
            Err(error) => return Err(format!("cannot inspect {}: {error}", existing.display())),
        }
    };
    super::physical::confine(&canonical_root, ancestor, missing)
        .map(|(physical, relative)| ResolvedPhysical { physical, relative })
        .map_err(|physical| {
            format!(
                "path escapes root boundary: {requested} resolves to {}",
                physical.display()
            )
        })
}

/// Phase-1 resolution: physical path for the security gate + VFS-relative
/// path + which VFS bundle to use.
pub(super) struct ResolvedPath {
    /// Stable spelling passed to the manifest gate and audit sink.
    pub(super) gate_path: String,
    /// Host path for workspace/tmp and legacy physical home mounts. `None`
    /// for AstridFilesystem-backed home namespaces.
    pub(super) physical: Option<PathBuf>,
    pub(super) relative: PathBuf,
    pub(super) target: VfsTarget,
}

/// Phase-2 resolution: the VFS instance and capability handle to use
/// for the actual filesystem operation.
pub(super) struct ResolvedVfsPath {
    access: super::FsAccess,
    _operation: Option<crate::engine::wasm::PrincipalInvocationGuard>,
    relative: PathBuf,
    vfs: Arc<dyn astrid_vfs::Vfs>,
    handle: astrid_capabilities::DirHandle,
}

impl ResolvedVfsPath {
    pub(super) async fn exists(&self) -> Result<bool, super::ErrorCode> {
        let path = self.relative.to_string_lossy();
        let operation = self
            .access
            .probe(&self.handle, path.as_ref(), |dir, path| {
                self.vfs.exists(dir, path)
            })
            .ok_or(super::ErrorCode::CapabilityDenied)?;
        Ok(super::access::disclose_existence(operation.await))
    }

    pub(super) async fn readdir(&self) -> Result<Vec<String>, super::ErrorCode> {
        let path = self.relative.to_string_lossy();
        let operation = self
            .access
            .probe(&self.handle, path.as_ref(), |dir, path| {
                self.vfs.readdir(dir, path)
            })
            .ok_or(super::ErrorCode::CapabilityDenied)?;
        super::access::project_probe(operation.await, |entries| {
            super::access::directory_names(entries, |entry| entry.name)
        })
        .map_err(super::map_vfs_err)
    }

    pub(super) async fn stat(&self) -> Result<super::FileStat, super::ErrorCode> {
        let path = self.relative.to_string_lossy();
        let operation = self
            .access
            .probe(&self.handle, path.as_ref(), |dir, path| {
                self.vfs.stat(dir, path)
            })
            .ok_or(super::ErrorCode::CapabilityDenied)?;
        super::access::project_probe(operation.await, |metadata| super::to_file_stat(&metadata))
            .map_err(super::map_vfs_err)
    }

    pub(super) fn mkdir_parent(&self) -> Option<&Path> {
        self.relative
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
    }

    /// The strict mkdir preflight probes the parent on the same admitted mount.
    pub(super) async fn mkdir_parent_exists(&self, parent: &Path) -> bool {
        super::access::disclose_existence(
            self.vfs
                .exists(&self.handle, parent.to_string_lossy().as_ref())
                .await,
        )
    }

    /// Borrow the admitted path for the full sequence, including handle close.
    pub(super) async fn read_file(&self, max_size: u64) -> astrid_vfs::VfsResult<Option<Vec<u8>>> {
        let relative = self.relative.to_string_lossy();
        let metadata = self.vfs.stat(&self.handle, relative.as_ref()).await?;
        if !super::access::fits_guest_read(metadata.size, max_size) {
            return Ok(None);
        }

        let handle = self.open().await?;
        let data = self.vfs.read(&handle).await;
        let _ = self.vfs.close(&handle).await;
        data.map(Some)
    }

    pub(super) async fn write_file(&self, content: &[u8]) -> astrid_vfs::VfsResult<()> {
        let handle = self.open().await?;
        let write_result = self.vfs.write(&handle, content).await;
        let close_result = self.vfs.close(&handle).await;
        super::access::write_completion(write_result, close_result)
    }

    pub(super) async fn mutate(&self) -> astrid_vfs::VfsResult<()> {
        use super::access::PathMutation;

        let path = self.relative.to_string_lossy();
        self.access
            .mutate(
                &self.handle,
                path.as_ref(),
                |dir, path, mutation| async move {
                    match mutation {
                        PathMutation::Mkdir => self.vfs.mkdir(dir, path).await,
                        PathMutation::Unlink => self.vfs.unlink(dir, path).await,
                    }
                },
            )
            .ok_or_else(|| {
                astrid_vfs::VfsError::PermissionDenied(
                    "path mutation requires write or delete admission".into(),
                )
            })?
            .await
    }

    async fn open(&self) -> astrid_vfs::VfsResult<astrid_capabilities::FileHandle> {
        let path = self.relative.to_string_lossy();
        self.access
            .open(&self.handle, path.as_ref(), |dir, path, write, truncate| {
                self.vfs.open(dir, path, write, truncate)
            })
            .ok_or_else(|| {
                astrid_vfs::VfsError::PermissionDenied(
                    "file open requires read or write admission".into(),
                )
            })?
            .await
    }
}

/// Phase 1: resolve a raw guest path to a physical path and determine
/// whether it targets the workspace / home / tmp VFS. Uses the effective
/// mounts (per-invocation > load-time) so cross-principal calls land in
/// the right tree.
pub(super) fn resolve_path(state: &HostState, raw_path: &str) -> Result<ResolvedPath, String> {
    if let Some(stripped) = raw_path.strip_prefix(CWD_SCHEME) {
        if state.effective_workspace().is_some_and(|mount| {
            matches!(
                &mount.location,
                crate::engine::wasm::host_state::PrincipalMountLocation::AstridFilesystem
            )
        }) {
            return resolve_logical_workspace(stripped);
        }
        let resolved = resolve_physical_absolute(&state.workspace_root, stripped)?;
        Ok(resolved.into_target(VfsTarget::Workspace))
    } else if let Some(stripped) = raw_path.strip_prefix(HOME_SCHEME) {
        let home = state
            .effective_home()
            .ok_or_else(|| "home:// scheme is not available for this principal".to_string())?;
        if matches!(
            &home.location,
            crate::engine::wasm::host_state::PrincipalMountLocation::AstridFilesystem
        ) {
            let path = astrid_storage::FilesystemPath::new(stripped.to_owned())
                .map_err(|error| error.to_string())?;
            return Ok(logical_path(LogicalRoot::Home, &path));
        }
        let crate::engine::wasm::host_state::PrincipalMountLocation::Native(root) = &home.location
        else {
            return Err("home:// storage mount did not resolve logically".to_owned());
        };
        let resolved = resolve_physical_absolute(root, stripped)?;
        Ok(resolved.into_target(VfsTarget::Home))
    } else if raw_path.starts_with(TMP_PREFIX) || raw_path == "/tmp" {
        let tmp_mount = state
            .effective_tmp()
            .ok_or_else(|| "/tmp is not available for this principal".to_string())?;
        let stripped = raw_path
            .strip_prefix(TMP_PREFIX)
            .or_else(|| raw_path.strip_prefix("/tmp"))
            .unwrap_or("");
        let crate::engine::wasm::host_state::PrincipalMountLocation::Native(root) =
            &tmp_mount.location
        else {
            return Err("/tmp mount is not a native scratch directory".to_owned());
        };
        let resolved = resolve_physical_absolute(root, stripped)?;
        Ok(resolved.into_target(VfsTarget::Tmp))
    } else {
        if state.effective_workspace().is_some_and(|mount| {
            matches!(
                &mount.location,
                crate::engine::wasm::host_state::PrincipalMountLocation::AstridFilesystem
            )
        }) {
            return resolve_logical_workspace(raw_path);
        }
        let resolved = resolve_physical_absolute(&state.workspace_root, raw_path)?;
        Ok(resolved.into_target(VfsTarget::Workspace))
    }
}

fn resolve_logical_workspace(raw_path: &str) -> Result<ResolvedPath, String> {
    // Guest paths use ordinary current-directory spelling; storage names
    // remain canonical. Do not collapse parent traversal or empty components.
    let relative = raw_path
        .trim_start_matches('/')
        .split('/')
        .filter(|component| *component != ".")
        .collect::<Vec<_>>()
        .join("/");
    let path = astrid_storage::FilesystemPath::new(relative).map_err(|error| error.to_string())?;
    Ok(logical_path(LogicalRoot::Workspace, &path))
}

fn logical_path(root: LogicalRoot, path: &astrid_storage::FilesystemPath) -> ResolvedPath {
    let (gate_path, relative, target) = root.bind_path(path.as_str());
    ResolvedPath {
        gate_path,
        physical: None,
        relative: PathBuf::from(relative),
        target,
    }
}

/// Phase 2: pick the VFS instance + capability handle for `resolved`.
pub(super) fn admit_vfs(
    state: &HostState,
    resolved: &ResolvedPath,
    access: super::FsAccess,
) -> Result<ResolvedVfsPath, super::ErrorCode> {
    let mounts = (
        state.effective_workspace(),
        state.effective_home(),
        state.effective_tmp(),
    );
    let ((guard, access), mount, relative) = resolved.target.admitted(
        resolved.gate_path.as_str(),
        &resolved.relative,
        mounts,
        super::ErrorCode::CapabilityDenied,
        |path| {
            access.authorize(path, |policy, path| match policy {
                super::access::Policy::Read => super::gate_read_path(state, path),
                super::access::Policy::Write => {
                    super::gate_write_path(state, path, super::WriteKind::Write)
                },
                super::access::Policy::Delete => {
                    super::gate_write_path(state, path, super::WriteKind::Delete)
                },
            })
        },
    )?;
    Ok(ResolvedVfsPath {
        access,
        _operation: guard,
        relative: relative.clone(),
        vfs: mount.vfs.clone(),
        handle: mount.handle.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn path_mutations_use_the_admitted_workspace() {
        use crate::engine::wasm::{
            bindings::astrid::fs::host::{ErrorCode, Host},
            host_state::{PrincipalMount, PrincipalMountLocation},
            test_fixtures::minimal_host_state,
        };

        let first = tempfile::tempdir().unwrap();
        let second = tempfile::tempdir().unwrap();
        let mount = |root: &Path| {
            let handle = astrid_capabilities::DirHandle::new();
            PrincipalMount {
                location: PrincipalMountLocation::Native(root.to_owned()),
                vfs: Arc::new(
                    astrid_vfs::HostVfs::with_registered_dir(handle.clone(), root).unwrap(),
                ),
                handle,
            }
        };
        for root in [first.path(), second.path()] {
            std::fs::write(root.join("remove"), b"marker").unwrap();
        }
        let mut state = minimal_host_state(tokio::runtime::Handle::current());
        state.workspace_root = second.path().to_owned();
        state.workspace = Some(mount(first.path()));
        state.invocation_workspace = Some(mount(second.path()));

        assert!(matches!(
            state.fs_mkdir("nested/child".into()),
            Err(ErrorCode::NotFound)
        ));
        assert!(!second.path().join("nested").exists());
        state.fs_mkdir_all("nested/child".into()).unwrap();
        state.fs_mkdir("nested/strict".into()).unwrap();
        state.fs_unlink("remove".into()).unwrap();

        assert!(second.path().join("nested/child").is_dir());
        assert!(second.path().join("nested/strict").is_dir());
        assert!(!second.path().join("remove").exists());
        assert!(!first.path().join("nested").exists());
        assert_eq!(
            std::fs::read(first.path().join("remove")).unwrap(),
            b"marker"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn file_reads_use_the_selected_mount_and_its_registered_handle() {
        use crate::engine::wasm::bindings::astrid::fs::host::{ErrorCode, FileType, Host};
        use crate::engine::wasm::host_state::{PrincipalMount, PrincipalMountLocation};
        use crate::engine::wasm::test_fixtures::minimal_host_state;

        use std::time::{Duration, UNIX_EPOCH};

        let directory = tempfile::tempdir().unwrap();
        let mount = |name: &str, seconds: u64| {
            let root = directory.path().join(name);
            std::fs::create_dir(&root).unwrap();
            std::fs::write(root.join("marker"), name).unwrap();
            let file = std::fs::File::create(root.join(name)).unwrap();
            file.set_len(seconds % 17 + 1).unwrap();
            file.set_modified(UNIX_EPOCH + Duration::from_secs(seconds))
                .unwrap();
            let handle = astrid_capabilities::DirHandle::new();
            PrincipalMount {
                vfs: Arc::new(
                    astrid_vfs::HostVfs::with_registered_dir(handle.clone(), &root).unwrap(),
                ),
                location: PrincipalMountLocation::Native(root),
                handle,
            }
        };
        let mut state = minimal_host_state(tokio::runtime::Handle::current());
        state.workspace = Some(mount("workspace", 1_700_000_001));
        state.home = Some(mount("home", 1_700_000_002));
        state.tmp = Some(mount("tmp", 1_700_000_003));
        state.invocation_workspace = Some(mount("caller-workspace", 1_700_000_004));
        state.invocation_home = Some(mount("caller-home", 1_700_000_005));
        state.invocation_tmp = Some(mount("caller-tmp", 1_700_000_006));
        for prefix in ["caller-", ""] {
            state.workspace_root = directory.path().join(format!("{prefix}workspace"));
            for (path, target, base_seconds) in [
                ("cwd://marker", "workspace", 1_700_000_001u64),
                ("marker", "workspace", 1_700_000_001),
                ("home://marker", "home", 1_700_000_002),
                ("/tmp/marker", "tmp", 1_700_000_003),
            ] {
                let seconds = base_seconds + if prefix.is_empty() { 0 } else { 3 };
                assert_eq!(
                    state.read_file(path.to_owned()).unwrap(),
                    format!("{prefix}{target}").as_bytes()
                );
                let exact = path.replace("marker", &format!("{prefix}{target}"));
                let other = path.replace("marker", &format!("{prefix}other"));
                let stat = state.fs_stat(exact.clone()).unwrap();
                assert_eq!(stat.size, seconds % 17 + 1);
                assert!(matches!(stat.kind, FileType::Regular));
                assert_eq!(stat.mode, 0);
                let modified = stat.modified.unwrap();
                assert_eq!(modified.seconds, i64::try_from(seconds).unwrap());
                assert_eq!(modified.nanoseconds, 0);
                assert!(stat.created.is_none());
                assert!(stat.accessed.is_none());
                assert!(state.fs_exists(exact).unwrap());
                let root = path.trim_end_matches("marker");
                assert!(
                    state
                        .fs_readdir(root.to_owned())
                        .unwrap()
                        .contains(&format!("{prefix}{target}"))
                );
                assert!(!state.fs_exists(other.clone()).unwrap());
                assert!(matches!(state.fs_stat(other), Err(ErrorCode::NotFound)));
                assert!(matches!(
                    state.fs_stat(root.to_owned()).unwrap().kind,
                    FileType::Directory
                ));
            }
            state.invocation_workspace = None;
            state.invocation_home = None;
            state.invocation_tmp = None;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn manifest_file_access_controls_native_creation_and_replacement() {
        use crate::engine::wasm::{
            bindings::astrid::fs::host::{ErrorCode, Host},
            host_state::{PrincipalMount, PrincipalMountLocation},
            test_fixtures::minimal_host_state,
        };
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().canonicalize().unwrap();
        std::fs::write(dir.join("input"), b"preserved").unwrap();
        let mut manifest: crate::manifest::CapsuleManifest =
            toml::from_str("[package]\nname = 'file-access'\nversion = '0.1.0'").unwrap();
        manifest.capabilities.fs_read = vec!["cwd://input".into()];
        manifest.capabilities.fs_write = vec!["cwd://output".into()];
        let mut state = minimal_host_state(tokio::runtime::Handle::current());
        let handle = astrid_capabilities::DirHandle::new();
        state.workspace_root = dir.clone();
        state.workspace = Some(PrincipalMount {
            location: PrincipalMountLocation::Native(dir.clone()),
            vfs: Arc::new(astrid_vfs::HostVfs::with_registered_dir(handle.clone(), &dir).unwrap()),
            handle,
        });
        state.security = Some(Arc::new(crate::security::ManifestSecurityGate::new(
            manifest,
            dir.clone(),
            None,
        )));
        assert_eq!(state.read_file("input".into()).unwrap(), b"preserved");
        assert!(matches!(
            state.write_file("input".into(), b"blocked".to_vec()),
            Err(ErrorCode::CapabilityDenied)
        ));
        assert_eq!(std::fs::read(dir.join("input")).unwrap(), b"preserved");
        assert!(matches!(
            state.write_file("other".into(), vec![1]),
            Err(ErrorCode::CapabilityDenied)
        ));
        assert!(!dir.join("other").exists());
        state
            .write_file("output".into(), b"created".to_vec())
            .unwrap();
        state.write_file("output".into(), b"new".to_vec()).unwrap();
        assert_eq!(std::fs::read(dir.join("output")).unwrap(), b"new");
        assert!(matches!(
            state.read_file("output".into()),
            Err(ErrorCode::CapabilityDenied)
        ));
    }

    #[test]
    fn physical_paths_require_a_resolved_root_and_allow_new_children() {
        let root = tempfile::tempdir().unwrap();
        let absent = root.path().join("absent");
        assert!(resolve_physical_absolute(&absent, "child").is_err());
        for spelling in ["absent/child", "absent/./child", "./absent/child"] {
            let result = resolve_physical_absolute(root.path(), spelling).unwrap();
            assert_eq!(result.relative, Path::new("absent/child"));
            assert_eq!(
                result.physical,
                root.path().canonicalize().unwrap().join("absent/child")
            );
        }
        assert!(resolve_physical_absolute(root.path(), "absent/../child").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn existing_links_must_resolve_within_the_mounted_root() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("child")).unwrap();
        std::os::unix::fs::symlink("child", root.path().join("inside")).unwrap();
        std::os::unix::fs::symlink(outside.path(), root.path().join("outside")).unwrap();
        let resolved = resolve_physical_absolute(root.path(), "inside/new").unwrap();
        assert_eq!(resolved.relative, Path::new("child/new"));
        assert_eq!(
            resolved.physical,
            root.path().canonicalize().unwrap().join("child/new")
        );
        assert!(resolve_physical_absolute(root.path(), "outside/new").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn existing_unresolvable_link_is_not_an_absent_child() {
        let root = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink("absent", root.path().join("link")).unwrap();
        assert!(resolve_physical_absolute(root.path(), "link").is_err());
        assert!(resolve_physical_absolute(root.path(), "link/child").is_err());
    }

    #[test]
    fn logical_workspace_accepts_current_directory_spellings() {
        for raw in ["", "/", ".", "./", "/.", "././"] {
            let resolved = resolve_logical_workspace(raw).expect("workspace root resolves");
            assert_eq!(resolved.gate_path, WORKSPACE_SCHEME, "{raw:?}");
            assert_eq!(resolved.relative, PathBuf::new(), "{raw:?}");
            assert!(resolved.physical.is_none());
            assert!(matches!(resolved.target, VfsTarget::Workspace));
        }
        for raw in ["file", "./file", "././file", "/./file"] {
            let resolved = resolve_logical_workspace(raw).expect("workspace file resolves");
            assert_eq!(resolved.gate_path, "workspace://file", "{raw:?}");
            assert_eq!(resolved.relative, PathBuf::from("file"), "{raw:?}");
        }
        let nested = resolve_logical_workspace("dir/./file").expect("nested current directory");
        assert_eq!(nested.gate_path, "workspace://dir/file");
        assert_eq!(nested.relative, PathBuf::from("dir/file"));
    }

    #[test]
    fn logical_workspace_rejects_noncanonical_or_parent_paths() {
        for raw in [
            "..",
            "../file",
            "./../file",
            "dir/../file",
            "dir//file",
            "file\0",
        ] {
            assert!(resolve_logical_workspace(raw).is_err(), "{raw:?}");
        }
    }
}
