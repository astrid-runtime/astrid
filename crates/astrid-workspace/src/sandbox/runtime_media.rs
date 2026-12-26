//! Runtime-media checks shared by capsule native processes and native MCP.

#[cfg(target_os = "linux")]
use std::fs::File;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use astrid_core::dirs::AstridHome;

#[cfg(target_os = "linux")]
use super::bwrap_flags::{LaunchOption, insert_before_end, launch_option_args};

use super::{ProcessSandboxConfig, SandboxCommand, SandboxPrefix, resolve_sandbox_path};

pub(super) fn sensitive_astrid_paths() -> io::Result<Vec<PathBuf>> {
    let home = AstridHome::resolve()?;
    require_private_volume_links(&home)?;
    let paths = SandboxCommand::sensitive_astrid_paths_in(&home);
    #[cfg(target_os = "linux")]
    let paths = {
        let mut paths = paths;
        let lock = home.lifecycle_lock_path()?;
        if let Some(control) = lock.parent().filter(|path| path.is_dir()) {
            paths.push(control.to_owned());
        }
        paths
    };
    Ok(paths)
}

impl SandboxPrefix {
    /// Build a packaged Bubblewrap command with a private PID report stream.
    ///
    /// The caller appends the trusted payload gate and its arguments to the
    /// returned command before spawn. The child report never uses MCP stdout.
    ///
    /// # Errors
    /// Refuses a non-Bubblewrap prefix, a missing option terminator, or a
    /// control stream that cannot be configured.
    #[cfg(target_os = "linux")]
    pub fn into_reported_command(
        mut self,
    ) -> io::Result<(std::process::Command, super::LinuxSandboxLaunchReport)> {
        use std::os::fd::{AsRawFd as _, OwnedFd};

        let terminator = std::ffi::OsStr::new("--");
        if super::bwrap::packaged_bwrap_path().map(std::ffi::OsStr::new)
            != Some(self.program.as_os_str())
            || self.args.last().map(std::ffi::OsString::as_os_str) != Some(terminator)
            || self.args.iter().any(|value| value == "--info-fd")
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid Bubblewrap report command",
            ));
        }
        let (read, write) = std::os::unix::net::UnixStream::pair()?;
        let write: OwnedFd = write.into();
        let file = std::fs::File::from(write);
        let options = launch_option_args(
            LaunchOption::Report {
                fd: file.as_raw_fd().to_string().into(),
            },
            std::ffi::OsString::from,
        );
        if !insert_before_end(&mut self.args, options, |value| value == terminator) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "missing Bubblewrap option terminator",
            ));
        }
        self.bind_sources.push(std::sync::Arc::new(file));
        Ok((
            self.into_command(),
            super::LinuxSandboxLaunchReport::new(read),
        ))
    }

    /// Copy the sealed image to a private, read-only mount at its admitted name.
    /// # Errors
    /// Refuses an invalid Bubblewrap option sequence or unreadable sealed image.
    #[cfg(target_os = "linux")]
    pub fn mount_sealed_package_image(
        &mut self,
        package: &astrid_core::native_executable::PackageExecutable,
    ) -> io::Result<()> {
        use std::os::fd::AsRawFd as _;

        if let Some(image) = package.sealed_reader()? {
            let mode = format!("{:03o}", image.metadata()?.mode() & 0o555);
            let options = launch_option_args(
                LaunchOption::ReadOnlyData {
                    mode: mode.into(),
                    fd: image.as_raw_fd().to_string().into(),
                    target: package.path().as_os_str().into(),
                },
                std::ffi::OsString::from,
            );
            self.append_launch_source(options, std::sync::Arc::new(image))?;
        }
        Ok(())
    }

    /// Attach the already opened running daemon executable as the gate inside
    /// the sandbox. The gate mount is read-only and follows writable mounts.
    ///
    /// # Errors
    /// Refuses an invalid Bubblewrap launch prefix or inaccessible report socket.
    #[cfg(target_os = "linux")]
    pub fn into_gated_reported_command(
        mut self,
        gate: std::sync::Arc<File>,
        target: &Path,
    ) -> io::Result<(std::process::Command, super::LinuxSandboxLaunchReport)> {
        self.append_readonly_launch_file(gate, target)?;
        self.into_reported_command()
    }

    #[cfg(target_os = "linux")]
    fn append_readonly_launch_file(
        &mut self,
        source: std::sync::Arc<File>,
        target: &Path,
    ) -> io::Result<()> {
        use std::os::fd::AsRawFd as _;

        let options = launch_option_args(
            LaunchOption::ReadOnlyFile {
                fd: source.as_raw_fd().to_string().into(),
                target: target.as_os_str().into(),
            },
            std::ffi::OsString::from,
        );
        self.append_launch_source(options, source)
    }

    #[cfg(target_os = "linux")]
    fn append_launch_source(
        &mut self,
        options: Vec<std::ffi::OsString>,
        source: std::sync::Arc<File>,
    ) -> io::Result<()> {
        if !insert_before_end(&mut self.args, options, |value| value == "--") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "missing Bubblewrap option terminator",
            ));
        }
        self.bind_sources.push(source);
        Ok(())
    }

    /// Build a standard command while retaining verified Linux bind sources
    /// until Bubblewrap consumes them. Callers can convert it to Tokio.
    #[must_use]
    pub fn into_command(self) -> std::process::Command {
        let mut command = std::process::Command::new(&self.program);
        command.args(&self.args);
        #[cfg(target_os = "linux")]
        super::bwrap::inherit_bind_sources(&mut command, self.bind_sources);
        command
    }
}

impl ProcessSandboxConfig {
    /// Hide Astrid's runtime home and reject grants that reopen its state.
    #[must_use]
    pub fn with_protected_runtime_home(mut self, path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        self.hidden_paths.push(path.clone());
        self.protected_runtime_home = Some(path);
        self
    }

    /// Hide the lifecycle journal from sandbox payloads and reject mounts
    /// that could expose the same control directory.
    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn with_protected_lifecycle_control(mut self, path: PathBuf) -> Self {
        self.hidden_paths.push(path.clone());
        self.protected_lifecycle_control = Some(path);
        self
    }

    #[cfg(target_os = "linux")]
    pub(super) fn validate_lifecycle_grant(&self, grant: &Path) -> io::Result<()> {
        let Some(control) = &self.protected_lifecycle_control else {
            return Ok(());
        };
        let physical_grant = resolve_sandbox_path(grant)?;
        let physical_control = resolve_sandbox_path(control)?;
        if super::paths_overlap(grant, control)
            || super::paths_overlap(&physical_grant, &physical_control)
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "native process grant overlaps lifecycle containment evidence",
            ));
        }
        Ok(())
    }

    pub(super) fn validate_protected_runtime_grants(&self) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        for grant in std::iter::once(self.writable_root.as_path())
            .chain(self.extra_write_paths.iter().map(PathBuf::as_path))
            .chain(
                self.ro_injections
                    .iter()
                    .flat_map(|item| [item.source.as_path(), item.target.as_path()]),
            )
        {
            self.validate_lifecycle_grant(grant)?;
        }

        let Some(root) = &self.protected_runtime_home else {
            return Ok(());
        };
        let home = AstridHome::from_path(root);
        require_private_volume_links(&home)?;
        validate_mcp_grants(
            &home,
            std::iter::once(self.writable_root.as_path())
                .chain(self.extra_read_paths.iter().map(PathBuf::as_path))
                .chain(self.extra_write_paths.iter().map(PathBuf::as_path))
                .chain(
                    self.ro_injections
                        .iter()
                        .map(|injection| injection.target.as_path()),
                ),
        )
    }
}

/// A second name for a backing volume defeats pathname-only sandbox masks.
/// Refuse native spawn until the extra link is removed.
pub(super) fn require_private_volume_links(home: &AstridHome) -> io::Result<()> {
    for path in [
        home.storage_volume_path(),
        home.retired_root_storage_volume_path(),
    ] {
        let metadata = match path.symlink_metadata() {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        if !metadata.file_type().is_file() || metadata.nlink() != 1 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "runtime backing volume {} must be a regular file with one link before native process spawn",
                    path.display()
                ),
            ));
        }
    }
    Ok(())
}

/// Only a scoped capsule subtree may be granted through the otherwise hidden
/// runtime home. Check both the name and its resolved target for aliases.
pub(super) fn validate_mcp_grants<'a>(
    home: &AstridHome,
    grants: impl IntoIterator<Item = &'a Path>,
) -> io::Result<()> {
    let root = home.root();
    let resolved_root = resolve_sandbox_path(root)?;
    let capsule_root = root.join("capsules");
    let resolved_capsule_root = resolved_root.join("capsules");
    for path in grants {
        let resolved = resolve_sandbox_path(path)?;
        if disallowed(path, root, &capsule_root)
            || disallowed(&resolved, &resolved_root, &resolved_capsule_root)
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "native process grant {} overlaps protected runtime state",
                    path.display()
                ),
            ));
        }
    }
    Ok(())
}

fn disallowed(path: &Path, root: &Path, capsule_root: &PathBuf) -> bool {
    (path.starts_with(root) || root.starts_with(path)) && !path.starts_with(capsule_root)
}
