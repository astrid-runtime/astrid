//! Hold an executable opened beneath the original Linux capsule directory.

use std::fs::File;
use std::io;
use std::os::fd::AsRawFd as _;
use std::path::{Path, PathBuf};

use nix::fcntl::{OFlag, OpenHow, ResolveFlag, open, openat2};
use nix::sys::stat::Mode;

use super::{ExecutableIdentity, regular_identity};

/// The open package directory and its observed filesystem name.
pub struct PackageDirectory {
    directory: File,
    path: PathBuf,
}

impl PackageDirectory {
    /// Open the directory that will constrain package executable lookup.
    ///
    /// # Errors
    /// Returns an error if the path cannot be opened, or procfs cannot name it.
    pub fn open(path: &Path) -> io::Result<Self> {
        let directory = File::from(open(
            path,
            OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
            Mode::empty(),
        )?);
        let path = std::fs::read_link(format!("/proc/self/fd/{}", directory.as_raw_fd()))?;
        if !path.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "native MCP package directory has no absolute name",
            ));
        }
        Ok(Self { directory, path })
    }

    /// The observed absolute name used for preparatory inspection.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Open an inspected package member beneath this original directory.
    ///
    /// # Errors
    /// Refuses a path outside the directory, a lookup the kernel cannot
    /// constrain, or an object that is not a regular file.
    pub fn executable(&self, path: &Path) -> io::Result<PackageExecutable> {
        let relative = path.strip_prefix(&self.path).map_err(|_| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "native MCP executable is outside its package",
            )
        })?;
        let how = OpenHow::new()
            .flags(OFlag::O_PATH | OFlag::O_CLOEXEC)
            .resolve(ResolveFlag::RESOLVE_BENEATH | ResolveFlag::RESOLVE_NO_SYMLINKS);
        let file = File::from(openat2(&self.directory, relative, how)?);
        let identity = regular_identity(&file)?;
        Ok(PackageExecutable {
            path: path.to_owned(),
            file,
            identity,
        })
    }
}

/// The selected Linux package executable with its descriptor held open.
pub struct PackageExecutable {
    path: PathBuf,
    file: File,
    identity: ExecutableIdentity,
}

impl PackageExecutable {
    /// The launch operand associated with this pinned executable.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Give one launch attempt its own custody reference.
    ///
    /// # Errors
    /// Returns an error if the descriptor cannot be duplicated.
    pub fn gate_pin(&self) -> io::Result<(File, ExecutableIdentity)> {
        Ok((self.file.try_clone()?, self.identity))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native_executable::open_executable;

    #[test]
    fn resolves_against_the_original_open_directory() {
        let fixture = tempfile::tempdir().unwrap();
        let path = fixture.path().join("package");
        std::fs::create_dir(&path).unwrap();
        let program = path.join("member");
        std::fs::write(&program, b"original").unwrap();
        let (_original, selected) = open_executable(&program).unwrap();
        let root = PackageDirectory::open(&path).unwrap();
        let original_name = root.path().join("member");

        std::fs::rename(&path, fixture.path().join("old")).unwrap();
        std::fs::create_dir(&path).unwrap();
        std::fs::write(&program, b"replacement").unwrap();

        let pin = root.executable(&original_name).unwrap();
        let (_, identity) = pin.gate_pin().unwrap();
        assert!(selected.same_file(identity));
        let (_, replacement) = open_executable(&program).unwrap();
        assert!(!replacement.same_file(identity));
    }
}
