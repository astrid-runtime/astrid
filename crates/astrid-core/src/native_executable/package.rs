//! Hold an executable opened beneath the original Linux capsule directory.

use std::fs::File;
use std::io::{self, Read as _};
use std::os::fd::AsRawFd as _;
use std::path::{Path, PathBuf};

use nix::fcntl::{OFlag, OpenHow, ResolveFlag, open, openat2};
use nix::sys::stat::Mode;

use super::{ExecutableIdentity, regular_identity};
mod binding;
mod content_policy;

/// The open package directory and its observed filesystem name.
pub struct PackageDirectory {
    directory: File,
    path: PathBuf,
    inspection_root: PathBuf,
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
        let inspection_root = descriptor_path(&directory);
        let path = std::fs::read_link(&inspection_root)?;
        if !path.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "native MCP package directory has no absolute name",
            ));
        }
        Ok(Self {
            directory,
            path,
            inspection_root,
        })
    }

    /// The original absolute name of the directory selected for launch.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The procfs path that addresses the held directory during inspection.
    #[must_use]
    pub fn inspection_root(&self) -> &Path {
        &self.inspection_root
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
        let observed = std::fs::read_link(descriptor_path(&file))?;
        binding::bind(
            observed.as_os_str() == path.as_os_str(),
            PackageExecutable {
                path: observed,
                file,
                identity,
            },
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "native MCP executable descriptor no longer has the selected package name",
            ),
        )
    }
}

fn descriptor_path(file: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

/// Length and BLAKE3 commitment of executable bytes from an admitted source.
pub struct ExecutableContent {
    len: u64,
    digest: blake3::Hash,
}

impl ExecutableContent {
    /// Capture the executable commitment from authenticated bytes.
    #[must_use]
    pub fn of(bytes: &[u8]) -> Self {
        Self {
            len: bytes.len() as u64,
            digest: blake3::hash(bytes),
        }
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

    /// Compare the held file with an authenticated content commitment.
    ///
    /// The match describes the bytes read from the descriptor. It does not
    /// grant write exclusion or extend the observation to eventual execution.
    /// # Errors
    /// Refuses an unreadable file or bytes differing from the commitment.
    pub fn verify_contents(&self, expected: &ExecutableContent) -> io::Result<()> {
        let mut file = File::open(descriptor_path(&self.file))?;
        let mut digest = blake3::Hasher::new();
        let mut bounded = (&mut file).take(expected.len);
        digest.update_reader(&mut bounded)?;
        let mut extra = [0];
        if !content_policy::matches(
            bounded.limit(),
            file.read(&mut extra)?,
            digest.finalize() == expected.digest,
        ) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "native MCP executable differs from its authenticated package member",
            ));
        }
        Ok(())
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
    fn a_symlink_is_not_the_canonical_operand() {
        let dir = tempfile::tempdir().unwrap();
        let root = PackageDirectory::open(dir.path()).unwrap();
        let program = root.path().join("member");
        std::fs::write(&program, b"fixture").unwrap();
        let link = root.path().join("alias");
        std::os::unix::fs::symlink("member", &link).unwrap();
        assert!(root.executable(&link).is_err());
        assert_eq!(
            root.executable(&link.canonicalize().unwrap())
                .unwrap()
                .path(),
            program
        );
    }

    #[test]
    fn retains_the_original_directory_and_refuses_a_stale_name() {
        let fixture = tempfile::tempdir().unwrap();
        let path = fixture.path().join("package");
        std::fs::create_dir(&path).unwrap();
        let program = path.join("member");
        std::fs::write(&program, b"original").unwrap();
        let (_original, selected) = open_executable(&program).unwrap();
        let root = PackageDirectory::open(&path).unwrap();
        let original_name = root.path().join("member");
        let pin = root.executable(&original_name).unwrap();
        assert_eq!(pin.path(), original_name);
        let old = fixture.path().join("old");

        std::fs::rename(&path, &old).unwrap();
        std::fs::create_dir(&path).unwrap();
        std::fs::write(&program, b"replacement").unwrap();

        assert_eq!(
            root.inspection_root()
                .join("member")
                .canonicalize()
                .unwrap(),
            old.canonicalize().unwrap().join("member")
        );
        assert!(matches!(
            root.executable(&original_name),
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied
        ));
        let (_, identity) = pin.gate_pin().unwrap();
        assert!(selected.same_file(identity));
        let (_, replacement) = open_executable(&program).unwrap();
        assert!(!replacement.same_file(identity));
    }
}
