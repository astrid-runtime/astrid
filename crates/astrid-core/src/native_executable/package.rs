//! Hold an executable opened beneath the original Linux capsule directory.

use std::fs::File;
use std::io;
use std::os::fd::AsRawFd as _;
use std::path::{Path, PathBuf};

use nix::fcntl::{OFlag, OpenHow, ResolveFlag, open, openat2};
use nix::sys::stat::Mode;

use super::{ExecutableIdentity, regular_identity};
mod binding;
mod content_policy;
mod sealed;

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
                image: ExecutableImage::Projected(file),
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
#[derive(Clone, Copy)]
pub struct ExecutableContent {
    len: u64,
    digest: blake3::Hash,
}

impl ExecutableContent {
    /// Decode the authenticated content fields passed to the trusted gate.
    /// # Errors
    /// Rejects an invalid BLAKE3 digest representation.
    pub fn from_gate_fields(len: u64, digest: &str) -> io::Result<Self> {
        let digest = blake3::Hash::from_hex(digest).map_err(io::Error::other)?;
        Ok(Self { len, digest })
    }

    /// Encode the authenticated content fields for the trusted gate.
    #[must_use]
    pub fn gate_fields(self) -> (u64, blake3::Hash) {
        (self.len, self.digest)
    }

    /// Open and check the wrapper's private, unlinked read-only executable.
    /// # Errors
    /// Refuses a different mount shape, unreadable bytes or a content mismatch.
    pub fn open_mounted(self, path: &Path) -> io::Result<File> {
        sealed::open_mounted(path, &self)
    }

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
    image: ExecutableImage,
    identity: ExecutableIdentity,
}

enum ExecutableImage {
    Projected(File),
    Sealed {
        file: File,
        content: ExecutableContent,
    },
}

impl PackageExecutable {
    /// The launch operand associated with this pinned executable.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Make an immutable execution image matching the authenticated content.
    ///
    /// The sandbox must mount the returned image at the admitted operand.
    /// # Errors
    /// Refuses unreadable, non-executable, unsealable or mismatching content.
    pub fn into_sealed(self, expected: &ExecutableContent) -> io::Result<Self> {
        let file = sealed::copy(self.image.file(), expected)?;
        let identity = regular_identity(&file)?;
        Ok(Self {
            path: self.path,
            image: ExecutableImage::Sealed {
                file,
                content: *expected,
            },
            identity,
        })
    }

    /// Open an independent reader of the sealed image for one wrapper copy.
    /// # Errors
    /// Returns an error if procfs cannot reopen the held descriptor.
    pub fn sealed_reader(&self) -> io::Result<Option<File>> {
        match &self.image {
            ExecutableImage::Sealed { file, .. } => File::open(descriptor_path(file)).map(Some),
            ExecutableImage::Projected(_) => Ok(None),
        }
    }

    /// Return the commitment that the gate must check at the mounted operand.
    #[must_use]
    pub fn sealed_content(&self) -> Option<ExecutableContent> {
        match self.image {
            ExecutableImage::Sealed { content, .. } => Some(content),
            ExecutableImage::Projected(_) => None,
        }
    }

    /// Give one launch attempt its own custody reference.
    ///
    /// # Errors
    /// Returns an error if the descriptor cannot be duplicated.
    pub fn gate_pin(&self) -> io::Result<(File, ExecutableIdentity)> {
        Ok((self.image.file().try_clone()?, self.identity))
    }
}

impl ExecutableImage {
    fn file(&self) -> &File {
        match self {
            Self::Projected(file) => file,
            Self::Sealed { file, .. } => file,
        }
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
    fn sealed_image_retains_authenticated_bytes_after_projection_changes() {
        use nix::fcntl::{FcntlArg, SealFlag, fcntl};
        use std::os::unix::fs::{FileExt as _, PermissionsExt as _};

        let fixture = tempfile::tempdir().unwrap();
        let root = PackageDirectory::open(fixture.path()).unwrap();
        let path = root.path().join("executable");
        std::fs::write(&path, b"original").unwrap();
        let expected = ExecutableContent::of(b"original");
        assert!(
            root.executable(&path)
                .unwrap()
                .into_sealed(&expected)
                .is_err()
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();

        let executable = root
            .executable(&path)
            .unwrap()
            .into_sealed(&expected)
            .unwrap();
        let mounted = executable.sealed_reader().unwrap().unwrap();
        let (held, identity) = executable.gate_pin().unwrap();
        assert!(regular_identity(&mounted).unwrap().same_file(identity));
        assert!(regular_identity(&held).unwrap().same_file(identity));
        let expected_seals = SealFlag::F_SEAL_WRITE
            | SealFlag::F_SEAL_GROW
            | SealFlag::F_SEAL_SHRINK
            | SealFlag::F_SEAL_SEAL;
        let seals = SealFlag::from_bits_retain(fcntl(&held, FcntlArg::F_GET_SEALS).unwrap());
        assert!(seals.contains(expected_seals));
        let flags = fcntl(&held, FcntlArg::F_GETFL).unwrap();
        assert_eq!(flags & nix::libc::O_ACCMODE, nix::libc::O_RDONLY);

        std::fs::write(&path, b"modified").unwrap();
        let mut observed = [0; 8];
        held.read_exact_at(&mut observed, 0).unwrap();
        assert_eq!(&observed, b"original");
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
