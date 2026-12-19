//! Produce a write-sealed image from the exact bytes read through a package pin.

use std::fs::File;
use std::io::{self, Read as _, Seek as _};
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use nix::errno::Errno;
use nix::fcntl::{AtFlags, FcntlArg, SealFlag, fcntl};
use nix::sys::{
    memfd::{MFdFlags, memfd_create},
    stat::{Mode, fchmod},
    statvfs::{FsFlags, fstatvfs},
};
use nix::unistd::{AccessFlags, faccessat};

use super::{ExecutableContent, content_policy, descriptor_path};

pub(super) fn copy(source: &File, expected: &ExecutableContent) -> io::Result<File> {
    let source_path = descriptor_path(source);
    faccessat(source, &source_path, AccessFlags::X_OK, AtFlags::AT_EACCESS)?;
    let mut source = File::open(source_path)?;
    let mode = Mode::from_bits_truncate(source.metadata()?.mode() & 0o555);
    let flags = MFdFlags::MFD_CLOEXEC | MFdFlags::MFD_ALLOW_SEALING;
    let explicit_exec = MFdFlags::from_bits_retain(nix::libc::MFD_EXEC);
    let mut image = File::from(
        memfd_create("astrid-native-mcp", flags | explicit_exec).or_else(|error| {
            // Older kernels predate MFD_EXEC and default to executable memfds.
            // Other errors, including an enforced no-exec policy, deny launch.
            if error == Errno::EINVAL {
                memfd_create("astrid-native-mcp", flags)
            } else {
                Err(error)
            }
        })?,
    );

    let mut bounded = (&mut source).take(expected.len);
    io::copy(&mut bounded, &mut image)?;
    let remaining = bounded.limit();
    let trailing = source.read(&mut [0])?;
    let seals = SealFlag::F_SEAL_WRITE
        | SealFlag::F_SEAL_GROW
        | SealFlag::F_SEAL_SHRINK
        | SealFlag::F_SEAL_SEAL;
    fcntl(&image, FcntlArg::F_ADD_SEALS(seals))?;

    // Keep only the read-only handle. An open writer can prevent execution
    // even when writes through it are already forbidden by the seals.
    let mut readonly = File::open(descriptor_path(&image))?;
    fchmod(&image, mode)?;
    drop(image);
    let mut digest = blake3::Hasher::new();
    digest.update_reader(&mut readonly)?;
    readonly.rewind()?;
    content_policy::admit(
        readonly,
        remaining,
        trailing,
        digest.finalize() == expected.digest,
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "native MCP executable differs from its authenticated package member",
        ),
    )
}

pub(super) fn open_mounted(path: &Path, expected: &ExecutableContent) -> io::Result<File> {
    let (file, _) = super::super::open_executable(path)?;
    let flags = fstatvfs(&file)?.flags();
    if !content_policy::private_readonly(
        file.metadata()?.nlink(),
        flags.contains(FsFlags::ST_RDONLY),
    ) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "native MCP executable requires a private read-only payload mount",
        ));
    }

    let mut reader = File::open(descriptor_path(&file))?;
    let mut digest = blake3::Hasher::new();
    let mut bounded = (&mut reader).take(expected.len);
    digest.update_reader(&mut bounded)?;
    content_policy::admit(
        file,
        bounded.limit(),
        reader.read(&mut [0])?,
        digest.finalize() == expected.digest,
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "mounted native MCP executable differs from its authenticated package member",
        ),
    )
}
