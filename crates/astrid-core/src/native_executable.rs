//! Identity of a regular executable selected by a hosted launch.

use std::fs::File;
use std::io;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

mod identity;
pub use identity::ExecutableIdentity;
mod package;
pub use package::{ExecutableContent, PackageDirectory, PackageExecutable};

/// Open a regular file for identity checks without reading it or waiting on it.
///
/// # Errors
/// Returns an error if the path cannot be opened or does not name a regular file.
#[cfg(target_os = "linux")]
pub fn open_executable(path: &Path) -> io::Result<(File, ExecutableIdentity)> {
    use nix::fcntl::{OFlag, open};
    use nix::sys::stat::Mode;

    let file = File::from(open(path, OFlag::O_PATH | OFlag::O_CLOEXEC, Mode::empty())?);
    let identity = regular_identity(&file)?;
    Ok((file, identity))
}

fn regular_identity(file: &File) -> io::Result<ExecutableIdentity> {
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "native MCP payload must be a regular file",
        ));
    }
    Ok(ExecutableIdentity::new(metadata.dev(), metadata.ino()))
}
