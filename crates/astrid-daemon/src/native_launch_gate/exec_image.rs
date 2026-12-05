//! Execute the descriptor acquired by the trusted Linux launch gate.

use std::convert::Infallible;
use std::ffi::{CString, OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, FromRawFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;

use nix::errno::Errno;
use nix::fcntl::{AtFlags, FcntlArg, fcntl};
use nix::sys::signal::{SigHandler, Signal, signal};

use super::{policy, restored_environment};

pub(super) fn run(file: File, program: &OsStr, args: &[OsString]) -> io::Error {
    match run_inner(file, program, args) {
        Err(error) => error,
        Ok(never) => match never {},
    }
}

fn run_inner(file: File, program: &OsStr, args: &[OsString]) -> io::Result<Infallible> {
    let arguments = std::iter::once(program)
        .chain(args.iter().map(OsString::as_os_str))
        .map(|arg| CString::new(arg.as_bytes()))
        .collect::<Result<Vec<_>, _>>()?;
    let environment = restored_environment()
        .map(|(name, value)| {
            let mut entry = OsString::from(name);
            entry.push("=");
            entry.push(value);
            CString::new(entry.as_bytes())
        })
        .collect::<Result<Vec<_>, _>>()?;

    reset_sigpipe()?;
    Err(policy::exec_pinned(
        file,
        |file| replace_image(file, &arguments, &environment),
        |error| error.raw_os_error() == Some(Errno::ENOENT as i32),
        |file| match interpreter_descriptor(&file) {
            Ok(descriptor) => replace_image(&descriptor, &arguments, &environment),
            Err(error) => error,
        },
    ))
}

fn replace_image(file: impl AsFd, args: &[CString], env: &[CString]) -> io::Error {
    match nix::unistd::execveat(file, c"", args, env, AtFlags::AT_EMPTY_PATH) {
        Err(error) => error.into(),
        Ok(never) => match never {},
    }
}

// Linux shebang interpreters may need to reopen their script through /dev/fd.
// Only the retry descriptor is inherited. It names the same open file.
#[allow(unsafe_code)]
fn interpreter_descriptor(file: &File) -> io::Result<OwnedFd> {
    let number = fcntl(file, FcntlArg::F_DUPFD(3))?;
    // SAFETY: F_DUPFD produced a new descriptor owned by this call.
    Ok(unsafe { OwnedFd::from_raw_fd(number) })
}

#[allow(unsafe_code)]
fn reset_sigpipe() -> io::Result<()> {
    // SAFETY: The child is the startup gate and installs no handler. Preserve
    // the default SIGPIPE disposition previously provided by std Command.
    unsafe { signal(Signal::SIGPIPE, SigHandler::SigDfl) }?;
    Ok(())
}
