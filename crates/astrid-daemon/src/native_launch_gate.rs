//! The payload-side endpoint of the native launch admission pipe.

use std::ffi::{OsStr, OsString};
use std::io::{self, Read};
use std::os::fd::AsFd as _;
use std::os::unix::process::CommandExt as _;
use std::process::Command;

mod policy;

#[cfg(target_os = "linux")]
use astrid_mcp::LINUX_LAUNCH_RELEASE as RELEASE;
#[cfg(not(target_os = "linux"))]
const RELEASE: u8 = 1;

#[cfg(target_os = "linux")]
pub(super) fn intercept() -> Option<io::Result<()>> {
    let mut args = std::env::args_os().skip(1);
    if args.next().as_deref() != Some(OsStr::new(astrid_mcp::LINUX_LAUNCH_GATE_ARGUMENT)) {
        return None;
    }
    let Some(program) = args.next() else {
        return Some(Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "missing native gate payload",
        )));
    };
    if !std::path::Path::new(&program).is_absolute() {
        return Some(Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "native gate payload must be absolute",
        )));
    }
    Some(Err(exec_after_release(&program, &args.collect::<Vec<_>>())))
}

/// Read an affirmative release on the same stdin that the payload inherits.
///
/// Use a duplicated, unbuffered file so protocol bytes that arrive directly
/// after the release stay in the pipe for the payload.
pub(super) fn exec_after_release(program: &OsStr, args: &[OsString]) -> io::Error {
    policy::exec_after_release(
        read_release_byte(),
        RELEASE,
        program,
        args,
        || {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "invalid native launch release",
            )
        },
        |program, args| Command::new(program).args(args).exec(),
    )
}

fn read_release_byte() -> io::Result<u8> {
    let mut pipe = std::fs::File::from(io::stdin().as_fd().try_clone_to_owned()?);
    let mut message = [0_u8];
    pipe.read_exact(&mut message)?;
    Ok(message[0])
}

#[cfg(test)]
mod tests {
    use super::{RELEASE, exec_after_release};
    use std::ffi::OsStr;
    use std::io::Write as _;
    use std::process::{Command, Output, Stdio};

    #[test]
    fn gate_subprocess() {
        if std::env::var_os("ASTRID_TEST_NATIVE_LAUNCH_GATE").is_none() {
            return;
        }
        let error = exec_after_release(OsStr::new("/bin/cat"), &[]);
        std::process::exit(match error.kind() {
            std::io::ErrorKind::UnexpectedEof => 41,
            std::io::ErrorKind::PermissionDenied => 42,
            _ => 43,
        });
    }

    fn spawn_gate() -> std::process::Child {
        Command::new(std::env::current_exe().expect("current test executable"))
            .args([
                "--exact",
                "native_launch_gate::tests::gate_subprocess",
                "--quiet",
            ])
            .env("ASTRID_TEST_NATIVE_LAUNCH_GATE", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn gate fixture")
    }

    fn drive_pipe(input: &[u8]) -> Output {
        let mut child = spawn_gate();
        child
            .stdin
            .take()
            .expect("gate stdin")
            .write_all(input)
            .expect("write gate test input");
        child.wait_with_output().expect("wait for gate fixture")
    }

    #[test]
    fn affirmative_release_preserves_buffered_protocol_bytes() {
        let mut input = vec![RELEASE];
        let payload = b"{\"jsonrpc\":\"2.0\",\"id\":1}\n";
        input.extend_from_slice(payload);
        let output = drive_pipe(&input);
        assert!(output.status.success());
        assert!(output.stdout.ends_with(payload));
    }

    #[test]
    fn eof_and_invalid_release_refuse_payload() {
        assert_eq!(drive_pipe(&[]).status.code(), Some(41));
        let output = drive_pipe(b"\0must not reach the payload");
        assert_eq!(output.status.code(), Some(42));
        assert!(!output.stdout.ends_with(b"must not reach the payload"));
    }
}
