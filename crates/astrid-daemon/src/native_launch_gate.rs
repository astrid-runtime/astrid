//! The payload-side endpoint of the native launch admission pipe.

use std::ffi::{OsStr, OsString};
use std::io::{self, Read};
use std::os::fd::AsFd as _;
#[cfg(test)]
use std::os::unix::process::CommandExt as _;
#[cfg(test)]
use std::process::Command;

#[cfg(target_os = "linux")]
mod exec_image;
mod policy;

#[cfg(target_os = "linux")]
use astrid_mcp::LINUX_LAUNCH_RELEASE as RELEASE;
#[cfg(not(target_os = "linux"))]
const RELEASE: u8 = 1;

#[cfg(target_os = "linux")]
pub(super) fn intercept() -> Option<io::Result<()>> {
    let mut args = std::env::args_os().skip(1);
    let dispatch = args.next();
    if dispatch.as_deref().is_some_and(|argument| {
        argument == "--astrid-internal-native-launch-v1"
            || argument == "--astrid-internal-native-launch-v2"
    }) {
        return Some(Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "native launch gate requires the ready protocol",
        )));
    }
    let sealed =
        dispatch.as_deref() == Some(OsStr::new(astrid_mcp::LINUX_SEALED_LAUNCH_GATE_ARGUMENT));
    if !sealed && dispatch.as_deref() != Some(OsStr::new(astrid_mcp::LINUX_LAUNCH_GATE_ARGUMENT)) {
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
    let exec = |file, args: &[OsString]| {
        policy::announce_then(file, announce_ready, |file| {
            after_release(file, args, |file, args| {
                exec_image::run(file, &program, args)
            })
        })
    };
    if sealed {
        let image = open_mounted_payload(std::path::Path::new(&program), &mut args);
        return Some(Err(match image {
            Ok(file) => exec(file, &args.collect::<Vec<_>>()),
            Err(error) => error,
        }));
    }
    let number = |arg: Option<OsString>| arg?.to_str()?.parse::<u64>().ok();
    let (Some(device), Some(inode)) = (number(args.next()), number(args.next())) else {
        return Some(Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "missing or invalid native gate executable identity",
        )));
    };
    let selected = astrid_core::native_executable::ExecutableIdentity::new(device, inode);
    let observed = astrid_core::native_executable::open_executable(std::path::Path::new(&program))
        .map(|(file, identity)| (identity, file));
    Some(Err(selected.admit(
        observed,
        &args.collect::<Vec<_>>(),
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "native MCP payload identity changed before execution",
        ),
        |file, args| exec(file, args.as_slice()),
    )))
}

#[cfg(target_os = "linux")]
fn open_mounted_payload(
    program: &std::path::Path,
    args: &mut impl Iterator<Item = OsString>,
) -> io::Result<std::fs::File> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid native MCP content commitment",
        )
    };
    let size = args
        .next()
        .and_then(|arg| arg.to_str()?.parse().ok())
        .ok_or_else(invalid)?;
    let digest = args.next().ok_or_else(invalid)?;
    astrid_core::native_executable::ExecutableContent::from_gate_fields(
        size,
        digest.to_str().ok_or_else(invalid)?,
    )?
    .open_mounted(program)
}

#[cfg(target_os = "linux")]
fn announce_ready() -> io::Result<()> {
    use std::io::Write as _;

    let mut stdout = io::stdout().lock();
    stdout.write_all(&[astrid_mcp::LINUX_LAUNCH_READY])?;
    stdout.flush()
}

/// Read an affirmative release on the same stdin that the payload inherits.
///
/// Use a duplicated, unbuffered file so protocol bytes that arrive directly
/// after the release stay in the pipe for the payload.
fn after_release<T>(
    program: T,
    args: &[OsString],
    exec: impl FnOnce(T, &[OsString]) -> io::Error,
) -> io::Error {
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
        exec,
    )
}

fn restored_environment() -> impl Iterator<Item = (String, OsString)> {
    std::env::vars_os().filter_map(|(key, value)| {
        let key = key.into_string().ok()?;
        Some((
            astrid_core::env_policy::native_payload::decode_key(&key)?.to_owned(),
            value,
        ))
    })
}

#[cfg(test)]
fn exec_payload(program: &OsStr, args: &[OsString]) -> io::Error {
    Command::new(program)
        .args(args)
        .env_clear()
        .envs(restored_environment())
        .exec()
}

fn read_release_byte() -> io::Result<u8> {
    let mut pipe = std::fs::File::from(io::stdin().as_fd().try_clone_to_owned()?);
    let mut message = [0_u8];
    pipe.read_exact(&mut message)?;
    Ok(message[0])
}

#[cfg(test)]
mod tests {
    use super::{RELEASE, after_release, exec_payload};
    use std::ffi::OsStr;
    use std::io::Write as _;
    use std::process::{Command, Output, Stdio};

    #[test]
    fn gate_subprocess() {
        if std::env::var_os("ASTRID_TEST_NATIVE_LAUNCH_GATE").is_none() {
            return;
        }
        let program = if std::env::var_os("ASTRID_TEST_GATE_PRINT_ENV").is_some() {
            "/usr/bin/env"
        } else {
            "/bin/cat"
        };
        let error = after_release(OsStr::new(program), &[], exec_payload);
        std::process::exit(match error.kind() {
            std::io::ErrorKind::UnexpectedEof => 41,
            std::io::ErrorKind::PermissionDenied => 42,
            _ => 43,
        });
    }

    fn spawn_gate(print_env: bool) -> std::process::Child {
        let mut cmd = Command::new(std::env::current_exe().expect("current test executable"));
        cmd.args([
            "--exact",
            "native_launch_gate::tests::gate_subprocess",
            "--quiet",
        ])
        .env("ASTRID_TEST_NATIVE_LAUNCH_GATE", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped());
        if print_env {
            cmd.env("ASTRID_TEST_GATE_PRINT_ENV", "1");
            cmd.env("ASTRID_NATIVE_PAYLOAD_ENV_CONFIGURED", "fenced value");
            cmd.env("UNPREFIXED", "wrapper value");
        }
        cmd.spawn().expect("spawn gate fixture")
    }

    fn drive_pipe(input: &[u8]) -> Output {
        drive_gate(input, false)
    }

    fn drive_gate(input: &[u8], print_env: bool) -> Output {
        let mut child = spawn_gate(print_env);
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
    fn only_scoped_environment_reaches_released_payload() {
        let output = drive_gate(&[RELEASE], true);
        assert!(output.status.success());
        let stdout = String::from_utf8(output.stdout).expect("UTF-8 fixture output");
        assert!(stdout.lines().any(|line| line == "CONFIGURED=fenced value"));
        assert!(!stdout.contains("ASTRID_NATIVE_PAYLOAD_ENV_"));
        assert!(!stdout.contains("UNPREFIXED="));

        let denied = drive_gate(&[0], true);
        assert_eq!(denied.status.code(), Some(42));
        assert!(!String::from_utf8_lossy(&denied.stdout).contains("CONFIGURED="));
    }

    #[test]
    fn eof_and_invalid_release_refuse_payload() {
        assert_eq!(drive_pipe(&[]).status.code(), Some(41));
        let output = drive_pipe(b"\0must not reach the payload");
        assert_eq!(output.status.code(), Some(42));
        assert!(!output.stdout.ends_with(b"must not reach the payload"));
    }
}
