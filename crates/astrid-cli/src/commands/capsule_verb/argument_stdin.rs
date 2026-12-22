//! Opt-in stdin argument for `astrid capsule run --argument-stdin`.
//!
//! The 96 `KiB` ceiling is the capsule command-argument limit and the Codewall
//! gate `MAX_ARGUMENT`. It is a protocol and `DoS` ceiling, not an operator
//! knob: a larger value would still be rejected by the capsule, and a second
//! quieter cap would disagree with this one.

use std::io::{ErrorKind, Read};

use serde_json::Value;

/// Largest UTF-8 command argument `capsule run --argument-stdin` will forward.
///
/// Inclusive. One extra byte is read only to tell a legal argument from an
/// over-cap stream; that byte is never forwarded.
pub(super) const MAX_COMMAND_ARGUMENT_BYTES: usize = 96 * 1024;

/// Why a stdin argument was not forwarded.
///
/// The argument bytes are never stored here, so `Display` and `Debug` cannot
/// copy them into logs or error text.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum ArgumentStdinError {
    /// Stdin closed before any byte.
    Empty,
    /// The bytes were not UTF-8. `args` is `Vec<String>`.
    NotUtf8,
    /// The stream continued past [`MAX_COMMAND_ARGUMENT_BYTES`].
    TooLarge,
    /// Trailing argv was also present. Those strings are not echoed.
    TrailingArguments,
    /// The reader failed before a clean EOF. A partial body is not an argument.
    Reader(ErrorKind),
}

impl std::fmt::Display for ArgumentStdinError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => formatter.write_str("capsule command argument from stdin is empty"),
            Self::NotUtf8 => {
                formatter.write_str("capsule command argument from stdin is not valid UTF-8")
            },
            Self::TooLarge => {
                formatter.write_str("capsule command argument from stdin exceeds 96 KiB")
            },
            Self::TrailingArguments => {
                formatter.write_str("`--argument-stdin` does not accept trailing command arguments")
            },
            Self::Reader(kind) => write!(
                formatter,
                "capsule command argument from stdin could not be read ({kind:?})"
            ),
        }
    }
}

/// How an approval prompt may use stdin.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum ApprovalStdinDecision {
    /// Stdin is a terminal and is not the command argument. Read one answer.
    ReadTerminal,
    /// Do not read stdin. `reason` is a static denial, never the argument.
    Deny { reason: &'static str },
}

/// Decide whether an approval prompt may read stdin.
///
/// `--argument-stdin` always denies, including when stdin is a terminal, so
/// inventory bytes are never treated as `y`. Without the flag, a non-terminal
/// stdin keeps today's denial.
pub(super) fn approval_stdin_decision(
    argument_from_stdin: bool,
    stdin_is_terminal: bool,
) -> ApprovalStdinDecision {
    if stdin_is_terminal && !argument_from_stdin {
        ApprovalStdinDecision::ReadTerminal
    } else if argument_from_stdin {
        ApprovalStdinDecision::Deny {
            reason: "capsule command stdin carries the command argument",
        }
    } else {
        ApprovalStdinDecision::Deny {
            reason: "capsule command has no interactive approval terminal",
        }
    }
}

/// Arguments placed in `{req_id, command, args}`.
///
/// Without the flag this returns `argv` and does not read `stdin`, so the
/// request stays the argv body built by [`command_request_body`]. With the
/// flag, the only success is `vec![body]`. `Err` means the command fails
/// before any daemon request or capsule dispatch.
pub(super) fn forwarded_command_args(
    argument_stdin: bool,
    argv: Vec<String>,
    stdin: impl Read,
) -> Result<Vec<String>, ArgumentStdinError> {
    if !argument_stdin {
        return Ok(argv);
    }
    if !argv.is_empty() {
        return Err(ArgumentStdinError::TrailingArguments);
    }
    Ok(vec![read_command_argument(stdin)?])
}

/// Read one command argument until EOF, or fail closed.
///
/// A read error is not EOF. Bytes already seen are dropped with this
/// `Result`, not returned as a truncated argument.
pub(super) fn read_command_argument(mut reader: impl Read) -> Result<String, ArgumentStdinError> {
    let mut body = Vec::new();
    let mut chunk = [0u8; 8 * 1024];
    let scan_limit = MAX_COMMAND_ARGUMENT_BYTES.strict_add(1);
    loop {
        let room = scan_limit.saturating_sub(body.len());
        if room == 0 {
            return Err(ArgumentStdinError::TooLarge);
        }
        let want = room.min(chunk.len());
        let read = reader
            .read(&mut chunk[..want])
            .map_err(|error| ArgumentStdinError::Reader(error.kind()))?;
        if read == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..read]);
    }
    if body.len() > MAX_COMMAND_ARGUMENT_BYTES {
        return Err(ArgumentStdinError::TooLarge);
    }
    if body.is_empty() {
        return Err(ArgumentStdinError::Empty);
    }
    // `FromUtf8Error` owns the bytes. Drop it so the failure cannot echo them.
    String::from_utf8(body).map_err(|_| ArgumentStdinError::NotUtf8)
}

/// Body published on `cli.v1.command.run.*`. Field set matches today's argv path.
pub(super) fn command_request_body(req_id: &str, command: &str, args: &[String]) -> Value {
    serde_json::json!({
        "req_id": req_id,
        "command": command,
        "args": args,
    })
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, ErrorKind, Read};

    use super::{
        ApprovalStdinDecision, ArgumentStdinError, MAX_COMMAND_ARGUMENT_BYTES,
        approval_stdin_decision, command_request_body, forwarded_command_args,
        read_command_argument,
    };

    struct RefuseRead;

    impl Read for RefuseRead {
        fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
            panic!("stdin must not be read");
        }
    }

    /// Delivers `left` bytes of `byte`, then EOF. Counts how many were pulled.
    struct Fill {
        byte: u8,
        left: usize,
        read: usize,
    }

    impl Read for Fill {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.left == 0 {
                return Ok(0);
            }
            let amount = buf.len().min(self.left);
            buf[..amount].fill(self.byte);
            self.left = self.left.saturating_sub(amount);
            self.read = self.read.saturating_add(amount);
            Ok(amount)
        }
    }

    /// Yields `left` bytes, then fails. This is a reader dying mid-body, not EOF.
    struct DieAfter {
        left: usize,
    }

    impl Read for DieAfter {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.left == 0 {
                return Err(std::io::Error::new(
                    ErrorKind::BrokenPipe,
                    "reader exited without consuming the body",
                ));
            }
            let amount = buf.len().min(self.left).min(4);
            buf[..amount].fill(b'{');
            self.left = self.left.saturating_sub(amount);
            Ok(amount)
        }
    }

    fn rendered(error: &ArgumentStdinError) -> String {
        format!("{error} {error:?}")
    }

    #[test]
    fn argv_forwarding_does_not_read_stdin() {
        let argv = vec!["--flag".to_string(), "value".to_string()];
        let forwarded = forwarded_command_args(false, argv.clone(), RefuseRead).unwrap();
        assert_eq!(forwarded, argv);
        let body = command_request_body("req", "inventory-report", &forwarded);
        let today = serde_json::json!({
            "req_id": "req",
            "command": "inventory-report",
            "args": ["--flag", "value"],
        });
        assert_eq!(body, today);
        assert_eq!(
            body.to_string(),
            r#"{"args":["--flag","value"],"command":"inventory-report","req_id":"req"}"#
        );
    }

    #[test]
    fn stdin_argument_is_the_only_request_argument() {
        let payload = " {\"schema_version\":1,\"report_json\":\"SECRET\"}\n";
        let before: Vec<_> = std::env::vars_os().collect();
        let args =
            forwarded_command_args(true, Vec::new(), Cursor::new(payload.as_bytes())).unwrap();
        assert_eq!(args, vec![payload.to_string()]);
        assert_eq!(std::env::vars_os().collect::<Vec<_>>(), before);
        assert!(std::env::var_os("ASTRID_CAPSULE_RUN_ARGUMENT").is_none());

        let body = command_request_body("req", "inventory-report", &args);
        assert_eq!(body["args"], serde_json::json!([payload]));
        assert_eq!(body["args"].as_array().unwrap().len(), 1);
        let object = body.as_object().unwrap();
        assert_eq!(object.len(), 3);
        let without_args = body.to_string().replacen(&body["args"].to_string(), "", 1);
        assert!(!without_args.contains("SECRET"));
    }

    #[test]
    fn trailing_arguments_fail_without_reading_or_echoing_them() {
        let error =
            forwarded_command_args(true, vec!["SECRET-ARGV".to_string()], RefuseRead).unwrap_err();
        assert_eq!(error, ArgumentStdinError::TrailingArguments);
        assert!(!rendered(&error).contains("SECRET-ARGV"));
    }

    #[test]
    fn empty_stdin_fails_closed() {
        let error = read_command_argument(Cursor::new(b"")).unwrap_err();
        assert_eq!(error, ArgumentStdinError::Empty);
        assert!(!rendered(&error).contains("stored"));
    }

    #[test]
    fn short_eof_is_a_short_body() {
        // The capsule rejects malformed JSON. The CLI must not drop it here.
        assert_eq!(read_command_argument(Cursor::new(b"{")).unwrap(), "{");
    }

    #[test]
    fn non_utf8_fails_without_echoing_the_bytes() {
        let mut bytes = b"SECRET".to_vec();
        bytes.push(0xff);
        let error = read_command_argument(Cursor::new(bytes)).unwrap_err();
        assert_eq!(error, ArgumentStdinError::NotUtf8);
        assert!(!rendered(&error).contains("SECRET"));
    }

    #[test]
    fn exact_cap_is_forwarded_and_one_past_is_not_a_truncated_body() {
        let mut exact = Fill {
            byte: b'x',
            left: MAX_COMMAND_ARGUMENT_BYTES,
            read: 0,
        };
        let body = read_command_argument(&mut exact).unwrap();
        assert_eq!(body.len(), MAX_COMMAND_ARGUMENT_BYTES);
        assert_eq!(exact.read, MAX_COMMAND_ARGUMENT_BYTES);

        let mut over = Fill {
            byte: b'x',
            left: MAX_COMMAND_ARGUMENT_BYTES + 50,
            read: 0,
        };
        let error = read_command_argument(&mut over).unwrap_err();
        assert_eq!(error, ArgumentStdinError::TooLarge);
        assert_eq!(over.read, MAX_COMMAND_ARGUMENT_BYTES + 1);
        assert!(!rendered(&error).contains("xxx"));
    }

    #[test]
    fn reader_exit_without_consuming_body_fails_command() {
        let error = read_command_argument(DieAfter { left: 0 }).unwrap_err();
        assert_eq!(error, ArgumentStdinError::Reader(ErrorKind::BrokenPipe));
        let text = rendered(&error);
        assert!(!text.contains("stored"));
        assert!(!text.contains("reader exited"));

        // A prefix followed by the reader dying must not become the argument.
        let error = read_command_argument(DieAfter { left: 8 }).unwrap_err();
        assert_eq!(error, ArgumentStdinError::Reader(ErrorKind::BrokenPipe));
        assert!(!rendered(&error).contains('{'));
    }

    #[test]
    fn argument_stdin_never_reads_approval_even_if_the_answer_would_be_yes() {
        assert_eq!(
            approval_stdin_decision(true, true),
            ApprovalStdinDecision::Deny {
                reason: "capsule command stdin carries the command argument",
            }
        );
        assert_eq!(
            approval_stdin_decision(true, false),
            ApprovalStdinDecision::Deny {
                reason: "capsule command stdin carries the command argument",
            }
        );
        assert_eq!(
            approval_stdin_decision(false, false),
            ApprovalStdinDecision::Deny {
                reason: "capsule command has no interactive approval terminal",
            }
        );
        assert_eq!(
            approval_stdin_decision(false, true),
            ApprovalStdinDecision::ReadTerminal
        );
    }
}
