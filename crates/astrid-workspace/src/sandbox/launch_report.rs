//! Dedicated control stream for the trusted Bubblewrap launch observation.

use std::io::{self, Read as _};
use std::num::NonZeroU32;
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};

// The upstream report names one child PID and a fixed set of Linux namespaces.
const MAX_REPORT_BYTES: usize = 4096;

#[derive(serde::Deserialize)]
struct ChildReport {
    #[serde(rename = "child-pid")]
    pid: NonZeroU32,
}

/// The private read endpoint of one packaged Bubblewrap invocation.
pub struct LinuxSandboxLaunchReport(UnixStream);

impl LinuxSandboxLaunchReport {
    #[cfg(target_os = "linux")]
    pub(super) fn new(stream: UnixStream) -> Self {
        Self(stream)
    }

    /// Read the reported reaper PID within a single deadline.
    ///
    /// Drop the parent command after spawn to close its copy of the writer.
    ///
    /// # Errors
    /// Refuses malformed, oversized or incomplete reports and expired deadlines.
    pub fn reaper_pid(self, timeout: Duration) -> io::Result<NonZeroU32> {
        let mut stream = self.0;
        stream.set_nonblocking(true)?;
        let deadline = Instant::now().checked_add(timeout).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid launch deadline")
        })?;
        let mut bytes = [0; MAX_REPORT_BYTES + 1];
        let mut received = 0usize;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "no complete Bubblewrap launch report",
                ));
            }
            let timeout = Timespec::try_from(remaining).map_err(io::Error::other)?;
            {
                let mut fds = [PollFd::new(&stream, PollFlags::IN)];
                match poll(&mut fds, Some(&timeout)) {
                    Ok(0) | Err(rustix::io::Errno::INTR) => continue,
                    Ok(_) if fds[0].revents().intersects(PollFlags::IN | PollFlags::HUP) => {},
                    Ok(_) => return Err(io::Error::other("Bubblewrap report stream failed")),
                    Err(error) => return Err(error.into()),
                }
            }
            let count = match stream.read(&mut bytes[received..]) {
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                    ) =>
                {
                    continue;
                },
                outcome => outcome?,
            };
            if count == 0 {
                break;
            }
            received = received.strict_add(count);
            if received > MAX_REPORT_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "oversized Bubblewrap launch report",
                ));
            }
        }
        serde_json::from_slice::<ChildReport>(&bytes[..received])
            .map(|report| report.pid)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    fn read(bytes: &[u8]) -> io::Result<NonZeroU32> {
        let (receiving, mut writing) = UnixStream::pair().unwrap();
        writing.write_all(bytes).unwrap();
        drop(writing);
        LinuxSandboxLaunchReport(receiving).reaper_pid(Duration::from_secs(1))
    }

    #[test]
    fn accepts_the_reported_pid_and_ignores_namespace_metadata() {
        let result = read(br#"{"child-pid":1927,"pid-namespace":4026533899}"#).unwrap();
        assert_eq!(result.get(), 1927);
    }

    #[test]
    fn refuses_missing_duplicate_or_nonpositive_reaper_fields() {
        for input in [
            &b"{}"[..],
            br#"{"child-pid":1,"child-pid":2}"#,
            br#"{"child-pid":0}"#,
            br#"{"child-pid":-1}"#,
            br#"{"child-pid":6"#,
        ] {
            assert_eq!(read(input).unwrap_err().kind(), io::ErrorKind::InvalidData);
        }
    }

    #[test]
    fn rejects_oversized_reports_and_enforces_a_deadline() {
        assert_eq!(
            read(&[b' '; MAX_REPORT_BYTES + 1]).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        let (receiving, _writer) = UnixStream::pair().unwrap();
        assert_eq!(
            LinuxSandboxLaunchReport(receiving)
                .reaper_pid(Duration::ZERO)
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
    }
}
