//! Consume exactly one pre-protocol acknowledgment on the gate's stdout.

use std::io;
use std::os::fd::BorrowedFd;
use std::time::Instant;

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::Errno;

use crate::process_transport::launch_release_policy::{GateReady, accept_ready};

pub(super) fn read(stdout: BorrowedFd<'_>, deadline: Instant) -> io::Result<GateReady> {
    let timed_out = || io::Error::new(io::ErrorKind::TimedOut, "native launch gate not ready");
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(timed_out());
        }
        let timeout = Timespec::try_from(remaining).map_err(io::Error::other)?;
        let mut fds = [PollFd::new(&stdout, PollFlags::IN)];
        match poll(&mut fds, Some(&timeout)) {
            Ok(0) | Err(Errno::INTR) => continue,
            Err(error) => return Err(error.into()),
            Ok(_) if !fds[0].revents().intersects(PollFlags::IN | PollFlags::HUP) => {
                return Err(io::Error::other("native launch gate stdout failed"));
            },
            Ok(_) => {},
        }
        let mut byte = [0];
        match rustix::io::read(stdout, &mut byte) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "native launch gate exited before acknowledging its payload",
                ));
            },
            Ok(_) if Instant::now() >= deadline => return Err(timed_out()),
            Ok(_) => {
                return accept_ready(
                    byte[0],
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid native gate acknowledgment",
                    ),
                );
            },
            Err(Errno::INTR | Errno::AGAIN) => {},
            Err(error) => return Err(error.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::LINUX_LAUNCH_READY;
    use std::io::{Read as _, Write as _};
    use std::os::fd::AsFd as _;
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    fn deadline() -> Instant {
        Instant::now().checked_add(Duration::from_secs(1)).unwrap()
    }

    #[test]
    fn consumes_only_the_acknowledgment() {
        let (mut reader, mut writer) = UnixStream::pair().unwrap();
        writer.write_all(&[LINUX_LAUNCH_READY, b'{']).unwrap();
        assert!(read(reader.as_fd(), deadline()).is_ok());
        let mut remaining = [0];
        reader.read_exact(&mut remaining).unwrap();
        assert_eq!(remaining, [b'{']);
    }

    #[test]
    fn refuses_wrong_missing_and_expired_acknowledgments() {
        let (reader, mut writer) = UnixStream::pair().unwrap();
        writer.write_all(&[0]).unwrap();
        assert!(matches!(
            read(reader.as_fd(), deadline()),
            Err(error) if error.kind() == io::ErrorKind::InvalidData
        ));
        writer.write_all(&[LINUX_LAUNCH_READY]).unwrap();
        assert!(matches!(
            read(reader.as_fd(), Instant::now()),
            Err(error) if error.kind() == io::ErrorKind::TimedOut
        ));
        assert!(read(reader.as_fd(), deadline()).is_ok());
        drop(writer);
        assert!(matches!(
            read(reader.as_fd(), deadline()),
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof
        ));
    }
}
