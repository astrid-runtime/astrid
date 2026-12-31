//! Host observations for a Bubblewrap PID namespace reaper.

use std::fs;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt as _;

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::process::{Pid, PidfdFlags, pidfd_open};
use uuid::Uuid;

#[path = "linux_scope_policy.rs"]
mod policy;
#[path = "linux_scope_proc.rs"]
mod proc_record;

#[path = "linux_scope_wire.rs"]
mod wire;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// The kernel boot and PID namespace observed by the native daemon.
pub struct LinuxProcessView {
    boot: Uuid,
    namespace_device: u64,
    namespace_inode: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// The exact monitored PID namespace reaper recorded before launch.
pub struct LinuxContainmentScope {
    view: LinuxProcessView,
    reaper: Pid,
    start_ticks: u64,
}

impl LinuxProcessView {
    /// Resolve the current process view through the daemon's procfs.
    ///
    /// # Errors
    /// Refuses malformed or inaccessible boot and PID namespace metadata.
    pub fn current() -> io::Result<Self> {
        let status = fs::read("/proc/self/status")?;
        let own_pid = std::process::id();
        if !proc_record::has_namespace_pids(&status, &[own_pid]) {
            return Err(io::Error::other(
                "procfs does not represent the daemon PID namespace",
            ));
        }
        let namespace = fs::metadata("/proc/self/ns/pid")?;
        let value = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
        let boot = Uuid::parse_str(value.trim_ascii())
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        Ok(Self {
            boot,
            namespace_device: namespace.dev(),
            namespace_inode: namespace.ino(),
        })
    }

    /// Pin the exact reaper named by the trusted wrapper before admitting its payload.
    ///
    /// # Errors
    /// Returns an error if the two PIDs cannot be bound to the expected live
    /// monitor and namespace reaper.
    pub fn capture(self, monitor_pid: u32, reaper_pid: u32) -> io::Result<LinuxContainmentScope> {
        self.capture_reaper(monitor_pid, reaper_pid)
            .map(|(scope, _)| scope)
    }

    pub(crate) fn capture_reaper(
        self,
        monitor_pid: u32,
        reaper_pid: u32,
    ) -> io::Result<(LinuxContainmentScope, ReaperExit)> {
        let reaper = parse_pid(reaper_pid)?;
        let observed = pidfd_open(reaper, PidfdFlags::empty())?;
        let start_ticks = read_start_ticks(reaper)?;
        let status = fs::read(format!("/proc/{}/status", reaper.as_raw_nonzero()))?;
        let namespace_matches = proc_record::has_namespace_pids(&status, &[reaper_pid, 1]);
        let observed_parent = namespace_matches
            .then(|| proc_record::parent_pid(&status))
            .transpose()?;
        let (start_ticks, observed) = policy::bind_reaper(
            observed,
            start_ticks,
            monitor_pid,
            namespace_matches,
            observed_parent,
            io::Error::other("could not bind the live namespace reaper to its monitor"),
            exited,
        )?;
        Ok((
            LinuxContainmentScope {
                view: self,
                reaper,
                start_ticks,
            },
            ReaperExit(observed),
        ))
    }
}

pub(crate) struct ReaperExit(OwnedFd);

impl ReaperExit {
    pub(crate) async fn wait(self) -> io::Result<()> {
        use tokio::io::{Interest, unix::AsyncFd};

        let process = AsyncFd::with_interest(self.0, Interest::READABLE)?;
        process
            .async_io(Interest::READABLE, |fd| {
                if exited(fd)? {
                    Ok(())
                } else {
                    Err(io::ErrorKind::WouldBlock.into())
                }
            })
            .await
    }
}

impl LinuxContainmentScope {
    /// Encode the exact versioned journal record.
    #[must_use]
    pub fn encode(self) -> [u8; wire::SIZE] {
        wire::pack(&wire::Fields {
            boot: *self.view.boot.as_bytes(),
            device: self.view.namespace_device.to_be_bytes(),
            inode: self.view.namespace_inode.to_be_bytes(),
            pid: self.reaper.as_raw_nonzero().get().to_be_bytes(),
            ticks: self.start_ticks.to_be_bytes(),
        })
    }

    /// Decode one committed record.
    /// # Errors
    /// Refuses unknown framing or invalid process identifiers.
    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        let fields = wire::unpack(bytes).ok_or_else(invalid_record)?;
        let reaper = Pid::from_raw(i32::from_be_bytes(fields.pid)).ok_or_else(invalid_record)?;
        Ok(Self {
            view: LinuxProcessView {
                boot: Uuid::from_bytes(fields.boot),
                namespace_device: u64::from_be_bytes(fields.device),
                namespace_inode: u64::from_be_bytes(fields.inode),
            },
            reaper,
            start_ticks: u64::from_be_bytes(fields.ticks),
        })
    }

    /// Determine whether the exact recorded reaper has exited.
    ///
    /// # Errors
    /// Refuses a foreign PID namespace within the same boot or uncertain OS evidence.
    pub fn quiescent(self, current: LinuxProcessView) -> io::Result<bool> {
        policy::quiescent(
            self.view.boot == current.boot,
            self.view == current,
            self.reaper,
            self.start_ticks,
            io::Error::other("containment was recorded in a different PID namespace"),
            observe_reaper,
        )
    }
}

fn observe_reaper(pid: Pid) -> io::Result<Option<u64>> {
    let observed = match pidfd_open(pid, PidfdFlags::empty()) {
        Ok(observed) => observed,
        Err(rustix::io::Errno::SRCH) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    // Keep the pidfd alive through the proc observation and confirm it did
    // not exit while we read the start time by numeric PID.
    policy::sample_live_ticks(&mut ProcfsReaper, &observed, pid)
}

struct ProcfsReaper;

impl policy::ReaperObservation<OwnedFd, Pid, io::Error> for ProcfsReaper {
    fn poll(&mut self, descriptor: &OwnedFd) -> io::Result<bool> {
        exited(descriptor)
    }

    fn read(&mut self, pid: Pid) -> io::Result<u64> {
        read_start_ticks(pid)
    }
}

fn invalid_record() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid native containment record",
    )
}

fn parse_pid(value: u32) -> io::Result<Pid> {
    let raw = i32::try_from(value).map_err(io::Error::other)?;
    Pid::from_raw(raw)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid monitor reaper PID"))
}

fn read_start_ticks(pid: Pid) -> io::Result<u64> {
    let stat = fs::read(format!("/proc/{}/stat", pid.as_raw_nonzero()))?;
    proc_record::start_ticks(&stat, pid.as_raw_nonzero().get().cast_unsigned())
}

fn exited(owned: &OwnedFd) -> io::Result<bool> {
    let mut fds = [PollFd::new(owned, PollFlags::IN)];
    poll(
        &mut fds,
        Some(&Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        }),
    )?;
    let observed = fds[0].revents();
    if observed
        .difference(PollFlags::IN | PollFlags::HUP)
        .is_empty()
    {
        Ok(!observed.is_empty())
    } else {
        Err(io::Error::other("unexpected pidfd poll events"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn codec_preserves_the_exact_record_and_rejects_unknown_shapes() {
        let record = LinuxContainmentScope {
            view: LinuxProcessView {
                boot: Uuid::from_u128(7),
                namespace_device: 19,
                namespace_inode: 103,
            },
            reaper: Pid::from_raw(213).unwrap(),
            start_ticks: u64::MAX,
        };
        let bytes = record.encode();
        assert_eq!(LinuxContainmentScope::decode(&bytes).unwrap(), record);
        assert!(LinuxContainmentScope::decode(&bytes[..47]).is_err());
        let mut bad = bytes;
        bad[3] = b'2';
        assert!(LinuxContainmentScope::decode(&bad).is_err());
        bad = bytes;
        bad[36..40].fill(0);
        assert!(LinuxContainmentScope::decode(&bad).is_err());
        bad[36..40].fill(255);
        assert!(LinuxContainmentScope::decode(&bad).is_err());
    }

    #[tokio::test]
    async fn cleanup_receipt_waits_for_bound_reaper_after_wrapper_exit() {
        use crate::process_transport::OwnedProcessTransport;
        use crate::server_process::wrap_process_tree;
        use std::cell::RefCell;
        use std::time::Duration;

        let mut reaper = tokio::process::Command::new("/bin/sleep")
            .arg("30")
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let reaper_fd = pidfd_open(
            parse_pid(reaper.id().unwrap()).unwrap(),
            PidfdFlags::empty(),
        )
        .unwrap();
        let wrapper = RefCell::new(None);
        let (transport, ()) = OwnedProcessTransport::new_observed_with_admission(
            wrap_process_tree(tokio::process::Command::new("/bin/cat")),
            |_| {},
            |pid, _, admission| {
                let wrapper_fd = pidfd_open(parse_pid(pid.unwrap())?, PidfdFlags::empty())?;
                wrapper.replace(Some(ReaperExit(wrapper_fd)));
                admission.bind_reaper(ReaperExit(reaper_fd))
            },
        )
        .unwrap();
        let receipt = transport.termination();
        drop(transport);
        tokio::time::timeout(Duration::from_secs(6), wrapper.into_inner().unwrap().wait())
            .await
            .unwrap()
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(50), receipt.wait())
                .await
                .is_err(),
            "wrapper exit acknowledged cleanup of a live reaper"
        );
        reaper.kill().await.unwrap();
        tokio::time::timeout(Duration::from_secs(6), receipt.wait())
            .await
            .unwrap()
            .unwrap();
    }

    #[test]
    fn observes_owned_process_and_its_exit() {
        let view = LinuxProcessView::current().unwrap();
        let mut child = Command::new("/bin/sleep").arg("30").spawn().unwrap();
        let pid = Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap();
        let start_ticks = read_start_ticks(pid).unwrap();
        let record = LinuxContainmentScope {
            view,
            reaper: pid,
            start_ticks,
        };
        let live = record.quiescent(view);
        let mut false_namespace = view;
        false_namespace.namespace_inode ^= 1;
        let wrong_view = record.quiescent(false_namespace);
        let different_generation = LinuxContainmentScope {
            start_ticks: start_ticks ^ 1,
            ..record
        }
        .quiescent(view);
        child.kill().unwrap();
        child.wait().unwrap();

        assert!(!live.unwrap());
        assert!(wrong_view.is_err());
        assert!(different_generation.unwrap());
        assert!(record.quiescent(view).unwrap());
    }
}
