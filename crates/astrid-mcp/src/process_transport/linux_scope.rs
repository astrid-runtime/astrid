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

const RECORD_HEADER: [u8; 4] = *b"AMC1";
const RECORD_SIZE: usize = 48;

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
        let reaper = parse_pid(reaper_pid)?;
        let observed = pidfd_open(reaper, PidfdFlags::empty())?;
        let start_ticks = read_start_ticks(reaper)?;
        let status = fs::read(format!("/proc/{}/status", reaper.as_raw_nonzero()))?;
        if !proc_record::has_namespace_pids(&status, &[reaper_pid, 1])
            || proc_record::parent_pid(&status)? != monitor_pid
            || exited(&observed)?
        {
            return Err(io::Error::other(
                "could not bind the live namespace reaper to its monitor",
            ));
        }
        Ok(LinuxContainmentScope {
            view: self,
            reaper,
            start_ticks,
        })
    }
}

impl LinuxContainmentScope {
    /// Encode the exact versioned journal record.
    #[must_use]
    pub fn encode(self) -> [u8; RECORD_SIZE] {
        let mut bytes = [0; RECORD_SIZE];
        bytes[..4].copy_from_slice(&RECORD_HEADER);
        bytes[4..20].copy_from_slice(self.view.boot.as_bytes());
        bytes[20..28].copy_from_slice(&self.view.namespace_device.to_be_bytes());
        bytes[28..36].copy_from_slice(&self.view.namespace_inode.to_be_bytes());
        bytes[36..40].copy_from_slice(&self.reaper.as_raw_nonzero().get().to_be_bytes());
        bytes[40..].copy_from_slice(&self.start_ticks.to_be_bytes());
        bytes
    }

    /// Decode one committed record.
    ///
    /// # Errors
    /// Refuses unknown framing or invalid process identifiers.
    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() != RECORD_SIZE || !bytes.starts_with(&RECORD_HEADER) {
            return Err(invalid_record());
        }
        let bytes = &bytes[4..];
        let (boot, bytes) = next_field(bytes)?;
        let (device, bytes) = next_field(bytes)?;
        let (inode, bytes) = next_field(bytes)?;
        let (pid, bytes) = next_field(bytes)?;
        let (start, _) = next_field(bytes)?;
        let raw_pid = i32::from_be_bytes(*pid);
        if raw_pid <= 0 {
            return Err(invalid_record());
        }
        let reaper = Pid::from_raw(raw_pid).ok_or_else(invalid_record)?;
        Ok(Self {
            view: LinuxProcessView {
                boot: Uuid::from_bytes(*boot),
                namespace_device: u64::from_be_bytes(*device),
                namespace_inode: u64::from_be_bytes(*inode),
            },
            reaper,
            start_ticks: u64::from_be_bytes(*start),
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
    if exited(&observed)? {
        return Ok(None);
    }
    // Keep the pidfd alive through the proc observation and confirm it did
    // not exit while we read the start time by numeric PID.
    let start_ticks = read_start_ticks(pid);
    if exited(&observed)? {
        return Ok(None);
    }
    start_ticks.map(Some)
}

fn next_field<const N: usize>(bytes: &[u8]) -> io::Result<(&[u8; N], &[u8])> {
    bytes.split_first_chunk().ok_or_else(invalid_record)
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
