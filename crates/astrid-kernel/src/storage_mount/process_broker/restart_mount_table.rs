//! Read-only Linux mount-table evidence for restart diagnostics.

use std::{io, os::unix::ffi::OsStrExt as _, path::Path};

pub(super) struct MountTable {
    paths: Vec<Vec<u8>>,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum MountObservation {
    Absent,
    Mounted,
    Stacked,
}

impl MountTable {
    #[cfg(target_os = "linux")]
    pub(super) fn read() -> io::Result<Self> {
        Self::parse(&std::fs::read("/proc/self/mountinfo")?)
    }

    fn parse(bytes: &[u8]) -> io::Result<Self> {
        let mut paths = Vec::new();
        for line in bytes
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
        {
            let mut fields = line.split(|byte| *byte == b' ');
            let path = fields.nth(4).ok_or_else(invalid_table)?;
            let options = fields.next().ok_or_else(invalid_table)?;
            if options.is_empty()
                || !fields.by_ref().any(|field| field == b"-")
                || fields.filter(|field| !field.is_empty()).count() != 3
            {
                return Err(invalid_table());
            }
            paths.push(decode_path(path)?);
        }
        if paths.is_empty() {
            return Err(invalid_table());
        }
        Ok(Self { paths })
    }

    pub(super) fn at(&self, path: &Path) -> MountObservation {
        let bytes = path.as_os_str().as_bytes();
        let mut matches = self
            .paths
            .iter()
            .filter(|candidate| candidate.as_slice() == bytes);
        match (matches.next(), matches.next()) {
            (None, _) => MountObservation::Absent,
            (Some(_), None) => MountObservation::Mounted,
            (Some(_), Some(_)) => MountObservation::Stacked,
        }
    }
}

fn decode_path(mut encoded: &[u8]) -> io::Result<Vec<u8>> {
    if !encoded.starts_with(b"/") {
        return Err(invalid_table());
    }
    let mut path = Vec::with_capacity(encoded.len());
    while let Some((&first, rest)) = encoded.split_first() {
        if first == b'\\' {
            let escaped = match rest.get(..3) {
                Some(b"040") => b' ',
                Some(b"011") => b'\t',
                Some(b"012") => b'\n',
                Some(b"134") => b'\\',
                _ => return Err(invalid_table()),
            };
            path.push(escaped);
            encoded = &rest[3..];
        } else {
            path.push(first);
            encoded = rest;
        }
    }
    Ok(path)
}

fn invalid_table() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid Linux mount table")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_exact_escaped_paths_and_stacked_mounts() {
        let table = MountTable::parse(
            concat!(
                "24 1 0:2 / / rw - ext4 /dev/root rw\n",
                "25 24 0:3 / /test\\040root/workspace rw - fuse.astrid AOS rw\n",
                "26 25 0:4 / /test\\040root/workspace rw - tmpfs tmpfs rw\n",
                "27 24 0:5 / /test\\040root/owner rw - fuse.astrid AOS rw\n",
            )
            .as_bytes(),
        )
        .unwrap();
        assert_eq!(
            table.at(Path::new("/test root/workspace")),
            MountObservation::Stacked
        );
        assert_eq!(
            table.at(Path::new("/test root/owner")),
            MountObservation::Mounted
        );
        assert_eq!(
            table.at(Path::new("/test root/owner-child")),
            MountObservation::Absent
        );
    }

    #[test]
    fn probes_only_when_every_expected_mount_is_absent() {
        use super::super::restart_identity::may_probe_mountpoints;

        for workspace in [false, true] {
            for owner in [false, true] {
                assert_eq!(
                    may_probe_mountpoints(workspace, owner, None),
                    workspace && owner
                );
                assert_eq!(
                    may_probe_mountpoints(workspace, owner, Some(true)),
                    workspace && owner
                );
                assert!(!may_probe_mountpoints(workspace, owner, Some(false)));
            }
        }
    }

    #[test]
    fn malformed_rows_cannot_report_absence() {
        assert!(MountTable::parse(b"24 1 0:2 / / rw - ext4 /dev/root rw\ntruncated").is_err());
        assert!(MountTable::parse(br"24 1 0:2 / /unknown\141 rw - ext4 source rw").is_err());
        assert!(MountTable::parse(b"").is_err());
    }
}
