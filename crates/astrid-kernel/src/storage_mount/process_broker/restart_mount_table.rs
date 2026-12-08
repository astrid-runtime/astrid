//! Read-only native mount-table evidence for restart diagnostics.

use std::{ffi::OsStr, io, os::unix::ffi::OsStrExt as _, path::Path};

#[cfg(target_os = "macos")]
#[path = "restart_mount_table_macos.rs"]
mod macos;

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

    #[cfg(target_os = "macos")]
    pub(super) fn read() -> io::Result<Self> {
        Ok(Self {
            paths: macos::mount_paths()?,
        })
    }

    #[cfg(any(target_os = "linux", test))]
    pub(super) fn parse(bytes: &[u8]) -> io::Result<Self> {
        let mut paths = Vec::new();
        let complete = bytes.strip_suffix(b"\n").ok_or_else(invalid_table)?;
        for line in complete.split(|byte| *byte == b'\n') {
            let mut fields = line.split(|byte| *byte == b' ');
            let id = fields.next().ok_or_else(invalid_table)?;
            let parent = fields.next().ok_or_else(invalid_table)?;
            let device = fields.next().ok_or_else(invalid_table)?;
            let root = fields.next().ok_or_else(invalid_table)?;
            let path = fields.next().ok_or_else(invalid_table)?;
            let options = fields.next().ok_or_else(invalid_table)?;
            if !decimal(id) || !decimal(parent) || !device_number(device) || options.is_empty() {
                return Err(invalid_table());
            }
            decode_path(root)?;
            loop {
                match fields.next() {
                    Some(b"-") => break,
                    Some(field) if !field.is_empty() => {},
                    _ => return Err(invalid_table()),
                }
            }
            for _ in 0..3 {
                if fields.next().is_none_or(<[u8]>::is_empty) {
                    return Err(invalid_table());
                }
            }
            if fields.next().is_some() {
                return Err(invalid_table());
            }
            paths.push(decode_path(path)?);
        }
        if paths.is_empty() {
            return Err(invalid_table());
        }
        Ok(Self { paths })
    }

    pub(super) fn has_mount_in_subtree(&self, root: &Path) -> bool {
        self.paths
            .iter()
            .any(|path| Path::new(OsStr::from_bytes(path)).starts_with(root))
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

#[cfg(any(target_os = "linux", test))]
fn decimal(field: &[u8]) -> bool {
    !field.is_empty() && field.iter().all(u8::is_ascii_digit)
}

#[cfg(any(target_os = "linux", test))]
fn device_number(field: &[u8]) -> bool {
    let mut parts = field.split(|byte| *byte == b':');
    parts.next().is_some_and(decimal) && parts.next().is_some_and(decimal) && parts.next().is_none()
}

#[cfg(any(target_os = "linux", test))]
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

#[cfg(any(target_os = "linux", test))]
fn invalid_table() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid Linux mount table")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "macos")]
    #[test]
    fn native_snapshot_includes_the_root_mount() {
        let snapshot = MountTable::read().unwrap();
        assert_ne!(snapshot.at(Path::new("/")), MountObservation::Absent);
    }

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

        for subtree in [None, Some(true)] {
            assert!(!may_probe_mountpoints(subtree, true, true, None));
            assert!(!may_probe_mountpoints(subtree, true, true, Some(true)));
        }
        for workspace in [false, true] {
            for owner in [false, true] {
                assert_eq!(
                    may_probe_mountpoints(Some(false), workspace, owner, None),
                    workspace && owner
                );
                assert_eq!(
                    may_probe_mountpoints(Some(false), workspace, owner, Some(true)),
                    workspace && owner
                );
                assert!(!may_probe_mountpoints(
                    Some(false),
                    workspace,
                    owner,
                    Some(false)
                ));
            }
        }
    }

    #[test]
    fn subtree_observation_includes_nested_mounts_and_excludes_sibling_prefixes() {
        let table = MountTable::parse(
            concat!(
                "24 1 0:2 / / rw - ext4 /dev/root rw\n",
                "25 24 0:3 / /projections/retained/workspace/nested rw - tmpfs tmpfs rw\n",
                "26 24 0:4 / /projections/other-root rw - tmpfs tmpfs rw\n",
            )
            .as_bytes(),
        )
        .unwrap();
        assert!(table.has_mount_in_subtree(Path::new("/projections/retained")));
        assert!(table.has_mount_in_subtree(Path::new("/projections/other-root")));
        assert!(!table.has_mount_in_subtree(Path::new("/projections/other")));
        assert!(!table.has_mount_in_subtree(Path::new("/projections/retained/owner")));
    }

    #[test]
    fn malformed_rows_cannot_report_absence() {
        assert!(MountTable::parse(b"24 1 0:2 / / rw - ext4 /dev/root rw\ntruncated").is_err());
        assert!(MountTable::parse(b"24 1 0:2 / /unknown\\141 rw - ext4 source rw\n").is_err());
        for malformed in [
            "24 1 0:2 / / rw - ext4 source rw",
            "bad 1 0:2 / / rw - ext4 source rw\n",
            "24 1 0:2 relative / rw - ext4 source rw\n",
            "24 1 0:2 / / rw - ext4 source  rw\n",
            "24 1 0:2 / / rw - ext4 source rw \n",
            "24 1 0:2 / / rw - ext4 source rw\n\n",
        ] {
            assert!(
                MountTable::parse(malformed.as_bytes()).is_err(),
                "{malformed:?}"
            );
        }
        assert!(MountTable::parse(b"").is_err());
    }
}
