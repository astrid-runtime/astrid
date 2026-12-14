//! Read-only native mount-table evidence for restart diagnostics.

use std::{ffi::OsStr, io, os::unix::ffi::OsStrExt as _, path::Path};

#[cfg(target_os = "macos")]
#[path = "restart_mount_table_macos.rs"]
mod macos;

pub(super) struct MountTable {
    rows: Vec<MountRow>,
}

struct MountRow {
    #[cfg(any(target_os = "linux", test))]
    linux_attachment: Option<LinuxAttachment>,
    path: Vec<u8>,
    #[cfg(any(target_os = "linux", test))]
    fuse_source: Option<Vec<u8>>,
    #[cfg(target_os = "macos")]
    fskit_source: Option<Vec<u8>>,
}

#[cfg(any(target_os = "linux", test))]
struct LinuxAttachment {
    id: std::num::NonZeroU64,
    parent: std::num::NonZeroU64,
    shared: bool,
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
            rows: macos::mount_rows()?,
        })
    }

    #[cfg(any(target_os = "linux", test))]
    pub(super) fn parse(bytes: &[u8]) -> io::Result<Self> {
        let rows = super::restart_mount_framing::read_rows(
            bytes,
            |table, lo, hi| parse_row(&table[lo..hi]),
            invalid_table,
        )?;
        Ok(Self { rows })
    }

    pub(super) fn has_mount_in_subtree(&self, root: &Path) -> bool {
        self.rows
            .iter()
            .any(|row| Path::new(OsStr::from_bytes(&row.path)).starts_with(root))
    }

    /// Return whether every mounted path under the root has an exact owner.
    /// An empty owned set permits only a fully unmounted subtree.
    pub(super) fn subtree_has_only_owned_mounts(&self, root: &Path, owned: &[&Path]) -> bool {
        self.rows.iter().all(|row| {
            let path = Path::new(OsStr::from_bytes(&row.path));
            super::restart_identity::may_keep_mount_row(
                path.starts_with(root),
                owned.contains(&path),
            )
        })
    }

    fn at_rows(&self, path: &Path) -> impl Iterator<Item = &MountRow> {
        let bytes = path.as_os_str().as_bytes();
        self.rows.iter().filter(move |row| row.path == bytes)
    }

    pub(super) fn at(&self, path: &Path) -> MountObservation {
        let mut matches = self.at_rows(path);
        match (matches.next(), matches.next()) {
            (None, _) => MountObservation::Absent,
            (Some(_), None) => MountObservation::Mounted,
            (Some(_), Some(_)) => MountObservation::Stacked,
        }
    }

    #[cfg(test)]
    pub(super) fn matches_process_projection(
        &self,
        path: &Path,
        mount: astrid_core::storage_provider::StorageMountId,
    ) -> bool {
        self.process_projection_mount_id(path, mount).is_some()
    }

    /// Identify one unstacked FUSE mount that matches the exact retained lease.
    #[cfg(any(target_os = "linux", test))]
    pub(super) fn process_projection_mount_id(
        &self,
        path: &Path,
        mount: astrid_core::storage_provider::StorageMountId,
    ) -> Option<std::num::NonZeroU64> {
        let expected = astrid_core::storage_filesystem::process_projection_fuse_source(mount);
        let mut rows = self.at_rows(path);
        let row = rows.next();
        super::restart_identity::matches_mount_source(
            row.and_then(|row| row.fuse_source.as_deref()),
            rows.next().is_some(),
            expected.as_bytes(),
        )
        .then_some(row.and_then(|row| {
            row.linux_attachment
                .as_ref()
                .map(|attachment| attachment.id)
        }))
        .flatten()
    }

    /// A shared attachment parent can propagate an unmount to its peers.
    /// Require unambiguous child and parent rows in this snapshot.
    #[cfg(any(target_os = "linux", test))]
    pub(super) fn mount_has_nonshared_parent(&self, mount: std::num::NonZeroU64) -> bool {
        let mut attachments = self
            .rows
            .iter()
            .filter_map(|row| row.linux_attachment.as_ref());
        let Some(attachment) = attachments.find(|row| row.id == mount) else {
            return false;
        };
        let duplicate_child = attachments.any(|row| row.id == mount);
        let mut parents = self
            .rows
            .iter()
            .filter_map(|row| row.linux_attachment.as_ref())
            .filter(|row| row.id == attachment.parent);
        super::restart_identity::permits_nonshared_attachment(
            duplicate_child,
            attachment.parent == attachment.id,
            parents.next().map(|parent| parent.shared),
            parents.next().is_some(),
        )
    }

    #[cfg(target_os = "macos")]
    pub(super) fn matches_fskit_resource(&self, path: &Path, resource: &Path) -> bool {
        let mut rows = self.at_rows(path);
        let source = rows.next().and_then(|row| row.fskit_source.as_deref());
        super::restart_identity::matches_mount_source(
            source,
            rows.next().is_some(),
            resource.as_os_str().as_bytes(),
        )
    }
}

#[cfg(any(target_os = "linux", test))]
fn parse_row(line: &[u8]) -> io::Result<MountRow> {
    let [
        id_end,
        parent_end,
        device_end,
        root_end,
        path_end,
        options_end,
    ] = super::restart_mount_framing::prefix_boundaries(line).ok_or_else(invalid_table)?;
    let id = &line[..id_end];
    let parent = &line[id_end.saturating_add(1)..parent_end];
    let device = &line[parent_end.saturating_add(1)..device_end];
    let root = &line[device_end.saturating_add(1)..root_end];
    let path = &line[root_end.saturating_add(1)..path_end];
    let tail = &line[options_end.saturating_add(1)..];
    let separator =
        super::restart_mount_framing::field_separator(tail).ok_or_else(invalid_table)?;
    let id = parse_mount_id(id)?;
    let parent = parse_mount_id(parent)?;
    if !device_number(device) {
        return Err(invalid_table());
    }
    let root = decode_path(root)?;
    let mut shared = false;
    if separator > 0 {
        let optional = &tail[..separator.saturating_sub(1)];
        let mut start = 0usize;
        for field in optional.split(|byte| *byte == b' ') {
            let end = start.saturating_add(field.len());
            if super::restart_mount_optional::shared_field(optional, start, end)
                .ok_or_else(invalid_table)?
            {
                if shared {
                    return Err(invalid_table());
                }
                shared = true;
            }
            start = end.saturating_add(1);
        }
    }
    let suffix = &tail[separator.saturating_add(2)..];
    let (first, second) =
        super::restart_mount_framing::suffix_boundaries(suffix).ok_or_else(invalid_table)?;
    let filesystem = &suffix[..first];
    let source = &suffix[first.saturating_add(1)..second];
    Ok(MountRow {
        linux_attachment: Some(LinuxAttachment { id, parent, shared }),
        path: decode_path(path)?,
        // Direct kernel and fusermount paths can report different type strings.
        fuse_source: super::restart_snapshot::linux_fuse_root(&root, filesystem)
            .then(|| source.to_vec()),
        #[cfg(target_os = "macos")]
        fskit_source: None,
    })
}

#[cfg(any(target_os = "linux", test))]
fn parse_mount_id(bytes: &[u8]) -> io::Result<std::num::NonZeroU64> {
    super::restart_mount_number::parse_mount_number(bytes, 0, bytes.len())
        .and_then(std::num::NonZeroU64::new)
        .ok_or_else(invalid_table)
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
fn decode_path(encoded: &[u8]) -> io::Result<Vec<u8>> {
    super::restart_mount_path::decode_path(encoded).ok_or_else(invalid_table)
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
    fn descriptor_confirmation_accepts_only_the_selected_mount_id() {
        use super::super::restart_identity::confirm_linux_mount_id;
        use std::num::NonZeroU64;

        let expected = NonZeroU64::new(25).unwrap();
        let different = NonZeroU64::new(26).unwrap();
        assert_eq!(
            confirm_linux_mount_id(Some(expected), || Ok::<_, ()>(expected)),
            Ok(true)
        );
        assert_eq!(
            confirm_linux_mount_id(Some(expected), || Ok::<_, ()>(different)),
            Ok(false)
        );
        assert_eq!(
            confirm_linux_mount_id(Some(expected), || Err("unavailable")),
            Err("unavailable")
        );
        assert_eq!(
            confirm_linux_mount_id(None, || -> Result<_, ()> { panic!("no row") }),
            Ok(false)
        );
    }

    #[test]
    fn initial_mount_capture_keeps_only_the_matching_descriptor() {
        use super::super::restart_identity::capture_linux_mount;
        use std::num::NonZeroU64;

        let mount = NonZeroU64::new(25).unwrap();
        let path = Path::new("/projection/workspace");
        let opened = |selected: &Path| {
            assert_eq!(selected, path);
            Ok::<_, &str>(String::from("retained descriptor"))
        };
        let matched = capture_linux_mount(path, mount, opened, |descriptor| {
            assert_eq!(descriptor, "retained descriptor");
            Ok(mount)
        });
        assert_eq!(matched.unwrap().as_deref(), Some("retained descriptor"));
        assert_eq!(
            capture_linux_mount(path, mount, opened, |_| Ok(NonZeroU64::MIN)),
            Ok(None)
        );
        assert_eq!(
            capture_linux_mount(path, mount, opened, |_| Err("stat failed")),
            Err("stat failed")
        );
        assert_eq!(
            capture_linux_mount(
                path,
                mount,
                |_| Err("open failed"),
                |_: &String| { panic!("no descriptor to inspect") }
            ),
            Err("open failed")
        );
    }

    #[test]
    fn retained_mount_confirmation_requires_every_observation() {
        use super::super::restart_identity::confirms_retained_mount;
        use std::num::NonZeroU64;

        let selected = NonZeroU64::new(25).unwrap();
        let different = NonZeroU64::new(26).unwrap();
        assert!(confirms_retained_mount(
            selected,
            Some(selected),
            true,
            &selected,
            |descriptor| Ok::<_, ()>(*descriptor)
        ));
        assert!(!confirms_retained_mount(
            selected,
            Some(selected),
            true,
            &different,
            |descriptor| Ok::<_, ()>(*descriptor)
        ));
        assert!(!confirms_retained_mount(
            selected,
            Some(selected),
            true,
            &selected,
            |_| Err("unavailable")
        ));
        for (snapshot, nonshared) in [
            (None, true),
            (Some(different), true),
            (Some(selected), false),
        ] {
            assert!(!confirms_retained_mount(
                selected,
                snapshot,
                nonshared,
                &selected,
                |_| -> Result<_, ()> {
                    panic!("must not query the descriptor when the snapshot refuses it")
                }
            ));
        }
    }

    #[test]
    fn detachment_parent_must_be_present_unique_and_nonshared() {
        let id = std::num::NonZeroU64::new(25).unwrap();
        let target = "25 24 0:3 / /projection/workspace rw - fuse.astrid source rw\n";
        for (parent, allowed) in [
            ("24 1 0:2 / / rw - ext4 /dev/root rw\n", true),
            ("24 1 0:2 / / rw shared:7 - ext4 /dev/root rw\n", false),
            ("24 1 0:2 / / rw master:7 - ext4 /dev/root rw\n", true),
            (
                "24 1 0:2 / / rw master:7 shared:9 - ext4 /dev/root rw\n",
                false,
            ),
            ("", false),
        ] {
            let table = MountTable::parse(format!("{parent}{target}").as_bytes()).unwrap();
            assert_eq!(table.mount_has_nonshared_parent(id), allowed);
        }
        let parent = "24 1 0:2 / / rw - ext4 /dev/root rw\n";
        let duplicate = MountTable::parse(format!("{parent}{target}{parent}").as_bytes()).unwrap();
        assert!(!duplicate.mount_has_nonshared_parent(id));
        let malformed = format!("24 1 0:2 / / rw shared:no - ext4 /dev/root rw\n{target}");
        assert!(MountTable::parse(malformed.as_bytes()).is_err());
    }

    #[test]
    fn same_projection_source_at_same_path_can_have_distinct_mount_ids() {
        let mount = astrid_core::storage_provider::StorageMountId::new();
        let path = Path::new("/projection/workspace");
        let snapshot = |id| {
            MountTable::parse(format!(
            "24 1 0:2 / / rw - ext4 /dev/root rw\n{id} 24 0:3 / /projection/workspace rw - fuse.astrid astrid-projection:{mount} rw\n"
        ).as_bytes())
        };
        for id in [25, 26] {
            assert_eq!(
                snapshot(id)
                    .unwrap()
                    .process_projection_mount_id(path, mount),
                std::num::NonZeroU64::new(id),
            );
        }
        assert!(snapshot(0).is_err());
    }

    #[test]
    fn subtree_ownership_refuses_unrecorded_nested_and_sibling_role_mounts() {
        let root = Path::new("/projection");
        let workspace = Path::new("/projection/workspace");
        let rows = "24 1 0:2 / / rw - ext4 /dev/root rw\n25 24 0:3 / /projection/workspace rw - fuse.astrid source rw\n";
        let table = MountTable::parse(rows.as_bytes()).unwrap();
        assert!(table.subtree_has_only_owned_mounts(root, &[workspace]));
        assert!(!table.subtree_has_only_owned_mounts(root, &[]));
        for other in [
            "/projection",
            "/projection/workspace/nested",
            "/projection/owner",
        ] {
            let rows = format!("{rows}26 25 0:4 / {other} rw - tmpfs tmpfs rw\n");
            let table = MountTable::parse(rows.as_bytes()).unwrap();
            assert!(!table.subtree_has_only_owned_mounts(root, &[workspace]));
        }
    }

    #[test]
    fn projection_source_requires_one_exact_fuse_row_and_lease() {
        use astrid_core::storage_provider::StorageMountId;
        let mount = StorageMountId::new();
        let source = format!("astrid-projection:{mount}");
        for (root, filesystem, source, stacked, expected) in [
            ("/", "fuse.astrid", source.as_str(), false, true),
            ("/other", "fuse.astrid", source.as_str(), false, false),
            ("/", "fuse", source.as_str(), false, true),
            ("/", "fuse.astrid", "AOS", false, false),
            ("/", "tmpfs", source.as_str(), false, false),
            ("/", "fuse.astrid", source.as_str(), true, false),
        ] {
            let other = if stacked {
                "27 24 0:4 / /test/workspace rw - tmpfs tmpfs rw\n"
            } else {
                ""
            };
            let rows = format!(
                "24 1 0:2 / / rw - ext4 /dev/root rw\n25 24 0:3 {root} /test/workspace rw - {filesystem} {source} rw\n{other}"
            );
            let table = MountTable::parse(rows.as_bytes()).unwrap();
            assert_eq!(
                table.matches_process_projection(Path::new("/test/workspace"), mount),
                expected
            );
            assert!(
                !table.matches_process_projection(
                    Path::new("/test/workspace"),
                    StorageMountId::new()
                )
            );
            assert!(!table.matches_process_projection(Path::new("/test/owner"), mount));
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn fskit_source_requires_exact_resource_and_unstacked_path() {
        let resource = Path::new("/private/tmp/astrid-mounts-501/lease");
        let workspace = Path::new("/projection/workspace");
        let row = || MountRow {
            path: workspace.as_os_str().as_bytes().to_vec(),
            linux_attachment: None,
            fuse_source: None,
            fskit_source: Some(resource.as_os_str().as_bytes().to_vec()),
        };
        let mut table = MountTable { rows: vec![row()] };
        assert!(table.matches_fskit_resource(workspace, resource));
        assert!(!table.matches_fskit_resource(workspace, Path::new("/private/tmp/other/lease")));
        assert!(!table.matches_fskit_resource(Path::new("/projection/owner"), resource));
        table.rows.push(MountRow {
            fskit_source: None,
            ..row()
        });
        assert!(!table.matches_fskit_resource(workspace, resource));
        table.rows.remove(0);
        assert!(!table.matches_fskit_resource(workspace, resource));
    }

    #[test]
    fn decodes_mount_paths_as_bytes_and_refuses_incomplete_escapes() {
        assert_eq!(
            decode_path(b"/mount\\040point\\011tab\\012line\\134\xff").unwrap(),
            b"/mount point\ttab\nline\\\xff"
        );
        for malformed in [
            b"/truncated\\".as_slice(),
            b"/truncated\\01",
            b"/unknown\\000",
        ] {
            assert!(decode_path(malformed).is_err(), "{malformed:?}");
        }
    }

    #[test]
    fn mount_ids_preserve_decimal_values_and_refuse_invalid_fields() {
        assert_eq!(parse_mount_id(b"00042").unwrap().get(), 42);
        assert_eq!(
            parse_mount_id(b"18446744073709551615").unwrap().get(),
            u64::MAX
        );
        for field in [
            b"".as_slice(),
            b"0",
            b"18446744073709551616",
            b"+42",
            b"42x",
        ] {
            assert!(parse_mount_id(field).is_err(), "{field:?}");
        }
    }

    #[test]
    fn linux_mount_separator_ignores_hyphens_in_fixed_and_optional_fields() {
        let table =
            MountTable::parse(b"24 1 0:2 / /- rw shared:2 optional-hyphen - fuse.astrid AOS rw\n")
                .unwrap();
        assert_eq!(table.rows[0].path, b"/-");
        assert_eq!(
            table.rows[0].fuse_source.as_deref(),
            Some(b"AOS".as_slice())
        );
        assert!(table.rows[0].linux_attachment.as_ref().unwrap().shared);
        assert!(MountTable::parse(b"24 1 0:2 / / rw  - fuse.astrid AOS rw\n").is_err());
    }

    #[test]
    fn mount_source_requires_exactly_three_nonempty_suffix_fields() {
        let table = MountTable::parse(b"24 1 0:2 / / rw - fuse.astrid source rw\n").unwrap();
        assert_eq!(
            table.rows[0].fuse_source.as_deref(),
            Some(b"source".as_slice())
        );
        for suffix in [
            " fuse.astrid source rw",
            "fuse.astrid  rw",
            "fuse.astrid source ",
            "fuse.astrid source rw extra",
        ] {
            let row = format!("24 1 0:2 / / rw - {suffix}\n");
            assert!(MountTable::parse(row.as_bytes()).is_err(), "{suffix:?}");
        }
    }

    #[test]
    fn linux_shared_field_requires_one_exact_nonzero_group() {
        for (fields, expected) in [
            ("xshared:7 master:4", Some(false)),
            ("master:4 shared:7", Some(true)),
            ("shared:7 shared:8", None),
            ("shared:0", None),
            ("shared:", None),
            ("shared:18446744073709551616", None),
        ] {
            let row = format!("24 1 0:2 / / rw {fields} - ext4 /dev/root rw");
            match expected {
                Some(expected) => {
                    let attachment = parse_row(row.as_bytes()).unwrap().linux_attachment.unwrap();
                    assert_eq!(attachment.shared, expected, "{fields}");
                },
                None => assert!(parse_row(row.as_bytes()).is_err(), "{fields}"),
            }
        }
    }

    #[test]
    fn linux_mount_prefix_refuses_a_missing_or_empty_fixed_field() {
        for row in [
            "24 1 0:2 / /  - fuse.astrid AOS rw\n",
            "24 1 0:2  / rw - fuse.astrid AOS rw\n",
            "24 1 0:2 / / rw \n",
            "24 1 0:2 / / - fuse.astrid AOS rw\n",
        ] {
            assert!(MountTable::parse(row.as_bytes()).is_err(), "{row:?}");
        }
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
        assert!(
            MountTable::parse(
                b"24 1 0:2 / / rw - ext4 source rw\n\n25 24 0:3 / /later rw - ext4 source rw\n"
            )
            .is_err()
        );
        assert!(MountTable::parse(b"").is_err());
    }
}
