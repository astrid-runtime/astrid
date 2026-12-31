//! Read-only native mount-table evidence for restart diagnostics.

use super::restart_mount_lookup::MountRow;
use std::{ffi::OsStr, io, os::unix::ffi::OsStrExt as _, path::Path};

#[cfg(target_os = "macos")]
#[path = "restart_mount_table_macos.rs"]
mod macos;

pub(super) struct MountTable {
    rows: Vec<MountRow>,
}

pub(super) use super::restart_mount_lookup::{MountObservation, ReclaimPaths};

impl MountTable {
    #[cfg(target_os = "linux")]
    pub(super) fn read() -> io::Result<Self> {
        Self::read_linux_with(|source| std::fs::read(source))
    }

    #[cfg(any(target_os = "linux", test))]
    fn read_linux_with(read: impl FnOnce(&str) -> io::Result<Vec<u8>>) -> io::Result<Self> {
        let rows = super::restart_mount_row::read_mount_snapshot(read, invalid_table)?;
        Ok(Self { rows })
    }

    #[cfg(target_os = "macos")]
    pub(super) fn read() -> io::Result<Self> {
        Ok(Self {
            rows: macos::mount_rows()?,
        })
    }

    #[cfg(test)]
    pub(super) fn parse(bytes: &[u8]) -> io::Result<Self> {
        let rows = super::restart_mount_row::decode_mount_table(bytes, invalid_table)?;
        Ok(Self { rows })
    }

    pub(super) fn has_mount_in_subtree(&self, root: &Path) -> bool {
        !self.subtree_has_only_owned_mounts(root, &[])
    }

    /// Return whether every mounted path under the root has an exact owner.
    /// An empty owned set permits only a fully unmounted subtree.
    pub(super) fn subtree_has_only_owned_mounts(&self, root: &Path, owned: &[&Path]) -> bool {
        super::restart_mount_lookup::subtree_has_only_owned_mounts(
            &self.rows,
            |row| in_subtree(row, root.as_os_str().as_bytes()),
            |row| owned.contains(&Path::new(OsStr::from_bytes(&row.path))),
        )
    }

    pub(super) fn reclaim_paths_clear(&self, intent: &Path, original: &Path, moved: &Path) -> bool {
        super::restart_mount_lookup::reclaim_paths_clear(
            &self.rows,
            intent.as_os_str().as_bytes(),
            original.as_os_str().as_bytes(),
            moved.as_os_str().as_bytes(),
            in_subtree,
        )
    }

    pub(super) fn reclaim_mount_boundary(
        &self,
        parent: &Path,
        intent: &Path,
        original: &Path,
        moved: &Path,
        checkpoint: &Path,
    ) -> (bool, bool, bool) {
        super::restart_mount_lookup::reclaim_mount_boundary(
            &self.rows,
            parent.as_os_str().as_bytes(),
            intent.as_os_str().as_bytes(),
            original.as_os_str().as_bytes(),
            moved.as_os_str().as_bytes(),
            checkpoint.as_os_str().as_bytes(),
            in_subtree,
        )
    }

    pub(super) fn check_fresh_reclaim_boundary(
        paths: &ReclaimPaths<&Path>,
        read: impl FnOnce() -> io::Result<Self>,
    ) -> io::Result<()> {
        super::restart_mount_lookup::check_fresh_reclaim_snapshot(
            &ReclaimPaths {
                parent: paths.parent.as_os_str().as_bytes(),
                intent: paths.intent.as_os_str().as_bytes(),
                original: paths.original.as_os_str().as_bytes(),
                moved: paths.moved.as_os_str().as_bytes(),
                checkpoint: paths.checkpoint.as_os_str().as_bytes(),
            },
            || read().map(|table| table.rows),
            in_subtree,
            || io::Error::new(io::ErrorKind::InvalidData, "reclaim mount boundary changed"),
        )
    }

    pub(super) fn at(&self, path: &Path) -> MountObservation {
        super::restart_mount_lookup::observe_mount_path(&self.rows, path.as_os_str().as_bytes())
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
        super::restart_mount_lookup::projection_id(
            &self.rows,
            path.as_os_str().as_bytes(),
            expected.as_bytes(),
        )
        .map(|(id, _)| id)
    }

    /// A shared attachment parent can propagate an unmount to its peers.
    /// Require unambiguous child and parent rows in this snapshot.
    #[cfg(any(target_os = "linux", test))]
    pub(super) fn mount_has_nonshared_parent(&self, mount: std::num::NonZeroU64) -> bool {
        super::restart_mount_lookup::has_nonshared_parent(&self.rows, mount)
    }

    #[cfg(target_os = "macos")]
    pub(super) fn matches_fskit_resource(&self, path: &Path, resource: &Path) -> bool {
        super::restart_mount_lookup::fskit_resource_row(
            &self.rows,
            path.as_os_str().as_bytes(),
            resource.as_os_str().as_bytes(),
        )
        .is_some()
    }
}

fn in_subtree(row: &MountRow, root: &[u8]) -> bool {
    Path::new(OsStr::from_bytes(&row.path)).starts_with(Path::new(OsStr::from_bytes(root)))
}

#[cfg(test)]
fn parse_row(line: &[u8]) -> io::Result<MountRow> {
    super::restart_mount_row::parse_row(line).ok_or_else(invalid_table)
}

#[cfg(test)]
fn parse_mount_id(bytes: &[u8]) -> io::Result<std::num::NonZeroU64> {
    super::restart_mount_number::parse_mount_number(bytes, 0, bytes.len())
        .and_then(std::num::NonZeroU64::new)
        .ok_or_else(invalid_table)
}

#[cfg(test)]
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
    fn reclaim_requires_both_trees_and_the_intent_path_to_be_clear() {
        let clear = |mounted| {
            let table = MountTable::parse(
                format!("25 24 0:3 / {mounted} rw - tmpfs tmpfs rw\n").as_bytes(),
            )
            .unwrap();
            table.reclaim_paths_clear(
                Path::new("/projections/reclaim.intent"),
                Path::new("/projections/root"),
                Path::new("/projections/root.moved"),
            )
        };
        assert!(!clear("/projections/reclaim.intent"));
        assert!(!clear("/projections/root/child"));
        assert!(!clear("/projections/root.moved/child"));
        assert!(clear("/projections/root-sibling/child"));
    }

    #[test]
    fn reclaim_mutation_evidence_keeps_parent_and_checkpoint_distinct() {
        let boundary = |mounted| {
            let table = MountTable::parse(
                format!("25 24 0:3 / {mounted} rw - tmpfs tmpfs rw\n").as_bytes(),
            )
            .unwrap();
            table.reclaim_mount_boundary(
                Path::new("/projections"),
                Path::new("/projections/reclaim.intent"),
                Path::new("/projections/root"),
                Path::new("/projections/root.moved"),
                Path::new("/projections/drained"),
            )
        };
        assert_eq!(boundary("/projections"), (false, true, true));
        assert_eq!(boundary("/projections/reclaim.intent"), (true, false, true));
        assert_eq!(boundary("/projections/drained"), (true, true, false));
        assert_eq!(boundary("/elsewhere"), (true, true, true));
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
        assert_eq!(table.at(Path::new("/test root")), MountObservation::Absent);
        assert_eq!(
            table.at(Path::new("/test root/owner/")),
            MountObservation::Absent
        );
    }

    #[test]
    fn probes_only_when_every_expected_mount_is_absent() {
        use super::super::restart_identity::with_unmounted_projection;

        let mut probes = 0;
        let mut probe = |subtree, workspace, owner, shared| {
            with_unmounted_projection(subtree, workspace, owner, shared, (), |()| probes += 1)
                .is_some()
        };

        for subtree in [None, Some(true)] {
            assert!(!probe(subtree, true, true, None));
            assert!(!probe(subtree, true, true, Some(true)));
        }
        for workspace in [false, true] {
            for owner in [false, true] {
                assert_eq!(
                    probe(Some(false), workspace, owner, None),
                    workspace && owner
                );
                assert_eq!(
                    probe(Some(false), workspace, owner, Some(true)),
                    workspace && owner
                );
                assert!(!probe(Some(false), workspace, owner, Some(false)));
            }
        }
        assert_eq!(probes, 2);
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
        let duplicate_child =
            MountTable::parse(format!("{parent}{target}{target}").as_bytes()).unwrap();
        assert!(!duplicate_child.mount_has_nonshared_parent(id));
        let self_parent = target.replace("25 24", "25 25");
        let table = MountTable::parse(format!("{parent}{self_parent}").as_bytes()).unwrap();
        assert!(!table.mount_has_nonshared_parent(id));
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
        let sibling =
            MountTable::parse(b"27 24 0:4 / /projection-copy/workspace rw - tmpfs tmpfs rw\n")
                .unwrap();
        assert!(!sibling.has_mount_in_subtree(root));
        assert!(sibling.subtree_has_only_owned_mounts(root, &[]));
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
        table.rows.insert(
            0,
            MountRow {
                path: b"/projection/workspace-copy".to_vec(),
                ..row()
            },
        );
        assert!(table.matches_fskit_resource(workspace, resource));
        assert!(!table.matches_fskit_resource(workspace, Path::new("/private/tmp/other/lease")));
        assert!(!table.matches_fskit_resource(Path::new("/projection/owner"), resource));
        table.rows.push(MountRow {
            fskit_source: None,
            ..row()
        });
        assert!(!table.matches_fskit_resource(workspace, resource));
        table.rows.remove(1);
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
            ("shared:7 master:4 shared:8", None),
            ("shared:7  master:4", None),
            ("master:4 ", None),
            (" master:4", None),
            (" ", None),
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
    fn linux_row_binds_restart_observations_to_their_fields() {
        let row = parse_row(
            b"41 37 0:8 / /retained\\040mount rw master:4 shared:9 - fuse.astrid lease-41 rw",
        )
        .unwrap();
        let attachment = row.linux_attachment.unwrap();
        assert_eq!((attachment.id.get(), attachment.parent.get()), (41, 37));
        assert!(attachment.shared);
        assert_eq!(row.path, b"/retained mount");
        assert_eq!(row.fuse_source.as_deref(), Some(b"lease-41".as_slice()));

        for device in [":8", "0:", "0::8", "0:8:", "0:x", "x:8", "08"] {
            let row = format!("41 37 {device} / /retained rw - fuse.astrid lease-41 rw");
            assert!(parse_row(row.as_bytes()).is_err(), "{device}");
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
    fn linux_snapshot_preserves_native_read_errors_and_rejects_malformed_bytes() {
        let error = MountTable::read_linux_with(|path| {
            assert_eq!(path, "/proc/self/mountinfo");
            Err(io::Error::from(io::ErrorKind::PermissionDenied))
        })
        .err()
        .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);

        let malformed = MountTable::read_linux_with(|_| Ok(b"partial row".to_vec()));
        assert_eq!(malformed.err().unwrap().kind(), io::ErrorKind::InvalidData);

        let table = MountTable::read_linux_with(|_| {
            Ok(b"24 1 0:2 / /observed rw - ext4 source rw\n".to_vec())
        })
        .unwrap();
        assert_eq!(table.at(Path::new("/observed")), MountObservation::Mounted);
    }

    #[test]
    fn parsed_snapshot_retains_rows_in_native_order() {
        let table = MountTable::parse(
            concat!(
                "26 24 0:3 / /last rw - ext4 /dev/last rw\n",
                "24 1 0:2 / /first rw shared:7 - ext4 /dev/root rw\n",
                "25 24 0:4 / /middle rw - fuse.astrid lease-25 rw\n",
            )
            .as_bytes(),
        )
        .unwrap();
        let rows: Vec<_> = table
            .rows
            .iter()
            .map(|row| {
                let attachment = row.linux_attachment.as_ref().unwrap();
                (
                    attachment.id.get(),
                    attachment.parent.get(),
                    attachment.shared,
                    row.path.as_slice(),
                    row.fuse_source.as_deref(),
                )
            })
            .collect();
        assert_eq!(
            rows,
            [
                (26, 24, false, b"/last".as_slice(), None),
                (24, 1, true, b"/first".as_slice(), None),
                (
                    25,
                    24,
                    false,
                    b"/middle".as_slice(),
                    Some(b"lease-25".as_slice())
                ),
            ]
        );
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
