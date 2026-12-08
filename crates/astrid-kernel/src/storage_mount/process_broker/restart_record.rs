//! Private launch identity written before a projection can issue a lease.

use std::{io, path::Path};

pub(super) const RECORD_NAME: &str = "launch-custody.json";

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct LaunchRecord {
    version: u8,
    projection: uuid::Uuid,
    parent_pid: u32,
    parent_start: String,
}

pub(super) fn record_launch(
    root: &Path,
    projection: uuid::Uuid,
    parent_pid: u32,
    parent_start: &str,
) -> io::Result<()> {
    let record = LaunchRecord {
        version: 1,
        projection,
        parent_pid,
        parent_start: parent_start.to_owned(),
    };
    let bytes = serde_json::to_vec(&record).map_err(io::Error::other)?;
    astrid_core::platform_fs::atomic_write_private_file(&root.join(RECORD_NAME), &bytes)
}

/// Inspect surviving launch records while native boot owns the home singleton.
/// Resource removal requires separate provider and filesystem evidence.
pub(crate) fn inspect_previous_launches(run: &Path) {
    let directory = run.join("process-storage");
    let inspect = || -> io::Result<()> {
        match astrid_core::platform_fs::validate_private_directory(&directory) {
            Ok(()) => {},
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        }
        for entry in std::fs::read_dir(&directory)? {
            let root = entry?.path();
            match read_launch(&root) {
                Ok(record) => tracing::warn!(
                    projection = %record.projection,
                    parent_pid = record.parent_pid,
                    "Found a retained process projection launch at startup"
                ),
                Err(error) => tracing::warn!(
                    %error,
                    root = %root.display(),
                    "Preserving an unclassified process projection entry"
                ),
            }
        }
        Ok(())
    };
    if let Err(error) = inspect() {
        tracing::warn!(%error, "Cannot inspect previous process projection launches");
    }
}

fn read_launch(root: &Path) -> io::Result<LaunchRecord> {
    const MAX_RECORD_BYTES: u64 = 4096;
    let Some(name) = root.file_name().and_then(std::ffi::OsStr::to_str) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing projection name",
        ));
    };
    let projection = uuid::Uuid::parse_str(name)
        .ok()
        .filter(|id| id.simple().to_string() == name)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid projection directory name",
            )
        })?;
    astrid_core::platform_fs::validate_private_directory(root)?;
    let bytes = astrid_core::platform_fs::read_private_file_bytes(
        &root.join(RECORD_NAME),
        MAX_RECORD_BYTES,
    )?;
    let record: LaunchRecord = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
    if record.version != 1
        || record.projection != projection
        || record.parent_pid <= 1
        || record.parent_start.is_empty()
        || record.parent_start.chars().any(char::is_control)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "projection launch record identity mismatch",
        ));
    }
    Ok(record)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_reopens_with_the_exact_projection_and_parent() {
        let directory = tempfile::tempdir().unwrap();
        let projection = uuid::Uuid::new_v4();
        let root = directory.path().join(projection.simple().to_string());
        astrid_core::platform_fs::ensure_private_directory(&root).unwrap();

        record_launch(&root, projection, 42, "start-instance").unwrap();

        let path = root.join(RECORD_NAME);
        astrid_core::platform_fs::validate_private_file(&path).unwrap();
        let reopened: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert_eq!(
            reopened,
            serde_json::json!({
                "version": 1,
                "projection": projection,
                "parent_pid": 42,
                "parent_start": "start-instance",
            })
        );
    }
    #[test]
    fn reader_refuses_foreign_or_unknown_records_without_cleanup() {
        let directory = tempfile::tempdir().unwrap();
        let projection = uuid::Uuid::new_v4();
        let root = directory.path().join(projection.simple().to_string());
        astrid_core::platform_fs::ensure_private_directory(&root).unwrap();

        let missing = read_launch(&root);
        assert!(matches!(missing, Err(error) if error.kind() == io::ErrorKind::NotFound));
        record_launch(&root, uuid::Uuid::new_v4(), 42, "start-instance").unwrap();
        assert!(read_launch(&root).is_err());
        record_launch(&root, projection, 42, "start-instance").unwrap();
        assert_eq!(read_launch(&root).unwrap().projection, projection);
        assert!(root.is_dir());
    }
    #[cfg(unix)]
    #[test]
    fn reader_refuses_redirected_and_oversized_records() {
        let directory = tempfile::tempdir().unwrap();
        let projection = uuid::Uuid::new_v4();
        let root = directory.path().join(projection.simple().to_string());
        astrid_core::platform_fs::ensure_private_directory(&root).unwrap();
        let record = root.join(RECORD_NAME);
        let outside = directory.path().join("outside");
        std::fs::write(&outside, b"untrusted").unwrap();
        std::os::unix::fs::symlink(outside, &record).unwrap();
        assert!(read_launch(&root).is_err());
        std::fs::remove_file(&record).unwrap();
        astrid_core::platform_fs::atomic_write_private_file(&record, &[b' '; 4097]).unwrap();
        assert!(
            matches!(read_launch(&root), Err(error) if error.kind() == io::ErrorKind::InvalidData)
        );
    }
}
