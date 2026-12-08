//! Private launch identity written before a projection can issue a lease.

use std::{io, path::Path};

pub(super) const RECORD_NAME: &str = "launch-custody.json";

#[derive(serde::Serialize)]
struct LaunchRecord<'a> {
    version: u8,
    projection: uuid::Uuid,
    parent_pid: u32,
    parent_start: &'a str,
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
        parent_start,
    };
    let bytes = serde_json::to_vec(&record).map_err(io::Error::other)?;
    astrid_core::platform_fs::atomic_write_private_file(&root.join(RECORD_NAME), &bytes)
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
}
