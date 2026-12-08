//! Durable reclaim intent lives beside the projection so it survives root retirement.

use super::LaunchRecord;
use astrid_core::platform_fs::{self, PrivateProjectionInspection};
use std::{ffi::OsStr, io, path::Path};

const PREFIX: &str = ".reclaim-";
const SUFFIX: &str = ".json";
const MAX_INTENT_BYTES: u64 = 4096;

pub(super) fn name(projection: uuid::Uuid) -> String {
    format!("{PREFIX}{}{SUFFIX}", projection.simple())
}

pub(super) fn is_intent_name(name: &OsStr) -> bool {
    let Some(value) = name
        .to_str()
        .and_then(|value| value.strip_prefix(PREFIX))
        .and_then(|value| value.strip_suffix(SUFFIX))
    else {
        return false;
    };
    uuid::Uuid::parse_str(value).is_ok_and(|id| id.simple().to_string() == value)
}

pub(super) fn persist(directory: &Path, record: &LaunchRecord) -> io::Result<()> {
    let leaf = name(record.projection);
    let relative = Path::new(&leaf);
    let path = directory.join(relative);
    let expected = serde_json::to_vec(record).map_err(io::Error::other)?;
    let inspection = PrivateProjectionInspection::try_open(directory)?;
    let writer = inspection.open_writer()?;
    match platform_fs::read_private_file_with_directory_identity(&path, MAX_INTENT_BYTES) {
        Ok((_, existing)) if existing == expected => writer.sync(),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "reclaim intent differs",
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => writer.write(relative, &expected),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage_mount::process_broker::restart_record::{
        read_launch, record_launch, tests::prepare_test_layout,
    };

    #[test]
    fn reclaim_intent_survives_projection_rename_and_refuses_changed_record() {
        let temporary = tempfile::tempdir().unwrap();
        let directory = temporary.path().join("process-storage");
        platform_fs::ensure_private_directory(&directory).unwrap();
        let projection = uuid::Uuid::new_v4();
        let root = directory.join(projection.simple().to_string());
        platform_fs::ensure_private_directory(&root).unwrap();
        record_launch(&root, projection, 42, "daemon", &prepare_test_layout(&root)).unwrap();
        let mut record = read_launch(&root).unwrap();
        persist(&directory, &record).unwrap();
        persist(&directory, &record).unwrap();
        let renamed = directory.join("retained");
        std::fs::rename(&root, &renamed).unwrap();
        let path = directory.join(name(projection));
        let content = std::fs::read(&path).unwrap();
        record.parent_start = "replacement".to_owned();
        assert_eq!(
            persist(&directory, &record).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(std::fs::read(path).unwrap(), content);
        assert!(renamed.join(super::super::RECORD_NAME).is_file());
    }
}
