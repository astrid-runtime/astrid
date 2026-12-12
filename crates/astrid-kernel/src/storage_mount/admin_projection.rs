//! Keep acknowledged administrative edits in the live runtime projection.
//!
//! Shutdown packs that projection back into the volume. Without write-through,
//! a successful system-owner edit would be overwritten by old host bytes.
//! Principal/fleet mounts never enter this path. Directory capabilities confine
//! every host operation to the already-selected runtime root.

#[cfg(test)]
use super::StorageFilesystemEntryKindV1;
use super::filesystem::CallbackFilesystem;
use super::{
    AstridFilesystem, FilesystemEntryKind, FilesystemError, FilesystemPath, Path, StateOwner,
    StorageFilesystemOperationV1, StorageFilesystemSuccessV1, execute_blocking, io,
};
use astrid_storage::SystemProjectionMutation;
use cap_std::fs::{Dir, OpenOptions};
use std::io::Write;

mod commit;

#[cfg(test)]
pub(super) const INTERRUPT_AFTER_LOGICAL_EDIT: &str = "ASTRID_TEST_SYSTEM_MOUNT_INTERRUPTED";
#[cfg(test)]
pub(super) const INTERRUPTED: i32 = 76;

pub(super) fn execute(
    home: &astrid_core::dirs::AstridHome,
    store: &astrid_storage::RuntimePrincipalStore,
    operation: StorageFilesystemOperationV1,
) -> Result<StorageFilesystemSuccessV1, FilesystemError> {
    let directory = Dir::open_ambient_dir(home.root(), cap_std::ambient_authority())
        .map_err(|error| host_error(&error))?;
    let filesystem = AstridFilesystem::new(store.content(), StateOwner::System);
    let edit =
        commit::bind(&operation, |path| BoundPath::open(&directory, path)).ok_or_else(|| {
            FilesystemError::Staging("administrative projection requires a mutation".into())
        })??;
    let removal_kind = match &edit {
        commit::Edit::Remove(path) => Some(filesystem.stat(&path.logical)?.kind()),
        _ => None,
    };
    let mutation = match &edit {
        commit::Edit::Replace(path) => {
            Some(SystemProjectionMutation::ReplaceFile(path.logical.as_str()))
        },
        commit::Edit::CreateDirectory(path) => Some(SystemProjectionMutation::CreateDirectory(
            path.logical.as_str(),
        )),
        commit::Edit::Remove(path) => Some(
            match removal_kind.ok_or_else(|| {
                FilesystemError::Staging("missing system mount removal kind".into())
            })? {
                FilesystemEntryKind::File => {
                    SystemProjectionMutation::RemoveFile(path.logical.as_str())
                },
                FilesystemEntryKind::Directory => {
                    SystemProjectionMutation::RemoveDirectory(path.logical.as_str())
                },
            },
        ),
        commit::Edit::Rename { from, to } if from.logical != to.logical => {
            let StorageFilesystemOperationV1::Rename { replace, .. } = &operation else {
                return Err(FilesystemError::Staging(
                    "system mount rename operation changed".into(),
                ));
            };
            Some(SystemProjectionMutation::Rename {
                source: from.logical.as_str(),
                target: to.logical.as_str(),
                directory: filesystem.stat(&from.logical)?.kind() == FilesystemEntryKind::Directory,
                replace: *replace,
            })
        },
        commit::Edit::Rename { .. } => None,
    };
    let intent = store
        .begin_runtime_projection_edit(home, mutation)
        .map_err(|error| FilesystemError::Staging(error.to_string()))?;
    let staging = intent.staging_scope();
    #[cfg(test)]
    let is_rename = matches!(&operation, StorageFilesystemOperationV1::Rename { .. });
    commit::apply(
        (operation, edit),
        |(operation, edit)| {
            #[cfg(test)]
            let interrupt = interrupt_requested(&operation);
            let result = execute_blocking(&filesystem, operation)?;
            #[cfg(test)]
            if interrupt {
                filesystem.sync()?;
                std::process::exit(INTERRUPTED);
            }
            Ok((edit, result))
        },
        |(edit, result)| {
            if !intent
                .apply_rename()
                .map_err(|error| FilesystemError::Staging(error.to_string()))?
            {
                apply_host_edit(edit, &filesystem, staging, removal_kind)?;
            }
            #[cfg(test)]
            if std::env::var(INTERRUPT_AFTER_LOGICAL_EDIT).as_deref() == Ok("rename-file-host")
                && is_rename
            {
                std::process::exit(INTERRUPTED);
            }
            Ok(result)
        },
        |result| {
            intent
                .publish()
                .map_err(|error| FilesystemError::Staging(error.to_string()))?;
            Ok(result)
        },
    )
}

#[cfg(test)]
fn interrupt_requested(operation: &StorageFilesystemOperationV1) -> bool {
    let label = std::env::var(INTERRUPT_AFTER_LOGICAL_EDIT).ok();
    matches!(
        (operation, label.as_deref()),
        (StorageFilesystemOperationV1::Write { .. }, Some("write"))
            | (
                StorageFilesystemOperationV1::Create {
                    kind: StorageFilesystemEntryKindV1::Directory,
                    ..
                },
                Some("mkdir")
            )
            | (
                StorageFilesystemOperationV1::Remove { .. },
                Some("unlink" | "rmdir")
            )
            | (
                StorageFilesystemOperationV1::Rename { .. },
                Some("rename-file" | "rename-dir")
            )
    )
}

fn apply_host_edit(
    edit: commit::Edit<BoundPath>,
    filesystem: &impl CallbackFilesystem,
    staging: Option<astrid_core::platform_fs::StagingScope>,
    removal_kind: Option<FilesystemEntryKind>,
) -> Result<(), FilesystemError> {
    match edit {
        commit::Edit::Replace(path) => {
            let staging = staging.ok_or_else(|| {
                FilesystemError::Staging("missing system mount file intent".into())
            })?;
            project_file(&path, filesystem, staging)
        },
        commit::Edit::CreateDirectory(path) => {
            path.parent
                .create_dir(&path.leaf)
                .map_err(|error| host_error(&error))?;
            sync_directory(&path.parent)
        },
        commit::Edit::Remove(path) => {
            let result = match removal_kind {
                Some(FilesystemEntryKind::Directory) => path.parent.remove_dir(&path.leaf),
                Some(FilesystemEntryKind::File) => path.parent.remove_file(&path.leaf),
                None => {
                    return Err(FilesystemError::Staging(
                        "missing system mount removal kind".into(),
                    ));
                },
            };
            match result {
                Ok(()) => {},
                Err(error) if error.kind() == io::ErrorKind::NotFound => {},
                Err(error) => return Err(host_error(&error)),
            }
            sync_directory(&path.parent)
        },
        commit::Edit::Rename { from, to } => {
            from.parent
                .rename(&from.leaf, &to.parent, &to.leaf)
                .map_err(|error| host_error(&error))?;
            sync_directory(&to.parent)?;
            sync_directory(&from.parent)
        },
    }
}

struct BoundPath {
    logical: FilesystemPath,
    parent: Dir,
    leaf: String,
}

impl BoundPath {
    fn open(directory: &Dir, path: &str) -> Result<Self, FilesystemError> {
        let logical = FilesystemPath::new(path)?;
        if !astrid_storage::system_projection_path_allowed(path) {
            return Err(FilesystemError::InvalidPath(path.to_owned()));
        }
        let (prefix, leaf) = path.rsplit_once('/').unwrap_or(("", path));
        let mut parent = directory.try_clone().map_err(|error| host_error(&error))?;
        if !prefix.is_empty() {
            for component in prefix.split('/') {
                let name = native_leaf(&parent, component)?;
                let opened = cap_primitives::fs::open_dir_nofollow(&parent.into_std_file(), name)
                    .map_err(|error| host_error(&error))?;
                parent = Dir::from_std_file(opened);
            }
        }
        native_leaf(&parent, leaf)?;
        match parent.symlink_metadata(leaf) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(FilesystemError::InvalidPath(path.to_owned()));
            },
            Ok(_) => {},
            Err(error) if error.kind() == io::ErrorKind::NotFound => {},
            Err(error) => return Err(host_error(&error)),
        }
        Ok(Self {
            logical,
            parent,
            leaf: leaf.to_owned(),
        })
    }
}

fn native_leaf<'a>(directory: &Dir, spelling: &'a str) -> Result<&'a Path, FilesystemError> {
    let path = Path::new(spelling);
    let mut components = path.components();
    if let Some(std::path::Component::Normal(name)) = components.next()
        && name == path.as_os_str()
        && components.next().is_none()
        && (!cfg!(windows) || (!spelling.contains(':') && !spelling.ends_with(['.', ' '])))
    {
        check_existing_spelling(directory, path)?;
        return Ok(path);
    }
    Err(FilesystemError::InvalidPath(spelling.to_owned()))
}

/// Existing entries must use the exact name returned by their pinned parent.
/// Metadata lookups can also resolve aliases on case-insensitive volumes.
fn check_existing_spelling(directory: &Dir, name: &Path) -> Result<(), FilesystemError> {
    match directory.symlink_metadata(name) {
        Ok(_) => {
            for entry in directory.entries().map_err(|error| host_error(&error))? {
                let entry = entry.map_err(|error| host_error(&error))?;
                if entry.file_name() == name.as_os_str() {
                    return Ok(());
                }
            }
            Err(FilesystemError::InvalidPath(name.display().to_string()))
        },
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(host_error(&error)),
    }
}

fn project_file(
    path: &BoundPath,
    filesystem: &impl CallbackFilesystem,
    staging: astrid_core::platform_fs::StagingScope,
) -> Result<(), FilesystemError> {
    let length = filesystem.stat(&path.logical)?.logical_bytes();
    let bytes = filesystem.read(&path.logical, 0, length)?;
    let temporary = staging.temporary_basename();
    let mut file = path
        .parent
        .open_with(&temporary, OpenOptions::new().write(true).create_new(true))
        .map_err(|error| host_error(&error))?;
    let result = (|| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(cap_std::fs::Permissions::from_std(
                std::fs::Permissions::from_mode(0o600),
            ))?;
        }
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        path.parent.rename(&temporary, &path.parent, &path.leaf)
    })();
    if let Err(error) = result {
        let _ = path.parent.remove_file(&temporary);
        return Err(host_error(&error));
    }
    sync_directory(&path.parent)
}

#[cfg_attr(not(unix), allow(clippy::unnecessary_wraps))]
fn sync_directory(directory: &Dir) -> Result<(), FilesystemError> {
    #[cfg(unix)]
    directory
        .open(".")
        .and_then(|file| file.sync_all())
        .map_err(|error| host_error(&error))?;
    #[cfg(not(unix))]
    let _ = directory;
    Ok(())
}

fn host_error(error: &io::Error) -> FilesystemError {
    FilesystemError::Staging(format!("update live administrative projection: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn admin_edit_updates_host_and_survives_shutdown_publication() {
        let root = tempfile::tempdir().unwrap();
        let home = astrid_core::dirs::AstridHome::from_path(root.path().join("runtime"));
        let kernel = crate::test_kernel_with_home(home.clone()).await;
        let store = kernel.principal_store.clone().unwrap();
        let filesystem = AstridFilesystem::new(store.content(), StateOwner::System);
        let path = FilesystemPath::new("config.toml").unwrap();
        let original = b"# old config\n";
        std::fs::write(home.root().join(path.as_str()), original).unwrap();
        filesystem.write(&path, original).unwrap();
        store.establish_runtime_projection_receipt(&home).unwrap();
        let updated = b"# new config\n";
        execute(
            &home,
            &store,
            StorageFilesystemOperationV1::Write {
                path: path.as_str().to_owned(),
                offset: 0,
                data: updated.to_vec(),
            },
        )
        .unwrap();
        assert_eq!(
            std::fs::read(home.root().join(path.as_str())).unwrap(),
            updated
        );
        store.publish_runtime_projection(&home).unwrap();
        assert_eq!(
            filesystem.read(&path, 0, updated.len() as u64).unwrap(),
            updated
        );
        execute(
            &home,
            &store,
            StorageFilesystemOperationV1::Rename {
                from: path.as_str().to_owned(),
                to: "config-saved.toml".to_owned(),
                replace: false,
            },
        )
        .unwrap();
        assert!(!home.root().join("config.toml").exists());
        assert_eq!(
            std::fs::read(home.root().join("config-saved.toml")).unwrap(),
            updated
        );
        execute(
            &home,
            &store,
            StorageFilesystemOperationV1::Remove {
                path: "config-saved.toml".to_owned(),
            },
        )
        .unwrap();
        assert!(!home.root().join("config-saved.toml").exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_bound_parent_is_not_replaced_by_a_later_path_lookup() {
        let root = tempfile::tempdir().unwrap();
        let directory = Dir::open_ambient_dir(root.path(), cap_std::ambient_authority()).unwrap();
        directory.create_dir("parent").unwrap();
        let bound = BoundPath::open(&directory, "parent/child").unwrap();
        directory.rename("parent", &directory, "selected").unwrap();
        directory.create_dir("parent").unwrap();

        bound.parent.create_dir(&bound.leaf).unwrap();
        assert!(root.path().join("selected/child").is_dir());
        assert!(!root.path().join("parent/child").exists());
    }

    #[test]
    fn existing_entries_require_the_enumerated_spelling() {
        let root = tempfile::tempdir().unwrap();
        let directory = Dir::open_ambient_dir(root.path(), cap_std::ambient_authority()).unwrap();
        directory.create_dir("Exact Parent").unwrap();
        std::fs::write(
            root.path().join("Exact Parent").join("Exact File.txt"),
            b"data",
        )
        .unwrap();

        assert!(BoundPath::open(&directory, "Exact Parent/Exact File.txt").is_ok());
        for alias in ["exact parent/Exact File.txt", "Exact Parent/exact file.txt"] {
            // A case-sensitive volume need not resolve these aliases.
            if directory.symlink_metadata(alias).is_ok() {
                assert!(BoundPath::open(&directory, alias).is_err());
            }
        }
        #[cfg(windows)]
        assert!(BoundPath::open(&directory, "Exact Parent/alternate.txt.").is_err());
        #[cfg(any(windows, target_os = "macos"))]
        assert!(BoundPath::open(&directory, "ASTRID.VOLUME").is_err());
    }

    #[test]
    fn refuses_internal_paths_and_redirects_before_mutation() {
        let root = tempfile::tempdir().unwrap();
        let directory = Dir::open_ambient_dir(root.path(), cap_std::ambient_authority()).unwrap();
        for path in [
            "",
            "../escape",
            "astrid.volume",
            "run/system.sock",
            "var/principal-store/data",
            "var",
            "keys",
        ] {
            assert!(BoundPath::open(&directory, path).is_err(), "{path}");
        }
        assert!(BoundPath::open(&directory, "config.toml").is_ok());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(root.path(), root.path().join("alias")).unwrap();
            assert!(BoundPath::open(&directory, "alias/config.toml").is_err());
        }
    }
}
