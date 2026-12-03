//! Durable intent and recovery for system mount file replacement.
use super::{
    AstridHome, ContentName, RuntimePrincipalStore, StateOwner, StorageResult, tree_error,
};
use crate::storage_model::ObjectId;
use astrid_core::platform_fs::{PrivateFileProjection, StagingScope};
use std::{io, path::Path};

mod decision;
mod directory_remove;
mod rename;
mod rename_decision;
mod rename_host;
use decision::{Mode, Recovery};

const MARKER: &str = "run/.system-mount-file-edit-v1.json";
const MAX_MARKER_BYTES: u64 = 64 * 1024;

/// Exact single-name system projection operation with restart recovery.
#[derive(Clone, Copy)]
pub enum SystemProjectionMutation<'a> {
    /// Reconcile the current authenticated file generation.
    ReplaceFile(&'a str),
    /// Materialize the new explicit empty directory.
    CreateDirectory(&'a str),
    /// Remove the regular host file after its catalog entry is deleted.
    RemoveFile(&'a str),
    /// Retire only the captured empty directory after its marker is deleted.
    RemoveDirectory(&'a str),
    /// Move exactly the approved file or directory between its proven operands.
    Rename {
        /// Canonical admitted source.
        source: &'a str,
        /// Canonical admitted destination.
        target: &'a str,
        /// Source is a directory subtree.
        directory: bool,
        /// Permit replacing the recorded compatible destination.
        replace: bool,
    },
}

#[derive(Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    #[default]
    ReplaceFile,
    CreateDirectory,
    RemoveFile,
    RemoveDirectory,
}

impl Kind {
    fn mode(self) -> Mode {
        match self {
            Self::ReplaceFile => Mode::ReplaceFile,
            Self::CreateDirectory => Mode::CreateDirectory,
            Self::RemoveFile => Mode::RemoveFile,
            Self::RemoveDirectory => Mode::RemoveDirectory,
        }
    }

    fn catalogue_name(self, home: &AstridHome, name: ContentName) -> StorageResult<ContentName> {
        if matches!(self, Self::CreateDirectory | Self::RemoveDirectory) {
            ContentName::new(format!("{}/", name.as_str()))
                .map_err(|error| tree_error(home.root(), error))
        } else {
            Ok(name)
        }
    }
}

#[derive(serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Intent {
    name: String,
    previous: Option<[u8; 32]>,
    scope: String,
    #[serde(default)]
    kind: Kind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    directory: Option<directory_remove::Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rename: Option<rename::Rename>,
}

fn marker_name(home: &AstridHome) -> StorageResult<ContentName> {
    ContentName::new(MARKER).map_err(|error| tree_error(home.root(), error))
}

/// Check the system projection namespace before admitting a live or replayed edit.
/// Ancestors are protected because removing or moving one moves its entire tree.
#[must_use]
pub fn system_projection_path_allowed(path: &str) -> bool {
    if path.is_empty()
        || !astrid_core::storage_filesystem::relative_path::is_canonical(path.as_bytes())
    {
        return false;
    }
    #[cfg(any(windows, target_os = "macos"))]
    let folded = path.to_ascii_lowercase();
    #[cfg(any(windows, target_os = "macos"))]
    let path = folded.as_str();
    let protected = [
        "astrid.volume",
        "astrid.migrating",
        "volume",
        "run",
        "var/principal-store",
        "keys/runtime.key",
        "keys/audit.key",
    ];
    !super::is_excluded(path)
        && !protected.iter().any(|protected| {
            super::is_path_or_descendant(path, protected)
                || super::is_path_or_descendant(protected, path)
        })
}

fn target(home: &AstridHome, name: &str) -> StorageResult<ContentName> {
    if !system_projection_path_allowed(name) {
        return Err(tree_error(
            home.root(),
            "invalid system mount intent target",
        ));
    }
    ContentName::new(name).map_err(|error| tree_error(home.root(), error))
}

fn describe_intent(
    home: &AstridHome,
    store: &RuntimePrincipalStore,
) -> StorageResult<Option<(Intent, ObjectId)>> {
    let Some(handle) = store
        .content
        .open_read(&StateOwner::System, &marker_name(home)?)
        .map_err(|error| tree_error(home.root(), error))?
    else {
        return Ok(None);
    };
    let length = handle.descriptor().logical_bytes();
    if length == 0 || length > MAX_MARKER_BYTES {
        return Err(tree_error(
            home.root(),
            "invalid system mount file intent length",
        ));
    }
    let bytes = handle
        .read_range(0, length)
        .map_err(|error| tree_error(home.root(), error))?;
    let intent = serde_json::from_slice(&bytes).map_err(|error| tree_error(home.root(), error))?;
    Ok(Some((intent, handle.descriptor().file())))
}

fn clear(
    home: &AstridHome,
    store: &RuntimePrincipalStore,
    expected: ObjectId,
) -> StorageResult<()> {
    let marker = marker_name(home)?;
    let expectation =
        crate::content::ContentBatchExpectation::exact([(marker.clone(), Some(expected))]);
    let removed = store
        .content
        .delete_batch_with_preconditions(&StateOwner::System, &[marker], Some(&expectation).into())
        .map_err(|error| tree_error(home.root(), error))?;
    if !removed {
        return Err(tree_error(home.root(), "system mount intent disappeared"));
    }
    store
        .content
        .flush()
        .map_err(|error| tree_error(home.root(), error))
}

fn staged_leaves(
    home: &AstridHome,
    parent: &Path,
    scope: StagingScope,
) -> StorageResult<Vec<std::path::PathBuf>> {
    use cap_std::fs::Dir;
    let root = Dir::open_ambient_dir(home.root(), cap_std::ambient_authority())
        .map_err(|error| tree_error(home.root(), error))?;
    let dir = if parent.as_os_str().is_empty() {
        root
    } else {
        match root.open_dir(parent) {
            Ok(dir) => dir,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(tree_error(home.root(), error)),
        }
    };
    let mut staging = Vec::new();
    for entry in dir
        .entries()
        .map_err(|error| tree_error(home.root(), error))?
    {
        let name = entry
            .map_err(|error| tree_error(home.root(), error))?
            .file_name();
        if scope.matches_temporary_basename(&name) {
            staging.push(parent.join(name));
        }
    }
    Ok(staging)
}

fn remove_scoped_leaves(
    home: &AstridHome,
    store: &RuntimePrincipalStore,
    writer: &PrivateFileProjection,
    scope: StagingScope,
    staging: Vec<std::path::PathBuf>,
) -> StorageResult<()> {
    for staged in staging {
        let staged_name = staged
            .to_str()
            .ok_or_else(|| tree_error(home.root(), "invalid system mount staged name"))?;
        let staged_name =
            ContentName::new(staged_name).map_err(|error| tree_error(home.root(), error))?;
        if store
            .content
            .describe(&StateOwner::System, &staged_name)
            .map_err(|error| tree_error(home.root(), error))?
            .is_some()
        {
            return Err(tree_error(
                home.root(),
                "system mount staged name is durable content",
            ));
        }
        writer
            .remove_staging(&staged, scope)
            .map_err(|error| tree_error(home.root(), error))?;
    }
    Ok(())
}

pub(in crate::principal_state) fn recover(
    home: &AstridHome,
    store: &RuntimePrincipalStore,
) -> StorageResult<()> {
    let Some((intent, intent_id)) = describe_intent(home, store)? else {
        return Ok(());
    };
    store.require_volume_binding(home)?;
    if let Some(rename) = &intent.rename {
        return if rename.recover(home, store)? {
            super::establish_active_receipt_and_finish_edit(
                home,
                store,
                Some((marker_name(home)?, intent_id)),
            )
        } else {
            clear(home, store, intent_id)
        };
    }
    let name = target(home, &intent.name)?;
    let relative = Path::new(name.as_str());
    let parent = relative
        .parent()
        .ok_or_else(|| tree_error(home.root(), "invalid system mount target"))?;
    let scope =
        StagingScope::parse(&intent.scope).map_err(|error| tree_error(home.root(), error))?;
    let catalogue_name = intent.kind.catalogue_name(home, name.clone())?;
    let current = store
        .content
        .open_read(&StateOwner::System, &catalogue_name)
        .map_err(|error| tree_error(home.root(), error))?;
    let current = current.map(|file| (*file.descriptor().file().as_bytes(), file));
    let repair = decision::select(relative, intent.kind.mode(), intent.previous, current);
    if matches!(repair, Recovery::Unexpected) {
        return Err(tree_error(
            home.root(),
            "system mount intent catalog changed unexpectedly",
        ));
    }
    let update_receipt = !matches!(repair, Recovery::Unchanged);
    let staging = staged_leaves(home, parent, scope)?;
    if update_receipt || !staging.is_empty() {
        let writer = PrivateFileProjection::open_with_staging(home.root(), scope)
            .map_err(|error| tree_error(home.root(), error))?;
        remove_scoped_leaves(home, store, &writer, scope, staging)?;
        match repair {
            Recovery::Unchanged | Recovery::Unexpected => {},
            Recovery::RestoreFile(path, file) => {
                let mut reader = super::restoration::AuthenticatedContentReader::new(&file);
                writer
                    .write_from(path, &mut reader, file.descriptor().logical_bytes())
                    .map_err(|error| tree_error(home.root(), error))?;
            },
            Recovery::EnsureDirectory(path, marker) => {
                if marker.descriptor().logical_bytes() != 0 {
                    return Err(tree_error(
                        home.root(),
                        "system mount directory marker contains bytes",
                    ));
                }
                writer
                    .ensure_directory(path)
                    .map_err(|error| tree_error(home.root(), error))?;
            },
            Recovery::RemoveFile(path) => {
                writer
                    .remove(path)
                    .map_err(|error| tree_error(home.root(), error))?;
            },
            Recovery::RemoveDirectory(path) => {
                directory_remove::remove(home.root(), path, intent.directory)
                    .map_err(|error| tree_error(home.root(), error))?;
            },
        }
        writer
            .sync()
            .map_err(|error| tree_error(home.root(), error))?;
    }
    if update_receipt {
        super::establish_active_receipt_and_finish_edit(
            home,
            store,
            Some((marker_name(home)?, intent_id)),
        )
    } else {
        clear(home, store, intent_id)
    }
}

/// Exclusive live system projection edit. A file replacement retains its
/// durable intent if the operation returns before publishing an ACTIVE receipt.
#[must_use]
pub struct RuntimeProjectionEdit<'a> {
    store: &'a RuntimePrincipalStore,
    home: &'a AstridHome,
    intent: Option<(ObjectId, StagingScope)>,
    rename: Option<rename::Rename>,
    _guard: parking_lot::MutexGuard<'a, ()>,
}

impl<'a> RuntimeProjectionEdit<'a> {
    pub(in crate::principal_state) fn begin(
        store: &'a RuntimePrincipalStore,
        home: &'a AstridHome,
        mutation: Option<SystemProjectionMutation<'_>>,
    ) -> StorageResult<Self> {
        store.require_volume_binding(home)?;
        let guard = store.projection_edit.lock();
        recover(home, store)?;
        let pending = match mutation {
            Some(SystemProjectionMutation::Rename {
                source,
                target,
                directory,
                replace,
            }) if source != target => {
                let rename =
                    rename::Rename::prepare(home, store, source, target, directory, replace)?;
                Some((source, Kind::ReplaceFile, Some(rename)))
            },
            Some(SystemProjectionMutation::Rename { .. }) | None => None,
            Some(SystemProjectionMutation::ReplaceFile(path)) => {
                Some((path, Kind::ReplaceFile, None))
            },
            Some(SystemProjectionMutation::CreateDirectory(path)) => {
                Some((path, Kind::CreateDirectory, None))
            },
            Some(SystemProjectionMutation::RemoveFile(path)) => {
                Some((path, Kind::RemoveFile, None))
            },
            Some(SystemProjectionMutation::RemoveDirectory(path)) => {
                Some((path, Kind::RemoveDirectory, None))
            },
        };
        let (intent, rename) = if let Some((path, kind, rename)) = pending {
            let name = kind.catalogue_name(home, target(home, path)?)?;
            let previous = if rename.is_none() {
                store
                    .content
                    .describe(&StateOwner::System, &name)
                    .map_err(|error| tree_error(home.root(), error))?
                    .map(|file| *file.file().as_bytes())
            } else {
                None
            };
            let directory = if kind == Kind::RemoveDirectory {
                directory_remove::capture(home.root(), Path::new(path))
                    .map_err(|error| tree_error(home.root(), error))?
            } else {
                None
            };
            let scope = StagingScope::new();
            let intent = Intent {
                name: path.to_owned(),
                previous,
                scope: scope.as_hex(),
                kind,
                directory,
                rename,
            };
            let bytes =
                serde_json::to_vec(&intent).map_err(|error| tree_error(home.root(), error))?;
            if u64::try_from(bytes.len())
                .ok()
                .is_none_or(|length| length > MAX_MARKER_BYTES)
            {
                return Err(tree_error(
                    home.root(),
                    "system mount file intent is too long",
                ));
            }
            let marker = store
                .content
                .put(&StateOwner::System, &marker_name(home)?, &bytes)
                .map_err(|error| tree_error(home.root(), error))?;
            store
                .content
                .flush()
                .map_err(|error| tree_error(home.root(), error))?;
            (Some((marker.descriptor().file(), scope)), intent.rename)
        } else {
            (None, None)
        };
        Ok(Self {
            store,
            home,
            intent,
            rename,
            _guard: guard,
        })
    }

    /// Native writer staging scope, allocated by the durable intent.
    #[must_use]
    pub fn staging_scope(&self) -> Option<StagingScope> {
        self.intent.as_ref().map(|(_, scope)| *scope)
    }

    /// Publish the host side of the exact committed rename. Returns false
    /// when this edit is not a rename.
    ///
    /// # Errors
    /// Refuses a changed catalog or native operand.
    pub fn apply_rename(&self) -> StorageResult<bool> {
        let Some(rename) = &self.rename else {
            return Ok(false);
        };
        self.store
            .content
            .flush()
            .map_err(|error| tree_error(self.home.root(), error))?;
        if !rename.recover(self.home, self.store)? {
            return Err(tree_error(
                self.home.root(),
                "system mount rename did not commit",
            ));
        }
        Ok(true)
    }

    /// Publish the ACTIVE receipt before retiring the intent.
    ///
    /// # Errors
    /// Returns a storage error on a failed receipt or marker update.
    pub fn publish(&self) -> StorageResult<()> {
        let marker = self
            .intent
            .map(|(file, _)| marker_name(self.home).map(|name| (name, file)))
            .transpose()?;
        super::establish_active_receipt_and_finish_edit(self.home, self.store, marker)
    }
}
