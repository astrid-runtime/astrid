//! Durable intent and recovery for system mount file replacement.
use super::{
    AstridHome, ContentName, RuntimePrincipalStore, StateOwner, StorageResult, tree_error,
};
use crate::storage_model::ObjectId;
use astrid_core::platform_fs::{PrivateFileProjection, StagingScope};
use std::{io, path::Path};

mod decision;
mod directory_remove;
use decision::{Mode, Recovery};

const MARKER: &str = "run/.system-mount-file-edit-v1.json";
const MAX_MARKER_BYTES: u64 = 64 * 1024;

/// Exact single-name system projection operation with restart recovery.
pub enum SystemProjectionMutation<'a> {
    /// Reconcile the current authenticated file generation.
    ReplaceFile(&'a str),
    /// Materialize the new explicit empty directory.
    CreateDirectory(&'a str),
    /// Remove the regular host file after its catalog entry is deleted.
    RemoveFile(&'a str),
    /// Retire only the captured empty directory after its marker is deleted.
    RemoveDirectory(&'a str),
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
}

fn marker_name(home: &AstridHome) -> StorageResult<ContentName> {
    ContentName::new(MARKER).map_err(|error| tree_error(home.root(), error))
}

fn target(home: &AstridHome, name: &str) -> StorageResult<ContentName> {
    if name.is_empty()
        || name == "run"
        || name.starts_with("run/")
        || super::is_excluded(name)
        || !astrid_core::storage_filesystem::relative_path::is_canonical(name.as_bytes())
    {
        return Err(tree_error(
            home.root(),
            "invalid system mount file intent target",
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

pub(in crate::principal_state) fn recover(
    home: &AstridHome,
    store: &RuntimePrincipalStore,
) -> StorageResult<()> {
    let Some((intent, intent_id)) = describe_intent(home, store)? else {
        return Ok(());
    };
    store.require_volume_binding(home)?;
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
        let intent = if let Some(mutation) = mutation {
            let (kind, path) = match mutation {
                SystemProjectionMutation::ReplaceFile(path) => (Kind::ReplaceFile, path),
                SystemProjectionMutation::CreateDirectory(path) => (Kind::CreateDirectory, path),
                SystemProjectionMutation::RemoveFile(path) => (Kind::RemoveFile, path),
                SystemProjectionMutation::RemoveDirectory(path) => (Kind::RemoveDirectory, path),
            };
            let name = kind.catalogue_name(home, target(home, path)?)?;
            let previous = store
                .content
                .describe(&StateOwner::System, &name)
                .map_err(|error| tree_error(home.root(), error))?
                .map(|file| *file.file().as_bytes());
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
            Some((marker.descriptor().file(), scope))
        } else {
            None
        };
        Ok(Self {
            store,
            home,
            intent,
            _guard: guard,
        })
    }

    /// Native writer staging scope, allocated by the durable intent.
    #[must_use]
    pub fn staging_scope(&self) -> Option<StagingScope> {
        self.intent.as_ref().map(|(_, scope)| *scope)
    }

    /// Publish the ACTIVE receipt before retiring the intent.
    ///
    /// # Errors
    /// Returns a storage error on a failed receipt or marker update.
    pub fn publish(self) -> StorageResult<()> {
        let marker = self
            .intent
            .map(|(file, _)| marker_name(self.home).map(|name| (name, file)))
            .transpose()?;
        super::establish_active_receipt_and_finish_edit(self.home, self.store, marker)
    }
}
