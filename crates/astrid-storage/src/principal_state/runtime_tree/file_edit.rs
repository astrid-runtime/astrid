//! Durable intent and recovery for system mount file replacement.
use super::{
    AstridHome, ContentName, RuntimePrincipalStore, StateOwner, StorageResult, tree_error,
};
use astrid_core::platform_fs::{PrivateFileProjection, StagingScope};
use std::{io, path::Path};

mod decision;
use decision::Recovery;

const MARKER: &str = "run/.system-mount-file-edit-v1.json";
const MAX_MARKER_BYTES: u64 = 64 * 1024;

#[derive(serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Intent {
    name: String,
    previous: Option<[u8; 32]>,
    scope: String,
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
) -> StorageResult<Option<Intent>> {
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
    serde_json::from_slice(&bytes).map_err(|error| tree_error(home.root(), error))
}

fn clear(home: &AstridHome, store: &RuntimePrincipalStore, expected: &Intent) -> StorageResult<()> {
    if describe_intent(home, store)?.as_ref() != Some(expected) {
        return Err(tree_error(home.root(), "system mount file intent changed"));
    }
    let removed = store
        .content
        .delete(&StateOwner::System, &marker_name(home)?)
        .map_err(|error| tree_error(home.root(), error))?;
    if !removed {
        return Err(tree_error(
            home.root(),
            "system mount file intent disappeared",
        ));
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
    let Some(intent) = describe_intent(home, store)? else {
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
    let current = store
        .content
        .open_read(&StateOwner::System, &name)
        .map_err(|error| tree_error(home.root(), error))?;
    let current = current.map(|file| (*file.descriptor().file().as_bytes(), file));
    let repair = match decision::select(relative, intent.previous, current) {
        Recovery::Unchanged => None,
        Recovery::Restore(path, file) => Some((path, file)),
        Recovery::Missing => {
            return Err(tree_error(
                home.root(),
                "system mount file intent target was removed",
            ));
        },
    };
    let update_receipt = repair.is_some();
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
        if let Some((path, file)) = repair {
            let mut reader = super::restoration::AuthenticatedContentReader::new(&file);
            writer
                .write_from(path, &mut reader, file.descriptor().logical_bytes())
                .map_err(|error| tree_error(home.root(), error))?;
        }
        writer
            .sync()
            .map_err(|error| tree_error(home.root(), error))?;
    }
    if update_receipt {
        super::establish_active_receipt(home, store)?;
    }
    clear(home, store, &intent)
}

/// Exclusive live system projection edit. A file replacement retains its
/// durable intent if the operation returns before publishing an ACTIVE receipt.
#[must_use]
pub struct RuntimeProjectionEdit<'a> {
    store: &'a RuntimePrincipalStore,
    home: &'a AstridHome,
    intent: Option<(Intent, StagingScope)>,
    _guard: parking_lot::MutexGuard<'a, ()>,
}

impl<'a> RuntimeProjectionEdit<'a> {
    pub(in crate::principal_state) fn begin(
        store: &'a RuntimePrincipalStore,
        home: &'a AstridHome,
        path: Option<&str>,
    ) -> StorageResult<Self> {
        store.require_volume_binding(home)?;
        let guard = store.projection_edit.lock();
        recover(home, store)?;
        let intent = if let Some(path) = path {
            let name = target(home, path)?;
            let previous = store
                .content
                .describe(&StateOwner::System, &name)
                .map_err(|error| tree_error(home.root(), error))?
                .map(|file| *file.file().as_bytes());
            let scope = StagingScope::new();
            let intent = Intent {
                name: path.to_owned(),
                previous,
                scope: scope.as_hex(),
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
            store
                .content
                .put(&StateOwner::System, &marker_name(home)?, &bytes)
                .map_err(|error| tree_error(home.root(), error))?;
            store
                .content
                .flush()
                .map_err(|error| tree_error(home.root(), error))?;
            Some((intent, scope))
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
        super::establish_active_receipt(self.home, self.store)?;
        if let Some((intent, _)) = &self.intent {
            clear(self.home, self.store, intent)?;
        }
        Ok(())
    }
}
