//! Recover ordered system mount rename operands against the committed catalog.
use super::rename_decision;
use super::rename_host::{self, Endpoint};
use super::{
    AstridHome, ContentName, RuntimePrincipalStore, StateOwner, StorageResult, tree_error,
};
use crate::content::ContentEntry;
use std::path::Path;

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Rename {
    source: String,
    target: String,
    directory: bool,
    source_catalogue: [u8; 32],
    target_catalogue: Option<[u8; 32]>,
    source_host: Endpoint,
    target_host: Endpoint,
}

fn scope_digest(
    home: &AstridHome,
    store: &RuntimePrincipalStore,
    name: &ContentName,
    directory: bool,
) -> StorageResult<Option<[u8; 32]>> {
    if !directory {
        return store
            .content
            .describe(&StateOwner::System, name)
            .map(|entry| entry.map(|file| *file.file().as_bytes()))
            .map_err(|error| tree_error(home.root(), error));
    }
    let prefix = format!("{}/", name.as_str());
    let mut entries = store
        .content
        .list_prefix(&StateOwner::System, &prefix)
        .map_err(|error| tree_error(home.root(), error))?;
    directory_digest(home.root(), &prefix, &mut entries)
}

fn directory_digest(
    error_path: &Path,
    prefix: &str,
    entries: &mut [ContentEntry],
) -> StorageResult<Option<[u8; 32]>> {
    if entries.is_empty() {
        return Ok(None);
    }
    // Keep the v1 byte order produced by the catalog's left-first Patricia walk.
    // Every name has the same prefix, so full-name order is also suffix order.
    entries.sort_unstable_by(|left, right| left.name().as_str().cmp(right.name().as_str()));
    let mut hash = blake3::Hasher::new_derive_key("Astrid system mount directory rename v1");
    for entry in entries {
        let suffix =
            entry.name().as_str().strip_prefix(prefix).ok_or_else(|| {
                tree_error(error_path, "directory catalogue escaped rename prefix")
            })?;
        let length = u64::try_from(suffix.len()).map_err(|error| tree_error(error_path, error))?;
        hash.update(&length.to_le_bytes());
        hash.update(suffix.as_bytes());
        hash.update(entry.file().as_bytes());
    }
    Ok(Some(*hash.finalize().as_bytes()))
}

fn operands(
    home: &AstridHome,
    source: &str,
    target: &str,
) -> StorageResult<(ContentName, ContentName)> {
    let from = super::target(home, source)?;
    let to = super::target(home, target)?;
    if from == to
        || super::super::is_path_or_descendant(source, target)
        || super::super::is_path_or_descendant(target, source)
    {
        return Err(tree_error(
            home.root(),
            "overlapping system mount rename operands",
        ));
    }
    Ok((from, to))
}

impl Rename {
    pub(super) fn prepare(
        home: &AstridHome,
        store: &RuntimePrincipalStore,
        source: &str,
        target: &str,
        directory: bool,
        replace: bool,
    ) -> StorageResult<Self> {
        let (from, to) = operands(home, source, target)?;
        let source_catalogue = scope_digest(home, store, &from, directory)?.ok_or_else(|| {
            tree_error(
                home.root(),
                "system mount rename source is absent from the catalog",
            )
        })?;
        let target_catalogue = scope_digest(home, store, &to, directory)?;
        let source_host = rename_host::capture(home.root(), Path::new(source), directory)
            .map_err(|error| tree_error(home.root(), error))?;
        if source_host.entry.is_none() {
            return Err(tree_error(
                home.root(),
                "system mount rename source is absent from the host",
            ));
        }
        let target_host = rename_host::capture(home.root(), Path::new(target), directory)
            .map_err(|error| tree_error(home.root(), error))?;
        if target_host.entry.is_some()
            && (!replace || target_catalogue.is_none() || target_host.entry == source_host.entry)
        {
            return Err(tree_error(
                home.root(),
                "system mount rename would replace an unadmitted host entry",
            ));
        }
        Ok(Self {
            source: source.to_owned(),
            target: target.to_owned(),
            directory,
            source_catalogue,
            target_catalogue,
            source_host,
            target_host,
        })
    }

    /// True only if the exact logical move committed. Validate that state
    /// before touching either native operand.
    pub(super) fn recover(
        &self,
        home: &AstridHome,
        store: &RuntimePrincipalStore,
    ) -> StorageResult<bool> {
        let (from, to) = operands(home, &self.source, &self.target)?;
        let current_source = scope_digest(home, store, &from, self.directory)?;
        let current_target = scope_digest(home, store, &to, self.directory)?;
        let phase = rename_decision::classify(
            self.source_catalogue,
            self.target_catalogue,
            current_source,
            current_target,
        );
        rename_decision::finish(
            phase,
            (from, to),
            || {
                tree_error(
                    home.root(),
                    "system mount rename catalog changed unexpectedly",
                )
            },
            |(from, to)| {
                rename_host::finish(
                    home.root(),
                    Path::new(from.as_str()),
                    Path::new(to.as_str()),
                    self.directory,
                    self.source_host,
                    self.target_host,
                )
                .map(|()| true)
                .map_err(|error| tree_error(home.root(), error))
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage_model::ObjectId;

    #[test]
    fn directory_digest_matches_v1_bytes_for_reordered_and_moved_entries() {
        let entry = |name: &str, id: u8| {
            ContentEntry::new(ContentName::new(name).unwrap(), ObjectId::new([id; 32]), 0)
        };
        // Feed the legacy v1 transcript in left-first catalog order, including
        // a key that is a strict prefix of another and a multibyte suffix.
        let mut legacy = blake3::Hasher::new_derive_key("Astrid system mount directory rename v1");
        for (length, suffix, id) in [(1_u64, "a", 1), (2, "aa", 2), (2, "é", 3)] {
            legacy.update(&length.to_le_bytes());
            legacy.update(suffix.as_bytes());
            legacy.update(&[id; 32]);
        }
        let expected = Some(*legacy.finalize().as_bytes());
        let root = Path::new(".");
        assert_eq!(
            directory_digest(
                root,
                "source/",
                &mut [
                    entry("source/é", 3),
                    entry("source/aa", 2),
                    entry("source/a", 1),
                ]
            )
            .unwrap(),
            expected
        );
        assert_eq!(
            directory_digest(
                root,
                "destination/",
                &mut [
                    entry("destination/a", 1),
                    entry("destination/é", 3),
                    entry("destination/aa", 2),
                ]
            )
            .unwrap(),
            expected
        );
    }
}
