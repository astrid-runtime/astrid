//! Native command inputs captured from one authenticated package publication.

use std::{
    collections::{BTreeMap, BTreeSet},
    os::unix::ffi::OsStrExt as _,
    path::{Component, Path, PathBuf},
};

use astrid_core::native_executable::ExecutableContent;

use super::{CapsuleResult, invalid_slice, unsupported};

/// File and directory observations derived from a verified durable archive.
///
/// The loader supplies the entries from the same publication as the manifest.
/// The disposable projection is used to open the selected member, never to
/// decide that an authenticated package member is absent.
pub struct NativePackageEntries {
    pub(in crate::engine::mcp) inventory: ArchiveInventory,
    publication: astrid_storage::PackageLaunchAuthority,
}

impl NativePackageEntries {
    /// Capture archive contents and the authority for that installed publication.
    #[must_use]
    pub fn from_archive<'a>(
        files: impl IntoIterator<Item = (&'a str, &'a [u8])>,
        directories: impl IntoIterator<Item = &'a str>,
        publication: astrid_storage::PackageLaunchAuthority,
    ) -> Self {
        Self {
            inventory: ArchiveInventory::from_archive(files, directories),
            publication,
        }
    }

    pub(in crate::engine::mcp) fn publication(&self) -> astrid_storage::PackageLaunchAuthority {
        self.publication.clone()
    }
}

pub(in crate::engine::mcp) struct ArchiveInventory {
    files: BTreeMap<PathBuf, ExecutableContent>,
    directories: BTreeSet<PathBuf>,
}

impl ArchiveInventory {
    pub(super) fn from_archive<'a>(
        files: impl IntoIterator<Item = (&'a str, &'a [u8])>,
        directories: impl IntoIterator<Item = &'a str>,
    ) -> Self {
        let files = files
            .into_iter()
            .map(|(path, bytes)| (PathBuf::from(path), ExecutableContent::of(bytes)))
            .collect::<BTreeMap<_, _>>();
        let directories = files
            .keys()
            .flat_map(|file| file.ancestors().skip(1))
            .chain(
                directories
                    .into_iter()
                    .flat_map(|dir| Path::new(dir).ancestors()),
            )
            .map(Path::to_path_buf)
            .collect();
        Self { files, directories }
    }

    pub(super) fn inspect(
        &self,
        command: &Path,
    ) -> CapsuleResult<Option<(PathBuf, &ExecutableContent)>> {
        let mut relative = PathBuf::new();
        let mut components = command.components().peekable();
        while let Some(component) = components.next() {
            match component {
                Component::CurDir => continue,
                Component::Normal(name) => relative.push(name),
                Component::ParentDir if relative.pop() => {},
                _ => {
                    return Err(unsupported(
                        "Native MCP command leaves its package".to_owned(),
                    ));
                },
            }
            if components.peek().is_some() && !self.directories.contains(&relative) {
                return Err(unsupported(format!(
                    "Native MCP command '{}' has a missing package ancestor",
                    command.display()
                )));
            }
        }
        if let Some(file) = self.files.get(&relative) {
            let spelling = command.as_os_str().as_bytes();
            if spelling.ends_with(b"/") || spelling.ends_with(b"/.") {
                return Err(unsupported(format!(
                    "Native MCP command '{}' requires a package directory",
                    command.display()
                )));
            }
            return Ok(Some((relative, file)));
        }
        if relative.as_os_str().is_empty() || self.directories.contains(&relative) {
            let slice = relative.join(env!("TARGET"));
            let file = self
                .files
                .get(&slice)
                .ok_or_else(|| invalid_slice(command))?;
            return Ok(Some((slice, file)));
        }
        Ok(None)
    }
}
