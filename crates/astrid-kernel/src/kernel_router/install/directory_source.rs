//! A hosted directory install reads the original tree once into private staging.
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, bail, ensure};
use astrid_capsule::manifest::CapsuleManifest;
use cap_std::ambient_authority;
use cap_std::fs::{Dir, DirEntry, OpenOptions};

mod budget;
mod snapshot;
use budget::Budget;

/// Owns both the manifest read for environment validation and the same tree
/// passed to authority inspection and installation.
pub(super) struct DirectorySource {
    selected: snapshot::SelectedTree<tempfile::TempDir, CapsuleManifest>,
}

impl DirectorySource {
    pub(super) fn capture(source: &Path, private_home: &Path) -> anyhow::Result<Self> {
        let source = fs::canonicalize(source).context("resolve capsule source directory")?;
        let private_home = fs::canonicalize(private_home).context("resolve private daemon home")?;
        ensure!(
            !private_home.starts_with(&source),
            "capsule source cannot contain its daemon staging directory"
        );
        let root = Dir::open_ambient_dir(&source, ambient_authority())
            .with_context(|| format!("open capsule directory {}", source.display()))?;
        // The outer directory is created in the already private daemon home.
        // Give the data-bearing child an explicit private platform boundary.
        let staging = tempfile::Builder::new()
            .prefix(".capsule-source-")
            .tempdir_in(&private_home)
            .context("create capsule source staging")?;
        let tree = staged_root(&staging);
        astrid_core::platform_fs::create_private_directory(&tree)
            .context("create private capsule staging tree")?;
        copy_tree(&root, &root, Path::new(""), &tree, 0, &mut Budget::new())?;
        let selected = snapshot::read_manifest(staging, |owner| {
            astrid_capsule::discovery::load_manifest(&staged_root(owner).join("Capsule.toml"))
                .context("validate staged capsule manifest")
        })?;
        Ok(Self { selected })
    }

    pub(super) fn path(&self) -> PathBuf {
        staged_root(&self.selected.guard)
    }

    pub(super) const fn manifest(&self) -> &CapsuleManifest {
        &self.selected.manifest
    }
}

fn staged_root(owner: &tempfile::TempDir) -> PathBuf {
    owner.path().join("source")
}

fn copy_tree(
    root: &Dir,
    directory: &Dir,
    relative: &Path,
    destination: &Path,
    depth: u32,
    budget: &mut Budget,
) -> anyhow::Result<()> {
    ensure!(
        depth <= budget::MAX_DEPTH,
        "capsule directory nesting limit exceeded"
    );
    let parent = directory.try_clone()?.into_std_file();
    for entry in directory.entries()? {
        let entry = entry?;
        ensure!(
            budget.take_entry(),
            "capsule directory entry limit exceeded"
        );
        let name = entry.file_name();
        let name = Path::new(&name);
        let Some(Component::Normal(leaf)) = name.components().next() else {
            bail!("invalid capsule source entry");
        };
        ensure!(name.as_os_str() == leaf, "invalid capsule source entry");
        let relative = relative.join(name);
        let destination = destination.join(name);
        let kind = entry.file_type()?;
        if kind.is_dir() {
            let opened = cap_primitives::fs::open_dir_nofollow(&parent, name)?;
            let child = Dir::from_std_file(opened);
            fs::create_dir(&destination)?;
            copy_tree(
                root,
                &child,
                &relative,
                &destination,
                depth.saturating_add(1),
                budget,
            )?;
        } else if kind.is_file() || kind.is_symlink() {
            let file = open_source_file(root, &entry, &relative, kind.is_symlink())?;
            copy_file(file, &destination, budget)
                .with_context(|| format!("snapshot capsule source file {}", relative.display()))?;
        } else {
            bail!("unsupported capsule source entry {}", relative.display());
        }
    }
    Ok(())
}

fn open_source_file(root: &Dir, entry: &DirEntry, relative: &Path, link: bool) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt as _;
        let mut flags = nix::libc::O_NONBLOCK;
        if !link {
            flags |= nix::libc::O_NOFOLLOW;
        }
        options.custom_flags(flags);
    }
    #[cfg(windows)]
    if !link {
        use cap_std::fs::OpenOptionsExt as _;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = if link {
        // npm-style file links may target a sibling directory. Resolve from
        // the original root capability so the target cannot escape that tree.
        root.open_with(relative, &options)?
    } else {
        entry.open_with(&options)?
    };
    Ok(file.into_std())
}

fn copy_file(file: File, destination: &Path, budget: &mut Budget) -> anyhow::Result<()> {
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file(),
        "capsule source entry is not a regular file"
    );
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        ensure!(
            metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
            "capsule source entry is a reparse point"
        );
    }
    let measured = metadata.len();
    let limit = budget
        .take_bytes(measured)
        .context("capsule directory byte limit exceeded")?;
    let mut output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination)?;
    let copied = io::copy(&mut file.take(limit), &mut output)?;
    ensure!(
        budget::accept_copy(measured, copied),
        "capsule source changed during copy"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        // Keep recorded executable intent while dropping special mode bits
        // and group/other access on the private copy.
        let executable = metadata.permissions().mode() & 0o111 != 0;
        let mode = if executable { 0o700 } else { 0o600 };
        output.set_permissions(fs::Permissions::from_mode(mode))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn staged_manifest_and_payload_survive_replacement_of_original_tree() {
        let home = tempfile::tempdir().unwrap();
        let fixture = tempfile::tempdir().unwrap();
        let source = fixture.path().join("source");
        fs::create_dir(&source).unwrap();
        fs::write(
            source.join("Capsule.toml"),
            "[package]\nname = 'original'\nversion = '1.0.0'\n",
        )
        .unwrap();
        fs::write(source.join("payload"), b"chosen payload").unwrap();

        let snapshot = DirectorySource::capture(&source, home.path()).unwrap();
        fs::rename(&source, fixture.path().join("old-source")).unwrap();
        fs::create_dir(&source).unwrap();
        fs::write(
            source.join("Capsule.toml"),
            "[package]\nname = 'replacement'\nversion = '2.0.0'\n",
        )
        .unwrap();

        assert_eq!(snapshot.manifest().package.name, "original");
        let path = snapshot.path();
        assert_eq!(
            astrid_capsule::discovery::load_manifest(&path.join("Capsule.toml"))
                .unwrap()
                .package
                .name,
            "original"
        );
        assert_eq!(fs::read(path.join("payload")).unwrap(), b"chosen payload");
        drop(snapshot);
        assert!(!path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn snapshot_preserves_contained_file_links_and_refuses_external_targets() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};
        let home = tempfile::tempdir().unwrap();
        let fixture = tempfile::tempdir().unwrap();
        let source = fixture.path().join("source");
        fs::create_dir_all(source.join("bin")).unwrap();
        fs::write(
            source.join("Capsule.toml"),
            "[package]\nname = 'fixture'\nversion = '1.0.0'\n",
        )
        .unwrap();
        fs::write(source.join("tool"), b"fixture tool").unwrap();
        fs::set_permissions(source.join("tool"), fs::Permissions::from_mode(0o711)).unwrap();
        symlink("../tool", source.join("bin/tool")).unwrap();
        let snapshot = DirectorySource::capture(&source, home.path()).unwrap();
        let tool = snapshot.path().join("bin/tool");
        let metadata = fs::symlink_metadata(&tool).unwrap();
        assert!(metadata.is_file());
        assert_ne!(metadata.permissions().mode() & 0o100, 0);
        assert_eq!(fs::read(tool).unwrap(), b"fixture tool");

        let outside = fixture.path().join("unrelated-test-file");
        fs::write(&outside, b"outside fixture").unwrap();
        symlink(outside, source.join("bin/unrelated")).unwrap();
        assert!(DirectorySource::capture(&source, home.path()).is_err());
    }
}
