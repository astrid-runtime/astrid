//! Replay an empty-directory deletion only against the recorded native entry.
use cap_std::{ambient_authority, fs::Dir};
use std::{
    ffi::OsStr,
    io,
    path::{Component, Path},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "platform", rename_all = "snake_case")]
pub(super) enum Identity {
    Unix {
        device: u64,
        inode: u64,
        change_seconds: i64,
        change_nanos: i64,
    },
    Windows {
        identity: astrid_core::platform_fs::DirectoryIdentity,
    },
}

fn invalid_path() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid directory removal target",
    )
}

#[cfg(any(unix, windows))]
fn replaced() -> io::Error {
    io::Error::other("recorded system mount directory was replaced")
}

fn exact_child(parent: &Dir, leaf: &OsStr) -> io::Result<bool> {
    match parent.symlink_metadata(leaf) {
        Ok(metadata) if metadata.is_dir() => {},
        Ok(_) => return Err(io::Error::other("directory removal target changed kind")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    }
    for entry in parent.entries()? {
        if entry?.file_name() == leaf {
            return Ok(true);
        }
    }
    Err(io::Error::other(
        "directory removal target resolved through an alias",
    ))
}

fn parent_and_leaf<'a>(root: &Path, relative: &'a Path) -> io::Result<(Dir, Option<&'a OsStr>)> {
    let parent = relative.parent().ok_or_else(invalid_path)?;
    let leaf = relative.file_name().ok_or_else(invalid_path)?;
    let mut selected = Dir::open_ambient_dir(root, ambient_authority())?;
    for component in parent.components() {
        let Component::Normal(name) = component else {
            return Err(invalid_path());
        };
        if !exact_child(&selected, name)? {
            return Ok((selected, None));
        }
        let next =
            cap_primitives::fs::open_dir_nofollow(&selected.into_std_file(), Path::new(name))?;
        selected = Dir::from_std_file(next);
    }
    let leaf = exact_child(&selected, leaf)?.then_some(leaf);
    Ok((selected, leaf))
}

#[cfg(unix)]
fn unix_identity(parent: &Dir, leaf: &OsStr) -> io::Result<Identity> {
    use std::os::unix::fs::MetadataExt as _;
    let parent = parent.try_clone()?.into_std_file();
    let selected = cap_primitives::fs::open_dir_nofollow(&parent, Path::new(leaf))?;
    let metadata = selected.metadata()?;
    Ok(Identity::Unix {
        device: metadata.dev(),
        inode: metadata.ino(),
        change_seconds: metadata.ctime(),
        change_nanos: metadata.ctime_nsec(),
    })
}

pub(super) fn capture(root: &Path, relative: &Path) -> io::Result<Option<Identity>> {
    let (parent, leaf) = parent_and_leaf(root, relative)?;
    let Some(leaf) = leaf else { return Ok(None) };
    #[cfg(unix)]
    {
        unix_identity(&parent, leaf).map(Some)
    }
    #[cfg(windows)]
    {
        let _ = (parent, leaf);
        let selected = astrid_core::platform_fs::CapturedDirectory::open(&root.join(relative))?;
        Ok(Some(Identity::Windows {
            identity: selected.identity(),
        }))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (parent, leaf);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "directory identity unavailable",
        ))
    }
}

pub(super) fn remove(root: &Path, relative: &Path, expected: Option<Identity>) -> io::Result<()> {
    let (parent, leaf) = parent_and_leaf(root, relative)?;
    let Some(leaf) = leaf else {
        // A previous process can exit after unlink and before the parent fence.
        #[cfg(unix)]
        parent.open(".")?.sync_all()?;
        return Ok(());
    };
    #[cfg(unix)]
    {
        let observed = unix_identity(&parent, leaf)?;
        let leaf = super::decision::directory_operand(leaf, Some(observed) == expected)
            .ok_or_else(replaced)?;
        // Unix rmdir is name-relative. External writers to this parent between
        // the identity sample and rmdir remain outside the projection lock.
        parent.remove_dir(leaf)?;
        parent.open(".")?.sync_all()
    }
    #[cfg(windows)]
    {
        let _ = (parent, leaf);
        let selected = astrid_core::platform_fs::CapturedDirectory::open(&root.join(relative))?;
        let observed = Identity::Windows {
            identity: selected.identity(),
        };
        super::decision::directory_operand(selected, Some(observed) == expected)
            .ok_or_else(replaced)?
            .remove_empty()
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (parent, leaf, expected);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "directory removal unavailable",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_preserves_a_replacement_or_nonempty_directory() {
        let root = tempfile::tempdir().unwrap();
        let path = Path::new("owned");
        std::fs::create_dir(root.path().join(path)).unwrap();
        let expected = capture(root.path(), path).unwrap();
        std::fs::rename(root.path().join(path), root.path().join("original")).unwrap();
        std::fs::create_dir(root.path().join(path)).unwrap();
        assert!(remove(root.path(), path, expected).is_err());
        assert!(root.path().join(path).is_dir());

        std::fs::write(root.path().join(path).join("keep"), b"unrelated").unwrap();
        let expected = capture(root.path(), path).unwrap();
        assert!(remove(root.path(), path, expected).is_err());
        assert_eq!(
            std::fs::read(root.path().join(path).join("keep")).unwrap(),
            b"unrelated"
        );
    }
}
