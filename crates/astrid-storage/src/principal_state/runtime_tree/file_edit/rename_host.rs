//! Retain native rename operands and reject an unrelated host destination.
use super::rename_decision::{HostMove, choose_host_move};
use cap_std::{ambient_authority, fs::Dir};
use std::{
    ffi::OsStr,
    fs::File,
    io,
    path::{Component, Path},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "platform", rename_all = "snake_case")]
pub(super) enum Stamp {
    Unix {
        device: u64,
        inode: u64,
        modified_seconds: i64,
        modified_nanos: i64,
    },
    Windows {
        identity: astrid_core::platform_fs::DirectoryIdentity,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "platform", rename_all = "snake_case")]
enum ParentIdentity {
    Unix {
        device: u64,
        inode: u64,
    },
    Windows {
        identity: astrid_core::platform_fs::DirectoryIdentity,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) struct Endpoint {
    parent: ParentIdentity,
    pub(super) entry: Option<Stamp>,
}

struct Slot<'a> {
    parent: Dir,
    name: &'a OsStr,
}

impl<'a> Slot<'a> {
    fn bind(root: &Path, relative: &'a Path) -> io::Result<Self> {
        if cfg!(windows)
            && relative.to_str().is_none_or(|path| {
                path.contains(['\\', ':']) || path.split('/').any(|part| part.ends_with(['.', ' ']))
            })
        {
            return Err(invalid());
        }
        let parent = relative.parent().ok_or_else(invalid)?;
        let name = relative.file_name().ok_or_else(invalid)?;
        let mut dir = Dir::open_ambient_dir(root, ambient_authority())?;
        for component in parent.components() {
            let Component::Normal(part) = component else {
                return Err(invalid());
            };
            if !exact_spelling(&dir, part)? {
                return Err(io::ErrorKind::NotFound.into());
            }
            dir = Dir::from_std_file(cap_primitives::fs::open_dir_nofollow(
                &dir.into_std_file(),
                Path::new(part),
            )?);
        }
        Ok(Self { parent: dir, name })
    }

    fn parent_identity(&self) -> io::Result<ParentIdentity> {
        let parent = self.parent.try_clone()?.into_std_file();
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            let metadata = parent.metadata()?;
            Ok(ParentIdentity::Unix {
                device: metadata.dev(),
                inode: metadata.ino(),
            })
        }
        #[cfg(windows)]
        {
            let identity = astrid_core::platform_fs::directory_capability::file_identity(&parent)?;
            Ok(ParentIdentity::Windows { identity })
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = parent;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "rename parent identity unavailable",
            ))
        }
    }

    fn capture(&self, directory: bool) -> io::Result<Option<(Stamp, File)>> {
        let metadata = match self.parent.symlink_metadata(self.name) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        if !exact_spelling(&self.parent, self.name)?
            || if directory {
                !metadata.is_dir()
            } else {
                !metadata.is_file()
            }
        {
            return Err(io::Error::other(
                "system mount rename host entry changed kind or spelling",
            ));
        }
        let parent = self.parent.try_clone()?.into_std_file();
        let f = open_child(&parent, self.name, directory)?;
        let metadata = f.metadata()?;
        if if directory {
            !metadata.is_dir()
        } else {
            !metadata.is_file()
        } {
            return Err(io::Error::other(
                "system mount rename captured entry changed kind",
            ));
        }
        #[cfg(unix)]
        let stamp = {
            use std::os::unix::fs::MetadataExt as _;
            Stamp::Unix {
                device: metadata.dev(),
                inode: metadata.ino(),
                modified_seconds: metadata.mtime(),
                modified_nanos: metadata.mtime_nsec(),
            }
        };
        #[cfg(windows)]
        let stamp = Stamp::Windows {
            identity: astrid_core::platform_fs::directory_capability::file_identity(&f)?,
        };
        #[cfg(not(any(unix, windows)))]
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "native rename identity unavailable",
        ));
        #[cfg(any(unix, windows))]
        Ok(Some((stamp, f)))
    }
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid system mount rename path",
    )
}

fn exact_spelling(parent: &Dir, name: &OsStr) -> io::Result<bool> {
    for entry in parent.entries()? {
        if entry?.file_name() == name {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(unix)]
fn open_child(parent: &File, name: &OsStr, directory: bool) -> io::Result<File> {
    use nix::fcntl::{OFlag, openat};
    let mut flags = OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC;
    if directory {
        flags |= OFlag::O_DIRECTORY;
    }
    Ok(File::from(openat(
        parent,
        Path::new(name),
        flags,
        nix::sys::stat::Mode::empty(),
    )?))
}

#[cfg(windows)]
fn open_child(parent: &File, name: &OsStr, directory: bool) -> io::Result<File> {
    use astrid_core::platform_fs::directory_capability as native;
    if directory {
        native::open_directory_child_for_exclusive_rename(parent, name)
    } else {
        native::open_file_child_for_exclusive_rename(parent, name)
    }
}

#[cfg(not(any(unix, windows)))]
fn open_child(_parent: &File, _name: &OsStr, _directory: bool) -> io::Result<File> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "native rename unavailable",
    ))
}

pub(super) fn capture(root: &Path, path: &Path, directory: bool) -> io::Result<Endpoint> {
    let slot = Slot::bind(root, path)?;
    Ok(Endpoint {
        parent: slot.parent_identity()?,
        entry: slot.capture(directory)?.map(|(stamp, _)| stamp),
    })
}

pub(super) fn finish(
    root: &Path,
    from: &Path,
    to: &Path,
    directory: bool,
    source: Endpoint,
    before_target: Endpoint,
) -> io::Result<()> {
    let from = Slot::bind(root, from)?;
    let to = Slot::bind(root, to)?;
    if from.parent_identity()? != source.parent || to.parent_identity()? != before_target.parent {
        return Err(io::Error::other(
            "system mount rename parent no longer matches its intent",
        ));
    }
    let source_stamp = source
        .entry
        .ok_or_else(|| io::Error::other("missing recorded system mount rename source"))?;
    let source_now = from.capture(directory)?;
    let target_now = to.capture(directory)?.map(|(stamp, _)| stamp);
    match choose_host_move(
        source_now.map(|(stamp, handle)| (stamp == source_stamp, handle)),
        target_now == before_target.entry,
        target_now == Some(source_stamp),
    ) {
        HostMove::Move(handle) => {
            #[cfg(unix)]
            {
                let _handle = handle;
                from.parent.rename(from.name, &to.parent, to.name)?;
            }
            #[cfg(windows)]
            astrid_core::platform_fs::directory_capability::rename_handle(
                &handle,
                &to.parent.try_clone()?.into_std_file(),
                to.name,
                before_target.entry.is_some(),
            )?;
            #[cfg(not(any(unix, windows)))]
            {
                let _handle = handle;
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "native rename unavailable",
                ));
            }
        },
        HostMove::AlreadyMoved => {},
        HostMove::Unexpected => {
            return Err(io::Error::other(
                "system mount rename operands no longer match their intent",
            ));
        },
    }
    #[cfg(unix)]
    {
        let destination = to.parent.open(".").and_then(|parent| parent.sync_all());
        super::super::edit_receipt::flush_after_replace(destination, || {
            from.parent.open(".")?.sync_all()
        })?;
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn pending_rename_refuses_a_replacement_parent_or_destination() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path();
        let old = Path::new("source/entry");
        let new = Path::new("target/entry");
        std::fs::create_dir(root.join("source")).unwrap();
        std::fs::create_dir(root.join("target")).unwrap();
        std::fs::write(root.join(old), b"source").unwrap();
        let original = capture(root, old, false).unwrap();
        let empty = capture(root, new, false).unwrap();
        std::fs::write(root.join(new), b"unrelated").unwrap();
        assert!(finish(root, old, new, false, original, empty).is_err());
        assert_eq!(std::fs::read(root.join(new)).unwrap(), b"unrelated");

        std::fs::rename(root.join("target"), root.join("former-target")).unwrap();
        std::fs::create_dir(root.join("target")).unwrap();
        assert!(finish(root, old, new, false, original, empty).is_err());
        assert_eq!(std::fs::read(root.join(old)).unwrap(), b"source");
        assert!(!root.join(new).exists());
        assert_eq!(
            std::fs::read(root.join("former-target/entry")).unwrap(),
            b"unrelated"
        );
    }
}
