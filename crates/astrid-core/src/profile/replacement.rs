//! Retain the selected profile directory across replacement and confirmation.
use std::io;
use std::path::{Path, PathBuf};

use super::{PrincipalProfile, ProfileResult};

/// An existing profile's destination for a device removal.
///
/// On Unix, the same directory descriptor supplies the read, replacement and
/// durability barrier. The path remains available for checking the binding.
#[derive(Debug)]
pub struct ProfileReplacement {
    path: PathBuf,
    #[cfg(unix)]
    parent: std::fs::File,
}

impl ProfileReplacement {
    /// Open the profile's existing destination.
    ///
    /// # Errors
    /// Fails if the destination has no name or the Unix parent cannot be opened.
    pub fn open(path: PathBuf) -> ProfileResult<Self> {
        if path.file_name().is_none() {
            return Err(
                io::Error::new(io::ErrorKind::InvalidInput, "profile has no filename").into(),
            );
        }
        #[cfg(unix)]
        let parent = platform::open_parent(&path)?;
        Ok(Self {
            path,
            #[cfg(unix)]
            parent,
        })
    }

    /// The path associated with this publication.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Read and validate the existing profile selected for removal.
    ///
    /// # Errors
    /// Fails if the profile is missing, unreadable or invalid.
    pub fn load(&self) -> ProfileResult<PrincipalProfile> {
        #[cfg(unix)]
        {
            super::document_io::load(self, platform::read, PrincipalProfile::parse_document)
        }
        #[cfg(not(unix))]
        {
            PrincipalProfile::load_required_from_path(&self.path)
        }
    }

    /// Replace the selected profile using the existing profile codec.
    ///
    /// # Errors
    /// Fails on an invalid profile or a filesystem publication error.
    pub fn save(&self, profile: &PrincipalProfile) -> ProfileResult<()> {
        #[cfg(unix)]
        {
            super::document_io::save(
                self,
                profile,
                |profile| {
                    profile.validate()?;
                    Ok(toml::to_string_pretty(profile)?)
                },
                platform::replace,
            )
        }
        #[cfg(not(unix))]
        {
            profile.save_to_path(&self.path)
        }
    }

    /// Confirm the namespace update to the selected Unix directory.
    ///
    /// Other platforms use the profile writer's existing publication contract.
    ///
    /// # Errors
    /// Fails when the Unix directory changed or cannot be synced.
    pub fn confirm(&self) -> io::Result<()> {
        #[cfg(unix)]
        {
            super::replacement_barrier::confirm(
                &self.parent,
                self.path(),
                platform::verify_parent,
                std::fs::File::sync_all,
            )
        }
        #[cfg(not(unix))]
        {
            Ok(())
        }
    }
}

#[cfg(unix)]
mod platform {
    use super::ProfileReplacement;
    use crate::platform_fs::{
        open_existing_directory_no_follow, restrict_open_private_file_unix,
        validate_open_private_file_unix,
    };
    use crate::profile::ProfileResult;
    use nix::fcntl::{OFlag, openat, renameat};
    use nix::sys::stat::Mode;
    use nix::unistd::{UnlinkatFlags, unlinkat};
    use std::cell::Cell;
    use std::ffi::OsStr;
    use std::fs::File;
    use std::io::{self, Read as _, Write as _};
    use std::os::unix::fs::MetadataExt as _;
    use std::path::Path;

    fn io_error(error: nix::errno::Errno) -> io::Error {
        io::Error::from_raw_os_error(error as i32)
    }

    pub(super) fn open_parent(path: &Path) -> io::Result<File> {
        let parent = path
            .parent()
            .ok_or_else(|| io::Error::other("profile has no parent"))?;
        open_existing_directory_no_follow(parent)
    }

    pub(super) fn verify_parent(parent: &File, path: &Path) -> io::Result<()> {
        let selected = parent.metadata()?;
        let named = open_parent(path)?.metadata()?;
        if (selected.dev(), selected.ino()) != (named.dev(), named.ino()) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "profile directory changed",
            ));
        }
        Ok(())
    }

    fn name(target: &ProfileReplacement) -> io::Result<&OsStr> {
        target
            .path
            .file_name()
            .ok_or_else(|| io::Error::other("profile has no filename"))
    }

    pub(super) fn read(target: &ProfileReplacement) -> ProfileResult<String> {
        verify_parent(&target.parent, &target.path)?;
        let flags = OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC | OFlag::O_NONBLOCK;
        let mut file = File::from(
            openat(&target.parent, name(target)?, flags, Mode::empty()).map_err(io_error)?,
        );
        if validate_open_private_file_unix(&file, &target.path).is_err() {
            restrict_open_private_file_unix(&file, &target.path)?;
            validate_open_private_file_unix(&file, &target.path)?;
        }
        let mut text = String::new();
        file.read_to_string(&mut text)?;
        verify_parent(&target.parent, &target.path)?;
        Ok(text)
    }

    pub(super) fn replace(target: &ProfileReplacement, bytes: &[u8]) -> ProfileResult<()> {
        verify_parent(&target.parent, &target.path)?;
        let parent = &target.parent;
        let stage = format!(".astrid-profile-{}.tmp", uuid::Uuid::new_v4().simple());
        let opened = Cell::new(false);
        let replaced = super::super::staged_replace::replace(
            OsStr::new(&stage),
            name(target)?,
            bytes,
            |name| {
                let flags = OFlag::O_WRONLY
                    | OFlag::O_NOFOLLOW
                    | OFlag::O_CLOEXEC
                    | OFlag::O_CREAT
                    | OFlag::O_EXCL;
                let file = File::from(
                    openat(parent, name, flags, Mode::from_bits_truncate(0o600))
                        .map_err(io_error)?,
                );
                opened.set(true);
                if validate_open_private_file_unix(&file, &target.path).is_err() {
                    restrict_open_private_file_unix(&file, &target.path)?;
                    validate_open_private_file_unix(&file, &target.path)?;
                }
                Ok::<_, io::Error>(file)
            },
            |mut file, bytes| file.write_all(bytes),
            |file| file.sync_all(),
            |stage, name| renameat(parent, stage, parent, name).map_err(io_error),
        );
        if replaced.is_err() && opened.get() {
            let _ = unlinkat(parent, OsStr::new(&stage), UnlinkatFlags::NoRemoveDir);
        }
        replaced?;
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::{PrincipalProfile, ProfileReplacement};
    use std::fs;
    use std::io;

    #[test]
    fn replacing_the_named_directory_refuses_profile_confirmation() {
        let home = tempfile::tempdir().unwrap();
        let parent = home.path().join("profiles");
        let detached = home.path().join("detached");
        let path = parent.join("owner.toml");
        let original = PrincipalProfile {
            enabled: true,
            ..Default::default()
        };
        original.save_to_path(&path).unwrap();

        let publication = ProfileReplacement::open(path.clone()).unwrap();
        let mut updated = publication.load().unwrap();
        assert!(updated.enabled);
        updated.enabled = false;
        publication.save(&updated).unwrap();
        publication.confirm().unwrap();
        fs::rename(&parent, &detached).unwrap();
        original.save_to_path(&path).unwrap();

        assert_eq!(
            publication.confirm().unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert!(matches!(
            publication.save(&updated),
            Err(super::super::ProfileError::Io(error))
                if error.kind() == io::ErrorKind::PermissionDenied
        ));
        assert!(
            PrincipalProfile::load_required_from_path(&path)
                .unwrap()
                .enabled
        );
        let anchored = detached.join(path.file_name().unwrap());
        assert!(
            !PrincipalProfile::load_required_from_path(&anchored)
                .unwrap()
                .enabled
        );
    }
}
