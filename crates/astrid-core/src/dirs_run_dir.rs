//! Validated resolution of the disposable runtime directory.

use std::io;
use std::path::{Component, Path, PathBuf};

use super::AstridHome;

const VARIABLE: &str = "ASTRID_RUN_DIR";

#[derive(Debug, Clone)]
pub(super) enum RunDirectory {
    Ambient,
    Default,
    External(PathBuf),
}

impl AstridHome {
    /// Capture the validated run-directory selection for one native lifecycle.
    ///
    /// # Errors
    /// Returns an error if the selected run directory is unsafe.
    pub fn bind_runtime_dir(mut self) -> io::Result<Self> {
        self.run_dir = match resolved(&self)? {
            Some(path) => RunDirectory::External(path),
            None => RunDirectory::Default,
        };
        Ok(self)
    }

    /// Ephemeral runtime directory (`run/`).
    #[must_use]
    pub fn run_dir(&self) -> PathBuf {
        match &self.run_dir {
            RunDirectory::Ambient => {
                configured_path(self).unwrap_or_else(|_| self.root.join("run"))
            },
            RunDirectory::Default => self.root.join("run"),
            RunDirectory::External(path) => path.clone(),
        }
    }

    /// Reject an `ASTRID_RUN_DIR` override that can overlap durable authority.
    ///
    /// Admission calls this before creating the durable root or any running
    /// projection. Path-only callers get a disposable fallback below the root
    /// rather than a sentinel file, but they must never drive lifecycle work
    /// without first passing [`Self::ensure`].
    ///
    /// # Errors
    ///
    /// Returns an error when the override is empty, relative, traverses a
    /// parent, is redirected, or is physically equal to, inside, or a parent
    /// of the durable root.
    pub fn validate_run_dir(&self) -> io::Result<()> {
        validate(self)
    }
}

pub(super) fn configured_path(home: &AstridHome) -> io::Result<PathBuf> {
    resolved(home).map(|path| path.unwrap_or_else(|| home.root().join("run")))
}

pub(super) fn validate(home: &AstridHome) -> io::Result<()> {
    resolved(home).map(drop)
}

fn resolved(home: &AstridHome) -> io::Result<Option<PathBuf>> {
    let path = match &home.run_dir {
        RunDirectory::Ambient => match std::env::var_os(VARIABLE) {
            Some(raw) => PathBuf::from(raw),
            None => return Ok(None),
        },
        RunDirectory::Default => return Ok(None),
        RunDirectory::External(path) => path.clone(),
    };
    if path.as_os_str().is_empty() {
        return Err(invalid("must not be empty"));
    }
    if !path.is_absolute() {
        return Err(invalid("must be an absolute path"));
    }
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
    {
        return Err(invalid("must not contain '.' or '..' path components"));
    }

    match std::fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{VARIABLE} is redirected: {}", path.display()),
            ));
        },
        Ok(metadata) if !metadata.is_dir() => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{VARIABLE} is not a real directory: {}", path.display()),
            ));
        },
        Ok(_) => {},
        Err(error) if error.kind() == io::ErrorKind::NotFound => {},
        Err(error) => return Err(error),
    }
    crate::platform_fs::verify_no_redirects(&path)?;

    let physical_run = physical_path(&path)?;
    let physical_root = physical_path(home.root())?;
    if paths_are_related(&physical_run, &physical_root)
        || directories_are_aliases(&physical_run, &physical_root)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{VARIABLE} overlaps the Astrid durable root: {} overlaps {}",
                path.display(),
                home.root().display()
            ),
        ));
    }
    Ok(Some(physical_run))
}

fn invalid(detail: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, format!("{VARIABLE} {detail}"))
}

pub(super) fn physical_path(path: &Path) -> io::Result<PathBuf> {
    if let Ok(physical) = std::fs::canonicalize(path) {
        return Ok(physical);
    }
    let mut missing = Vec::new();
    let mut existing_parent = path;
    while matches!(
        std::fs::symlink_metadata(existing_parent),
        Err(error) if error.kind() == io::ErrorKind::NotFound
    ) {
        let Some(name) = existing_parent.file_name() else {
            break;
        };
        missing.push(name.to_os_string());
        existing_parent = existing_parent.parent().expect("parent checked above");
    }
    let mut physical = std::fs::canonicalize(existing_parent)?;
    for name in missing.into_iter().rev() {
        physical.push(name);
    }
    if let Some(name) = path.file_name()
        && physical.file_name() != Some(name)
    {
        physical.push(name);
    }
    Ok(physical)
}

fn paths_are_related(run: &Path, root: &Path) -> bool {
    run == root || run.starts_with(root) || root.starts_with(run)
}

#[test]
fn related_runtime_paths_are_rejected_in_both_directions() {
    let root = Path::new("/tmp/astrid-root");
    let inside = Path::new("/tmp/astrid-root/run");
    let outside = Path::new("/tmp/astrid-outside");
    let sibling_prefix = Path::new("/tmp/astrid-root-parent");

    assert!(paths_are_related(root, root));
    assert!(paths_are_related(inside, root));
    assert!(paths_are_related(root, inside));
    assert!(paths_are_related(root, Path::new("/")));
    assert!(!paths_are_related(inside, outside));
    assert!(!paths_are_related(root, sibling_prefix));
}

#[cfg(unix)]
fn directories_are_aliases(run: &Path, root: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;

    match (
        std::fs::symlink_metadata(run),
        std::fs::symlink_metadata(root),
    ) {
        (Ok(run), Ok(root)) => run.dev() == root.dev() && run.ino() == root.ino(),
        _ => false,
    }
}

#[cfg(not(unix))]
fn directories_are_aliases(_run: &Path, _root: &Path) -> bool {
    false
}
