//! Resolve native MCP package paths before the manager can search for a command.

use std::{fs, io, path::Path};

use crate::error::{CapsuleError, CapsuleResult};

mod selection;
use selection::{Choice, select};

/// Resolve a granted native MCP command to the path the manager launches.
///
/// The caller must match `command` against the capsule's `host_process`
/// grants before calling this. An absolute command is returned unchanged only
/// because of that check: the grant names the exact system binary.
pub(super) fn resolve(command: &str, capsule: &Path) -> CapsuleResult<String> {
    let path = Path::new(command);
    if path.is_absolute() {
        return Ok(command.to_owned());
    }

    let bare = path.file_name() == Some(path.as_os_str());
    let root = capsule.canonicalize().map_err(|error| {
        unsupported(format!(
            "Cannot resolve native MCP capsule directory: {error}"
        ))
    })?;

    match select(inspect(&root, path), bare) {
        Choice::Package(resolved) => Ok(resolved),
        Choice::SearchPath => Ok(command.to_owned()),
        Choice::Missing => Err(unsupported(format!(
            "Native MCP package executable '{command}' is missing"
        ))),
        Choice::Refused(error) => Err(error),
    }
}

fn inspect(root: &Path, path: &Path) -> CapsuleResult<Option<String>> {
    let candidate = root.join(path);
    let canonical = match candidate.canonicalize() {
        Ok(canonical) => canonical,
        Err(error) => {
            // A present but unresolved entry (for example, a dangling link) is
            // still a package entry and cannot turn into a PATH search.
            if error.kind() == io::ErrorKind::NotFound
                && fs::symlink_metadata(&candidate)
                    .is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
            {
                return Ok(None);
            }
            return Err(unsupported(format!(
                "Cannot resolve native MCP executable '{}': {error}",
                candidate.display()
            )));
        },
    };
    require_inside(root, &canonical)?;
    let kind = fs::metadata(&canonical)
        .map_err(|error| unsupported(format!("Cannot inspect native MCP executable: {error}")))?;
    let file = if kind.is_dir() {
        let slice = canonical.join(env!("TARGET"));
        let resolved = slice.canonicalize().map_err(|_| invalid_slice(path))?;
        require_inside(root, &resolved)?;
        if !resolved.is_file() {
            return Err(invalid_slice(path));
        }
        resolved
    } else if kind.is_file() {
        canonical
    } else {
        return Err(unsupported(format!(
            "Native MCP package executable '{}' is not a regular file",
            path.display()
        )));
    };
    let display = file.display().to_string();
    let name = file.into_os_string().into_string().map_err(|_| {
        unsupported(format!(
            "Native MCP executable path '{display}' is not valid UTF-8"
        ))
    })?;
    Ok(Some(name))
}

fn require_inside(root: &Path, candidate: &Path) -> CapsuleResult<()> {
    if candidate.starts_with(root) {
        Ok(())
    } else {
        Err(unsupported(format!(
            "Native MCP executable '{}' resolves outside the capsule directory",
            candidate.display()
        )))
    }
}

fn invalid_slice(path: &Path) -> CapsuleError {
    unsupported(format!(
        "Fat binary directory '{}' does not contain a valid slice for the current architecture",
        path.display()
    ))
}

fn unsupported(message: String) -> CapsuleError {
    CapsuleError::UnsupportedEntryPoint(message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_paths_and_bare_names_have_distinct_resolution() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        let package = root.join("bin");
        fs::create_dir(&package).unwrap();
        let program = package.join("Fixture Tool");
        fs::write(&program, []).unwrap();

        assert_eq!(
            resolve("bin/Fixture Tool", &root).unwrap(),
            program.to_str().unwrap()
        );
        assert_eq!(resolve("tool-from-path", &root).unwrap(), "tool-from-path");
        assert!(resolve("./tool-from-path", &root).is_err());
        assert!(resolve("bin/tool-from-path", &root).is_err());
        assert!(resolve("tool-from-path", &root.join("missing-root")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn a_dangling_local_entry_cannot_select_path_lookup() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path();
        std::os::unix::fs::symlink(root.join("absent"), root.join("tool")).unwrap();
        assert!(resolve("tool", root).is_err());
    }
}
