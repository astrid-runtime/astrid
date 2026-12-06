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

    #[cfg(unix)]
    #[test]
    fn entries_that_resolve_outside_the_capsule_are_refused() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().join("capsule");
        fs::create_dir(&root).unwrap();
        let root = root.canonicalize().unwrap();
        fs::create_dir_all(root.join("bin")).unwrap();
        fs::create_dir(root.join("fat")).unwrap();
        fs::create_dir(root.join("linked")).unwrap();
        fs::write(fixture.path().join("outside-tool"), []).unwrap();
        std::os::unix::fs::symlink(
            fixture.path().join("outside-tool"),
            root.join("bin").join("file-link"),
        )
        .unwrap();
        std::os::unix::fs::symlink(fixture.path(), root.join("linked").join("up")).unwrap();
        std::os::unix::fs::symlink(
            fixture.path().join("outside-tool"),
            root.join("fat").join(env!("TARGET")),
        )
        .unwrap();

        let slice = format!("fat/{}", env!("TARGET"));
        for command in [
            "bin/file-link",
            "linked/up/outside-tool",
            "../outside-tool",
            slice.as_str(),
            // A directory entry takes the architecture-slice branch, where the
            // slice itself is the link that leaves the capsule.
            "fat",
        ] {
            let error = resolve(command, &root).expect_err(command);
            assert!(
                matches!(error, CapsuleError::UnsupportedEntryPoint(_)),
                "{command}: {error}"
            );
            assert!(
                error
                    .to_string()
                    .contains("resolves outside the capsule directory"),
                "{command}: {error}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn an_entry_that_is_not_a_regular_file_is_refused() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().join("capsule");
        fs::create_dir_all(root.join("bin")).unwrap();
        let root = root.canonicalize().unwrap();
        let _socket =
            std::os::unix::net::UnixListener::bind(root.join("bin").join("tool")).unwrap();

        let error = resolve("bin/tool", &root).expect_err("socket entry");
        assert!(
            error.to_string().contains("is not a regular file"),
            "{error}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_resolved_path_that_is_not_utf_8_is_refused_with_its_path() {
        use std::os::unix::ffi::OsStrExt as _;

        let fixture = tempfile::tempdir().unwrap();
        let root = fixture
            .path()
            .join(std::ffi::OsStr::from_bytes(b"capsule-\xff"));
        fs::create_dir(&root).unwrap();
        let root = root.canonicalize().unwrap();
        fs::create_dir(root.join("bin")).unwrap();
        fs::write(root.join("bin").join("tool"), []).unwrap();

        let error = resolve("bin/tool", &root).expect_err("non-UTF-8 path");
        let message = error.to_string();
        assert!(message.contains("is not valid UTF-8"), "{message}");
        assert!(
            message.contains(&root.display().to_string()),
            "refusal must name the path: {message}"
        );
    }
}
