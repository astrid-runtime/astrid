//! Resolve native MCP package paths before the manager can search for a command.

use std::{fs, io, path::Path};

use crate::error::{CapsuleError, CapsuleResult};

#[cfg(target_os = "linux")]
mod archive;
#[cfg(target_os = "linux")]
use archive::ArchiveInventory;
#[cfg(target_os = "linux")]
pub use archive::NativePackageEntries;

mod selection;
use selection::{Choice, select};

pub(super) fn resolve(command: &str, capsule: &Path) -> CapsuleResult<String> {
    let path = Path::new(command);
    if path.is_absolute() {
        return Ok(command.to_owned());
    }

    let root = capsule.canonicalize().map_err(root_error)?;
    Ok(finish(
        command,
        choose(command, inspect(&root, &root, path))?,
    ))
}

#[cfg(target_os = "linux")]
pub(super) fn resolve_hosted(
    command: &str,
    capsule: &Path,
) -> CapsuleResult<(
    String,
    Option<astrid_core::native_executable::PackageExecutable>,
)> {
    use astrid_core::native_executable::PackageDirectory;

    if Path::new(command).is_absolute() {
        return Ok((command.to_owned(), None));
    }
    let root = PackageDirectory::open(capsule).map_err(root_error)?;
    let selected = choose(
        command,
        inspect(root.path(), root.inspection_root(), Path::new(command)),
    )?;
    let Some(selected) = selected else {
        return Ok((command.to_owned(), None));
    };
    let pin = root.executable(Path::new(&selected)).map_err(|error| {
        unsupported(format!("Cannot pin native MCP package executable: {error}"))
    })?;
    Ok((command_name(pin.path())?, Some(pin)))
}

#[cfg(target_os = "linux")]
pub(super) fn resolve_archived(
    command: &str,
    capsule: &Path,
    archive: &ArchiveInventory,
) -> CapsuleResult<(
    String,
    Option<astrid_core::native_executable::PackageExecutable>,
)> {
    use astrid_core::native_executable::PackageDirectory;

    let path = Path::new(command);
    if path.is_absolute() {
        return Ok((command.to_owned(), None));
    }
    let root = PackageDirectory::open(capsule).map_err(root_error)?;
    let Some((relative, expected)) = choose(command, archive.inspect(path))? else {
        return Ok((command.to_owned(), None));
    };
    let pin = root
        .executable(&root.path().join(relative))
        .map_err(|error| {
            unsupported(format!(
                "Cannot pin authenticated native MCP package executable: {error}"
            ))
        })?;
    let pin = pin.into_sealed(expected).map_err(|error| {
        unsupported(format!(
            "Cannot seal native MCP package executable: {error}"
        ))
    })?;
    Ok((command_name(pin.path())?, Some(pin)))
}

fn root_error(error: io::Error) -> CapsuleError {
    unsupported(format!(
        "Cannot resolve native MCP capsule directory: {error}"
    ))
}

fn choose<P>(command: &str, observed: CapsuleResult<Option<P>>) -> CapsuleResult<Option<P>> {
    let path = Path::new(command);
    let bare = path.file_name() == Some(path.as_os_str());
    match select(observed, bare) {
        Choice::Package(resolved) => Ok(Some(resolved)),
        Choice::SearchPath => Ok(None),
        Choice::Missing => Err(unsupported(format!(
            "Native MCP package executable '{command}' is missing"
        ))),
        Choice::Refused(error) => Err(error),
    }
}

fn finish(command: &str, selected: Option<String>) -> String {
    selected.unwrap_or_else(|| command.to_owned())
}

fn inspect(root: &Path, inspection_root: &Path, path: &Path) -> CapsuleResult<Option<String>> {
    let candidate = inspection_root.join(path);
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
    let scoped = inspection_path(root, inspection_root, &canonical)?;
    let kind = fs::metadata(&scoped)
        .map_err(|error| unsupported(format!("Cannot inspect native MCP executable: {error}")))?;
    let file = if kind.is_dir() {
        let slice = scoped.join(env!("TARGET"));
        let resolved = slice.canonicalize().map_err(|_| invalid_slice(path))?;
        let resolved_in_package = inspection_path(root, inspection_root, &resolved)?;
        if !resolved_in_package.is_file() {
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
    command_name(&file).map(Some)
}

fn inspection_path(
    root: &Path,
    inspection_root: &Path,
    candidate: &Path,
) -> CapsuleResult<std::path::PathBuf> {
    let relative = candidate.strip_prefix(root).map_err(|_| {
        unsupported(format!(
            "Native MCP executable '{}' resolves outside the capsule directory",
            candidate.display()
        ))
    })?;
    Ok(inspection_root.join(relative))
}

fn command_name(path: &Path) -> CapsuleResult<String> {
    path.to_str().map(str::to_owned).ok_or_else(|| {
        unsupported(format!(
            "Native MCP executable path '{}' is not valid UTF-8",
            path.display()
        ))
    })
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

    #[cfg(target_os = "linux")]
    #[test]
    fn hosted_resolution_returns_the_held_file_name_and_identity() {
        use std::os::fd::AsRawFd as _;

        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        let program = root.join("fixture");
        fs::write(&program, b"fixture").unwrap();
        let (operand, pin) = resolve_hosted("./fixture", &root).unwrap();
        let (file, identity) = pin.unwrap().gate_pin().unwrap();
        let descriptor_name = fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())).unwrap();
        assert_eq!(Path::new(&operand), descriptor_name);
        assert_eq!(descriptor_name, program);
        let (_, expected) = astrid_core::native_executable::open_executable(&program).unwrap();
        assert!(identity.same_file(expected));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn durable_resolution_checks_the_held_archived_member_and_never_searches_for_it() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        let program = root.join("fixture");
        let archive = ArchiveInventory::from_archive([("fixture", b"trusted".as_slice())], []);

        // A missing durable member cannot silently select PATH, even when
        // the manifest used a bare command.
        assert!(resolve_archived("fixture", &root, &archive).is_err());
        fs::write(&program, b"invalid").unwrap();
        fs::set_permissions(
            &program,
            std::os::unix::fs::PermissionsExt::from_mode(0o755),
        )
        .unwrap();
        assert!(resolve_archived("fixture", &root, &archive).is_err());
        fs::write(&program, b"trusted and trailing").unwrap();
        assert!(resolve_archived("fixture", &root, &archive).is_err());
        fs::write(&program, b"trust").unwrap();
        assert!(resolve_archived("fixture", &root, &archive).is_err());
        fs::write(&program, b"trusted").unwrap();
        let (operand, pin) = resolve_archived("fixture", &root, &archive).unwrap();
        assert_eq!(Path::new(&operand), program);
        assert_eq!(pin.unwrap().path(), program);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn durable_resolution_selects_the_archive_slice_and_ignores_unlisted_projection_files() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        let relative_slice = concat!("fat/", env!("TARGET"));
        let archive = ArchiveInventory::from_archive([(relative_slice, b"slice".as_slice())], []);
        let program = root.join(relative_slice);
        fs::create_dir(root.join("fat")).unwrap();
        fs::write(&program, b"slice").unwrap();
        fs::set_permissions(
            &program,
            std::os::unix::fs::PermissionsExt::from_mode(0o755),
        )
        .unwrap();
        fs::write(root.join("local-only"), b"unlisted").unwrap();

        let (operand, pin) = resolve_archived("./fat", &root, &archive).unwrap();
        assert_eq!(Path::new(&operand), program);
        assert!(pin.is_some());
        let (command, pin) = resolve_archived("local-only", &root, &archive).unwrap();
        assert_eq!(command, "local-only");
        assert!(pin.is_none());
        assert!(resolve_archived("./local-only", &root, &archive).is_err());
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
