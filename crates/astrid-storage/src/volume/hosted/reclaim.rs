//! Crash-safe physical reclamation for the hosted volume adapter.

use super::IndexCheckpoint;
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::sync::{Mutex, OnceLock};

use fs2::FileExt as _;

use super::reclaim_cleanup::{CleanupError, cleanup_confirmed};
use super::reclaim_region::{
    RecoveryArtifact, SwapError, finish_name_publication, promote_locked, publish_prepared,
    select_artifact,
};
use super::{ContainerState, HostedFileVolume, Operation, RegionState, VOLUME_MAGIC};

// Tests pause immediately before atomic publication, with both inode locks
// held.
#[cfg(test)]
type SwapHook = Box<dyn FnOnce() + Send + 'static>;

#[cfg(test)]
static SWAP_HOOK: OnceLock<Mutex<BTreeMap<PathBuf, SwapHook>>> = OnceLock::new();

#[cfg(test)]
pub(crate) fn set_test_swap_hook(path: PathBuf, hook: SwapHook) {
    SWAP_HOOK
        .get_or_init(|| Mutex::new(BTreeMap::new()))
        .lock()
        .expect("hosted reclaim test hook lock")
        .insert(path, hook);
}

#[cfg(test)]
fn run_test_swap_hook(path: &Path) {
    let hook = SWAP_HOOK
        .get_or_init(|| Mutex::new(BTreeMap::new()))
        .lock()
        .expect("hosted reclaim test hook lock")
        .remove(path);
    if let Some(hook) = hook {
        hook();
    }
}

#[cfg(not(test))]
#[inline]
fn run_test_swap_hook(_path: &Path) {}

pub(super) fn temp_path(path: &Path) -> PathBuf {
    sibling_path(path, ".compacting")
}

pub(super) fn previous_path(path: &Path) -> PathBuf {
    sibling_path(path, ".previous")
}

fn sibling_path(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

pub(super) fn recover_artifacts(
    path: &Path,
    #[cfg(windows)] runtime_private: bool,
) -> io::Result<File> {
    let temporary = temp_path(path);
    let previous = previous_path(path);
    let active = std::fs::symlink_metadata(path).is_ok();
    // The predecessor lock fences recovery throughout Windows rollback.
    let previous_exists = !active && std::fs::symlink_metadata(&previous).is_ok();
    let temporary_exists =
        !active && !previous_exists && std::fs::symlink_metadata(&temporary).is_ok();
    let selection = select_artifact(active, previous_exists, temporary_exists);
    let candidate = match selection {
        RecoveryArtifact::Previous => Some(&previous),
        RecoveryArtifact::Temporary => Some(&temporary),
        RecoveryArtifact::Active | RecoveryArtifact::Create => None,
    };
    if let Some(candidate) = candidate {
        let file = super::open::open_regular(
            candidate,
            false,
            #[cfg(windows)]
            runtime_private,
        )?;
        // No overwrite: a concurrent opener may have just created or
        // promoted the active path. Keep the locked source until recovery
        // validates the active container and removes obsolete artifacts.
        return promote_locked(
            file,
            lock_active,
            |handle| super::open::require_current(handle, candidate),
            || match promote(candidate, path) {
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
                result => result,
            },
            |handle| super::open::require_current(handle, path),
        );
    }
    let file = super::open::open_regular(
        path,
        matches!(selection, RecoveryArtifact::Create),
        #[cfg(windows)]
        runtime_private,
    )?;
    lock_active(&file)?;
    Ok(file)
}

pub(super) fn lock_active(file: &File) -> io::Result<()> {
    file.try_lock_exclusive().map_err(|error| {
        if error.raw_os_error() == fs2::lock_contended_error().raw_os_error()
            || error.kind() == io::ErrorKind::WouldBlock
        {
            io::Error::new(io::ErrorKind::WouldBlock, "Astrid volume is already open")
        } else {
            error
        }
    })
}

// Retain recovery artifacts until the locked active file has recovered and
// its name has been synchronized and confirmed.
pub(super) fn cleanup_artifacts(path: &Path, active: &File) -> io::Result<()> {
    let temporary = temp_path(path);
    let previous = previous_path(path);
    let temporary_exists = std::fs::symlink_metadata(&temporary).is_ok();
    let previous_exists = std::fs::symlink_metadata(&previous).is_ok();
    if !temporary_exists && !previous_exists {
        return Ok(());
    }
    cleanup_confirmed(
        active,
        |file| super::open::require_current(file, path),
        |file| sync_publication(path, file),
        |file| super::open::require_current(file, path),
        || {
            if temporary_exists {
                std::fs::remove_file(&temporary)?;
            }
            if previous_exists {
                std::fs::remove_file(&previous)?;
            }
            Ok(())
        },
    )
    .map_err(|error| match error {
        CleanupError::BeforeRemoval(error) | CleanupError::Removing(error) => error,
    })
}

fn create_file(path: &Path, #[cfg(windows)] runtime_private: bool) -> io::Result<File> {
    #[cfg(windows)]
    if runtime_private {
        return astrid_core::platform_fs::create_new_private_file_shared(path);
    }
    let mut options = OpenOptions::new();
    options.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    options.open(path)
}

pub(super) fn reclaim(volume: &HostedFileVolume) -> io::Result<()> {
    let _open_guard = volume.open_lock.lock();
    let mut state = volume.state.lock();
    reclaim_locked(
        &volume.path,
        &mut state,
        #[cfg(windows)]
        volume.retained_root.is_some(),
    )
}

pub(super) fn reclaim_locked(
    path: &Path,
    state: &mut ContainerState,
    #[cfg(windows)] runtime_private: bool,
) -> io::Result<()> {
    finish_publication(path, state)?;
    let temporary = temp_path(path);
    let previous = previous_path(path);
    if std::fs::symlink_metadata(&temporary).is_ok() {
        std::fs::remove_file(&temporary)?;
    }
    if std::fs::symlink_metadata(&previous).is_ok() {
        std::fs::remove_file(&previous)?;
    }
    let temporary_file = create_file(
        &temporary,
        #[cfg(windows)]
        runtime_private,
    )?;
    let mut rebuilt = ContainerState {
        checkpoint_format: state.checkpoint_format,
        index_checkpoint: IndexCheckpoint::NotPrepared,
        file: temporary_file,
        sequence: 0,
        valid_len: 0,
        durable_len: 0,
        last_commit_offset: 0,
        last_snapshot_end: 0,
        boundary_pending: false,
        footer_pending: true,
        physical_tail: super::PhysicalTail::Exact,
        flush_state: super::FlushState::Required,
        publication_pending: false,
        #[cfg(windows)]
        restore: super::RestoreState::NotRequired,
        regions: BTreeMap::new(),
    };
    // Magic is a file mutation: mark uncertain before the write, Exact only after
    // valid_len catches up to the published header.
    rebuilt.physical_tail = super::PhysicalTail::MayExceed;
    rebuilt.file.write_all(&VOLUME_MAGIC)?;
    rebuilt.valid_len = u64::try_from(VOLUME_MAGIC.len())
        .map_err(|_| io::Error::other("volume header length overflow"))?;
    rebuilt.physical_tail = super::PhysicalTail::Exact;
    super::reclaim_region::visit_reclaim_regions(
        &state.regions,
        &mut RegionRebuild {
            source: &mut state.file,
            rebuilt: &mut rebuilt,
        },
    )?;
    HostedFileVolume::make_durable(&mut rebuilt)?;
    // Both inode handles stay locked through publication. Unix replacement is
    // atomic. Windows uses durable staged moves with a mandatory restore on
    // failure, and can move the file before reporting a flush error.
    match publish_prepared(
        &rebuilt.file,
        File::sync_all,
        fs2::FileExt::try_lock_exclusive,
        |file| {
            run_test_swap_hook(path);
            publish(&temporary, path, state, file)
        },
    ) {
        Ok(()) => {},
        Err(SwapError::Prepare(error)) => return Err(error),
        Err(SwapError::Publish(error)) => {
            #[cfg(windows)]
            if super::open::require_current(&rebuilt.file, path).is_ok() {
                // Require a successful publication flush before acknowledging.
                rebuilt.flush_state = super::FlushState::Required;
                rebuilt.publication_pending = true;
                *state = rebuilt;
            }
            return Err(error);
        },
    }
    // Install the newly active handle before any further fallible operation.
    rebuilt.flush_state = super::FlushState::Required;
    rebuilt.publication_pending = true;
    *state = rebuilt;
    finish_publication(path, state)
}

pub(super) fn finish_publication(path: &Path, state: &mut ContainerState) -> io::Result<()> {
    #[cfg(windows)]
    super::reclaim_cleanup::finish_rollback(
        &mut state.restore,
        || {
            if super::open::require_current(&state.file, path).is_err() {
                super::open::require_current(&state.file, &previous_path(path))?;
                restore_name(path, &state.file)?;
            }
            Ok(())
        },
        || flush_publication(&state.file),
        || {
            if temp_path(path).exists() {
                std::fs::remove_file(temp_path(path))?;
            }
            Ok(())
        },
    )?;
    finish_name_publication(
        &mut state.publication_pending,
        || sync_publication(path, &state.file),
        || {
            #[cfg(windows)]
            if previous_path(path).exists() {
                std::fs::remove_file(previous_path(path))?;
            }
            Ok(())
        },
    )
}

#[cfg(windows)]
fn restore_name(path: &Path, file: &File) -> io::Result<()> {
    if let Err(error) = promote(&previous_path(path), path)
        && super::open::require_current(file, path).is_err()
    {
        return Err(error);
    }
    Ok(())
}

#[cfg(windows)]
fn flush_publication(file: &File) -> io::Result<()> {
    #[cfg(test)]
    if FAIL_PUBLICATION_FLUSH.with(|fail| fail.replace(false)) {
        return Err(io::Error::other("injected publication flush failure"));
    }
    file.sync_all()
}

#[cfg(test)]
thread_local! {
    pub(super) static FAIL_DIRECTORY_SYNC: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn sync_publication(path: &Path, file: &File) -> io::Result<()> {
    #[cfg(test)]
    if FAIL_DIRECTORY_SYNC.with(|fail| fail.replace(false)) {
        return Err(io::Error::other("injected directory flush failure"));
    }
    #[cfg(windows)]
    {
        let _ = path;
        flush_publication(file)
    }
    #[cfg(not(windows))]
    {
        let _ = file;
        sync_parent(path)
    }
}

#[cfg(not(windows))]
fn sync_parent(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        File::open(path.parent().unwrap_or_else(|| Path::new(".")))?.sync_all()
    }
    #[cfg(not(unix))]
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "volume publication durability is unsupported",
    ))
}

struct RegionRebuild<'a> {
    source: &'a mut File,
    rebuilt: &'a mut ContainerState,
}

impl super::reclaim_region::ReclaimRegionVisitor<super::VolumeRegion, RegionState>
    for RegionRebuild<'_>
{
    type Error = io::Error;

    fn visit(&mut self, region: &super::VolumeRegion, source: &RegionState) -> io::Result<()> {
        HostedFileVolume::append(self.rebuilt, Operation::Create, region, 0, &[])?;
        self.rebuilt
            .regions
            .insert(region.clone(), RegionState::default());
        if let Some((length, physical)) = super::reclaim_region::copy_region(
            region,
            source,
            source.length,
            |key, selected, length| {
                let mut reader = RegionReader {
                    file: self.source,
                    region: selected,
                    offset: 0,
                };
                super::stream::append_from(
                    self.rebuilt,
                    Operation::Write,
                    key,
                    0,
                    length,
                    &mut reader,
                )
                .map(|(physical, _)| physical)
            },
        )? {
            let destination = self
                .rebuilt
                .regions
                .get_mut(region)
                .ok_or_else(|| io::Error::other("rebuilt volume region disappeared"))?;
            destination.extents = super::reclaim_region::reclaimed_extent(length, physical);
            destination.length = length;
        }
        Ok(())
    }
}

struct RegionReader<'a> {
    file: &'a mut File,
    region: &'a RegionState,
    offset: u64,
}

impl Read for RegionReader<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        super::reclaim_region::read_next(
            &mut self.offset,
            self.region.length,
            buffer.len(),
            |offset, length| {
                super::region_io::read(self.file, self.region, offset, &mut buffer[..length])
                    .map(|_| ())
            },
        )
    }
}

#[cfg(unix)]
fn publish(
    source: &Path,
    destination: &Path,
    _state: &mut ContainerState,
    _rebuilt: &File,
) -> io::Result<()> {
    std::fs::rename(source, destination)
}

#[cfg(all(test, windows))]
thread_local! {
    pub(super) static FAIL_PROMOTIONS: std::cell::RefCell<std::collections::VecDeque<bool>> = const { std::cell::RefCell::new(std::collections::VecDeque::new()) };
    pub(super) static FAIL_AFTER_PROMOTIONS: std::cell::RefCell<std::collections::VecDeque<bool>> = const { std::cell::RefCell::new(std::collections::VecDeque::new()) };
    pub(super) static FAIL_PUBLICATION_FLUSH: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    pub(super) static AFTER_DETACH: std::cell::RefCell<Option<SwapHook>> = const { std::cell::RefCell::new(None) };
}

#[cfg(windows)]
fn publish(
    source: &Path,
    destination: &Path,
    state: &mut ContainerState,
    rebuilt: &File,
) -> io::Result<()> {
    // Windows rejects replacing an exclusively locked destination. Detach its
    // name without replacing an inode, keeping both locks through the move.
    // Every prefix has a fully flushed old or rebuilt recovery candidate.
    let previous = previous_path(destination);
    if let Err(error) = promote(destination, &previous) {
        // A failed write-through move may have changed the namespace before
        // reporting its flush error. Only a verified old active inode permits
        // the unchanged-state path; otherwise restoration remains mandatory.
        state.restore = if super::open::require_current(&state.file, destination).is_ok() {
            super::RestoreState::NotRequired
        } else {
            super::RestoreState::Required
        };
        return Err(error);
    }
    state.restore = super::RestoreState::Required;
    #[cfg(test)]
    if let Some(hook) = AFTER_DETACH.with(|hook| hook.borrow_mut().take()) {
        hook();
    }
    if let Err(error) = promote(source, destination) {
        // Restore the old namespace before allowing a later successful sync.
        // If restoration also fails, finish_publication retries it; no flush
        // acknowledgement or Drop flush may bypass the unresolved move.
        if super::open::require_current(rebuilt, destination).is_err() {
            let _ = finish_publication(destination, state);
        }
        return Err(error);
    }
    state.restore = super::RestoreState::NotRequired;
    Ok(())
}

#[cfg(windows)]
fn promote(source: &Path, destination: &Path) -> io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::MOVEFILE_WRITE_THROUGH;
    #[cfg(test)]
    if FAIL_PROMOTIONS.with(|fail| fail.borrow_mut().pop_front().unwrap_or(false)) {
        return Err(io::Error::other("injected Windows promotion failure"));
    }
    rename_windows(source, destination, MOVEFILE_WRITE_THROUGH)?;
    #[cfg(test)]
    if FAIL_AFTER_PROMOTIONS.with(|fail| fail.borrow_mut().pop_front().unwrap_or(false)) {
        return Err(io::Error::other("injected post-move Windows flush failure"));
    }
    Ok(())
}

#[cfg(unix)]
fn promote(source: &Path, destination: &Path) -> io::Result<()> {
    std::fs::hard_link(source, destination)?;
    sync_parent(destination)
}

#[cfg(windows)]
fn rename_windows(source: &Path, destination: &Path, flags: u32) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt as _;
    use windows_sys::Win32::Storage::FileSystem::MoveFileExW;
    let wide = |path: &Path| -> io::Result<Vec<u16>> {
        let mut value: Vec<_> = path.as_os_str().encode_wide().collect();
        if value.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "volume path contains NUL",
            ));
        }
        value.push(0);
        Ok(value)
    };
    let source = wide(source)?;
    let destination = wide(destination)?;
    // SAFETY: both NUL-terminated buffers remain live for this call. No
    // cross-volume copy fallback is allowed; staging is a sibling file.
    #[allow(unsafe_code)]
    if unsafe { MoveFileExW(source.as_ptr(), destination.as_ptr(), flags) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn publish(
    _source: &Path,
    _destination: &Path,
    _state: &mut ContainerState,
    _rebuilt: &File,
) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "atomic volume publication is unsupported",
    ))
}

#[cfg(not(any(unix, windows)))]
fn promote(_source: &Path, _destination: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "volume artifact promotion is unsupported",
    ))
}
