//! Issue mount IDs from the native domain's durable namespace registry.

use std::io;
use std::path::PathBuf;

use astrid_core::dirs::AstridHome;
use astrid_core::platform_fs::{
    PrivateFileProjection, create_private_directory, verify_no_redirects,
};
use astrid_core::storage_provider::StorageMountId;
use astrid_storage::principal_state::{MountWatermark, NativeMountAllocator};

use crate::Kernel;

// Store enrollment is unusual. Steady-state issuance uses only the storage CAS.
static ENROLLMENT: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub(crate) struct StartupMountWatermark {
    pub(crate) root: astrid_storage::storage_model::RootState,
    pub(crate) watermark: MountWatermark,
}

#[cfg(any(unix, all(windows, test)))]
pub(crate) async fn capture_startup_watermark(
    store: Option<&astrid_storage::principal_state::RuntimePrincipalStore>,
) -> io::Result<Option<StartupMountWatermark>> {
    let Some(store) = store else {
        return Ok(None);
    };
    let (root, watermark) = store
        .startup_mount_watermark()
        .await
        .map_err(|error| io::Error::other(format!("read recovered mount watermark: {error}")))?;
    super::lease_authority::require_rooted_mount_watermark(
        root,
        watermark,
        io::Error::other("recovered mount watermark has no System root"),
    )
    .map(|observation| {
        observation.map(|(root, watermark)| StartupMountWatermark { root, watermark })
    })
}

pub(super) async fn reserve(kernel: &Kernel) -> Result<StorageMountId, String> {
    let store = kernel
        .principal_store
        .clone()
        .ok_or_else(|| "native principal store is unavailable".to_owned())?;
    let home = kernel.astrid_home.clone();
    let registry = tokio::task::spawn_blocking(move || open_registry(&home))
        .await
        .map_err(|error| format!("mount namespace registry worker: {error}"))?
        .map_err(|error| format!("open mount namespace registry: {error}"))?;
    let allocator = NativeMountAllocator::open(store, &registry, &kernel.astrid_home)
        .await
        .map_err(|error| error.to_string())?;
    if let Some(startup) = &kernel.mount_startup_watermark {
        return allocator
            .reserve_from_floor(startup.watermark)
            .await
            .map_err(|error| {
                format!(
                    "reserve from startup System generation {}: {error}",
                    startup.root.generation.get()
                )
            });
    }
    if !allocator
        .is_enrolled()
        .await
        .map_err(|error| error.to_string())?
    {
        let _guard = ENROLLMENT.lock().await;
        if !allocator
            .is_enrolled()
            .await
            .map_err(|error| error.to_string())?
        {
            // The candidate is advisory. Exclusive durable creation grants the claim.
            let candidate = uuid::Uuid::new_v4().as_u64_pair().1 & ((1 << 58) - 1);
            allocator
                .enroll(candidate)
                .await
                .map_err(|error| error.to_string())?;
        }
    }
    allocator.reserve().await.map_err(|error| error.to_string())
}

fn open_registry(home: &AstridHome) -> io::Result<PathBuf> {
    #[cfg(test)]
    let parent = home.root().to_owned();
    #[cfg(not(test))]
    let parent = registry_parent(home)?;
    verify_no_redirects(&parent)?;
    let registry = parent.join(".astrid-mount-namespaces");
    match create_private_directory(&registry) {
        Ok(()) => {},
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {},
        Err(error) => return Err(error),
    }
    astrid_core::platform_fs::validate_private_directory(&registry)?;
    PrivateFileProjection::open(&registry)?.sync()?;
    // Windows' private-directory creation fences the new directory and parent.
    #[cfg(unix)]
    std::fs::File::open(&parent)?.sync_all()?;
    Ok(registry)
}

#[cfg(all(unix, not(test)))]
fn registry_parent(_: &AstridHome) -> io::Result<PathBuf> {
    let account = nix::unistd::User::from_uid(nix::unistd::getuid())
        .map_err(io::Error::other)?
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "mount namespace owner has no account record",
            )
        })?;
    Ok(account.dir)
}

#[cfg(all(windows, not(test)))]
fn registry_parent(_: &AstridHome) -> io::Result<PathBuf> {
    let default_home = astrid_core::platform_fs::default_astrid_home_root()?;
    windows_registry_parent(&default_home)
}

// A custom runtime home can exist before the default Astrid directory.
// The platform helper has already validated the existing LocalAppData root.
#[cfg(any(windows, test))]
fn windows_registry_parent(default_home: &std::path::Path) -> io::Result<PathBuf> {
    default_home
        .parent()
        .and_then(std::path::Path::parent)
        .map(std::path::Path::to_owned)
        .ok_or_else(|| io::Error::other("mount namespace registry has no per-user parent"))
}

#[cfg(test)]
mod tests;
