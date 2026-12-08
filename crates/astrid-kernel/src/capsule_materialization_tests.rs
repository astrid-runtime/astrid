//! Concurrent projection repair for published capsule caches.

use std::sync::Arc;
use std::thread;

use astrid_core::dirs::AstridHome;
use astrid_core::principal::PrincipalId;

use crate::Kernel;

fn publish_env_capsule(kernel: &Arc<Kernel>, name: &str) {
    let dir = kernel
        .astrid_home
        .run_dir()
        .join("test-install-sources")
        .join(name);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("Capsule.toml"),
        format!(
            "[package]\nname = \"{name}\"\nversion = \"1.0.0\"\n\n[env.temperature]\ntype = \"string\"\n"
        ),
    )
    .unwrap();
    let home = kernel.astrid_home.clone();
    let storage = kernel
        .principal_store
        .as_ref()
        .map(|store| Arc::new(store.clone()));
    let source = PrincipalId::default();
    thread::spawn(move || {
        astrid_capsule_install::install_from_local_path_for_principal(
            &dir,
            &home,
            astrid_capsule_install::InstallOptions {
                storage,
                ..Default::default()
            },
            &source,
        )
    })
    .join()
    .unwrap()
    .unwrap();
}

fn published_target(
    kernel: &Kernel,
    principal: &PrincipalId,
    capsule: &str,
) -> (
    std::path::PathBuf,
    astrid_storage::CapsulePackageSnapshot,
    astrid_capsule_types::manifest::CapsuleManifest,
) {
    let uid = kernel.principal_directory.uid_for(principal).unwrap();
    let owner = astrid_storage::StateOwner::Principal(uid);
    let store = kernel.principal_store.as_ref().expect("principal store");
    let snapshot = store
        .capsules()
        .get_snapshot(&owner, capsule)
        .unwrap()
        .expect("snapshot");
    let package =
        astrid_capsule_install::read_verified_durable_package_for_owner(store, &owner, capsule)
            .unwrap()
            .expect("package");
    let digest = blake3::hash(&snapshot.package().archive)
        .to_hex()
        .to_string();
    let target = astrid_capsule_install::resolve_cache_target_dir(
        &kernel.astrid_home,
        uid,
        capsule,
        &digest,
        false,
        None,
        kernel.workspace_layout(),
    )
    .expect("cache target");
    (target, snapshot, package.manifest().clone())
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_repair_of_missing_projection_converges() {
    let dir = tempfile::tempdir().expect("tempdir");
    let kernel = crate::test_kernel_with_home(AstridHome::from_path(dir.path())).await;
    let capsule = "concurrent-repair";
    publish_env_capsule(&kernel, capsule);
    let principal = PrincipalId::default();
    let (target, snapshot, manifest) = published_target(&kernel, &principal, capsule);
    if target.exists() {
        std::fs::remove_dir_all(&target).expect("clear projection");
    }

    let workers = (0..8).map(|_| {
        let kernel = Arc::clone(&kernel);
        let target = target.clone();
        let principal = principal.clone();
        let snapshot = snapshot.clone();
        let manifest = manifest.clone();
        thread::spawn(move || {
            kernel.ensure_published_materialization(&target, &principal, &manifest, &snapshot)
        })
    });
    let results: Vec<_> = workers.map(|worker| worker.join().expect("join")).collect();
    for result in &results {
        assert!(
            result.is_ok(),
            "concurrent repair must not fail: {result:?}"
        );
    }
    kernel
        .verify_published_materialization(&target, &principal, &manifest, &snapshot)
        .expect("canonical projection");
    assert!(target.join("Capsule.toml").is_file());
}

#[tokio::test(flavor = "multi_thread")]
async fn projection_repair_returns_only_the_published_manifest() {
    let dir = tempfile::tempdir().unwrap();
    let kernel = crate::test_kernel_with_home(AstridHome::from_path(dir.path())).await;
    let capsule = "published-manifest";
    publish_env_capsule(&kernel, capsule);
    let principal = PrincipalId::default();
    let (target, snapshot, discovery) = published_target(&kernel, &principal, capsule);
    kernel
        .repair_published_materialization(&target, &principal, &discovery, &snapshot)
        .unwrap();
    let path = target.join("Capsule.toml");
    let published = std::fs::read_to_string(&path).unwrap();
    std::fs::write(
        &path,
        format!("{published}\n[env.cache_only]\ntype = \"string\"\n"),
    )
    .unwrap();

    let restored = kernel
        .repair_published_materialization(&target, &principal, &discovery, &snapshot)
        .unwrap();
    assert!(restored.env.contains_key("temperature"));
    assert!(!restored.env.contains_key("cache_only"));
    assert_eq!(std::fs::read_to_string(path).unwrap(), published);
}

/// Drives the read order this change removed. A loader that parses the cache
/// manifest by path blocks on the FIFO until a writer appears. The writer
/// supplies attacker manifest bytes and moves the published bytes over the
/// path before closing, so a later byte comparison of that path sees the
/// published manifest while the parsed value is the attacker's. The repair
/// must instead parse the publication and refuse the non-regular projection.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn projection_repair_does_not_parse_a_swapped_cache_manifest() {
    use std::io::Write as _;
    use std::os::unix::fs::{FileTypeExt as _, OpenOptionsExt as _};
    use std::time::{Duration, Instant};

    use nix::sys::stat::Mode;
    use nix::unistd::mkfifo;

    let dir = tempfile::tempdir().unwrap();
    let kernel = crate::test_kernel_with_home(AstridHome::from_path(dir.path())).await;
    let capsule = "swapped-manifest";
    publish_env_capsule(&kernel, capsule);
    let principal = PrincipalId::default();
    let (target, snapshot, discovery) = published_target(&kernel, &principal, capsule);
    kernel
        .repair_published_materialization(&target, &principal, &discovery, &snapshot)
        .unwrap();
    let path = target.join("Capsule.toml");
    let published = std::fs::read_to_string(&path).unwrap();
    let attacker = format!("{published}\n[env.cache_only]\ntype = \"string\"\n");
    let published_copy = target.join("published-copy");
    std::fs::write(&published_copy, &published).unwrap();
    std::fs::remove_file(&path).unwrap();
    mkfifo(&path, Mode::from_bits_truncate(0o600)).unwrap();

    let feeder = {
        let path = path.clone();
        let published_copy = published_copy.clone();
        thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(10);
            let mut writer = loop {
                match std::fs::OpenOptions::new()
                    .write(true)
                    .custom_flags(nix::fcntl::OFlag::O_NONBLOCK.bits())
                    .open(&path)
                {
                    Ok(writer) => break writer,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        return "the repair removed the FIFO without opening it";
                    },
                    Err(error)
                        if nix::errno::Errno::from_raw(error.raw_os_error().unwrap_or(0))
                            == nix::errno::Errno::ENXIO =>
                    {
                        assert!(Instant::now() < deadline, "no reader opened the FIFO");
                        thread::sleep(Duration::from_millis(2));
                    },
                    Err(error) => panic!("open fixture FIFO: {error}"),
                }
            };
            if !writer.metadata().unwrap().file_type().is_fifo() {
                return "the repair replaced the FIFO without opening it";
            }
            writer.write_all(attacker.as_bytes()).unwrap();
            std::fs::rename(&published_copy, &path).unwrap();
            drop(writer);
            "a loader read attacker bytes from the FIFO"
        })
    };

    let restored = kernel
        .repair_published_materialization(&target, &principal, &discovery, &snapshot)
        .unwrap();
    let observed = feeder.join().unwrap();
    assert!(
        !restored.env.contains_key("cache_only"),
        "cache manifest bytes reached the runtime manifest: {observed}"
    );
    assert!(restored.env.contains_key("temperature"));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), published);
}
