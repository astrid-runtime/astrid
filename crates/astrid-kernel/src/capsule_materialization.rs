//! Durable capsule publication binding and canonical projection repair.

use std::path::Path;
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
use std::sync::{Arc, Mutex, Weak};

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
use dashmap::DashMap;

use super::{BoundMaterialization, Kernel, authenticated_ancestor_directories};

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
#[derive(Clone, PartialEq, Eq, Hash)]
struct MaterializationRepairKey {
    uid: astrid_core::identity::PrincipalUid,
    capsule: String,
    digest: String,
}

/// Per owner/capsule/digest repair lock so inventory, warmup, and
/// `agent.modify` cannot clobber one another's projection.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
pub(crate) struct MaterializationRepairLocks {
    locks: Arc<DashMap<MaterializationRepairKey, Weak<Mutex<()>>>>,
}

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
impl Default for MaterializationRepairLocks {
    fn default() -> Self {
        Self {
            locks: Arc::new(DashMap::new()),
        }
    }
}

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
struct MaterializationRepairLease {
    key: MaterializationRepairKey,
    lock: Weak<Mutex<()>>,
    locks: Arc<DashMap<MaterializationRepairKey, Weak<Mutex<()>>>>,
}

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
impl Drop for MaterializationRepairLease {
    fn drop(&mut self) {
        self.locks.remove_if(&self.key, |_, stored| {
            stored.ptr_eq(&self.lock) && stored.strong_count() == 0
        });
    }
}

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
pub(crate) struct MaterializationRepairGuard {
    lock: Arc<Mutex<()>>,
    _lease: MaterializationRepairLease,
}

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
impl MaterializationRepairGuard {
    fn lock(&self) -> std::sync::MutexGuard<'_, ()> {
        self.lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
impl MaterializationRepairLocks {
    fn acquire(
        &self,
        uid: astrid_core::identity::PrincipalUid,
        capsule: &str,
        digest: &str,
    ) -> MaterializationRepairGuard {
        let key = MaterializationRepairKey {
            uid,
            capsule: capsule.to_owned(),
            digest: digest.to_owned(),
        };
        let lock = match self.locks.entry(key.clone()) {
            dashmap::mapref::entry::Entry::Occupied(mut entry) => {
                if let Some(lock) = entry.get().upgrade() {
                    lock
                } else {
                    let lock = Arc::new(Mutex::new(()));
                    entry.insert(Arc::downgrade(&lock));
                    lock
                }
            },
            dashmap::mapref::entry::Entry::Vacant(entry) => {
                let lock = Arc::new(Mutex::new(()));
                entry.insert(Arc::downgrade(&lock));
                lock
            },
        };
        MaterializationRepairGuard {
            lock: Arc::clone(&lock),
            _lease: MaterializationRepairLease {
                key,
                lock: Arc::downgrade(&lock),
                locks: Arc::clone(&self.locks),
            },
        }
    }
}

impl Kernel {
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    fn verified_publication(
        &self,
        uid: astrid_core::PrincipalUid,
        name: &astrid_capsule_types::CapsuleId,
        snapshot: &astrid_storage::CapsulePackageSnapshot,
    ) -> anyhow::Result<astrid_capsule_install::VerifiedDurableCapsulePackage> {
        let verified = astrid_capsule_install::read_verified_durable_package_for_owner(
            self.principal_store
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("durable capsule registry is unavailable"))?,
            &astrid_storage::StateOwner::Principal(uid),
            name.as_str(),
        )?
        .ok_or_else(|| anyhow::anyhow!("materialized capsule is absent from durable registry"))?;
        if verified.snapshot() != snapshot {
            anyhow::bail!("materialized capsule snapshot differs from the caller's publication");
        }
        Ok(verified)
    }

    /// Validate the capsule id a manifest names before it reaches the durable registry.
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    fn durable_capsule_id(name: &str) -> anyhow::Result<astrid_capsule_types::CapsuleId> {
        astrid_capsule_types::CapsuleId::new(name)
            .map_err(|error| anyhow::anyhow!("invalid durable capsule id: {error}"))
    }

    /// Verify every projected byte against one immutable package snapshot.
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    pub(crate) fn verify_published_materialization(
        &self,
        dir: &Path,
        principal: &astrid_core::principal::PrincipalId,
        manifest: &astrid_capsule_types::manifest::CapsuleManifest,
        snapshot: &astrid_storage::CapsulePackageSnapshot,
    ) -> anyhow::Result<()> {
        self.validate_published_cache_path(dir, principal, manifest, snapshot)?;
        let uid = self
            .principal_directory
            .uid_for(principal)
            .map_err(|error| anyhow::anyhow!("resolve capsule cache owner UID: {error}"))?;
        let verified = self.verified_publication(
            uid,
            &Self::durable_capsule_id(&manifest.package.name)?,
            snapshot,
        )?;
        Self::verify_projection_files(dir, manifest, &verified)
    }

    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    fn verify_projection_files(
        dir: &Path,
        manifest: &astrid_capsule_types::manifest::CapsuleManifest,
        verified: &astrid_capsule_install::VerifiedDurableCapsulePackage,
    ) -> anyhow::Result<()> {
        if verified.manifest().package.name != manifest.package.name
            || verified.manifest().package.version != manifest.package.version
        {
            anyhow::bail!("materialized capsule manifest differs from durable registry");
        }
        let manifest_bytes = Self::read_projection_file_nofollow(&dir.join("Capsule.toml"))
            .map_err(|error| anyhow::anyhow!("read materialized capsule manifest: {error:#}"))?;
        if manifest_bytes != verified.manifest_bytes() {
            anyhow::bail!("durable capsule manifest bytes do not match materialization");
        }
        let metadata_bytes = Self::read_projection_file_nofollow(&dir.join("meta.json"))
            .map_err(|error| anyhow::anyhow!("read materialized capsule metadata: {error:#}"))?;
        if metadata_bytes != verified.metadata_bytes() {
            anyhow::bail!("durable capsule metadata does not match materialization");
        }
        let authority_bytes = Self::read_projection_file_nofollow(&dir.join("authority.json"))
            .map_err(|error| anyhow::anyhow!("read materialized capsule authority: {error:#}"))?;
        if authority_bytes != verified.snapshot().package().authority {
            anyhow::bail!("durable capsule authority bytes do not match materialization");
        }
        let mut expected_files = verified
            .archive_entries()
            .collect::<std::collections::BTreeMap<_, _>>();
        expected_files.insert("Capsule.toml", verified.manifest_bytes());
        expected_files.insert("meta.json", verified.metadata_bytes());
        expected_files.insert(
            "authority.json",
            verified.snapshot().package().authority.as_slice(),
        );
        let actual = Self::inventory_projection_files(dir)?;
        if actual.files
            != expected_files
                .keys()
                .map(|name| (*name).to_owned())
                .collect::<std::collections::BTreeSet<_>>()
        {
            anyhow::bail!("materialized capsule file inventory differs from durable package");
        }
        let mut expected_directories = expected_files
            .keys()
            .flat_map(|relative| authenticated_ancestor_directories(relative))
            .collect::<std::collections::BTreeSet<_>>();
        let archive_directories = verified
            .archive_directories()
            .map(ToOwned::to_owned)
            .collect::<Vec<_>>();
        expected_directories.extend(archive_directories.iter().cloned());
        expected_directories.extend(
            archive_directories
                .iter()
                .map(String::as_str)
                .flat_map(authenticated_ancestor_directories),
        );
        if actual.directories != expected_directories {
            anyhow::bail!("materialized capsule directory inventory differs from durable package");
        }
        for (relative, expected) in &expected_files {
            let materialized =
                Self::read_projection_file_nofollow(&dir.join(relative)).map_err(|error| {
                    anyhow::anyhow!("read materialized capsule member {relative}: {error}")
                })?;
            if materialized.as_slice() != *expected {
                anyhow::bail!(
                    "materialized capsule member {relative} differs from durable archive"
                );
            }
        }
        let expansions = manifest
            .capabilities
            .expansions_from(&verified.authority().approved_capabilities);
        if !expansions.is_empty() {
            anyhow::bail!("materialized capsule manifest exceeds durable authority approval");
        }
        Ok(())
    }

    /// Bind durable activation or authorize the explicit workspace portal.
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    pub(crate) fn capture_bound_materialization(
        &self,
        dir: &Path,
        principal: &astrid_core::principal::PrincipalId,
        manifest: &astrid_capsule_types::manifest::CapsuleManifest,
        operation: &str,
    ) -> anyhow::Result<Option<BoundMaterialization>> {
        let snapshot = self.published_capsule_snapshot(principal, manifest)?;
        if let Some(snapshot) = snapshot {
            let runtime_dir = self.published_cache_target(principal, manifest, &snapshot)?;
            let bound_manifest = self.repair_published_materialization(
                &runtime_dir,
                principal,
                manifest,
                &snapshot,
            )?;
            return Ok(Some(BoundMaterialization {
                snapshot,
                runtime_dir,
                manifest: bound_manifest,
            }));
        }
        if !self.verify_registry_materialization(dir, principal, manifest)? {
            if self.principal_store.is_some()
                && !dir.starts_with(self.workspace_selection.state_dir())
            {
                anyhow::bail!(
                    "capsule {operation} '{}' is outside the explicit workspace portal and \
                     has no durable registry authority",
                    manifest.package.name
                );
            }
            self.verify_installed_authority_for_runtime(dir, manifest).map_err(|error| {
                anyhow::anyhow!(
                    "capsule {operation} '{}' exceeds or cannot prove its installed authority: {error:#}",
                    manifest.package.name
                )
            })?;
        }
        Ok(None)
    }

    /// Repair a stale or missing cache generation from one exact snapshot.
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    pub(crate) fn ensure_published_materialization(
        &self,
        target: &Path,
        principal: &astrid_core::principal::PrincipalId,
        manifest: &astrid_capsule_types::manifest::CapsuleManifest,
        snapshot: &astrid_storage::CapsulePackageSnapshot,
    ) -> anyhow::Result<astrid_capsule_types::manifest::CapsuleManifest> {
        self.repair_published_materialization(target, principal, manifest, snapshot)
    }

    /// Replace a canonical stale projection without trusting the old manifest.
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    pub(crate) fn repair_published_materialization(
        &self,
        target: &Path,
        principal: &astrid_core::principal::PrincipalId,
        discovery_manifest: &astrid_capsule_types::manifest::CapsuleManifest,
        snapshot: &astrid_storage::CapsulePackageSnapshot,
    ) -> anyhow::Result<astrid_capsule_types::manifest::CapsuleManifest> {
        self.validate_published_cache_path(target, principal, discovery_manifest, snapshot)?;
        let uid = self
            .principal_directory
            .uid_for(principal)
            .map_err(|error| anyhow::anyhow!("resolve capsule cache owner UID: {error}"))?;
        let digest = blake3::hash(&snapshot.package().archive)
            .to_hex()
            .to_string();
        let repair = self.materialization_repair_locks.acquire(
            uid,
            discovery_manifest.package.name.as_str(),
            &digest,
        );
        let _repair_guard = repair.lock();
        let publication = self.verified_publication(
            uid,
            &Self::durable_capsule_id(&discovery_manifest.package.name)?,
            snapshot,
        )?;
        let manifest_text = std::str::from_utf8(publication.manifest_bytes()).map_err(|error| {
            anyhow::anyhow!(
                "durable publication manifest of capsule '{}' is not valid UTF-8: {error}",
                discovery_manifest.package.name
            )
        })?;
        // Use the normal runtime parser, including its validation and
        // component capability merge, on the authenticated manifest bytes.
        let bound_manifest = astrid_capsule::discovery::parse_manifest(
            &target.join("Capsule.toml"),
            manifest_text,
        )
        .map_err(|error| {
            anyhow::anyhow!(
                "durable publication manifest of capsule '{}' is not a valid runtime manifest: \
                 {error:#}",
                discovery_manifest.package.name
            )
        })?;
        let require_current_projection = || {
            self.validate_published_cache_path(target, principal, &bound_manifest, snapshot)?;
            self.require_current_publication(principal, &bound_manifest, snapshot)
        };
        let target_metadata = match std::fs::symlink_metadata(target) {
            Ok(metadata) => Some(metadata),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(anyhow::anyhow!("inspect capsule materialization: {error}")),
        };
        if let Some(metadata) = target_metadata {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                anyhow::bail!("capsule materialization target is redirected or not a directory");
            }
            if Self::verify_projection_files(target, &bound_manifest, &publication).is_ok() {
                require_current_projection()?;
                return Ok(bound_manifest);
            }
            astrid_core::platform_fs::verify_no_redirects(target).map_err(|error| {
                anyhow::anyhow!("capsule materialization target is redirected: {error}")
            })?;
            std::fs::remove_dir_all(target).map_err(|error| {
                anyhow::anyhow!("remove stale capsule materialization: {error}")
            })?;
        }
        astrid_capsule_install::materialize_capsule_package(snapshot.package(), target)
            .map_err(|error| anyhow::anyhow!("materialize durable capsule package: {error:#}"))?;

        Self::verify_projection_files(target, &bound_manifest, &publication)?;
        require_current_projection()?;
        Ok(bound_manifest)
    }

    /// Project added durable capsules before `agent.modify` returns.
    ///
    /// HTTP inventory discovers published cache directories, not store
    /// snapshots. Names without a target snapshot stay grant-only.
    /// WASM warmup remains asynchronous.
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    pub(crate) fn project_added_capsule_publications(
        &self,
        principal: &astrid_core::principal::PrincipalId,
        add_capsules: &[String],
    ) -> Result<(), String> {
        let Some(store) = self.principal_store.as_ref() else {
            return Err("authoritative principal store is unavailable".to_owned());
        };
        let uid = self
            .principal_directory
            .uid_for(principal)
            .map_err(|error| format!("resolve target principal UID: {error}"))?;
        let owner = astrid_storage::StateOwner::Principal(uid);
        for capsule in add_capsules {
            let Some(snapshot) = store
                .capsules()
                .get_snapshot(&owner, capsule)
                .map_err(|error| format!("read target capsule '{capsule}': {error}"))?
            else {
                continue;
            };
            let digest = blake3::hash(&snapshot.package().archive)
                .to_hex()
                .to_string();
            let target = astrid_capsule_install::resolve_cache_target_dir(
                &self.astrid_home,
                uid,
                capsule,
                &digest,
                false,
                None,
                &self.workspace_layout,
            )
            .map_err(|error| format!("resolve capsule '{capsule}' cache target: {error}"))?;
            let package = astrid_capsule_install::read_verified_durable_package_for_owner(
                store, &owner, capsule,
            )
            .map_err(|error| format!("read capsule '{capsule}' package: {error}"))?
            .ok_or_else(|| format!("durable capsule '{capsule}' package is malformed"))?;
            self.ensure_published_materialization(
                &target,
                principal,
                package.manifest(),
                &snapshot,
            )
            .map_err(|error| format!("project added capsule '{capsule}': {error:#}"))?;
        }
        Ok(())
    }

    /// Recheck the immutable publication after taking activation locks.
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    pub(crate) fn confirm_published_materialization(
        &self,
        dir: &Path,
        principal: &astrid_core::principal::PrincipalId,
        manifest: &astrid_capsule_types::manifest::CapsuleManifest,
        snapshot: &astrid_storage::CapsulePackageSnapshot,
    ) -> anyhow::Result<()> {
        self.require_current_publication(principal, manifest, snapshot)?;
        self.verify_published_materialization(dir, principal, manifest, snapshot)
    }

    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    fn require_current_publication(
        &self,
        principal: &astrid_core::principal::PrincipalId,
        manifest: &astrid_capsule_types::manifest::CapsuleManifest,
        snapshot: &astrid_storage::CapsulePackageSnapshot,
    ) -> anyhow::Result<()> {
        let current = self.published_capsule_snapshot(principal, manifest)?;
        if current.as_ref() != Some(snapshot) {
            anyhow::bail!(
                "capsule '{}' changed while activation was in progress",
                manifest.package.name
            );
        }
        Ok(())
    }
}

#[cfg(all(test, not(all(target_arch = "wasm32", target_os = "unknown"))))]
#[path = "capsule_materialization_tests.rs"]
mod tests;
