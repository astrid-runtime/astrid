//! Process-lifetime cache of [`PrincipalProfile`] values, keyed by
//! [`PrincipalId`].
//!
//! `invoke_interceptor` runs on every interceptor dispatch and tool call; a
//! bare [`PrincipalProfile::load`] per call would re-read TOML from disk each
//! time. The cache is lazy (load-on-first-use) and flat, with explicit
//! invalidation for principal/profile management. There is no TTL or file watcher.
//! In-flight load identities prevent a pre-invalidation disk read from restoring
//! a revoked profile, and are released when their final loader exits.
//!
//! # Fail-closed
//!
//! The bootstrap `default` principal retains missing-file single-tenant parity.
//! A missing profile for every non-default identity is a hard error, as are
//! malformed TOML, unknown fields, invalid values,
//! or a future `profile_version`. Those errors propagate out
//! of [`PrincipalProfileCache::resolve`] so callers can deny the invocation
//! with a clear audit trail, rather than silently falling back to permissive
//! defaults or the capsule owner's limits.

use std::collections::HashMap;
use std::sync::{Arc, RwLock, Weak};

mod command;
mod load;
mod policy_snapshot;
mod published_removal;
use load::{ProfileLoad, ProfileLoadToken};
pub use published_removal::{PublishedRemoval, RemovalConfirmationError};

use astrid_core::dirs::AstridHome;
use astrid_core::principal::PrincipalId;
use astrid_core::profile::{
    AuthConfig, CommandAlwaysGrant, DeviceKeyId, DeviceRevocationTarget, PrincipalProfile,
    ProfileError, ProfileReplacement, ProfileResult,
};
use astrid_events::ipc::DeviceStamp;

mod snapshot_guard;
pub use snapshot_guard::SnapshotGuardError;

fn current_consent_device(profile: &PrincipalProfile, stamp: DeviceStamp<'_>) -> bool {
    match stamp.fingerprint {
        Some(raw) => DeviceKeyId::new(raw).ok().is_some_and(|key| {
            profile
                .active_registration(&key, stamp.registration)
                .is_some()
        }),
        None => stamp.registration.is_none(),
    }
}

/// A Unix profile rename is visible before its directory entry is durable.
#[cfg(unix)]
fn confirm_consent_profile_publication(path: &std::path::Path) -> ProfileResult<()> {
    command::confirm_parent(
        path,
        |target| {
            target
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
        },
        || std::io::Error::other("consent profile has no containing directory"),
        |parent| std::fs::File::open(parent)?.sync_all(),
    )?;
    Ok(())
}

#[cfg(not(unix))]
fn confirm_consent_profile_publication(_path: &std::path::Path) -> ProfileResult<()> {
    // This confirmation step is Unix-only. Other targets retain the guarantees
    // of their profile writer.
    Ok(())
}

/// Outcome of removing a key from an existing principal profile.
#[derive(Debug, PartialEq, Eq)]
pub enum DeviceRemoval<P = std::path::PathBuf> {
    /// The profile file did not exist when the update began.
    PrincipalMissing,
    /// The profile exists and has no matching key.
    DeviceMissing,
    /// The updated file is published and the cached principal invalidated.
    Removed(PublishedRemoval<P, (PrincipalId, DeviceRevocationTarget)>),
}

/// Lazy, process-lifetime cache of resolved [`PrincipalProfile`] values.
///
/// One instance is created per kernel boot and shared (via `Arc`) through
/// the capsule load context into every [`WasmEngine`](crate::engine::wasm::WasmEngine).
/// Reads vastly outnumber writes (entries are populated on first use and
/// changed only by invalidation), so profiles and in-flight load identities
/// share one `RwLock`. Invalidated aliases do not leave permanent tombstones.
#[derive(Debug)]
pub struct PrincipalProfileCache {
    /// Root against which principal profile paths are resolved.
    ///
    /// Set at construction so tests can point at a tempdir without mutating
    /// the process-global `$ASTRID_HOME`. Production callers use
    /// [`PrincipalProfileCache::new`], which captures
    /// [`AstridHome::resolve`] once — matching the rest of the kernel's
    /// one-shot home resolution at boot.
    astrid_home: AstridHome,
    state: RwLock<ProfileCacheState>,
    pair_publication: PairPublicationGate,
    #[cfg(all(test, unix))]
    fail_directory_confirmation: std::sync::atomic::AtomicBool,
}

#[derive(Debug, Default)]
struct PairPublicationGate(tokio::sync::Mutex<()>);

// The lock contains no state to observe after an unwind. Profile data and
// in-flight loads retain their own synchronization and cleanup.
impl std::panic::RefUnwindSafe for PairPublicationGate {}

/// Exclusive access to publish a committed pairing for this cache.
#[must_use]
pub struct PairProfilePublication<'a> {
    cache: &'a PrincipalProfileCache,
    _guard: tokio::sync::MutexGuard<'a, ()>,
}

impl PairProfilePublication<'_> {
    /// Read the profile serialized by this pairing guard.
    ///
    /// # Errors
    /// Returns a profile error when the file is missing or invalid.
    pub fn load_profile(&self, principal: &PrincipalId) -> ProfileResult<PrincipalProfile> {
        PrincipalProfile::load_required(&self.cache.astrid_home, principal)
    }

    /// Remove the captured registration while holding the pairing guard.
    ///
    /// # Errors
    /// Returns a profile error if the file cannot be read, validated or saved.
    pub fn remove_captured_device(
        &self,
        principal: &PrincipalId,
        selected: &DeviceRevocationTarget,
    ) -> ProfileResult<DeviceRemoval> {
        self.cache.remove_captured_device(principal, selected)
    }

    /// Remove the exact device and retain the profile destination for confirmation.
    ///
    /// # Errors
    /// Fails if the existing profile cannot be opened, validated or replaced.
    pub fn remove_captured_device_for_confirmation(
        &self,
        principal: &PrincipalId,
        selected: &DeviceRevocationTarget,
    ) -> ProfileResult<DeviceRemoval<ProfileReplacement>> {
        self.cache.remove_device_at(
            principal,
            |auth| auth.remove_captured_device(selected),
            ProfileReplacement::open,
            ProfileReplacement::load,
            ProfileReplacement::save,
        )
    }

    /// Publish a committed pairing profile and invalidate cached authority.
    ///
    /// Accepts a retry if the profile already contains this exact published value.
    ///
    /// # Errors
    ///
    /// A missing or changed profile returns false. A failed durable write returns an error.
    pub fn publish_pair_activation(
        &self,
        principal: &PrincipalId,
        previous: &PrincipalProfile,
        updated: &PrincipalProfile,
    ) -> ProfileResult<bool> {
        let mut state = self
            .cache
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.invalidate(principal);
        let path = self.cache.astrid_home.profile_path(principal);
        let current = match PrincipalProfile::load_required_from_path(&path) {
            Ok(current) => current,
            Err(ProfileError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(false);
            },
            Err(error) => return Err(error),
        };
        if &current != updated {
            if &current != previous {
                return Ok(false);
            }
            updated.save_to_path(&path)?;
        }
        #[cfg(unix)]
        {
            let parent = path
                .parent()
                .ok_or_else(|| std::io::Error::other("profile has no parent"))?;
            std::fs::File::open(parent)?.sync_all()?;
        }
        Ok(true)
    }
}

#[derive(Debug, Default)]
struct ProfileCacheState {
    profiles: HashMap<PrincipalId, Arc<PrincipalProfile>>,
    loads: HashMap<PrincipalId, Weak<ProfileLoadToken>>,
}

impl ProfileCacheState {
    fn invalidate(&mut self, principal: &PrincipalId) {
        policy_snapshot::invalidate_profile(
            self,
            principal,
            |held, caller| {
                held.profiles.remove(caller);
                held
            },
            |held, caller| {
                held.loads.remove(caller);
                held
            },
            vstd::prelude::Ghost::assume_new(),
            vstd::prelude::Ghost::assume_new(),
        );
    }
}

impl PrincipalProfileCache {
    /// Create a cache rooted at [`AstridHome::resolve`]'s current result.
    ///
    /// # Errors
    ///
    /// Returns an IO error if neither `$ASTRID_HOME` nor `$HOME` is set.
    /// The kernel already requires a resolvable Astrid home at boot, so this
    /// failing would be a programmer error — callers may `.expect()` the
    /// result during kernel startup.
    pub fn new() -> ProfileResult<Self> {
        let astrid_home = AstridHome::resolve().map_err(|e| {
            ProfileError::Io(std::io::Error::other(format!(
                "failed to resolve AstridHome: {e}"
            )))
        })?;
        Ok(Self::with_home(astrid_home))
    }

    /// Create a cache rooted at the supplied [`AstridHome`].
    ///
    /// Primary use cases: tests that want a tempdir-rooted cache, and
    /// integration tests that explicitly inject a pre-resolved home rather
    /// than read the process environment.
    #[must_use]
    pub fn with_home(astrid_home: AstridHome) -> Self {
        Self {
            astrid_home,
            state: RwLock::new(ProfileCacheState::default()),
            pair_publication: PairPublicationGate::default(),
            #[cfg(all(test, unix))]
            fail_directory_confirmation: std::sync::atomic::AtomicBool::new(false),
        }
    }

    fn confirm_consent_profile_publication(&self, path: &std::path::Path) -> ProfileResult<()> {
        #[cfg(all(test, unix))]
        if self
            .fail_directory_confirmation
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            return Err(
                std::io::Error::other("injected profile directory confirmation failure").into(),
            );
        }
        confirm_consent_profile_publication(path)
    }

    fn load_profile(&self, principal: &PrincipalId) -> ProfileResult<PrincipalProfile> {
        policy_snapshot::read_profile_for(
            principal,
            |caller| caller == &PrincipalId::default(),
            |caller| PrincipalProfile::load(&self.astrid_home, caller),
            |caller| PrincipalProfile::load_required(&self.astrid_home, caller),
            vstd::prelude::Ghost::assume_new(),
            vstd::prelude::Ghost::assume_new(),
        )
    }

    fn load_consent_profile(&self, principal: &PrincipalId) -> ProfileResult<PrincipalProfile> {
        let profile = self.load_profile(principal)?;
        if !profile.enabled {
            return Err(ProfileError::Invalid("principal is disabled".into()));
        }
        Ok(profile)
    }

    /// Profile root captured by this kernel, including for uncached authentication.
    pub(crate) fn home(&self) -> &AstridHome {
        &self.astrid_home
    }

    /// Resolve the profile for `principal`, populating the cache on first use.
    ///
    /// The first call for a given principal reads
    /// `{AstridHome}/etc/profiles/{principal}.toml` from disk.
    /// Subsequent calls return the cached `Arc` clone with no filesystem
    /// access.
    ///
    /// # Errors
    ///
    /// - [`ProfileError::Io`] if reading the profile file fails with an IO
    ///   error other than `NotFound`.
    /// - [`ProfileError::Parse`] if the profile TOML is malformed, contains
    ///   unknown fields, or has an unknown enum variant.
    /// - [`ProfileError::Invalid`] if the profile fails semantic validation,
    ///   including a `profile_version` above `CURRENT_PROFILE_VERSION`.
    ///
    /// The caller is expected to deny the invocation on any of these errors
    /// (see Layer 3 design doc, issue #666).
    pub fn resolve(&self, principal: &PrincipalId) -> ProfileResult<Arc<PrincipalProfile>> {
        self.resolve_snapshot(principal, Arc::clone)
    }

    /// Sample the live group policy while the resolved profile is still current
    /// in the cache. Both snapshots stay immutable for the caller's decision.
    ///
    /// # Errors
    /// Returns the same profile resolution errors as [`Self::resolve`].
    pub fn resolve_with_groups(
        &self,
        principal: &PrincipalId,
        groups: &arc_swap::ArcSwap<astrid_core::GroupConfig>,
    ) -> ProfileResult<(Arc<PrincipalProfile>, Arc<astrid_core::GroupConfig>)> {
        self.resolve_snapshot(principal, |profile| {
            policy_snapshot::bind_profile_groups(profile, Arc::clone, || groups.load_full())
        })
    }

    fn resolve_snapshot<T>(
        &self,
        principal: &PrincipalId,
        snapshot: impl Fn(&Arc<PrincipalProfile>) -> T,
    ) -> ProfileResult<T> {
        // `default` is the explicit single-tenant compatibility identity and
        // may use the built-in profile when no file exists. Every other
        // principal is an isolation boundary: silently manufacturing the
        // permissive default profile for a deleted or half-provisioned alias
        // would restore authority after its profile fence was removed.
        let result = policy_snapshot::resolve_current_profile(
            principal,
            (),
            |caller, ()| -> ProfileResult<((), Option<T>)> {
                let state = self
                    .state
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(value) = policy_snapshot::snapshot_cached_profile(
                    &*state,
                    caller,
                    |held, caller| held.profiles.get(caller),
                    &snapshot,
                    vstd::prelude::Ghost::assume_new(),
                    vstd::prelude::Ghost::assume_new(),
                ) {
                    return Ok(((), Some(value)));
                }
                drop(state);
                let load = self.begin_load(caller);
                let profile = Arc::new(self.load_profile(caller)?);
                Ok(((), self.publish_loaded(profile, &load, &snapshot)))
            },
            vstd::prelude::Ghost::assume_new(),
            vstd::prelude::Ghost::assume_new(),
        )?;
        #[cfg(test)]
        if let Some(after_unlock) = tests::AFTER_SNAPSHOT_UNLOCK.take() {
            after_unlock();
        }
        Ok(result)
    }

    fn publish_loaded<T>(
        &self,
        profile: Arc<PrincipalProfile>,
        load: &ProfileLoad<'_>,
        snapshot: impl FnOnce(&Arc<PrincipalProfile>) -> T,
    ) -> Option<T> {
        let state = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        policy_snapshot::publish_current_profile(
            state,
            load,
            profile,
            |held, load| load.is_current(held),
            |mut held, load, profile| {
                let entry = held
                    .profiles
                    .entry(load.principal().clone())
                    .or_insert(profile);
                snapshot(entry)
            },
            vstd::prelude::Ghost::assume_new(),
            vstd::prelude::Ghost::assume_new(),
        )
    }

    /// Explain why a nonblocking snapshot guard could not be acquired.
    ///
    /// # Errors
    /// Reports contention, a poisoned cache, or a missing or changed snapshot.
    pub fn check_hold_snapshot(
        &self,
        principal: &PrincipalId,
        expected: &Arc<PrincipalProfile>,
    ) -> Result<impl Sized + use<'_>, SnapshotGuardError> {
        use std::sync::TryLockError;

        let held = self.state.try_read().map_err(|error| match error {
            TryLockError::WouldBlock => SnapshotGuardError::Contended,
            TryLockError::Poisoned(_) => SnapshotGuardError::Poisoned,
        });
        snapshot_guard::retain_snapshot(held, |state| {
            state
                .profiles
                .get(principal)
                .map(|current| Arc::ptr_eq(current, expected))
        })
    }

    /// Hold the same immutable profile that authorized a synchronous effect.
    ///
    /// This never loads a profile or waits for the write lock. Refuse when the
    /// cache is unavailable or the admitted profile has been invalidated.
    #[must_use]
    pub fn try_hold_snapshot(
        &self,
        principal: &PrincipalId,
        expected: &Arc<PrincipalProfile>,
    ) -> Option<impl Sized + use<'_>> {
        self.check_hold_snapshot(principal, expected).ok()
    }

    /// Inspect the current profile without loading it or waiting for a writer.
    pub(crate) fn try_with_current_profile<R>(
        &self,
        principal: &PrincipalId,
        inspect: impl FnOnce(&PrincipalProfile) -> R,
    ) -> Option<R> {
        let state = self.state.try_read().ok()?;
        state
            .profiles
            .get(principal)
            .map(|profile| inspect(profile))
    }

    /// Drop the cached entry for `principal`, forcing a reload on the next
    /// [`resolve`](Self::resolve) call.
    ///
    /// A concurrent pre-invalidation load cannot repopulate the cache.
    pub fn invalidate(&self, principal: &PrincipalId) {
        let mut state = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.invalidate(principal);
    }

    /// Remove a paired device while serializing the full profile update with consent writes.
    ///
    /// Both miss results invalidate the cache so the next read reloads disk.
    ///
    /// # Errors
    ///
    /// Returns a profile error if the existing file cannot be read, validated or saved.
    pub fn remove_paired_device(
        &self,
        principal: &PrincipalId,
        key: &DeviceKeyId<impl AsRef<str>>,
    ) -> ProfileResult<DeviceRemoval> {
        self.remove_device_with(principal, |auth| auth.remove_device_registration(key))
    }

    /// Remove only the selected registration under the profile write lock.
    ///
    /// # Errors
    ///
    /// Returns a profile error if the existing file cannot be read, validated or saved.
    pub fn remove_captured_device(
        &self,
        principal: &PrincipalId,
        target: &DeviceRevocationTarget,
    ) -> ProfileResult<DeviceRemoval> {
        self.remove_device_with(principal, |auth| auth.remove_captured_device(target))
    }

    fn remove_device_with(
        &self,
        principal: &PrincipalId,
        remove: impl FnOnce(&mut AuthConfig) -> Option<DeviceRevocationTarget>,
    ) -> ProfileResult<DeviceRemoval> {
        self.remove_device_at(
            principal,
            remove,
            Ok,
            |path| PrincipalProfile::load_required_from_path(path),
            |path, profile| profile.save_to_path(path),
        )
    }

    fn remove_device_at<P>(
        &self,
        principal: &PrincipalId,
        remove: impl FnOnce(&mut AuthConfig) -> Option<DeviceRevocationTarget>,
        open: impl FnOnce(std::path::PathBuf) -> ProfileResult<P>,
        read: impl FnOnce(&P) -> ProfileResult<PrincipalProfile>,
        save: impl FnOnce(&P, &PrincipalProfile) -> ProfileResult<()>,
    ) -> ProfileResult<DeviceRemoval<P>> {
        let mut state = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let path = self.astrid_home.profile_path(principal);
        let (target, mut profile) =
            match open(path).and_then(|target| read(&target).map(|profile| (target, profile))) {
                Err(ProfileError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
                    state.invalidate(principal);
                    return Ok(DeviceRemoval::PrincipalMissing);
                },
                result => result?,
            };
        let Some(removed) = remove(&mut profile.auth) else {
            state.invalidate(principal);
            return Ok(DeviceRemoval::DeviceMissing);
        };
        let published =
            PublishedRemoval::publish(target, (principal.clone(), removed), &profile, save);
        // A publication error may follow the rename. Resolve the profile
        // again before admitting any caller against cached device data.
        state.invalidate(principal);
        Ok(DeviceRemoval::Removed(published?))
    }

    /// Serialize checks and effects that retire a pairing journal or publish its profile.
    pub async fn lock_pair_publication(&self) -> PairProfilePublication<'_> {
        PairProfilePublication {
            cache: self,
            _guard: self.pair_publication.0.lock().await,
        }
    }

    /// Persist an operator-consented local-egress endpoint to `principal`'s
    /// profile on disk under `capsule_id` (`network.capsule_egress[capsule_id]`),
    /// then invalidate the cache so the next resolve reloads it.
    ///
    /// This is the `approve_always` path of the runtime local-egress consent
    /// flow: a `host:port` the local operator chose to remember across daemon
    /// restarts, **for that capsule specifically**. The grant is keyed by
    /// `capsule_id` so a persisted grant for capsule A reaching an endpoint
    /// never exempts capsule B reaching the same endpoint for the same
    /// principal — mirroring the operator `[security.capsule_local_egress]`
    /// shape and the in-memory `AllowanceStore` grant's per-capsule scope.
    ///
    /// The load-modify-save runs under the cache's own write lock so two
    /// concurrent consents on the same principal cannot lose an entry, and
    /// mirrors the kernel's `grant_on_use` discipline (load → mutate → validate
    /// → save → invalidate). It is fail-closed and **idempotent**: an endpoint
    /// already present under that capsule is a no-op success.
    ///
    /// # Security
    ///
    /// The caller (the egress consent gate) guarantees the request was a
    /// host-attributed `LocalSocket`-origin operator action that the operator
    /// explicitly approved-always. This method does not itself re-check origin;
    /// it is the persistence primitive, not the policy gate.
    ///
    /// # Errors
    ///
    /// Returns [`ProfileError`] on load, validation, save or Unix directory sync
    /// failure. A sync error after rename can leave the new grant visible to
    /// later requests even though this call reports a persistence error.
    pub fn persist_egress(
        &self,
        principal: &PrincipalId,
        capsule_id: &str,
        endpoint: &str,
    ) -> ProfileResult<()> {
        self.persist_egress_for_profile(
            principal,
            capsule_id,
            endpoint,
            None,
            [DeviceStamp::default(); 2],
        )
    }

    pub(crate) fn persist_egress_for_profile(
        &self,
        principal: &PrincipalId,
        capsule_id: &str,
        endpoint: &str,
        expected: Option<&Arc<PrincipalProfile>>,
        devices: [DeviceStamp<'_>; 2],
    ) -> ProfileResult<()> {
        // Serialize the load-modify-save against any other writer on this cache
        // (and against a concurrent `resolve` populating the same key) by
        // holding the write lock for the whole operation.
        //
        // TRADEOFF (deliberate): the write lock is held across blocking disk
        // I/O (load + validate + fsync + rename), so a concurrent `resolve()`
        // on this cache waits for the whole persist. Accepted because this path
        // runs only on an `approve_always` consent — a rare, operator-driven
        // event — not on the hot read path. Revisit (e.g. drop the lock around
        // the disk write, or snapshot-then-swap) only if this becomes a
        // measurable `resolve()` latency source.
        let mut guard = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        if let Some(expected) = expected
            && !guard
                .profiles
                .get(principal)
                .is_some_and(|current| Arc::ptr_eq(current, expected))
        {
            return Err(ProfileError::Invalid(
                "principal profile changed during consent".into(),
            ));
        }
        let path = self.astrid_home.profile_path(principal);
        let profile = command::admit_loaded(
            self.load_consent_profile(principal)?,
            expected.map(Arc::as_ref),
            PartialEq::eq,
        )
        .ok_or_else(|| {
            ProfileError::Invalid("principal profile changed on disk during consent".into())
        })?;
        command::on_current_profile(profile, devices, current_consent_device, |profile| {
            command::publish_grant(
                profile,
                (capsule_id, endpoint),
                |current, &(capsule_id, endpoint)| {
                    current
                        .network
                        .capsule_egress
                        .get(capsule_id)
                        .is_some_and(|entries| {
                            entries
                                .iter()
                                .any(|entry| entry.eq_ignore_ascii_case(endpoint))
                        })
                },
                |profile| {
                    command::confirm_existing(profile, &path, |target| {
                        self.confirm_consent_profile_publication(target)
                    })
                    .map(Some)
                },
                |mut profile, (capsule_id, endpoint)| {
                    profile
                        .network
                        .capsule_egress
                        .entry(capsule_id.to_string())
                        .or_default()
                        .push(endpoint.to_string());
                    // Saving validates the amended profile before writing it.
                    command::save_and_confirm(
                        profile,
                        &path,
                        |profile, target| profile.save_to_path(target),
                        |_| guard.invalidate(principal),
                        |target| self.confirm_consent_profile_publication(target),
                    )?;
                    Ok::<_, ProfileError>(None)
                },
            )
            .map(|reused| {
                if let Some(profile) = reused
                    && expected.is_none()
                {
                    guard.profiles.insert(principal.clone(), Arc::new(profile));
                }
            })
        })
        .ok_or_else(|| {
            ProfileError::Invalid("egress approval device registration changed".into())
        })?
    }

    /// Persist an operator-consented command-family grant to `principal`'s
    /// profile (`approvals.command_always`), then invalidate the cache so the
    /// next resolve reloads it.
    ///
    /// This is the capability `approve_always` path: a command family the
    /// operator chose to remember across daemon restarts. Matching stays
    /// principal + workspace + the existing host glob `{escaped_command} *`
    /// against `target_resource`. It is **not** capsule-keyed, not
    /// exact-resource-only, and does not widen that prefix contract.
    ///
    /// Command equality is exact (unlike egress endpoints, which are
    /// case-insensitive). `command` is trimmed before compare/store;
    /// workspace bytes are preserved because whitespace can be part of a path.
    ///
    /// The load-modify-save runs under the same cache write lock as
    /// [`Self::persist_egress`]. Both methods load the current profile from
    /// disk while holding that lock, so these two methods cannot drop each
    /// other's writes. Paired-device removal uses this lock as well.
    ///
    /// Host persist always supplies `Some(pristine hosted portal path)`, not
    /// the process-local `CoW` merged path. This method does not invent a
    /// `None`. `None` on the grant type is only the existing in-memory
    /// unscoped [`astrid_approval::Allowance::workspace_root`] semantics
    /// (matches any workspace); it is not a historical on-disk migration.
    ///
    /// Fail-closed and idempotent: the same trimmed command + workspace pair
    /// is a no-op success. Empty command or empty present workspace returns
    /// [`ProfileError::Invalid`] **before** taking the lock.
    ///
    /// # Errors
    ///
    /// Returns [`ProfileError::Invalid`] if `command` is empty or a present
    /// `workspace_root` is empty. Other [`ProfileError`] variants come from
    /// loading, validation, saving or Unix directory sync. A sync error after
    /// rename can leave the grant visible to later requests. The caller must not
    /// report `ApprovedAlways` unless
    /// this returns `Ok`.
    pub fn persist_command_always(
        &self,
        principal: &PrincipalId,
        command: &str,
        workspace_root: Option<&str>,
    ) -> ProfileResult<()> {
        self.persist_command_at(
            principal,
            command,
            workspace_root,
            astrid_core::profile::CommandApprovalLocation::Hosted,
            [Default::default(); 2],
        )
    }

    /// Remember a command in the principal's path-free workspace, not all workspaces.
    ///
    /// # Errors
    /// Returns profile validation, load or persistence failures, including Unix
    /// directory sync. A sync error after rename can leave the grant visible.
    pub fn persist_astrid_command_always(
        &self,
        principal: &PrincipalId,
        command: &str,
    ) -> ProfileResult<()> {
        self.persist_command_at(
            principal,
            command,
            None,
            astrid_core::profile::CommandApprovalLocation::AstridWorkspace,
            [Default::default(); 2],
        )
    }

    /// Keep paired-device removal excluded until the in-memory session grant is installed.
    pub(crate) fn with_session_devices<R>(
        &self,
        principal: &PrincipalId,
        devices: [DeviceStamp<'_>; 2],
        expected: Option<&Arc<PrincipalProfile>>,
        install: impl FnOnce() -> R,
    ) -> ProfileResult<R> {
        let guard = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let profile = self.load_consent_profile(principal)?;
        if expected.is_some_and(|snapshot| {
            !guard
                .profiles
                .get(principal)
                .is_some_and(|p| Arc::ptr_eq(p, snapshot))
                || snapshot.as_ref() != &profile
        }) {
            return Err(ProfileError::Invalid(
                "principal profile changed during consent".into(),
            ));
        }
        command::on_current_profile(profile, devices, current_consent_device, |_| install())
            .ok_or_else(|| ProfileError::Invalid("approval device registration changed".into()))
    }

    pub(crate) fn persist_command_at(
        &self,
        principal: &PrincipalId,
        command: &str,
        workspace_root: Option<&str>,
        location: astrid_core::profile::CommandApprovalLocation,
        devices: [astrid_events::ipc::DeviceStamp<'_>; 2],
    ) -> ProfileResult<()> {
        let command = command.trim();
        if command.is_empty() {
            return Err(ProfileError::Invalid(
                "approvals.command_always.command must be non-empty".into(),
            ));
        }
        let workspace_root = match workspace_root {
            Some(workspace) => {
                // Filesystem names may end in spaces. Do not change the scope.
                if workspace.trim().is_empty() {
                    return Err(ProfileError::Invalid(
                        "approvals.command_always.workspace_root must be non-empty when set".into(),
                    ));
                }
                Some(workspace)
            },
            None => None,
        };

        // Same lock tradeoff as `persist_egress`: hold the write lock across
        // load + validate + fsync + rename. Accepted because approve_always is
        // a rare operator-driven event, not the hot read path. Loading from
        // disk under this lock is what keeps a concurrent persist_egress from
        // being dropped by a stale full-profile save.
        let mut guard = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let path = self.astrid_home.profile_path(principal);
        // Approval cannot resurrect a principal removed while the prompt was open.
        let profile = self.load_consent_profile(principal)?;
        // Device removal can have published since the registry guards were acquired.
        command::on_current_profile(profile, devices, current_consent_device, |profile| {
            command::publish_grant(
                profile,
                (command, location, workspace_root),
                |current, &(command, location, workspace_root)| {
                    current.approvals.command_always.iter().any(|grant| {
                        grant.command == command
                            && grant.location == location
                            && grant.workspace_root.as_deref() == workspace_root
                    })
                },
                |profile| {
                    command::confirm_existing(profile, &path, |target| {
                        self.confirm_consent_profile_publication(target)
                    })
                    .map(Some)
                },
                |mut profile, (command, location, workspace_root)| {
                    profile.approvals.command_always.push(CommandAlwaysGrant {
                        command: command.to_string(),
                        location,
                        workspace_root: workspace_root.map(str::to_string),
                    });
                    command::save_and_confirm(
                        profile,
                        &path,
                        |profile, target| profile.save_to_path(target),
                        |_| guard.invalidate(principal),
                        |target| self.confirm_consent_profile_publication(target),
                    )?;
                    Ok::<_, ProfileError>(None)
                },
            )
            .map(|published| {
                if let Some(profile) = published {
                    guard.profiles.insert(principal.clone(), Arc::new(profile));
                }
            })
        })
        .ok_or_else(|| ProfileError::Invalid("approval device registration changed".into()))?
    }

    /// Number of principals currently cached. Test-only introspection.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn len(&self) -> usize {
        self.state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .profiles
            .len()
    }
}

#[cfg(test)]
mod tests;
