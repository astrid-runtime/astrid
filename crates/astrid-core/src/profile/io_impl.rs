//! On-disk IO for [`PrincipalProfile`]: path resolution, load, atomic save.
//!
//! Profile files live at `~/.astrid/etc/profiles/{principal}.toml` —
//! NOT inside the principal's own home directory. Profile contents are
//! 100% system-managed policy (enabled, groups, grants, revokes, quotas,
//! auth public keys, egress, process allowlist) so a capsule running
//! as that principal must not be able to read or write its own policy.
//! Putting profiles under `etc/` keeps them outside the `home://` VFS
//! scheme entirely — capsules cannot reach them no matter what their
//! manifest declares.

#[cfg(not(windows))]
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
// Only used by the `#[cfg(unix)]` atomic-write path below.
#[cfg(unix)]
use std::sync::atomic::{AtomicU64, Ordering};

use super::{PrincipalProfile, ProfileError, ProfileResult};
use crate::dirs::AstridHome;
use crate::principal::PrincipalId;

impl PrincipalProfile {
    /// Canonical on-disk path for a principal's profile:
    /// `~/.astrid/etc/profiles/{principal}.toml`.
    ///
    /// See the module-level docs on why this lives outside the
    /// principal's home directory.
    #[must_use]
    pub fn path_for(home: &AstridHome, principal: &PrincipalId) -> PathBuf {
        home.profile_path(principal)
    }

    /// Load the profile for `principal` under `home`, falling back to
    /// [`Self::default`] if the file does not exist.
    ///
    /// # Errors
    ///
    /// Returns [`ProfileError::Io`] on IO failure other than `NotFound`,
    /// [`ProfileError::Parse`] on malformed TOML, and
    /// [`ProfileError::Invalid`] on semantic validation failure.
    pub fn load(home: &AstridHome, principal: &PrincipalId) -> ProfileResult<Self> {
        Self::load_from_path(&Self::path_for(home, principal))
    }

    /// Load a profile without the missing-file compatibility fallback.
    ///
    /// Non-default principals use this at authority boundaries so removal of
    /// their profile is itself a durable revocation fence. The file is opened
    /// exactly once; there is no `exists`/read race that can fall through to a
    /// permissive default after concurrent deletion.
    ///
    /// # Errors
    ///
    /// Returns [`ProfileError::Io`] including `NotFound` for any read failure,
    /// [`ProfileError::Parse`] for malformed TOML, or [`ProfileError::Invalid`]
    /// when validation rejects the loaded profile.
    pub fn load_required(home: &AstridHome, principal: &PrincipalId) -> ProfileResult<Self> {
        Self::load_required_from_path(&Self::path_for(home, principal))
    }

    /// Read and validate an existing profile at the selected path.
    ///
    /// # Errors
    /// Returns the read, parse or validation error, including a missing file.
    pub fn load_required_from_path(path: &Path) -> ProfileResult<Self> {
        super::document_io::load(
            path,
            |path| crate::platform_fs::read_private_file_to_string(path).map_err(ProfileError::Io),
            Self::parse_document,
        )
    }

    /// Load a profile from an explicit path. Exposed for tests and tools
    /// that don't own an [`AstridHome`].
    ///
    /// # Errors
    ///
    /// See [`Self::load`].
    pub fn load_from_path(path: &Path) -> ProfileResult<Self> {
        super::document_io::load_or_default(
            path,
            |path| match crate::platform_fs::read_private_file_to_string(path) {
                Ok(content) => Ok(Some(content)),
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(error) => Err(ProfileError::Io(error)),
            },
            Self::parse_document,
            Self::default,
        )
    }

    pub(super) fn parse_document(content: &str) -> ProfileResult<Self> {
        let mut profile: Self = toml::from_str(content)?;
        profile.quotas.coerce_legacy_zero_cpu_fuel();
        profile.validate()?;
        Ok(profile)
    }

    /// Save the profile for `principal` under `home`, creating
    /// `etc/profiles/` if needed.
    ///
    /// The write is atomic on Unix: a temp file is written with mode
    /// `0o600` and then `rename`d over the target. A failed rename leaves
    /// the original file untouched.
    ///
    /// # Errors
    ///
    /// Validates before writing. Returns [`ProfileError::Invalid`] if the
    /// in-memory profile is malformed, [`ProfileError::Serialize`] on
    /// serialization failure, and [`ProfileError::Io`] on filesystem
    /// failure.
    pub fn save(&self, home: &AstridHome, principal: &PrincipalId) -> ProfileResult<()> {
        self.save_to_path(&Self::path_for(home, principal))
    }

    /// Save the profile to an explicit path. See [`Self::save`].
    ///
    /// # Errors
    ///
    /// See [`Self::save`].
    pub fn save_to_path(&self, path: &Path) -> ProfileResult<()> {
        super::document_io::save(
            path,
            self,
            |profile| {
                profile.validate()?;
                Ok(toml::to_string_pretty(profile)?)
            },
            write_atomic,
        )
    }
}

/// Per-process monotonic counter disambiguating concurrent tmp filenames.
/// PID alone is not enough — two threads in the same daemon calling `save`
/// would race on the same tmp path and corrupt each other's writes.
#[cfg(unix)]
static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn write_atomic(path: &Path, data: &[u8]) -> ProfileResult<()> {
    let parent = path.parent().ok_or_else(|| {
        ProfileError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "profile path has no parent directory",
        ))
    })?;
    #[cfg(windows)]
    crate::platform_fs::ensure_private_directory(parent)?;
    #[cfg(not(windows))]
    fs::create_dir_all(parent)?;

    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;

        // Same-filesystem temp sibling so `rename` is atomic. PID + monotonic
        // counter → unique per call across threads within a process and
        // across processes sharing the directory.
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_path = path.with_extension(format!("toml.tmp.{}.{seq}", std::process::id()));
        super::staged_replace::replace(
            tmp_path.as_path(),
            path,
            data,
            |stage| {
                fs::OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .mode(0o600)
                    .open(stage)
            },
            |mut file, bytes| file.write_all(bytes),
            |file| file.sync_all(),
            |stage, target| {
                fs::rename(stage, target).inspect_err(|_| {
                    let _ = fs::remove_file(stage);
                })
            },
        )?;
    }

    #[cfg(windows)]
    {
        crate::platform_fs::atomic_write_private_file(path, data)?;
    }

    #[cfg(not(any(unix, windows)))]
    {
        fs::write(path, data)?;
    }

    Ok(())
}

#[cfg(test)]
#[allow(clippy::field_reassign_with_default)] // tests mutate a known-good baseline
mod tests {
    use super::*;
    use std::fs;

    use crate::profile::CURRENT_PROFILE_VERSION;

    use tempfile::tempdir;

    /// Tempdir-rooted `(AstridHome, PrincipalId)` fixture for profile
    /// IO tests. Pre-creates `etc/profiles/` so tests that hand-write
    /// the file before loading don't have to.
    fn scratch_home() -> (tempfile::TempDir, AstridHome, PrincipalId) {
        let dir = tempdir().unwrap();
        let home = AstridHome::from_path(dir.path());
        fs::create_dir_all(home.profiles_dir()).expect("mkdir etc/profiles");
        let principal = PrincipalId::new("alice").unwrap();
        (dir, home, principal)
    }

    // ── Load ──────────────────────────────────────────────────────────

    #[test]
    fn load_missing_file_returns_default() {
        let (_d, home, principal) = scratch_home();
        assert!(!PrincipalProfile::path_for(&home, &principal).exists());
        let loaded = PrincipalProfile::load(&home, &principal).unwrap();
        assert_eq!(loaded, PrincipalProfile::default());
    }

    #[test]
    fn load_malformed_toml_is_hard_error() {
        let (_d, home, principal) = scratch_home();
        let path = PrincipalProfile::path_for(&home, &principal);
        fs::write(&path, "this is not valid = = toml [").unwrap();
        let err = PrincipalProfile::load(&home, &principal).unwrap_err();
        assert!(matches!(err, ProfileError::Parse(_)), "got: {err:?}");
    }

    #[test]
    fn load_empty_file_is_valid_default_like() {
        // Empty TOML is a valid document → all #[serde(default)] fire.
        // A pre-versioned file retains the original schema on its next save.
        let (_d, home, principal) = scratch_home();
        let path = PrincipalProfile::path_for(&home, &principal);
        fs::write(&path, "").unwrap();
        let loaded = PrincipalProfile::load(&home, &principal).unwrap();
        assert_eq!(
            loaded,
            PrincipalProfile {
                profile_version: 1,
                ..PrincipalProfile::default()
            }
        );
    }

    #[test]
    fn load_ignores_unknown_top_level_field() {
        let (_d, home, principal) = scratch_home();
        let path = PrincipalProfile::path_for(&home, &principal);
        fs::write(&path, "enabled = true\nenableed = true\n").unwrap();
        let loaded = PrincipalProfile::load(&home, &principal).unwrap();
        assert!(loaded.enabled);
    }

    #[test]
    fn load_rejects_unknown_auth_method_variant() {
        // Enum variant typo (`passky`) must fail loudly at parse time.
        let (_d, home, principal) = scratch_home();
        let path = PrincipalProfile::path_for(&home, &principal);
        fs::write(&path, "[auth]\nmethods = [\"passky\"]\n").unwrap();
        let err = PrincipalProfile::load(&home, &principal).unwrap_err();
        assert!(matches!(err, ProfileError::Parse(_)), "got: {err:?}");
    }

    #[test]
    fn load_accepts_known_auth_method_variants() {
        let (_d, home, principal) = scratch_home();
        let path = PrincipalProfile::path_for(&home, &principal);
        fs::write(
            &path,
            "[auth]\nmethods = [\"keypair\", \"passkey\", \"system\"]\n",
        )
        .unwrap();
        let loaded = PrincipalProfile::load(&home, &principal).unwrap();
        assert_eq!(loaded.auth.methods.len(), 3);
    }

    #[test]
    fn load_accepts_toml_1_1_multiline_inline_tables() {
        let (_d, home, principal) = scratch_home();
        let path = PrincipalProfile::path_for(&home, &principal);
        fs::write(
            &path,
            r#"
                [network]
                capsule_egress = {
                    "openai-compat" = ["127.0.0.1:1234"],
                }
            "#,
        )
        .unwrap();

        let loaded = PrincipalProfile::load(&home, &principal).unwrap();
        assert_eq!(
            loaded.network.capsule_egress["openai-compat"],
            ["127.0.0.1:1234"]
        );
    }

    #[test]
    fn load_rejects_malformed_radix_integer_without_panicking() {
        let (_d, home, principal) = scratch_home();
        let path = PrincipalProfile::path_for(&home, &principal);
        fs::write(&path, "profile_version = 0x_FG\n").unwrap();

        let err = PrincipalProfile::load(&home, &principal).unwrap_err();
        assert!(matches!(err, ProfileError::Parse(_)), "got: {err:?}");
    }

    #[test]
    fn load_ignores_unknown_nested_field() {
        let (_d, home, principal) = scratch_home();
        let path = PrincipalProfile::path_for(&home, &principal);
        fs::write(
            &path,
            "[quotas]\nmax_memory_bytes = 1048576\ntypo_field = 42\n",
        )
        .unwrap();
        let loaded = PrincipalProfile::load(&home, &principal).unwrap();
        assert_eq!(loaded.quotas.max_memory_bytes, 1_048_576);
    }

    #[test]
    fn load_path_ignores_unknown_quota_key_then_validates() {
        let (_d, home, principal) = scratch_home();
        let path = PrincipalProfile::path_for(&home, &principal);
        fs::write(
            &path,
            "[quotas]\nmax_memory_bytes = 4294967296\nmax_compute_workers = 0\nmax_cpu_fuel_per_sec = 2000000000\n",
        )
        .unwrap();
        let loaded = PrincipalProfile::load(&home, &principal).unwrap();
        assert_eq!(loaded.quotas.max_memory_bytes, 4_294_967_296);
        assert_eq!(loaded.quotas.max_cpu_fuel_per_sec, 2_000_000_000);
    }

    #[test]
    fn load_coerces_zero_cpu_fuel_to_default() {
        let (_d, home, principal) = scratch_home();
        let path = PrincipalProfile::path_for(&home, &principal);
        fs::write(&path, "[quotas]\nmax_cpu_fuel_per_sec = 0\n").unwrap();
        let loaded = PrincipalProfile::load(&home, &principal).unwrap();
        assert_eq!(
            loaded.quotas.max_cpu_fuel_per_sec,
            crate::profile::DEFAULT_MAX_CPU_FUEL_PER_SEC
        );
    }

    #[test]
    fn load_roundtrips_cpu_fuel_quota() {
        let (_d, home, principal) = scratch_home();
        let mut p = PrincipalProfile::default();
        p.quotas.max_cpu_fuel_per_sec = 1_500_000_000;
        p.save(&home, &principal).unwrap();
        let loaded = PrincipalProfile::load(&home, &principal).unwrap();
        assert_eq!(loaded.quotas.max_cpu_fuel_per_sec, 1_500_000_000);
    }

    #[test]
    fn load_quotas_missing_cpu_fuel_uses_default() {
        // A pre-existing profile.toml that predates the field still loads,
        // with `max_cpu_fuel_per_sec` falling back to the serde default
        // (unknown keys are ignored; missing keys use serde defaults).
        let (_d, home, principal) = scratch_home();
        let path = PrincipalProfile::path_for(&home, &principal);
        fs::write(&path, "[quotas]\nmax_memory_bytes = 1048576\n").unwrap();
        let loaded = PrincipalProfile::load(&home, &principal).unwrap();
        assert_eq!(loaded.quotas.max_memory_bytes, 1_048_576);
        assert_eq!(
            loaded.quotas.max_cpu_fuel_per_sec,
            super::super::DEFAULT_MAX_CPU_FUEL_PER_SEC
        );
    }

    #[test]
    fn load_rejects_future_version() {
        let (_d, home, principal) = scratch_home();
        let path = PrincipalProfile::path_for(&home, &principal);
        let toml_doc = format!("profile_version = {}\n", CURRENT_PROFILE_VERSION + 1);
        fs::write(&path, toml_doc).unwrap();
        let err = PrincipalProfile::load(&home, &principal).unwrap_err();
        match err {
            ProfileError::Invalid(msg) => assert!(msg.contains("profile_version"), "msg: {msg}"),
            other => panic!("expected Invalid, got: {other:?}"),
        }
    }

    #[test]
    fn load_accepts_current_version() {
        let (_d, home, principal) = scratch_home();
        let path = PrincipalProfile::path_for(&home, &principal);
        let toml_doc = format!("profile_version = {CURRENT_PROFILE_VERSION}\n");
        fs::write(&path, toml_doc).unwrap();
        let loaded = PrincipalProfile::load(&home, &principal).unwrap();
        assert_eq!(loaded.profile_version, CURRENT_PROFILE_VERSION);
    }

    // ── Save ──────────────────────────────────────────────────────────

    #[test]
    fn save_then_load_roundtrips() {
        let (_d, home, principal) = scratch_home();
        let mut p = PrincipalProfile::default();
        p.enabled = false;
        p.groups.push("admins".into());
        p.auth.public_keys.push(crate::profile::DeviceKey::new(
            "a".repeat(64),
            crate::profile::DeviceScope::Full,
            Some("Clé de Zoë \"東京\"".into()),
            0,
        ));
        p.save(&home, &principal).unwrap();

        let path = PrincipalProfile::path_for(&home, &principal);
        assert_eq!(
            fs::read(&path).unwrap(),
            toml::to_string_pretty(&p).unwrap().as_bytes()
        );
        assert_eq!(PrincipalProfile::load_required_from_path(&path).unwrap(), p);
        let loaded = PrincipalProfile::load(&home, &principal).unwrap();
        assert_eq!(loaded, p);
    }

    #[test]
    fn save_creates_profiles_dir_if_missing() {
        // Tempdir alone — no etc/profiles/ pre-created.  save() must
        // create the parent directory before writing.
        let dir = tempdir().unwrap();
        let home = AstridHome::from_path(dir.path());
        let principal = PrincipalId::new("bob").unwrap();
        assert!(!home.profiles_dir().exists());
        PrincipalProfile::default().save(&home, &principal).unwrap();
        assert!(home.profiles_dir().exists());
        assert!(PrincipalProfile::path_for(&home, &principal).exists());
    }

    #[test]
    fn save_rejects_invalid_profile() {
        let (_d, home, principal) = scratch_home();
        let mut p = PrincipalProfile::default();
        p.quotas.max_memory_bytes = 0;
        let err = p.save(&home, &principal).unwrap_err();
        assert!(matches!(err, ProfileError::Invalid(_)));
        assert!(
            !PrincipalProfile::path_for(&home, &principal).exists(),
            "invalid profile must not be written"
        );
    }

    #[cfg(unix)]
    #[test]
    fn save_writes_mode_0600() {
        use std::os::unix::fs::PermissionsExt;

        let (_d, home, principal) = scratch_home();
        PrincipalProfile::default().save(&home, &principal).unwrap();
        let path = PrincipalProfile::path_for(&home, &principal);
        let perms = fs::metadata(&path).unwrap().permissions();
        assert_eq!(
            perms.mode() & 0o777,
            0o600,
            "profile.toml must be owner-only",
        );
    }

    #[cfg(unix)]
    #[test]
    fn save_overwrites_preserves_mode() {
        use std::os::unix::fs::PermissionsExt;

        let (_d, home, principal) = scratch_home();
        PrincipalProfile::default().save(&home, &principal).unwrap();
        let mut p = PrincipalProfile::default();
        p.enabled = false;
        p.save(&home, &principal).unwrap();
        let path = PrincipalProfile::path_for(&home, &principal);
        let perms = fs::metadata(&path).unwrap().permissions();
        assert_eq!(perms.mode() & 0o777, 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn save_does_not_leave_temp_file() {
        let (_d, home, principal) = scratch_home();
        PrincipalProfile::default().save(&home, &principal).unwrap();
        let entries: Vec<_> = fs::read_dir(home.profiles_dir())
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        // The on-disk filename is `{principal}.toml`, not `profile.toml`.
        assert!(
            entries.iter().any(|n| n == "alice.toml"),
            "got: {entries:?}"
        );
        assert!(
            !entries.iter().any(|n| n.contains(".tmp.")),
            "temp files should be renamed away: {entries:?}",
        );
    }
}
