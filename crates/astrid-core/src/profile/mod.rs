//! Per-principal profile: enablement, auth, resource quotas, egress policy.
//!
//! A [`PrincipalProfile`] is loaded from
//! `~/.astrid/home/{principal}/.config/profile.toml` and describes the static
//! policy for a single principal: whether it is enabled, which authentication
//! methods it supports, its group memberships, its resource quotas, and its
//! egress / process-spawn policy.
//!
//! This module is **Layer 2** of the multi-tenancy work (see parent issue
//! #653). It is pure data plumbing — the kernel does not yet consume these
//! values in `invoke_interceptor`. Layer 3 will wire quota enforcement;
//! Layer 6 will expose management IPC; the CLI surface lives in #657.
//!
//! # Behavior
//!
//! - Missing file → [`PrincipalProfile::default`]. Fresh principals without a
//!   profile on disk get the permissive-ish defaults below (egress and
//!   process spawn default to empty → fail-closed).
//! - Malformed TOML, failed validation, or a future `profile_version` → hard
//!   error. The operator must correct the file.
//! - Unknown keys are ignored so upgrade and rollback across binaries do not
//!   brick a home. `profile_version` is the breaking-change gate.
//! - A profile carrying device registration IDs requires a version-2 reader.
//!   A version-1-only binary rejects a version-2 profile instead of dropping
//!   registration IDs. Existing version-1 profiles upgrade when a new device
//!   is registered.
//! - Save is atomic on Unix (write to `.tmp` with `0o600`, then `rename`).
//!
//! # Defaults
//!
//! - `max_memory_bytes`         = 64 `MiB`
//! - `max_timeout_secs`         = 300  (5 min)
//! - `max_ipc_throughput_bytes` = 10 `MiB`/s
//! - `max_background_processes` = 8
//! - `max_storage_bytes`        = unlimited unless an operator sets a budget
//! - `network.egress`           = `[]`  (no outbound)
//! - `process.allow`            = `[]`  (no spawn)

use std::io;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};
use thiserror::Error;

mod device;
pub mod device_sessions;
mod field;
mod io_impl;
mod validation;

pub use device::{
    DEVICE_KEY_ID_HEX_LEN, DeviceKey, DeviceKeyId, DevicePubkey, DeviceRegistrationId, DeviceScope,
    device_key_id_fingerprint,
};
pub use field::{
    CapabilityPattern, CapsuleGrant, GroupName, ProfileFieldError, ValidatedProfileFields,
};

/// Current profile schema version. Bumped on breaking field changes.
///
/// Profiles on disk with a version greater than this constant are rejected
/// by [`PrincipalProfile::validate`] — a forward-dated profile would otherwise
/// be silently truncated to whatever fields this binary understands.
pub const CURRENT_PROFILE_VERSION: u32 = DEVICE_REGISTRATION_PROFILE_VERSION;
const DEVICE_REGISTRATION_PROFILE_VERSION: u32 = 2;

/// Default per-principal memory ceiling in bytes (64 `MiB`).
pub const DEFAULT_MAX_MEMORY_BYTES: u64 = 64 * 1024 * 1024;
/// Default per-invocation wall-clock timeout in seconds (5 minutes).
pub const DEFAULT_MAX_TIMEOUT_SECS: u64 = 300;
/// Default per-principal IPC throughput ceiling in bytes/sec (10 `MiB`/s).
pub const DEFAULT_MAX_IPC_THROUGHPUT_BYTES: u64 = 10 * 1024 * 1024;
/// Default max concurrent background processes per principal.
pub const DEFAULT_MAX_BACKGROUND_PROCESSES: u32 = 8;

/// Default per-principal in-flight interceptor-call allowance.
///
/// Derived from the measured pipeline shape: the runtime E2E's concurrent
/// prompt nests two capsule invocations under one principal (outer
/// orchestration plus the model call), so 2 is the measured lower bound; the
/// default doubles it to admit one tool-loop nesting level. Audit-derived
/// concurrency measurement should replace this judgment default.
pub const DEFAULT_MAX_IN_FLIGHT_CALLS: u32 = 4;
/// Default per-principal storage ceiling.
///
/// The maximum positive integer representable by TOML is the wire-compatible
/// unlimited value. The actual host filesystem remains the physical boundary
/// until an operator assigns a finite per-principal budget.
pub const DEFAULT_MAX_STORAGE_BYTES: u64 = i64::MAX as u64;

/// Default per-principal CPU rate ceiling in wasmtime fuel units per second
/// (2e9 ≈ a 2 GHz-equivalent guest-instruction budget).
///
/// Fuel meters **executed guest instructions** independently of host-call
/// yields. This per-principal rate is the quota surface for CPU attribution
/// and future per-invocation budgeting; the capsule engine records the exact
/// fuel each interceptor call consumes (per-principal ledger) against it. The
/// run-loop CPU **bound** itself is enforced by the capsule engine's epoch
/// interrupt (a no-recv spinner is trapped after a few windows, a recv loop
/// never is), not by this rate directly. Operators tier this up per-principal;
/// admin is exempt by capability, not by quota value, so there is no
/// "unlimited" sentinel here.
pub const DEFAULT_MAX_CPU_FUEL_PER_SEC: u64 = 2_000_000_000;

/// Absolute upper bound on [`Quotas::max_timeout_secs`] (24 hours).
///
/// A sanity guard against runaway invocations — the enforcement layer may
/// impose a tighter ceiling.
pub const TIMEOUT_SECS_UPPER_BOUND: u64 = 86_400;
/// Absolute upper bound on [`Quotas::max_background_processes`].
pub const BACKGROUND_PROCESSES_UPPER_BOUND: u32 = 256;

/// Absolute upper bound on [`Quotas::max_in_flight_calls`].
///
/// Keeps the configured allowance in the range where a divided fuel share
/// remains meaningful; the reservation sum is bounded by the per-second
/// budget regardless of this value.
pub const IN_FLIGHT_CALLS_UPPER_BOUND: u32 = 64;

/// Maximum length of a single entry in [`PrincipalProfile::groups`].
pub const MAX_GROUP_NAME_LEN: usize = 64;

/// Maximum length of a single entry in [`PrincipalProfile::capsules`].
///
/// A defensive sanity bound on operator-supplied grant entries — `CapsuleId`
/// itself caps only the charset, not the length, so this is the profile's own
/// limit rather than a kernel-enforced capsule-id cap. An entry longer than
/// this is well beyond any realistic capsule id, so reject it on load.
pub const MAX_CAPSULE_GRANT_LEN: usize = 128;

/// Result alias for profile operations.
pub type ProfileResult<T> = Result<T, ProfileError>;

/// Errors raised by [`PrincipalProfile`] load, save, and validation.
#[derive(Debug, Error)]
pub enum ProfileError {
    /// Filesystem IO failed (read, write, rename, `create_dir_all`).
    #[error("profile io error: {0}")]
    Io(#[from] io::Error),
    /// Profile TOML failed to deserialize (syntax error).
    #[error("profile parse error: {0}")]
    Parse(#[from] toml::de::Error),
    /// Profile failed to serialize back to TOML.
    #[error("profile serialize error: {0}")]
    Serialize(#[from] toml::ser::Error),
    /// Profile value failed semantic validation.
    #[error("profile validation error: {0}")]
    Invalid(String),
}

/// Per-principal profile: enablement, auth, resource quotas, egress policy.
///
/// Loaded from `~/.astrid/home/{principal}/.config/profile.toml`. A missing
/// file yields [`PrincipalProfile::default`]. A malformed, invalid, or
/// future-versioned file is a hard error.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrincipalProfile {
    /// Schema version. Bumped on breaking field changes.
    ///
    /// Values above [`CURRENT_PROFILE_VERSION`] are rejected at load time.
    #[serde(default = "legacy_profile_version")]
    pub profile_version: u32,

    /// Master enable switch. When `false`, the kernel will refuse every
    /// invocation for this principal regardless of capabilities.
    #[serde(default = "default_true")]
    pub enabled: bool,

    /// Group memberships. Resolved to capability sets via
    /// [`GroupConfig`](crate::GroupConfig).
    #[serde(default)]
    pub groups: Vec<String>,

    /// Capability patterns granted directly to this principal, beyond the
    /// capabilities inherited from the groups listed in
    /// [`PrincipalProfile::groups`]. Each entry is validated against the
    /// capability grammar (see
    /// [`crate::capability_grammar::validate_capability`]) at load time.
    #[serde(default)]
    pub grants: Vec<String>,

    /// Capability patterns explicitly denied to this principal. Revokes
    /// have the highest precedence — a matching revoke overrides any
    /// grant or group-inherited capability, including an `admin` group
    /// membership. Entries are validated against the same grammar as
    /// [`PrincipalProfile::grants`].
    #[serde(default)]
    pub revokes: Vec<String>,

    /// Capsule ids this principal is granted access to invoke.
    ///
    /// The kernel gates the **user-invocable tool surface**
    /// (`tool.v1.execute.*`, `cli.v1.command.execute`) at dispatch: a
    /// principal may have a capsule's tool dispatched to it only if the
    /// capsule's [`CapsuleId`](../../astrid_capsule/capsule/struct.CapsuleId.html)
    /// appears here. The internal orchestration mesh is **not** gated by
    /// this field — only the tool/CLI execute surface. New principals get
    /// **no** capsule access by default (empty), consistent with the
    /// inherit-nothing model (#924); admins (`*`) bypass the filter
    /// entirely, so single-tenant `default` is unaffected.
    ///
    /// Each entry is validated against the same grammar as a
    /// [`CapsuleId`](../../astrid_capsule/capsule/struct.CapsuleId.html):
    /// non-empty, lowercase alphanumeric and hyphens only.
    #[serde(default)]
    pub capsules: Vec<String>,

    /// Authentication configuration.
    #[serde(default)]
    pub auth: AuthConfig,

    /// Network egress policy.
    #[serde(default)]
    pub network: NetworkConfig,

    /// Durable operator approvals for general command-family consent.
    ///
    /// Persistence target of capability `approve_always`: a command family the
    /// operator chose to remember across daemon restarts for this principal,
    /// optionally scoped to a workspace root. Not capsule-keyed — capability
    /// matching stays principal + workspace + command family.
    ///
    /// `#[serde(default)]` so profiles written before this field existed still
    /// load; absent/empty = no remembered command grants (fail-closed).
    #[serde(default)]
    pub approvals: ApprovalsConfig,

    /// Process-spawn policy.
    #[serde(default)]
    pub process: ProcessConfig,

    /// Resource quotas.
    #[serde(default)]
    pub quotas: Quotas,
}

/// Authentication methods a principal may use.
///
/// Closed enum so serde rejects typos (`passky`, `keyparr`) at load time
/// rather than silently granting access via a method the authenticator
/// does not understand. TOML / JSON wire form is the lowercase variant name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthMethod {
    /// Ed25519 public-key authentication.
    Keypair,
    /// `WebAuthn` / FIDO2 passkey.
    Passkey,
    /// System-level authentication (e.g. peer UID over the kernel socket).
    System,
}

/// Authentication configuration for a principal.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AuthConfig {
    /// Accepted authentication methods. Serde rejects unknown variants.
    #[serde(default)]
    pub methods: Vec<AuthMethod>,

    /// Device keys bound to this principal.
    ///
    /// Each entry is a [`DeviceKey`] carrying the registered ed25519 public
    /// key plus the capability [`DeviceScope`] that pairing was granted. On
    /// disk an entry may be a legacy bare `"ed25519:<hex>"` string (migrated
    /// to a Full-scope device on load) or the full struct form; serialization
    /// always re-emits the struct form.
    #[serde(default)]
    pub public_keys: Vec<DeviceKey>,
}

impl AuthConfig {
    /// Look up a registered device by its deterministic `key_id`.
    #[must_use]
    pub fn device_by_key_id(&self, key_id: &str) -> Option<&DeviceKey> {
        self.device_by_typed_key_id(&DeviceKeyId::new(key_id).ok()?)
    }

    /// Look up a registered device by a typed deterministic `key_id`.
    #[must_use]
    pub fn device_by_typed_key_id<S: AsRef<str>>(
        &self,
        key_id: &DeviceKeyId<S>,
    ) -> Option<&DeviceKey> {
        self.public_keys
            .iter()
            .find(|k| k.key_id == key_id.as_str())
    }

    /// Look up a registered device by its canonical lowercase-hex pubkey.
    #[must_use]
    pub fn device_by_pubkey(&self, hex_lower: &str) -> Option<&DeviceKey> {
        self.device_by_typed_pubkey(&DevicePubkey::from_canonical(hex_lower).ok()?)
    }

    /// Look up a registered device by a typed canonical lowercase-hex pubkey.
    #[must_use]
    pub fn device_by_typed_pubkey<S: AsRef<str>>(
        &self,
        pubkey: &DevicePubkey<S>,
    ) -> Option<&DeviceKey> {
        self.public_keys
            .iter()
            .find(|k| k.matches_pubkey(pubkey.as_str()))
    }
}

/// Network egress configuration for a principal.
///
/// Empty `egress` means no outbound traffic is permitted (fail-closed).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct NetworkConfig {
    /// Egress allow-list patterns.
    ///
    /// Exact pattern grammar is settled by Layer 5 (it will reuse the
    /// capsule manifest net-pattern parser). This layer validates only
    /// that entries are non-empty strings.
    #[serde(default)]
    pub egress: Vec<String>,

    /// Operator-consented local-egress endpoints, **keyed by capsule id**.
    ///
    /// Persistence target of the runtime `approve_always` local-egress consent:
    /// a `host:port` the local operator chose to remember for a *specific*
    /// capsule across daemon restarts. Mirrors the operator
    /// `[security.capsule_local_egress]` shape so a grant is per-(principal,
    /// capsule, endpoint) and never widens across capsules — a persisted grant
    /// for capsule A reaching `127.0.0.1:1234` must not exempt capsule B.
    ///
    /// `#[serde(default)]` so profiles written before this field existed (flat
    /// `egress` only) still load unchanged; absent/empty = no consented
    /// endpoints (fail-closed).
    #[serde(default)]
    pub capsule_egress: std::collections::HashMap<String, Vec<String>>,
}

/// Durable general-action approvals for a principal.
///
/// Empty `command_always` means no remembered command-family grants
/// (fail-closed). Additive: old profiles without this table still load.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ApprovalsConfig {
    /// Operator-consented command families to remember across restarts.
    ///
    /// Each entry is principal-scoped and optionally workspace-scoped. Matching
    /// reconstructs the existing host glob `{escaped_action} *` against the
    /// request's `target_resource`; it does not capsule-scope and does not
    /// widen that prefix contract.
    #[serde(default)]
    pub command_always: Vec<CommandAlwaysGrant>,
}

/// One remembered `approve_always` command-family grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandApprovalLocation {
    /// Compatibility workspace backed by a host path.
    #[default]
    Hosted,
    /// The authenticated principal's path-free Astrid workspace.
    AstridWorkspace,
}

/// One remembered `approve_always` command-family grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandAlwaysGrant {
    /// Sanitized command family used to build the host glob (`"{command} *"`).
    pub command: String,
    /// Native workspace authority is distinct from a missing hosted path.
    #[serde(default)]
    pub location: CommandApprovalLocation,
    /// Hosted workspace identity this grant is bound to. For hosted portals
    /// this is the pristine source path, not the process-local `CoW` merged
    /// path. Hosted `approve_always` persist supplies `Some(pristine)` and
    /// never `None`. `None` plus [`CommandApprovalLocation::AstridWorkspace`]
    /// is the path-free native workspace, not an unscoped hosted grant.
    /// When present the string must be non-empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_root: Option<String>,
}

/// Process-spawn configuration for a principal.
///
/// Empty `allow` means the principal cannot spawn external processes.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ProcessConfig {
    /// Executables permitted for process spawn.
    ///
    /// Entries may be absolute paths or short names drawn from a sandbox
    /// profile allowlist; the final grammar is pinned by Layer 5. This
    /// layer validates only that entries are non-empty strings.
    #[serde(default)]
    pub allow: Vec<String>,
}

/// Per-principal resource quotas.
///
/// Enforcement happens in Layer 3. This struct only carries the values and
/// rejects nonsense on load/save.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Quotas {
    /// Maximum resident memory in bytes. Must be > 0.
    #[serde(default = "default_max_memory_bytes")]
    pub max_memory_bytes: u64,

    /// Maximum wall-clock time for a single invocation, in seconds.
    ///
    /// Must be in `1..=`[`TIMEOUT_SECS_UPPER_BOUND`].
    #[serde(default = "default_max_timeout_secs")]
    pub max_timeout_secs: u64,

    /// Maximum IPC throughput in bytes/sec. Must be > 0.
    #[serde(default = "default_max_ipc_throughput_bytes")]
    pub max_ipc_throughput_bytes: u64,

    /// Maximum concurrent background processes. Must be
    /// `<=` [`BACKGROUND_PROCESSES_UPPER_BOUND`].
    #[serde(default = "default_max_background_processes")]
    pub max_background_processes: u32,

    /// Maximum persistent storage in bytes. Must be > 0.
    #[serde(default = "default_max_storage_bytes")]
    pub max_storage_bytes: u64,

    /// Maximum CPU rate in wasmtime fuel units per second. Must be > 0.
    ///
    /// Per-principal CPU attribution surface: the capsule engine meters the
    /// exact fuel each interceptor invocation consumes and accumulates it per
    /// principal against this rate (telemetry today, per-invocation budgeting
    /// later). The run-loop CPU **bound** is enforced separately by the capsule
    /// engine's epoch interrupt (a no-recv spinner traps after a few windows; a
    /// recv loop never does), not by this value. A principal holding
    /// [`CAP_RESOURCES_UNBOUNDED`](crate::CAP_RESOURCES_UNBOUNDED) (e.g. any
    /// `admin`) is exempt from the run-loop bound regardless of this value.
    #[serde(default = "default_max_cpu_fuel_per_sec")]
    pub max_cpu_fuel_per_sec: u64,

    /// Maximum concurrent in-flight interceptor calls for one principal.
    ///
    /// Each in-flight call reserves a divided share of
    /// [`Quotas::max_cpu_fuel_per_sec`]; the reservation sum never exceeds the
    /// per-second budget. Must be `1..=`[`IN_FLIGHT_CALLS_UPPER_BOUND`]. The
    /// default of 4 admits the measured prompt-pipeline nesting (2) plus one
    /// tool-loop level.
    #[serde(default = "default_max_in_flight_calls")]
    pub max_in_flight_calls: u32,
}

// ── serde default helpers ────────────────────────────────────────────────

fn legacy_profile_version() -> u32 {
    1
}

fn default_true() -> bool {
    true
}

fn default_max_memory_bytes() -> u64 {
    DEFAULT_MAX_MEMORY_BYTES
}

fn default_max_timeout_secs() -> u64 {
    DEFAULT_MAX_TIMEOUT_SECS
}

fn default_max_ipc_throughput_bytes() -> u64 {
    DEFAULT_MAX_IPC_THROUGHPUT_BYTES
}

fn default_max_background_processes() -> u32 {
    DEFAULT_MAX_BACKGROUND_PROCESSES
}

fn default_max_storage_bytes() -> u64 {
    DEFAULT_MAX_STORAGE_BYTES
}

fn default_max_cpu_fuel_per_sec() -> u64 {
    DEFAULT_MAX_CPU_FUEL_PER_SEC
}

fn default_max_in_flight_calls() -> u32 {
    DEFAULT_MAX_IN_FLIGHT_CALLS
}

// ── Default impls ────────────────────────────────────────────────────────

impl Default for PrincipalProfile {
    fn default() -> Self {
        Self {
            profile_version: CURRENT_PROFILE_VERSION,
            enabled: true,
            groups: Vec::new(),
            grants: Vec::new(),
            revokes: Vec::new(),
            capsules: Vec::new(),
            auth: AuthConfig::default(),
            network: NetworkConfig::default(),
            approvals: ApprovalsConfig::default(),
            process: ProcessConfig::default(),
            quotas: Quotas::default(),
        }
    }
}

impl PrincipalProfile {
    /// Append a device and declare the profile format required to retain its
    /// registration identity on disk.
    pub fn add_device(&mut self, device: DeviceKey) {
        if device.registration_id.is_some() {
            self.profile_version = self
                .profile_version
                .max(DEVICE_REGISTRATION_PROFILE_VERSION);
        }
        self.auth.public_keys.push(device);
    }

    /// Registered signing keys usable under this profile's current policy.
    #[must_use]
    pub fn active_keypair_keys(&self) -> Option<&[DeviceKey]> {
        (self.enabled && self.auth.methods.contains(&AuthMethod::Keypair))
            .then_some(self.auth.public_keys.as_slice())
    }

    /// Resolve a transport's device stamp under the current keypair policy.
    ///
    /// The match is the stable pubkey fingerprint, not the registration id.
    /// A removed key is absent, and pairing that same key again is a new
    /// registration under the same fingerprint. Two entries confer no
    /// authority.
    #[must_use]
    pub fn active_device<S: AsRef<str>>(&self, id: &DeviceKeyId<S>) -> Option<&DeviceKey> {
        let mut matches = self
            .active_keypair_keys()?
            .iter()
            .filter(|key| key.key_id == id.as_str());
        let device = matches.next()?;
        if matches.next().is_some() {
            return None;
        }
        Some(device)
    }

    /// The single active key whose persisted registration matches `generation`.
    ///
    /// Equal `Some` values match. `None` with `None` is a legacy registration
    /// that was persisted before generations existed. A live registration
    /// presented without its generation, or a generation with no persisted
    /// registration, is denied. Re-pairing the same fingerprint mints a new
    /// registration, so an old generation cannot keep using the key.
    #[must_use]
    pub fn active_registration<S: AsRef<str>>(
        &self,
        id: &DeviceKeyId<S>,
        generation: Option<uuid::Uuid>,
    ) -> Option<&DeviceKey> {
        let device = self.active_device(id)?;
        let stored = device.registration_id.map(uuid::Uuid::from);
        match (stored, generation) {
            (Some(stored), Some(presented)) if stored == presented => Some(device),
            (None, None) => Some(device),
            _ => None,
        }
    }

    /// Borrow the process-global default profile.
    ///
    /// Layer 3's `effective_profile()` accessor returns `&PrincipalProfile`,
    /// so it needs a stable reference to hand back when no per-invocation
    /// profile has been set. Allocating a fresh [`Self::default`] per call
    /// would cost an allocation on every hot-path accessor read; a static
    /// reference is cheaper and safe because the default is immutable.
    #[must_use]
    pub fn default_ref() -> &'static Self {
        static DEFAULT: OnceLock<PrincipalProfile> = OnceLock::new();
        DEFAULT.get_or_init(Self::default)
    }
}

impl Default for Quotas {
    fn default() -> Self {
        Self {
            max_memory_bytes: DEFAULT_MAX_MEMORY_BYTES,
            max_timeout_secs: DEFAULT_MAX_TIMEOUT_SECS,
            max_ipc_throughput_bytes: DEFAULT_MAX_IPC_THROUGHPUT_BYTES,
            max_background_processes: DEFAULT_MAX_BACKGROUND_PROCESSES,
            max_storage_bytes: DEFAULT_MAX_STORAGE_BYTES,
            max_cpu_fuel_per_sec: DEFAULT_MAX_CPU_FUEL_PER_SEC,
            max_in_flight_calls: DEFAULT_MAX_IN_FLIGHT_CALLS,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_is_permissive_but_fail_closed_egress() {
        let p = PrincipalProfile::default();
        assert_eq!(p.profile_version, CURRENT_PROFILE_VERSION);
        assert!(p.enabled);
        assert_eq!(p.groups.len(), 0);
        assert_eq!(p.grants.len(), 0);
        assert_eq!(p.revokes.len(), 0);
        assert!(p.capsules.is_empty(), "capsule grants must default empty");
        assert_eq!(p.auth.methods.len(), 0);
        assert_eq!(p.auth.public_keys.len(), 0);
        assert!(p.network.egress.is_empty(), "egress must fail-closed");
        assert!(
            p.approvals.command_always.is_empty(),
            "command-always grants must default empty"
        );
        assert!(p.process.allow.is_empty(), "process spawn must fail-closed");
        assert_eq!(p.quotas.max_memory_bytes, DEFAULT_MAX_MEMORY_BYTES);
        assert_eq!(p.quotas.max_timeout_secs, DEFAULT_MAX_TIMEOUT_SECS);
        assert_eq!(
            p.quotas.max_ipc_throughput_bytes,
            DEFAULT_MAX_IPC_THROUGHPUT_BYTES
        );
        assert_eq!(
            p.quotas.max_background_processes,
            DEFAULT_MAX_BACKGROUND_PROCESSES
        );
        assert_eq!(p.quotas.max_storage_bytes, DEFAULT_MAX_STORAGE_BYTES);
        assert_eq!(p.quotas.max_cpu_fuel_per_sec, DEFAULT_MAX_CPU_FUEL_PER_SEC);
        assert_eq!(p.quotas.max_in_flight_calls, DEFAULT_MAX_IN_FLIGHT_CALLS);
        p.validate().expect("defaults validate");
    }

    #[test]
    fn active_registration_matches_only_the_captured_generation() {
        let mut profile = PrincipalProfile::default();
        profile.auth.methods.push(AuthMethod::Keypair);
        let legacy = DeviceKey {
            registration_id: None,
            ..DeviceKey::new("aa".repeat(32), DeviceScope::Full, None, 0)
        };
        let current = DeviceKey::new("bb".repeat(32), DeviceScope::Full, None, 0);
        let stored = current
            .registration_id
            .expect("new keys carry a registration");
        let legacy_id = DeviceKeyId::new(legacy.key_id.clone()).unwrap();
        let current_id = DeviceKeyId::new(current.key_id.clone()).unwrap();
        profile.add_device(legacy);
        profile.add_device(current);

        assert!(profile.active_registration(&legacy_id, None).is_some());
        assert!(
            profile
                .active_registration(&legacy_id, Some(stored.into()))
                .is_none()
        );
        assert!(
            profile
                .active_registration(&current_id, Some(stored.into()))
                .is_some()
        );
        assert!(profile.active_registration(&current_id, None).is_none());
        assert!(
            profile
                .active_registration(&current_id, Some(uuid::Uuid::nil()))
                .is_none()
        );
    }

    #[test]
    fn default_ref_matches_default_and_is_stable() {
        let a = PrincipalProfile::default_ref();
        let b = PrincipalProfile::default_ref();
        // Same `OnceLock` value across calls — stable pointer.
        assert!(std::ptr::eq(a, b));
        // And it observably equals a freshly-constructed `Default`.
        assert_eq!(*a, PrincipalProfile::default());
    }

    #[test]
    fn roundtrip_default() {
        let p = PrincipalProfile::default();
        let s = toml::to_string_pretty(&p).unwrap();
        let back: PrincipalProfile = toml::from_str(&s).unwrap();
        assert_eq!(p, back);
    }

    #[test]
    fn live_aos_codex_profile_with_max_compute_workers_loads() {
        let toml_src = concat!(
            "profile_version = 1\n",
            "enabled = true\n",
            "groups = [\"codex\"]\n",
            "grants = []\n",
            "revokes = []\n",
            "capsules = [\"aos-mcp\"]\n",
            "\n[auth]\nmethods = [\"keypair\"]\n",
            "\n[network]\negress = []\n",
            "\n[process]\nallow = []\n",
            "\n[quotas]\n",
            "max_memory_bytes = 4294967296\n",
            "max_timeout_secs = 86400\n",
            "max_ipc_throughput_bytes = 10485760\n",
            "max_background_processes = 64\n",
            "max_compute_workers = 0\n",
            "max_storage_bytes = 17179869184\n",
            "max_cpu_fuel_per_sec = 2000000000\n",
        );
        let profile: PrincipalProfile = toml::from_str(toml_src).unwrap();
        assert_eq!(profile.quotas.max_background_processes, 64);
        let emitted = toml::to_string(&profile).unwrap();
        assert!(
            !emitted.contains("max_compute_workers"),
            "unknown keys must not be rewritten: {emitted}"
        );
    }

    #[test]
    fn roundtrip_populated() {
        let p = PrincipalProfile {
            profile_version: CURRENT_PROFILE_VERSION,
            enabled: false,
            groups: vec!["admins".into(), "ops_team".into()],
            grants: vec!["capsule:install".into()],
            revokes: vec!["system:shutdown".into()],
            capsules: vec!["identity".into(), "registry".into()],
            auth: AuthConfig {
                methods: vec![AuthMethod::Keypair, AuthMethod::Passkey],
                public_keys: vec![DeviceKey::new("a".repeat(64), DeviceScope::Full, None, 0)],
            },
            network: NetworkConfig {
                egress: vec!["api.example.com:443".into()],
                capsule_egress: std::collections::HashMap::new(),
            },
            approvals: ApprovalsConfig::default(),
            process: ProcessConfig {
                allow: vec!["/usr/bin/env".into()],
            },
            quotas: Quotas {
                max_memory_bytes: 128 * 1024 * 1024,
                max_timeout_secs: 600,
                max_ipc_throughput_bytes: 5 * 1024 * 1024,
                max_background_processes: 16,
                max_storage_bytes: 2 * 1024 * 1024 * 1024,
                max_cpu_fuel_per_sec: 4_000_000_000,
                max_in_flight_calls: 6,
            },
        };
        let s = toml::to_string_pretty(&p).unwrap();
        let back: PrincipalProfile = toml::from_str(&s).unwrap();
        assert_eq!(p, back);
    }

    // ── AuthConfig device-key list (migration + lookups) ──────────────────

    #[test]
    fn auth_config_legacy_bare_list_loads_as_full_devices() {
        // The historical `public_keys = ["ed25519:<hex>"]` TOML form round-
        // trips into Full-scope DeviceKeys.
        let hex = "a".repeat(64);
        let toml_src = format!("methods = [\"keypair\"]\npublic_keys = [\"ed25519:{hex}\"]\n");
        let auth: AuthConfig = toml::from_str(&toml_src).unwrap();
        assert_eq!(auth.public_keys.len(), 1);
        assert_eq!(auth.public_keys[0].pubkey, hex);
        assert_eq!(auth.public_keys[0].scope, DeviceScope::Full);
    }

    #[test]
    fn auth_config_mixed_bare_and_struct_list() {
        // One legacy bare string + one full struct entry deserialize together.
        let bare = "a".repeat(64);
        let full = "b".repeat(64);
        let json = format!(
            r#"{{"methods":["keypair"],"public_keys":["ed25519:{bare}",{{"pubkey":"{full}","scope":{{"type":"scoped","allow":["self:agent:prompt"],"deny":[]}},"label":"tablet","created_at":99}}]}}"#
        );
        let auth: AuthConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(auth.public_keys.len(), 2);
        assert_eq!(auth.public_keys[0].scope, DeviceScope::Full);
        assert_eq!(auth.public_keys[0].pubkey, bare);
        assert!(matches!(
            auth.public_keys[1].scope,
            DeviceScope::Scoped { .. }
        ));
        assert_eq!(auth.public_keys[1].label.as_deref(), Some("tablet"));

        // Lookups resolve by key_id and pubkey.
        let id0 = auth.public_keys[0].key_id.clone();
        assert!(auth.device_by_key_id(&id0).is_some());
        assert!(auth.device_by_pubkey(&full).is_some());
        assert!(auth.device_by_pubkey(&"c".repeat(64)).is_none());
    }

    #[test]
    fn auth_config_reemits_struct_form() {
        // Serialization always writes the struct form, never the bare string.
        let hex = "a".repeat(64);
        let toml_src = format!("public_keys = [\"ed25519:{hex}\"]\n");
        let auth: AuthConfig = toml::from_str(&toml_src).unwrap();
        let out = toml::to_string(&auth).unwrap();
        assert!(
            out.contains("pubkey"),
            "serialized form must be a struct: {out}"
        );
        assert!(
            out.contains("key_id"),
            "serialized form carries key_id: {out}"
        );
        // And it round-trips back to the same value.
        let back: AuthConfig = toml::from_str(&out).unwrap();
        assert_eq!(auth, back);
    }
}
