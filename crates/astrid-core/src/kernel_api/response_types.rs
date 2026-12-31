use super::{EnvEntry, PrincipalId, Quotas, StorageMountLeaseV1};
use serde::{Deserialize, Serialize};

/// Per-device summary returned by [`super::AdminRequestKind::PairDeviceList`].
///
/// Carries only non-secret, fingerprint-level identity — the deterministic
/// `key_id`, the operator label, the granted [`DeviceScope`](crate::DeviceScope),
/// and the pairing timestamp. The raw ed25519 public key is **never** surfaced;
/// the `key_id` (derived from the already-public pubkey) is the stable handle
/// for listing and revocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceKeyInfo {
    /// Deterministic per-device fingerprint handle.
    pub key_id: String,
    /// Operator/user-facing label captured at pairing time, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Capability attenuation scope the device authenticates under.
    pub scope: crate::DeviceScope,
    /// Unix epoch seconds when the device was paired (`0` for migrated
    /// legacy keys that predate pairing-time recording).
    pub created_at: i64,
}

/// Admin management API response wrapper carrying the echoed
/// correlation ID and the typed response body.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminKernelResponse {
    /// Echoed `request_id` from the [`super::AdminKernelRequest`] this response
    /// answers. `None` when the client did not provide one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    /// The typed response body — `tag = "status", content = "data"`.
    #[serde(flatten)]
    pub body: AdminResponseBody,
}

/// The subject actually retired by a successful self-revocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfDeviceRetirement {
    /// The retired registration's profile owner.
    pub principal: PrincipalId,
    /// The durable owner identity used for the retirement.
    pub principal_uid: crate::PrincipalUid,
    /// The retired generation. Absence denotes a legacy generationless key.
    pub registration_id: Option<crate::profile::DeviceRegistrationId>,
}

/// Additive retirement evidence on a correlated management reply.
/// Existing clients can continue decoding the embedded admin response alone.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminRetirementReply {
    /// The original typed management response and request ID.
    #[serde(flatten)]
    pub response: AdminKernelResponse,
    /// Present only after confirming retirement of the authenticated device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub self_retirement: Option<SelfDeviceRetirement>,
}

/// Durable provenance for one authenticated principal's distro installation.
///
/// This is control-plane state, not an ordinary home file. The kernel stores
/// it in a UID-keyed control namespace so an alias rename or reuse cannot
/// redirect the record to a different principal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistroProvenance {
    /// Schema version of the resolved distro manifest.
    pub schema_version: u32,
    /// Stable distro identifier.
    pub distro_id: String,
    /// Resolved distro version.
    pub distro_version: String,
    /// ISO-8601 timestamp at which resolution completed.
    pub resolved_at: String,
    /// Exact resolved capsule set.
    #[serde(default)]
    pub capsules: Vec<DistroCapsuleProvenance>,
    /// BLAKE3 digest of the source manifest, when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_hash: Option<String>,
}

/// One exact capsule resolution recorded by [`DistroProvenance`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistroCapsuleProvenance {
    /// Capsule package identifier.
    pub name: String,
    /// Exact installed version.
    pub version: String,
    /// Fully resolved source locator.
    pub source: String,
    /// BLAKE3 digest of the installed WASM bytes.
    pub hash: String,
    /// Concrete tag, branch, or commit selected by resolution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_ref: Option<String>,
}

/// Typed admin response body.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", content = "data")]
pub enum AdminResponseBody {
    /// Generic success payload — used by mutating variants where the
    /// interesting result is "the write landed."
    Success(serde_json::Value),
    /// Response for [`AdminRequestKind::AgentList`].
    AgentList(Vec<AgentSummary>),
    /// Response for [`AdminRequestKind::GroupList`].
    GroupList(Vec<GroupSummary>),
    /// Response for [`AdminRequestKind::QuotaGet`].
    Quotas(Quotas),
    /// Response for [`AdminRequestKind::UsageGet`].
    Usage(ResourceUsage),
    /// Response for [`AdminRequestKind::EnvList`].
    EnvList(Vec<EnvEntry>),
    /// Response for [`AdminRequestKind::DistroLockGet`].
    DistroLock(Box<Option<DistroProvenance>>),
    /// Response for [`AdminRequestKind::InviteIssue`] — the freshly
    /// minted token plus its persisted metadata. The redemption URL is
    /// derived client-side from the deployment's public gateway base
    /// URL; the kernel never knows where the gateway is reachable.
    Invite(InviteIssued),
    /// Response for [`AdminRequestKind::InviteRedeem`] — the new
    /// principal id (so the redeemer can locally pin the binding) and
    /// the assigned group. The redeemer also gets back the issuing
    /// public-key fingerprint so out-of-band verification of the
    /// minted principal becomes possible.
    InviteRedeemed(InviteRedeemed),
    /// Response for [`AdminRequestKind::InviteList`].
    InviteList(Vec<InviteSummary>),
    /// Response for [`AdminRequestKind::PairDeviceIssue`].
    PairToken(PairTokenIssued),
    /// Response for [`AdminRequestKind::PairDeviceRedeem`].
    PairTokenRedeemed(Box<PairTokenRedeemed>),
    /// Response for [`AdminRequestKind::PairDeviceList`] — the principal's
    /// paired devices as fingerprint-level summaries (never the raw pubkey).
    PairDeviceListed(Vec<DeviceKeyInfo>),
    /// Response for [`AdminRequestKind::PairDeviceRevoke`] — the `key_id`
    /// of the device that was removed.
    PairDeviceRevoked {
        /// The `key_id` of the revoked device.
        key_id: String,
        /// The retired registration was the authenticated device for this request.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        retired_calling_device: bool,
    },
    /// A committed pairing activation was cancelled before publishing the device.
    PairDeviceActivationCancelled {
        /// Device fingerprint associated with the cancelled journal entry.
        key_id: String,
    },
    /// O(1) system-wide audit accounting and retention state.
    AuditStats(AuditStats),
    /// Signed archive receipt summary produced by `AuditPrune`.
    AuditPruned(Box<AuditPruneResult>),
    /// Bounded audit ingestion queue health.
    AuditHealth(AuditHealth),
    /// Signed snapshot of every audit chain head.
    AuditHeads(Box<super::AuditHeadsSnapshot>),
    /// One page of a chain's raw signed audit entries.
    AuditExport(Box<super::AuditExportPage>),
    /// Per-chain outcomes of `AuditAnchorMark`.
    AuditAnchorMarked(Box<super::AuditAnchorMarkResult>),
    /// Every chain's anchored watermark and the retention state.
    AuditAnchorStatus(Box<super::AuditAnchorStatusReport>),
    /// Response for [`AdminRequestKind::StorageMountIssue`].
    StorageMountLease(Box<StorageMountLeaseV1>),
    /// The request failed.
    Error(String),
}

/// O(1) system-wide audit accounting and retention state returned by the
/// operator admin API.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditStats {
    /// Number of entries represented by the durable projection.
    pub total_count: u64,
    /// Canonical bytes represented by the durable projection.
    pub total_bytes: u64,
    /// Number of sealed segments in global seal order.
    pub sealed_segments: u64,
    /// Number of active and sealed segments.
    pub segments: u64,
    /// Number of sealed segments currently eligible for pruning.
    pub eligible_segments: u64,
    /// Maximum entries configured for the system projection.
    pub cap_entries: u64,
    /// Maximum bytes configured for the system projection.
    pub cap_bytes: u64,
    /// Whether retention/accounting is degraded.
    pub degraded: bool,
    /// Most recent retention/accounting error, when degraded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    /// Set while the cap is exceeded because every prunable segment holds
    /// history that is not anchored; says why.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention_hold: Option<String>,
}

/// Signed archive receipt summary returned after an audit prune operation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditPruneResult {
    /// Signed receipt generation.
    pub generation: u64,
    /// BLAKE3 digest of the complete signed receipt bytes.
    pub receipt_hash: String,
    /// Session chain that supplied the pruned segment.
    pub session: String,
    /// Principal chain, or `None` for the system chain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal: Option<String>,
    /// Exact sealed segment number covered by the receipt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub segment: Option<u64>,
    /// Global seal ordinal for the covered segment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seal_ordinal: Option<u64>,
    /// Number of entries omitted by this receipt.
    pub omitted_count: u64,
    /// Canonical bytes omitted by this receipt.
    pub omitted_bytes: u64,
    /// Number of suffix entries retained.
    pub retained_count: u64,
    /// Canonical bytes retained by this chain.
    pub retained_bytes: u64,
    /// Logical entries made unreachable by the prune plan.
    pub logical_reclaimed_count: u64,
    /// Logical canonical bytes made unreachable by the prune plan.
    pub logical_reclaimed_bytes: u64,
    /// Physical bytes reclaimed by the storage engine compactor, if known.
    pub physical_reclaimed_bytes: u64,
    /// Whether physical compaction or its complete evidence archive is pending.
    /// Reclaimed bytes can be nonzero while evidence delivery remains pending.
    pub physical_reclaim_pending: bool,
}

/// Bounded audit ingestion queue health returned by the operator admin API.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditHealth {
    /// Events accepted into the bounded queue.
    pub accepted: u64,
    /// Events durably persisted by the writer.
    pub persisted: u64,
    /// Events whose durable append failed.
    pub failed: u64,
    /// Number of queue-full backpressure observations.
    pub queue_full: u64,
    /// Events currently queued for persistence.
    pub queue_depth: u64,
    /// Whether the dedicated writer is alive.
    pub worker_alive: bool,
    /// Whether ingestion is degraded.
    pub degraded: bool,
    /// Most recent writer error, if degraded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// Per-principal resource usage vs configured budget — the payload of
/// [`AdminRequestKind::UsageGet`], rendered by `astrid quota`/`astrid top` and
/// `GET /api/sys/principals/{id}/usage` so per-principal usage is measurable.
///
/// **CPU** is the live cross-capsule aggregate: the kernel's shared fuel ledger
/// sums every interceptor's exact wasmtime-fuel cost per invoking principal
/// across all capsules. **Memory** is reported as a per-principal *peak*
/// (`memory_bytes_peak_total`): the kernel's shared memory ledger records the
/// high-water linear-memory size each invoking principal grows a Store to,
/// max'd across all capsules. A live cross-capsule *current* total
/// (`memory_bytes_current_total`) is not implemented — under pooled, shared
/// Stores it is not cleanly attributable — so it stays `None`; the limit field
/// reports the per-instance ceiling.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceUsage {
    /// Principal this usage report describes.
    pub principal: PrincipalId,
    /// Cumulative interceptor CPU burned across ALL capsules, in wasmtime fuel
    /// units (exact deterministic instruction count, monotonic for the process
    /// lifetime).
    pub cpu_fuel_consumed_total: u64,
    /// Configured CPU rate ceiling ([`Quotas::max_cpu_fuel_per_sec`]), always
    /// `> 0` (validation rejects `0` — there is no "unlimited" sentinel;
    /// unbounded CPU is a capability, surfaced by `exempt`).
    pub cpu_fuel_per_sec_limit: u64,
    /// Whether the principal is exempt from resource budgets — it holds
    /// `system:resources:unbounded`, `net_bind`, or `uplink` (admins via `*`).
    /// When `true` the limit fields are advisory, never enforced.
    pub exempt: bool,
    /// Per-capsule-instance memory ceiling ([`Quotas::max_memory_bytes`]). This
    /// is a per-Store cap, not a cross-capsule total.
    pub memory_bytes_limit_per_instance: u64,
    /// Current cross-capsule resident memory total, or `None` — a live
    /// "current" total is not cleanly attributable under pooled, shared Stores,
    /// so the peak (below) is the reported memory signal instead.
    pub memory_bytes_current_total: Option<u64>,
    /// Peak cross-capsule linear-memory high-water mark this principal has
    /// driven, in bytes, max'd across every capsule it invokes (from the shared
    /// memory ledger). `None` while no peak has been recorded — including
    /// single-tenant deployments before any guest grows memory. The principal
    /// that *grows* a Store owns the peak; one reusing an already-grown Store
    /// without growing is not charged.
    pub memory_bytes_peak_total: Option<u64>,
}

/// Summary of an agent principal returned by
/// [`AdminKernelRequest::AgentList`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentSummary {
    /// The principal identifier.
    pub principal: PrincipalId,
    /// Stable durable UID resolved by the kernel's principal directory.
    /// This is optional for compatibility with pre-UID profile fixtures.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_uid: Option<crate::identity::PrincipalUid>,
    /// User charged for execution, independent of fleet access or delegation.
    /// Absent for old servers or principals requiring explicit attribution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accountable_user: Option<crate::UserUid>,
    /// Whether the principal is currently enabled (master switch).
    pub enabled: bool,
    /// Group memberships as written to `profile.toml`.
    pub groups: Vec<String>,
    /// Direct capability grants beyond group inheritance.
    pub grants: Vec<String>,
    /// Explicit revokes (highest-precedence deny).
    pub revokes: Vec<String>,
}

/// Response payload for [`AdminRequestKind::InviteIssue`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteIssued {
    /// Typed `astrid_inv_` bearer token. The caller delivers this to the
    /// redeemer out-of-band — e.g. printed by the CLI, surfaced by the
    /// gateway as a redeem URL fragment, or pasted into a chat.
    pub token: String,
    /// Group the redeemer will join on success.
    pub group: String,
    /// Number of remaining redemptions before the token is invalidated.
    pub remaining_uses: u32,
    /// Wall-clock Unix-epoch timestamp at which the token expires.
    /// `None` when the issuer requested no expiry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_epoch: Option<u64>,
    /// Operator-supplied label (`metadata` from the issue request).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<String>,
}

/// Response payload for [`AdminRequestKind::InviteRedeem`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteRedeemed {
    /// The freshly minted principal id. The redeemer pins this locally
    /// alongside its keypair so subsequent gateway sessions can verify
    /// the binding.
    pub principal: PrincipalId,
    /// Durable identity captured by the successful invite transaction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal_uid: Option<crate::identity::PrincipalUid>,
    /// Group the new principal is now a member of.
    pub group: String,
    /// Domain-separated `blake3:<hex>` fingerprint of the registered Ed25519 public key.
    /// Lets the redeemer verify that the kernel registered the key it
    /// sent rather than substituting one of its own.
    pub public_key_fingerprint: String,
}

/// Response payload for [`AdminRequestKind::PairDeviceIssue`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairTokenIssued {
    /// Typed `astrid_pair_` bearer token. The issuing device hands this to the new
    /// device out-of-band (QR code, NFC, manual copy).
    pub token: String,
    /// Principal the new device's key will attach to (always the
    /// caller, never request-body derived).
    pub principal: PrincipalId,
    /// Wall-clock Unix-epoch timestamp at which the token expires.
    pub expires_at_epoch: u64,
    /// Operator-supplied label (echoed; not yet bound).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// Response payload for [`AdminRequestKind::PairDeviceRedeem`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairTokenRedeemed {
    /// The principal the new device is now bound to.
    pub principal: PrincipalId,
    /// Durable principal selected by the consumed pair token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal_uid: Option<crate::PrincipalUid>,
    /// Domain-separated `blake3:<hex>` fingerprint of the registered Ed25519 key.
    /// Lets the redeemer verify the kernel registered the key it
    /// sent rather than substituting one of its own.
    pub public_key_fingerprint: String,
    /// Deterministic `key_id` of the registered device key (the stable
    /// per-device handle derived from the pubkey). The gateway mints the new
    /// device's bearer scoped to THIS `key_id` so the device authenticates
    /// with — and is attenuated to — its own registered key.
    pub key_id: String,
    /// Registration committed by this redeem. Earlier profiles and older responders
    /// can omit it. Re-pairing a removed key creates a new registration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registration_id: Option<crate::profile::DeviceRegistrationId>,
}

/// Summary of an outstanding invite returned by
/// [`AdminRequestKind::InviteList`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteSummary {
    /// Domain-separated `blake3:<hex>` fingerprint of the token — the kernel does not
    /// leak the raw token through list responses. Issuers retain the
    /// raw value from the original [`InviteIssued`] response.
    pub token_fingerprint: String,
    /// Group the redeemer will join.
    pub group: String,
    /// Remaining redemptions.
    pub remaining_uses: u32,
    /// Wall-clock Unix-epoch timestamp at which the token expires.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_epoch: Option<u64>,
    /// Wall-clock Unix-epoch timestamp at which the token was issued.
    pub issued_at_epoch: u64,
    /// Operator-supplied label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<String>,
}

/// Summary of a group returned by [`AdminKernelRequest::GroupList`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupSummary {
    /// Group name.
    pub name: String,
    /// Capability patterns conferred by this group.
    pub capabilities: Vec<String>,
    /// Human-readable description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Whether the group opted in to granting the universal `*`.
    pub unsafe_admin: bool,
    /// `true` for built-in groups (`admin`, `agent`, `restricted`).
    /// Clients should treat built-ins as read-only.
    pub builtin: bool,
}
