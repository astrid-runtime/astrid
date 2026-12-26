//! Astrid Core - Foundation types for the Astrid secure agent runtime.
//!
//! This crate provides:
//! - Identity management across platforms
//! - Uplink types for capsule integration
//! - Approval and elicitation primitives
//! - Common types used throughout the runtime
//! - Retry configuration with exponential backoff

#![deny(unsafe_code)]
#![deny(missing_docs)]
#![deny(clippy::all)]
#![deny(unreachable_pub)]
#![deny(clippy::unwrap_used)]
#![cfg_attr(test, allow(clippy::unwrap_used))]

pub mod prelude;

pub mod capability_grammar;
pub mod capability_registry;
pub mod dirs;
pub mod elicitation;
pub mod env_policy;
pub mod groups;
pub mod identity;
pub mod kernel_api;
// Cross-crate runtime plumbing. Public only because workspace crates are
// separate Rust packages; this is not a supported external API.
#[doc(hidden)]
pub mod local_transport;
#[cfg(target_os = "linux")]
#[doc(hidden)]
pub mod native_executable;
pub mod net;
// Cross-crate filesystem plumbing. Public only because workspace crates are
// separate Rust packages; this is not a supported external API.
#[cfg(target_os = "macos")]
mod fskit_name;
#[cfg(target_os = "macos")]
pub mod fskit_socket;
#[doc(hidden)]
pub mod platform_fs;
pub mod principal;
pub mod profile;
pub mod retry;
mod runtime_scratch;
pub use runtime_scratch::{
    clear_resolved_runtime_principal_directories, clear_resolved_runtime_principal_scratch,
};
pub mod session_token;
pub mod storage_filesystem;
pub mod storage_provider;
pub mod storage_workspace;
pub mod types;
pub mod uplink;
pub(crate) mod utils;
pub mod uuid_text;

pub use capability_grammar::{
    CAP_NET_BIND, CAP_RESOURCES_UNBOUNDED, CAP_UPLINK, CapabilityGrammarError, EXEMPT_CAPABILITIES,
    MAX_CAPABILITY_LEN, capability_matches, validate_capability,
};
pub use elicitation::{
    ElicitationAction, ElicitationRequest, ElicitationResponse, ElicitationSchema, SelectOption,
    UrlElicitationRequest, UrlElicitationResponse, UrlElicitationType,
};
pub use groups::{
    BUILTIN_ADMIN, BUILTIN_AGENT, BUILTIN_RESTRICTED, Group, GroupConfig, GroupConfigError,
    GroupConfigResult, ValidatedGroup, ValidatedGroupConfig,
};
pub use principal::{PrincipalId, PrincipalIdError};
pub use profile::{
    ApprovalsConfig, AuthConfig, AuthMethod, BACKGROUND_PROCESSES_UPPER_BOUND,
    CURRENT_PROFILE_VERSION, CapabilityPattern, CapsuleGrant, CommandAlwaysGrant,
    DEFAULT_MAX_BACKGROUND_PROCESSES, DEFAULT_MAX_IN_FLIGHT_CALLS,
    DEFAULT_MAX_IPC_THROUGHPUT_BYTES, DEFAULT_MAX_MEMORY_BYTES, DEFAULT_MAX_STORAGE_BYTES,
    DEFAULT_MAX_TIMEOUT_SECS, DEVICE_KEY_ID_HEX_LEN, DeviceKey, DeviceKeyId, DevicePubkey,
    DeviceScope, GroupName, IN_FLIGHT_CALLS_UPPER_BOUND, MAX_GROUP_NAME_LEN, NetworkConfig,
    PrincipalProfile, ProcessConfig, ProfileError, ProfileFieldError, ProfileResult, Quotas,
    TIMEOUT_SECS_UPPER_BOUND, ValidatedProfileFields, device_key_id_fingerprint,
};
pub use retry::RetryConfig;
pub use storage_workspace::{WorkspaceUid, WorkspaceUidParseError};
pub use types::{
    AgentId, ApprovalDecision, ApprovalOption, ApprovalRequest, Permission, SessionId, Timestamp,
    TokenId,
};
pub use utils::truncate_to_boundary;

// Identity types
pub use identity::{
    AstridUserId, FleetGenesis, FleetIdentity, FleetMembership, FleetRole, FleetUid, FrontendLink,
    OwnershipIdentityError, PrincipalGenesis, PrincipalIdentity, PrincipalIdentityError,
    PrincipalOwnership, PrincipalUid, UserGenesis, UserIdentity, UserUid, normalize_platform,
};

// Uplink types
pub use uplink::{
    InboundMessage, MAX_UPLINKS_PER_CAPSULE, UplinkCapabilities, UplinkDescriptor, UplinkError,
    UplinkId, UplinkProfile, UplinkResult, UplinkSource,
};

/// Default budget for live restart drainage and for the view-lock and reply
/// waits of manual unload and removal.
///
/// Operator config records this same budget in whole seconds
/// (`timeouts.restart_quiesce_secs`). One minute lets a view holder finish a
/// management call without leaving a retired runtime pinned open-endedly.
///
/// Cross-crate plumbing for the config default and the runtime limit. Not a
/// guest or operator ABI.
#[doc(hidden)]
pub const DEFAULT_RESTART_QUIESCE_TIMEOUT: std::time::Duration = std::time::Duration::from_mins(1);
