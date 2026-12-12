//! Astrid Events - Event bus and types for the Astrid secure agent runtime.
//!
//! This crate provides:
//! - IPC payload types and LLM message schemas (re-exported from `astrid-types`)
//! - Broadcast-based event bus for async subscribers
//! - Subscriber registry for synchronous handlers

#![deny(unsafe_code)]
#![deny(missing_docs)]
#![deny(clippy::all)]
#![deny(unreachable_pub)]
#![deny(clippy::unwrap_used)]
#![cfg_attr(test, allow(clippy::unwrap_used))]

/// Shared authority match for grant offer delivery and approval response.
pub mod grant_response_authority;
pub mod grant_result;
pub mod prelude;

mod admission;
mod bus;
mod event;
pub mod ipc;
mod ordered_delivery;
mod ordered_dispatch;
pub mod rate_limiter;
mod route;
mod subscriber;

// Re-export shared types for backward compatibility. `kernel_api` lives in
// `astrid-core` (it references `PrincipalId`/`Quotas`); `llm` is in
// `astrid-types` (the WASM-compatible side, zero `astrid-core` dep).
pub use astrid_core::kernel_api;
pub use astrid_types::llm;

pub use admission::{
    DeliveryAdmissionError, EventDeliveryAdmitter, ReservedEventDelivery, ReservedPublication,
};
pub use bus::{
    AuditPublisher, ClientLifecyclePublisher, ClientLifecycleRegistration, EventBus, EventReceiver,
    GuestAuditScope, GuestRouteScope, HostedElicitAuthority, HostedElicitRejection,
    HostedElicitReply, HostedElicitWait, KernelReplyPublisher, NativePromptLease,
    NativePromptLifetime,
};
pub use event::{
    AstridEvent, EventMetadata, GatewayGrantAuthority, GatewayInstallAuthority, GrantReplyAuthority,
};
pub use ipc::IpcMessage;
pub use ipc::IpcPayload;
pub use ipc::IpcRateLimiter;
pub use ordered_delivery::{OrderedDelivery, OrderedDeliveryReceiver};
pub use route::{
    DRR_QUANTUM_MIN_BYTES, MAX_SUBSCRIPTION_BUDGET_BYTES, METRIC_ROUTE_ACTIVE_PRINCIPALS,
    METRIC_ROUTE_BUDGET_BYTES_IN_USE, METRIC_ROUTE_BYTE_EVICTIONS_TOTAL,
    METRIC_ROUTE_QUANTUM_STARVED_TOTAL, PrincipalKey, RouteAdmissionGate, RouteCommitGuard,
    RouteKey, RoutedEventReceiver, TopicMatcher, ipc_size_of, principal_class_label,
    topic_pattern_matches,
};
