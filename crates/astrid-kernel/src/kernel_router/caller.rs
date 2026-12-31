use astrid_core::principal::PrincipalId;
use astrid_events::ipc::IpcMessage;

use super::{AuthorizedRequest, PermissionError};

/// Stable outward denial for a management request with no authenticated caller.
pub(super) const MANAGEMENT_CALLER_REQUIRED: &str =
    "management request denied: missing or invalid principal";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CallerResolutionError {
    Missing,
    Invalid,
    InvalidTransportBinding,
}

impl CallerResolutionError {
    pub(super) const fn reason(self) -> &'static str {
        match self {
            Self::Missing => "missing principal",
            Self::Invalid => "invalid principal",
            Self::InvalidTransportBinding => "invalid transport identity binding",
        }
    }
}

/// Resolve the authenticated caller from a management IPC envelope.
///
/// The kernel never supplies the interactive CLI's active-principal default:
/// that deliberate UX choice is made by the local client before it publishes.
/// Once a request reaches this authority boundary, an absent or malformed
/// principal must not acquire the bootstrap `default` principal's authority.
pub(super) fn resolve_caller(message: &IpcMessage) -> Result<PrincipalId, CallerResolutionError> {
    super::caller_uid::parse_stamped_caller(
        message.principal.as_deref(),
        CallerResolutionError::Missing,
        |raw| PrincipalId::new(raw).map_err(|_| CallerResolutionError::Invalid),
    )
}

/// Carry the exact authenticated UID across the queue and recheck it at admission.
pub(super) enum InstallTransport {
    Other,
    SignedNative(Option<astrid_core::profile::device_sessions::DeferredDeviceSession>),
    Gateway(Option<astrid_events::GatewayInstallAuthority>),
}

impl InstallTransport {
    pub(super) fn ingress_denial(&self) -> Option<&'static str> {
        match self {
            Self::Other => None,
            Self::SignedNative(session) => session
                .as_ref()
                .and_then(astrid_core::profile::device_sessions::DeferredDeviceSession::admit)
                .is_none()
                .then_some("original native install session is no longer live"),
            Self::Gateway(bearer) => (!bearer
                .as_ref()
                .is_some_and(astrid_events::GatewayInstallAuthority::is_live))
            .then_some("original HTTP install bearer is no longer live"),
        }
    }
}

pub(super) struct ManagementCaller {
    pub(super) principal: PrincipalId,
    pub(super) expected_uid: Option<astrid_core::identity::PrincipalUid>,
    pub(super) install_transport: InstallTransport,
    pub(super) request_owner: Option<astrid_events::ipc::RequestOwnerId>,
}

#[cfg(test)]
impl From<PrincipalId> for ManagementCaller {
    fn from(principal: PrincipalId) -> Self {
        Self {
            principal,
            expected_uid: None,
            install_transport: InstallTransport::Other,
            request_owner: None,
        }
    }
}

pub(super) fn resolve_management_caller(
    message: &IpcMessage,
) -> Result<ManagementCaller, CallerResolutionError> {
    let principal = resolve_caller(message)?;
    if message.transport_principal_uid.is_some()
        && !matches!(
            message.origin,
            astrid_events::ipc::MessageOrigin::RemoteGateway
                | astrid_events::ipc::MessageOrigin::LocalSocket
        )
    {
        return Err(CallerResolutionError::InvalidTransportBinding);
    }
    Ok(ManagementCaller {
        principal,
        expected_uid: message
            .transport_principal_uid
            .map(astrid_core::identity::PrincipalUid::from_bytes),
        request_owner: message.request_owner,
        install_transport: match message.origin {
            astrid_events::ipc::MessageOrigin::LocalSocket if message.device_key_id.is_some() => {
                InstallTransport::SignedNative(None)
            },
            astrid_events::ipc::MessageOrigin::RemoteGateway => InstallTransport::Gateway(None),
            _ => InstallTransport::Other,
        },
    })
}

/// Resolve one connection-tracking identity without granting bootstrap authority.
///
/// A missing identity is the explicit no-capability `anonymous` principal used by
/// the legacy handshake. A malformed identity is rejected so a forged lifecycle
/// message cannot move any principal's counter.
pub(super) fn resolve_connection_principal(
    message: &IpcMessage,
) -> Result<PrincipalId, CallerResolutionError> {
    match message.principal.as_deref() {
        Some(raw) => PrincipalId::new(raw).map_err(|_| CallerResolutionError::Invalid),
        None => Ok(PrincipalId::anonymous()),
    }
}

#[derive(Debug)]
pub(super) enum ManagementAdmissionError {
    Policy(PermissionError),
    Retiring(PrincipalId),
    Replaced(PrincipalId),
}

impl std::fmt::Display for ManagementAdmissionError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Policy(error) => error.fmt(formatter),
            Self::Replaced(principal) => write!(
                formatter,
                "permission denied for principal {principal}: identity changed"
            ),
            Self::Retiring(principal) => {
                write!(
                    formatter,
                    "permission denied for principal {principal}: agent is retiring"
                )
            },
        }
    }
}

/// Admit through the same retirement fence restored before daemon startup.
/// A successful decision is bound to the caller and checked policy snapshot.
pub(super) async fn admit_management_request(
    kernel: &crate::Kernel,
    caller: &PrincipalId,
    expected_uid: Option<astrid_core::identity::PrincipalUid>,
    device: astrid_events::ipc::DeviceStamp<'_>,
    required_cap: &str,
) -> Result<AuthorizedRequest, ManagementAdmissionError> {
    let observe_identity = |alias: &PrincipalId, uid| {
        kernel
            .principal_directory
            .bound_uid(alias, Some(uid))
            .is_ok()
    };
    if !super::caller_uid::check(caller, expected_uid, observe_identity) {
        return Err(ManagementAdmissionError::Replaced(caller.clone()));
    }
    let mut authorization = super::authorize_with(kernel, caller, required_cap, |profile| {
        super::device_scope::resolve_stamp(profile, caller, device, required_cap)
    })
    .map_err(ManagementAdmissionError::Policy)?;
    let retiring = kernel.capabilities.is_principal_retiring(caller).await;
    super::caller_uid::finish_management(caller, expected_uid, retiring, observe_identity)
        .map_err(|retiring| {
            if retiring {
                ManagementAdmissionError::Retiring(caller.clone())
            } else {
                ManagementAdmissionError::Replaced(caller.clone())
            }
        })?;
    authorization.expected_uid = expected_uid;
    Ok(authorization)
}
