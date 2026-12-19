//! `astrid:identity@1.0.0` host implementation.

use crate::engine::wasm::PrincipalInvocationGuard;
use crate::engine::wasm::bindings::astrid::identity::host::{
    self as identity, ErrorCode, IdentityCreateUserRequest, IdentityCreateUserResponse,
    IdentityLinkRequest, IdentityResolveRequest, IdentityResolveResponse, IdentityUnlinkRequest,
    PlatformLink,
};
use crate::engine::wasm::host::util;
use crate::engine::wasm::host_state::HostState;
use crate::security::{IdentityDispatch, IdentityEffect, resolve_response};
use astrid_core::profile::device_sessions::DeviceSession;

fn map_store_err(err: impl std::fmt::Display) -> ErrorCode {
    let s = err.to_string();
    if s.contains("not found") {
        ErrorCode::UserNotFound
    } else if s.contains("already linked") || s.contains("already exists") {
        ErrorCode::AlreadyLinked
    } else if s.contains("denied") || s.contains("capability") {
        ErrorCode::CapabilityDenied
    } else {
        ErrorCode::StoreUnavailable
    }
}

fn identity_uuid_string(text: [u8; 36]) -> Result<String, ErrorCode> {
    std::str::from_utf8(&text)
        .map(str::to_owned)
        .map_err(|_| ErrorCode::StoreUnavailable)
}

enum IdentityOutput {
    Resolved(IdentityResolveResponse),
    Unit,
    Created(IdentityCreateUserResponse),
    Links(Vec<PlatformLink>),
}

impl HostState {
    /// Hold invocation and device admission from validation through storage completion.
    /// Grant selection and backend operands come from the same owned request.
    fn run_identity_effect(
        &self,
        effect: impl FnOnce() -> Result<IdentityEffect, ErrorCode>,
    ) -> Result<IdentityOutput, ErrorCode> {
        let invocation = self
            .begin_host_operation()
            .map_err(|()| ErrorCode::CapabilityDenied)?;
        let device = self
            .begin_device_operation()
            .map_err(|()| ErrorCode::CapabilityDenied)?;
        let effect = effect()?;
        let identity_store = self
            .identity_store
            .clone()
            .ok_or(ErrorCode::StoreUnavailable)?;
        let security = self.security.clone().ok_or(ErrorCode::CapabilityDenied)?;
        let capsule_id = self.capsule_id.to_string();

        let dispatch = IdentityDispatch::new(identity_store, effect, (invocation, device));
        util::bounded_block_on(&self.runtime_handle, &self.blocking_semaphore, async move {
            let permission = security
                .check_identity(&capsule_id, dispatch.operation())
                .await
                .map_err(|e| ErrorCode::Unknown(format!("security: {e}")));
            dispatch
                .after_check(permission, dispatch_identity_store)?
                .await
        })
    }
}

async fn dispatch_identity_store(
    identity_store: std::sync::Arc<dyn astrid_storage::IdentityStore>,
    effect: IdentityEffect,
    guards: (Option<PrincipalInvocationGuard>, Option<DeviceSession>),
) -> Result<IdentityOutput, ErrorCode> {
    let _admission = guards;
    match effect {
        IdentityEffect::Resolve {
            platform,
            platform_user_id,
        } => {
            let user = identity_store
                .resolve(&platform, &platform_user_id)
                .await
                .map_err(map_store_err)?;
            let (user_id, display_name) = resolve_response(
                user.map(|user| (user.id.into_bytes(), user.display_name)),
                ErrorCode::LinkNotFound,
                |id| astrid_core::uuid_text::encode(&id),
                |text, name| (text, name),
            )?;
            Ok(IdentityOutput::Resolved(IdentityResolveResponse {
                user_id: identity_uuid_string(user_id)?,
                display_name,
            }))
        },
        IdentityEffect::Link {
            platform,
            platform_user_id,
            user_id,
            method,
        } => {
            identity_store
                .link(
                    &platform,
                    &platform_user_id,
                    uuid::Uuid::from_bytes(user_id),
                    &method,
                )
                .await
                .map_err(map_store_err)?;
            Ok(IdentityOutput::Unit)
        },
        IdentityEffect::Unlink {
            platform,
            platform_user_id,
        } => {
            let removed = identity_store
                .unlink(&platform, &platform_user_id)
                .await
                .map_err(map_store_err)?;
            if removed {
                Ok(IdentityOutput::Unit)
            } else {
                Err(ErrorCode::LinkNotFound)
            }
        },
        IdentityEffect::CreateUser { display_name } => {
            let user = identity_store
                .create_user(display_name.as_deref())
                .await
                .map_err(map_store_err)?;
            Ok(IdentityOutput::Created(IdentityCreateUserResponse {
                user_id: identity_uuid_string(astrid_core::uuid_text::encode(user.id.as_bytes()))?,
            }))
        },
        IdentityEffect::ListLinks { user_id } => {
            let links = identity_store
                .list_links(uuid::Uuid::from_bytes(user_id))
                .await
                .map_err(map_store_err)?;
            Ok(IdentityOutput::Links(
                links
                    .into_iter()
                    .map(|link| PlatformLink {
                        platform: link.platform,
                        platform_user_id: link.platform_user_id,
                        linked_at: link.linked_at.to_rfc3339(),
                        method: link.method,
                    })
                    .collect(),
            ))
        },
    }
}

impl identity::Host for HostState {
    fn identity_resolve(
        &mut self,
        request: IdentityResolveRequest,
    ) -> Result<IdentityResolveResponse, ErrorCode> {
        match self.run_identity_effect(|| {
            Ok(IdentityEffect::Resolve {
                platform: request.platform,
                platform_user_id: request.platform_user_id,
            })
        })? {
            IdentityOutput::Resolved(response) => Ok(response),
            _ => Err(ErrorCode::StoreUnavailable),
        }
    }

    fn identity_link(&mut self, request: IdentityLinkRequest) -> Result<(), ErrorCode> {
        match self.run_identity_effect(|| {
            let user_id = uuid::Uuid::parse_str(&request.astrid_user_id)
                .map_err(|_| ErrorCode::InvalidInput)?;
            Ok(IdentityEffect::Link {
                platform: request.platform,
                platform_user_id: request.platform_user_id,
                user_id: user_id.into_bytes(),
                method: request.method,
            })
        })? {
            IdentityOutput::Unit => Ok(()),
            _ => Err(ErrorCode::StoreUnavailable),
        }
    }

    fn identity_unlink(&mut self, request: IdentityUnlinkRequest) -> Result<(), ErrorCode> {
        match self.run_identity_effect(|| {
            Ok(IdentityEffect::Unlink {
                platform: request.platform,
                platform_user_id: request.platform_user_id,
            })
        })? {
            IdentityOutput::Unit => Ok(()),
            _ => Err(ErrorCode::StoreUnavailable),
        }
    }

    fn identity_create_user(
        &mut self,
        request: IdentityCreateUserRequest,
    ) -> Result<IdentityCreateUserResponse, ErrorCode> {
        match self.run_identity_effect(|| {
            Ok(IdentityEffect::CreateUser {
                display_name: request.display_name,
            })
        })? {
            IdentityOutput::Created(response) => Ok(response),
            _ => Err(ErrorCode::StoreUnavailable),
        }
    }

    fn identity_list_links(
        &mut self,
        astrid_user_id: String,
    ) -> Result<Vec<PlatformLink>, ErrorCode> {
        match self.run_identity_effect(|| {
            let user_id =
                uuid::Uuid::parse_str(&astrid_user_id).map_err(|_| ErrorCode::InvalidInput)?;
            Ok(IdentityEffect::ListLinks {
                user_id: user_id.into_bytes(),
            })
        })? {
            IdentityOutput::Links(links) => Ok(links),
            _ => Err(ErrorCode::StoreUnavailable),
        }
    }
}

#[cfg(test)]
mod tests;
