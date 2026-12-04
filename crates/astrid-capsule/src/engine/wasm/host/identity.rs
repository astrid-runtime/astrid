//! `astrid:identity@1.0.0` host implementation.

use crate::engine::wasm::bindings::astrid::identity::host::{
    self as identity, ErrorCode, IdentityCreateUserRequest, IdentityCreateUserResponse,
    IdentityLinkRequest, IdentityResolveRequest, IdentityResolveResponse, IdentityUnlinkRequest,
    PlatformLink,
};
use crate::engine::wasm::host::util;
use crate::engine::wasm::host_state::HostState;
use crate::security::IdentityEffect;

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

enum IdentityOutput {
    Resolved(IdentityResolveResponse),
    Unit,
    Created(IdentityCreateUserResponse),
    Links(Vec<PlatformLink>),
}

impl HostState {
    /// The caller holds invocation and device guards across this call. Grant
    /// selection and backend operands come from the same owned request.
    fn run_identity_effect(&self, effect: IdentityEffect) -> Result<IdentityOutput, ErrorCode> {
        let identity_store = self
            .identity_store
            .clone()
            .ok_or(ErrorCode::StoreUnavailable)?;
        let security = self.security.clone().ok_or(ErrorCode::CapabilityDenied)?;
        let capsule_id = self.capsule_id.to_string();

        util::bounded_block_on(&self.runtime_handle, &self.blocking_semaphore, async move {
            security
                .check_identity(&capsule_id, effect.operation())
                .await
                .map_err(|e| ErrorCode::Unknown(format!("security: {e}")))?;

            match effect {
                IdentityEffect::Resolve {
                    platform,
                    platform_user_id,
                } => {
                    let user = identity_store
                        .resolve(&platform, &platform_user_id)
                        .await
                        .map_err(map_store_err)?
                        .ok_or(ErrorCode::LinkNotFound)?;
                    Ok(IdentityOutput::Resolved(IdentityResolveResponse {
                        user_id: user.id.to_string(),
                        display_name: user.display_name,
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
                        user_id: user.id.to_string(),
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
        })
    }
}

impl identity::Host for HostState {
    fn identity_resolve(
        &mut self,
        request: IdentityResolveRequest,
    ) -> Result<IdentityResolveResponse, ErrorCode> {
        let _admission = self
            .begin_host_operation()
            .map_err(|()| ErrorCode::CapabilityDenied)?;
        let _device = self
            .begin_device_operation()
            .map_err(|()| ErrorCode::CapabilityDenied)?;
        match self.run_identity_effect(IdentityEffect::Resolve {
            platform: request.platform,
            platform_user_id: request.platform_user_id,
        })? {
            IdentityOutput::Resolved(response) => Ok(response),
            _ => Err(ErrorCode::StoreUnavailable),
        }
    }

    fn identity_link(&mut self, request: IdentityLinkRequest) -> Result<(), ErrorCode> {
        let _admission = self
            .begin_host_operation()
            .map_err(|()| ErrorCode::CapabilityDenied)?;
        let _device = self
            .begin_device_operation()
            .map_err(|()| ErrorCode::CapabilityDenied)?;
        let user_id =
            uuid::Uuid::parse_str(&request.astrid_user_id).map_err(|_| ErrorCode::InvalidInput)?;
        match self.run_identity_effect(IdentityEffect::Link {
            platform: request.platform,
            platform_user_id: request.platform_user_id,
            user_id: user_id.into_bytes(),
            method: request.method,
        })? {
            IdentityOutput::Unit => Ok(()),
            _ => Err(ErrorCode::StoreUnavailable),
        }
    }

    fn identity_unlink(&mut self, request: IdentityUnlinkRequest) -> Result<(), ErrorCode> {
        let _admission = self
            .begin_host_operation()
            .map_err(|()| ErrorCode::CapabilityDenied)?;
        let _device = self
            .begin_device_operation()
            .map_err(|()| ErrorCode::CapabilityDenied)?;
        match self.run_identity_effect(IdentityEffect::Unlink {
            platform: request.platform,
            platform_user_id: request.platform_user_id,
        })? {
            IdentityOutput::Unit => Ok(()),
            _ => Err(ErrorCode::StoreUnavailable),
        }
    }

    fn identity_create_user(
        &mut self,
        request: IdentityCreateUserRequest,
    ) -> Result<IdentityCreateUserResponse, ErrorCode> {
        let _admission = self
            .begin_host_operation()
            .map_err(|()| ErrorCode::CapabilityDenied)?;
        let _device = self
            .begin_device_operation()
            .map_err(|()| ErrorCode::CapabilityDenied)?;
        match self.run_identity_effect(IdentityEffect::CreateUser {
            display_name: request.display_name,
        })? {
            IdentityOutput::Created(response) => Ok(response),
            _ => Err(ErrorCode::StoreUnavailable),
        }
    }

    fn identity_list_links(
        &mut self,
        astrid_user_id: String,
    ) -> Result<Vec<PlatformLink>, ErrorCode> {
        let _admission = self
            .begin_host_operation()
            .map_err(|()| ErrorCode::CapabilityDenied)?;
        let _device = self
            .begin_device_operation()
            .map_err(|()| ErrorCode::CapabilityDenied)?;
        let user_id =
            uuid::Uuid::parse_str(&astrid_user_id).map_err(|_| ErrorCode::InvalidInput)?;
        match self.run_identity_effect(IdentityEffect::ListLinks {
            user_id: user_id.into_bytes(),
        })? {
            IdentityOutput::Links(links) => Ok(links),
            _ => Err(ErrorCode::StoreUnavailable),
        }
    }
}

#[cfg(test)]
mod tests;
