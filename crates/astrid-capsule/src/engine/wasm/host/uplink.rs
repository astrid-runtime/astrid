//! `astrid:uplink@1.0.0` host implementation.

use crate::engine::wasm::bindings::astrid::uplink::host::{
    self as uplink, ErrorCode, UplinkProfile,
};
use crate::engine::wasm::guest_uplink::{self, MessageFields, RegistrationFields};
use crate::engine::wasm::host::util;
use crate::engine::wasm::host_state::HostState;

/// Map the WIT-level [`UplinkProfile`] to the core domain type.
fn map_profile(profile: UplinkProfile) -> astrid_core::UplinkProfile {
    match profile {
        UplinkProfile::Chat => astrid_core::UplinkProfile::Chat,
        UplinkProfile::Interactive => astrid_core::UplinkProfile::Interactive,
        UplinkProfile::Notify => astrid_core::UplinkProfile::Notify,
        UplinkProfile::Bridge => astrid_core::UplinkProfile::Bridge,
    }
}

impl uplink::Host for HostState {
    fn uplink_register(
        &mut self,
        name: String,
        platform: String,
        profile: UplinkProfile,
    ) -> Result<String, ErrorCode> {
        if !self.has_uplink_capability {
            return Err(ErrorCode::CapabilityDenied);
        }
        let admission = self
            .begin_host_operation()
            .map_err(|()| ErrorCode::CapabilityDenied)?;
        let endpoint = guest_uplink::normalize_endpoint(
            name,
            platform,
            ErrorCode::InvalidInput,
            astrid_core::identity::normalize_platform,
            |name| !name.trim().is_empty(),
        )?;

        let profile = map_profile(profile);
        let capsule_id = self.capsule_id.as_str().to_owned();
        let security = self.security.clone();
        let handle = self.runtime_handle.clone();
        let blocking_semaphore = self.blocking_semaphore.clone();

        let descriptor = guest_uplink::prepare(
            capsule_id.as_str(),
            endpoint,
            profile,
            security.map(|gate| {
                move |capsule: &str, (name, platform): &(String, String)| {
                    util::bounded_block_on(&handle, &blocking_semaphore, async {
                        gate.check_uplink_register(capsule, name, platform).await
                    })
                    .is_ok()
                }
            }),
            ErrorCode::CapabilityDenied,
            |capsule, endpoint, profile| {
                let RegistrationFields {
                    name,
                    platform,
                    source,
                    profile,
                } = guest_uplink::registration_fields(capsule, endpoint, profile, |capsule| {
                    astrid_core::UplinkSource::new_wasm(capsule)
                        .map_err(|e| ErrorCode::Unknown(format!("uplink source: {e}")))
                })?;
                Ok(astrid_core::UplinkDescriptor {
                    id: astrid_core::UplinkId::new(),
                    name,
                    platform,
                    source,
                    capabilities: astrid_core::UplinkCapabilities::receive_only(),
                    profile,
                    registered_at: chrono::Utc::now(),
                    metadata: std::collections::HashMap::new(),
                })
            },
        )?;

        // A policy check can wait. Obtain device admission at publication.
        let device_admission = self
            .begin_device_operation()
            .map_err(|()| ErrorCode::CapabilityDenied);
        guest_uplink::publish(
            descriptor,
            device_admission.map(|device| (admission, device)),
            |descriptor| descriptor.id.to_string(),
            |_held, descriptor| {
                self.register_uplink(descriptor).map_err(|e| {
                    if e.contains("limit") {
                        ErrorCode::Quota
                    } else {
                        ErrorCode::InvalidInput
                    }
                })
            },
        )
    }

    fn uplink_send(
        &mut self,
        uplink_id: String,
        platform_user_id: String,
        content: String,
    ) -> Result<bool, ErrorCode> {
        if !self.has_uplink_capability {
            return Err(ErrorCode::CapabilityDenied);
        }
        let admission = self
            .begin_host_operation()
            .map_err(|()| ErrorCode::CapabilityDenied)?;
        if uplink_id.len() > 64 {
            return Err(ErrorCode::InvalidInput);
        }

        let uplink_uuid: uuid::Uuid = uplink_id.parse().map_err(|_| ErrorCode::InvalidInput)?;
        let device = self
            .begin_device_operation()
            .map_err(|()| ErrorCode::CapabilityDenied)?;
        let inbound_tx = self.inbound_tx.as_ref();
        guest_uplink::send(
            (admission, device),
            &self.registered_uplinks,
            uplink_uuid.as_u128(),
            (platform_user_id, content),
            |descriptor| descriptor.id.as_uuid().as_u128(),
            |held, descriptor, event| {
                guest_uplink::enqueue_message(
                    held,
                    descriptor,
                    event,
                    inbound_tx,
                    ErrorCode::Quota,
                    |descriptor, event| {
                        let MessageFields {
                            uplink_id,
                            platform,
                            platform_user_id,
                            content,
                        } = guest_uplink::message_fields(
                            descriptor,
                            event,
                            |descriptor| descriptor.id,
                            |descriptor| {
                                astrid_core::identity::normalize_platform(&descriptor.platform)
                            },
                        );
                        astrid_core::InboundMessage {
                            uplink_id,
                            platform,
                            platform_user_id,
                            content,
                            context: serde_json::Value::Null,
                            thread_id: None,
                            timestamp: chrono::Utc::now(),
                        }
                    },
                    // The WIT represents an undeliverable message as an intentional drop.
                    |_held, tx, message| tx.try_send(message).is_ok(),
                )
            },
        )
        .ok_or(ErrorCode::UnknownUplink)?
    }
}

#[cfg(test)]
#[path = "uplink_retirement_tests.rs"]
mod retirement_tests;
