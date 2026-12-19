//! Restore the runtime fences implied by unfinished durable retirement.

use std::sync::Arc;

use astrid_approval::AllowanceStore;
use astrid_capabilities::CapabilityStore;
use astrid_core::PrincipalId;
use astrid_core::profile::device_sessions::DeviceSessions;
use astrid_storage::{OwnershipSnapshot, PrincipalDirectory, RetirementSink};

mod publication;

struct RecoveringStores {
    capabilities: CapabilityStore,
    allowances: AllowanceStore,
    devices: DeviceSessions,
}

impl RetirementSink<PrincipalId> for RecoveringStores {
    type Error = std::io::Error;

    fn restore(&mut self, alias: PrincipalId) -> Result<(), Self::Error> {
        publication::restore_alias(
            &alias,
            |alias| {
                self.capabilities
                    .restore_principal_retirement(alias.clone())
            },
            |fence| {
                self.allowances
                    .restore_principal_retirement(fence)
                    .map_err(std::io::Error::other)
            },
            |alias| {
                self.devices
                    .restore_principal_retirement(alias.clone())
                    .map_err(std::io::Error::other)
            },
        )
    }
}

/// Install local retirement fences before startup exposes either store.
/// The durable ownership reservation remains the authority to resume or
/// finish reclamation. Recovery only restores its admission consequences.
pub(super) fn restore_retirement_fences(
    ownership: std::io::Result<OwnershipSnapshot>,
    principals: &PrincipalDirectory,
    capabilities: CapabilityStore,
    allowances: AllowanceStore,
    devices: DeviceSessions,
) -> std::io::Result<(Arc<CapabilityStore>, Arc<AllowanceStore>, DeviceSessions)> {
    let stores = RecoveringStores {
        capabilities,
        allowances,
        devices,
    };
    publication::publish(ownership, stores, |graph, mut stores| {
        principals
            .replay_retirements(&graph, &mut stores)
            .map_err(std::io::Error::other)?;
        Ok((stores.capabilities, stores.allowances, stores.devices))
    })
}
