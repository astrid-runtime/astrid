//! Project successful pair-revocation audit events into gateway device fences.

use super::{apply_device_revocation, fences, revocation_store};
use astrid_core::{PrincipalId, profile::DeviceKeyId};
use astrid_storage::KvStore;
use std::{collections::HashMap, sync::RwLock};

pub(super) struct ParsedPairRevoke {
    /// `Some` is the one unambiguous device owner. `None` keeps the legacy
    /// global fence.
    pub(super) owner: Option<PrincipalId>,
    pub(super) key_id: String,
    pub(super) ts_epoch: u64,
}

fn validated_audit_principal(value: Option<&serde_json::Value>) -> Option<PrincipalId> {
    let raw = value.and_then(serde_json::Value::as_str)?;
    PrincipalId::new(raw).ok()
}

/// Resolve the device owner from trusted audit fields only.
///
/// `target_principal` wins when it is a [`PrincipalId`]. Otherwise the
/// principal embedded in the kernel's sanitized `PairDeviceRevoke` params
/// (`params.params.principal`) is the request target. The envelope's
/// `principal` field is the admin caller and is ignored. Two validated owners
/// that differ are ambiguous, so neither is chosen.
fn resolve_device_owner(envelope: &serde_json::Value) -> Option<PrincipalId> {
    let target = validated_audit_principal(envelope.get("target_principal"));
    let embedded = validated_audit_principal(
        envelope
            .get("params")
            .and_then(|params| params.get("params"))
            .and_then(|params| params.get("principal")),
    );
    match (target, embedded) {
        (Some(target), Some(embedded)) if target != embedded => {
            tracing::warn!(
                target_principal = %target,
                embedded_principal = %embedded,
                "pair-device revoke owner fields disagree — retaining the legacy global device fence"
            );
            None
        },
        (Some(owner), _) | (None, Some(owner)) => Some(owner),
        (None, None) => {
            tracing::warn!(
                "pair-device revoke has no unambiguous device owner — retaining the legacy global device fence"
            );
            None
        },
    }
}

fn audit_wall_clock_epoch() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

/// Parse a successful pair-revoke audit event.
///
/// A missing `key_id`, or one that is empty or contains `/`, is dropped so it
/// cannot enter the control namespace and break hydration. No unambiguous
/// owner still returns an event: the caller writes the legacy global fence.
pub(super) fn parse_pair_revoke_audit(
    event: &astrid_events::AstridEvent,
) -> Option<ParsedPairRevoke> {
    let astrid_events::AstridEvent::Ipc { message, .. } = event else {
        return None;
    };
    let astrid_events::ipc::IpcPayload::RawJson(value) = &message.payload else {
        return None;
    };
    if value.get("method").and_then(serde_json::Value::as_str) != Some("admin.auth.pair.revoke") {
        return None;
    }
    if value.get("outcome").and_then(serde_json::Value::as_str) != Some("success") {
        return None;
    }
    let Some(key_id) = value
        .get("params")
        .and_then(|params| params.get("params"))
        .and_then(|params| params.get("key_id"))
        .and_then(serde_json::Value::as_str)
    else {
        tracing::warn!(
            audit = ?value,
            "pair-device revoke audit event missing key_id — cannot evict bearer"
        );
        return None;
    };
    if key_id.is_empty() || key_id.contains('/') {
        tracing::warn!(
            key_id = %key_id,
            "pair-device revoke audit event has an invalid key_id — refusing to store it"
        );
        return None;
    }
    // `ts_epoch` from the audit envelope is the revocation moment; a bearer
    // minted at-or-before it is dead, and one minted after a re-pair survives.
    let ts_epoch = value
        .get("ts_epoch")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or_else(audit_wall_clock_epoch);
    Some(ParsedPairRevoke {
        owner: resolve_device_owner(value),
        key_id: key_id.to_owned(),
        ts_epoch,
    })
}

async fn apply_audited_owner_fence(
    live: &RwLock<HashMap<String, u64>>,
    storage: Option<&dyn KvStore>,
    owner: &PrincipalId,
    key: &str,
    epoch: u64,
) -> anyhow::Result<u64> {
    let durable = match storage {
        Some(store) => match DeviceKeyId::new(key) {
            Ok(key) => revocation_store::record_retired_device_max(store, owner, &key, epoch).await,
            Err(_) => {
                revocation_store::record_legacy_owned_device_max(store, owner, key, epoch).await
            },
        },
        None => Ok(epoch),
    };
    let address = revocation_store::device_address(owner.as_str(), key);
    let mut live = live.write().expect("device revocation map poisoned");
    let published = fences::publish_one(
        &mut live,
        address,
        durable.as_ref().copied().unwrap_or(u64::MAX),
    );
    durable.map(|_| published).map_err(anyhow::Error::from)
}

pub(super) async fn record_watched_device_revocation(
    live: &RwLock<HashMap<String, u64>>,
    storage: Option<&dyn KvStore>,
    audit: &ParsedPairRevoke,
) -> anyhow::Result<u64> {
    // Without a durable backend retain the standalone fail-closed maximum.
    let epoch = if storage.is_some() {
        audit.ts_epoch
    } else {
        u64::MAX
    };
    match audit.owner.as_ref() {
        Some(owner) => apply_audited_owner_fence(live, storage, owner, &audit.key_id, epoch).await,
        None => apply_device_revocation(live, storage, &audit.key_id, epoch).await,
    }
}
