/// Admin management API dispatcher (issue #672, Layer 6).
pub mod admin;
mod caller;
mod caller_uid;
mod connection_tracker;
mod device_scope;
/// `KernelRequest::InstallCapsule` handler — delegates to the
/// `astrid-capsule-install` library so the daemon and the CLI reach
/// disk through the same code path.
mod install;
pub(crate) use install::env_edit::route_release_allowed;
pub(crate) use install::env_journal::{
    Journal as InstallEnvironmentJournal, recover as recover_install_environment,
};
mod install_batch;
mod install_batch_archive;
mod install_generation;
#[cfg(test)]
mod install_generation_cas_tests;
mod installed_identity;
mod inventory;
mod principal_scope;
mod projection_names;
mod rate_limit;
mod request_policy;
/// Kernel-response publishing envelope + the long-request keepalive pinger.
mod response;
mod resume_receipt;
mod visibility;

pub(crate) use rate_limit::ManagementRateLimiter;
#[cfg(test)]
pub(crate) use rate_limit::rate_limit_for_request;
pub use request_policy::{
    AuthorityScope, kernel_request_method, required_capability, resolve_scope,
};
use request_policy::{omit_success_admin_audit, request_principal};
pub(crate) use response::{KeepalivePinger, publish_response, workspace_commit_response};

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use KernelRequest::{GetCapsuleInstallResumeReceipt as G, PutCapsuleInstallResumeReceipt as P};
use astrid_audit::{AuditAction, AuditOutcome, AuthorizationProof};
use astrid_capabilities::{CapabilityCheck, PermissionError};
use astrid_core::groups::GroupConfig;
use astrid_core::principal::PrincipalId;
use astrid_core::profile::{DeviceScope, PrincipalProfile};
use astrid_events::ipc::{IpcMessage, IpcPayload, Topic};
use astrid_events::kernel_api::{KernelRequest, KernelResponse};
use tracing::{debug, info, warn};

#[cfg(test)]
use caller::{CallerResolutionError, resolve_connection_principal};
use caller::{
    InstallTransport, MANAGEMENT_CALLER_REQUIRED, ManagementCaller, resolve_management_caller,
};
use caller::{ManagementAdmissionError, admit_management_request};
use connection_tracker::register_connection_tracker;
#[cfg(test)]
use connection_tracker::{ConnectionSignal, connection_signal};
use device_scope::{resolve_device, resolve_device_scope};
use inventory::visible_inventory_manifests;
use resume_receipt::{get as rg, put as rp};
use visibility::CapsuleVisibility;

#[cfg(test)]
mod capability_catalog_tests;
mod capsule_metadata;
#[cfg(test)]
mod connection_tracker_tests;
#[cfg(test)]
mod test_util;

/// Spawns the kernel management API and registers connection tracking.
///
/// Two consumers:
/// 1. `astrid.v1.request.*` - an async listener for management commands.
/// 2. `client.v1.*` - a synchronous observer for the active connection count.
///
/// Uplink capsules (e.g. the CLI proxy) publish `client.v1.connect` /
/// `client.v1.disconnect` carrying the authenticated principal as a socket is
/// accepted / closed; the tracker adjusts `active_connections` accordingly.
/// Because the SDK exposes no typed-payload publish (only JSON), the tracker
/// keys off the **topic** as well as the typed `IpcPayload::Connect` /
/// `Disconnect` that native producers emit — see
/// [`connection_tracker::connection_signal`].
#[must_use]
pub(crate) fn spawn_kernel_router(kernel: Arc<crate::Kernel>) -> astrid_runtime::JoinHandle<()> {
    // Lease accounting is synchronous so bounded broadcast lag cannot hide a
    // live client and trigger premature ephemeral shutdown.
    register_connection_tracker(&kernel);
    // Spawn the Layer 6 admin dispatcher as a sibling task (issue #672).
    drop(admin::spawn_admin_router(Arc::clone(&kernel)));

    // Broadcast-path subscriber. Routed demux
    // (`EventBus::subscribe_topic_routed`) is reserved for guest
    // subscriptions where per-principal isolation matters; kernel-
    // internal consumers see every event by design (no synthetic
    // capsule_uuid).
    let mut receiver = kernel
        .event_bus
        .subscribe_topic_as("astrid.v1.request.*", "kernel_router");

    astrid_runtime::spawn(async move {
        let mut rate_limiter = ManagementRateLimiter::from_kernel(&kernel);
        let mut install_batches = install_batch::InstallBatchRegistry::default();

        while let Some(event) = receiver.recv().await {
            let astrid_events::AstridEvent::Ipc { message, metadata } = &*event else {
                continue;
            };

            // Only process standard IPC messages that contain JSON payloads.
            let IpcPayload::RawJson(val) = &message.payload else {
                continue;
            };

            if projection_names::try_handle(&kernel, message, val).await {
                continue;
            }

            match serde_json::from_value::<KernelRequest>(val.clone()) {
                Ok(req) => {
                    let mut caller = match resolve_management_caller(message) {
                        Ok(caller) => caller,
                        Err(error) => {
                            warn!(
                                security_event = true,
                                topic = %message.topic,
                                reason = error.reason(),
                                "Rejected kernel management request without a valid principal"
                            );
                            publish_response(
                                &kernel,
                                response_topic_for(&message.topic),
                                message.principal.as_deref().unwrap_or("anonymous"),
                                message.device_stamp(),
                                KernelResponse::Error(MANAGEMENT_CALLER_REQUIRED.to_string()),
                            );
                            continue;
                        },
                    };
                    match &mut caller.install_transport {
                        InstallTransport::SignedNative(session) => {
                            *session = metadata.native_install_session(message);
                        },
                        InstallTransport::Gateway(bearer) => {
                            *bearer = metadata.gateway_install_authority(message);
                        },
                        InstallTransport::Other => {},
                    }
                    handle_request(
                        &kernel,
                        &mut rate_limiter,
                        &mut install_batches,
                        message.topic.clone(),
                        caller,
                        message.device_stamp(),
                        req,
                    )
                    .await;
                },
                Err(e) => {
                    // The kernel router shares the broadcast
                    // `astrid.v1.request.*` namespace with capsule traffic — the
                    // sage-mcp broker's `astrid.v1.request.mcp.*`, and any future
                    // capsule-to-capsule request topics. `KernelRequest` is
                    // `#[serde(tag = "method")]`, so a payload WITHOUT a `method`
                    // discriminator was never addressed to the kernel; ignore it
                    // quietly rather than warning. Only a payload that IS shaped
                    // like a kernel request (`method` present) yet fails to parse
                    // is a genuinely malformed management request worth a warning.
                    if val.get("method").is_some() {
                        warn!(error = %e, topic = %message.topic, "Failed to parse KernelRequest from IPC");
                    } else {
                        debug!(topic = %message.topic, "Ignoring non-kernel request on shared astrid.v1.request.* namespace");
                    }
                },
            }
        }
    })
}

/// Map a kernel request topic (`astrid.v1.request.<suffix>`) to its correlated
/// response topic (`astrid.v1.response.<suffix>`), so a reply lands on the
/// channel the client is waiting on. A topic that is not a kernel request topic
/// is returned unchanged.
fn response_topic_for(request_topic: &str) -> Topic {
    request_topic
        .strip_prefix("astrid.v1.request.")
        .map_or_else(|| Topic::from_raw(request_topic), Topic::kernel_response)
}

#[expect(clippy::too_many_lines)]
async fn handle_request(
    kernel: &Arc<crate::Kernel>,
    rate_limiter: &mut ManagementRateLimiter,
    install_batches: &mut install_batch::InstallBatchRegistry,
    topic: Topic,
    caller: ManagementCaller,
    device: astrid_events::ipc::DeviceStamp<'_>,
    req: KernelRequest,
) {
    let ManagementCaller {
        principal: caller,
        expected_uid,
        install_transport,
        ..
    } = caller;
    let device_key_id = device.fingerprint;
    let response_topic = response_topic_for(&topic);
    let Some(_work) = kernel.runtime_work.admit() else {
        publish_response(
            kernel,
            response_topic,
            caller.as_str(),
            device,
            KernelResponse::Error("runtime is shutting down".to_owned()),
        );
        return;
    };

    // Receipt storage resolves the caller's durable UID. Keep the profile
    // decision, namespace access and response publication in the same owner
    // lifetime as principal creation and deletion.
    let _receipt_owner_guard = match &req {
        G { .. } | P { .. } => Some(kernel.admin_write_lock.lock().await),
        _ => None,
    };

    // Capability enforcement preamble (issue #670). Resolve the caller's
    // profile, compute the required capability for this request, and
    // reject with an audited `Denied` entry on failure. No match arm
    // below is reached without `authorize_request` returning Ok.
    let method = kernel_request_method(&req);
    let (scope, explicit) = request_principal(&req, &caller);
    let explicit = explicit.cloned();
    let requested_target = explicit
        .as_ref()
        .filter(|_| scope == AuthorityScope::Global);
    let required_cap = required_capability(&req, scope);
    let captured_install_owners = install_batch::InstallOwners::for_request(
        &kernel.principal_directory,
        &caller,
        expected_uid,
        &req,
    );
    let install_authorization =
        admit_management_request(kernel, &caller, expected_uid, device, required_cap).await;
    // Install secrets are staged in the host-wide Shared namespace, not the
    // target principal's namespace. Install permission must never substitute
    // for the same global env authority required by an explicit Shared write.
    let (required_cap, checked_authorization) = match install_authorization {
        Ok(authorization)
            if matches!(&req, KernelRequest::InstallCapsule { env, .. }
                if env.iter().any(|value| value.kind == astrid_core::kernel_api::EnvValueKind::Secret)) =>
        {
            (
                "env:write",
                authorization
                    .require_shared_env_write()
                    .map_err(ManagementAdmissionError::Policy),
            )
        },
        result => (required_cap, result),
    };
    let authorization = match checked_authorization {
        Ok(authorization) => authorization,
        Err(e) => {
            warn!(
                security_event = true,
                method = method,
                principal = %caller,
                required = required_cap,
                "Permission check denied admin request"
            );
            record_admin_audit(
                kernel,
                AdminAuditEntry {
                    caller: &caller,
                    caller_uid: expected_uid,
                    method,
                    required_cap,
                    device_key_id,
                    target_principal: requested_target.cloned(),
                    params: None,
                    authorization: AuthorizationProof::Denied {
                        reason: e.to_string(),
                    },
                    outcome: AuditOutcome::failure(e.to_string()),
                },
            )
            .await;
            publish_response(
                kernel,
                response_topic,
                caller.as_str(),
                device,
                KernelResponse::Error(e.to_string()),
            );
            return;
        },
    };

    let install_owners = match captured_install_owners {
        Ok(owners) => owners,
        Err(error) => {
            publish_response(
                kernel,
                response_topic,
                caller.as_str(),
                device,
                KernelResponse::Error(error),
            );
            return;
        },
    };
    if matches!(&req, KernelRequest::InstallCapsule { .. })
        && let Some(reason) = install_transport.ingress_denial()
    {
        publish_response(
            kernel,
            response_topic,
            caller.as_str(),
            device,
            KernelResponse::Error(reason.to_owned()),
        );
        return;
    }

    let authorization_proof = AuthorizationProof::System {
        reason: format!("policy allow: {caller} holds {required_cap}"),
    };
    let batch_reservation = match &req {
        KernelRequest::InstallCapsule {
            provenance,
            batch: Some(context),
            ..
        } => {
            match install_batch::InstallOwners::current(
                install_owners.as_ref(),
                &kernel.principal_directory,
            )
            .and_then(|owners| install_batches.reserve(owners, context, provenance.as_ref()))
            {
                Ok(member) => Some(member),
                Err(reason) => {
                    record_admin_audit(
                        kernel,
                        AdminAuditEntry {
                            caller: &caller,
                            caller_uid: authorization.expected_uid,
                            method,
                            required_cap,
                            device_key_id,
                            target_principal: requested_target.cloned(),
                            params: None,
                            authorization: authorization_proof.clone(),
                            outcome: AuditOutcome::failure(reason.clone()),
                        },
                    )
                    .await;
                    publish_response(
                        kernel,
                        response_topic,
                        caller.as_str(),
                        device,
                        KernelResponse::Error(reason),
                    );
                    return;
                },
            }
        },
        _ => None,
    };
    let (rate_method, ordinary_limit) = rate_limiter.limit_for(&req);
    let limit = batch_reservation
        .is_none()
        .then_some(ordinary_limit)
        .flatten();
    if let Some(max) = limit
        && !rate_limiter.check(&caller, rate_method, max)
    {
        let reason = format!("Rate limited: max {max} {rate_method} requests per minute");
        warn!(
            security_event = true,
            method = rate_method,
            principal = %caller,
            "Rate limited authorized kernel management request"
        );
        record_admin_audit(
            kernel,
            AdminAuditEntry {
                caller: &caller,
                caller_uid: authorization.expected_uid,
                method,
                required_cap,
                device_key_id,
                target_principal: requested_target.cloned(),
                params: None,
                authorization: authorization_proof,
                outcome: AuditOutcome::failure(reason.clone()),
            },
        )
        .await;
        publish_response(
            kernel,
            response_topic,
            caller.as_str(),
            device,
            KernelResponse::Error(reason),
        );
        return;
    }
    // Liveness probes (`aos status`, `astrid status`/`doctor`, gateway
    // `/api/sys/readiness`, MCP reconnect) must not mill the admin chain.
    // Denies stay audited. Mutating admin methods stay durable on success.
    if !omit_success_admin_audit(&req) {
        record_admin_audit(
            kernel,
            AdminAuditEntry {
                caller: &caller,
                caller_uid: authorization.expected_uid,
                method,
                required_cap,
                device_key_id,
                target_principal: requested_target.cloned(),
                params: None,
                authorization: authorization_proof,
                outcome: AuditOutcome::success(),
            },
        )
        .await;
    }

    if let Some(owners) = install_owners.as_ref()
        && let Err(error) = owners.ensure_current(&kernel.principal_directory)
    {
        publish_response(
            kernel,
            response_topic,
            caller.as_str(),
            device,
            KernelResponse::Error(error),
        );
        return;
    }

    // Keepalive pinger: from here until the terminal response is published, emit
    // a `KernelResponse::Working` frame every `KEEPALIVE_INTERVAL` so a waiting
    // uplink treats a slow-but-live handler (chiefly `InstallCapsule`, which
    // loads + runs the capsule's `#[install]` hook) as an *inactivity* window it
    // keeps resetting, rather than tripping a total-deadline timeout. A fast
    // handler finishes before the first interval and emits zero pings. Uniform
    // across every request — no per-endpoint config. Dropped before each
    // terminal publish below so the terminal frame is never preceded by a late
    // redundant ping.
    let pinger = KeepalivePinger::spawn(kernel, response_topic.clone(), &caller, device);
    let res = match req {
        KernelRequest::BeginCapsuleInstallBatch { members, .. } => {
            match install_batch::InstallOwners::current(
                install_owners.as_ref(),
                &kernel.principal_directory,
            )
            .and_then(|owners| install_batches.begin(owners, members))
            {
                Ok(lease) => KernelResponse::CapsuleInstallBatchStarted {
                    batch_id: lease.batch_id,
                    expires_in_secs: lease.expires_in_secs,
                },
                Err(error) => KernelResponse::Error(error),
            }
        },
        KernelRequest::InstallCapsule {
            source,
            workspace,
            target_principal: _,
            provenance,
            authority,
            env,
            expected_generation,
            batch,
        } => {
            info!(
                source = %source,
                workspace,
                target = ?explicit,
                "Kernel received install request"
            );
            if let Some(install_batch::InstallBatchReservation::Completed(member)) =
                batch_reservation.as_ref()
            {
                let observed = match install_batch::InstallOwners::current(
                    install_owners.as_ref(),
                    &kernel.principal_directory,
                ) {
                    Ok(owners) => {
                        let admission = install::policy::capture(
                            kernel,
                            owners,
                            &authorization,
                            device,
                            install_transport,
                        );
                        install::verify_completed_batch_install(
                            kernel, owners, &source, member, admission,
                        )
                        .await
                    },
                    Err(error) => Err(error),
                };
                match observed {
                    Ok(Some(installed)) => KernelResponse::Success(installed.response_json()),
                    Ok(None) => KernelResponse::Error(format!(
                        "completed capsule install batch member '{}' no longer matches its durable package",
                        member.id
                    )),
                    Err(error) => KernelResponse::Error(error),
                }
            } else if let Some(owners) = install_owners.as_ref() {
                let response = install::handle_install_capsule(
                    kernel,
                    install::InstallCapsuleRequest {
                        caller: &caller,
                        requested_target: explicit.as_ref(),
                        captured_target_uid: owners.target_uid(),
                        admission: Some(install::policy::capture(
                            kernel,
                            owners,
                            &authorization,
                            device,
                            install_transport,
                        )),
                        source: &source,
                        workspace,
                        provenance: provenance.as_ref(),
                        authority,
                        env: &env,
                        expected_generation: expected_generation.as_ref(),
                        batch_member: batch_reservation
                            .as_ref()
                            .map(install_batch::InstallBatchReservation::member),
                    },
                )
                .await;
                if matches!(response, KernelResponse::Success(_))
                    && let Some(context) = batch.as_ref()
                    && let Err(error) = install_batch::InstallOwners::current(
                        install_owners.as_ref(),
                        &kernel.principal_directory,
                    )
                    .and_then(|owners| install_batches.complete(owners, context))
                {
                    KernelResponse::Error(error)
                } else {
                    response
                }
            } else {
                KernelResponse::Error("missing admitted install owners".to_owned())
            }
        },
        KernelRequest::FinishCapsuleInstallBatch { batch_id, .. } => {
            match install_batch::InstallOwners::current(
                install_owners.as_ref(),
                &kernel.principal_directory,
            )
            .and_then(|owners| {
                install_batches.finish(owners, batch_id, |target, member| {
                    let installed =
                        install_batch::installed_member_matches(kernel, target, member)?;
                    owners.ensure_current(&kernel.principal_directory)?;
                    Ok(installed)
                })
            }) {
                Ok(()) => KernelResponse::Success(serde_json::json!({"status": "complete"})),
                Err(error) => KernelResponse::Error(error),
            }
        },
        KernelRequest::GetInstalledCapsuleIdentity { id } => {
            installed_identity::handle(kernel, &caller, &id)
        },
        G { id } => rg(kernel, &caller, authorization.expected_uid, &id).await,
        P { receipt } => rp(kernel, &caller, authorization.expected_uid, receipt).await,
        KernelRequest::ApproveCapability {
            request_id,
            signature: _,
        } => {
            info!(request_id = %request_id, "Kernel received capability approval");
            KernelResponse::Error("Approval logic not yet implemented in kernel router".to_string())
        },
        KernelRequest::ListCapsules => {
            let visibility = CapsuleVisibility::new(&authorization);
            let list: Vec<_> = visible_inventory_manifests(kernel, &visibility)
                .await
                .into_iter()
                .map(|manifest| manifest.package.name)
                .collect();
            KernelResponse::Success(serde_json::json!(list))
        },
        KernelRequest::GetCommands => {
            let visibility = CapsuleVisibility::new(&authorization);
            let mut commands = Vec::new();
            let manifests = visible_inventory_manifests(kernel, &visibility).await;
            for manifest in &manifests {
                for cmd in &manifest.commands {
                    commands.push(astrid_events::kernel_api::CommandInfo {
                        name: cmd.name.clone(),
                        description: cmd
                            .description
                            .clone()
                            .unwrap_or_else(|| "No description".to_string()),
                        provider_capsule: manifest.package.name.clone(),
                        kind: cmd.kind,
                    });
                }
            }
            info!(
                count = commands.len(),
                capsules = manifests.len(),
                "GetCommands: returning {} commands from {} capsules",
                commands.len(),
                manifests.len()
            );
            KernelResponse::Commands(commands)
        },
        KernelRequest::ReloadCapsules => {
            let status = if schedule_reload_capsules(Arc::clone(kernel)) {
                "reload_started"
            } else {
                "reload_already_running"
            };
            KernelResponse::Success(serde_json::json!({ "status": status }))
        },
        KernelRequest::ReloadCapsule { id } => {
            // Hot-swap a single capsule (or add it if not yet loaded) without a
            // daemon restart. The kernel publishes capsules_loaded on success so
            // the tool surface refreshes. `id` is client-supplied over IPC, so
            // validate it (CapsuleId::new rejects unsafe ids) before using it as
            // a registry key — never construct it unchecked from untrusted input.
            match astrid_capsule::capsule::CapsuleId::new(id.clone()) {
                Ok(cap_id) => match kernel.reload_one_capsule(&cap_id, &caller).await {
                    Ok(()) => KernelResponse::Success(
                        serde_json::json!({"status": "reloaded", "capsule": id}),
                    ),
                    Err(e) => {
                        KernelResponse::Error(format!("reload of capsule '{id}' failed: {e}"))
                    },
                },
                Err(e) => KernelResponse::Error(format!("invalid capsule id '{id}': {e}")),
            }
        },
        KernelRequest::UnloadCapsule { id } => {
            // Unload a single capsule from the running daemon without a restart.
            // The on-disk removal that triggers this is authoritative and
            // dependency-checked by the CLI; here we only unregister the live
            // instance. `id` is client-supplied over IPC, so validate it
            // (CapsuleId::new rejects unsafe ids) before using it as a registry
            // key — never construct it unchecked from untrusted input.
            match astrid_capsule::capsule::CapsuleId::new(id.clone()) {
                Ok(cap_id) => match kernel.unload_one_capsule(&cap_id, &caller).await {
                    Ok(true) => KernelResponse::Success(
                        serde_json::json!({"status": "unloaded", "capsule": id}),
                    ),
                    Ok(false) => KernelResponse::Success(
                        serde_json::json!({"status": "not_loaded", "capsule": id}),
                    ),
                    Err(e) => {
                        KernelResponse::Error(format!("unload of capsule '{id}' failed: {e}"))
                    },
                },
                Err(e) => KernelResponse::Error(format!("invalid capsule id '{id}': {e}")),
            }
        },
        KernelRequest::RemoveCapsule {
            id,
            force: _,
            purge,
        } => match astrid_capsule::capsule::CapsuleId::new(id.clone()) {
            Ok(cap_id) => match kernel.remove_one_capsule(&cap_id, &caller, purge).await {
                Ok(true) => {
                    KernelResponse::Success(serde_json::json!({"status": "removed", "capsule": id}))
                },
                Ok(false) => KernelResponse::Error(format!(
                    "capsule '{id}' is not installed for principal '{caller}'"
                )),
                Err(error) => {
                    KernelResponse::Error(format!("remove of capsule '{id}' failed: {error}"))
                },
            },
            Err(error) => KernelResponse::Error(format!("invalid capsule id '{id}': {error}")),
        },
        KernelRequest::PromoteWorkspace { id } => {
            workspace_commit_response(kernel, &caller, &id, true).await
        },
        KernelRequest::RollbackWorkspace { id } => {
            workspace_commit_response(kernel, &caller, &id, false).await
        },
        KernelRequest::Shutdown { reason } => {
            info!(
                reason = reason.as_deref().unwrap_or("none"),
                "Kernel received shutdown request via management API"
            );
            // Stop the keepalive before the terminal frame so a late `Working`
            // can't trail the shutdown confirmation.
            drop(pinger);
            // Publish response before signaling shutdown so the client gets confirmation.
            publish_response(
                kernel,
                response_topic.clone(),
                caller.as_str(),
                device,
                KernelResponse::Success(serde_json::json!({"status": "shutting_down"})),
            );
            // Signal the daemon's main loop to exit gracefully.
            let _ = kernel.shutdown_tx.send(true);
            // Return early — the daemon will call kernel.shutdown() from its main loop.
            return;
        },
        KernelRequest::GetStatus => {
            let uptime = kernel.boot_time.elapsed().as_secs();
            let reg = kernel.capsules.read().await;
            let loaded: Vec<String> = reg.list_any().iter().map(ToString::to_string).collect();
            let by_principal = kernel
                .connections_by_principal()
                .into_iter()
                .map(
                    |(p, c)| astrid_events::kernel_api::PrincipalConnectionCount {
                        principal: p.to_string(),
                        count: u32::try_from(c).unwrap_or(u32::MAX),
                    },
                )
                .collect();
            let status = astrid_events::kernel_api::DaemonStatus {
                pid: std::process::id(),
                uptime_secs: uptime,
                version: env!("CARGO_PKG_VERSION").to_string(),
                ephemeral: false, // The kernel doesn't know; daemon sets this via response override if needed
                connected_clients: u32::try_from(kernel.total_connection_count())
                    .unwrap_or(u32::MAX),
                connections_by_principal: by_principal,
                loaded_capsules: loaded,
                capsule_install_batch_protocol: Some(
                    astrid_core::kernel_api::CAPSULE_INSTALL_BATCH_PROTOCOL_V1,
                ),
            };
            KernelResponse::Status(status)
        },
        KernelRequest::GetCapsuleMetadata
        | KernelRequest::GetCapsuleMetadataForPrincipal { .. } => {
            capsule_metadata::response(kernel, &authorization, explicit.as_ref()).await
        },
        KernelRequest::GetAgentReadiness => {
            let visibility = CapsuleVisibility::new(&authorization);
            let manifests = visible_inventory_manifests(kernel, &visibility).await;
            let readiness = astrid_capsule::readiness::agent_loop_readiness(&manifests);
            KernelResponse::AgentReadiness(readiness)
        },
    };

    // Stop the keepalive before the terminal frame so it isn't preceded by a
    // late redundant `Working`.
    drop(pinger);
    publish_response(kernel, response_topic, caller.as_str(), device, res);
}

fn schedule_reload_capsules(kernel: Arc<crate::Kernel>) -> bool {
    if !try_start_full_reload(&kernel.full_reload_in_flight) {
        debug!("ReloadCapsules request coalesced; full reload already in flight");
        return false;
    }
    astrid_runtime::spawn(async move {
        let _guard = FullReloadGuard(&kernel.full_reload_in_flight);
        unregister_failed_capsules(&kernel).await;
        kernel.load_all_capsules().await;
    });
    true
}

fn try_start_full_reload(in_flight: &AtomicBool) -> bool {
    !in_flight.swap(true, Ordering::AcqRel)
}

struct FullReloadGuard<'a>(&'a AtomicBool);

impl Drop for FullReloadGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

async fn unregister_failed_capsules(kernel: &crate::Kernel) {
    let failed: Vec<_> = {
        let reg = kernel.capsules.read().await;
        reg.cloned_values_with_principal()
            .into_iter()
            .filter_map(|(principal, capsule)| {
                matches!(
                    capsule.state(),
                    astrid_capsule::capsule::CapsuleState::Failed(_)
                )
                .then(|| (principal, capsule.id().clone()))
            })
            .collect()
    };

    let mut reg = kernel.capsules.write().await;
    for (principal, id) in failed {
        let _ = reg.unregister_for(&principal, &id);
    }
}

#[derive(Debug)]
enum DeviceRevocation {
    Registered(astrid_core::profile::DeviceRevocationTarget),
    Unpublished(crate::pair_token::PendingPairCancellation),
}

/// Authorization inputs pinned at the request's policy decision point.
#[derive(Debug)]
struct AuthorizedRequest {
    principal: PrincipalId,
    expected_uid: Option<astrid_core::identity::PrincipalUid>,
    effect_target: Option<(PrincipalId, astrid_core::PrincipalUid)>,
    device_revocation: Option<DeviceRevocation>,
    profile_state_target: Option<admin::profile_state::ProfileStateTarget>,
    profile_modify_target:
        Option<Box<admin::profile_state::ProfileStateTarget<admin::profile_state::ProfileChanges>>>,
    profile: Arc<PrincipalProfile>,
    groups: Arc<GroupConfig>,
    device_scope: Option<DeviceScope>,
    device_key_id: Option<astrid_core::profile::DeviceKeyId>,
    device_registration: Option<astrid_core::profile::DeviceRegistrationId>,
    authenticated_public_key: Option<[u8; 32]>,
}

impl AuthorizedRequest {
    fn require_shared_env_write(self) -> Result<Self, PermissionError> {
        // Supplementary authority must come from the same profile, groups and
        // device scope that permitted install, never a second policy snapshot.
        self.capability_check().require("env:write")?;
        Ok(self)
    }

    fn capability_check(&self) -> CapabilityCheck<'_> {
        let check = CapabilityCheck::new(
            self.profile.as_ref(),
            self.groups.as_ref(),
            self.principal.clone(),
        );
        match &self.device_scope {
            Some(scope) => check.with_device_scope(scope),
            None => check,
        }
    }
}

/// Evaluate the capability check for `caller` against the kernel's resolved
/// group config and the caller's profile.
///
/// Returns the pinned authorization snapshot on success, or the policy reason
/// on denial. Profile resolution failures (malformed TOML, IO error) are
/// themselves treated as deny — fail-closed — with a synthesized
/// `MissingCapability` so the deny path has a single shape in the audit log.
fn authorize_request(
    kernel: &crate::Kernel,
    caller: &PrincipalId,
    device_key_id: Option<&str>,
    required_cap: &str,
) -> Result<AuthorizedRequest, PermissionError> {
    authorize_with(kernel, caller, required_cap, |profile| {
        resolve_device(profile, caller, device_key_id, required_cap)
    })
}

fn authorize_with(
    kernel: &crate::Kernel,
    caller: &PrincipalId,
    required_cap: &str,
    device_for: impl FnOnce(
        &PrincipalProfile,
    ) -> Result<Option<&astrid_core::profile::DeviceKey>, PermissionError>,
) -> Result<AuthorizedRequest, PermissionError> {
    let (profile, groups) = match kernel
        .profile_cache
        .resolve_with_groups(caller, &kernel.groups)
    {
        Ok(p) => p,
        Err(e) => {
            warn!(
                security_event = true,
                principal = %caller,
                error = %e,
                "Profile resolution failed — fail-closed deny"
            );
            return Err(PermissionError::MissingCapability {
                principal: caller.clone(),
                required: required_cap.to_string(),
            });
        },
    };
    // Enabled gate runs BEFORE the capability check so a disabled
    // principal cannot exercise any management API surface — even one
    // they would otherwise be authorized for. The `default` principal
    // is bootstrap-managed and `caps.revoke`/`agent.disable` against
    // it are rejected up front, so this check cannot lock the
    // single-tenant path.
    if !profile.enabled {
        warn!(
            security_event = true,
            principal = %caller,
            required = required_cap,
            "Disabled principal denied — fail-closed enforcement"
        );
        return Err(PermissionError::PrincipalDisabled {
            principal: caller.clone(),
        });
    }

    let device = device_for(&profile)?;
    let device_scope = device.map(|device| device.scope.clone());
    let authenticated_device_id = device
        .map(|device| astrid_core::profile::DeviceKeyId::new(device.key_id.clone()))
        .transpose()
        .map_err(|_| PermissionError::DeviceScopeDenied {
            principal: caller.clone(),
            required: required_cap.to_owned(),
        })?;
    let authenticated_public_key = device
        .map(|device| {
            astrid_crypto::PublicKey::from_hex(&device.pubkey)
                .map(Into::into)
                .map_err(|_| PermissionError::DeviceScopeDenied {
                    principal: caller.clone(),
                    required: required_cap.to_owned(),
                })
        })
        .transpose()?;

    let mut check = CapabilityCheck::new(profile.as_ref(), groups.as_ref(), caller.clone());
    if let Some(scope) = &device_scope {
        check = check.with_device_scope(scope);
    }
    check.require(required_cap)?;
    let device_registration = device.and_then(|record| record.registration_id);
    Ok(AuthorizedRequest {
        principal: caller.clone(),
        expected_uid: None,
        effect_target: None,
        device_revocation: None,
        profile_state_target: None,
        profile_modify_target: None,
        profile,
        groups,
        device_scope,
        device_key_id: authenticated_device_id,
        device_registration,
        authenticated_public_key,
    })
}

/// Bundled inputs for [`record_admin_audit`] — keeps the call site
/// readable and the function under clippy's `too_many_arguments` cap.
pub(crate) struct AdminAuditEntry<'a> {
    /// Caller principal making the request.
    pub caller: &'a PrincipalId,
    /// Immutable owner supplied by the trusted admission path, if bound.
    pub caller_uid: Option<astrid_core::PrincipalUid>,
    /// Wire-name identifier for the request variant.
    pub method: &'a str,
    /// Capability string evaluated for this request.
    pub required_cap: &'a str,
    /// The authenticating device `key_id` when the request was device-scoped,
    /// so the audit row records which paired device acted. Non-secret (derived
    /// from the public key); `None` for a full-authority request.
    pub device_key_id: Option<&'a str>,
    /// `None` when the request operates on the caller's own principal
    /// (Layer 5) and `Some` when the request mutates another principal
    /// (Layer 6 admin topics like `admin.quota.set`).
    pub target_principal: Option<PrincipalId>,
    /// Request payload for forensic replay (issue #672) — `None` for
    /// [`KernelRequest`] entries that have no params struct, `Some` with
    /// the wire payload for [`AdminKernelRequest`].
    pub params: Option<serde_json::Value>,
    /// Authorization proof (allow / deny).
    pub authorization: AuthorizationProof,
    /// Success or failure outcome.
    pub outcome: AuditOutcome,
}

/// IPC topic the kernel publishes structured audit-entry events to
/// for live subscribers (the HTTP gateway's SSE stream).
///
/// The persistent audit log under `~/.astrid/audit.db` remains the
/// system of record — this topic is a fire-and-forget broadcast for
/// dashboards / monitoring tools that want a live feed. Subscribers
/// scope their view at the consumer end: operators with
/// `audit:read_all` see the firehose, agents see only entries
/// whose `principal` field matches their own.
///
/// The wire string is single-sourced through [`Topic::audit_entry`] at the
/// publish site; this `pub const` remains the named cross-crate anchor that
/// the capsule's `audit_topic_literal_pinned` test and the gateway SSE
/// consumer mirror against. The
/// [`audit_topic_const_matches_constructor`](tests::audit_topic_const_matches_constructor)
/// test pins the two together so neither can drift.
pub const AUDIT_TOPIC: &str = "astrid.v1.audit.entry";

/// Append an `AdminRequest` audit entry for the given outcome.
/// Persists to the on-disk log AND publishes a live event on
/// [`AUDIT_TOPIC`]. Failures to persist are logged but do not abort
/// the request — the audit log degrades to "continue + alert" by
/// design. A bus-publish failure is similarly best-effort.
async fn record_admin_audit(kernel: &crate::Kernel, entry: AdminAuditEntry<'_>) {
    let AdminAuditEntry {
        caller,
        caller_uid,
        method,
        required_cap,
        device_key_id,
        target_principal,
        params,
        authorization,
        outcome,
    } = entry;
    let action = AuditAction::AdminRequest {
        method: method.to_string(),
        required_capability: required_cap.to_string(),
        target_principal: target_principal.clone(),
        params: params.clone(),
        device_key_id: device_key_id.map(str::to_owned),
    };
    if let Err(e) = kernel
        .audit_log
        .append_with_principal(
            kernel.session_id.clone(),
            caller.clone(),
            action,
            authorization.clone(),
            outcome.clone(),
        )
        .await
    {
        warn!(
            security_event = true,
            principal = %caller,
            method = method,
            error = %e,
            "Failed to persist admin-request audit entry — continuing"
        );
    }

    // Live broadcast. Subscribers filter at the consumer end (the
    // `principal` field is what the gateway's SSE handler uses).
    // The payload is intentionally a flat JSON shape so SSE
    // consumers don't have to reify the kernel-side enum types.
    let event = serde_json::json!({
        "ts_epoch": astrid_runtime::clock::now_epoch_secs(),
        "method": method,
        "required_capability": required_cap,
        "principal": caller.to_string(),
        "device_key_id": device_key_id,
        "target_principal": target_principal.as_ref().map(ToString::to_string),
        "params": params,
        "outcome": match &outcome {
            AuditOutcome::Success { .. } => "success",
            AuditOutcome::Failure { .. } => "failure",
        },
    });
    let msg = IpcMessage::new(
        Topic::audit_entry(),
        IpcPayload::RawJson(event),
        uuid::Uuid::nil(),
    )
    .with_principal(caller.to_string());
    let _ = kernel.audit_publisher.publish(
        &kernel.event_bus,
        astrid_events::AstridEvent::Ipc {
            metadata: astrid_events::EventMetadata::new("kernel_router::audit")
                .with_audit_principal_uid(caller_uid),
            message: msg,
        },
    );
}
#[cfg(test)]
mod get_status_audit_tests;
#[cfg(test)]
mod install_audit_tests;
#[cfg(test)]
mod install_env_activation_tests;
#[cfg(test)]
mod reload_rate_limit_tests;
#[cfg(test)]
mod tests;
