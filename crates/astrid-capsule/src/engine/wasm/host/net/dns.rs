//! Standalone DNS resolution and its host audit events.

use super::{
    ErrorCode, HostAuditEvent, HostAuditOutcome, HostState, admit_net, record_net_denied, stream,
    util, validate_host,
};

pub(super) fn lookup_host(state: &HostState, host: &str) -> Result<Vec<String>, ErrorCode> {
    validate_host(host)?;
    let event = HostAuditEvent::NetLookup { host };
    let admission = match super::destinations::admit_lookup(
        host,
        |host| state.principal_egress_allows(host, None),
        || state.begin_host_operation(),
    ) {
        Ok(admission) => admission,
        Err(reason) => {
            let reason = if reason.is_some() {
                "principal operation admission refused"
            } else {
                "restricted principal network policy denied hostname"
            };
            record_net_denied(state, event, reason);
            return Err(ErrorCode::CapabilityDenied);
        },
    };
    let cancel = state.effective_cancel_token();
    if let Some(ref gate) = state.security {
        let capsule_id = state.capsule_id.as_str().to_owned();
        let gate = gate.clone();
        let rt = state.runtime_handle.clone();
        let semaphore = state.blocking_semaphore.clone();
        // Port 0 here is "no specific port": the gate is being
        // asked "may this capsule resolve this hostname?" rather
        // than "may it connect to host:port?". Manifest entries
        // that pin a port (`api.example.com:443`) must therefore
        // have a permissive sibling (`api.example.com:*`) to
        // permit resolution — strict per-port gating today
        // requires splitting the manifest into resolve-only and
        // connect-only entries. A dedicated `check_net_resolve`
        // gate method is tracked as a future refinement so this
        // overload of port 0 can be removed.
        let check = util::bounded_block_on_cancellable(&rt, &semaphore, &cancel, async move {
            gate.check_net_connect(&capsule_id, host, 0).await
        });
        match super::destinations::manifest_lookup(check) {
            Ok(()) => {},
            Err(Some(reason)) => {
                record_net_denied(state, event, &reason);
                return Err(ErrorCode::CapabilityDenied);
            },
            Err(None) => {
                // A failed effect would assert that the manifest gate passed.
                record_net_denied(
                    state,
                    event,
                    "cancelled while waiting for manifest authorization",
                );
                return Err(ErrorCode::Closed);
            },
        }
    }

    let result = super::destinations::audited_lookup(
        host,
        |host| admit_net(state, HostAuditEvent::NetLookup { host }),
        |host| {
            let owned_host = host.to_owned();
            Ok(stream::lookup_dns(state, &cancel, admission, |work| {
                stream::run_dns_worker(work, owned_host, |host| {
                    use std::net::ToSocketAddrs as _;
                    (host.as_str(), 0)
                        .to_socket_addrs()
                        .map(|addresses| addresses.collect())
                        .map_err(|_| ErrorCode::NameUnresolvable)
                })
            }))
        },
    )?;
    super::destinations::report_lookup(host, result, |host, result| {
        if let Some(sink) = &state.audit_sink {
            let detail;
            let outcome = match result {
                Ok(_) => HostAuditOutcome::Allowed,
                Err(error) => {
                    detail = format!("{error:?}");
                    HostAuditOutcome::Failed(&detail)
                },
            };
            sink.record(
                &state.effective_principal(),
                HostAuditEvent::NetLookup { host },
                outcome,
            );
        }
    })
    .0
}
