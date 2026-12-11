//! Standalone DNS resolution and its host audit events.

use super::{
    ErrorCode, HostAuditEvent, HostAuditOutcome, HostState, admit_net, is_safe_ip,
    record_net_denied, util, validate_host,
};

pub(super) fn lookup_host(state: &HostState, host: &str) -> Result<Vec<String>, ErrorCode> {
    validate_host(host)?;
    let event = HostAuditEvent::NetLookup { host };
    if !state.principal_egress_allows(host, None) {
        record_net_denied(
            state,
            event,
            "restricted principal network policy denied hostname",
        );
        return Err(ErrorCode::CapabilityDenied);
    }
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
        let cancel = state.effective_cancel_token();
        let check = util::bounded_block_on_cancellable(&rt, &semaphore, &cancel, async move {
            gate.check_net_connect(&capsule_id, host, 0).await
        });
        match check {
            Some(Ok(())) => {},
            Some(Err(reason)) => {
                record_net_denied(state, event, &reason);
                return Err(ErrorCode::CapabilityDenied);
            },
            None => {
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

    admit_net(state, event)?;
    let result = resolve(state, host);
    if let Some(sink) = &state.audit_sink {
        let detail;
        let outcome = match &result {
            Ok(_) => HostAuditOutcome::Allowed,
            Err(error) => {
                detail = format!("{error:?}");
                HostAuditOutcome::Failed(&detail)
            },
        };
        sink.record(&state.effective_principal(), event, outcome);
    }
    result
}

fn resolve(state: &HostState, host: &str) -> Result<Vec<String>, ErrorCode> {
    let rt = state.runtime_handle.clone();
    let sem = state.blocking_semaphore.clone();
    let cancel = state.effective_cancel_token();
    let resolved: Vec<std::net::SocketAddr> =
        util::bounded_block_on_cancellable(&rt, &sem, &cancel, async move {
            tokio::net::lookup_host((host, 0))
                .await
                .map(|it| it.collect::<Vec<_>>())
        })
        .ok_or(ErrorCode::Closed)?
        .map_err(|_| ErrorCode::NameUnresolvable)?;
    let mut out = Vec::new();
    for addr in resolved {
        if is_safe_ip(addr.ip()) {
            out.push(addr.ip().to_string());
        }
    }
    Ok(out)
}
