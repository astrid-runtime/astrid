//! Subscription polling, receiving, readiness and disposal.

use super::*;

impl HostSubscription for HostState {
    fn poll(&mut self, self_: Resource<Subscription>) -> Result<IpcEnvelope, ErrorCode> {
        let rep = self_.rep();
        let entry = self
            .resource_table
            .get_mut::<SubscriptionEntry>(&Resource::new_borrow(rep))
            .map_err(|_| ErrorCode::Closed)?;
        let topic_for_audit = entry.topic_pattern.clone();
        let receiver_arc = Arc::clone(&entry.receiver);
        let audit_reader = entry.audit_reader.clone();

        // Pop at most one routed event per host envelope. The host installs
        // one invocation context for the envelope below; returning multiple
        // messages would let a later message from another principal execute
        // under the first message's KV/env/secret/publish context.
        let event = receiver_arc
            .try_lock()
            .expect("Subscription receiver Arc accessed across threads")
            .try_recv_one();
        let messages: Vec<_> = event
            .and_then(|event| audit_release::select_message(self, &event, audit_reader.as_ref()))
            .into_iter()
            .collect();
        let lagged = {
            let mut receiver = receiver_arc
                .try_lock()
                .expect("Subscription receiver Arc accessed across threads");
            receiver.drain_lagged()
        };

        // Empty drains keep the prior caller context. A run-loop
        // capsule (prompt-builder, registry) frequently dispatches its
        // own follow-up publishes between recvs — e.g. fetching session
        // messages after a hook fan-out timed out. Clearing here would
        // force those follow-up publishes to fall back to the
        // capsule's load-time principal.
        if let Some(first) = messages.first() {
            self.install_recv_invocation_context(first);
        }

        let count = messages.len() as u64;
        let result: Result<IpcEnvelope, ErrorCode> = Ok(envelope_from(messages, lagged));
        audit_ipc(
            self,
            "astrid:ipc/host.subscription.poll",
            &topic_for_audit,
            count,
            &result,
        );
        result
    }

    async fn recv(
        &mut self,
        self_: Resource<Subscription>,
        timeout_ms: u64,
    ) -> Result<IpcEnvelope, ErrorCode> {
        // Run-loop CPU-bound cooperative-yield signal: a guest that calls
        // `ipc::recv` is a legitimate event loop, not a no-recv spinner. The
        // bound run-loop's epoch-deadline callback reads + clears this each
        // window to avoid trapping a healthy loop (see `epoch_decision`). Set
        // unconditionally on entry — even a non-blocking `recv(0)` counts as a
        // cooperative yield, because the call drives the guest through the host
        // boundary and back into the executor. Inert for pooled/lifecycle
        // Stores (their epoch callback never reads it).
        //
        // SCOPE: only `ipc::recv` sets this. A bounded run-loop that blocks on
        // some OTHER host import instead (e.g. a net-accept uplink) would not
        // mark progress and could be epoch-trapped — out of scope today because
        // the one uplink (cli) holds the granted net_bind capability and is
        // therefore exempt from the bound entirely. Revisit if a non-exempt
        // uplink ever needs bounding.
        self.recv_yielded = true;
        let timeout_ms = timeout_ms.min(MAX_RECV_TIMEOUT_MS);
        let rep = self_.rep();

        let (receiver_arc, topic_for_audit, audit_reader) = {
            let entry = self
                .resource_table
                .get_mut::<SubscriptionEntry>(&Resource::new_borrow(rep))
                .map_err(|_| ErrorCode::Closed)?;
            (
                Arc::clone(&entry.receiver),
                entry.topic_pattern.clone(),
                entry.audit_reader.clone(),
            )
        };

        // Wait for at most one event up to `timeout_ms`. This is an `async`
        // host fn (see the bindgen async selector), so we `.await` the
        // wait directly via `bounded_await_cancellable` — the tokio worker
        // is freed while the receiver is idle rather than pinned via
        // `block_in_place` (issue #816). Deliberately do not drain an
        // additional batch here: the envelope has a single installed
        // invocation context, so it must carry a single principal's message.
        //
        // Recv is the shared event pump, so re-arm the wait context first: a
        // departed principal's cancelled per-principal token (persisted on
        // the run-loop Store's invocation context between messages) has
        // already delivered its wake and must not keep short-circuiting this
        // wait, or every OTHER principal's messages would starve unread. See
        // `clear_stale_invocation_cancel_token` for the full rationale.
        self.clear_stale_invocation_cancel_token();
        let cancel_token = self.effective_cancel_token();
        let io_semaphore = self.io_semaphore.clone();
        let receiver_for_wait = Arc::clone(&receiver_arc);
        let first = util::bounded_await_cancellable(&io_semaphore, &cancel_token, async move {
            let mut receiver = receiver_for_wait.lock().await;
            receiver
                .recv(Some(std::time::Duration::from_millis(timeout_ms)))
                .await
        })
        .await
        .flatten();

        let mut messages: Vec<InternalIpcMessage> = Vec::new();
        if let Some(event) = first
            && let Some(msg) = audit_release::select_message(self, &event, audit_reader.as_ref())
        {
            messages.push(msg);
        }

        let lagged = {
            let mut receiver = receiver_arc
                .try_lock()
                .expect("Subscription receiver Arc accessed across threads");
            receiver.drain_lagged()
        };

        if let Some(first) = messages.first() {
            self.install_recv_invocation_context(first);
        }

        let count = messages.len() as u64;
        let result: Result<IpcEnvelope, ErrorCode> = Ok(envelope_from(messages, lagged));
        audit_ipc(
            self,
            "astrid:ipc/host.subscription.recv",
            &topic_for_audit,
            count,
            &result,
        );
        result
    }

    fn subscribe_readiness(
        &mut self,
        _self_: Resource<Subscription>,
    ) -> wasmtime::Result<Resource<DynPollable>> {
        // Real pollable wiring (sourced from the receiver's notify
        // channel) lands with the dedicated pollable commit. Until
        // then, hand out an always-ready sentinel so guests get a
        // clean poll-then-recv loop rather than a host panic.
        super::super::stubs::always_ready_pollable(&mut self.resource_table)
    }

    fn drop(&mut self, rep: Resource<Subscription>) -> wasmtime::Result<()> {
        if rep.owned() {
            let entry = Resource::<SubscriptionEntry>::new_own(rep.rep());
            let result = super::super::io::release::from_table(
                &mut self.resource_table,
                entry,
                |table, entry| table.delete(entry).is_ok(),
            );
            self.subscription_count = super::super::io::release::remaining_count(
                self.subscription_count,
                result.unwrap_or(false),
            );
        }
        Ok(())
    }
}
