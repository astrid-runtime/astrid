//! Store-owned execution accounting. The Store outlives a cancelled guest
//! future, so its drop path can settle the last observable fuel sample.

use std::ops::{Deref, DerefMut};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::user_cpu::throttle::ExecutionThrottle;
use tokio_util::sync::CancellationToken;
use wasmtime::component::{ComponentNamedList, Lift, Lower, TypedFunc};
use wasmtime::{AsContext, AsContextMut, CallHook, Store, StoreContext, StoreContextMut};

use super::private_reply::{self, Permit, ReplyFrame};

#[cfg(test)]
mod run_loop_tests;
#[cfg(test)]
mod sampling_tests;
#[cfg(test)]
mod tests;

impl AccountedStore<super::HostState> {
    pub(super) fn configure_run_epochs(&mut self, budget: &super::RunLoopBudget) {
        let window = budget.window_ticks;
        let mut until_watchdog = window.unwrap_or(super::DEFAULT_RUN_LOOP_WINDOW_TICKS);
        if !self.configure_metered_epochs(1, move |state| {
            // Accounting samples are more frequent than watchdog windows.
            // Do not turn three original windows into three sampling ticks.
            until_watchdog = until_watchdog.saturating_sub(1);
            if until_watchdog != 0 {
                return false;
            }
            until_watchdog = window.unwrap_or(super::DEFAULT_RUN_LOOP_WINDOW_TICKS);
            matches!(
                super::run_epoch_action(state, window),
                super::EpochAction::Interrupt
            )
        }) {
            super::configure_run_store(self, budget);
        }
    }
}

#[derive(Clone)]
struct Meter {
    remaining: Arc<AtomicU64>,
    allowance: Arc<AtomicU64>,
    throttle: ExecutionThrottle,
}

impl Meter {
    fn observe(&self, remaining: u64) -> wasmtime::Result<()> {
        let previous = self.remaining.load(Ordering::Relaxed);
        let spent = previous.checked_sub(remaining).ok_or_else(|| {
            wasmtime::Error::msg("fuel increased without resetting its accounting baseline")
        })?;
        self.remaining.store(remaining, Ordering::Relaxed);
        self.throttle.charge(spent);
        Ok(())
    }

    fn check_allowance(&self) -> wasmtime::Result<()> {
        if u64::MAX - self.remaining.load(Ordering::Relaxed)
            > self.allowance.load(Ordering::Relaxed)
        {
            return Err(wasmtime::Trap::OutOfFuel.into());
        }
        Ok(())
    }
}

pub(super) trait StoreState: Send + 'static {
    fn private_reply(&self) -> Option<&ReplyFrame>;
    fn private_reply_mut(&mut self) -> Option<&mut ReplyFrame>;
}

impl StoreState for super::HostState {
    fn private_reply(&self) -> Option<&ReplyFrame> {
        Some(&self.private_reply)
    }

    fn private_reply_mut(&mut self) -> Option<&mut ReplyFrame> {
        Some(&mut self.private_reply)
    }
}

#[cfg(test)]
impl StoreState for () {
    fn private_reply(&self) -> Option<&ReplyFrame> {
        None
    }

    fn private_reply_mut(&mut self) -> Option<&mut ReplyFrame> {
        None
    }
}

fn reply_transition(state: &mut impl StoreState, event: CallHook) -> wasmtime::Result<()> {
    if let Some(reply) = state.private_reply_mut() {
        reply.transition(event)?;
    }
    Ok(())
}

async fn wait_for_budget(throttle: &ExecutionThrottle, permit: Option<Arc<Permit>>) -> bool {
    match permit {
        Some(permit) => permit.wait(throttle.wait()).await,
        None => {
            throttle.wait().await;
            true
        },
    }
}

#[async_trait::async_trait]
impl<T: StoreState> wasmtime::CallHookHandler<T> for Meter {
    async fn handle_call_event(
        &self,
        mut store: StoreContextMut<'_, T>,
        event: CallHook,
    ) -> wasmtime::Result<()> {
        // A return still closes its frame if the fuel check or a later wait traps.
        // A refused entry gets no matching return from Wasmtime.
        if !matches!(event, CallHook::CallingHost) {
            reply_transition(store.data_mut(), event)?;
        }
        self.observe(store.get_fuel()?)?;
        self.check_allowance()?;
        if matches!(event, CallHook::CallingHost) {
            reply_transition(store.data_mut(), event)?;
        }
        if event.exiting_host() {
            let permit = store.data().private_reply().and_then(ReplyFrame::permit);
            if !wait_for_budget(&self.throttle, permit).await {
                return Err(private_reply::retired());
            }
        }
        Ok(())
    }
}

pub(super) struct AccountedStore<T: StoreState> {
    store: Store<T>,
    meter: Option<Meter>,
    interrupt: CancellationToken,
}

impl<T: StoreState> AccountedStore<T> {
    pub(super) fn new(
        store: Store<T>,
        throttle: Option<ExecutionThrottle>,
    ) -> wasmtime::Result<Self> {
        let mut accounted = Self {
            store,
            meter: None,
            interrupt: CancellationToken::new(),
        };
        accounted.bind_throttle(throttle)?;
        Ok(accounted)
    }

    pub(super) async fn call_component<Params, Returns>(
        &mut self,
        function: &TypedFunc<Params, Returns>,
        params: Params,
    ) -> wasmtime::Result<Returns>
    where
        Params: ComponentNamedList + Lower,
        Returns: ComponentNamedList + Lift + 'static,
    {
        let result = tokio::select! {
            biased;
            () = self.interrupt.cancelled() => Err(private_reply::retired()),
            result = function.call_async(&mut self.store, params) => result,
        };
        // The losing Wasmtime future is already dropped. It may not run the
        // owning return hook during cancellation, so release the retained guard
        // here as well. A poisoned Store never resumes a guest call.
        if self.interrupt.is_cancelled()
            && let Some(frame) = self.store.data_mut().private_reply_mut()
        {
            *frame = ReplyFrame::default();
        }
        result
    }

    pub(super) fn can_reuse(&self) -> bool {
        !self.interrupt.is_cancelled()
            && self
                .store
                .data()
                .private_reply()
                .is_none_or(ReplyFrame::at_root)
    }

    /// Rebind an authenticated invocation, settling the previous authority
    /// before changing the store's principal/user accounting.
    pub(super) fn bind_throttle(
        &mut self,
        throttle: Option<ExecutionThrottle>,
    ) -> wasmtime::Result<()> {
        self.settle()?;
        let initial_allowance = self.store.get_fuel()?;
        self.meter = if let Some(throttle) = throttle {
            // Keep a large measurement counter independent of the call cap.
            // A small counter clamps to zero after a bulk operation and loses
            // the amount of overshoot we must charge to the shared user.
            self.store.set_fuel(u64::MAX)?;
            let meter = Meter {
                remaining: Arc::new(AtomicU64::new(u64::MAX)),
                allowance: Arc::new(AtomicU64::new(initial_allowance)),
                throttle,
            };
            self.store
                .fuel_async_yield_interval(Some(meter.throttle.sampling_fuel()))?;
            // Wasmtime's out_of_gas Result libcall passes through call-hook
            // entry/exit, including during component initialization. Its
            // ReturningFromHost event waits on debt before guest reentry;
            // this is not dependent on guest imports or epoch callbacks.
            self.store.call_hook_async(meter.clone());
            Some(meter)
        } else {
            self.store
                .call_hook(|mut store, event| reply_transition(store.data_mut(), event));
            self.store.fuel_async_yield_interval(None)?;
            None
        };
        Ok(())
    }

    pub(super) fn set_fuel(&mut self, fuel: u64) -> wasmtime::Result<()> {
        self.settle()?;
        if let Some(meter) = &self.meter {
            self.store.set_fuel(u64::MAX)?;
            meter.remaining.store(u64::MAX, Ordering::Relaxed);
            meter.allowance.store(fuel, Ordering::Relaxed);
        } else {
            self.store.set_fuel(fuel)?;
        }
        Ok(())
    }

    pub(super) fn settle(&self) -> wasmtime::Result<()> {
        if let Some(meter) = &self.meter {
            meter.observe(self.store.get_fuel()?)?;
        }
        Ok(())
    }

    /// Return false for the unchanged personal scheduler. Configured user
    /// execution waits instead of discarding a long-running guest's state.
    #[cfg(test)]
    pub(super) fn configure_rate_epochs(&mut self, ticks: u64) -> bool {
        self.configure_metered_epochs(ticks, |_| false)
    }

    pub(super) fn configure_metered_epochs(
        &mut self,
        ticks: u64,
        mut interrupt: impl FnMut(&mut T) -> bool + Send + Sync + 'static,
    ) -> bool {
        let Some(meter) = self.meter.clone() else {
            return false;
        };
        self.store.set_epoch_deadline(ticks);
        let interrupted = self.interrupt.clone();
        self.store.epoch_deadline_callback(move |mut context| {
            meter.observe(context.get_fuel()?)?;
            meter.check_allowance()?;
            let permit = context.data().private_reply().and_then(ReplyFrame::permit);
            if permit.as_ref().is_some_and(|permit| permit.retired())
                || interrupt(context.data_mut())
            {
                return Ok(wasmtime::UpdateDeadline::Interrupt);
            }
            let throttle = meter.throttle.clone();
            let interrupted = interrupted.clone();
            Ok(wasmtime::UpdateDeadline::YieldCustom(
                ticks,
                Box::pin(async move {
                    if !wait_for_budget(&throttle, permit).await {
                        // YieldCustom cannot return a trap. Wake the owner so
                        // it drops this parked call before guest execution resumes.
                        interrupted.cancel();
                        std::future::pending::<()>().await;
                    }
                }),
            ))
        });
        true
    }
}

impl<T: StoreState> Drop for AccountedStore<T> {
    fn drop(&mut self) {
        if let Err(error) = self.settle() {
            tracing::error!(%error, "failed to settle guest execution accounting");
        }
    }
}

impl<T: StoreState> Deref for AccountedStore<T> {
    type Target = Store<T>;
    fn deref(&self) -> &Self::Target {
        &self.store
    }
}

impl<T: StoreState> DerefMut for AccountedStore<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.store
    }
}

impl<T: StoreState> AsContext for AccountedStore<T> {
    type Data = T;
    fn as_context(&self) -> StoreContext<'_, T> {
        self.store.as_context()
    }
}

impl<T: StoreState> AsContextMut for AccountedStore<T> {
    fn as_context_mut(&mut self) -> StoreContextMut<'_, T> {
        self.store.as_context_mut()
    }
}
