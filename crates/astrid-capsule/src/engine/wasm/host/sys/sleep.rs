//! A sleep owns its host slot and signed-device session until completion.

use std::time::Duration;

use astrid_core::profile::device_sessions::DeviceSession;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

use super::{ErrorCode, sleep_admission};

#[cfg(test)]
std::thread_local! {
    pub(super) static SLEEP_ADMITTED: std::cell::RefCell<Option<std::sync::mpsc::Sender<()>>> = const { std::cell::RefCell::new(None) };
    pub(super) static TIMER_FINISHED: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
}

/// Wait for the timer or either cancellation scope.
pub(super) fn wait(
    handle: &tokio::runtime::Handle,
    semaphore: &Semaphore,
    cancel: &CancellationToken,
    device: Option<&DeviceSession>,
    duration: Duration,
) -> bool {
    #[cfg(test)]
    SLEEP_ADMITTED.with(|hook| {
        if let Some(entered) = hook.borrow_mut().take() {
            entered.send(()).expect("sleep observer is alive");
        }
    });

    tokio::task::block_in_place(|| {
        handle.block_on(async {
            let timer = async {
                let permit = semaphore
                    .acquire()
                    .await
                    .expect("host semaphore closed: capsule HostState was dropped");
                sleep_admission::host_slot_timer(permit, duration, |permit, duration| async move {
                    let _permit = permit;
                    tokio::time::sleep(duration).await;
                })
                .await;
            };
            let admitted_timer = async {
                if let Some(device) = device {
                    device.while_live(timer).await.is_some()
                } else {
                    timer.await;
                    true
                }
            };
            tokio::select! {
                biased;
                () = cancel.cancelled() => false,
                completed = admitted_timer => completed,
            }
        })
    })
}

/// Select the guest result while retirement of the admitted device is excluded.
pub(super) fn finish(
    completed: bool,
    cancel: &CancellationToken,
    device: Option<&DeviceSession>,
    duration_ns: u64,
    yielded: &mut bool,
) -> Result<(), ErrorCode> {
    #[cfg(test)]
    if completed {
        TIMER_FINISHED.with(|hook| {
            if let Some(finished) = hook.borrow_mut().take() {
                finished();
            }
        });
    }

    let retirement_guard = device.map(DeviceSession::hold_live);
    let device_live = !matches!(retirement_guard, Some(None));
    let result = sleep_admission::complete_sleep(
        completed,
        !cancel.is_cancelled(),
        device_live,
        duration_ns,
        yielded,
        ErrorCode::Cancelled,
    );
    drop(retirement_guard);
    result
}
