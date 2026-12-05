//! A sleep owns its host slot and signed-device session until completion.

use std::time::Duration;

use astrid_core::profile::device_sessions::DeviceSession;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

#[cfg(test)]
std::thread_local! {
    pub(super) static SLEEP_ADMITTED: std::cell::RefCell<Option<std::sync::mpsc::Sender<()>>> = const { std::cell::RefCell::new(None) };
}

/// Return true only if the timer completed while both cancellation scopes stayed live.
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
                let _permit = semaphore
                    .acquire()
                    .await
                    .expect("host semaphore closed: capsule HostState was dropped");
                tokio::time::sleep(duration).await;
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
