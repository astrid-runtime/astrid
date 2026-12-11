//! Run-loop readiness wait for [`super::WasmEngine`].
//!
//! The latch is false→true only. A warm peek of `borrow() == true` on every
//! worker matches `wait_for(|&v| v)`, including signaled-then-exited. Any
//! still-false worker uses the existing clone-all + one shared timeout.

use std::time::Duration;

use tokio::sync::{Mutex, watch};

use crate::capsule::ReadyStatus;

use super::ready_signal::{
    ReadinessProgress, ReadyReceiver, ReadySignal, ReadyWait, append_wait_receiver, bind_channel,
    ready_wait,
};

pub(super) type WorkerReadiness = Mutex<ReadyReceiver<watch::Receiver<bool>>>;

pub(super) fn worker_channel(
    generation: Option<u64>,
) -> (ReadySignal<watch::Sender<bool>>, WorkerReadiness) {
    let (sender, receiver) = bind_channel(generation, watch::channel(false));
    (sender, Mutex::new(receiver))
}

/// Wait until every run-loop worker has latched ready, or the shared budget expires.
///
/// Empty `ready_rxs` is Ready (non-run-loop or post-unload).
pub(super) async fn wait_ready(
    ready_rxs: &[WorkerReadiness],
    generation: Option<u64>,
    timeout: Duration,
) -> ReadyStatus {
    match ready_wait(all_workers_latched(ready_rxs, generation).await) {
        ReadyWait::Ready => ReadyStatus::Ready,
        ReadyWait::Wait => wait_with_shared_timeout(ready_rxs, generation, timeout).await,
        ReadyWait::Crashed => ReadyStatus::Crashed,
    }
}

/// Peek each stored receiver without cloning or starting a timer.
///
/// Use `borrow()`, not `has_changed`/`is_closed`: tokio watch reports a closed
/// sender as `Err` even after `signal_ready`, which would turn a
/// signaled-then-exited worker into [`ReadyStatus::Crashed`]. Drop the
/// `borrow()` `Ref` (and the mutex) before the next `.await`.
async fn all_workers_latched(
    ready_rxs: &[WorkerReadiness],
    generation: Option<u64>,
) -> Option<bool> {
    for rx_mutex in ready_rxs {
        let latched = {
            let rx = rx_mutex.lock().await;
            rx.observe(generation, |receiver| *receiver.borrow())?
        };
        if !latched {
            return Some(false);
        }
    }
    Some(true)
}

/// Clone each worker's receiver under its lock, then wait for every worker
/// within one shared timeout. Ready only once all workers signaled; Crashed
/// if any worker's sender dropped first (its run task died before signaling).
async fn wait_with_shared_timeout(
    ready_rxs: &[WorkerReadiness],
    generation: Option<u64>,
    timeout: Duration,
) -> ReadyStatus {
    let mut rxs = Vec::with_capacity(ready_rxs.len());
    for rx_mutex in ready_rxs {
        let rx = rx_mutex.lock().await;
        if !append_wait_receiver(&mut rxs, &rx, generation, Clone::clone) {
            return ReadyStatus::Crashed;
        }
    }
    let wait_all = async {
        let mut progress = ReadinessProgress::new(rxs.len());
        while let Some(index) = progress.pending() {
            let signaled = rxs[index].wait_for(|&v| v).await.is_ok();
            if !progress.acknowledge(index, signaled) {
                return ReadyStatus::Crashed; // sender dropped before signaling
            }
        }
        ReadyStatus::Ready
    };
    match tokio::time::timeout(timeout, wait_all).await {
        Ok(status) => status,
        Err(_) => ReadyStatus::Timeout,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wrap(rxs: impl IntoIterator<Item = watch::Receiver<bool>>) -> Vec<WorkerReadiness> {
        rxs.into_iter()
            .map(|rx| Mutex::new(bind_channel(None, ((), rx)).1))
            .collect()
    }

    #[tokio::test]
    async fn a_latched_worker_cannot_satisfy_a_replacement_generation() {
        let (old_sender, old_receiver) = worker_channel(Some(1));
        old_sender
            .publish(Some(1), |tx| tx.send(true))
            .unwrap()
            .unwrap();
        let budget = Duration::from_millis(100);
        assert_eq!(
            wait_ready(&[old_receiver], Some(2), budget).await,
            ReadyStatus::Crashed,
        );

        let (_new_sender, new_receiver) = worker_channel(Some(2));
        let (old_sender, old_receiver) = worker_channel(Some(1));
        old_sender
            .publish(Some(1), |tx| tx.send(true))
            .unwrap()
            .unwrap();
        assert_eq!(
            wait_ready(&[new_receiver, old_receiver], Some(2), budget).await,
            ReadyStatus::Crashed,
        );
    }

    #[tokio::test]
    async fn empty_receivers_are_ready() {
        let status = wait_ready(&[], None, Duration::from_millis(10)).await;
        assert_eq!(status, ReadyStatus::Ready);
    }

    #[tokio::test]
    async fn warm_latch_all_true_is_ready() {
        let (tx, rx) = watch::channel(false);
        let _ = tx.send(true);
        let rxs = wrap([rx]);
        let status = wait_ready(&rxs, None, Duration::from_millis(100)).await;
        assert_eq!(status, ReadyStatus::Ready);
    }

    #[tokio::test]
    async fn warm_latch_every_worker_true_is_ready() {
        let (tx0, rx0) = watch::channel(false);
        let (tx1, rx1) = watch::channel(false);
        let _ = tx0.send(true);
        let _ = tx1.send(true);
        let rxs = wrap([rx0, rx1]);
        let status = wait_ready(&rxs, None, Duration::from_millis(100)).await;
        assert_eq!(status, ReadyStatus::Ready);
    }

    #[tokio::test]
    async fn closed_after_true_is_ready() {
        let (tx, rx) = watch::channel(false);
        let _ = tx.send(true);
        drop(tx);
        let rxs = wrap([rx]);
        let status = wait_ready(&rxs, None, Duration::from_millis(100)).await;
        assert_eq!(status, ReadyStatus::Ready);
    }

    #[tokio::test]
    async fn closed_before_true_is_crashed() {
        let (tx, rx) = watch::channel(false);
        drop(tx);
        let rxs = wrap([rx]);
        let status = wait_ready(&rxs, None, Duration::from_millis(100)).await;
        assert_eq!(status, ReadyStatus::Crashed);
    }

    #[tokio::test]
    async fn partial_workers_do_not_peek_ready() {
        let (tx0, rx0) = watch::channel(false);
        let (_tx1, rx1) = watch::channel(false);
        let _ = tx0.send(true);
        let rxs = wrap([rx0, rx1]);
        let status = wait_ready(&rxs, None, Duration::from_millis(10)).await;
        assert_eq!(status, ReadyStatus::Timeout);
    }

    #[tokio::test]
    async fn partial_workers_ready_after_second_signal() {
        let (tx0, rx0) = watch::channel(false);
        let (tx1, rx1) = watch::channel(false);
        let _ = tx0.send(true);
        let _tx0 = tx0;
        let rxs = wrap([rx0, rx1]);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            let _ = tx1.send(true);
        });
        let status = wait_ready(&rxs, None, Duration::from_millis(500)).await;
        assert_eq!(status, ReadyStatus::Ready);
    }

    #[tokio::test]
    async fn partial_workers_crashed_if_unsignaled_sender_dropped() {
        let (tx0, rx0) = watch::channel(false);
        let (tx1, rx1) = watch::channel(false);
        let _ = tx0.send(true);
        drop(tx1);
        let _tx0 = tx0;
        let rxs = wrap([rx0, rx1]);
        let status = wait_ready(&rxs, None, Duration::from_millis(100)).await;
        assert_eq!(status, ReadyStatus::Crashed);
    }

    #[tokio::test]
    async fn live_false_times_out() {
        let (_tx, rx) = watch::channel(false);
        let rxs = wrap([rx]);
        let status = wait_ready(&rxs, None, Duration::from_millis(10)).await;
        assert_eq!(status, ReadyStatus::Timeout);
    }

    #[tokio::test]
    async fn fallback_ready_when_signaled_after_delay() {
        let (tx, rx) = watch::channel(false);
        let rxs = wrap([rx]);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            let _ = tx.send(true);
        });
        let status = wait_ready(&rxs, None, Duration::from_millis(500)).await;
        assert_eq!(status, ReadyStatus::Ready);
    }
}
