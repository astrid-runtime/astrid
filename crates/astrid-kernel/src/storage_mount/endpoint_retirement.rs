//! Observe Windows endpoint retirement after the listener and connections drain.

use std::{io, path::Path, time::Duration};

use astrid_core::local_transport;

/// Tokio can finish dropping a pipe before the IOCP cancellation completion
/// releases the last native handle. Give that completion a bounded window
/// without holding the mount reservation mutex. The caller still checks the
/// selected endpoint under the mutex before removing its lease.
pub(super) async fn wait_until_absent(path: &Path) -> io::Result<()> {
    wait_for_probe(|| {
        let endpoint = path.to_owned();
        async move {
            tokio::task::spawn_blocking(move || local_transport::endpoint_is_present(&endpoint))
                .await
                .map_err(io::Error::other)?
        }
    })
    .await
}

async fn wait_for_probe<F>(probe: impl Fn() -> F) -> io::Result<()>
where
    F: std::future::Future<Output = io::Result<bool>>,
{
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if super::lease_authority::retirement::endpoint_absent(probe().await)? {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "Windows mount pipe remains present after listener and connection drain",
        )
    })?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn probe_error_stops_the_wait_without_retry() {
        let calls = std::cell::Cell::new(0);
        let err = wait_for_probe(|| {
            calls.set(calls.get() + 1);
            std::future::ready(Err(io::Error::from(io::ErrorKind::PermissionDenied)))
        })
        .await
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(calls.get(), 1);
    }

    #[tokio::test]
    async fn live_endpoint_times_out_without_removing_the_endpoint() {
        let work = tempfile::tempdir().unwrap();
        let endpoint = work.path().join("callback");
        let listener = local_transport::bind(&endpoint).unwrap();

        let error = wait_until_absent(&endpoint).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(local_transport::endpoint_is_present(&endpoint).unwrap());

        drop(listener);
        wait_until_absent(&endpoint).await.unwrap();
    }

    #[tokio::test]
    async fn waits_for_the_endpoint_owner_to_close() {
        let work = tempfile::tempdir().unwrap();
        let endpoint = work.path().join("callback");
        let listener = local_transport::bind(&endpoint).unwrap();
        assert!(local_transport::endpoint_is_present(&endpoint).unwrap());

        let waiter = wait_until_absent(&endpoint);
        tokio::pin!(waiter);
        tokio::select! {
            biased;
            result = &mut waiter => panic!("live endpoint was treated as retired: {result:?}"),
            () = tokio::time::sleep(Duration::from_millis(75)) => {},
        }

        drop(listener);
        waiter.await.unwrap();
        assert!(!local_transport::endpoint_is_present(&endpoint).unwrap());
    }
}
