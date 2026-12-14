use super::{Duration, PersistentProcessRegistry, PrincipalId, params, spawn_raw_stdin};

#[tokio::test]
async fn read_since_does_not_report_eof_while_stdout_is_backpressured() {
    use crate::engine::wasm::bindings::astrid::process1_1_0::host::{
        LogCursor, LogStream, OverflowPolicy,
    };

    let reg = PersistentProcessRegistry::new(tokio::runtime::Handle::current());
    let principal = PrincipalId::new("log-reader").unwrap();
    let (child, stdout, stderr, stdin, pid) =
        spawn_raw_stdin("head -c 4096 /dev/zero; read -r go; printf 'tail'");
    let mut spawn = params(&principal, "cap", child, stdout, stderr, pid, 8);
    spawn.stdin = Some(stdin);
    spawn.overflow = Some(OverflowPolicy::Backpressure);
    spawn.log_ring_bytes = Some(4096);
    let id = reg.spawn(spawn).expect("spawn");
    let read = |stream, cursor: &LogCursor| {
        reg.read_since(&id, &principal, "cap", stream, cursor, 4096)
            .expect("read selected stream")
    };
    let start = LogCursor { token: None };
    let initial = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let chunk = read(LogStream::Stdout, &start);
            if chunk.data.len() == 4096 {
                break chunk;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("stdout fills the ring before the child writes its tail");
    reg.write_stdin(&id, &principal, "cap", b"go\n")
        .await
        .expect("release the child to finish writing");
    reg.wait(&id, &principal, "cap", Duration::from_secs(5))
        .await
        .expect("wait for confirmed exit");
    tokio::time::timeout(Duration::from_secs(5), async {
        while !read(LogStream::Stderr, &start).drained_eof {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("stderr reaches EOF independently");
    assert_eq!(initial.data, vec![0; 4096]);
    assert!(!initial.drained_eof);
    let parked = read(LogStream::Stdout, &initial.next);
    assert!(parked.data.is_empty());
    assert!(!parked.drained_eof);

    reg.read_logs(&id, &principal, "cap").expect("drain ring");
    let tail = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let chunk = read(LogStream::Stdout, &initial.next);
            if chunk.drained_eof {
                break chunk;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("stdout reaches EOF after its remaining bytes fit");
    assert_eq!(tail.data, b"tail");
    assert_eq!(tail.bytes_dropped, 0);
    reg.release(&id, &principal, "cap").expect("release");
}
