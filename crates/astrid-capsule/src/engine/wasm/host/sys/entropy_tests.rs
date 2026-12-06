//! The guest-facing entropy import uses the checked length for its OS read.

use super::*;
use crate::engine::wasm::bindings::astrid::sys::host::Host as SysHost;
use crate::engine::wasm::test_fixtures::minimal_host_state;

#[tokio::test]
async fn random_bytes_returns_exact_bounded_length() {
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    for requested in [0, 1, 4096] {
        let bytes = state.random_bytes(requested).expect("OS CSPRNG available");
        assert_eq!(bytes.len() as u64, requested);
    }
    for requested in [4097, u64::MAX] {
        assert!(matches!(
            state.random_bytes(requested),
            Err(ErrorCode::TooLarge)
        ));
    }
}
