//! Terminal reads return the same owned state carried through retry attempts.
use super::read_admission::{self, Attempt};
use crate::storage_model::ObjectId;

#[test]
fn retry_returns_the_terminal_owned_resources() {
    let id = ObjectId::new([7; 32]);
    let (state, record) = read_admission::read_until_current_state(
        &3_u64,
        id,
        vec![10_u8, 20, 30],
        |state, _, _| Ok::<_, ()>((state, None::<u8>)),
        |mut state: Vec<u8>, _, _| {
            let next = state.pop().unwrap();
            let attempt = if next == 30 {
                Attempt::Retry
            } else {
                Attempt::Found(next)
            };
            Ok::<_, ()>((state, attempt))
        },
    )
    .unwrap();
    assert_eq!(record, Some(20));
    assert_eq!(state, [10]);
}

#[test]
fn cache_hit_returns_resources_without_running_a_decode() {
    let id = ObjectId::new([8; 32]);
    let (state, record) = read_admission::read_until_current_state(
        &3_u64,
        id,
        vec![10_u8, 20],
        |state, _, _| Ok::<_, ()>((state, Some(99_u8))),
        |_: Vec<u8>, _, _| -> Result<(Vec<u8>, Attempt<u8>), ()> {
            panic!("a cache hit must not decode or consume resources")
        },
    )
    .unwrap();
    assert_eq!(record, Some(99));
    assert_eq!(state, [10, 20]);
}

#[test]
fn missing_snapshot_returns_resources_without_decoding_or_retaining() {
    let snapshot = super::ReadSnapshot {
        id: ObjectId::new([9; 32]),
        generation: 4,
        pending: None,
        location: None,
    };
    let (state, attempt) = read_admission::attempt_snapshot_state(
        &3_u64,
        vec![10_u8, 20],
        snapshot,
        |_: Vec<u8>, _, _, _| -> Result<(_, Option<crate::storage_model::ObjectRecord>), ()> {
            panic!("missing location must not decode")
        },
        |_, _, _, _| -> Result<Option<u8>, ()> { panic!("missing record must not be retained") },
    )
    .unwrap();
    assert!(matches!(attempt, Attempt::Missing));
    assert_eq!(state, [10, 20]);
}
