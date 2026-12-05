//! Keep a KV commit's target owner paired with the root returned by the engine.
use std::borrow::Borrow;

use crate::engine::{KvProjectionEngine, KvProjectionError, RootTransaction};
use crate::storage_model::{ModelError, ObjectId, RootGeneration, RootState};
use crate::{StorageError, StorageResult};

/// Reject a crossed owner before an engine can commit or publish a checkpoint cache.
pub(super) fn require_owner<P: PartialEq, A: Borrow<P>>(
    admitted: A,
    transaction: &P,
) -> StorageResult<()> {
    if admitted.borrow() != transaction {
        return Err(StorageError::Internal(
            "KV transaction owner differs from admitted owner".to_owned(),
        ));
    }
    Ok(())
}

pub(super) enum CommitResult<P> {
    Published { owner: P, root: RootState },
    Retry,
}

fn validate_root(
    expected: Option<RootState>,
    commit: ObjectId,
    root: RootState,
) -> Result<RootState, KvProjectionError> {
    if root.commit != commit {
        return Err(KvProjectionError::Engine(
            "KV engine returned a root for a different commit".to_owned(),
        ));
    }
    let generation = match expected {
        Some(prior) => prior.generation.checked_next(),
        None => Some(RootGeneration::INITIAL),
    };
    if Some(root.generation) != generation {
        return Err(KvProjectionError::Engine(
            "KV engine returned a root with an unexpected generation".to_owned(),
        ));
    }
    Ok(root)
}

/// Capture the transaction's owner and commit before handing it to the engine.
/// Only a root conflict asks the caller to prepare again against a fresh header.
/// A nonconforming engine may publish a root before returning a mismatched success
/// receipt. That case returns an error without confirming or rolling back the write.
pub(super) fn commit<P: Clone, E: KvProjectionEngine<P>>(
    engine: &E,
    transaction: RootTransaction<P>,
) -> Result<CommitResult<P>, KvProjectionError> {
    let owner = transaction.principal().clone();
    let expected = transaction.expected();
    let commit = transaction.commit();
    match engine.commit_kv_root(transaction) {
        Ok(outcome) => Ok(CommitResult::Published {
            owner,
            root: validate_root(expected, commit, outcome.root())?,
        }),
        Err(KvProjectionError::Model(ModelError::RootConflict { .. })) => Ok(CommitResult::Retry),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::RootSnapshot;
    use crate::storage_model::{ObjectRecord, RootGeneration};

    struct FakeEngine {
        returned: Result<crate::engine::CommitOutcome, KvProjectionError>,
    }

    impl KvProjectionEngine<String> for FakeEngine {
        fn identify_kv_object(&self, _: &ObjectRecord) -> ObjectId {
            unreachable!("only commit is exercised")
        }

        fn current_kv_root(&self, _: &String) -> Result<Option<RootState>, KvProjectionError> {
            unreachable!("only commit is exercised")
        }

        fn load_kv_object(&self, _: ObjectId) -> Result<Option<ObjectRecord>, KvProjectionError> {
            unreachable!("only commit is exercised")
        }

        fn snapshot_kv_root(&self, _: &String) -> Result<Option<RootSnapshot>, KvProjectionError> {
            unreachable!("only commit is exercised")
        }

        fn commit_kv_root(
            &self,
            _: RootTransaction<String>,
        ) -> Result<crate::engine::CommitOutcome, KvProjectionError> {
            self.returned.clone()
        }

        fn flush_kv(&self) -> Result<(), KvProjectionError> {
            unreachable!("only commit is exercised")
        }
    }

    fn transaction(commit: ObjectId) -> RootTransaction<String> {
        RootTransaction::new("alice".to_owned(), None, commit, Vec::new())
    }

    #[test]
    fn commit_receipt_binds_owner_and_rejects_mismatched_root() {
        let expected = ObjectId::new([1; 32]);
        let wrong = RootState {
            generation: RootGeneration::INITIAL,
            commit: ObjectId::new([2; 32]),
        };
        let fake = FakeEngine {
            returned: Ok(crate::engine::CommitOutcome::for_test(wrong)),
        };
        assert!(matches!(
            commit(&fake, transaction(expected)),
            Err(KvProjectionError::Engine(_))
        ));

        let right = RootState {
            commit: expected,
            ..wrong
        };
        let fake = FakeEngine {
            returned: Ok(crate::engine::CommitOutcome::for_test(right)),
        };
        assert!(matches!(
            commit(&fake, transaction(expected)),
            Ok(CommitResult::Published { owner, root }) if owner == "alice" && root == right
        ));
    }

    #[test]
    fn commit_receipt_rejects_wrong_generation() {
        let commit_id = ObjectId::new([1; 32]);
        let fake = FakeEngine {
            returned: Ok(crate::engine::CommitOutcome::for_test(RootState {
                generation: RootGeneration::new(9),
                commit: commit_id,
            })),
        };
        assert!(matches!(
            commit(&fake, transaction(commit_id)),
            Err(KvProjectionError::Engine(_))
        ));
    }

    #[test]
    fn commit_receipt_advances_an_existing_generation_exactly_once() {
        let commit_id = ObjectId::new([3; 32]);
        let prior = RootState {
            generation: RootGeneration::new(4),
            commit: ObjectId::new([2; 32]),
        };
        for (generation, accepted) in [(4, false), (5, true), (6, false)] {
            let returned = RootState {
                generation: RootGeneration::new(generation),
                commit: commit_id,
            };
            let fake = FakeEngine {
                returned: Ok(crate::engine::CommitOutcome::for_test(returned)),
            };
            let transaction =
                RootTransaction::new("alice".to_owned(), Some(prior), commit_id, Vec::new());
            let result = commit(&fake, transaction);
            if accepted {
                assert!(matches!(
                    result,
                    Ok(CommitResult::Published { owner, root })
                        if owner == "alice" && root == returned
                ));
            } else {
                assert!(
                    matches!(result, Err(KvProjectionError::Engine(_))),
                    "generation {generation}"
                );
            }
        }
    }

    #[test]
    fn commit_receipt_refuses_a_different_admitted_owner() {
        assert!(require_owner("alice", &"alice").is_ok());
        assert!(matches!(
            require_owner("alice", &"bob"),
            Err(StorageError::Internal(_))
        ));
    }

    #[test]
    fn commit_receipt_retries_only_root_conflict() {
        let target = ObjectId::new([1; 32]);
        let fake = FakeEngine {
            returned: Err(KvProjectionError::Model(ModelError::RootConflict {
                expected: None,
                actual: None,
            })),
        };
        assert!(matches!(
            commit(&fake, transaction(target)),
            Ok(CommitResult::Retry)
        ));

        let fake = FakeEngine {
            returned: Err(KvProjectionError::Model(ModelError::ArithmeticOverflow)),
        };
        assert!(matches!(
            commit(&fake, transaction(target)),
            Err(KvProjectionError::Model(ModelError::ArithmeticOverflow))
        ));
    }
}
