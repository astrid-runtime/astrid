//! Exact canonical-journal evidence for overlapping WAL replay.

use std::collections::BTreeSet;

use crate::storage_model::{ModelError, RootState};

use super::super::format::{DurableFrameRange, DurablePrefixEnd, read_frame_in_range};
use super::types::WalRootTransition;
use crate::engine::durable::roots::encode_root_record;
use crate::engine::durable::{
    DurableError, File, IdentityScheme, ROOT_FILE, ROOT_MAGIC, RecoveryLimits, io_error,
};

/// Only frames present when recovery began can corroborate a superseded WAL root.
/// The fold writes roots in WAL order. Advance monotonically so all lookups
/// together read at most one journal prefix and keep only one frame in memory.
pub(super) struct FoldedRoots {
    caught_up: BTreeSet<Vec<u8>>,
    journal: DurableFrameRange,
    next: DurablePrefixEnd,
}

impl FoldedRoots {
    pub(super) fn capture(roots: &File) -> Result<Self, DurableError> {
        let length = roots
            .metadata()
            .map_err(|e| io_error("measure folded root journal", e))?
            .len();
        let next = DurablePrefixEnd::exclusive(0);
        Ok(Self {
            caught_up: BTreeSet::new(),
            journal: DurableFrameRange::try_new(next, DurablePrefixEnd::exclusive(length))?,
            next,
        })
    }

    /// Once a WAL reaches the recovered head for an owner, all later entries
    /// for that owner follow ordinary CAS rules, even if replay advances it.
    pub(super) fn is_superseded(
        &mut self,
        roots: &mut File,
        transition: &WalRootTransition,
        actual: Option<RootState>,
        scheme: IdentityScheme,
        limits: RecoveryLimits,
    ) -> Result<bool, DurableError> {
        let replacement = transition.replacement();
        if actual == transition.expected() || actual == Some(replacement) {
            if !self.caught_up.contains(transition.principal()) {
                self.caught_up.insert(transition.principal().to_vec());
            }
            return Ok(false);
        }
        if actual.is_some_and(|root| root.generation > replacement.generation)
            && !self.caught_up.contains(transition.principal())
            && self.contains_next(roots, transition, scheme, limits)?
        {
            return Ok(true);
        }
        Err(ModelError::RootConflict {
            expected: transition.expected(),
            actual,
        }
        .into())
    }

    fn contains_next(
        &mut self,
        roots: &mut File,
        transition: &WalRootTransition,
        scheme: IdentityScheme,
        limits: RecoveryLimits,
    ) -> Result<bool, DurableError> {
        let encoded = encode_root_record(
            scheme,
            transition.principal(),
            transition.expected(),
            transition.replacement(),
        )?;
        while let Some((location, payload)) = read_frame_in_range(
            roots,
            ROOT_FILE,
            ROOT_MAGIC,
            limits,
            self.journal,
            self.next,
        )? {
            self.next = location.end()?;
            if payload == encoded {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::durable::format::append_frames;
    use crate::engine::durable::tests::{TEST_IDENTITY_SCHEME, limits, transaction};
    use crate::storage_model::{RootGeneration, RootState};

    #[test]
    fn canonical_evidence_cannot_rewind_an_owner_after_replay_advances_it() {
        let state = |generation, data: &[u8]| RootState {
            commit: transaction("alice", None, data).0,
            generation: RootGeneration::new(generation),
        };
        let r0 = state(0, b"zero");
        let r1 = state(1, b"one");
        let r2 = state(2, b"two");
        let older = WalRootTransition::new(b"alice".to_vec(), Some(r0), r1);
        let newer = WalRootTransition::new(b"alice".to_vec(), Some(r1), r2);
        let mut file = File::native(tempfile::tempfile().unwrap());
        let rows = [(None, r0), (Some(r0), r1)].map(|(prior, next)| {
            encode_root_record(TEST_IDENTITY_SCHEME, b"alice", prior, next).unwrap()
        });
        append_frames(&mut file, ROOT_MAGIC, &rows).unwrap();
        let mut folded = FoldedRoots::capture(&file).unwrap();
        let mut check = |transition, current| {
            folded.is_superseded(
                &mut file,
                transition,
                Some(current),
                TEST_IDENTITY_SCHEME,
                limits(),
            )
        };
        assert!(!check(&older, r1).unwrap());
        assert!(!check(&newer, r1).unwrap());
        assert!(
            matches!(check(&older, r2), Err(DurableError::Model(ModelError::RootConflict {
            expected: Some(expected), actual: Some(actual)
        })) if expected == r0 && actual == r2)
        );
    }

    #[test]
    fn matches_the_exact_record_once_within_the_original_journal() {
        let state = |generation, data: &[u8]| RootState {
            commit: transaction("alice", None, data).0,
            generation: RootGeneration::new(generation),
        };
        let prior = state(0, b"first");
        let next = state(1, b"second");
        let alternate = state(0, b"other first");
        let encode = |owner: &[u8], prior, next| {
            encode_root_record(TEST_IDENTITY_SCHEME, owner, prior, next).unwrap()
        };
        let mut file = File::native(tempfile::tempfile().unwrap());
        append_frames(
            &mut file,
            ROOT_MAGIC,
            &[
                encode(b"alice", None, prior),
                encode(b"alice", Some(prior), next),
            ],
        )
        .unwrap();
        for (owner, expected, replacement) in [
            (b"other".as_slice(), Some(prior), next),
            (b"alice", Some(alternate), next),
            (b"alice", Some(prior), state(1, b"other second")),
        ] {
            let mut folded = FoldedRoots::capture(&file).unwrap();
            let wal = WalRootTransition::new(owner.to_vec(), expected, replacement);
            assert!(
                !folded
                    .contains_next(&mut file, &wal, TEST_IDENTITY_SCHEME, limits())
                    .unwrap()
            );
        }
        let wal = WalRootTransition::new(b"alice".to_vec(), Some(prior), next);
        let mut folded = FoldedRoots::capture(&file).unwrap();
        assert!(
            folded
                .contains_next(&mut file, &wal, TEST_IDENTITY_SCHEME, limits())
                .unwrap()
        );
        append_frames(
            &mut file,
            ROOT_MAGIC,
            &[encode(b"alice", Some(prior), next)],
        )
        .unwrap();
        assert!(
            !folded
                .contains_next(&mut file, &wal, TEST_IDENTITY_SCHEME, limits())
                .unwrap()
        );
    }
}
