//! Exact canonical-journal evidence for overlapping WAL replay.

use std::collections::{BTreeMap, BTreeSet};

use crate::storage_model::{ModelError, RootState};

use super::super::format::{DurableFrameRange, DurablePrefixEnd, read_frame_in_range};
use super::root_history::{BoundJournal, ReplayError};
use crate::engine::durable::{
    DurableError, File, IdentityScheme, ROOT_FILE, ROOT_MAGIC, RecoveryLimits, io_error,
};

/// Only frames present when recovery began can corroborate a superseded WAL root.
/// The fold writes roots in WAL order. Advance monotonically so all lookups
/// together read at most one journal prefix and keep only one frame in memory.
pub(super) struct FoldedRoots<P> {
    caught_up: BTreeSet<P>,
    captured_end: DurablePrefixEnd,
    next: u64,
}

impl<P: Ord + Clone> FoldedRoots<P> {
    pub(super) fn capture(roots: &File) -> Result<Self, DurableError> {
        let length = roots
            .metadata()
            .map_err(|e| io_error("measure folded root journal", e))?
            .len();
        Ok(Self {
            caught_up: BTreeSet::new(),
            captured_end: DurablePrefixEnd::exclusive(length),
            next: 0,
        })
    }

    /// Once a WAL reaches the recovered head for an owner, all later entries
    /// for that owner follow ordinary CAS rules, even if replay advances it.
    pub(super) fn is_superseded(
        &mut self,
        roots: &mut File,
        bound: &BoundJournal<'_, P>,
        history: &BTreeMap<P, (RootState, u64)>,
        scheme: IdentityScheme,
        limits: RecoveryLimits,
    ) -> Result<bool, DurableError> {
        let mut reader = RootFrames { roots, limits };
        bound
            .historical(
                history,
                &mut self.caught_up,
                &mut reader,
                &mut self.next,
                self.captured_end.get(),
                scheme.into(),
            )
            .map_err(|error| match error {
                ReplayError::Encoding => DurableError::EncodingOverflow,
                ReplayError::Media(error) => error,
                ReplayError::Conflict(actual) => ModelError::RootConflict {
                    expected: bound.expected(),
                    actual,
                }
                .into(),
            })
    }

    #[cfg(test)]
    fn contains_next(
        &mut self,
        roots: &mut File,
        encoded: &[u8],
        limits: RecoveryLimits,
    ) -> Result<bool, DurableError> {
        let end = self.captured_end.get();
        let mut reader = RootFrames { roots, limits };
        super::folded_scan::find(&mut reader, &mut self.next, end, encoded)
    }
}

struct RootFrames<'a> {
    roots: &'a mut File,
    limits: RecoveryLimits,
}

impl super::folded_scan::Reader for RootFrames<'_> {
    type Error = DurableError;

    fn read(&mut self, at: u64, end: u64) -> Result<Option<(u64, Vec<u8>)>, DurableError> {
        let range = DurableFrameRange::prefix(DurablePrefixEnd::exclusive(end));
        let frame = read_frame_in_range(
            self.roots,
            ROOT_FILE,
            ROOT_MAGIC,
            self.limits,
            range,
            DurablePrefixEnd::exclusive(at),
        )
        .map(|record| record.map(|(_, bytes)| bytes));
        super::folded_scan::advance(at, end, frame).map_err(|error| match error {
            super::folded_scan::ReadError::Media(e) => e,
            super::folded_scan::ReadError::Extent => DurableError::Corrupt {
                file: ROOT_FILE,
                offset: at,
                detail: "folded root frame does not fit the captured journal",
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::durable::format::append_frames;
    use crate::engine::durable::roots::encode_root_record;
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
        let bind = |prior, next| {
            BoundJournal::bind(
                b"alice",
                Some(prior),
                next,
                0,
                |_| Some("alice"),
                |name| name.as_bytes().to_vec(),
            )
            .unwrap()
        };
        let older = bind(r0, r1);
        let newer = bind(r1, r2);
        let mut file = File::native(tempfile::tempfile().unwrap());
        let rows = [(None, r0), (Some(r0), r1)].map(|(prior, next)| {
            encode_root_record(TEST_IDENTITY_SCHEME, b"alice", prior, next).unwrap()
        });
        append_frames(&mut file, ROOT_MAGIC, &rows).unwrap();
        let ahead = BTreeMap::from([("alice", (r2, 0))]);
        let mut historical = FoldedRoots::capture(&file).unwrap();
        assert!(
            historical
                .is_superseded(&mut file, &older, &ahead, TEST_IDENTITY_SCHEME, limits())
                .unwrap()
        );
        assert!(historical.caught_up.is_empty());
        let mut folded = FoldedRoots::<&str>::capture(&file).unwrap();
        let mut check = |transition, current| {
            folded.is_superseded(
                &mut file,
                transition,
                &BTreeMap::from([("alice", (current, 0))]),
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
            let mut folded = FoldedRoots::<&str>::capture(&file).unwrap();
            let wal = encode(owner, expected, replacement);
            assert!(!folded.contains_next(&mut file, &wal, limits()).unwrap());
        }
        let wal = encode(b"alice", Some(prior), next);
        let mut folded = FoldedRoots::<&str>::capture(&file).unwrap();
        assert!(folded.contains_next(&mut file, &wal, limits()).unwrap());
        append_frames(
            &mut file,
            ROOT_MAGIC,
            &[encode(b"alice", Some(prior), next)],
        )
        .unwrap();
        assert!(!folded.contains_next(&mut file, &wal, limits()).unwrap());
    }
}
