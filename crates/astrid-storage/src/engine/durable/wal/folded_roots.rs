//! Exact canonical-journal evidence for overlapping WAL replay.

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
            journal: DurableFrameRange::try_new(next, DurablePrefixEnd::exclusive(length))?,
            next,
        })
    }

    pub(super) fn contains_next(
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
