//! Crash refinement at the containment journal publication boundary.

use crate::native_containment_policy::{Publication, publication_acknowledged};
use vstd::prelude::*;

verus! {

pub(super) enum PublicationCut {
    BeforeRename,
    DuringRenameOrBeforeDirectoryBarrier,
    AfterDirectoryBarrier,
}

/// The adapter must qualify these images for the actual control
/// filesystem. Absence and a committed header with no records differ.
pub(super) open spec fn qualified_image(
    cut: PublicationCut,
    predecessor: Option<Seq<u8>>,
    staged: Seq<u8>,
    recovered: Option<Seq<u8>>,
) -> bool {
    match cut {
        PublicationCut::BeforeRename => recovered == predecessor,
        PublicationCut::DuringRenameOrBeforeDirectoryBarrier =>
            recovered == predecessor || recovered == Some(staged),
        PublicationCut::AfterDirectoryBarrier => recovered == Some(staged),
    }
}

/// Classify cuts of the successful production trace by the callbacks
/// that have returned. The rename-in-flight cut also permits the successor.
pub(super) open spec fn publication_prefix_cut(completed: nat) -> PublicationCut {
    if completed < 2 {
        PublicationCut::BeforeRename
    } else if completed < 4 {
        PublicationCut::DuringRenameOrBeforeDirectoryBarrier
    } else {
        PublicationCut::AfterDirectoryBarrier
    }
}

/// Once a predecessor exists, no cut in a replacement can return
/// absence. An empty successor still carries the committed header.
pub(super) proof fn replacement_preserves_committed_name(
    completed: nat,
    predecessor: Seq<u8>,
    staged: Seq<u8>,
    recovered: Option<Seq<u8>>,
)
    requires
        completed <= 4,
        qualified_image(publication_prefix_cut(completed), Some(predecessor), staged, recovered),
    ensures
        recovered == Some(predecessor) || recovered == Some(staged),
        completed == 4 ==> recovered == Some(staged),
{
}

/// Bind the terminal cut to the exact successful trace suffix.
pub(super) proof fn acknowledged_image_survives<E>(
    before: Seq<Publication<E>>,
    after: Seq<Publication<E>>,
    staged_name: Seq<char>,
    live_name: Seq<char>,
    predecessor: Option<Seq<u8>>,
    staged: Seq<u8>,
    recovered: Option<Seq<u8>>,
)
    requires
        publication_acknowledged(before, staged_name, live_name, after),
        qualified_image(
            publication_prefix_cut((after.len() - before.len()) as nat),
            predecessor,
            staged,
            recovered,
        ),
    ensures
        after.len() == before.len() + 4,
        recovered == Some(staged),
{
}

}
