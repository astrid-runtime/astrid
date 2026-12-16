//! The name-selection step of recovering an acknowledged journal through reclaim.
use vstd::prelude::*;

use crate::hosted_volume_reclaim_region::{RecoveryArtifact, select_artifact};

verus! {

pub(crate) enum Image {
    Missing,
    Incomplete,
    Original,
    Rebuilt,
}

pub(crate) enum Cut {
    BuildStaging,
    UnixReplace,
    WindowsDetachOrRestore,
    WindowsInstall,
    ActiveNameSynced,
}

pub(crate) struct Names {
    pub active: Image,
    pub previous: Image,
    pub staging: Image,
}

impl Image {
    pub open spec fn complete(self) -> bool {
        self is Original || self is Rebuilt
    }
}

// Filesystem premises for a *recovered* namespace. For an interrupted
// metadata operation, either endpoint may survive. Detach and install
// are separate operations, and an incomplete staging file can persist.
pub(crate) open spec fn recovered_names(cut: Cut, names: Names) -> bool {
    match cut {
        Cut::BuildStaging => names.active is Original,
        Cut::UnixReplace => names.active.complete(),
        Cut::WindowsDetachOrRestore =>
            names.active is Original || (names.active is Missing && names.previous is Original),
        Cut::WindowsInstall =>
            names.active is Rebuilt || (names.active is Missing && names.previous is Original),
        Cut::ActiveNameSynced => names.active.complete(),
    }
}

pub(crate) open spec fn selected_image(names: Names, selected: RecoveryArtifact) -> Image {
    match selected {
        RecoveryArtifact::Active => names.active,
        RecoveryArtifact::Previous => names.previous,
        RecoveryArtifact::Temporary => names.staging,
        RecoveryArtifact::Create => Image::Missing,
    }
}

/// For each modeled cut, the production selector reaches a complete image.
/// The caller must establish the namespace premises and that both complete
/// images represent the same acknowledged journal and reachable objects.
pub(crate) proof fn select_complete_image(cut: Cut, names: Names, selected: RecoveryArtifact)
    requires recovered_names(cut, names),
        (selected is Active) == !(names.active is Missing),
        (selected is Previous) == (names.active is Missing && !(names.previous is Missing)),
    ensures selected_image(names, selected).complete(),
{
    match cut {
        Cut::BuildStaging | Cut::UnixReplace | Cut::ActiveNameSynced => {
            assert(selected is Active);
        },
        Cut::WindowsDetachOrRestore | Cut::WindowsInstall => {
            if names.active is Missing {
                assert(selected is Previous);
            } else {
                assert(selected is Active);
            }
        },
    }
}

pub(crate) fn select_after_cut(
    Ghost(cut): Ghost<Cut>,
    Ghost(names): Ghost<Names>,
    active: bool,
    previous: bool,
    staging: bool,
) -> (selected: RecoveryArtifact)
    requires recovered_names(cut, names),
        active == !(names.active is Missing),
        previous == (!active && !(names.previous is Missing)),
        staging == (!active && !previous && !(names.staging is Missing)),
    ensures selected_image(names, selected).complete(),
{
    let selected = select_artifact(active, previous, staging);
    proof { select_complete_image(cut, names, selected); }
    selected
}

/// Reduce the recovery obligation to the two durable images, even when
/// compaction changes physical offsets. The recovery certificate is a
/// relation over logical roots and the reachable object bytes.
pub(crate) proof fn preserves_acknowledged_journal<K, J, O>(
    cut: Cut,
    names: Names,
    selected: RecoveryArtifact,
    roots: Map<K, J>,
    objects: O,
    certifies: spec_fn(Image, Map<K, J>, O) -> bool,
)
    requires
        recovered_names(cut, names),
        (selected is Active) == !(names.active is Missing),
        (selected is Previous) == (names.active is Missing && !(names.previous is Missing)),
        certifies(Image::Original, roots, objects),
        certifies(Image::Rebuilt, roots, objects),
    ensures certifies(selected_image(names, selected), roots, objects),
{
    select_complete_image(cut, names, selected);
    match selected_image(names, selected) {
        Image::Original | Image::Rebuilt => {},
        _ => assert(false),
    }
}

/// Existing-canonical open accepts only the active name. During a Windows
/// cut with a detached active name, the predecessor remains the recovery
/// witness even though that entry point must withhold service.
pub(crate) proof fn canonical_open_cut(cut: Cut, names: Names)
    requires recovered_names(cut, names),
    ensures
        !(names.active is Missing) ==> names.active.complete(),
        names.active is Missing ==> names.previous is Original,
{
    match cut {
        Cut::BuildStaging | Cut::UnixReplace | Cut::ActiveNameSynced => {},
        Cut::WindowsDetachOrRestore | Cut::WindowsInstall => {},
    }
}

/// The source and rebuilt containers can have different physical layouts.
/// Replay consumes the logical journal and arena streams, which the copy
/// must preserve byte for byte at their original region addresses.
pub(crate) struct JournalRegions {
    pub journal: Seq<u8>,
    pub arena: Seq<u8>,
}

pub(crate) proof fn certificates_follow_region_copy<Key, Root, Objects>(
    original: JournalRegions,
    rebuilt: JournalRegions,
    roots: Map<Key, Root>,
    objects: Objects,
    recovers: spec_fn(Seq<u8>, Seq<u8>, Map<Key, Root>, Objects) -> bool,
)
    requires
        rebuilt.journal =~= original.journal,
        rebuilt.arena =~= original.arena,
        recovers(original.journal, original.arena, roots, objects),
    ensures recovers(rebuilt.journal, rebuilt.arena, roots, objects),
{
    assert(rebuilt.journal == original.journal);
    assert(rebuilt.arena == original.arena);
}

/// Compose logical region equality with the same artifact choice used by
/// ordinary hosted volume open. An incomplete staging image carries no
/// recovery certificate, so selecting it cannot satisfy this theorem.
pub(crate) proof fn recover_copied_journal<Key, Root, Objects>(
    cut: Cut,
    names: Names,
    selected: RecoveryArtifact,
    original: JournalRegions,
    rebuilt: JournalRegions,
    roots: Map<Key, Root>,
    objects: Objects,
    recovers: spec_fn(Seq<u8>, Seq<u8>, Map<Key, Root>, Objects) -> bool,
)
    requires
        recovered_names(cut, names),
        (selected is Active) == !(names.active is Missing),
        (selected is Previous) == (names.active is Missing && !(names.previous is Missing)),
        rebuilt.journal =~= original.journal,
        rebuilt.arena =~= original.arena,
        recovers(original.journal, original.arena, roots, objects),
    ensures
        match selected_image(names, selected) {
            Image::Original => recovers(original.journal, original.arena, roots, objects),
            Image::Rebuilt => recovers(rebuilt.journal, rebuilt.arena, roots, objects),
            _ => false,
        },
{
    certificates_follow_region_copy(original, rebuilt, roots, objects, recovers);
    select_complete_image(cut, names, selected);
}

}
