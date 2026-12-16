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

}
