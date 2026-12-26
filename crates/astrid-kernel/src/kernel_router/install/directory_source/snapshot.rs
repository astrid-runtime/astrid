//! Keep the read manifest and its exact staging owner together.
use vstd::prelude::*;

verus! {

pub(super) struct SelectedTree<Guard, Manifest> {
    pub(super) guard: Guard,
    pub(super) manifest: Manifest,
}

pub(super) fn read_manifest<Guard, Manifest, Error, Read>(
    guard: Guard,
    read: Read,
) -> (out: Result<SelectedTree<Guard, Manifest>, Error>)
    where Read: FnOnce(&Guard) -> Result<Manifest, Error>,
    requires read.requires((&guard,)),
    ensures match out {
        Ok(tree) => tree.guard == guard && read.ensures((&guard,), Ok(tree.manifest)),
        Err(error) => read.ensures((&guard,), Err(error)),
    },
{
    match read(&guard) {
        Ok(manifest) => Ok(SelectedTree { guard, manifest }),
        Err(error) => Err(error),
    }
}

}
