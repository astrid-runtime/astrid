//! Apply a single admitted grant to the selected profile file.
use vstd::prelude::*;

verus! {

/// Read and write the same selected target. The mutation receives the exact
/// requested capsule, and persistence receives exactly the changed profile.
pub(super) fn apply<T, C, P, L, M, S>(
    target: &T,
    capsule: C,
    load: L,
    change: M,
    save: S,
) -> (out: Option<bool>)
    where L: FnOnce(&T) -> Option<P>,
          M: FnOnce(P, C) -> Option<(P, bool)>,
          S: FnOnce(&T, &P) -> Option<()>,
    requires
        load.requires((target,)),
        forall|p: P| #[trigger] change.requires((p, capsule)),
        forall|p: &P| #[trigger] save.requires((target, p)),
    ensures
        out == Some(false) ==> exists|p: P, q: P|
            #[trigger] load.ensures((target,), Some(p))
            && #[trigger] change.ensures((p, capsule), Some((q, false))),
        out == Some(true) ==> exists|p: P, q: P|
            #[trigger] load.ensures((target,), Some(p))
            && #[trigger] change.ensures((p, capsule), Some((q, true)))
            && save.ensures((target, &q), Some(())),
        out.is_none() ==> load.ensures((target,), None)
            || (exists|p: P| #[trigger] load.ensures((target,), Some(p))
                && change.ensures((p, capsule), None))
            || (exists|p: P, q: P| #[trigger] load.ensures((target,), Some(p))
                && #[trigger] change.ensures((p, capsule), Some((q, true)))
                && save.ensures((target, &q), None)),
{
    let profile = load(target)?;
    let (profile, changed) = change(profile, capsule)?;
    if changed {
        save(target, &profile)?;
    }
    Some(changed)
}

}
