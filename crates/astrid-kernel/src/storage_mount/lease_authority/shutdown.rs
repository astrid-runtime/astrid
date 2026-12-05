//! Seal the complete mount snapshot before handing it to async retirement.
use vstd::prelude::*;

verus! {

/// Seal exactly the mounts returned by the kernel's snapshot adapter.
pub(crate) fn select_and_seal<K, L, Snapshot: FnOnce(K) -> Vec<L>, Seal: Fn(&L)>(
    kernel: K,
    snapshot: Snapshot,
    seal: Seal,
) -> (sealed: Vec<L>)
    requires
        snapshot.requires((kernel,)),
        forall|leases: Vec<L>, i: int| snapshot.ensures((kernel,), leases)
            && 0 <= i < leases@.len() ==> seal.requires((&leases[i],)),
    ensures
        exists|leases: Vec<L>| snapshot.ensures((kernel,), leases) && sealed@ == leases@,
        forall|i: int| 0 <= i < sealed@.len() ==> seal.ensures((&sealed[i],), ()),
{
    let leases = snapshot(kernel);
    let ghost selected = leases;
    let sealed = seal_snapshot(leases, seal);
    assert(snapshot.ensures((kernel,), selected) && sealed@ == selected@);
    sealed
}

#[expect(clippy::arithmetic_side_effects, reason = "Verus checks the cursor remains below the snapshot length")]
pub(crate) fn seal_snapshot<L, Seal: Fn(&L)>(
    leases: Vec<L>,
    seal: Seal,
) -> (sealed: Vec<L>)
    requires forall|i: int| 0 <= i < leases@.len() ==> seal.requires((&leases[i],)),
    ensures
        sealed@ == leases@,
        forall|i: int| 0 <= i < sealed@.len() ==> seal.ensures((&sealed[i],), ()),
{
    let mut i = 0;
    while i < leases.len()
        invariant
            0 <= i <= leases@.len(),
            forall|j: int| 0 <= j < leases@.len() ==> seal.requires((&leases[j],)),
            forall|j: int| 0 <= j < i ==> seal.ensures((&leases[j],), ()),
        decreases leases@.len() - i,
    {
        seal(&leases[i]);
        i += 1;
    }
    leases
}

}
