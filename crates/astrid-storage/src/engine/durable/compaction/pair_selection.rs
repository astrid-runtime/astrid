//! Select the first arena and journal pair that validates together.
use vstd::prelude::*;

verus! {
pub(super) fn find_pair<A:Copy,J:Copy,Check:Fn(A,J)->bool>(
    arenas:&[A],journals:&[J],check:Check,
) -> (out:Option<(A,J)>)
    requires forall|a:A,j:J|
        arenas@.contains(a) && journals@.contains(j) ==> #[trigger] check.requires((a,j)),
    ensures out matches Some((arena,journal)) ==>
        arenas@.contains(arena) && journals@.contains(journal) && check.ensures((arena,journal),true),
{
    let mut i=0usize;
    while i<arenas.len()
        invariant i<=arenas.len(),
            forall|a:A,j:J| arenas@.contains(a) && journals@.contains(j) ==> #[trigger] check.requires((a,j)),
        decreases arenas.len()-i,
    {
        let arena=arenas[i];
        assert(arenas@.contains(arena));
        let mut j=0usize;
        while j<journals.len()
            invariant i<arenas.len(),arena==arenas@[i as int],arenas@.contains(arena),j<=journals.len(),
                forall|a:A,k:J| arenas@.contains(a) && journals@.contains(k) ==> #[trigger] check.requires((a,k)),
            decreases journals.len()-j,
        {
            let journal=journals[j];
            assert(journals@.contains(journal));
            if check(arena,journal) {
                return Some((arena,journal));
            }
            j+=1;
        }
        i+=1;
    }
    None
}
}
