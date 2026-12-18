//! Select the first arena and journal pair that validates together.
use vstd::prelude::*;

verus! {
pub(super) fn find_pair<A:Copy,J:Copy,Check:Fn(A,J)->bool>(
    arenas:&[A],journals:&[J],check:Check,
) -> (out:Option<(A,J)>)
    requires forall|a:A,j:J|
        arenas@.contains(a) && journals@.contains(j) ==> #[trigger] check.requires((a,j)),
    ensures
        out matches Some((arena,journal)) ==>
            arenas@.contains(arena) && journals@.contains(journal) && check.ensures((arena,journal),true),
        out.is_none() ==> forall|a:int,j:int| 0<=a<arenas.len() && 0<=j<journals.len()
            ==> #[trigger] check.ensures((arenas@[a],journals@[j]),false),
{
    let mut i=0usize;
    while i<arenas.len()
        invariant i<=arenas.len(),
            forall|a:A,j:J| arenas@.contains(a) && journals@.contains(j) ==> #[trigger] check.requires((a,j)),
            forall|a:int,j:int| 0<=a<i && 0<=j<journals.len()
                ==> #[trigger] check.ensures((arenas@[a],journals@[j]),false),
        decreases arenas.len()-i,
    {
        let arena=arenas[i];
        assert(arenas@.contains(arena));
        let mut j=0usize;
        while j<journals.len()
            invariant i<arenas.len(),arena==arenas@[i as int],arenas@.contains(arena),j<=journals.len(),
                forall|a:A,k:J| arenas@.contains(a) && journals@.contains(k) ==> #[trigger] check.requires((a,k)),
                forall|a:int,k:int| 0<=a<i && 0<=k<journals.len()
                    ==> #[trigger] check.ensures((arenas@[a],journals@[k]),false),
                forall|k:int| 0<=k<j ==> #[trigger] check.ensures((arena,journals@[k]),false),
            decreases journals.len()-j,
        {
            let journal=journals[j];
            assert(journals@.contains(journal));
            if check(arena,journal) {
                return Some((arena,journal));
            }
            j+=1;
        }
        assert forall|a:int,k:int| 0<=a<=i && 0<=k<journals.len()
            implies #[trigger] check.ensures((arenas@[a],journals@[k]),false) by {
            if a==i {
                assert(check.ensures((arena,journals@[k]),false));
            }
        }
        i+=1;
    }
    None
}
}
