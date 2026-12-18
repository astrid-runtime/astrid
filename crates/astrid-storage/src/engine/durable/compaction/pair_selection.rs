//! Select the first arena and journal pair that validates together.
use vstd::prelude::*;

verus! {
/// The native rename sequence following publication of a durable intent.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum PromotionStep {
    BackupArena,
    PromoteArena,
    BackupJournal,
    PromoteJournal,
}

pub(super) fn promotion_step(index:usize) -> (step:Option<PromotionStep>)
    ensures
        index==0 ==> step==Some(PromotionStep::BackupArena),
        index==1 ==> step==Some(PromotionStep::PromoteArena),
        index==2 ==> step==Some(PromotionStep::BackupJournal),
        index==3 ==> step==Some(PromotionStep::PromoteJournal),
        index>=4 ==> step.is_none(),
        step matches Some(action) ==>
            move_replacement(action,replacement_locations(index as nat),false)
                == replacement_locations(index as nat)
            && move_replacement(action,replacement_locations(index as nat),true)
                == replacement_locations((index as int+1) as nat),
{
    match index {
        0=>Some(PromotionStep::BackupArena),
        1=>Some(PromotionStep::PromoteArena),
        2=>Some(PromotionStep::BackupJournal),
        3=>Some(PromotionStep::PromoteJournal),
        _=>None,
    }
}

pub(crate) open spec fn replacement_locations(cut:nat) -> (bool,bool) {
    // True is the active name. False is the compacting name.
    (cut>=2,cut>=4)
}

/// Apply the namespace effect of one step to the replacement filenames.
pub(crate) open spec fn move_replacement(
    step:PromotionStep, locations:(bool,bool), applied:bool,
) -> (bool,bool) {
    match step {
        PromotionStep::PromoteArena if applied => (true,locations.1),
        PromotionStep::PromoteJournal if applied => (locations.0,true),
        _ => locations,
    }
}

/// Enumerate the surviving names in recovery's probe order.
pub(super) fn collect_candidates<N:Copy,E,Probe:Fn(N)->Result<bool,E>>(
    names:&[N],probe:Probe,
) -> (out:Result<Vec<N>,E>)
    requires forall|n:N| names@.contains(n) ==> #[trigger] probe.requires((n,)),
    ensures out matches Ok(found) ==>
        (forall|i:int| 0<=i<names.len() && !#[trigger] probe.ensures((names@[i],),Ok(false))
            ==> found@.contains(names@[i]))
        && (forall|i:int| 0<=i<found.len() ==>
            names@.contains(#[trigger] found@[i]) && probe.ensures((found@[i],),Ok(true))),
{
    let mut found=Vec::new();
    let mut i=0usize;
    while i<names.len()
        invariant i<=names.len(),
            forall|n:N| names@.contains(n) ==> #[trigger] probe.requires((n,)),
            forall|j:int| 0<=j<i && !#[trigger] probe.ensures((names@[j],),Ok(false))
                ==> found@.contains(names@[j]),
            forall|j:int| 0<=j<found.len() ==>
                names@.contains(#[trigger] found@[j]) && probe.ensures((found@[j],),Ok(true)),
        decreases names.len()-i,
    {
        let name=names[i];
        assert(names@.contains(name));
        let ghost prior=found@;
        let present=probe(name)?;
        if present {
            found.push(name);
        }
        proof {
            assert forall|j:int| 0<=j<=i && !#[trigger] probe.ensures((names@[j],),Ok(false))
                implies found@.contains(names@[j]) by {
                if j==i {
                    assert(names@[j]==name);
                    if present {
                        assert(found@[prior.len() as int]==name);
                    } else {
                        assert(probe.ensures((name,),Ok(false)));
                    }
                } else {
                    assert(prior.contains(names@[j]));
                    let k=choose|k:int| 0<=k<prior.len() && prior[k]==names@[j];
                    assert(found@[k]==names@[j]);
                }
            }
        }
        i+=1;
    }
    Ok(found)
}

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
