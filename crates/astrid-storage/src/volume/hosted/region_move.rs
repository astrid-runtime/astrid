//! Namespace transition shared by standalone records and metadata transactions.
use std::collections::BTreeMap;
use vstd::prelude::*;

verus! {

pub(super) enum MoveError { Destination, Source }

/// Move the source value exactly once after checking the destination policy.
pub(super) fn move_region<K:Ord,V>(
    regions:&mut BTreeMap<K,V>,source:&K,destination:K,replace:bool,
) -> (out:Result<(),MoveError>)
    requires vstd::std_specs::btree::btree_map_inv(old(regions)),
        vstd::laws_cmp::obeys_cmp::<K>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<K>(),
    ensures vstd::std_specs::btree::btree_map_inv(final(regions)),
        match out {
            Ok(()) => old(regions)@.contains_key(*source)
                && old(regions)@.contains_key(destination)==replace
                && final(regions)@==old(regions)@.remove(*source)
                    .insert(destination,old(regions)@[*source]),
            Err(MoveError::Destination) => old(regions)@.contains_key(destination)!=replace
                && final(regions)@==old(regions)@,
            Err(MoveError::Source) => old(regions)@.contains_key(destination)==replace
                && !old(regions)@.contains_key(*source) && final(regions)@==old(regions)@,
        },
{
    broadcast use vstd::std_specs::btree::group_btree_axioms;
    if regions.contains_key(&destination)!=replace {
        return Err(MoveError::Destination);
    }
    let Some(value)=regions.remove(source) else {
        assert(old(regions)@.remove(*source) =~= old(regions)@);
        return Err(MoveError::Source);
    };
    regions.insert(destination,value);
    Ok(())
}

pub(super) struct MoveStep<K> {
    pub(super) source: K,
    pub(super) destination: K,
    pub(super) replace: bool,
}

pub(super) enum BatchError { Rename(MoveError), Replace(MoveError) }

pub(super) open spec fn batch_trace<T,K,V,F:Fn(&T)->MoveStep<K>>(
    entries:Seq<T>,states:Seq<Map<K,V>>,initial:Map<K,V>,describe:F,
) -> bool {
    &&& states.len()>0 && states[0]==initial && states.len()<=entries.len()+1
    &&& forall|i:int| 0<=i<states.len()-1 ==>
        #[trigger] batch_edge(&entries[i],states[i],states[i+1],describe)
}

pub(super) open spec fn batch_edge<T,K,V,F:Fn(&T)->MoveStep<K>>(
    entry:&T,before:Map<K,V>,after:Map<K,V>,describe:F,
) -> bool {
    exists|step:MoveStep<K>| #[trigger] describe.ensures((entry,),step)
        && before.contains_key(step.source)
        && before.contains_key(step.destination)==step.replace
        && after==before.remove(step.source).insert(step.destination,before[step.source])
}

/// Apply entries in wire order, using the previous move's resulting namespace.
pub(super) fn apply_batch<T,K:Ord,V,F:Fn(&T)->MoveStep<K>>(
    regions:&mut BTreeMap<K,V>,entries:&[T],describe:F,
) -> (out:Result<(),BatchError>)
    requires vstd::std_specs::btree::btree_map_inv(old(regions)),
        vstd::laws_cmp::obeys_cmp::<K>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<K>(),
        forall|entry:&T| #[trigger] describe.requires((entry,)),
    ensures vstd::std_specs::btree::btree_map_inv(final(regions)),
        exists|states:Seq<Map<K,V>>| #[trigger] batch_trace(entries@,states,old(regions)@,describe)
            && states.last()==final(regions)@
            && (out.is_ok() ==> states.len()==entries.len()+1),
{
    let mut index=0usize;
    let ghost mut states=seq![regions@];
    while index<entries.len()
        invariant index<=entries.len(), states.len()==index+1, states.last()==regions@,
            batch_trace(entries@,states,old(regions)@,describe),
            vstd::std_specs::btree::btree_map_inv(regions),
            vstd::laws_cmp::obeys_cmp::<K>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<K>(),
            forall|entry:&T| #[trigger] describe.requires((entry,)),
        decreases entries.len()-index,
    {
        let step=describe(&entries[index]);
        let ghost selected=step;
        let ghost previous=regions@;
        let replace=step.replace;
        if let Err(error)=move_region(regions,&step.source,step.destination,replace) {
            assert(batch_trace(entries@,states,old(regions)@,describe));
            return Err(if replace { BatchError::Replace(error) } else { BatchError::Rename(error) });
        }
        proof {
            let old_states=states;
            states=states.push(regions@);
            assert forall|i:int| 0<=i<states.len()-1 implies
                #[trigger] batch_edge(&entries@[i],states[i],states[i+1],describe) by {
                if i<index {
                    assert(states[i]==old_states[i] && states[i+1]==old_states[i+1]);
                } else {
                    assert(states[i]==previous);
                    assert(describe.ensures((&entries@[i],),selected));
                    assert(states[i].contains_key(selected.source));
                }
            }
        }
        index=index.saturating_add(1);
    }
    assert(batch_trace(entries@,states,old(regions)@,describe));
    Ok(())
}

}
