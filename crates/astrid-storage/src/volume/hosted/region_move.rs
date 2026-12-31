//! Namespace transition shared by standalone records and metadata transactions.
#[cfg(not(verus_keep_ghost))]
use crate::volume::{VolumeMetadataMutation, VolumeRegion};
#[cfg(verus_keep_ghost)]
use crate::{
    hosted_volume_metadata_mutation::VolumeMetadataMutation, hosted_volume_region_key::VolumeRegion,
};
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

/// Carry the same entries and owned lock guard through preflight, append and
/// application. An earlier error cannot reach a later callback.
pub(super) fn commit_batch<'a,S,T,E,C,J,A>(
    state:S,entries:&'a [T],check:C,journal:J,apply:A,
) -> (out:Result<(),E>)
    where C:FnOnce(&S,&'a [T])->Result<(),E>,
        J:FnOnce(S,&'a [T])->Result<S,E>,
        A:FnOnce(S,&'a [T])->Result<(),E>,
    requires check.requires((&state,entries)),
        check.ensures((&state,entries),Ok(())) ==> journal.requires((state,entries)),
        forall|appended:S| #[trigger] journal.ensures((state,entries),Ok(appended))
            ==> apply.requires((appended,entries)),
    ensures
        out.is_ok() ==> check.ensures((&state,entries),Ok(()))
            && exists|appended:S| #[trigger] journal.ensures((state,entries),Ok(appended))
                && apply.ensures((appended,entries),Ok(())),
{
    let checked=check(&state,entries);
    checked?;
    assert(check.ensures((&state,entries),Ok(())));
    let ghost initial=state;
    let appended=journal(state,entries)?;
    assert(journal.ensures((initial,entries),Ok(appended)));
    let ghost target=appended;
    let applied=apply(appended,entries);
    applied?;
    assert(applied==Ok(()));
    assert(apply.ensures((target,entries),Ok(())));
    assert(exists|value:S| #[trigger] journal.ensures((initial,entries),Ok(value))
        && apply.ensures((value,entries),Ok(())));
    Ok(())
}

pub(super) struct MoveStep<K> {
    pub(super) source: K,
    pub(super) destination: K,
    pub(super) replace: bool,
}

/// Live preflight and replay use the same decoded operation and region names.
pub(super) fn metadata_move_step(item:&VolumeMetadataMutation) -> (step:MoveStep<VolumeRegion>)
    ensures step.replace==(item.fields_spec().0==2),
        step.source.name()==item.fields_spec().1.name(),
        step.destination.name()==item.fields_spec().2.name(),
{
    let (kind,source,destination)=item.fields();
    MoveStep {source:source.copy_key(),destination:destination.copy_key(),replace:kind==2}
}

pub(super) fn apply_metadata<V>(regions:&mut BTreeMap<VolumeRegion,V>,entries:&[VolumeMetadataMutation])
    -> (out:Result<(),BatchError>)
    requires vstd::std_specs::btree::btree_map_inv(old(regions)),
        vstd::laws_cmp::obeys_cmp::<VolumeRegion>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<VolumeRegion>(),
    ensures vstd::std_specs::btree::btree_map_inv(final(regions)),
        exists|states:Seq<Map<VolumeRegion,V>>| #[trigger] batch_trace(entries@,states,old(regions)@,metadata_move_step)
            && states.last()==final(regions)@
            && (out.is_ok() ==> states.len()==entries.len()+1)
            && metadata_trace(entries@,states),
{
    let out=apply_batch(regions,entries,metadata_move_step);
    proof {
        let states=choose|states:Seq<Map<VolumeRegion,V>>|
            #[trigger] batch_trace(entries@,states,old(regions)@,metadata_move_step)
            && states.last()==regions@ && (out.is_ok() ==> states.len()==entries.len()+1);
        assert forall|i:int| 0<=i<states.len()-1 implies
            #[trigger] metadata_edge(&entries@[i],states[i],states[i+1]) by {
            assert(batch_edge(&entries@[i],states[i],states[i+1],metadata_move_step));
            let step=choose|step:MoveStep<VolumeRegion>| #[trigger] metadata_move_step.ensures((&entries@[i],),step)
                && states[i].contains_key(step.source)
                && states[i].contains_key(step.destination)==step.replace
                && states[i+1]==states[i].remove(step.source).insert(step.destination,states[i][step.source]);
            assert(metadata_move_step.ensures((&entries@[i],),step));
            assert(exists|source:VolumeRegion,destination:VolumeRegion|
                source.name()==entries@[i].fields_spec().1.name()
                && destination.name()==entries@[i].fields_spec().2.name()
                && states[i].contains_key(source)
                && states[i].contains_key(destination)==(entries@[i].fields_spec().0==2)
                && states[i+1]==states[i].remove(source).insert(destination,states[i][source]));
        }
        assert(metadata_trace(entries@,states));
    }
    out
}

/// Each resulting map moves the value from the decoded source to destination.
pub(super) open spec fn metadata_edge<V>(
    item:&VolumeMetadataMutation,before:Map<VolumeRegion,V>,after:Map<VolumeRegion,V>,
) -> bool {
    exists|source:VolumeRegion,destination:VolumeRegion| source.name()==item.fields_spec().1.name()
        && destination.name()==item.fields_spec().2.name()
        && before.contains_key(source)
        && before.contains_key(destination)==(item.fields_spec().0==2)
        && after==before.remove(source).insert(destination,before[source])
}

pub(super) open spec fn metadata_trace<V>(items:Seq<VolumeMetadataMutation>,states:Seq<Map<VolumeRegion,V>>) -> bool {
    forall|i:int| 0<=i<states.len()-1 ==> #[trigger] metadata_edge(&items[i],states[i],states[i+1])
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

/// Preflight and live application need the same occupancy only at names
/// mentioned by the transaction. Moving values cannot change that relation.
pub(super) open spec fn agrees_on<K,V>(names:Set<K>,projection:Map<K,()>,full:Map<K,V>) -> bool {
    forall|name:K| #[trigger] names.contains(name)
        ==> projection.contains_key(name)==full.contains_key(name)
}

proof fn lift_preflight_move<K,V>(
    names:Set<K>,projection:Map<K,()>,full:Map<K,V>,step:MoveStep<K>,
)
    requires agrees_on(names,projection,full),
        names.contains(step.source) && names.contains(step.destination),
        projection.contains_key(step.source),
        projection.contains_key(step.destination)==step.replace,
    ensures full.contains_key(step.source),
        full.contains_key(step.destination)==step.replace,
        agrees_on(
            names,
            projection.remove(step.source).insert(step.destination,()),
            full.remove(step.source).insert(step.destination,full[step.source]),
        ),
{
    assert forall|name:K| #[trigger] names.contains(name) implies
        projection.remove(step.source).insert(step.destination,()).contains_key(name)
            == full.remove(step.source).insert(step.destination,full[step.source]).contains_key(name) by {
        if name!=step.destination && name!=step.source {
            assert(projection.contains_key(name)==full.contains_key(name));
        }
    }
}

/// Lift a successful ordered occupancy preflight to the same moves on the
/// original full namespace, preserving every value outside the touched set.
proof fn lift_preflight<T,K,V,F:Fn(&T)->MoveStep<K>>(
    entries:Seq<T>,states:Seq<Map<K,()>>,projection:Map<K,()>,full:Map<K,V>,names:Set<K>,describe:F,
) -> (lifted:Seq<Map<K,V>>)
    requires batch_trace(entries,states,projection,describe),
        agrees_on(names,projection,full),
        forall|i:int,step:MoveStep<K>| 0<=i<entries.len()
            && #[trigger] describe.ensures((&entries[i],),step)
            ==> names.contains(step.source) && names.contains(step.destination),
    ensures batch_trace(entries,lifted,full,describe),
        lifted.len()==states.len(),
        agrees_on(names,states.last(),lifted.last()),
        forall|name:K| !names.contains(name) ==> #[trigger] lifted.last().contains_key(name)==full.contains_key(name)
            && (full.contains_key(name) ==> lifted.last()[name]==full[name]),
    decreases states.len(),
{
    if states.len()==1 {
        return seq![full];
    }
    let prior=states.drop_last();
    assert forall|i:int| 0<=i<prior.len()-1 implies
        #[trigger] batch_edge(&entries[i],prior[i],prior[i+1],describe) by {
        assert(prior.len()+1==states.len());
        assert(prior[i]==states[i] && prior[i+1]==states[i+1]);
    }
    let lifted_prior=lift_preflight(entries,prior,projection,full,names,describe);
    let i=states.len()-2;
    assert(prior.last()==states[i]);
    assert(batch_edge(&entries[i],states[i],states[i+1],describe));
    let step=choose|step:MoveStep<K>| #[trigger] describe.ensures((&entries[i],),step)
        && states[i].contains_key(step.source)
        && states[i].contains_key(step.destination)==step.replace
        && states[i+1]==states[i].remove(step.source).insert(step.destination,states[i][step.source]);
    let before=lifted_prior.last();
    lift_preflight_move(names,states[i],before,step);
    let after=before.remove(step.source).insert(step.destination,before[step.source]);
    let lifted=lifted_prior.push(after);
    assert forall|at:int| 0<=at<lifted.len()-1 implies
        #[trigger] batch_edge(&entries[at],lifted[at],lifted[at+1],describe) by {
        if at<i {
            assert(lifted[at]==lifted_prior[at] && lifted[at+1]==lifted_prior[at+1]);
        } else {
            assert(lifted[at]==before && lifted[at+1]==after);
        }
    }
    assert(lifted.last()==after);
    assert forall|name:K| !names.contains(name) implies #[trigger] lifted.last().contains_key(name)==full.contains_key(name)
        && (full.contains_key(name) ==> lifted.last()[name]==full[name]) by {
        assert(name!=step.source && name!=step.destination);
        assert(before.contains_key(name)==full.contains_key(name));
        if full.contains_key(name) {
            assert(before[name]==full[name]);
            assert(after[name]==before[name]);
        }
    }
    lifted
}

/// Project exact occupancy for all named sources and destinations.
#[expect(clippy::zero_sized_map_values, reason = "Preflight uses the same move transition without copying region data")]
pub(super) fn project_occupancy<T,K:Ord,V,F:Fn(&T)->MoveStep<K>>(
    regions:&BTreeMap<K,V>,entries:&[T],describe:&F,
) -> (out:BTreeMap<K,()>)
    requires vstd::std_specs::btree::btree_map_inv(regions),
        vstd::laws_cmp::obeys_cmp::<K>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<K>(),
        forall|entry:&T| #[trigger] describe.requires((entry,)),
    ensures vstd::std_specs::btree::btree_map_inv(&out),
        out@.dom().subset_of(regions@.dom()),
        forall|i:int,step:MoveStep<K>| 0<=i<entries.len()
            && #[trigger] describe.ensures((&entries@[i],),step)
            && (forall|other:MoveStep<K>| #[trigger] describe.ensures((&entries@[i],),other)
                ==> other.source==step.source && other.destination==step.destination)
            ==> out@.contains_key(step.source)==regions@.contains_key(step.source)
                && out@.contains_key(step.destination)==regions@.contains_key(step.destination),
{
    broadcast use vstd::std_specs::btree::group_btree_axioms;
    let mut out=BTreeMap::new();
    let mut index=0usize;
    while index<entries.len()
        invariant index<=entries.len(), vstd::std_specs::btree::btree_map_inv(&out),
            vstd::std_specs::btree::btree_map_inv(regions),
            vstd::laws_cmp::obeys_cmp::<K>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<K>(),
            forall|entry:&T| #[trigger] describe.requires((entry,)),
            out@.dom().subset_of(regions@.dom()),
            forall|i:int,step:MoveStep<K>| 0<=i<index
                && #[trigger] describe.ensures((&entries@[i],),step)
                && (forall|other:MoveStep<K>| #[trigger] describe.ensures((&entries@[i],),other)
                    ==> other.source==step.source && other.destination==step.destination)
                ==> out@.contains_key(step.source)==regions@.contains_key(step.source)
                    && out@.contains_key(step.destination)==regions@.contains_key(step.destination),
        decreases entries.len()-index,
    {
        let step=describe(&entries[index]);
        let ghost selected=step;
        let ghost prior=out@;
        if regions.contains_key(&step.source) { out.insert(step.source,()); }
        if regions.contains_key(&step.destination) { out.insert(step.destination,()); }
        proof {
            assert forall|i:int,wanted:MoveStep<K>| 0<=i<=index
                && #[trigger] describe.ensures((&entries@[i],),wanted)
                && (forall|other:MoveStep<K>| #[trigger] describe.ensures((&entries@[i],),other)
                    ==> other.source==wanted.source && other.destination==wanted.destination)
            implies out@.contains_key(wanted.source)==regions@.contains_key(wanted.source)
                && out@.contains_key(wanted.destination)==regions@.contains_key(wanted.destination) by {
                if i==index {
                    assert(describe.ensures((&entries@[i],),selected));
                } else {
                    assert(prior.contains_key(wanted.source)==regions@.contains_key(wanted.source));
                    assert(prior.contains_key(wanted.destination)==regions@.contains_key(wanted.destination));
                }
            }
        }
        index=index.saturating_add(1);
    }
    out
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
