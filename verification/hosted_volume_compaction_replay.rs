//! Select the arena and journal installed by one recovered compaction record.

use crate::hosted_volume_metadata_mutation::VolumeMetadataMutation;
use crate::hosted_volume_metadata_replay::{self, ReplayError};
use crate::hosted_volume_metadata_wire as wire;
use crate::hosted_volume_region_key::VolumeRegion;
use crate::hosted_volume_region_move as moves;
use std::collections::BTreeMap;
use vstd::prelude::*;
use vstd::std_specs::btree::btree_map_inv;

verus! {

/// The compactor replaces the two active regions first. Its remaining
/// representation and evidence moves may not touch those active names.
pub(crate) open spec fn compaction_moves(
    items:Seq<VolumeMetadataMutation>,staged_arena:Seq<char>,active_arena:Seq<char>,
    staged_journal:Seq<char>,active_journal:Seq<char>,
) -> bool {
    &&& items.len()>=2
    &&& items[0].fields_spec().0==2
    &&& items[0].fields_spec().1.name()==staged_arena
    &&& items[0].fields_spec().2.name()==active_arena
    &&& items[1].fields_spec().0==2
    &&& items[1].fields_spec().1.name()==staged_journal
    &&& items[1].fields_spec().2.name()==active_journal
    &&& forall|i:int| 2<=i<items.len() ==> {
        let entry=(#[trigger] items[i]).fields_spec();
        &&& entry.1.name()!=active_arena && entry.1.name()!=active_journal
        &&& entry.2.name()!=active_arena && entry.2.name()!=active_journal
    }
}

proof fn move_keys<V>(
    items:Seq<VolumeMetadataMutation>,states:Seq<Map<VolumeRegion,V>>,index:int,
)
    -> (keys:(VolumeRegion,VolumeRegion))
    requires moves::metadata_trace(items,states),0<=index<states.len()-1,
    ensures keys.0.name()==items[index].fields_spec().1.name(),
        keys.1.name()==items[index].fields_spec().2.name(),
        states[index].contains_key(keys.0),
        states[index+1]==states[index].remove(keys.0).insert(keys.1,states[index][keys.0]),
{
    assert(moves::metadata_edge(&items[index],states[index],states[index+1]));
    let item=items[index];
    let before=states[index];
    let after=states[index+1];
    assert(moves::metadata_edge(&item,before,after));
    choose|source:VolumeRegion,destination:VolumeRegion|
        source.name()==item.fields_spec().1.name()
        && destination.name()==item.fields_spec().2.name()
        && before.contains_key(source)
        && before.contains_key(destination)==(item.fields_spec().0==2)
        && after==before.remove(source).insert(destination,before[source])
}

proof fn preserve_active<V>(
    items:Seq<VolumeMetadataMutation>,states:Seq<Map<VolumeRegion,V>>,key:VolumeRegion,n:int,
)
    requires
        2<=n<states.len(),states.len()==items.len()+1,moves::metadata_trace(items,states),
        forall|i:int| 2<=i<items.len() ==> {
            let entry=(#[trigger] items[i]).fields_spec();
            entry.1.name()!=key.name() && entry.2.name()!=key.name()
        },
        states[2].contains_key(key),
    ensures states[n].contains_key(key),states[n][key]==states[2][key],
    decreases n-2,
{
    broadcast use vstd::map::group_map_lemmas;
    if n>2 {
        preserve_active(items,states,key,n-1);
        let selected=move_keys(items,states,n-1);
        assert(selected.0!=key && selected.1!=key);
    }
}

proof fn selected_pair<V>(
    items:Seq<VolumeMetadataMutation>,states:Seq<Map<VolumeRegion,V>>,
    staged_arena:Seq<char>,active_arena:Seq<char>,arena:V,
    staged_journal:Seq<char>,active_journal:Seq<char>,journal:V,
)
    requires
        states.len()==items.len()+1,moves::metadata_trace(items,states),
        compaction_moves(items,staged_arena,active_arena,staged_journal,active_journal),
        staged_journal!=staged_arena,staged_journal!=active_arena,
        active_arena!=active_journal,
        forall|key:VolumeRegion| #[trigger] states[0].contains_key(key) ==> {
            &&& key.name()==staged_arena ==> states[0][key]==arena
            &&& key.name()==staged_journal ==> states[0][key]==journal
        },
    ensures exists|a:VolumeRegion,j:VolumeRegion|
        a.name()==active_arena && j.name()==active_journal
        && states.last().contains_key(a) && states.last().contains_key(j)
        && states.last()[a]==arena && states.last()[j]==journal,
{
    broadcast use vstd::map::group_map_lemmas;
    let (from_arena,to_arena)=move_keys(items,states,0);
    let (from_journal,to_journal)=move_keys(items,states,1);
    assert(from_journal!=from_arena && from_journal!=to_arena);
    assert(states[0].contains_key(from_journal) && states[1][from_journal]==states[0][from_journal]);
    assert(to_arena!=from_journal && to_arena!=to_journal);
    assert(states[2][to_arena]==arena && states[2][to_journal]==journal);
    preserve_active(items,states,to_arena,states.len()-1);
    preserve_active(items,states,to_journal,states.len()-1);
    assert(states.last().contains_key(to_arena) && states.last().contains_key(to_journal));
}

/// Run the native metadata decoder and prove that the serving region names
/// select the prepared pair after all of this compaction's moves are replayed.
pub(crate) fn replay_compaction_pair<V>(
    regions:&mut BTreeMap<VolumeRegion,V>,bytes:&[u8],
    Ghost(staged_arena):Ghost<Seq<char>>,Ghost(active_arena):Ghost<Seq<char>>,Ghost(arena):Ghost<V>,
    Ghost(staged_journal):Ghost<Seq<char>>,Ghost(active_journal):Ghost<Seq<char>>,Ghost(journal):Ghost<V>,
) -> (out:Result<(),ReplayError>)
    requires
        btree_map_inv(old(regions)),
        vstd::laws_cmp::obeys_cmp::<VolumeRegion>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<VolumeRegion>(),
        staged_journal!=staged_arena,staged_journal!=active_arena,active_arena!=active_journal,
        forall|key:VolumeRegion| #[trigger] old(regions)@.contains_key(key) ==> {
            &&& key.name()==staged_arena ==> old(regions)@[key]==arena
            &&& key.name()==staged_journal ==> old(regions)@[key]==journal
        },
        forall|items:Vec<VolumeMetadataMutation>|
            #[trigger] wire::read_metadata.ensures((bytes,wire::MAX_METADATA_MUTATIONS),Ok(items))
            ==> compaction_moves(items@,staged_arena,active_arena,staged_journal,active_journal),
    ensures
        btree_map_inv(final(regions)),
        out.is_ok() ==> exists|a:VolumeRegion,j:VolumeRegion|
            a.name()==active_arena && j.name()==active_journal
            && final(regions)@.contains_key(a) && final(regions)@.contains_key(j)
            && final(regions)@[a]==arena && final(regions)@[j]==journal,
{
    let ghost before=regions@;
    let out=hosted_volume_metadata_replay::apply_payload(regions,bytes);
    proof {
        if out.is_ok() {
            let (items,states)=choose|items:Vec<VolumeMetadataMutation>,states:Seq<Map<VolumeRegion,V>>|
                #[trigger] wire::read_metadata.ensures((bytes,wire::MAX_METADATA_MUTATIONS),Ok(items))
                && #[trigger] moves::batch_trace(items@,states,before,moves::metadata_move_step)
                && states.len()==items.len()+1 && states.last()==regions@
                && moves::metadata_trace(items@,states);
            selected_pair(items@,states,staged_arena,active_arena,arena,staged_journal,active_journal,journal);
        }
    }
    out
}

}
