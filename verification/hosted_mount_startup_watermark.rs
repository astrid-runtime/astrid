//! Relate startup watermark observations to the recovered System root.
use vstd::prelude::*;

verus! {

/// Relate presence or absence to a point read at the installed System root.
pub(crate) open spec fn recovered_watermark_at<H,Capture,Root,Read>(
    system:u64,recovered:&crate::hosted_recovered_roots::Loaded<u64>,
    watermark:Option<(crate::RootState,(u64,u64))>,capture:Capture,root:Root,read:Read,
) -> bool
    where Capture:FnOnce(u64)->Result<H,u8>,Root:FnOnce(&H)->Option<crate::RootState>,
        Read:FnOnce(&H,&[u8])->Result<Option<Vec<u8>>,u8>,
{
    match watermark {
        None => exists|h:&H,k:&[u8]|
            #[trigger] capture.ensures((system,),Ok(*h))
            && root.ensures((h,),recovered.roots@.get(system))
            && k@ == crate::hosted_mount_generation::mount_watermark_address()
            && #[trigger] read.ensures((h,k),Ok(None)),
        Some((selected,floor)) => recovered.roots@.get(system) == Some(selected)
            && recovered.history@.contains_key(system) && selected == recovered.history@[system].0
            && exists|h:&H,k:&[u8],bytes:Vec<u8>|
                #[trigger] capture.ensures((system,),Ok(*h))
                && root.ensures((h,),Some(selected))
                && k@ == crate::hosted_mount_generation::mount_watermark_address()
                && #[trigger] read.ensures((h,k),Ok(Some(bytes)))
                && crate::mount_watermark_codec::decoded_mount_watermark(bytes@) == Some(floor),
    }
}

/// Every successful capture sampled a different root from the opening read.
pub(super) open spec fn changed_since_open<H,Capture,Root>(
    system:u64, installed:Option<crate::RootState>, capture:Capture, root:Root,
) -> bool
    where Capture:FnOnce(u64)->Result<H,u8>, Root:FnOnce(&H)->Option<crate::RootState>,
{
    forall|h:&H| #[trigger] capture.ensures((system,),Ok(*h)) ==> !root.ensures((h,),installed)
}

/// Check the fresh-start adapter case with an absent committed root and row.
fn accept_empty_startup_point() -> (out: Result<(Option<crate::RootState>,Option<(u64,u64)>),u8>)
    ensures out == Ok((None,None)),
{
    let observed = crate::mount_watermark_codec::decode_rooted_observation(
        Ok((None::<crate::RootState>,None)),254u8,
        |row: Option<Vec<u8>>| -> (out: Result<Option<(u64,u64)>,u8>)
            requires row.is_none(),
            ensures out == Ok(None),
        { crate::mount_watermark_codec::decode_mount_watermark_observation(Ok(row),253u8) },
    )?;
    crate::mount_watermark_codec::require_recovered_root(None,observed,254u8)
}

/// Decode the startup watermark from the same System header that supplied the row.
pub(super) fn boot_watermark_from_captured_owner_point<H,Capture,Root,Read>(
    system:u64,recovered:&crate::hosted_recovered_roots::Loaded<u64>,
    capture:Capture,root:Root,read:Read,
) -> (out:Result<Option<(crate::RootState,(u64,u64))>,u8>)
    where Capture:FnOnce(u64)->Result<H,u8>,Root:FnOnce(&H)->Option<crate::RootState>,
        Read:FnOnce(&H,&[u8])->Result<Option<Vec<u8>>,u8>,
    requires vstd::std_specs::btree::btree_map_inv(&recovered.roots),
        vstd::laws_cmp::obeys_cmp::<u64>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
        forall|owner:u64| #[trigger] recovered.roots@.contains_key(owner) ==>
            recovered.history@.contains_key(owner)
            && recovered.roots@[owner] == recovered.history@[owner].0,
        capture.requires((system,)),
        forall|h:&H| #[trigger] capture.ensures((system,),Ok(*h)) ==> root.requires((h,)),
        forall|h:&H,k:&[u8]| k@ == crate::hosted_mount_generation::mount_watermark_address()
            ==> #[trigger] read.requires((h,k)),
    ensures !recovered.roots@.contains_key(system) && out.is_ok() ==> out == Ok(None),
        changed_since_open(system,recovered.roots@.get(system),capture,root) ==> out.is_err(),
        out matches Ok(watermark) ==> recovered_watermark_at(system,recovered,watermark,capture,root,read),
{
    let installed = crate::hosted_recovered_roots::open_and_sample_cold_root(
        recovered,&system,
        |_:&&std::collections::BTreeMap<u64,crate::RootState>| -> (out:Result<(),u8>)
            ensures out == Ok(()),
        {Ok(())},
    )?;
    assert(installed == recovered.roots@.get(system));
    let (namespace,key) = crate::mount_watermark_codec::mount_watermark_location();
    let address = crate::encoding::composite(namespace,key);
    let key = address.as_slice();
    assert(key@ == crate::hosted_mount_generation::mount_watermark_address());
    assert forall|h:&H| #[trigger] capture.ensures((system,),Ok(*h))
        implies root.requires((h,)) && read.requires((h,key)) by {};
    let point = crate::hot_lookup::read_captured_point(system,key,capture,root,read);
    let ghost observed = point;
    let (selected,floor) = crate::mount_watermark_codec::admit_startup_watermark(
        installed,point,254u8,254u8,
        |row:Option<Vec<u8>>| -> (out:Result<Option<(u64,u64)>,u8>)
            ensures out == match row {
                None => Ok(None),
                Some(bytes) => match crate::mount_watermark_codec::decoded_mount_watermark(bytes@) {
                    Some(value) => Ok(Some(value)),
                    None => Err(253),
                },
            },
        {crate::mount_watermark_codec::decode_mount_watermark_observation(Ok(row),253u8)},
    )?;
    assert(selected==installed);
    proof {
        assert(observed is Ok);
        let (at_root,row) = observed->Ok_0;
        assert(at_root == installed);
        let h = choose|h:&H| #[trigger] capture.ensures((system,),Ok(*h))
            && root.ensures((h,),at_root) && read.ensures((h,key),Ok(row));
        assert(!changed_since_open(system,installed,capture,root));
    }
    let rooted = crate::storage_lease_requester::require_rooted_mount_watermark(selected,floor,254u8)?;
    let Some((installed_root,floor)) = rooted else {
        proof {
            assert(observed == Ok((installed,None)));
            let h = choose|h:&H| #[trigger] capture.ensures((system,),Ok(*h))
                && root.ensures((h,),installed) && read.ensures((h,key),Ok(None));
            assert(exists|header:&H,k:&[u8]|
                #[trigger] capture.ensures((system,),Ok(*header))
                && root.ensures((header,),installed)
                && k@ == crate::hosted_mount_generation::mount_watermark_address()
                && #[trigger] read.ensures((header,k),Ok(None))) by {
                assert(capture.ensures((system,),Ok(*h)));
                assert(read.ensures((h,key),Ok(None)));
            }
        }
        return Ok(None);
    };
    assert(installed == Some(installed_root));
    let installed = installed_root;
    proof {
        assert(recovered.roots@.get(system) == Some(installed));
        assert(recovered.history@.contains_key(system) && recovered.history@[system].0 == installed);
        assert(observed is Ok);
        let (r,row) = observed->Ok_0;
        assert(r == Some(installed));
        let bytes = row->Some_0;
        let h = choose|h:&H| #[trigger] capture.ensures((system,),Ok(*h))
            && root.ensures((h,),r) && read.ensures((h,key),Ok(row));
        assert(read.ensures((h,key),Ok(Some(bytes))));
        assert(crate::mount_watermark_codec::decoded_mount_watermark(bytes@) == Some(floor));
        assert(exists|h:&H,k:&[u8],bytes:Vec<u8>|
            #[trigger] capture.ensures((system,),Ok(*h))
            && root.ensures((h,),Some(installed))
            && k@ == crate::hosted_mount_generation::mount_watermark_address()
            && #[trigger] read.ensures((h,k),Ok(Some(bytes)))
            && crate::mount_watermark_codec::decoded_mount_watermark(bytes@) == Some(floor));
    }
    Ok(Some((installed,floor)))
}

/// Connect the acknowledged System frame and its later replay selection
/// to the exact header and row consumed at boot.
#[verifier::spinoff_prover]
fn boot_watermark_after_system_ack<H,Capture,Root,Read,D,C,Hash,W>(
    system:u64,recovered:&crate::hosted_recovered_roots::Loaded<u64>,
    capture:Capture,root:Root,read:Read,
    Ghost(calls):Ghost<Seq<crate::frame_scan::Call>>,
    Ghost(states):Ghost<Seq<Map<u64,(crate::RootState,u64)>>>,
    Ghost(image):Ghost<Seq<u8>>,limit:u64,scheme:crate::root_wire::Scheme,
    decode:D,recode:C,hash:Hash,Ghost(index):Ghost<int>,
    Ghost(ack):Ghost<crate::commit_outcome::Acknowledged<
        crate::group_receipt::Publication<crate::ArenaLocation,W>>>,
    frame:crate::ArenaLocation,namespace:u64,minimum:u64,
    Ghost(rows):Ghost<Map<crate::RootState,Seq<u8>>>,
) -> (out:Result<(crate::RootState,(u64,u64)),u8>)
    where Capture:FnOnce(u64)->Result<H,u8>,Root:FnOnce(&H)->Option<crate::RootState>,
        Read:FnOnce(&H,&[u8])->Result<Option<Vec<u8>>,u8>,
        D:Fn(&[u8])->Option<u64>,C:Fn(&u64)->Vec<u8>,
        Hash:Fn([u8;8],u64,&[u8])->[u8;32],
    requires
        vstd::std_specs::btree::btree_map_inv(&recovered.roots),
        vstd::laws_cmp::obeys_cmp::<u64>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
        forall|owner:u64| #[trigger] recovered.roots@.contains_key(owner) ==>
            recovered.history@.contains_key(owner)
            && recovered.roots@[owner] == recovered.history@[owner].0,
        crate::hosted_journal_scan::reconstructs(
            calls,states,recovered.history@,image,recovered.end,limit,scheme,decode,recode,hash),
        recovered.journal@ matches Some((_,bytes)) && bytes == image,
        0<=index<calls.len(),calls[index].0==frame.offset,calls[index].1.len()==frame.payload_len,
        ack.binding().1==Some(crate::group_receipt::Publication::Journal(frame)),
        states[index+1].contains_key(system),
        states[index+1][system]==(ack.binding().0.binding().0,frame.offset),
        rows.contains_key(ack.binding().0.binding().0),
        crate::mount_watermark_codec::decoded_mount_watermark(rows[ack.binding().0.binding().0])
            ==Some((namespace,minimum)),
        forall|i:int| index+1<=i<calls.len() ==>
            #[trigger] crate::hosted_journal_scan::watermark_preserved(
                rows,states[i][system].0,states[i+1][system].0,namespace),
        image.subrange(frame.offset as int,frame.offset as int+52+frame.payload_len)
            ==crate::arena_frame::header_bytes(crate::arena_frame::ROOT_MAGIC,
                crate::arena_frame::FRAME_VERSION,frame.payload_len,frame.checksum)+calls[index].1,
        capture.requires((system,)),
        forall|h:&H| #[trigger] capture.ensures((system,),Ok(*h)) ==> root.requires((h,)),
        forall|h:&H,k:&[u8]| k@ == crate::hosted_mount_generation::mount_watermark_address()
            ==> #[trigger] read.requires((h,k)),
        forall|h:&H,k:&[u8],bytes:Vec<u8>| k@ == crate::hosted_mount_generation::mount_watermark_address()
            && capture.ensures((system,),Ok(*h)) && root.ensures((h,),Some(recovered.history@[system].0))
            && #[trigger] read.ensures((h,k),Ok(Some(bytes)))
            ==> bytes@ == rows[recovered.history@[system].0],
    ensures out matches Ok((selected,(owner,sequence))) ==> {
        let committed = ack.binding().0.binding().0;
        &&& selected == recovered.history@[system].0
        &&& committed.generation.value() <= selected.generation.value()
        &&& (committed.generation.value() == selected.generation.value() ==> selected == committed)
        &&& owner == namespace && sequence >= minimum
        &&& recovered_watermark_at(system,recovered,Some((selected,(owner,sequence))),capture,root,read)
    },
{
    proof {
        crate::hosted_journal_scan::recover_after_owner_acknowledgement(
            calls,states,recovered.history@,image,recovered.end,limit,scheme,decode,recode,hash,
            system,index,ack,frame,namespace,minimum,rows,
        );
    }
    let observed = boot_watermark_from_captured_owner_point(system,recovered,capture,root,read)?
        .ok_or(254u8)?;
    proof {
        let (selected,floor) = observed;
        assert(recovered_watermark_at(system,recovered,Some(observed),capture,root,read));
        let (header,key,bytes) = choose|h:&H,k:&[u8],bytes:Vec<u8>|
            #[trigger] capture.ensures((system,),Ok(*h))
            && root.ensures((h,),Some(selected))
            && k@ == crate::hosted_mount_generation::mount_watermark_address()
            && #[trigger] read.ensures((h,k),Ok(Some(bytes)))
            && crate::mount_watermark_codec::decoded_mount_watermark(bytes@) == Some(floor);
        assert(read.ensures((header,key),Ok(Some(bytes))));
        assert(bytes@ == rows[selected]);
    }
    Ok(observed)
}

/// An accepted System delta over other keys supplies a preservation step
/// for the journal suffix, including when the row lives in the checkpoint.
proof fn unrelated_system_delta_preserves_journal_row<C,E,Lookup,Value>(
    before_root:crate::RootState,after_root:crate::RootState,
    rows:Map<crate::RootState,Seq<u8>>,namespace:u64,
    before:&crate::overlay::OverlayMap,initial:(C,crate::checkpoint_totals::NodeTotals),
    tree:Option<crate::ObjectId>,delta:crate::ObjectId,
    changes:Seq<crate::delta_mutation::Mutation>,lookup:Lookup,value:Value,
    after:(C,crate::overlay::OverlayMap,crate::checkpoint_totals::NodeTotals),
    checkpoint:Option<Seq<u8>>,
)
    where Lookup:Fn(C,Option<crate::ObjectId>,&Vec<u8>)->Result<(C,Option<Vec<u8>>),E>,
        Value:Fn(C,&crate::checkpoint_value::ValueSlot)->Result<(C,Vec<u8>),E>,
    requires
        before.recovered_batch(initial,tree,delta,changes,lookup,value,after),
        forall|i:int| 0<=i<changes.len()
            ==> (#[trigger] changes[i]).key@ != crate::hosted_mount_generation::mount_watermark_address(),
        rows.get(before_root) == crate::hosted_mount_generation::projected_watermark(before,checkpoint),
        rows.get(after_root) == crate::hosted_mount_generation::projected_watermark(&after.1,checkpoint),
        rows.contains_key(before_root),
    ensures
        rows.get(after_root) == rows.get(before_root),
        crate::hosted_journal_scan::watermark_preserved(rows,before_root,after_root,namespace),
{
    crate::hosted_mount_generation::unrelated_system_delta_preserves_watermark(
        before,initial,tree,delta,changes,lookup,value,after,checkpoint,rows[before_root],
    );
}

/// Applying the collected System slot to a rebuilt checkpoint preserves
/// the same point-read result as the overlay over the prior checkpoint.
fn fold_system_watermark_projection(
    entries:&mut std::collections::BTreeMap<Vec<u8>,crate::checkpoint_value::ValueSlot>,
    overlay:&crate::overlay::OverlayMap, key:Vec<u8>,
    update:Option<Option<crate::checkpoint_value::ValueSlot>>,
    Ghost(base):Ghost<Option<Seq<u8>>>,
)
    requires
        vstd::std_specs::btree::btree_map_inv(old(entries)),
        vstd::laws_cmp::obeys_cmp::<Vec<u8>>(),vstd::laws_cmp::obeys_cmp_deep_eq::<Vec<u8>>(),
        key@ == crate::hosted_mount_generation::mount_watermark_address(),
        old(entries).deep_view().get(key@) == match base { Some(bytes) => Some(Ok(bytes)), None => None },
        update.deep_view() == match overlay.value_at(key@) {
            Some(Some(bytes)) => Some(Some(Ok(bytes@))),
            Some(None) => Some(None),
            None => None,
        },
    ensures
        final(entries).deep_view().get(key@)
            == match crate::hosted_mount_generation::projected_watermark(overlay,base) {
                Some(bytes) => Some(Ok(bytes)),
                None => None,
            },
{
    broadcast use vstd::std_specs::btree::group_btree_axioms;
    let ghost address = key@;
    assert(key.deep_view() =~= address);
    let ghost selected = overlay.value_at(address);
    if let Some(slot) = update {
        assert(update.deep_view() == Some(slot.deep_view()));
        assert(selected.is_some());
        crate::checkpoint_fold::apply_slot(entries,key,slot);
        assert(entries.deep_view().get(address) == slot.deep_view());
    } else {
        assert(selected.is_none());
    }
}

/// The same newest-first delta chain supplies the slot folded into the
/// checkpoint and the inline bytes installed by a successful overlay replay.
proof fn replayed_watermark_matches_collected_slot<C>(
    steps:Seq<crate::delta_chain::Step>, i:int,j:int,
    before:&crate::overlay::OverlayMap, initial:(C,crate::checkpoint_totals::NodeTotals),
    tree:Option<crate::ObjectId>, after:(C,crate::overlay::OverlayMap,crate::checkpoint_totals::NodeTotals),
    checkpoint:spec_fn(Option<crate::ObjectId>,Seq<u8>,Option<Vec<u8>>)->bool,
    replacement:spec_fn(crate::checkpoint_value::ValueSlot,Vec<u8>)->bool,
)
    requires
        0<=i<steps.len(), 0<=j<steps[i].mutations.len(),
        steps[i].mutations@[j].key@==crate::hosted_mount_generation::mount_watermark_address(),
        forall|k:int,l:int| 0<=k<i && 0<=l<steps[k].mutations.len()
            ==> (#[trigger] steps[k].mutations@[l]).key@!=crate::hosted_mount_generation::mount_watermark_address(),
        forall|l:int| 0<=l<steps[i].mutations.len() && l!=j
            ==> (#[trigger] steps[i].mutations@[l]).key@!=crate::hosted_mount_generation::mount_watermark_address(),
        before.accounted_batch(initial,tree,steps[i].mutations@,after,checkpoint,replacement),
        steps[i].mutations@[j].value matches Some(slot) ==> slot is Inline
            && forall|bytes:Vec<u8>| #[trigger] replacement(slot,bytes) ==> bytes@==slot->Inline_0@,
    ensures
        crate::checkpoint_fold::chain_slots(steps).get(crate::hosted_mount_generation::mount_watermark_address())
            == match after.1.value_at(crate::hosted_mount_generation::mount_watermark_address()) {
                Some(Some(bytes)) => Some(Some(Ok(bytes@))),
                Some(None) => Some(None),
                None => None,
            },
{
    let key = crate::hosted_mount_generation::mount_watermark_address();
    let rows = steps[i].mutations@;
    crate::checkpoint_fold::selected_chain_slot(steps,key);
    assert(crate::checkpoint_fold::chain_slots(steps).contains_key(key));
    assert(crate::checkpoint_fold::chain_slots(steps)[key]==rows[j].value.deep_view());
    before.accounted_batch_last_inline(initial,tree,rows,after,checkpoint,replacement,key,j);
    if let Some(slot) = rows[j].value {
        slot.view_matches_slot();
    }
}

type ReplayCursor<C> = (C,crate::overlay::OverlayMap,crate::checkpoint_totals::NodeTotals);

spec fn replay_slot(overlay:&crate::overlay::OverlayMap,key:Seq<u8>)
    -> Option<Option<crate::checkpoint_fold::SlotView>>
{
    match overlay.value_at(key) {
        Some(Some(bytes)) => Some(Some(Ok(bytes@))),
        Some(None) => Some(None),
        None => None,
    }
}

/// Carry the selected value through the suffix of newer batches, which
/// can touch other keys without changing this overlay observation.
proof fn replay_suffix_keeps_slot<C>(
    steps:Seq<crate::delta_chain::Step>, states:Seq<ReplayCursor<C>>,
    tree:Option<crate::ObjectId>, start:nat,end:nat,key:Seq<u8>,
    checkpoint:spec_fn(Option<crate::ObjectId>,Seq<u8>,Option<Vec<u8>>)->bool,
    replacement:spec_fn(crate::checkpoint_value::ValueSlot,Vec<u8>)->bool,
)
    requires start<=end<=steps.len(), states.len()==steps.len()+1,
        forall|i:int| 0<=i<steps.len() ==> (#[trigger] states[i]).1.accounted_batch(
            (states[i].0,states[i].2),tree,steps[steps.len()-1-i].mutations@,states[i+1],checkpoint,replacement),
        forall|i:int,j:int| steps.len()-end<=i<steps.len()-start && 0<=j<steps[i].mutations.len()
            ==> (#[trigger] steps[i].mutations@[j]).key@!=key,
    ensures states[end as int].1.value_at(key)==states[start as int].1.value_at(key),
    decreases end,
{
    if start<end {
        let i=end-1;
        let ordinal=steps.len()-end;
        replay_suffix_keeps_slot(steps,states,tree,start,i as nat,key,checkpoint,replacement);
        let before=states[i];
        let rows=steps[ordinal].mutations@;
        assert(before.1.accounted_batch((before.0,before.2),tree,rows,states[end as int],checkpoint,replacement));
        assert forall|j:int| 0<=j<rows.len() implies (#[trigger] rows[j]).key@!=key by {
            assert(rows[j]==steps[ordinal].mutations@[j]);
        }
        before.1.accounted_batch_untouched((before.0,before.2),tree,rows,states[end as int],checkpoint,replacement,key);
    }
}

spec fn newest_watermark_row(steps:Seq<crate::delta_chain::Step>,newest:Option<(int,int)>) -> bool {
    match newest {
        None => forall|i:int,j:int| 0<=i<steps.len() && 0<=j<steps[i].mutations.len()
            ==> (#[trigger] steps[i].mutations@[j]).key@!=crate::hosted_mount_generation::mount_watermark_address(),
        Some((i,j)) => {
            &&& 0<=i<steps.len() && 0<=j<steps[i].mutations.len()
            &&& steps[i].mutations@[j].key@==crate::hosted_mount_generation::mount_watermark_address()
            &&& forall|k:int,l:int| 0<=k<i && 0<=l<steps[k].mutations.len()
                ==> (#[trigger] steps[k].mutations@[l]).key@!=crate::hosted_mount_generation::mount_watermark_address()
            &&& forall|l:int| 0<=l<steps[i].mutations.len() && l!=j
                ==> (#[trigger] steps[i].mutations@[l]).key@!=crate::hosted_mount_generation::mount_watermark_address()
        },
    }
}


proof fn ordered_watermark_keys_are_distinct(rows:Seq<crate::delta_mutation::Mutation>,left:int,right:int)
    requires crate::delta_batch::ordered(rows),0<=left<right<rows.len(),
    ensures crate::byte_order::below(rows[left].key@,rows[right].key@),
        rows[left].key@!=rows[right].key@,
    decreases right-left,
{
    assert(crate::byte_order::below(rows[right-1].key@,rows[right].key@));
    if left<right-1 {
        ordered_watermark_keys_are_distinct(rows,left,right-1);
        crate::byte_order::transitive(rows[left].key@,rows[right-1].key@,rows[right].key@);
    }
    crate::byte_order::strict_order(rows[left].key@,rows[right].key@);
}

/// Find the first batch that wrote the watermark, without assuming that
/// the collector or the projection reader already exposed its position.
proof fn first_watermark_batch(steps:Seq<crate::delta_chain::Step>,count:nat)
    -> (selected:Option<(int,int)>)
    requires count<=steps.len(),
    ensures match selected {
        None => forall|i:int,j:int| 0<=i<count && 0<=j<steps[i].mutations.len()
            ==> (#[trigger] steps[i].mutations@[j]).key@!=crate::hosted_mount_generation::mount_watermark_address(),
        Some((i,j)) => {
            &&& 0<=i<count && 0<=j<steps[i].mutations.len()
            &&& steps[i].mutations@[j].key@==crate::hosted_mount_generation::mount_watermark_address()
            &&& forall|k:int,l:int| 0<=k<i && 0<=l<steps[k].mutations.len()
                ==> (#[trigger] steps[k].mutations@[l]).key@!=crate::hosted_mount_generation::mount_watermark_address()
        },
    },
    decreases count,
{
    if count==0 { return None; }
    let index=count-1;
    if let Some(found)=first_watermark_batch(steps,index as nat) { return Some(found); }
    let rows=steps[index].mutations@;
    let key=crate::hosted_mount_generation::mount_watermark_address();
    if exists|j:int| 0<=j<rows.len() && (#[trigger] rows[j]).key@==key {
        let j=choose|j:int| 0<=j<rows.len() && (#[trigger] rows[j]).key@==key;
        return Some((index,j));
    }
    assert forall|i:int,j:int| 0<=i<count && 0<=j<steps[i].mutations.len()
        implies (#[trigger] steps[i].mutations@[j]).key@!=key by {
        if i==index { assert(steps[i].mutations@[j]==rows[j]); }
    }
    None
}

proof fn select_newest_watermark_row(steps:Seq<crate::delta_chain::Step>)
    -> (selected:Option<(int,int)>)
    requires forall|i:int,j:int,k:int| 0<=i<steps.len() && 0<=j<k<steps[i].mutations.len()
        ==> (#[trigger] steps[i].mutations@[j]).key@!=(#[trigger] steps[i].mutations@[k]).key@,
    ensures newest_watermark_row(steps,selected),
{
    let result=first_watermark_batch(steps,steps.len());
    if let Some((i,j))=result {
        let key=crate::hosted_mount_generation::mount_watermark_address();
        assert forall|k:int| 0<=k<steps[i].mutations.len() && k!=j
            implies (#[trigger] steps[i].mutations@[k]).key@!=key by {
            if k<j { assert(steps[i].mutations@[k].key@!=steps[i].mutations@[j].key@); }
            else { assert(steps[i].mutations@[j].key@!=steps[i].mutations@[k].key@); }
        }
    }
    result
}

spec fn accounted_watermark_chain<C>(
    steps:Seq<crate::delta_chain::Step>,states:Seq<ReplayCursor<C>>,tree:Option<crate::ObjectId>,
    checkpoint:spec_fn(Option<crate::ObjectId>,Seq<u8>,Option<Vec<u8>>)->bool,
    replacement:spec_fn(crate::checkpoint_value::ValueSlot,Vec<u8>)->bool,
    newest:Option<(int,int)>,
) -> bool {
    &&& states.len()==steps.len()+1 && states[0].1.is_empty_snapshot()
        &&& forall|i:int| 0<=i<steps.len() ==> (#[trigger] states[i]).1.accounted_batch(
            (states[i].0,states[i].2),tree,steps[steps.len()-1-i].mutations@,states[i+1],checkpoint,replacement)
        &&& newest_watermark_row(steps,newest)
        &&& (newest matches Some((i,j)) ==> (steps[i].mutations@[j].value matches Some(slot) ==> slot is Inline
                    && forall|bytes:Vec<u8>| #[trigger] replacement(slot,bytes) ==> bytes@==slot->Inline_0@))
}

/// When the collector and replay use this same chain, the final overlay
/// agrees in all three cases: untouched key, deleted key, or inline value.
#[verifier::spinoff_prover]
proof fn replayed_chain_matches_collected_watermark<C>(
    steps:Seq<crate::delta_chain::Step>,states:Seq<ReplayCursor<C>>,tree:Option<crate::ObjectId>,
    checkpoint:spec_fn(Option<crate::ObjectId>,Seq<u8>,Option<Vec<u8>>)->bool,
    replacement:spec_fn(crate::checkpoint_value::ValueSlot,Vec<u8>)->bool,
    newest:Option<(int,int)>,
)
    requires accounted_watermark_chain(steps,states,tree,checkpoint,replacement,newest),
    ensures crate::checkpoint_fold::chain_slots(steps).get(crate::hosted_mount_generation::mount_watermark_address())
        == replay_slot(&states.last().1,crate::hosted_mount_generation::mount_watermark_address()),
{
    let key=crate::hosted_mount_generation::mount_watermark_address();
    let n=steps.len();
    assert(states.last()==states[n as int]);
    match newest {
        None => {
            crate::checkpoint_fold::selected_chain_slot(steps,key);
            replay_suffix_keeps_slot(steps,states,tree,0,n,key,checkpoint,replacement);
        },
        Some((i,j)) => {
            let start=n-i-1;
            let before=states[start];
            assert(before.1.accounted_batch((before.0,before.2),tree,steps[i].mutations@,states[start+1],checkpoint,replacement));
            replayed_watermark_matches_collected_slot(
                steps,i,j,&before.1,(before.0,before.2),tree,states[start+1],checkpoint,replacement,
            );
            replay_suffix_keeps_slot(steps,states,tree,(start+1) as nat,n,key,checkpoint,replacement);
        },
    }
}

/// Fold the actual collector's selected slot using the byte result derived
/// from replay. Keep the prior checkpoint row if no delta wrote this key.
#[verifier::spinoff_prover]
fn fold_replayed_system_watermark<C>(
    entries:&mut std::collections::BTreeMap<Vec<u8>,crate::checkpoint_value::ValueSlot>,
    key:Vec<u8>,update:Option<Option<crate::checkpoint_value::ValueSlot>>,
    Ghost(base):Ghost<Option<Seq<u8>>>,
    Ghost(steps):Ghost<Seq<crate::delta_chain::Step>>,Ghost(states):Ghost<Seq<ReplayCursor<C>>>,
    Ghost(tree):Ghost<Option<crate::ObjectId>>,
    Ghost(checkpoint):Ghost<spec_fn(Option<crate::ObjectId>,Seq<u8>,Option<Vec<u8>>)->bool>,
    Ghost(newest):Ghost<Option<(int,int)>>,
    overlay:&crate::overlay::OverlayMap,
)
    requires
        accounted_watermark_chain(steps,states,tree,checkpoint,|slot,bytes| inline_replay_bytes(slot,bytes),newest),
        *overlay==states.last().1,
        update.deep_view()==crate::checkpoint_fold::chain_slots(steps).get(key@),
        vstd::std_specs::btree::btree_map_inv(old(entries)),
        vstd::laws_cmp::obeys_cmp::<Vec<u8>>(),vstd::laws_cmp::obeys_cmp_deep_eq::<Vec<u8>>(),
        key@==crate::hosted_mount_generation::mount_watermark_address(),
        old(entries).deep_view().get(key@)==match base { Some(bytes)=>Some(Ok(bytes)),None=>None },
    ensures final(entries).deep_view().get(key@)==match
        crate::hosted_mount_generation::projected_watermark(overlay,base) {
            Some(bytes)=>Some(Ok(bytes)),None=>None,
        },
{
    proof { replayed_chain_matches_collected_watermark(steps,states,tree,checkpoint,|slot,bytes| inline_replay_bytes(slot,bytes),newest); }
    fold_system_watermark_projection(entries,overlay,key,update,Ghost(base));
}

spec fn inline_replay_bytes(slot:crate::checkpoint_value::ValueSlot,bytes:Vec<u8>) -> bool {
    match slot {
        crate::checkpoint_value::ValueSlot::Inline(data) => bytes@==data@,
        crate::checkpoint_value::ValueSlot::Spilled { .. } => true,
    }
}

/// Extract an accounted trace from the replay cursor sequence produced by
/// the shared production projection reader and its actual value callbacks.
#[verifier::spinoff_prover]
proof fn account_mount_projection_replay<'a,P,S,B,V,E,Start,Lookup,Value>(
    owner:&'a P,head:crate::ObjectId,chain:crate::delta_chain::Chain,
    measured:crate::projection_recovery::Measured<B,V>,start:Start,lookup:Lookup,value:Value,
    history:Seq<crate::delta_replay::Cursor<(S,crate::overlay::OverlayMap)>>,
    pair:(crate::memo_projection::Projection<B>,V),
    checkpoint:spec_fn(Option<crate::ObjectId>,Seq<u8>,Option<Vec<u8>>)->bool,
) -> (states:Seq<ReplayCursor<S>>)
    where Start:FnOnce(&'a P)->S,
        Lookup:Fn(S,Option<crate::ObjectId>,&Vec<u8>)->Result<(S,Option<Vec<u8>>),E>,
        Value:Fn(S,&crate::checkpoint_value::ValueSlot)->Result<(S,Vec<u8>),E>,
    requires
        crate::projection_recovery::chain_batches(owner,head,chain,measured,start,lookup,value,history,pair),
        forall|s:S,tree:Option<crate::ObjectId>,key:&Vec<u8>,next:S,bytes:Option<Vec<u8>>|
            #[trigger] lookup.ensures((s,tree,key),Ok((next,bytes))) ==> checkpoint(tree,key@,bytes),
        forall|s:S,slot:&crate::checkpoint_value::ValueSlot,next:S,bytes:Vec<u8>|
            #[trigger] value.ensures((s,slot),Ok((next,bytes))) ==>
                inline_replay_bytes(*slot,bytes),
    ensures states.len()==chain.newest_first.len()+1,
        states[0].1.is_empty_snapshot(), states.last().1==pair.0.overlay,
        forall|i:int| 0<=i<chain.newest_first.len() ==> (#[trigger] states[i]).1.accounted_batch(
            (states[i].0,states[i].2),chain.tree,chain.newest_first@[chain.newest_first.len()-1-i].mutations@,
            states[i+1],checkpoint,|slot,bytes| inline_replay_bytes(slot,bytes)),
{
    let states=history.map(|_:int,c:crate::delta_replay::Cursor<(S,crate::overlay::OverlayMap)>|
        (c.state.0,c.state.1,c.totals));
    assert(measured.root==chain.tree);
    assert(states.last()==states[history.len()-1]);
    assert forall|i:int| 0<=i<chain.newest_first.len() implies (#[trigger] states[i]).1.accounted_batch(
        (states[i].0,states[i].2),chain.tree,chain.newest_first@[chain.newest_first.len()-1-i].mutations@,
        states[i+1],checkpoint,|slot,bytes| inline_replay_bytes(slot,bytes)) by {
        let before=history[i];
        let after=history[i+1];
        let step=chain.newest_first@[chain.newest_first.len()-1-i];
        assert(before.state.1.recovered_batch((before.state.0,before.totals),chain.tree,step.object,
            step.mutations@,lookup,value,states[i+1]));
        before.state.1.account_recovered_batch((before.state.0,before.totals),chain.tree,step.object,
            step.mutations@,lookup,value,states[i+1],checkpoint,|slot,bytes| inline_replay_bytes(slot,bytes));
    }
    states
}

/// The production resolver supplies the inline byte relation without any
/// assumption about the owner-specific spilled-value callbacks.
fn resolve_accounted_mount_slot<C,E,L,Chunk>(
    context:C,slot:&crate::checkpoint_value::ValueSlot,
    plain:crate::ObjectFormatVersion,chunked:crate::ObjectFormatVersion,load:L,chunk:Chunk,
) -> (out:Result<(C,Vec<u8>),crate::spill_record::ResolveError<E>>)
    where L:FnOnce(&C,crate::ObjectId)->Result<crate::ObjectRecord,E>,
        Chunk:FnOnce(&C,crate::ObjectId,u64,&crate::ObjectRecord)->Result<Vec<u8>,E>,
    requires
        forall|state:&C,id:crate::ObjectId| #[trigger] load.requires((state,id)),
        forall|state:&C,id:crate::ObjectId,n:u64,r:&crate::ObjectRecord|
            #[trigger] chunk.requires((state,id,n,r)),
    ensures out matches Ok((next,bytes)) ==> next==context && inline_replay_bytes(*slot,bytes),
{
    let result=crate::spill_record::resolve_replay_slot(context,slot,plain,chunked,load,chunk);
    proof {
        if let Ok((_,bytes))=&result {
            if let crate::checkpoint_value::ValueSlot::Inline(data) = slot {
                assert(bytes@==data@);
            }
        }
    }
    result
}

/// Consume the replay reader's successful certificate for the same owner
/// and head as the collector. The resulting entry is the startup value.
#[verifier::spinoff_prover]
fn fold_system_watermark_after_projection<'a,P:Ord,S,B,V,E,K,Load,Measure,Start,Lookup,Value,Check>(
    entries:&mut std::collections::BTreeMap<Vec<u8>,crate::checkpoint_value::ValueSlot>,
    key:Vec<u8>,
    pair:&(crate::memo_projection::Projection<B>,V),owner:&'a P,head:crate::ObjectId,
    load:Load,Ghost(measure):Ghost<Measure>,Ghost(start):Ghost<Start>,
    Ghost(lookup):Ghost<Lookup>,Ghost(value):Ghost<Value>,Ghost(base):Ghost<Option<Seq<u8>>>,
    Ghost(checkpoint):Ghost<spec_fn(Option<crate::ObjectId>,Seq<u8>,Option<Vec<u8>>)->bool>,
    tree:Option<crate::ObjectId>,depth:u64,
    recovered:&crate::hosted_recovered_roots::Loaded<P>,
    Ghost(image):Ghost<Seq<u8>>,Ghost(index):Ghost<Map<crate::ObjectId,crate::ArenaLocation>>,
    scheme:crate::root_wire::Scheme,version:crate::ObjectFormatVersion,check:Check,
) -> (out:Result<(),()>)
    where Load:Fn(&P,crate::ObjectId)->Result<crate::delta_chain::Head,E>,
        Measure:FnOnce(&P,Option<crate::ObjectId>)->Result<crate::projection_recovery::Measured<B,V>,E>,
        Start:FnOnce(&'a P)->S,
        Lookup:Fn(S,Option<crate::ObjectId>,&Vec<u8>)->Result<(S,Option<Vec<u8>>),E>,
        Value:Fn(S,&crate::checkpoint_value::ValueSlot)->Result<(S,Vec<u8>),E>,
        Check:Fn(&[u8])->Option<K>,
    requires
        crate::projection_recovery::recovered_batches(owner,head,load,measure,start,lookup,value,*pair),
        vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
        forall|owner_ref:&P,id:crate::ObjectId| #[trigger] load.requires((owner_ref,id)),
        crate::hosted_checkpoint_compaction::recovered_kv_head(recovered,*owner,head),
        forall|s:S,tree:Option<crate::ObjectId>,address:&Vec<u8>,next:S,bytes:Option<Vec<u8>>|
            #[trigger] lookup.ensures((s,tree,address),Ok((next,bytes))) ==> checkpoint(tree,address@,bytes),
        forall|s:S,slot:&crate::checkpoint_value::ValueSlot,next:S,bytes:Vec<u8>|
            #[trigger] value.ensures((s,slot),Ok((next,bytes))) ==> inline_replay_bytes(*slot,bytes),
        forall|owner_ref:&P,id:crate::ObjectId,decoded:crate::delta_chain::Head|
            #[trigger] load.ensures((owner_ref,id),Ok(decoded))
                ==> crate::hosted_checkpoint_compaction::authenticated_head(
                    recovered,image,index,scheme,id,version,check,decoded),
        vstd::std_specs::btree::btree_map_inv(old(entries)),
        vstd::laws_cmp::obeys_cmp::<Vec<u8>>(),vstd::laws_cmp::obeys_cmp_deep_eq::<Vec<u8>>(),
        key@==crate::hosted_mount_generation::mount_watermark_address(),
        old(entries).deep_view().get(key@)==match base { Some(bytes)=>Some(Ok(bytes)),None=>None },
    ensures crate::hosted_checkpoint_compaction::recovered_kv_head(recovered,*owner,head),
        out.is_err() ==> final(entries).deep_view()==old(entries).deep_view(),
        out.is_ok() ==> pair.0.tree==tree && final(entries).deep_view().get(key@)==match
            crate::hosted_mount_generation::projected_watermark(&pair.0.overlay,base) {
                Some(bytes)=>Some(Ok(bytes)),None=>None,
            },
{
    broadcast use vstd::std_specs::btree::group_btree_axioms;
    let updates=crate::checkpoint_fold::collect(owner,Some(head),tree,depth,load).map_err(|_| ())?;
    let ghost address=key@;
    assert(key.deep_view() =~= address);
    let update=match updates.get::<Vec<u8>>(&key) {
        None => None,
        Some(None) => Some(None),
        Some(Some(slot)) => {
            let crate::checkpoint_value::ValueSlot::Inline(bytes)=slot else { return Err(()); };
            let copy=crate::checkpoint_value::ValueSlot::Inline(bytes.clone());
            proof {
                slot.view_matches_slot();
                copy.view_matches_slot();
                assert(slot.deep_view()==copy.deep_view());
            }
            Some(Some(copy))
        },
    };
    assert(update.deep_view()==updates.deep_view().get(address));
    let ghost (collected,terminal)=choose|steps:Seq<crate::delta_chain::Step>,end:Option<crate::ObjectId>|
        #[trigger] crate::checkpoint_fold::follows(owner,Some(head),steps,end,load)
        && crate::checkpoint_fold::ends_at(owner,steps,end,tree,load)
        && steps.len()==depth && updates.deep_view()==crate::checkpoint_fold::chain_slots(steps);
    let ghost (chain,end,measured,history)=choose|
        chain:crate::delta_chain::Chain,end:Option<crate::ObjectId>,
        measured:crate::projection_recovery::Measured<B,V>,
        history:Seq<crate::delta_replay::Cursor<(S,crate::overlay::OverlayMap)>>|
            #[trigger] crate::delta_chain::complete(owner,head,chain,end,load)
            && #[trigger] measure.ensures((owner,chain.tree),Ok(measured))
            && #[trigger] crate::projection_recovery::chain_batches(owner,head,chain,measured,start,lookup,value,history,*pair);
    proof {
        crate::hosted_checkpoint_cold_slot::retained_adapters_agree(
            recovered,owner,image,index,scheme,version,load,load,check,check,
        );
        crate::hosted_checkpoint_compaction::retained_decoder_orders_deltas(
            recovered,image,index,scheme,version,check,load,
        );
        crate::hosted_checkpoint_cold_slot::collected_slot_for_projection(
            owner,head,tree,collected,terminal,load,key@,
        );
    }
    let ghost steps=chain.newest_first@;
    proof {
        assert forall|i:int,j:int,k:int| 0<=i<steps.len() && 0<=j<k<steps[i].mutations.len()
            implies (#[trigger] steps[i].mutations@[j]).key@!=(#[trigger] steps[i].mutations@[k]).key@ by {
            crate::delta_chain::at(owner,head,steps,end,load,i);
            let row=steps[i];
            let previous=if i+1<steps.len() {Some(steps[i+1].object)} else {end};
            assert(load.ensures((owner,row.object),Ok(crate::delta_chain::Head::Delta {
                previous,depth:row.depth,delta_bytes:row.delta_bytes,mutations:row.mutations,totals:row.totals,
            })));
            ordered_watermark_keys_are_distinct(row.mutations@,j,k);
        }
    }
    let ghost newest=select_newest_watermark_row(steps);
    proof {
        if let Some((i,j))=newest {
            crate::checkpoint_fold::selected_chain_slot(steps,key@);
            let row=steps[i].mutations@[j];
            assert(crate::checkpoint_fold::chain_slots(steps).get(key@)==Some(row.value.deep_view()));
            if let Some(slot)=row.value {
                slot.view_matches_slot();
                assert(slot.slot_view() is Ok);
            }
        }
    }
    let ghost states=account_mount_projection_replay(owner,head,chain,measured,start,lookup,value,history,*pair,checkpoint);
    fold_replayed_system_watermark::<S>(
        entries,key,update,Ghost(base),Ghost(chain.newest_first@),Ghost(states),Ghost(chain.tree),
        Ghost(checkpoint),Ghost(newest),&pair.0.overlay,
    );
    Ok(())
}

/// Build the pre-fold watermark entry from the retained checkpoint's routed
/// point read. The separately captured tree must be the collector's tree.
#[verifier::spinoff_prover]
fn retained_checkpoint_watermark_base<P:Ord,E,K,Load,Validate>(
    recovered:&crate::hosted_recovered_roots::Loaded<P>,owner:&P,root:crate::ObjectId,
    expected_tree:Option<crate::ObjectId>,key:Vec<u8>,
    version:crate::ObjectFormatVersion,scheme:crate::root_wire::Scheme,load:Load,validate:Validate,
    Ghost(image):Ghost<&Seq<u8>>,Ghost(index):Ghost<&Map<crate::ObjectId,crate::ArenaLocation>>,
    Ghost(levels):Ghost<Seq<Seq<crate::checkpoint_descent::Loaded>>>,Ghost(route):Ghost<Seq<int>>,
    Ghost(built):Ghost<Map<crate::ObjectId,crate::ObjectRecord>>,
    Ghost(source):Ghost<Seq<crate::checkpoint_entries::Row>>,namespace:u64,minimum:u64,
) -> (out:Result<(std::collections::BTreeMap<Vec<u8>,crate::checkpoint_value::ValueSlot>,Ghost<Seq<u8>>),()>)
    where Load:Fn(&P,crate::ObjectId)->Result<crate::ObjectRecord,E>+Copy,
        Validate:Fn(&[u8])->Result<(),K>+Copy,
    requires
        crate::hosted_recovered_roots::retained(recovered,*image,*index,scheme),
        vstd::laws_cmp::obeys_cmp::<Vec<u8>>(),vstd::laws_cmp::obeys_cmp_deep_eq::<Vec<u8>>(),
        key@==crate::hosted_mount_generation::mount_watermark_address(),
        0<levels.len(),levels.last().len()==1,levels.last()[0].object==root,
        crate::hosted_checkpoint_recovered_closure::row_route(levels,(levels.len()-1) as nat,0,route),
        levels[0][route.first()].node is Leaf,
        forall|p:&P,id:crate::ObjectId| #[trigger] load.requires((p,id)),
        forall|address:&[u8]| #[trigger] validate.requires((address,)),
        forall|p:&P,id:crate::ObjectId,record:crate::ObjectRecord|
            #[trigger] load.ensures((p,id),Ok(record)) ==> recovered.records@.contains_key(id)
                && crate::hosted_journal_history::media_record(*image,(id,(*index)[id]),scheme,record),
        forall|d:int| 0<=d<route.len() ==> {
            let page=#[trigger] levels[d][route[d]];
            let id=page.object;
            &&& recovered.records@.contains_key(id) && built.contains_key(id)
            &&& recovered.records@[id].same_contents(&built[id])
            &&& crate::checkpoint_record::parsed(&built[id],page.node,validate)
        },
        crate::checkpoint_leaf_record::encoded(built[levels[0][route.first()].object],version,source),
        crate::hosted_checkpoint_cold_slot::contains_watermark(source,namespace,minimum),
    ensures
        out matches Ok((entries,row)) ==> expected_tree==Some(root)
            && vstd::std_specs::btree::btree_map_inv(&entries)
            && entries.deep_view().get(key@)==Some(Ok(row@))
            && (crate::mount_watermark_codec::decoded_mount_watermark(row@) matches Some((owner,sequence))
                && owner==namespace && sequence>=minimum)
            && crate::hosted_checkpoint_cold_slot::retained_watermark_row(
                recovered,*image,*index,scheme,version,levels[0][route.first()].object,row@),
{
    broadcast use vstd::std_specs::btree::group_btree_axioms;
    let Some(expected)=expected_tree else { return Err(()); };
    if !expected.same(&root) { return Err(()); }
    let key_bytes=key.as_slice();
    let bytes=crate::hosted_checkpoint_cold_slot::read_routed_mount_bytes(
        recovered,owner,root,key_bytes,version,scheme,load,validate,
        Ghost(image),Ghost(index),Ghost(levels),Ghost(route),Ghost(built),Ghost(source),namespace,minimum,
    )?;
    let ghost row=bytes@;
    let mut entries=std::collections::BTreeMap::new();
    assert(key.deep_view() =~= key@);
    let slot=crate::checkpoint_value::ValueSlot::Inline(bytes);
    proof { slot.view_matches_slot(); }
    crate::checkpoint_fold::apply_slot(&mut entries,key,Some(slot));
    Ok((entries,Ghost(row)))
}

/// Use a retained prior checkpoint as the input to folding. The shared
/// collector and startup projection establish that it is their common base.
#[verifier::spinoff_prover]
fn fold_system_watermark_from_retained_base<'a,P:Ord,S,B,V,E,K,R,Load,Measure,Start,Lookup,Value,Check,ReadPage,Validate>(
    key:Vec<u8>,pair:&(crate::memo_projection::Projection<B>,V),owner:&'a P,head:crate::ObjectId,
    load:Load,read_page:ReadPage,validate:Validate,Ghost(measure):Ghost<Measure>,Ghost(start):Ghost<Start>,
    Ghost(lookup):Ghost<Lookup>,Ghost(value):Ghost<Value>,
    Ghost(checkpoint):Ghost<spec_fn(Option<crate::ObjectId>,Seq<u8>,Option<Vec<u8>>)->bool>,
    root:crate::ObjectId,depth:u64,recovered:&crate::hosted_recovered_roots::Loaded<P>,
    scheme:crate::root_wire::Scheme,version:crate::ObjectFormatVersion,check:Check,
    Ghost(image):Ghost<&Seq<u8>>,Ghost(index):Ghost<&Map<crate::ObjectId,crate::ArenaLocation>>,
    Ghost(levels):Ghost<Seq<Seq<crate::checkpoint_descent::Loaded>>>,Ghost(route):Ghost<Seq<int>>,
    Ghost(built):Ghost<Map<crate::ObjectId,crate::ObjectRecord>>,
    Ghost(source):Ghost<Seq<crate::checkpoint_entries::Row>>,namespace:u64,minimum:u64,
) -> (out:Result<(std::collections::BTreeMap<Vec<u8>,crate::checkpoint_value::ValueSlot>,Ghost<Seq<u8>>),()>)
    where Load:Fn(&P,crate::ObjectId)->Result<crate::delta_chain::Head,E>,
        Measure:FnOnce(&P,Option<crate::ObjectId>)->Result<crate::projection_recovery::Measured<B,V>,E>,
        Start:FnOnce(&'a P)->S,
        Lookup:Fn(S,Option<crate::ObjectId>,&Vec<u8>)->Result<(S,Option<Vec<u8>>),E>,
        Value:Fn(S,&crate::checkpoint_value::ValueSlot)->Result<(S,Vec<u8>),E>,
        Check:Fn(&[u8])->Option<K>,
        ReadPage:Fn(&P,crate::ObjectId)->Result<crate::ObjectRecord,E>+Copy,
        Validate:Fn(&[u8])->Result<(),R>+Copy,
    requires
        crate::projection_recovery::recovered_batches(owner,head,load,measure,start,lookup,value,*pair),
        vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
        forall|owner_ref:&P,id:crate::ObjectId| #[trigger] load.requires((owner_ref,id)),
        crate::hosted_checkpoint_compaction::recovered_kv_head(recovered,*owner,head),
        forall|s:S,tree:Option<crate::ObjectId>,address:&Vec<u8>,next:S,bytes:Option<Vec<u8>>|
            #[trigger] lookup.ensures((s,tree,address),Ok((next,bytes))) ==> checkpoint(tree,address@,bytes),
        forall|s:S,slot:&crate::checkpoint_value::ValueSlot,next:S,bytes:Vec<u8>|
            #[trigger] value.ensures((s,slot),Ok((next,bytes))) ==> inline_replay_bytes(*slot,bytes),
        forall|owner_ref:&P,id:crate::ObjectId,decoded:crate::delta_chain::Head|
            #[trigger] load.ensures((owner_ref,id),Ok(decoded))
                ==> crate::hosted_checkpoint_compaction::authenticated_head(
                    recovered,*image,*index,scheme,id,version,check,decoded),
        crate::hosted_recovered_roots::retained(recovered,*image,*index,scheme),
        vstd::laws_cmp::obeys_cmp::<Vec<u8>>(),vstd::laws_cmp::obeys_cmp_deep_eq::<Vec<u8>>(),
        key@==crate::hosted_mount_generation::mount_watermark_address(),
        0<levels.len(),levels.last().len()==1,levels.last()[0].object==root,
        crate::hosted_checkpoint_recovered_closure::row_route(levels,(levels.len()-1) as nat,0,route),
        levels[0][route.first()].node is Leaf,
        forall|p:&P,id:crate::ObjectId| #[trigger] read_page.requires((p,id)),
        forall|address:&[u8]| #[trigger] validate.requires((address,)),
        forall|p:&P,id:crate::ObjectId,record:crate::ObjectRecord|
            #[trigger] read_page.ensures((p,id),Ok(record)) ==> recovered.records@.contains_key(id)
                && crate::hosted_journal_history::media_record(*image,(id,(*index)[id]),scheme,record),
        forall|d:int| 0<=d<route.len() ==> {
            let page=#[trigger] levels[d][route[d]];
            let id=page.object;
            &&& recovered.records@.contains_key(id) && built.contains_key(id)
            &&& recovered.records@[id].same_contents(&built[id])
            &&& crate::checkpoint_record::parsed(&built[id],page.node,validate)
        },
        crate::checkpoint_leaf_record::encoded(built[levels[0][route.first()].object],version,source),
        crate::hosted_checkpoint_cold_slot::contains_watermark(source,namespace,minimum),
    ensures out matches Ok((entries,base)) ==>
        pair.0.tree==Some(root)
        && crate::hosted_checkpoint_cold_slot::retained_watermark_row(
            recovered,*image,*index,scheme,version,levels[0][route.first()].object,base@)
        && entries.deep_view().get(key@)==match
            crate::hosted_mount_generation::projected_watermark(&pair.0.overlay,Some(base@)) {
                Some(bytes)=>Some(Ok(bytes)),None=>None,
            },
{
    let base_key=key.clone();
    let (mut entries,Ghost(base))=retained_checkpoint_watermark_base(
        recovered,owner,root,Some(root),base_key,version,scheme,read_page,validate,
        Ghost(image),Ghost(index),Ghost(levels),Ghost(route),Ghost(built),Ghost(source),namespace,minimum,
    )?;
    fold_system_watermark_after_projection::<P,S,B,V,E,K,Load,Measure,Start,Lookup,Value,Check>(
        &mut entries,key,pair,owner,head,load,Ghost(measure),Ghost(start),Ghost(lookup),Ghost(value),
        Ghost(Some(base)),Ghost(checkpoint),Some(root),depth,recovered,Ghost(*image),Ghost(*index),scheme,version,check,
    )?;
    Ok((entries,Ghost(base)))
}

/// Carry the exact folded watermark through the leaf encoder. The row list
/// comes from the page builder's selected partition of the folded entries.
fn encode_checkpoint_leaf_with_folded_watermark(
    entries:&std::collections::BTreeMap<Vec<u8>,crate::checkpoint_value::ValueSlot>,
    rows:&[crate::checkpoint_entries::Row],version:crate::ObjectFormatVersion,
    Ghost(ordinal):Ghost<int>,Ghost(folded):Ghost<Seq<u8>>,
) -> (out:Result<crate::ObjectRecord,crate::checkpoint_leaf_record::EncodeError>)
    requires
        entries.deep_view().get(crate::hosted_mount_generation::mount_watermark_address())==Some(Ok(folded)),
        0<=ordinal<rows.len(),
        rows@[ordinal].key@==crate::hosted_mount_generation::mount_watermark_address(),
        forall|i:int| 0<=i<rows.len() ==> entries.deep_view().get((#[trigger] rows@[i]).key@)
            ==Some(crate::checkpoint_window::image(rows@[i]).1),
    ensures out matches Ok(record) ==>
        crate::checkpoint_leaf_record::encoded(record,version,rows@)
        && (rows@[ordinal].value matches crate::checkpoint_value::ValueSlot::Inline(bytes) && bytes@==folded),
{
    proof {
        let row=rows@[ordinal];
        assert(crate::checkpoint_window::image(row).1==Ok(folded));
        assert(row.value.slot_view()==Ok(folded));
    }
    crate::checkpoint_leaf_record::encode(rows,version)
}

/// Reopening the selected replacement must supply the same physical leaf
/// contents emitted by the fold, and the route must lead to that leaf.
#[verifier::spinoff_prover]
fn read_published_folded_checkpoint_watermark<P:Ord,E,K,Load,Validate>(
    recovered:&crate::hosted_recovered_roots::Loaded<P>,owner:&P,root:crate::ObjectId,key:&[u8],
    version:crate::ObjectFormatVersion,scheme:crate::root_wire::Scheme,load:Load,validate:Validate,
    Ghost(image):Ghost<&Seq<u8>>,Ghost(index):Ghost<&Map<crate::ObjectId,crate::ArenaLocation>>,
    Ghost(levels):Ghost<Seq<Seq<crate::checkpoint_descent::Loaded>>>,Ghost(route):Ghost<Seq<int>>,
    Ghost(built):Ghost<Map<crate::ObjectId,crate::ObjectRecord>>,
    Ghost(rows):Ghost<Seq<crate::checkpoint_entries::Row>>,
    Ghost(ordinal):Ghost<int>,Ghost(folded):Ghost<Seq<u8>>,
    namespace:u64,sequence:u64,
) -> (out:Result<Vec<u8>,()>)
    where Load:Fn(&P,crate::ObjectId)->Result<crate::ObjectRecord,E>+Copy,
        Validate:Fn(&[u8])->Result<(),K>+Copy,
    requires
        crate::hosted_recovered_roots::retained(recovered,*image,*index,scheme),
        key@==crate::hosted_mount_generation::mount_watermark_address(),
        0<levels.len(),levels.last().len()==1,levels.last()[0].object==root,
        crate::hosted_checkpoint_recovered_closure::row_route(levels,(levels.len()-1) as nat,0,route),
        levels[0][route.first()].node is Leaf,
        forall|p:&P,id:crate::ObjectId| #[trigger] load.requires((p,id)),
        forall|address:&[u8]| #[trigger] validate.requires((address,)),
        forall|p:&P,id:crate::ObjectId,record:crate::ObjectRecord|
            #[trigger] load.ensures((p,id),Ok(record)) ==> recovered.records@.contains_key(id)
                && crate::hosted_journal_history::media_record(*image,(id,(*index)[id]),scheme,record),
        forall|d:int| 0<=d<route.len() ==> {
            let page=#[trigger] levels[d][route[d]];
            let id=page.object;
            &&& recovered.records@.contains_key(id) && built.contains_key(id)
            &&& recovered.records@[id].same_contents(&built[id])
            &&& crate::checkpoint_record::parsed(&built[id],page.node,validate)
        },
        crate::checkpoint_leaf_record::encoded(built[levels[0][route.first()].object],version,rows),
        0<=ordinal<rows.len(),
        rows[ordinal].key@==crate::hosted_mount_generation::mount_watermark_address(),
        rows[ordinal].value matches crate::checkpoint_value::ValueSlot::Inline(bytes) && bytes@==folded,
        crate::mount_watermark_codec::decoded_mount_watermark(folded)==Some((namespace,sequence)),
        forall|j:int| 0<=j<rows.len() && j!=ordinal
            ==> (#[trigger] rows[j]).key@!=crate::hosted_mount_generation::mount_watermark_address(),
    ensures out matches Ok(bytes) ==> bytes@==folded
        && crate::hosted_checkpoint_cold_slot::retained_watermark_row(
            recovered,*image,*index,scheme,version,levels[0][route.first()].object,bytes@),
{
    proof {
        crate::hosted_checkpoint_cold_slot::certify_watermark_row(rows,ordinal,namespace,sequence);
    }
    let bytes=crate::hosted_checkpoint_cold_slot::read_routed_mount_bytes(
        recovered,owner,root,key,version,scheme,load,validate,
        Ghost(image),Ghost(index),Ghost(levels),Ghost(route),Ghost(built),Ghost(rows),namespace,sequence,
    )?;
    proof {
        let (j,next)=choose|j:int,next:u64| 0<=j<rows.len()
            && #[trigger] crate::hosted_checkpoint_cold_slot::watermark_value(rows[j],namespace,next)
            && (rows[j].value matches crate::checkpoint_value::ValueSlot::Inline(stored) && stored@==bytes@);
        assert(j==ordinal);
    }
    Ok(bytes)
}

}

#[path = "hosted_mount_checkpoint_cut.rs"]
mod checkpoint_cut;
