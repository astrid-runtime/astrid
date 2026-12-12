// Bind recovered audit reads to a captured projection.
verus! {
/// Refine the native guarded snapshot handoff for a view with a published
/// root map and arena generation sampled under the same writer guard.
pub(super) fn capture_recovered_root<G,Select,Materialize,T>(
    owner:&u64,acquired:Result<G,u8>,select:Select,materialize:Materialize,
) -> (out:Result<Option<(crate::RootState,u64,T)>,u8>)
    where Select:Fn(&G,&u64)->Option<(crate::RootState,u64)>,
        Materialize:FnOnce(G,crate::RootState,u64)->Result<T,u8>,
    requires acquired matches Ok(g) ==> select.requires((&g,owner)),
        forall|g:G,root:crate::RootState,generation:u64| acquired == Ok(g)
            && #[trigger] select.ensures((&g,owner),Some((root,generation))) ==> materialize.requires((g,root,generation)),
    ensures match acquired {
        Err(error) => out == Err(error),
        Ok(g) => match out {
            Ok(None) => select.ensures((&g,owner),None),
            Ok(Some((root,generation,records))) => select.ensures((&g,owner),Some((root,generation)))
                && materialize.ensures((g,root,generation),Ok(records)),
            Err(error) => exists|root:crate::RootState,generation:u64|
                #[trigger] select.ensures((&g,owner),Some((root,generation)))
                && materialize.ensures((g,root,generation),Err(error)),
        },
    },
{
    let read = |guard:G,at:&u64| -> (out:Result<Option<(crate::RootState,u64,T)>,u8>)
        requires at == owner, acquired == Ok(guard),
        ensures match out {
            Ok(None) => select.ensures((&guard,at),None),
            Ok(Some((root,generation,records))) => select.ensures((&guard,at),Some((root,generation)))
                && materialize.ensures((guard,root,generation),Ok(records)),
            Err(error) => exists|root:crate::RootState,generation:u64|
                #[trigger] select.ensures((&guard,at),Some((root,generation)))
                && materialize.ensures((guard,root,generation),Err(error)),
        },
    {
        let Some((root,generation)) = select(&guard,at) else { return Ok(None); };
        let records = materialize(guard,root,generation)?;
        Ok(Some((root,generation,records)))
    };
    crate::root_transition::snapshot_guarded(owner,acquired,read)
}

/// The preloaded records, owner roots and arena generation belong to one guarded view.
struct RecoveredAuditView<'a> {
    roots:&'a std::collections::BTreeMap<u64,crate::RootState>,
    generation:u64,
    records:&'a std::collections::BTreeMap<ObjectId,ObjectRecord>,
}

fn capture_preloaded_audit<'a>(
    owner:&u64,acquired:Result<RecoveredAuditView<'a>,u8>,invalid:u8,
) -> (out:Result<Option<(crate::RootState,u64,Vec<(ObjectId,&'a ObjectRecord)>)>,u8>)
    requires acquired matches Ok(view) ==> vstd::std_specs::btree::btree_map_inv(view.roots)
        && crate::closure_walk::Source::valid(&crate::closure_load::Preload(view.records)),
    ensures match acquired {
        Err(error) => out == Err(error),
        Ok(view) => match out {
            Ok(None) => !view.roots@.contains_key(*owner),
            Ok(Some((root,generation,rows))) => {
                let ids = crate::closure_load::row_ids(rows@).to_set();
                let graph = crate::closure_walk::Source::edges(&crate::closure_load::Preload(view.records));
                &&& view.roots@.contains_key(*owner) && root == view.roots@[*owner]
                &&& generation == view.generation
                &&& crate::closure_walk::closed(root.commit,Set::empty(),graph,ids)
                &&& (forall|nodes:Set<ObjectId>| #[trigger] crate::closure_walk::closed(root.commit,Set::empty(),graph,nodes) ==> ids.subset_of(nodes))
                &&& (forall|i:int| 0 <= i < rows.len() ==> view.records@.contains_key(rows@[i].0)
                    && (#[trigger] rows@[i]).1.contents() == view.records@[rows@[i].0].contents())
            },
            Err(error) => error == invalid,
        },
    },
{
    let select = |view:&RecoveredAuditView<'a>,at:&u64| -> (out:Option<(crate::RootState,u64)>)
        requires vstd::std_specs::btree::btree_map_inv(view.roots),
        ensures out == if view.roots@.contains_key(*at) {Some((view.roots@[*at],view.generation))} else {None},
    {
        let root = crate::root_transition::published(view.roots,at)?;
        Some((root,view.generation))
    };
    let materialize = |view:RecoveredAuditView<'a>,root:crate::RootState,_:u64|
        -> (out:Result<Vec<(ObjectId,&'a ObjectRecord)>,u8>)
        requires crate::closure_walk::Source::valid(&crate::closure_load::Preload(view.records)),
        ensures match out {
            Ok(rows) => {
                let ids = crate::closure_load::row_ids(rows@).to_set();
                let graph = crate::closure_walk::Source::edges(&crate::closure_load::Preload(view.records));
                &&& crate::closure_walk::closed(root.commit,Set::empty(),graph,ids)
                &&& (forall|nodes:Set<ObjectId>| #[trigger] crate::closure_walk::closed(root.commit,Set::empty(),graph,nodes) ==> ids.subset_of(nodes))
                &&& (forall|i:int| 0 <= i < rows.len() ==> view.records@.contains_key(rows@[i].0)
                    && (#[trigger] rows@[i]).1.contents() == view.records@[rows@[i].0].contents())
            },
            Err(error) => error == invalid,
        },
    {
        match crate::closure_load::materialize(view.records,root.commit) {
            Ok(rows) => Ok(rows),
            Err(_) => Err(invalid),
        }
    };
    capture_recovered_root(owner,acquired,select,materialize)
}

/// Drive closure collection directly through the addressed record reader.
fn collect_captured_objects<L>(
    root:ObjectId,owner:&u64,load:L,source:Ghost<spec_fn(u64,ObjectId,ObjectRecord)->bool>,
    candidates:Ghost<Set<ObjectId>>,reject:u8,
) -> (out:Result<std::collections::BTreeMap<ObjectId,ObjectRecord>,crate::closure_walk::Failure<ObjectId,u8>>)
    where L:Fn(ObjectId)->Result<Option<ObjectRecord>,u8>+Copy,
    requires vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        forall|id:ObjectId| #[trigger] load.requires((id,)),
        forall|id:ObjectId,record:ObjectRecord| #[trigger] load.ensures((id,),Ok(Some(record))) ==>
            (source@)(*owner,id,record) && candidates@.contains(id),
        forall|id:ObjectId,l:ObjectRecord,r:ObjectRecord|
            #![trigger (source@)(*owner,id,l), (source@)(*owner,id,r)]
            (source@)(*owner,id,l) && (source@)(*owner,id,r) ==> l.same_contents(&r),
    ensures out matches Ok(records) ==> vstd::std_specs::btree::btree_map_inv(&records)
        && forall|id:ObjectId| #[trigger] records@.contains_key(id) ==>
        exists|record:ObjectRecord| #[trigger] (source@)(*owner,id,record) && records@[id].same_contents(&record),
{
    let ghost domain = candidates@.filter(|id:ObjectId| exists|r:ObjectRecord| #[trigger] (source@)(*owner,id,r));
    let expected = Ghost(Map::new(domain,|id:ObjectId| choose|r:ObjectRecord| #[trigger] (source@)(*owner,id,r)));
    let addressed = |id:ObjectId| -> (out:Result<ObjectRecord,u8>)
        ensures out matches Ok(record) ==> load.ensures((id,),Ok(Some(record))),
    { load(id)?.ok_or(reject) };
    proof {
        assert forall|id:ObjectId,record:ObjectRecord| #[trigger] addressed.ensures((id,),Ok(record)) implies
            expected@.contains_key(id) && record.same_contents(&expected@[id]) by {
            assert(load.ensures((id,),Ok(Some(record))));
            assert((source@)(*owner,id,record));
            assert(domain.contains(id));
            assert((source@)(*owner,id,expected@[id]));
        }
    }
    let out = crate::closure_load::collect_captured(root,addressed,expected);
    proof {
        if let Ok(records) = &out {
            assert forall|id:ObjectId| #[trigger] records@.contains_key(id) implies
                exists|r:ObjectRecord| #[trigger] (source@)(*owner,id,r) && records@[id].same_contents(&r) by {
                assert(expected@.contains_key(id));
                assert((source@)(*owner,id,expected@[id]));
            }
        }
    }
    out
}

/// Close the owning graph using authenticated reads from one captured durable view.
fn collect_durable_audit_records<D,M,H,I>(root:ObjectId,owner:&u64,generation:u64,current:u64,
    warm:&Option<(u64,ObjectId,std::sync::Arc<ObjectRecord>)>,
    lifecycle:u8,recovery:Result<(),u8>,
    pending:&std::collections::BTreeMap<ObjectId,
        crate::overlay_object::Object<std::sync::Arc<ObjectRecord>,crate::ArenaLocation,D>>,
    index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    current_pending:&std::collections::BTreeMap<ObjectId,u64>,
    current_index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    reader:&crate::read_admission::Reader<M>,format:crate::indexed_frame::Format,
    hash:H,identify:I,digest:Ghost<spec_fn(ObjectRecord)->Seq<u8>>,
    reject:u8)
    -> (out:Result<std::collections::BTreeMap<ObjectId,ObjectRecord>,crate::closure_walk::Failure<ObjectId,u8>>)
    where M:crate::positional_read::Media,
        H:FnOnce([u8;8],u64,&[u8])->[u8;32]+Copy, I:FnOnce(&ObjectRecord)->[u8;32]+Copy,
    requires vstd::laws_cmp::obeys_cmp::<std::sync::Arc<u64>>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<std::sync::Arc<u64>>(),
        vstd::laws_cmp::obeys_cmp::<(u64,ObjectId)>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<(u64,ObjectId)>(),
        vstd::std_specs::cmp::borrowed_key_ordering_matches::<std::sync::Arc<u64>,u64>(),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::std_specs::btree::btree_map_inv(pending),vstd::std_specs::btree::btree_map_inv(index),
        vstd::std_specs::btree::btree_map_inv(current_pending),
        vstd::std_specs::btree::btree_map_inv(current_index),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
        forall|r:&ObjectRecord,d:[u8;32]| #[trigger] identify.ensures((r,),d) ==> d@ == (digest@)(*r),
    ensures out matches Ok(records) ==> vstd::std_specs::btree::btree_map_inv(&records)
        && forall|id:ObjectId| #[trigger] records@.contains_key(id) ==>
            staged_or_durable(id,records@[id],Map::empty(),warm,*owner,
                pending_records(pending@),current_pending@.dom().union(current_index@.dom()),generation,current,
                index@,reader.file.image(),format.scheme,digest@),
{
    let members = Ghost(current_pending@.dom().union(current_index@.dom()));
    let source = Ghost(captured_source(warm,pending@,members@,generation,current,index@,
        reader.file.image(),format.scheme,digest@));
    let extra = Ghost(match warm { Some((_,id,_)) => Set::empty().insert(*id), None => Set::empty() });
    let candidates = Ghost(pending@.dom().union(index@.dom()).union(extra@));
    let load = |id:ObjectId| -> (out:Result<Option<ObjectRecord>,u8>)
        ensures out matches Ok(Some(record)) ==> (source@)(*owner,id,record) && candidates@.contains(id),
    {
        let staged = std::collections::BTreeMap::<ObjectId,ObjectRecord>::new();
        assert(staged@ =~= Map::empty());
        match captured_object(id,owner,generation,current,&staged,warm,lifecycle,recovery,pending,index,
            current_pending,current_index,reader,format,hash,identify,digest) {
            Ok(record) => {
                proof {
                    if let Some(r) = &record {
                        assert((source@)(*owner,id,*r));
                        assert(candidates@.contains(id));
                    }
                }
                Ok(record)
            },
            Err(_) => Err(reject),
        }
    };
    proof {
        assert forall|id:ObjectId,l:ObjectRecord,r:ObjectRecord|
            #![trigger (source@)(*owner,id,l), (source@)(*owner,id,r)]
            (source@)(*owner,id,l) && (source@)(*owner,id,r) implies l.same_contents(&r) by {
            same_captured_record(id,l,r,Map::empty(),warm,*owner,pending_records(pending@),members@,
                (generation,current),index@,reader.file.image(),format.scheme,digest@);
        }
    }
    let out = collect_captured_objects(root,owner,load,source,candidates,reject);
    proof {
        if let Ok(records) = &out {
            assert forall|id:ObjectId| #[trigger] records@.contains_key(id) implies
                staged_or_durable(id,records@[id],Map::empty(),warm,*owner,pending_records(pending@),
                    members@,generation,current,index@,reader.file.image(),format.scheme,digest@) by {
                let original = choose|r:ObjectRecord| #[trigger] (source@)(*owner,id,r)
                    && records@[id].same_contents(&r);
                assert((source@)(*owner,id,original));
                copy_captured_record(id,records@[id],original,Map::empty(),warm,*owner,pending_records(pending@),
                    members@,(generation,current),index@,reader.file.image(),format.scheme,digest@);
            }
        }
    }
    out
}

/// Copy the admitted record at the requested address in the owning closure.
fn load_collected_record(id:ObjectId,records:&std::collections::BTreeMap<ObjectId,ObjectRecord>)
    -> (out:Option<ObjectRecord>)
    requires vstd::laws_cmp::obeys_cmp::<ObjectId>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::std_specs::btree::btree_map_inv(records),
    ensures out.is_some() == records@.contains_key(id),
        out matches Some(record) ==> record.same_contents(&records@[id]),
{
    match crate::closure_load::preloaded(id,records) {
        Ok(record) => Some(record.owned_record()),
        Err(_) => None,
    }
}

/// Require the same generation for the locations, reader and current engine state.
fn admit_audit_generation<M:crate::positional_read::Media>(
    captured:u64,current:u64,reader:&crate::read_admission::Reader<M>,
) -> (out:bool)
    ensures out == (captured == reader.generation && captured == current),
{
    let Some(read) = crate::batch_slots::BatchRead::begin(captured,reader.generation()) else {
        return false;
    };
    read.confirm(current).is_some()
}

/// Read the exact audit point, then pass its returned bytes to the production decoder.
fn decode_captured_audit<D,M,H,I,F,A,Decode,R>(
    namespace:&str,key:&str,owner:&u64,requested:crate::RootState,
    recovered_roots:&std::collections::BTreeMap<u64,crate::RootState>,
    generation:u64,current:u64,
    warm:&Option<(u64,ObjectId,std::sync::Arc<ObjectRecord>)>,
    lifecycle:u8,recovery:Result<(),u8>,
    pending:&std::collections::BTreeMap<ObjectId,
        crate::overlay_object::Object<std::sync::Arc<ObjectRecord>,crate::ArenaLocation,D>>,
    index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    current_pending:&std::collections::BTreeMap<ObjectId,u64>,
    current_index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    reader:&crate::read_admission::Reader<M>,format:crate::indexed_frame::Format,
    hash:H,identify:I,digest:Ghost<spec_fn(ObjectRecord)->Seq<u8>>,
    version:ObjectFormatVersion,check:F,translate:A,
    versions:(ObjectFormatVersion,ObjectFormatVersion,ObjectFormatVersion),
    maximum:u32,decode:Decode,errors:(u8,u8,u8),
) -> (out:Result<Option<R>,u8>)
    where M:crate::positional_read::Media,
        H:FnOnce([u8;8],u64,&[u8])->[u8;32]+Copy, I:FnOnce(&ObjectRecord)->[u8;32]+Copy, F:Fn(&[u8])->Option<u8>+Copy,
        A:Fn(ObjectId,crate::delta_totals::ApplyError<u8>)->u8,
        Decode:FnOnce(&Vec<u8>)->Result<R,u8>,
    requires vstd::laws_cmp::obeys_cmp::<std::sync::Arc<u64>>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<std::sync::Arc<u64>>(),
        vstd::laws_cmp::obeys_cmp::<(u64,ObjectId)>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<(u64,ObjectId)>(),
        vstd::std_specs::cmp::borrowed_key_ordering_matches::<std::sync::Arc<u64>,u64>(),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::std_specs::btree::btree_map_inv(recovered_roots),
        vstd::std_specs::btree::btree_map_inv(pending),vstd::std_specs::btree::btree_map_inv(index),
        vstd::std_specs::btree::btree_map_inv(current_pending),
        vstd::std_specs::btree::btree_map_inv(current_index),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
        forall|r:&ObjectRecord,d:[u8;32]| #[trigger] identify.ensures((r,),d) ==> d@ == (digest@)(*r),
        forall|key:&[u8]| #[trigger] check.requires((key,)),
        forall|id:ObjectId,e:crate::delta_totals::ApplyError<u8>| #[trigger] translate.requires((id,e)),
        forall|bytes:&Vec<u8>| #[trigger] decode.requires((bytes,)),
    ensures (!recovered_roots@.contains_key(*owner) || recovered_roots@[*owner] != requested) ==> out == Err(errors.0),
        (generation != current || generation != reader.generation) ==> out == Err(errors.0),
        out matches Ok(Some(_)) ==> recovered_roots@.contains_key(*owner) && recovered_roots@[*owner] == requested
            && generation == current && generation == reader.generation,
        out matches Ok(Some(intent)) ==> exists|g:crate::header_graph::Graph,projection:crate::memo_projection::Projection<()>,bytes:Vec<u8>|
            #[trigger] captured_audit_selection(owner,requested,g,projection,version,check,
                captured_source(warm,pending@,current_pending@.dom().union(current_index@.dom()),
                    generation,current,index@,reader.file.image(),format.scheme,digest@),versions,maximum)
            && captured_point_bytes(owner,&projection,
                vstd::utf8::encode_utf8("system:control:audit"@) + seq![0u8]
                    + vstd::utf8::encode_utf8(namespace@ + seq![':'] + key@),version,versions,maximum,
                captured_source(warm,pending@,current_pending@.dom().union(current_index@.dom()),
                    generation,current,index@,reader.file.image(),format.scheme,digest@),bytes)
            && #[trigger] decode.ensures((&bytes,),Ok(intent)),
{
    hide(checkpoint_wire_body);
    hide(crate::projection_recovery::chain_batches);
    hide(crate::overlay::OverlayMap::recovered_batch);
    hide(accounted_replay);
    hide(captured_slot_contents);
    hide(captured_point_bytes);
    let recovered = crate::root_transition::published(recovered_roots,owner);
    if !crate::hot_lookup::same_root(recovered,Some(requested)) || !admit_audit_generation(generation,current,reader) {
        return Err(errors.0);
    }
    use crate::hosted_audit_replay::recovery_row::{audit_graph_selected,admitted_chain,decode_audit_root_graph};
    let source = Ghost(captured_source(warm,pending@,current_pending@.dom().union(current_index@.dom()),
        generation,current,index@,reader.file.image(),format.scheme,digest@));
    let collected = match collect_durable_audit_records(requested.commit,owner,generation,current,
        warm,lifecycle,recovery,pending,index,current_pending,current_index,reader,format,hash,identify,
        digest,errors.1) {
        Ok(records) => records,
        Err(_) => return Err(errors.1),
    };
    let records = &collected;
    let load = |id:ObjectId| -> (out:Result<Option<ObjectRecord>,u8>)
        ensures out matches Ok(Some(record)) ==> (source@)(*owner,id,record),
    {
        let out = load_collected_record(id,records);
        proof {
            if let Some(record) = &out {
                assert(records@.contains_key(id));
                copy_captured_record(id,*record,records@[id],Map::empty(),warm,*owner,pending_records(pending@),
                    current_pending@.dom().union(current_index@.dom()),(generation,current),index@,
                    reader.file.image(),format.scheme,digest@);
                assert((source@)(*owner,id,*record));
            }
        }
        Ok(out)
    };
    let graph = |p:&u64,id:ObjectId| -> (out:Result<std::sync::Arc<ObjectRecord>,u8>)
        ensures out matches Ok(r) ==> (source@)(*p,id,*r),
    {
        if *p != *owner {
            return Err(errors.1);
        }
        match load(id)? {
            Some(record) => Ok(std::sync::Arc::new(record)),
            None => Err(errors.1),
        }
    };
    let spill_source = Ghost(|id:ObjectId| choose|record:ObjectRecord| #[trigger] (source@)(*owner,id,record));
    proof {
        assert forall|id:ObjectId,r:ObjectRecord| #[trigger] load.ensures((id,),Ok(Some(r))) implies
            r.same_contents(&(spill_source@)(id)) by {
            assert((source@)(*owner,id,r));
            assert((source@)(*owner,id,(spill_source@)(id)));
            same_captured_record(id,r,(spill_source@)(id),Map::empty(),warm,*owner,pending_records(pending@),
                current_pending@.dom().union(current_index@.dom()),(generation,current),index@,
                reader.file.image(),format.scheme,digest@);
        }
    }
    let read = |ids:Vec<ObjectId>| -> (out:Result<Vec<Option<ObjectRecord>>,u8>)
        ensures out matches Ok(rows) ==> rows.len() == ids.len() &&
            forall|i:int| 0 <= i < ids.len() && (#[trigger] rows@[i]).is_some() ==>
                rows@[i].unwrap().same_contents(&(spill_source@)(ids@[i])),
    {
        let out = child_range::read_in_order(&ids,load);
        proof {
            if let Ok(rows) = &out {
                assert forall|i:int| 0 <= i < ids.len() && (#[trigger] rows@[i]).is_some() implies
                    rows@[i].unwrap().same_contents(&(spill_source@)(ids@[i])) by {
                    assert(load.ensures((ids@[i],),Ok(rows@[i])));
                }
            }
        }
        out
    };
    let validate = |key:&[u8]| -> (out:Result<(),u8>)
        ensures match out {Ok(()) => check.ensures((key,),None), Err(e) => check.ensures((key,),Some(e))},
    {
        match check(key) {Some(e) => Err(e),None => Ok(())}
    };
    let page = |_:(),id:ObjectId| -> (out:Result<((),crate::checkpoint_descent::Loaded),u8>)
        ensures out matches Ok((_,handle)) ==> handle.object == id
            && crate::checkpoint_record::ordered(handle.node) && crate::checkpoint_record::descending(handle.node)
            && exists|record:std::sync::Arc<ObjectRecord>|
            #[trigger] graph.ensures((owner,id),Ok(record))
            && (source@)(*owner,id,*record)
            && record.contents().1 == version.number() && record.contents().4 == 0
            && record.contents().5 == crate::ObjectClass::Metadata
            && crate::checkpoint_record::parsed(&*record,handle.node,validate) && checkpoint_wire_body(*record,handle),
    {
        let record = graph(owner,id)?;
        assert(graph.ensures((owner,id),Ok(record)));
        match crate::checkpoint_record::read(id,&record,version,validate) {
            Ok(handle) => {
                proof { bind_checkpoint_wire(&record,&handle,validate); }
                Ok(((),handle))
            },
            Err(_) => Err(errors.1),
        }
    };
    proof {
        assert forall|before:(),next:(),id:ObjectId,h:crate::checkpoint_descent::Loaded|
            #[trigger] page.ensures((before,id),Ok((next,h))) implies h.object == id
            && crate::checkpoint_record::ordered(h.node) && crate::checkpoint_record::descending(h.node)
            && (exists|record:ObjectRecord| #[trigger] (source@)(*owner,id,record)
                && record.contents().1 == version.number()
                && record.contents().4 == 0
                && record.contents().5 == crate::ObjectClass::Metadata && checkpoint_wire_body(record,h)) by {}
    }
    let captured_values = Ghost(|id:ObjectId,record:ObjectRecord| (source@)(*owner,id,record));
    let value_check = Ghost(|slot:crate::checkpoint_value::ValueSlot|
        valid_captured_value(slot,versions,maximum,captured_values@,spill_source@));
    let check_value = |slot:&crate::checkpoint_value::ValueSlot| -> (out:Result<(),u8>)
        ensures out.is_ok() ==> (value_check@)(*slot),
    {
        check_captured_value(slot,versions,maximum,load,read,errors.2,spill_source,captured_values)
    };
    let measure = |_:&u64,tree:Option<ObjectId>| -> (out:Result<crate::projection_recovery::Measured<(),()>,u8>)
        ensures out matches Ok(m) ==> m.root == tree && (match tree {
            None => crate::delta_chain::zero(m.totals),
            Some(root) => exists|summary:crate::checkpoint_summary::ValidatedNode|
                #[trigger] crate::checkpoint_summary::validated_checkpoint(root,summary,page,check_value)
                && m.totals == summary.totals,
        }),
    {
        measure_checkpoint(tree,page,check_value,errors.1)
    };
    proof {
        assert forall|t:Option<ObjectId>,m:crate::projection_recovery::Measured<(),()>|
            #[trigger] measure.ensures((owner,t),Ok(m)) implies match t {
                None => crate::delta_chain::zero(m.totals),
                Some(root) => exists|summary:crate::checkpoint_summary::ValidatedNode|
                    #[trigger] crate::checkpoint_summary::validated_checkpoint(root,summary,page,check_value)
                        && m.totals == summary.totals,
            } by {}
    }
    let start = |_:&u64| ();
    let read_value = |_:(),slot:&crate::checkpoint_value::ValueSlot| -> (out:Result<((),Vec<u8>),u8>)
        ensures out matches Ok(((),bytes)) ==> replay_value_bytes(slot,bytes,versions,maximum,load,spill_source@),
    {
        let bytes = resolve_replay_value(slot,versions,maximum,load,read,errors.2,spill_source)?;
        Ok(((),bytes))
    };
    let lookup_value = |_:(),tree:Option<ObjectId>,key:&Vec<u8>| -> (out:Result<((),Option<Vec<u8>>),u8>)
        ensures out matches Ok(((),bytes)) ==> match tree {
            None => bytes.is_none(),
            Some(root) => match bytes {
                None => crate::checkpoint_descent::finished((),root,key@,page,Ok(None)),
                Some(raw) => exists|slot:crate::checkpoint_value::ValueSlot|
                    #[trigger] crate::checkpoint_descent::finished((),root,key@,page,Ok(Some(slot)))
                    && replay_value_bytes(&slot,raw,versions,maximum,load,spill_source@),
            },
        },
    {
        let slot = match crate::checkpoint_descent::lookup((),tree,key.as_slice(),page) {
            Ok(slot) => Ok(slot),
            Err(_) => Err(errors.1),
        };
        let resolve_slot = |value:&crate::checkpoint_value::ValueSlot| -> (out:Result<Vec<u8>,u8>)
            ensures out matches Ok(bytes) ==> replay_value_bytes(value,bytes,versions,maximum,load,spill_source@),
        {
            resolve_replay_value(value,versions,maximum,load,read,errors.2,spill_source)
        };
        let ghost selected_slot = slot;
        let bytes = crate::related_selection::resolve_lookup(slot,resolve_slot)?;
        proof {
            if let Some(raw) = &bytes {
                let selected = selected_slot.unwrap().unwrap();
                let value = choose|value:&crate::checkpoint_value::ValueSlot|
                    *value == selected && #[trigger] resolve_slot.ensures((value,),Ok(*raw));
                assert(replay_value_bytes(value,*raw,versions,maximum,load,spill_source@));
            }
        }
        Ok(((),bytes))
    };
    let prior_bytes = Ghost(|tree:Option<ObjectId>,key:Seq<u8>,bytes:Option<Vec<u8>>|
        captured_checkpoint_bytes(owner,tree,key,bytes,version,versions,maximum,source@));
    let new_bytes = Ghost(|slot:crate::checkpoint_value::ValueSlot,bytes:Vec<u8>|
        captured_slots(owner,slot,bytes,versions,maximum,source@));
    proof {
        assert forall|tree:Option<ObjectId>,key:&Vec<u8>,bytes:Option<Vec<u8>>|
            #[trigger] lookup_value.ensures(((),tree,key),Ok(((),bytes))) implies (prior_bytes@)(tree,key@,bytes) by {
            if let Some(root) = tree {
                if let Some(raw) = bytes {
                    let slot = choose|slot:crate::checkpoint_value::ValueSlot|
                        #[trigger] crate::checkpoint_descent::finished((),root,key@,page,Ok(Some(slot)))
                        && replay_value_bytes(&slot,raw,versions,maximum,load,spill_source@);
                    bind_captured_checkpoint_slot(owner,root,key@,Some(slot),version,source@,page);
                    bind_captured_slot(owner,&slot,raw,versions,maximum,load,source@);
                } else {
                    bind_captured_checkpoint_slot(owner,root,key@,None,version,source@,page);
                }
            }
        }
        assert forall|slot:&crate::checkpoint_value::ValueSlot,bytes:Vec<u8>|
            #[trigger] read_value.ensures(((),slot),Ok(((),bytes))) implies (new_bytes@)(*slot,bytes) by {
            bind_captured_slot(owner,slot,bytes,versions,maximum,load,source@);
        }
    }
    let resolve = |p:&u64,head:ObjectId| -> (out:Result<crate::memo_projection::Projection<()>,u8>)
        requires p == owner,
        ensures out matches Ok(projection) ==> exists|chain:crate::delta_chain::Chain,end:Option<ObjectId>|
            #[trigger] admitted_chain(owner,head,version,check,chain,end,projection,source@)
            && captured_measurement(owner,chain.tree,chain.totals,value_check@,version,source@)
            && captured_replay_bytes(owner,chain,projection,versions,maximum,source@,version),
    {
        let result = replay_captured_projection(head,owner,version,check,graph,source,
            measure,start,(lookup_value,read_value),translate);
        proof {
            if let Ok(projection) = &result {
                let (chain,end) = choose|chain:crate::delta_chain::Chain,end:Option<ObjectId>|
                    #[trigger] admitted_chain(owner,head,version,check,chain,end,*projection,source@)
                    && (exists|m:crate::projection_recovery::Measured<(),()>,history:Seq<crate::delta_replay::Cursor<((),crate::overlay::OverlayMap)>>|
                        #[trigger] measure.ensures((owner,chain.tree),Ok(m)) && m.root == chain.tree && m.totals == chain.totals
                        && #[trigger] crate::projection_recovery::chain_batches(owner,head,chain,m,start,
                            lookup_value,read_value,history,(*projection,())));
                bind_measured_checkpoint(owner,chain,measure,page,check_value,version,source@,value_check@);
                let (m,history) = choose|m:crate::projection_recovery::Measured<(),()>,history:Seq<crate::delta_replay::Cursor<((),crate::overlay::OverlayMap)>>|
                    #[trigger] measure.ensures((owner,chain.tree),Ok(m)) && m.root == chain.tree && m.totals == chain.totals
                    && #[trigger] crate::projection_recovery::chain_batches(owner,head,chain,m,start,
                        lookup_value,read_value,history,(*projection,()));
                account_captured_replay(owner,head,chain,m,start,lookup_value,read_value,history,
                    *projection,prior_bytes@,new_bytes@);
                assert(captured_replay_bytes(owner,chain,*projection,versions,maximum,source@,version));
                assert(admitted_chain(owner,head,version,check,chain,end,*projection,source@));
            }
        }
        result
    };
    let empty = || -> (out:crate::memo_projection::Projection<()>)
        ensures out.overlay.is_empty_snapshot(), out.tree.is_none(),
    {
        crate::memo_projection::Projection {
            head:None,tree:None,overlay:crate::overlay::OverlayMap::empty(),depth:0,delta_bytes:0,
            totals:crate::checkpoint_totals::NodeTotals {entries:0,logical_bytes:0,quota_bytes:0},boundary:None,
        }
    };
    let retain_bytes = |bytes:&Vec<u8>| -> (out:Result<Vec<u8>,u8>)
        ensures out matches Ok(copy) && copy@ == bytes@,
    { Ok(bytes.clone()) };
    let observed = decode_audit_root_graph(namespace,key,owner,requested,recovered,version,graph,resolve,empty,
        (),page,versions,maximum,load,read,retain_bytes,errors,spill_source);
    proof {
        if let Ok(Some(bytes)) = &observed {
            let address = vstd::utf8::encode_utf8("system:control:audit"@) + seq![0u8]
                + vstd::utf8::encode_utf8(namespace@ + seq![':'] + key@);
            let (g,p) = choose|g:crate::header_graph::Graph,p:crate::memo_projection::Projection<()>|
                #[trigger] audit_graph_selected(owner,requested,graph,resolve,empty,g,p)
                && crate::hosted_audit_replay::recovery_row::selected_overlay_decode(&p.overlay,address,retain_bytes,*bytes)
                && crate::hosted_audit_replay::recovery_row::selected_checkpoint_decode(
                    &p,address,(),page,versions,maximum,load,spill_source@,retain_bytes,*bytes);
            bind_captured_point_bytes(owner,&p,address,version,versions,maximum,source@,page,load,retain_bytes,*bytes);
            assert(graph.ensures((owner,requested.commit),Ok(g.commit)));
            assert(graph.ensures((owner,g.state_id),Ok(g.state)));
            assert((source@)(*owner,requested.commit,*g.commit));
            assert((source@)(*owner,g.state_id,*g.state));
            assert(crate::header_graph::state_edge(*g.commit) matches Some(edge)
                && edge.fields() == (b"state"@,g.state_id,crate::ReferenceKind::Owns));
            let ghost selected = crate::hosted_audit_replay::recovery_row::selected_component(g);
            if selected.is_none() {
                assert(empty.ensures((),p));
                assert(p.overlay.is_empty_snapshot() && p.tree.is_none());
            } else {
                let head = choose|head:ObjectId| #[trigger] resolve.ensures((owner,head),Ok(p))
                    && (crate::header_graph::kv_edge(*g.state) matches Some(edge)
                        && edge.fields() == (b"kv"@,head,crate::ReferenceKind::Owns));
                assert(crate::header_graph::kv_edge(*g.state).unwrap().fields().1 == head);
                assert(exists|chain:crate::delta_chain::Chain,end:Option<ObjectId>|
                    #[trigger] admitted_chain(owner,head,version,check,chain,end,p,source@)
                    && captured_measurement(owner,chain.tree,chain.totals,value_check@,version,source@)
                    && captured_replay_bytes(owner,chain,p,versions,maximum,source@,version));
            }
            assert(captured_audit_selection(owner,requested,g,p,version,check,source@,versions,maximum));
            assert(exists|graph:crate::header_graph::Graph,projection:crate::memo_projection::Projection<()>|
                #[trigger] captured_audit_selection(owner,requested,graph,projection,version,check,source@,versions,maximum)
                && captured_point_bytes(owner,&projection,address,version,versions,maximum,source@,*bytes));
        }
    }
    let ghost selected = observed;
    let out = crate::audit_binding::decode_intent_read(observed,
        |error:u8| -> (mapped:u8) ensures mapped == error, {error},decode);
    proof {
        if let Ok(Some(intent)) = &out {
            let bytes = selected.unwrap().unwrap();
            let address = vstd::utf8::encode_utf8("system:control:audit"@) + seq![0u8]
                + vstd::utf8::encode_utf8(namespace@ + seq![':'] + key@);
            let (g,p) = choose|g:crate::header_graph::Graph,p:crate::memo_projection::Projection<()>|
                #[trigger] captured_audit_selection(owner,requested,g,p,version,check,source@,versions,maximum)
                && captured_point_bytes(owner,&p,address,version,versions,maximum,source@,bytes);
            assert(decode.ensures((&bytes,),Ok(*intent)));
            assert(captured_audit_selection(owner,requested,g,p,version,check,source@,versions,maximum));
        }
    }
    out
}
}
