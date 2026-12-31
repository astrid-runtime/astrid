//! Bind audit row decoding to the recovered projection and its replay.
use super::*;

verus! {
spec fn captured_audit_graph(
    owner:&u64,root:crate::RootState,version:ObjectFormatVersion,
    source:spec_fn(u64,ObjectId,ObjectRecord)->bool,g:crate::header_graph::Graph,head:Option<ObjectId>,
) -> bool {
    &&& source(*owner,root.commit,*g.commit)
    &&& source(*owner,g.state_id,*g.state)
    &&& crate::header_graph::structural(*g.commit,crate::ObjectKind::Commit,version)
    &&& crate::header_graph::structural(*g.state,crate::ObjectKind::PrincipalState,version)
    &&& (crate::header_graph::state_edge(*g.commit) matches Some(edge)
        && edge.fields() == (b"state"@,g.state_id,crate::ReferenceKind::Owns))
    &&& match head {
        None => crate::header_graph::kv_edge(*g.state).is_none(),
        Some(id) => crate::header_graph::kv_edge(*g.state) matches Some(edge)
            && edge.fields() == (b"kv"@,id,crate::ReferenceKind::Owns),
    }
}

spec fn replayed_component<Check>(
    owner:&u64,head:ObjectId,version:ObjectFormatVersion,source:spec_fn(u64,ObjectId,ObjectRecord)->bool,
    projection:crate::memo_projection::Projection<()>,check:Check,
) -> bool where Check:Fn(&[u8])->Option<u8> {
    exists|chain:crate::delta_chain::Chain,end:Option<ObjectId>,
        m:crate::projection_recovery::Measured<(),()>,cursor:crate::delta_replay::Cursor<((),crate::overlay::OverlayMap)>|
        #![trigger crate::hosted_audit_replay::recovery_row::admitted_chain(owner,head,version,check,chain,end,projection,source),
            crate::projection_recovery::assembled(head,chain,m,cursor,(projection,()))]
        crate::hosted_audit_replay::recovery_row::admitted_chain(owner,head,version,check,chain,end,projection,source)
        && crate::projection_recovery::assembled(head,chain,m,cursor,(projection,()))
}

spec fn captured_replayed_graph<Check>(
    owner:&u64,root:crate::RootState,version:ObjectFormatVersion,replay_version:ObjectFormatVersion,
    source:spec_fn(u64,ObjectId,ObjectRecord)->bool,
    g:crate::header_graph::Graph,projection:crate::memo_projection::Projection<()>,check:Check,
) -> bool where Check:Fn(&[u8])->Option<u8> {
    (captured_audit_graph(owner,root,version,source,g,None) && projection.head.is_none() && projection.tree.is_none()
        && projection.overlay.is_empty_snapshot() && projection.depth == 0 && projection.delta_bytes == 0
        && crate::delta_chain::zero(projection.totals) && projection.boundary.is_none())
    || (exists|head:ObjectId| #[trigger] captured_audit_graph(owner,root,version,source,g,Some(head))
        && replayed_component(owner,head,replay_version,source,projection,check))
}

spec fn decoded_from_capture<Check,Decode,Intent>(
    owner:&u64,requested:crate::RootState,graph_version:ObjectFormatVersion,version:ObjectFormatVersion,
    plain:ObjectFormatVersion,chunked:ObjectFormatVersion,maximum:u32,namespace:&str,key:&str,
    source:spec_fn(u64,ObjectId,ObjectRecord)->bool,record:spec_fn(ObjectId,ObjectRecord)->bool,
    check:Check,decode:Decode,row:Option<Intent>,
) -> bool where Check:Fn(&[u8])->Option<u8>, Decode:FnOnce(&Vec<u8>)->Result<Intent,u8> {
    let address = vstd::utf8::encode_utf8("system:control:audit"@) + seq![0u8]
        + vstd::utf8::encode_utf8(namespace@ + seq![':'] + key@);
    exists|g:crate::header_graph::Graph,
            projection:crate::memo_projection::Projection<()>|
            #[trigger] captured_replayed_graph(owner,requested,graph_version,version,source,g,projection,check)
            && match row {
                None => projection.overlay.value_at(address) == Some(None)
                    || projection.overlay.value_at(address).is_none() && match projection.tree {
                        None => true,
                        Some(root) => captured_checkpoint_slot(owner,root,address,None,version,source),
                    },
                Some(intent) => crate::hosted_audit_replay::recovery_row::selected_overlay_decode(
                    &projection.overlay,address,decode,intent)
                    && (projection.overlay.value_at(address).is_none() ==>
                        exists|root:ObjectId,slot:&crate::checkpoint_value::ValueSlot,bytes:Vec<u8>|
                            #![trigger captured_checkpoint_slot(owner,root,address,Some(*slot),version,source),
                                decode.ensures((&bytes,),Ok(intent))]
                            projection.tree == Some(root)
                            && captured_checkpoint_slot(owner,root,address,Some(*slot),version,source)
                            && captured_slot_bytes(*owner,slot,plain,chunked,version,maximum,bytes@,record,source)
                            && decode.ensures((&bytes,),Ok(intent)))
            }
}

/// Resolve the projection at the admitted owner/root before choosing the audit row.
#[verifier::rlimit(60)]
fn decode_projection_audit_row<D,M,H,I,Validate,Check,Decode,Intent,Translate>(
    namespace:&str,key:&str,requested:crate::RootState,recovered:Option<crate::RootState>,
    graph_version:ObjectFormatVersion,translate:Translate,validate:Validate,check:Check,decode:Decode,
    plain:ObjectFormatVersion,chunked:ObjectFormatVersion,version:ObjectFormatVersion,maximum:u32,
    fanout:usize,owner:&u64,generation:u64,
    capture:AuditStorageCapture<'_,D,M>,
    hash:H,identify:I,digest:Ghost<spec_fn(ObjectRecord)->Seq<u8>>)
    -> (out:Result<Option<Intent>,u8>)
    where M:crate::positional_read::Media,
        H:FnOnce([u8;8],u64,&[u8])->[u8;32]+Copy, I:FnOnce(&ObjectRecord)->[u8;32]+Copy,
        Validate:Fn(&[u8])->Result<(),u8>+Copy,
        Check:Fn(&[u8])->Option<u8>+Copy,
        Decode:FnOnce(&Vec<u8>)->Result<Intent,u8>,
        Translate:Fn(ObjectId,crate::delta_totals::ApplyError<u8>)->u8,
    requires
        forall|id:ObjectId,error:crate::delta_totals::ApplyError<u8>| #[trigger] translate.requires((id,error)),
        vstd::laws_cmp::obeys_cmp::<std::sync::Arc<u64>>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<std::sync::Arc<u64>>(),
        vstd::laws_cmp::obeys_cmp::<(u64,ObjectId)>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<(u64,ObjectId)>(),
        vstd::std_specs::cmp::borrowed_key_ordering_matches::<std::sync::Arc<u64>,u64>(),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::std_specs::btree::btree_map_inv(capture.staged),
        vstd::std_specs::btree::btree_map_inv(capture.pending),vstd::std_specs::btree::btree_map_inv(capture.index),
        vstd::std_specs::btree::btree_map_inv(capture.current_pending),
        vstd::std_specs::btree::btree_map_inv(capture.current_index),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((capture.format.magic,n,b)),
        forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
        forall|r:&ObjectRecord,d:[u8;32]| #[trigger] identify.ensures((r,),d) ==> d@ == (digest@)(*r),
        forall|key:&[u8]| #[trigger] check.requires((key,)),
        forall|key:&[u8]| #[trigger] validate.requires((key,)),
        forall|bytes:Vec<u8>| #[trigger] decode.requires((&bytes,)),
    ensures recovered != Some(requested) ==> out == Err(4u8),
        out matches Ok(row) ==> captured_decode_witness(owner,requested,generation,capture,
            (graph_version,version,plain,chunked),maximum,namespace,key,digest@,check,decode,row),
{
    let AuditStorageCapture { current,staged,warm,lifecycle,recovery,pending,index,current_pending,
        current_index,reader,format } = capture;
    if !crate::hot_lookup::same_root(recovered,Some(requested)) { return Err(4u8); }
    let source = Ghost(|p:u64,k:ObjectId,r:ObjectRecord| p == *owner &&
        staged_or_durable(k,r,staged@,warm,p,pending_records(pending@),
            current_pending@.dom().union(current_index@.dom()),generation,current,
            index@,reader.file.image(),format.scheme,digest@));
    let load = |p:&u64,id:ObjectId| -> (out:Result<Arc<ObjectRecord>,u8>)
        ensures out matches Ok(record) ==> (source@)(*p,id,*record),
    {
        crate::header_graph::require_address(p,id,
            |subject:&u64,address:ObjectId| -> (out:Result<Option<Arc<ObjectRecord>>,u8>)
                ensures out matches Ok(Some(record)) ==> (source@)(*subject,address,*record),
            {
                if *subject != *owner { return Err(6u8); }
                let value = match captured_object(address,subject,generation,current,staged,warm,lifecycle,recovery,pending,index,
                    current_pending,current_index,reader,format,hash,identify,digest) {
                    Ok(Some(record)) => record,
                    Ok(None) => return Ok(None),
                    Err(_) => return Err(6u8),
                };
                let record = crate::record_source::shared(&value);
                proof {
                    let ghost shared = *record;
                    copy_captured_record(address,shared,value,staged@,warm,*subject,pending_records(pending@),
                        current_pending@.dom().union(current_index@.dom()),(generation,current),
                        index@,reader.file.image(),format.scheme,digest@);
                }
                Ok(Some(record))
            },
            |_:u8| -> (e:u8) ensures e == 6u8, {6u8},
            |_:ObjectId| -> (e:u8) ensures e == 6u8, {6u8})
    };
    let graph = |p:&u64,root:crate::RootState|
        -> (out:Result<(crate::header_graph::Graph,Option<ObjectId>),u8>)
        requires p == owner,
        ensures out matches Ok((g,head)) ==> captured_audit_graph(p,root,graph_version,source@,g,head),
    {
        match crate::header_graph::read_kv(p,root,graph_version,load) {
            Ok((g,head)) => {
                assert(load.ensures((p,root.commit),Ok(g.commit)));
                assert(load.ensures((p,g.state_id),Ok(g.state)));
                Ok((g,head))
            },
            Err(_) => Err(6u8),
        }
    };
    let record = Ghost(|id:ObjectId,r:ObjectRecord| staged_or_durable(id,r,staged@,warm,*owner,
        pending_records(pending@),current_pending@.dom().union(current_index@.dom()),
        generation,current,index@,reader.file.image(),format.scheme,digest@));
    let read_value = |_:(),slot:&crate::checkpoint_value::ValueSlot| -> (out:Result<((),Vec<u8>),u8>)
        ensures out matches Ok(((),bytes)) ==>
            captured_slot_bytes(*owner,slot,plain,chunked,version,maximum,bytes@,record@,source@),
    {
        let bytes = resolve_captured_slot(slot,plain,chunked,version,maximum,fanout,owner,generation,current,
            staged,warm,lifecycle,recovery,pending,index,current_pending,current_index,reader,format,
            hash,identify,digest)?;
        Ok(((),bytes))
    };
    let page = |_:(),id:ObjectId| -> (out:Result<((),crate::checkpoint_descent::Loaded),u8>)
        ensures out matches Ok(((),handle)) ==>
            exists|record:ObjectRecord| #[trigger] (source@)(*owner,id,record)
                && record.contents().1 == version.number() && record.contents().4 == 0
                && record.contents().5 == crate::ObjectClass::Metadata && checkpoint_wire_body(record,handle),
    {
        load_captured_audit_page(id,version,validate,owner,generation,current,staged,warm,lifecycle,
            recovery,pending,index,current_pending,current_index,reader,format,hash,identify,digest)
    };
    let lookup = |_:(),tree:Option<ObjectId>,key:&Vec<u8>| -> (out:Result<((),Option<Vec<u8>>),u8>)
        ensures out matches Ok(((),bytes)) ==> match tree {
            None => bytes.is_none(),
            Some(root) => match bytes {
                None => captured_checkpoint_slot(owner,root,key@,None,version,source@),
                Some(raw) => exists|slot:crate::checkpoint_value::ValueSlot|
                    #[trigger] captured_checkpoint_slot(owner,root,key@,Some(slot),version,source@)
                    && captured_slot_bytes(*owner,&slot,plain,chunked,version,maximum,raw@,record@,source@),
            },
        },
    {
        let slot = match crate::checkpoint_descent::lookup((),tree,key.as_slice(),page) {
            Ok(slot) => slot,
            Err(_) => return Err(5u8),
        };
        match slot {
            None => {
                proof {
                    if let Some(root) = tree {
                        bind_captured_checkpoint_slot(owner,root,key@,None,version,source@,page);
                    }
                }
                Ok(((),None))
            },
            Some(slot) => {
                let ((),bytes) = read_value((),&slot)?;
                proof {
                    assert(tree.is_some());
                    bind_captured_checkpoint_slot(owner,tree.unwrap(),key@,Some(slot),version,source@,page);
                }
                Ok(((),Some(bytes)))
            },
        }
    };
    let check_value = |slot:&crate::checkpoint_value::ValueSlot| -> (out:Result<(),u8>)
        ensures out == Ok(()) ==> exists|bytes:Seq<u8>|
            #[trigger] captured_slot_bytes(*owner,slot,plain,chunked,version,maximum,bytes,record@,source@),
    {
        let bytes = resolve_captured_slot(slot,plain,chunked,version,maximum,fanout,owner,generation,current,
            staged,warm,lifecycle,recovery,pending,index,current_pending,current_index,reader,format,
            hash,identify,digest)?;
        assert(captured_slot_bytes(*owner,slot,plain,chunked,version,maximum,bytes@,record@,source@));
        Ok(())
    };
    let measure = |_:&u64,tree:Option<ObjectId>|
        -> (out:Result<crate::projection_recovery::Measured<(),()>,u8>)
        ensures out matches Ok(m) ==> m.root == tree && (match tree {
            None => crate::delta_chain::zero(m.totals),
            Some(root) => exists|summary:crate::checkpoint_summary::ValidatedNode|
                #[trigger] crate::checkpoint_summary::validated_checkpoint(root,summary,page,check_value)
                && m.totals == summary.totals,
        }),
    {
        super::projection::measure_checkpoint(tree,page,check_value,5u8)
    };
    let start = |_:&u64| ();
    let project = |p:&u64,head:ObjectId| -> (out:Result<crate::memo_projection::Projection<()>,u8>)
        requires p == owner,
        ensures out matches Ok(projection) ==> replayed_component(owner,head,version,source@,projection,check),
    {
        let replay_head = head;
        assert(replay_head == head);
        let result = super::projection::replay_captured_projection(replay_head,p,version,check,load,source,
            measure,start,(lookup,read_value),translate);
        proof {
            if let Ok(projection) = &result {
                let (chain,end,m,cursor) = choose|chain:crate::delta_chain::Chain,end:Option<ObjectId>,
                    m:crate::projection_recovery::Measured<(),()>,
                    cursor:crate::delta_replay::Cursor<((),crate::overlay::OverlayMap)>|
                    #![trigger crate::hosted_audit_replay::recovery_row::admitted_chain(
                        p,head,version,check,chain,end,*projection,source@),
                        crate::projection_recovery::assembled(head,chain,m,cursor,(*projection,()))]
                    crate::hosted_audit_replay::recovery_row::admitted_chain(
                        p,head,version,check,chain,end,*projection,source@)
                    && crate::projection_recovery::assembled(head,chain,m,cursor,(*projection,()));
                assert(replayed_component(owner,head,version,source@,*projection,check));
            }
        }
        result
    };
    let empty = || -> (out:crate::memo_projection::Projection<()>)
        ensures out.head.is_none(),out.tree.is_none(),out.overlay.is_empty_snapshot(),
            out.depth == 0,out.delta_bytes == 0,crate::delta_chain::zero(out.totals),out.boundary.is_none(),
    {
        crate::memo_projection::Projection {
            head:None,tree:None,overlay:crate::overlay::OverlayMap::empty(),depth:0,delta_bytes:0,
            totals:crate::checkpoint_totals::NodeTotals {entries:0,logical_bytes:0,quota_bytes:0},boundary:None,
        }
    };
    let (g,projection) = match crate::memo_projection::read_root(owner,requested,graph,empty,project) {
        Ok(selected) => selected,
        Err(error) => return Err(error),
    };
    assert(crate::memo_projection::at_component(owner,requested,graph,empty,project,g,projection));
    proof {
        if graph.ensures((owner,requested),Ok((g,None))) && empty.ensures((),projection) {
            assert(captured_audit_graph(owner,requested,graph_version,source@,g,None));
        } else {
            let head = choose|head:ObjectId| #[trigger] graph.ensures((owner,requested),Ok((g,Some(head))))
                && #[trigger] project.ensures((owner,head),Ok(projection));
            assert(captured_audit_graph(owner,requested,graph_version,source@,g,Some(head)));
        }
        assert(captured_replayed_graph(owner,requested,graph_version,version,source@,g,projection,check));
    }
    let out = decode_captured_audit_row(namespace,key,requested,recovered,&projection.overlay,projection.tree,validate,decode,
        plain,chunked,version,maximum,fanout,owner,generation,current,staged,warm,lifecycle,recovery,
        pending,index,current_pending,current_index,reader,format,hash,identify,digest);
    proof {
        if let Ok(row) = &out {
            let records = |k:ObjectId,r:ObjectRecord| staged_or_durable(k,r,staged@,warm,*owner,
                pending_records(pending@),current_pending@.dom().union(current_index@.dom()),
                generation,current,index@,reader.file.image(),format.scheme,digest@);
            assert(records =~= captured_records(owner,generation,capture,digest@));
            assert(source@ =~= captured_owner_records(owner,generation,capture,digest@));
            assert(decoded_from_capture(owner,requested,graph_version,version,plain,chunked,maximum,namespace,key,
                source@,records,check,decode,*row));
            assert(captured_decode_witness(owner,requested,generation,capture,
                (graph_version,version,plain,chunked),maximum,namespace,key,digest@,check,decode,*row));
        }
    }
    out
}

/// Dispatch audit recovery only from the root and storage view selected under the same guard.
fn decode_at_guarded_capture<G,Select,Materialize,Capture,Decode,Intent>(
    owner:u64,requested:crate::RootState,acquired:Result<G,u8>,
    select:Select,materialize:Materialize,decode:Decode,
) -> (out:Result<Option<Intent>,u8>)
    where Select:Fn(&G,&u64)->Option<(crate::RootState,u64)>,
        Materialize:FnOnce(G,crate::RootState,u64)->Result<Capture,u8>,
        Decode:FnOnce(u64,crate::RootState,u64,Capture)->Result<Option<Intent>,u8>,
    requires acquired matches Ok(guard) ==> select.requires((&guard,&owner)),
        forall|guard:G,root:crate::RootState,generation:u64| acquired == Ok(guard)
            && #[trigger] select.ensures((&guard,&owner),Some((root,generation)))
            ==> materialize.requires((guard,root,generation)),
        forall|guard:G,root:crate::RootState,generation:u64,records:Capture|
            #[trigger] materialize.ensures((guard,root,generation),Ok(records))
            && root == requested ==> decode.requires((owner,root,generation,records)),
    ensures out matches Ok(row) ==> exists|guard:G,root:crate::RootState,generation:u64,records:Capture|
        #![trigger select.ensures((&guard,&owner),Some((root,generation))),
            materialize.ensures((guard,root,generation),Ok(records))]
        acquired == Ok(guard) && root == requested
        && select.ensures((&guard,&owner),Some((root,generation)))
        && materialize.ensures((guard,root,generation),Ok(records))
        && decode.ensures((owner,root,generation,records),Ok(row)),
        acquired matches Err(error) ==> out == Err(error),
{
    let captured = super::projection::capture_recovered_root(&owner,acquired,select,materialize)?;
    let Some((root,generation,records)) = captured else { return Err(4u8); };
    if !crate::hot_lookup::same_root(Some(root),Some(requested)) { return Err(4u8); }
    let out = decode(owner,root,generation,records);
    proof {
        if let Ok(row) = &out {
            assert(decode.ensures((owner,root,generation,records),Ok(*row)));
            assert(acquired.is_ok());
            let guard = acquired->Ok_0;
            assert(select.ensures((&guard,&owner),Some((root,generation))));
            assert(materialize.ensures((guard,root,generation),Ok(records)));
        }
    }
    out
}

struct AuditStorageCapture<'a,D,M> {
    current:u64,
    staged:&'a std::collections::BTreeMap<ObjectId,ObjectRecord>,
    warm:&'a Option<(u64,ObjectId,std::sync::Arc<ObjectRecord>)>,
    lifecycle:u8,recovery:Result<(),u8>,
    pending:&'a std::collections::BTreeMap<ObjectId,
        crate::overlay_object::Object<std::sync::Arc<ObjectRecord>,crate::ArenaLocation,D>>,
    index:&'a std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    current_pending:&'a std::collections::BTreeMap<ObjectId,u64>,
    current_index:&'a std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    reader:&'a crate::read_admission::Reader<M>,format:crate::indexed_frame::Format,
}

spec fn well_formed_audit_capture<D,M>(capture:AuditStorageCapture<'_,D,M>) -> bool {
    &&& vstd::std_specs::btree::btree_map_inv(capture.staged)
    &&& vstd::std_specs::btree::btree_map_inv(capture.pending)
    &&& vstd::std_specs::btree::btree_map_inv(capture.index)
    &&& vstd::std_specs::btree::btree_map_inv(capture.current_pending)
    &&& vstd::std_specs::btree::btree_map_inv(capture.current_index)
}

spec fn captured_records<D,M>(owner:&u64,generation:u64,c:AuditStorageCapture<'_,D,M>,
    digest:spec_fn(ObjectRecord)->Seq<u8>) -> spec_fn(ObjectId,ObjectRecord)->bool
    where M:crate::positional_read::Media,
{
|k:ObjectId,r:ObjectRecord| staged_or_durable(k,r,c.staged@,c.warm,*owner,
        pending_records(c.pending@),c.current_pending@.dom().union(c.current_index@.dom()),
        generation,c.current,c.index@,c.reader.file.image(),c.format.scheme,digest)
}

spec fn captured_owner_records<D,M>(owner:&u64,generation:u64,c:AuditStorageCapture<'_,D,M>,
    digest:spec_fn(ObjectRecord)->Seq<u8>) -> spec_fn(u64,ObjectId,ObjectRecord)->bool
    where M:crate::positional_read::Media,
{
|p:u64,k:ObjectId,r:ObjectRecord| p == *owner &&
        staged_or_durable(k,r,c.staged@,c.warm,p,pending_records(c.pending@),
            c.current_pending@.dom().union(c.current_index@.dom()),generation,c.current,
            c.index@,c.reader.file.image(),c.format.scheme,digest)
}

spec fn captured_decode_witness<D,M,Check,Decode,Intent>(
    owner:&u64,root:crate::RootState,generation:u64,c:AuditStorageCapture<'_,D,M>,
    versions:(ObjectFormatVersion,ObjectFormatVersion,ObjectFormatVersion,ObjectFormatVersion),
    maximum:u32,namespace:&str,key:&str,digest:spec_fn(ObjectRecord)->Seq<u8>,check:Check,decode:Decode,row:Option<Intent>,
) -> bool where M:crate::positional_read::Media, Check:Fn(&[u8])->Option<u8>,
    Decode:FnOnce(&Vec<u8>)->Result<Intent,u8>,
{
    let record = captured_records(owner,generation,c,digest);
    let source = captured_owner_records(owner,generation,c,digest);
    decoded_from_capture(owner,root,versions.0,versions.1,versions.2,versions.3,maximum,namespace,key,
        source,record,check,decode,row)
}

/// Compose guarded root selection with the captured projection and row decoder.
fn decode_guarded_audit_row<'a,G,D,M,H,I,Validate,Check,Decode,Intent,Translate,Select,Materialize>(
    owner:u64,requested:crate::RootState,acquired:Result<G,u8>,select:Select,materialize:Materialize,
    namespace:&str,key:&str,versions:(ObjectFormatVersion,ObjectFormatVersion,ObjectFormatVersion,ObjectFormatVersion),
    maximum:u32,fanout:usize,translate:Translate,validate:Validate,check:Check,decode:Decode,
    hash:H,identify:I,digest:Ghost<spec_fn(ObjectRecord)->Seq<u8>>,
) -> (out:Result<Option<Intent>,u8>)
    where M:crate::positional_read::Media + 'a, D:'a,
        H:FnOnce([u8;8],u64,&[u8])->[u8;32]+Copy, I:FnOnce(&ObjectRecord)->[u8;32]+Copy,
        Validate:Fn(&[u8])->Result<(),u8>+Copy,
        Check:Fn(&[u8])->Option<u8>+Copy,
        Decode:FnOnce(&Vec<u8>)->Result<Intent,u8>,
        Translate:Fn(ObjectId,crate::delta_totals::ApplyError<u8>)->u8,
        Select:Fn(&G,&u64)->Option<(crate::RootState,u64)>,
        Materialize:FnOnce(G,crate::RootState,u64)->Result<AuditStorageCapture<'a,D,M>,u8>,
    requires
        forall|id:ObjectId,error:crate::delta_totals::ApplyError<u8>| #[trigger] translate.requires((id,error)),
        vstd::laws_cmp::obeys_cmp::<std::sync::Arc<u64>>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<std::sync::Arc<u64>>(),
        vstd::laws_cmp::obeys_cmp::<(u64,ObjectId)>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<(u64,ObjectId)>(),
        vstd::std_specs::cmp::borrowed_key_ordering_matches::<std::sync::Arc<u64>,u64>(),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),




        forall|f:crate::indexed_frame::Format,n:u64,b:&[u8]| #[trigger] hash.requires((f.magic,n,b)),
        forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
        forall|r:&ObjectRecord,d:[u8;32]| #[trigger] identify.ensures((r,),d) ==> d@ == (digest@)(*r),
        forall|key:&[u8]| #[trigger] check.requires((key,)),
        forall|key:&[u8]| #[trigger] validate.requires((key,)),
        forall|bytes:Vec<u8>| #[trigger] decode.requires((&bytes,)),
        acquired matches Ok(guard) ==> select.requires((&guard,&owner)),
        forall|guard:G,root:crate::RootState,generation:u64| acquired == Ok(guard)
            && #[trigger] select.ensures((&guard,&owner),Some((root,generation)))
            ==> materialize.requires((guard,root,generation)),
        forall|guard:G,root:crate::RootState,generation:u64,c:AuditStorageCapture<'a,D,M>|
            #[trigger] materialize.ensures((guard,root,generation),Ok(c)) ==> well_formed_audit_capture(c),
    ensures out matches Ok(row) ==> exists|guard:G,root:crate::RootState,generation:u64,c:AuditStorageCapture<'a,D,M>|
        #![trigger select.ensures((&guard,&owner),Some((root,generation))), materialize.ensures((guard,root,generation),Ok(c))]
        acquired == Ok(guard) && root == requested
        && select.ensures((&guard,&owner),Some((root,generation)))
        && materialize.ensures((guard,root,generation),Ok(c))
        && captured_decode_witness(&owner,root,generation,c,versions,maximum,namespace,key,digest@,check,decode,row),
        acquired matches Err(error) ==> out == Err(error),
{
    let read = |p:u64,root:crate::RootState,generation:u64,c:AuditStorageCapture<'a,D,M>|
        -> (result:Result<Option<Intent>,u8>)
        requires well_formed_audit_capture(c),
        ensures result matches Ok(row) ==>
            captured_decode_witness(&p,root,generation,c,versions,maximum,namespace,key,digest@,check,decode,row),
    {
        let result = decode_projection_audit_row(namespace,key,root,Some(root),versions.0,translate,validate,check,decode,
            versions.2,versions.3,versions.1,maximum,fanout,&p,generation,c,hash,identify,digest);
        proof {
            if let Ok(row) = &result {
                assert(captured_decode_witness(&p,root,generation,c,versions,maximum,namespace,key,digest@,check,decode,*row));
            }
        }
        result
    };
    decode_at_guarded_capture(owner,requested,acquired,select,materialize,read)
}
}
