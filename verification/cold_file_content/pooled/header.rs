//! Recover the owner header through physical pooled point reads.
use super::*;
verus! {
/// Two physical point reads for the stored owner commit and its state edge.
#[verifier::opaque]
pub(crate) open spec fn header_ready<M,H,I>(media:&M,index:Map<ObjectId,crate::ArenaLocation>,
    records:Map<ObjectId,crate::ObjectRecord>,root:crate::RootState,version:ObjectFormatVersion,
    format:crate::indexed_frame::Format,hash:H,identify:I,resources:crate::indexed_frame::PreparedReads) -> bool
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,
{
    &&& records.contains_key(root.commit)
    &&& crate::header_graph::structural(records[root.commit],crate::ObjectKind::Commit,version)
    &&& point_ready(media,index,root.commit,format,hash,identify,resources)
    &&& exists|edge:crate::ObjectReference| crate::header_graph::state_edge(records[root.commit])==Some(edge)
        && edge.fields().2 is Owns && records.contains_key(edge.fields().1)
        && crate::header_graph::structural(records[edge.fields().1],crate::ObjectKind::PrincipalState,version)
        && forall|remaining:crate::indexed_frame::PreparedReads|
            remaining.sizes()==resources.sizes().drop_last() ==>
                #[trigger] point_ready(media,index,edge.fields().1,format,hash,identify,remaining)
}

/// Two actual successful header reads consume exactly two point-read slots.
#[verifier::spinoff_prover]
proof fn header_read_sizes<L>(load:L,initial:crate::indexed_frame::PreparedReads,owner:&u64,
    root:crate::RootState,remaining:crate::indexed_frame::PreparedReads,graph:crate::header_graph::Graph)
    where L:Fn(crate::indexed_frame::PreparedReads,&u64,ObjectId)->Result<(crate::indexed_frame::PreparedReads,std::sync::Arc<crate::ObjectRecord>),()>,
    requires
        exists|middle:crate::indexed_frame::PreparedReads|
            #[trigger] load.ensures((initial,owner,root.commit),Ok((middle,graph.commit)))
            && load.ensures((middle,owner,graph.state_id),Ok((remaining,graph.state))),
        forall|before:crate::indexed_frame::PreparedReads,after:crate::indexed_frame::PreparedReads,id:ObjectId,row:std::sync::Arc<crate::ObjectRecord>|
            #[trigger] load.ensures((before,owner,id),Ok((after,row))) ==> after.sizes()==
                if before.sizes().len()==0 {before.sizes()} else {before.sizes().drop_last()},
    ensures remaining.sizes()==if initial.sizes().len()<=1 {Seq::empty()} else {initial.sizes().drop_last().drop_last()},
{
    let middle=choose|middle:crate::indexed_frame::PreparedReads|
        #[trigger] load.ensures((initial,owner,root.commit),Ok((middle,graph.commit)))
        && load.ensures((middle,owner,graph.state_id),Ok((remaining,graph.state)));
    assert(middle.sizes()==if initial.sizes().len()==0 {initial.sizes()} else {initial.sizes().drop_last()});
    assert(remaining.sizes()==if middle.sizes().len()==0 {middle.sizes()} else {middle.sizes().drop_last()});
    if initial.sizes().len()<=1 {assert(remaining.sizes() =~= Seq::empty());}
}

#[verifier::spinoff_prover]
pub(crate) fn cold_graph_from_arena<M,H,I>(
    recovered:&crate::hosted_recovered_roots::Loaded<u64>, owner:&u64,
    version:crate::ObjectFormatVersion, reader:&crate::read_admission::Reader<M>,
    index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    format:crate::indexed_frame::Format,hash:H,identify:I,resources:crate::indexed_frame::PreparedReads,
) -> (out:Option<(crate::indexed_frame::PreparedReads,crate::header_graph::Graph)>)
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,
    requires crate::hosted_recovered_roots::retained(recovered,reader.file.image(),index@,format.scheme),
        vstd::std_specs::btree::btree_map_inv(index),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
    ensures recovered.history@.contains_key(*owner)
        && header_ready(&reader.file,index@,recovered.records@,recovered.history@[*owner].0,version,format,hash,identify,resources)
        ==> out.is_some(),
        out matches Some((remaining,_)) ==> remaining.sizes()==
            if resources.sizes().len()<=1 {Seq::empty()} else {resources.sizes().drop_last().drop_last()},
        out matches Some((_,g)) ==> ({
        let h = recovered.history@;
        let id = h[*owner].0.commit;
        &&& h.contains_key(*owner)
        &&& recovered.records@.contains_key(id) && g.commit.same_contents(&recovered.records@[id])
        &&& recovered.records@.contains_key(g.state_id) && g.state.same_contents(&recovered.records@[g.state_id])
        &&& crate::header_graph::state_edge(*g.commit) matches Some(edge)
            && edge.fields() == (b"state"@,g.state_id,crate::ReferenceKind::Owns)
    }),
{
    proof {reveal(header_ready);reveal(point_ready);}
    let load=|resources:crate::indexed_frame::PreparedReads,p:&u64,id:ObjectId|
        -> (out:Result<(crate::indexed_frame::PreparedReads,std::sync::Arc<crate::ObjectRecord>),()>)
        ensures recovered.records@.contains_key(id)
            && point_ready(&reader.file,index@,id,format,hash,identify,resources) ==> out.is_ok(),
            out matches Ok((remaining,_)) ==> remaining.sizes()==
                if resources.sizes().len()==0 {resources.sizes()} else {resources.sizes().drop_last()},
            out matches Ok((_,record)) ==> recovered.records@.contains_key(id)
            && record.same_contents(&recovered.records@[id]),
    {
        if !recovered.records.contains_key(&id) || !index.contains_key(&id) {return Err(());}
        match crate::hosted_recovered_roots::pooled::cold_read_retained(recovered,reader,index,p,id,format,hash,identify,resources) {
            Ok((remaining,Some(record)))=>Ok((remaining,record)),
            _=>Err(()),
        }
    };
    let decode=move |p:&u64,root:Option<crate::RootState>|
        -> (out:Result<Option<(crate::indexed_frame::PreparedReads,crate::header_graph::Graph)>,()>)
        ensures out matches Ok(Some((remaining,_))) ==> remaining.sizes()==
                if resources.sizes().len()<=1 {Seq::empty()} else {resources.sizes().drop_last().drop_last()},
            root matches Some(selected) && header_ready(&reader.file,index@,recovered.records@,selected,version,format,hash,identify,resources)
            ==> (out matches Ok(Some(_))),
            out matches Ok(Some((_,graph))) ==> root matches Some(selected)
            && recovered.records@.contains_key(selected.commit)
            && graph.commit.same_contents(&recovered.records@[selected.commit])
            && recovered.records@.contains_key(graph.state_id)
            && graph.state.same_contents(&recovered.records@[graph.state_id])
            && (crate::header_graph::state_edge(*graph.commit) matches Some(edge)
                && edge.fields()==(b"state"@,graph.state_id,crate::ReferenceKind::Owns)),
    {
        let Some(root)=root else {return Ok(None);};
        proof {
            if header_ready(&reader.file,index@,recovered.records@,root,version,format,hash,identify,resources) {
                assert forall|middle:crate::indexed_frame::PreparedReads,commit:std::sync::Arc<crate::ObjectRecord>|
                    #[trigger] load.ensures((resources,p,root.commit),Ok((middle,commit))) implies {
                        &&& crate::header_graph::structural(*commit,crate::ObjectKind::Commit,version)
                        &&& crate::header_graph::state_edge(*commit) matches Some(edge) && edge.fields().2 is Owns
                        &&& forall|edge:crate::ObjectReference| crate::header_graph::state_edge(*commit)==Some(edge) ==> {
                            &&& forall|error:()| !#[trigger] load.ensures((middle,p,edge.fields().1),Err(error))
                            &&& forall|last:crate::indexed_frame::PreparedReads,state:std::sync::Arc<crate::ObjectRecord>|
                                #[trigger] load.ensures((middle,p,edge.fields().1),Ok((last,state)))
                                    ==> crate::header_graph::structural(*state,crate::ObjectKind::PrincipalState,version)
                        }
                    } by {
                    same_selected_fields(recovered.records@[root.commit].contents().3,commit.contents().3,b"state"@,0,commit.contents().3.len() as int);
                    assert(middle.sizes()==resources.sizes().drop_last());
                }
            }
        }
        match crate::header_graph::read_state(resources,p,root,version,load) {
            Ok((remaining,graph))=>{
                proof {header_read_sizes(load,resources,p,root,remaining,graph);}
                Ok(Some((remaining,graph)))
            },
            Err(_)=>Err(()),
        }
    };
    crate::hosted_workspace_references::cold_header_from_journal(recovered,owner,decode,Ghost(reader.file.image()),Ghost(index@),format.scheme).ok()?
}


}
