//! Derive physical named-read preparation from the constructed stored layout.
use super::*;
verus! {
#[verifier::opaque]
pub(crate) open spec fn readable_records<M,H,I>(media:&M,index:Map<ObjectId,crate::ArenaLocation>,
    records:Map<ObjectId,crate::ObjectRecord>,format:crate::indexed_frame::Format,hash:H,identify:I,
    payload_bound:nat,reference_bound:nat) -> bool
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,
{
    forall|id:ObjectId| records.contains_key(id) ==> index.contains_key(id)
        && #[trigger] super::super::prepared_read::readable_source(media,id,index[id],format,hash,identify,records[id])
        && index[id].payload_len<=payload_bound && records[id].contents().3.len()<=reference_bound
}

#[verifier::spinoff_prover]
pub(crate) proof fn selected_named<M,H,I,D>(media:&M,index:Map<ObjectId,crate::ArenaLocation>,
    records:Map<ObjectId,crate::ObjectRecord>,root:crate::RootState,name:&crate::ContentName,file:ObjectId,
    graph_version:ObjectFormatVersion,version:ObjectFormatVersion,format:crate::indexed_frame::Format,
    hash:H,identify:I,decode:D,resources:crate::indexed_frame::PreparedReads,payload_bound:nat,reference_bound:nat)
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,D:Fn(&[u8])->Option<crate::ContentName>+Copy,
    requires super::super::staging::single_leaf_owner(records,root.commit,name,file),
        super::super::staging::owner_layout(records,root.commit,graph_version,true),
        records.contains_key(file),
        exists|h:crate::file_wire::Header| #[trigger] crate::file_wire::supported_descriptor(records[file],version,h)
            && h.logical>0 && h.chunks==1 && crate::file_wire::kv_profile_fields(h.minimum,h.average,h.maximum,h.seed)
            && records.contains_key(records[file].contents().3[0].fields().1)
            && chunk_range::valid(records[records[file].contents().3[0].fields().1],version,h.logical,1,0),
        resources.sizes().len()>=5,super::super::prepared_preload::sized(resources,payload_bound,reference_bound),
        readable_records(media,index,records,format,hash,identify,payload_bound,reference_bound),
        forall|at:u64,e:M::Error| at<media.image().len() ==> !#[trigger] media.io_error(at,e),
        forall|bytes:&[u8],value:Option<crate::ContentName>| bytes@==vstd::utf8::encode_utf8(name.spelling())
            && #[trigger] decode.ensures((bytes,),value) ==> (value matches Some(key) && key.spelling()==name.spelling()),
    ensures named_ready(media,index,records,root,name,graph_version,version,format,hash,identify,decode,resources),
{
    reveal(readable_records);
    reveal(super::super::staging::single_leaf_owner);
    reveal(super::super::staging::owner_layout);
    reveal(header_ready);reveal(identity_ready);reveal(single_catalog_state);reveal(named_ready);reveal(small_file_ready);
    let (catalog,state,edge)=choose|catalog:ObjectId,state:ObjectId,edge:crate::ObjectReference|
        records.contains_key(root.commit) && records.contains_key(state) && records.contains_key(catalog)
        && crate::header_graph::state_edge(records[root.commit])==Some(edge)
        && edge.fields()==(b"state"@,state,crate::ReferenceKind::Owns)
        && records[state].contents().3.len()==1
        && records[state].contents().3[0].fields()==(b"content"@,catalog,crate::ReferenceKind::Owns)
        && crate::catalog_leaf_reference::supported_leaf(records[catalog])
        && crate::hosted_catalog_charge::catalog_leaf_file(records[catalog],name,file)
        && records[catalog].contents().3.len()==1
        && records[catalog].contents().3[0].fields()==(b"file"@,file,crate::ReferenceKind::Owns)
        && records[catalog].contents().2.subrange(17,records[catalog].contents().2.len() as int)==vstd::utf8::encode_utf8(name.spelling());
    let (layout_state,layout_edge)=choose|st:ObjectId,e:crate::ObjectReference|
        records.contains_key(st)
        && crate::header_graph::structural(records[st],crate::ObjectKind::PrincipalState,graph_version)
        && crate::header_graph::state_edge(records[root.commit])==Some(e)
        && e.fields()==(b"state"@,st,crate::ReferenceKind::Owns)
        && records[st].contents().3.len()==1
        && records[st].contents().3[0].fields().0==b"content"@
        && records[st].contents().3[0].fields().2 is Owns;
    assert(layout_edge==edge && layout_state==state);
    assert(crate::header_graph::structural(records[state],crate::ObjectKind::PrincipalState,graph_version));
    assert forall|id:ObjectId,remaining:crate::indexed_frame::PreparedReads| records.contains_key(id)
        && 0<remaining.sizes().len()<=resources.sizes().len()
        && remaining.sizes()==resources.sizes().take(remaining.sizes().len() as int)
        implies #[trigger] point_ready(media,index,id,format,hash,identify,remaining) by {
        assert(super::super::prepared_read::readable_source(media,id,index[id],format,hash,identify,records[id]));
        assert(index.contains_key(id));
        prepared_point_prefix(media,index,id,records[id],format,hash,identify,resources,remaining,payload_bound,reference_bound);
    }
    assert forall|candidate:ObjectId| #[trigger] owner_catalog(records,root,candidate) implies candidate==catalog by {
        let (s,i)=choose|s:ObjectId,i:int| records.contains_key(s)
            && (crate::header_graph::state_edge(records[root.commit]) matches Some(e)
                && e.fields()==(b"state"@,s,crate::ReferenceKind::Owns))
            && 0<=i<records[s].contents().3.len()
            && records[s].contents().3[i].fields()==(b"content"@,candidate,crate::ReferenceKind::Owns);
        assert(s==state && i==0);
    }
    assert(resources.sizes()==resources.sizes().take(resources.sizes().len() as int));
    assert(point_ready(media,index,root.commit,format,hash,identify,resources));
    assert forall|remaining:crate::indexed_frame::PreparedReads|
        remaining.sizes()==resources.sizes().drop_last()
        implies #[trigger] point_ready(media,index,state,format,hash,identify,remaining) by {
        assert(remaining.sizes().len()==resources.sizes().len()-1);
        assert(remaining.sizes() =~= resources.sizes().take(remaining.sizes().len() as int));
    }
    assert forall|remaining:crate::indexed_frame::PreparedReads|
        remaining.sizes()==resources.sizes().drop_last().drop_last()
        implies #[trigger] point_ready(media,index,catalog,format,hash,identify,remaining) by {
        assert(remaining.sizes().len()==resources.sizes().len()-2);
        assert(remaining.sizes() =~= resources.sizes().take(remaining.sizes().len() as int));
    }
    assert(single_catalog_state(records,root));
    assert(header_ready(media,index,records,root,graph_version,format,hash,identify,resources));
    assert(identity_ready(media,index,records,root,name,graph_version,format,hash,identify,decode,resources));
    assert forall|remaining:crate::indexed_frame::PreparedReads|
        remaining.sizes()==resources.sizes().drop_last().drop_last().drop_last()
        implies #[trigger] small_file_ready(media,index,records,file,version,format,hash,identify,remaining) by {
        let h=choose|h:crate::file_wire::Header| #[trigger] crate::file_wire::supported_descriptor(records[file],version,h)
            && h.logical>0 && h.chunks==1 && crate::file_wire::kv_profile_fields(h.minimum,h.average,h.maximum,h.seed)
            && records.contains_key(records[file].contents().3[0].fields().1)
            && chunk_range::valid(records[records[file].contents().3[0].fields().1],version,h.logical,1,0);
        assert(remaining.sizes().len()==resources.sizes().len()-3);
        assert(remaining.sizes() =~= resources.sizes().take(remaining.sizes().len() as int));
        assert(point_ready(media,index,file,format,hash,identify,remaining));
        let chunk=records[file].contents().3[0].fields().1;
        assert forall|last:crate::indexed_frame::PreparedReads| last.sizes()==remaining.sizes().drop_last()
            implies #[trigger] point_ready(media,index,chunk,format,hash,identify,last) by {
            assert(last.sizes().len()==resources.sizes().len()-4);
            assert(last.sizes() =~= resources.sizes().take(last.sizes().len() as int));
        }
    }
}
}
