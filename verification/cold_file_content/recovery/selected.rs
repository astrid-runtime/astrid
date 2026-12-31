//! Transfer the actual constructed owner layout through the cold owning closure.
use super::*;
verus! {
#[verifier::spinoff_prover]
pub(crate) proof fn layout(image:Seq<u8>,index:Map<ObjectId,crate::ArenaLocation>,scheme:crate::root_wire::Scheme,
    staged:Map<ObjectId,crate::ObjectRecord>,retained:Map<ObjectId,crate::ObjectRecord>,
    root:crate::RootState,name:&crate::ContentName,file:ObjectId,version:ObjectFormatVersion)
    requires crate::hosted_journal_history::backed_by_arena(image,index,scheme,staged),
        crate::hosted_journal_history::backed_by_arena(image,index,scheme,retained),
        crate::journal_preload::closed_on(retained,retained.dom()),retained.contains_key(root.commit),
        staging::single_leaf_owner(staged,root.commit,name,file),staging::owner_layout(staged,root.commit,version,true),
    ensures staging::single_leaf_owner(retained,root.commit,name,file),staging::owner_layout(retained,root.commit,version,true),
        retained.contains_key(file),
{
    reveal(staging::single_leaf_owner);reveal(staging::owner_layout);
    let (catalog,state,edge)=choose|catalog:ObjectId,state:ObjectId,edge:crate::ObjectReference|
        staged.contains_key(root.commit) && staged.contains_key(state) && staged.contains_key(catalog)
        && crate::header_graph::state_edge(staged[root.commit])==Some(edge)
        && edge.fields()==(b"state"@,state,crate::ReferenceKind::Owns)
        && staged[state].contents().3.len()==1
        && staged[state].contents().3[0].fields()==(b"content"@,catalog,crate::ReferenceKind::Owns)
        && crate::catalog_leaf_reference::supported_leaf(staged[catalog])
        && crate::hosted_catalog_charge::catalog_leaf_file(staged[catalog],name,file)
        && staged[catalog].contents().3.len()==1
        && staged[catalog].contents().3[0].fields()==(b"file"@,file,crate::ReferenceKind::Owns)
        && staged[catalog].contents().2.subrange(17,staged[catalog].contents().2.len() as int)==vstd::utf8::encode_utf8(name.spelling());
    assert(owner_catalog(staged,root,catalog));
    recovered_owner_catalog(image,index,scheme,staged,retained,root,catalog);
    let (retained_state,at)=choose|s:ObjectId,i:int| retained.contains_key(s)
        && (crate::header_graph::state_edge(retained[root.commit]) matches Some(e)
            && e.fields()==(b"state"@,s,crate::ReferenceKind::Owns))
        && 0<=i<retained[s].contents().3.len()
        && retained[s].contents().3[i].fields()==(b"content"@,catalog,crate::ReferenceKind::Owns);
    // Recovering the commit's selected edge identifies the same state record.
    same_indexed_arena_records(image,index,scheme,staged,retained);
    let links=staged[root.commit].contents().3;
    same_selected_fields(links,retained[root.commit].contents().3,b"state"@,0,links.len() as int);
    assert(retained_state==state);
    retained_owned_child(staged,retained,catalog,0);
    same_indexed_arena_records(image,index,scheme,staged,retained);
    assert(staged[state].same_contents(&retained[state]));
    assert(staged[catalog].same_contents(&retained[catalog]));
    assert(staging::single_leaf_owner(retained,root.commit,name,file)) by {
        let e=crate::header_graph::state_edge(retained[root.commit]).unwrap();
        assert(e.fields()==(b"state"@,state,crate::ReferenceKind::Owns));
    }
    let (layout_state,layout_edge)=choose|s:ObjectId,e:crate::ObjectReference|
        staged.contains_key(s) && crate::header_graph::structural(staged[s],crate::ObjectKind::PrincipalState,version)
        && crate::header_graph::state_edge(staged[root.commit])==Some(e)
        && e.fields()==(b"state"@,s,crate::ReferenceKind::Owns)
        && staged[s].contents().3.len()==1
        && staged[s].contents().3[0].fields().0==b"content"@
        && staged[s].contents().3[0].fields().2 is Owns;
    assert(layout_state==state);
    assert(staging::owner_layout(retained,root.commit,version,true)) by {
        let e=crate::header_graph::state_edge(retained[root.commit]).unwrap();
        assert(e.fields()==(b"state"@,state,crate::ReferenceKind::Owns));
    }
}
/// Descriptor support and chunk shape survive the same physical decode and owning edge.
#[verifier::spinoff_prover]
pub(crate) proof fn file_inputs(image:Seq<u8>,index:Map<ObjectId,crate::ArenaLocation>,scheme:crate::root_wire::Scheme,
    staged:Map<ObjectId,crate::ObjectRecord>,retained:Map<ObjectId,crate::ObjectRecord>,
    file:ObjectId,version:ObjectFormatVersion,header:crate::file_wire::Header)
    requires crate::hosted_journal_history::backed_by_arena(image,index,scheme,staged),
        crate::hosted_journal_history::backed_by_arena(image,index,scheme,retained),
        crate::journal_preload::closed_on(retained,retained.dom()),staged.contains_key(file),retained.contains_key(file),
        crate::file_wire::supported_descriptor(staged[file],version,header),header.logical>0,header.chunks==1,
        staged.contains_key(staged[file].contents().3[0].fields().1),
        chunk_range::valid(staged[staged[file].contents().3[0].fields().1],version,header.logical,1,0),
    ensures crate::file_wire::supported_descriptor(retained[file],version,header),
        retained.contains_key(retained[file].contents().3[0].fields().1),
        chunk_range::valid(retained[retained[file].contents().3[0].fields().1],version,header.logical,1,0),
{
    same_indexed_arena_records(image,index,scheme,staged,retained);
    retained_owned_child(staged,retained,file,0);
    let chunk=staged[file].contents().3[0].fields().1;
    assert(retained.contains_key(chunk));
    same_indexed_arena_records(image,index,scheme,staged,retained);
    assert(staged[file].same_contents(&retained[file]));
    assert(staged[chunk].same_contents(&retained[chunk]));
}

/// The cold record's canonical fields carry the staged physical read certificate.
#[verifier::spinoff_prover]
pub(crate) proof fn readable_record<M,H,I>(media:&M,id:ObjectId,loc:crate::ArenaLocation,
    format:crate::indexed_frame::Format,hash:H,identify:I,source:crate::ObjectRecord,cold:crate::ObjectRecord)
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32],I:Fn(&crate::ObjectRecord)->[u8;32],
    requires source.same_contents(&cold),super::super::prepared_read::readable_source(media,id,loc,format,hash,identify,source),
    ensures super::super::prepared_read::readable_source(media,id,loc,format,hash,identify,cold),
{
    crate::hosted_record_roundtrip::same_canonical_payload(format.scheme,id,source,cold);
    assert(crate::ObjectRecord::labels_ordered(cold.contents().3)) by {
        assert forall|j:int| 0<j<cold.contents().3.len() implies #[trigger] crate::ObjectRecord::label_before(
            cold.contents().3[j-1].fields().0,cold.contents().3[j].fields().0) by {
            assert(source.contents().3[j-1].fields()==cold.contents().3[j-1].fields());
            assert(source.contents().3[j].fields()==cold.contents().3[j].fields());
        }
    }
    assert(super::super::preload_success::framed_record(media.image(),id,loc,format.magic,format.version,format.scheme,cold));
    assert(super::super::preload_success::stable_checksum(hash,format.magic,
        crate::recovered_record::encoding(format.scheme,id,cold),loc.payload_len,loc.checksum));

    assert forall|row:&crate::ObjectRecord,digest:[u8;32]| crate::hosted_record_roundtrip::same_fields(*row,cold)
        && #[trigger] identify.ensures((row,),digest) implies digest@==id.digest() by {
        assert(crate::hosted_record_roundtrip::same_fields(*row,source)) by {
            assert forall|j:int| 0<=j<row.contents().3.len() implies
                (#[trigger] row.contents().3[j]).fields()==source.contents().3[j].fields() by {
                assert(row.contents().3[j].fields()==cold.contents().3[j].fields());
                assert(source.contents().3[j].fields()==cold.contents().3[j].fields());
            }
        }
    }
}

/// Prepare the actual cold named read from retained graph and encoder facts.
#[verifier::spinoff_prover]
pub(crate) proof fn named_inputs<M,H,I,D>(media:&M,index:Map<ObjectId,crate::ArenaLocation>,
    staged:Map<ObjectId,crate::ObjectRecord>,retained:Map<ObjectId,crate::ObjectRecord>,
    root:crate::RootState,name:&crate::ContentName,file:ObjectId,graph_version:ObjectFormatVersion,version:ObjectFormatVersion,
    format:crate::indexed_frame::Format,hash:H,identify:I,decode:D,
    resources:crate::indexed_frame::PreparedReads,payload_bound:nat,reference_bound:nat)
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,D:Fn(&[u8])->Option<crate::ContentName>+Copy,
    requires crate::hosted_journal_history::backed_by_arena(media.image(),index,format.scheme,staged),
        crate::hosted_journal_history::backed_by_arena(media.image(),index,format.scheme,retained),
        retained.dom().subset_of(staged.dom()),retained.dom().subset_of(index.dom()),
        crate::journal_preload::closed_on(retained,retained.dom()),retained.contains_key(root.commit),
        staging::single_leaf_owner(staged,root.commit,name,file),staging::owner_layout(staged,root.commit,graph_version,true),
        packing::overwrite::selected_file_inputs(staged,file,version),
        resources.sizes().len()>=5,super::super::prepared_preload::sized(resources,payload_bound,reference_bound),
        forall|id:ObjectId| staged.contains_key(id) ==> index.contains_key(id)
            && #[trigger] super::super::prepared_read::readable_source(media,id,index[id],format,hash,identify,staged[id])
            && index[id].payload_len<=payload_bound && staged[id].contents().3.len()<=reference_bound,
        forall|at:u64,e:M::Error| at<media.image().len() ==> !#[trigger] media.io_error(at,e),
        forall|bytes:&[u8],value:Option<crate::ContentName>| bytes@==vstd::utf8::encode_utf8(name.spelling())
            && #[trigger] decode.ensures((bytes,),value) ==> (value matches Some(key) && key.spelling()==name.spelling()),
    ensures super::super::pooled::named_ready(media,index,retained,root,name,graph_version,version,format,hash,identify,decode,resources),
{
    layout(media.image(),index,format.scheme,staged,retained,root,name,file,graph_version);
    reveal(packing::overwrite::selected_file_inputs);
    let h=choose|h:crate::file_wire::Header| #[trigger] crate::file_wire::supported_descriptor(staged[file],version,h)
        && h.logical>0 && h.chunks==1 && crate::file_wire::kv_profile_fields(h.minimum,h.average,h.maximum,h.seed)
        && staged.contains_key(staged[file].contents().3[0].fields().1)
        && chunk_range::valid(staged[staged[file].contents().3[0].fields().1],version,h.logical,1,0);
    file_inputs(media.image(),index,format.scheme,staged,retained,file,version,h);
    same_indexed_arena_records(media.image(),index,format.scheme,staged,retained);
    assert forall|id:ObjectId| retained.contains_key(id) implies index.contains_key(id)
        && #[trigger] super::super::prepared_read::readable_source(media,id,index[id],format,hash,identify,retained[id])
        && index[id].payload_len<=payload_bound && retained[id].contents().3.len()<=reference_bound by {
        assert(staged.contains_key(id));
        assert(super::super::prepared_read::readable_source(media,id,index[id],format,hash,identify,staged[id]));
        readable_record(media,id,index[id],format,hash,identify,staged[id],retained[id]);
    }
    assert forall|id:ObjectId| retained.contains_key(id) implies index.contains_key(id)
        && #[trigger] super::super::prepared_read::readable_source(media,id,index[id],format,hash,identify,retained[id])
        && index[id].payload_len<=payload_bound && retained[id].contents().3.len()<=reference_bound by {
        assert(super::super::prepared_read::readable_source(media,id,index[id],format,hash,identify,retained[id]));
        assert(staged.contains_key(id));
        assert(super::super::prepared_read::readable_source(media,id,index[id],format,hash,identify,staged[id]));
        assert(staged[id].same_contents(&retained[id]));
        assert(index.contains_key(id));
        assert(index[id].payload_len<=payload_bound);
        assert(retained[id].contents().3.len()<=reference_bound);
    }
    reveal(super::super::pooled::ready::readable_records);
    assert(super::super::pooled::ready::readable_records(media,index,retained,format,hash,identify,payload_bound,reference_bound));
    super::super::pooled::ready::selected_named(media,index,retained,root,name,file,graph_version,version,
        format,hash,identify,decode,resources,payload_bound,reference_bound);
}

/// Actual preload preserves a prefix of the prepared buffers and consumes at
/// most one per retained object. Reserve five more for the named file read.
#[verifier::spinoff_prover]
pub(crate) proof fn after_preload<M,H,I,D>(media:&M,index:Map<ObjectId,crate::ArenaLocation>,
    staged:Map<ObjectId,crate::ObjectRecord>,loaded:&crate::hosted_recovered_roots::Loaded<u64>,
    owner:u64,root:crate::RootState,name:&crate::ContentName,file:ObjectId,
    graph_version:ObjectFormatVersion,version:ObjectFormatVersion,format:crate::indexed_frame::Format,
    hash:H,identify:I,decode:D,before:crate::indexed_frame::PreparedReads,remaining:crate::indexed_frame::PreparedReads,
    payload_bound:nat,reference_bound:nat)
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,D:Fn(&[u8])->Option<crate::ContentName>+Copy,
    requires crate::hosted_recovered_roots::retained(loaded,media.image(),index,format.scheme),
        loaded.history@.contains_key(owner),loaded.history@[owner].0==root,
        staged.dom()==index.dom(),
        crate::hosted_journal_history::backed_by_arena(media.image(),index,format.scheme,staged),
        staging::single_leaf_owner(staged,root.commit,name,file),staging::owner_layout(staged,root.commit,graph_version,true),
        packing::overwrite::selected_file_inputs(staged,file,version),
        before.sizes().len()>=index.dom().len()+5,
        remaining.sizes().len()+loaded.records@.dom().len()>=before.sizes().len(),
        remaining.sizes().len()<=before.sizes().len(),
        remaining.sizes()==before.sizes().take(remaining.sizes().len() as int),
        super::super::prepared_preload::sized(before,payload_bound,reference_bound),
        super::super::pooled::ready::readable_records(media,index,staged,format,hash,identify,payload_bound,reference_bound),
        forall|at:u64,e:M::Error| at<media.image().len() ==> !#[trigger] media.io_error(at,e),
        forall|bytes:&[u8],value:Option<crate::ContentName>| bytes@==vstd::utf8::encode_utf8(name.spelling())
            && #[trigger] decode.ensures((bytes,),value) ==> (value matches Some(key) && key.spelling()==name.spelling()),
    ensures loaded.roots@.get(owner)==Some(root),
        super::super::pooled::named_ready(media,index,loaded.records@,root,name,graph_version,version,format,hash,identify,decode,remaining),
{
    assert(loaded.records@.dom().subset_of(index.dom()));
    vstd::set_lib::lemma_len_subset(loaded.records@.dom(),index.dom());
    assert(remaining.sizes().len()>=5);
    assert(super::super::prepared_preload::sized(remaining,payload_bound,reference_bound)) by {
        assert forall|i:int| 0<=i<remaining.sizes().len() implies
            (#[trigger] remaining.sizes()[i]).0>=payload_bound && remaining.sizes()[i].1>=reference_bound by {
            assert(remaining.sizes()[i]==before.sizes()[i]);
        }
    }
    let scope=choose|s:Set<ObjectId>| #[trigger] crate::journal_closure::admitted(&loaded.records,root.commit,s)
        && s.subset_of(loaded.known@);
    assert(loaded.records@.contains_key(root.commit));
    reveal(super::super::pooled::ready::readable_records);
    named_inputs(media,index,staged,loaded.records@,root,name,file,graph_version,version,format,hash,identify,decode,
        remaining,payload_bound,reference_bound);
}

}
