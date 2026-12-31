//! Resolve catalog identity while preserving cold-read resources.
use super::*;
verus! {
/// Physical header and stored catalog leaf conditions before identity lookup.
#[verifier::opaque]
pub(crate) open spec fn identity_ready<M,H,I,D>(media:&M,index:Map<ObjectId,crate::ArenaLocation>,
    records:Map<ObjectId,crate::ObjectRecord>,root:crate::RootState,name:&crate::ContentName,
    version:ObjectFormatVersion,format:crate::indexed_frame::Format,hash:H,identify:I,decode:D,
    resources:crate::indexed_frame::PreparedReads) -> bool
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,D:Fn(&[u8])->Option<crate::ContentName>+Copy,
{
    &&& header_ready(media,index,records,root,version,format,hash,identify,resources)
    &&& single_catalog_state(records,root)
    &&& resources.sizes().len()>=3
    &&& forall|catalog:ObjectId| #[trigger] owner_catalog(records,root,catalog) ==> {
        &&& records.contains_key(catalog)
        &&& crate::catalog_leaf_reference::supported_leaf(records[catalog])
        &&& records[catalog].contents().2.subrange(17,records[catalog].contents().2.len() as int)
            ==vstd::utf8::encode_utf8(name.spelling())
        &&& forall|remaining:crate::indexed_frame::PreparedReads|
            remaining.sizes()==resources.sizes().drop_last().drop_last() ==>
                #[trigger] point_ready(media,index,catalog,format,hash,identify,remaining)
    }
    &&& forall|bytes:&[u8],value:Option<crate::ContentName>|
        bytes@==vstd::utf8::encode_utf8(name.spelling()) && #[trigger] decode.ensures((bytes,),value)
            ==> (value matches Some(key) && key.spelling()==name.spelling())
}

/// Preserve each actual stateful catalog read in the retained arena map.
#[verifier::spinoff_prover]
proof fn retained_stateful_path<S,L>(load:L,owner:&u64,name:&crate::ContentName,root:ObjectId,leaf:ObjectId,
    hops:Seq<crate::hosted_catalog_charge::BranchHop>,records:Map<ObjectId,crate::ObjectRecord>)
    where L:Fn(S,&u64,ObjectId)->Option<(S,crate::ObjectRecord)>,
    requires crate::hosted_catalog_charge::stateful_records::recorded_path(load,owner,name,root,leaf,hops),
        forall|before:S,after:S,id:ObjectId,row:crate::ObjectRecord|
            #[trigger] load.ensures((before,owner,id),Some((after,row))) ==> records.contains_key(id) && row.same_contents(&records[id]),
    ensures catalog_path(records,name,root,leaf,hops),
{
    reveal(catalog_path);
    assert forall|i:int| 0<=i<hops.len() implies {
        let hop=#[trigger] hops[i];
        &&& records.contains_key(hop.0)
        &&& (i>0 ==> hops[i-1].2==hop.0 && hops[i-1].1<hop.1)
        &&& exists|row:crate::ObjectRecord| row.same_contents(&records[hop.0])
            && crate::hosted_catalog_charge::catalog_route(row,name,hop.2)
            && hop.1==vstd::bytes::spec_u64_from_le_bytes(row.contents().2.subrange(1,9))
    } by {
        let hop=hops[i];
        let (before,after,row)=choose|before:S,after:S,row:crate::ObjectRecord|
            load.ensures((before,owner,hop.0),Some((after,row)))
            && crate::hosted_catalog_charge::stateful_records::record_action(row,name,crate::catalog_leaf_reference::LookupStep::Branch((hop.1,hop.2)));
        crate::hosted_catalog_charge::stateful_records::branch_fields(row,name,hop.1,hop.2);
        assert(records.contains_key(hop.0) && row.same_contents(&records[hop.0]));
    }
    assert(crate::hosted_workspace_references::retained_path_ids(records,root,leaf,hops));
}

#[verifier::spinoff_prover]
pub(crate) fn retained_file_identity<M,H,I,D>(
    recovered:&crate::hosted_recovered_roots::Loaded<u64>,
    reader:&crate::read_admission::Reader<M>,
    index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    owner:&u64,name:&crate::ContentName,version:ObjectFormatVersion,
    format:crate::indexed_frame::Format,hash:H,identify:I,decode:D,resources:crate::indexed_frame::PreparedReads,
) -> (out:Option<(crate::indexed_frame::PreparedReads,ObjectId,ObjectId,ObjectId,Ghost<Seq<crate::hosted_catalog_charge::BranchHop>>)>)
    where M:crate::positional_read::Media,
        H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,
        D:Fn(&[u8])->Option<crate::ContentName>+Copy,
    requires crate::hosted_recovered_roots::retained(recovered,reader.file.image(),index@,format.scheme),
        vstd::std_specs::btree::btree_map_inv(index),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
        forall|b:&[u8]| #[trigger] decode.requires((b,)),
        forall|b:&[u8],key:crate::ContentName| #[trigger] decode.ensures((b,),Some(key)) ==>
            vstd::utf8::encode_utf8(key.spelling()) == b@,
    ensures recovered.history@.contains_key(*owner)
        && identity_ready(&reader.file,index@,recovered.records@,recovered.history@[*owner].0,name,
            version,format,hash,identify,decode,resources) ==>
                (out matches Some((remaining,catalog,leaf,file,path)) && leaf==catalog && path@.len()==0
                    && remaining.sizes()==resources.sizes().drop_last().drop_last().drop_last()),
        out matches Some((_,catalog,leaf,file,path)) ==> recovered.history@.contains_key(*owner),
        out matches Some((_,catalog,leaf,file,path)) ==> owner_catalog(recovered.records@,recovered.history@[*owner].0,catalog),
        out matches Some((_,catalog,leaf,file,path)) ==> recovered.records@.contains_key(leaf),
        out matches Some((_,catalog,leaf,file,path)) ==> catalog_path(recovered.records@,name,catalog,leaf,path@),
        out matches Some((_,catalog,leaf,file,path)) ==>
            crate::hosted_catalog_charge::catalog_leaf_file(recovered.records@[leaf],name,file),
{
    let ghost initial_resources=resources;
    proof {reveal(identity_ready);}
    let (resources,catalog)=retained_catalog_root(recovered,reader,index,owner,version,format,hash,identify,resources)?;
    let load=|resources:crate::indexed_frame::PreparedReads,p:&u64,id:ObjectId|
        -> (out:Option<(crate::indexed_frame::PreparedReads,crate::ObjectRecord)>)
        ensures recovered.records@.contains_key(id)
            && point_ready(&reader.file,index@,id,format,hash,identify,resources) ==> out.is_some(),
            out matches Some((remaining,_)) ==> remaining.sizes()==
                if resources.sizes().len()==0 {resources.sizes()} else {resources.sizes().drop_last()},
            out matches Some((_,row)) ==> recovered.records@.contains_key(id)
            && row.same_contents(&recovered.records@[id]),
    {
        let (resources,row)=retained_owned_record(recovered,reader,index,p,id,format,hash,identify,resources).ok()?;
        Some((resources,row?))
    };
    proof {
        if recovered.history@.contains_key(*owner)
            && identity_ready(&reader.file,index@,recovered.records@,recovered.history@[*owner].0,name,
                version,format,hash,identify,decode,initial_resources) {
            assert(owner_catalog(recovered.records@,recovered.history@[*owner].0,catalog));
            assert(point_ready(&reader.file,index@,catalog,format,hash,identify,resources));
            assert(!load.ensures((resources,owner,catalog),None));
            assert forall|last:crate::indexed_frame::PreparedReads,row:crate::ObjectRecord|
                #[trigger] load.ensures((resources,owner,catalog),Some((last,row))) implies
                    crate::catalog_leaf_reference::supported_leaf(row)
                    && row.contents().2.subrange(17,row.contents().2.len() as int)==vstd::utf8::encode_utf8(name.spelling()) by {
                assert(row.same_contents(&recovered.records@[catalog]));
            }
        }
    }
    let ghost catalog_resources=resources;
    let (resources,leaf,file,evidence)=crate::hosted_catalog_charge::stateful_records::lookup(owner,catalog,name,resources,load,decode)?;
    let ghost hops=evidence@.0;
    proof {
        retained_stateful_path(load,owner,name,catalog,leaf,hops,recovered.records@);
        if recovered.history@.contains_key(*owner)
            && identity_ready(&reader.file,index@,recovered.records@,recovered.history@[*owner].0,name,
                version,format,hash,identify,decode,initial_resources) {
            assert(evidence@.1==catalog_resources && leaf==catalog && hops.len()==0);
            assert(load.ensures((catalog_resources,owner,catalog),Some((resources,evidence@.2))));
            assert(resources.sizes()==catalog_resources.sizes().drop_last());
            assert(catalog_resources.sizes()==initial_resources.sizes().drop_last().drop_last());
        }
        assert(load.ensures((evidence@.1,owner,leaf),Some((resources,evidence@.2))));
        assert(evidence@.2.same_contents(&recovered.records@[leaf]));
        assert(crate::hosted_catalog_charge::catalog_leaf_file(recovered.records@[leaf],name,file));
    }
    Some((resources,catalog,leaf,file,Ghost(hops)))
}

}
