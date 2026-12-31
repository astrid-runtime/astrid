//! Exhibit success of the actual staged overwrite file producer.
use vstd::prelude::*;
use crate::{ObjectId,ObjectRecord,ObjectFormatVersion};
use std::collections::BTreeMap;
verus! {
/// Preserve constructor provenance across one actual immutable insertion.
#[verifier::spinoff_prover]
pub(crate) proof fn file_provenance<F>(before:Map<ObjectId,ObjectRecord>,after:Map<ObjectId,ObjectRecord>,
    file:ObjectId,identify:F)
    where F:Fn(&ObjectRecord)->ObjectId,
    requires forall|id:ObjectId| before.contains_key(id) ==> exists|record:ObjectRecord|
            #[trigger] identify.ensures((&record,),id) && record.contents().0 is Chunk,
        exists|record:ObjectRecord| #[trigger] identify.ensures((&record,),file)
            && record.contents().0 is File && after==before.insert(file,record),
    ensures forall|id:ObjectId| after.contains_key(id) ==> exists|record:ObjectRecord|
        #[trigger] identify.ensures((&record,),id) && (record.contents().0 is Chunk || record.contents().0 is File),
{
    let record=choose|record:ObjectRecord| #[trigger] identify.ensures((&record,),file)
        && record.contents().0 is File && after==before.insert(file,record);
    assert forall|id:ObjectId| after.contains_key(id) implies exists|row:ObjectRecord|
        #[trigger] identify.ensures((&row,),id) && (row.contents().0 is Chunk || row.contents().0 is File) by {
        if id==file {assert(identify.ensures((&record,),id));}
    }
}
/// Fresh, distinct chunk/file identities rule out the producer's real collision
/// branch. No adapter promises `Some` and no recovered bytes are supplied.
#[verifier::spinoff_prover]
#[verifier::rlimit(40)]
pub(crate) fn stage_one<F>(version:ObjectFormatVersion,original:&[u8],patch:&[u8],offset:usize,
    chunk:ObjectId,file:ObjectId,identify:F)
    -> (out:(ObjectId,BTreeMap<ObjectId,ObjectRecord>))
    where F:Fn(&ObjectRecord)->ObjectId+Copy,
    requires chunk!=file,
        offset<original.len(),patch.len()>0,offset as int+patch.len()<=usize::MAX,
        original.len()<=crate::file_wire::V1_MAXIMUM,offset as int+patch.len()<=crate::file_wire::V1_MAXIMUM,
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_eq::obeys_concrete_eq::<ObjectRecord>(),
        forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
        forall|r:&ObjectRecord,id:ObjectId| #[trigger] identify.ensures((r,),id) ==>
            (r.contents().0 is Chunk ==> id==chunk) && (r.contents().0 is File ==> id==file),
    ensures vstd::std_specs::btree::btree_map_inv(&out.1),
        super::file_bytes(out.1@,out.0,crate::lease_model::hosted_owner_overwrite::overwrite_bytes(original@,patch@,offset as int)),
        out.1@.contains_key(out.0),out.0==file,
        out.1@.dom().subset_of(Set::empty().insert(chunk).insert(file)),
        crate::file_wire::file_record(out.1@[file],version),
        out.1@.contains_key(chunk),out.1@[chunk].contents().0 is Chunk,
        out.1@[chunk].contents().2==crate::lease_model::hosted_owner_overwrite::overwrite_bytes(original@,patch@,offset as int),
        out.1@[file].contents().3[0].fields().1==chunk,
        crate::chunk_range::valid(out.1@[chunk],version,super::constructed_rows::overwrite_header(original@,patch@,offset as int).logical,1,0),
        crate::file_wire::supported_descriptor(out.1@[file],version,super::constructed_rows::overwrite_header(original@,patch@,offset as int)),
        forall|id:ObjectId| out.1@.contains_key(id) ==> identify.ensures((&(#[trigger] out.1@[id]),),id),
        out.1@[file].contents().2==super::constructed_rows::overwrite_header(original@,patch@,offset as int).wire(),
        out.1@[file].contents().3.len()==1,
        super::staging::complete(out.1@,out.1@[file].contents().3[0].fields().1,0),
        super::content_bytes(out.1@,out.1@[file].contents().3[0].fields().1,0)
            ==crate::lease_model::hosted_owner_overwrite::overwrite_bytes(original@,patch@,offset as int),
        forall|id:ObjectId| out.1@.contains_key(id) ==> exists|record:ObjectRecord|
            #[trigger] identify.ensures((&record,),id) && (record.contents().0 is Chunk || record.contents().0 is File),
{
    let mut records=BTreeMap::new();
    let length=original.len().max(offset+patch.len());
    let ends=[length];
    let profile=(crate::file_wire::V1_MINIMUM,crate::file_wire::V1_AVERAGE,crate::file_wire::V1_MAXIMUM,crate::file_wire::V1_SEED);
    let result=super::packing::stage_overwrite_file(&mut records,version,original,patch,offset,&ends,profile,identify);
    let file_id=match result {
        Some(id)=>id,
        None=>{
            proof {
                let (id,record)=choose|id:ObjectId,record:ObjectRecord| #[trigger] identify.ensures((&record,),id)
                    && records@.contains_key(id) && records@[id]!=record
                    && record.contents().0 is File && record.contents().1==version.number();
                assert(id==file);
                let prior=choose|prior:ObjectRecord| #[trigger] identify.ensures((&prior,),id) && prior.contents().0 is Chunk;
                assert(id==chunk);
            }
            assert(false);vstd::pervasive::unreached()
        },
    };
    proof {
        let record=records@[file_id];
        assert(identify.ensures((&record,),file_id) && record.contents().0 is File);
        assert(file_id==file);
        assert forall|id:ObjectId| records@.contains_key(id) implies id==chunk || id==file by {
            let prior=choose|prior:ObjectRecord| #[trigger] identify.ensures((&prior,),id)
                && (prior.contents().0 is Chunk || prior.contents().0 is File);
        }
        assert(records@.dom().subset_of(Set::empty().insert(chunk).insert(file)));
        let got=choose|h:crate::file_wire::Header| h.wire()==records@[file].contents().2
            && h.logical==length && h.chunks==1 && h.minimum==profile.0 && h.average==profile.1
            && h.maximum==profile.2 && h.seed==profile.3;
        let expected=super::constructed_rows::overwrite_header(original@,patch@,offset as int);
        reveal(crate::lease_model::hosted_owner_overwrite::overwrite_bytes);
        assert(got==expected);
        reveal_with_fuel(super::packing::packing_depth,1);
        assert(super::packing::packing_depth(1)==0);
        let root=records@[file].contents().3[0].fields().1;
        assert(records@.contains_key(root) && records@[root].contents().0 is Chunk);
        assert(identify.ensures((&records@[root],),root));
        assert(root==chunk);
        reveal_with_fuel(super::content_bytes,1);

    }
    (file_id,records)
}
/// The native catalog leaf stages after the native overwrite file. Every
/// existing identity is derived from a chunk or file, so its distinct directory
/// identity cannot collide with the unpublished file graph.
#[verifier::spinoff_prover]
#[verifier::rlimit(40)]
pub(crate) fn stage_leaf<F>(version:ObjectFormatVersion,catalog_version:ObjectFormatVersion,
    original:&[u8],patch:&[u8],offset:usize,name:&crate::ContentName,ids:[ObjectId;3],identify:F)
    -> (out:(ObjectId,ObjectId,BTreeMap<ObjectId,ObjectRecord>))
    where F:Fn(&ObjectRecord)->ObjectId+Copy,
    requires forall|i:int,j:int| 0<=i<j<3 ==> (#[trigger] ids@[i])!=(#[trigger] ids@[j]),
        offset<original.len(),patch.len()>0,offset as int+patch.len()<=usize::MAX,
        original.len()<=crate::file_wire::V1_MAXIMUM,offset as int+patch.len()<=crate::file_wire::V1_MAXIMUM,
        vstd::utf8::encode_utf8(name.spelling()).len()<=u64::MAX,
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_eq::obeys_concrete_eq::<ObjectRecord>(),
        forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
        forall|r:&ObjectRecord,id:ObjectId| #[trigger] identify.ensures((r,),id) ==>
            (r.contents().0 is Chunk ==> id==ids@[0]) && (r.contents().0 is File ==> id==ids@[1])
            && (r.contents().0 is Directory ==> id==ids@[2]),
    ensures vstd::std_specs::btree::btree_map_inv(&out.2),
        out.2@.contains_key(out.0),out.2@.contains_key(out.1),
        crate::hosted_catalog_charge::catalog_leaf_file(out.2@[out.0],name,out.1),
        crate::catalog_leaf_reference::supported_leaf(out.2@[out.0]),
        out.0==ids@[2],out.1==ids@[1],
        out.2@[out.0].contents().0 is Directory,
        super::file_bytes(out.2@,out.1,crate::lease_model::hosted_owner_overwrite::overwrite_bytes(original@,patch@,offset as int)),
        out.2@[out.1].contents().2==super::constructed_rows::overwrite_header(original@,patch@,offset as int).wire(),
        out.2@[out.1].contents().3.len()==1,
        super::staging::complete(out.2@,out.2@[out.1].contents().3[0].fields().1,0),
        super::content_bytes(out.2@,out.2@[out.1].contents().3[0].fields().1,0)
            ==crate::lease_model::hosted_owner_overwrite::overwrite_bytes(original@,patch@,offset as int),
        out.2@.dom().subset_of(ids@.to_set()),
        out.2@.contains_key(ids@[0]),
        out.2@[out.0].contents().3.len()==1,
        out.2@[out.0].contents().3[0].fields()==(b"file"@,out.1,crate::ReferenceKind::Owns),
        out.2@[out.0].contents().2.subrange(17,out.2@[out.0].contents().2.len() as int)==vstd::utf8::encode_utf8(name.spelling()),
        crate::chunk_range::valid(out.2@[ids@[0]],version,super::constructed_rows::overwrite_header(original@,patch@,offset as int).logical,1,0),
        crate::file_wire::supported_descriptor(out.2@[out.1],version,super::constructed_rows::overwrite_header(original@,patch@,offset as int)),
        out.2@[ids@[0]].contents().2==crate::lease_model::hosted_owner_overwrite::overwrite_bytes(original@,patch@,offset as int),
        out.2@[out.1].contents().3[0].fields().1==ids@[0],
        forall|id:ObjectId| out.2@.contains_key(id) ==> identify.ensures((&(#[trigger] out.2@[id]),),id),
        forall|id:ObjectId| out.2@.contains_key(id) ==> exists|record:ObjectRecord|
            #[trigger] identify.ensures((&record,),id)
                && (record.contents().0 is Chunk || record.contents().0 is File || record.contents().0 is Directory),
{
    let (file,mut records)=stage_one(version,original,patch,offset,ids[0],ids[1],identify);
    let ghost before=records@;
    let length=original.len().max(offset+patch.len()) as u64;
    let leaf=match super::staging::stage_constructed_leaf(&mut records,catalog_version,name,file,length,identify) {
        Ok(leaf)=>leaf,
        Err(id)=>{
            proof {
                let record=choose|record:ObjectRecord| #[trigger] identify.ensures((&record,),id)
                    && before[id]!=record && record.contents().0 is Directory;
                assert(id==ids@[2]);
                let prior=choose|prior:ObjectRecord| #[trigger] identify.ensures((&prior,),id)
                    && (prior.contents().0 is Chunk || prior.contents().0 is File);
                assert(id==ids@[0] || id==ids@[1]);
            }
            assert(false);vstd::pervasive::unreached()
        },
    };
    proof {
        let record=choose|record:ObjectRecord| #[trigger] identify.ensures((&record,),leaf)
            && records@==before.insert(leaf,record);
        assert(record.contents().0 is Directory);
        assert(leaf==ids@[2]);
        assert forall|id:ObjectId| records@.contains_key(id) implies identify.ensures((&(#[trigger] records@[id]),),id) by {
            if id!=leaf {assert(records@[id]==before[id]);}
        }
        assert forall|id:ObjectId| records@.contains_key(id) implies exists|row:ObjectRecord|
            #[trigger] identify.ensures((&row,),id)
            && (row.contents().0 is Chunk || row.contents().0 is File || row.contents().0 is Directory) by {
            if id==leaf {assert(identify.ensures((&record,),id));}
        }
    }
    proof {
        ids@.to_set_ensures();
        assert forall|id:ObjectId| records@.contains_key(id) implies ids@.to_set().contains(id) by {
            let row=choose|row:ObjectRecord| #[trigger] identify.ensures((&row,),id)
                && (row.contents().0 is Chunk || row.contents().0 is File || row.contents().0 is Directory);
            assert(id==ids@[0] || id==ids@[1] || id==ids@[2]);
        }
    }
    proof {
        let bytes=crate::lease_model::hosted_owner_overwrite::overwrite_bytes(original@,patch@,offset as int);
        let header=super::constructed_rows::overwrite_header(original@,patch@,offset as int);
        super::extend_file_at_depth(before,records@,file,bytes,header,0);
        super::staging::extend_completed_tree(before,records@,before[file].contents().3[0].fields().1,0);
    }
    let route=super::staging::rebuild_catalog_route(&mut records,catalog_version,name,leaf,&[],identify);
    let (catalog,Ghost(hops))=match route {
        Some(result)=>result,
        None=>{assert(false);vstd::pervasive::unreached()},
    };
    assert(catalog==leaf);
    (catalog,file,records)
}

/// Stage the file, catalog leaf, owner state and lineage commit in sequence.
#[verifier::spinoff_prover]
#[verifier::rlimit(40)]
pub(crate) fn stage_owner<F>(version:ObjectFormatVersion,catalog_version:ObjectFormatVersion,graph_version:ObjectFormatVersion,
    original:&[u8],patch:&[u8],offset:usize,name:&crate::ContentName,parent:ObjectId,ids:[ObjectId;5],identify:F)
    -> (out:(ObjectId,ObjectId,BTreeMap<ObjectId,ObjectRecord>))
    where F:Fn(&ObjectRecord)->ObjectId+Copy,
    requires vstd::laws_cmp::obeys_cmp::<crate::ObjectReference>(),
        forall|i:int,j:int| 0<=i<j<5 ==> (#[trigger] ids@[i])!=(#[trigger] ids@[j]),
        offset<original.len(),patch.len()>0,offset as int+patch.len()<=usize::MAX,
        original.len()<=crate::file_wire::V1_MAXIMUM,offset as int+patch.len()<=crate::file_wire::V1_MAXIMUM,
        vstd::utf8::encode_utf8(name.spelling()).len()<=u64::MAX,
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_eq::obeys_concrete_eq::<ObjectRecord>(),
        forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
        forall|r:&ObjectRecord,id:ObjectId| #[trigger] identify.ensures((r,),id) ==> {
            &&& (r.contents().0 is Chunk ==> id==ids@[0])
            &&& (r.contents().0 is File ==> id==ids@[1])
            &&& (r.contents().0 is Directory ==> id==ids@[2])
            &&& (r.contents().0 is PrincipalState && r.contents().3.len()==1 && r.contents().3[0].fields().0==b"content"@ ==> id==ids@[3])
            &&& (r.contents().0 is Commit && r.contents().3.len()==2 ==> id==ids@[4])
        },
    ensures out.0==ids@[4],out.1==ids@[1],vstd::std_specs::btree::btree_map_inv(&out.2),
        forall|root:crate::RootState| root.commit==out.0 ==> super::owner_file(out.2@,root,name,out.1),
        super::file_bytes(out.2@,out.1,crate::lease_model::hosted_owner_overwrite::overwrite_bytes(original@,patch@,offset as int)),
        out.2@.dom().subset_of(ids@.to_set()),
        forall|j:int| 0<=j<5 ==> out.2@.contains_key(#[trigger] ids@[j]),
        forall|id:ObjectId| out.2@.contains_key(id) ==> identify.ensures((&(#[trigger] out.2@[id]),),id),
        crate::chunk_range::valid(out.2@[ids@[0]],version,super::constructed_rows::overwrite_header(original@,patch@,offset as int).logical,1,0),
        crate::file_wire::supported_descriptor(out.2@[ids@[1]],version,super::constructed_rows::overwrite_header(original@,patch@,offset as int)),
        out.2@[ids@[0]].contents().2==crate::lease_model::hosted_owner_overwrite::overwrite_bytes(original@,patch@,offset as int),
        out.2@[ids@[1]].contents().3[0].fields().1==ids@[0],
        out.2@[ids@[2]].contents().0 is Directory,
        crate::catalog_leaf_reference::supported_leaf(out.2@[ids@[2]]),
        out.2@[ids@[2]].contents().3[0].fields().1==ids@[1],
        out.2@[ids@[2]].contents().2.subrange(17,out.2@[ids@[2]].contents().2.len() as int)==vstd::utf8::encode_utf8(name.spelling()),
        crate::header_graph::structural(out.2@[ids@[3]],crate::ObjectKind::PrincipalState,graph_version),
        crate::header_graph::structural(out.2@[ids@[4]],crate::ObjectKind::Commit,graph_version),
        out.2@[ids@[3]].contents().3.len()==1,out.2@[ids@[4]].contents().3.len()==2,
        out.2@[ids@[3]].contents().3[0].fields()==(b"content"@,ids@[2],crate::ReferenceKind::Owns),
        out.2@[ids@[4]].contents().3[0].fields()==(b"parent"@,parent,crate::ReferenceKind::Lineage),
        out.2@[ids@[4]].contents().3[1].fields()==(b"state"@,ids@[3],crate::ReferenceKind::Owns),
{
    let first=[ids[0],ids[1],ids[2]];
    let (leaf,file,records)=stage_leaf(version,catalog_version,original,patch,offset,name,first,identify);
    proof {
        first@.to_set_ensures();
        assert(!records@.contains_key(ids@[3]) && !records@.contains_key(ids@[4]));
    }
    let ghost before=records@;
    let (commit,records)=super::native_metadata::stage(records,graph_version,leaf,parent,[ids[3],ids[4]],identify);
    proof {
        let bytes=crate::lease_model::hosted_owner_overwrite::overwrite_bytes(original@,patch@,offset as int);
        let header=super::constructed_rows::overwrite_header(original@,patch@,offset as int);
        ids@.to_set_ensures();
        assert(records@.dom().subset_of(ids@.to_set()));
        assert forall|id:ObjectId| records@.contains_key(id) implies identify.ensures((&(#[trigger] records@[id]),),id) by {
            if id!=ids@[3] && id!=ids@[4] {assert(before.contains_key(id) && records@[id]==before[id]);}
        }
        assert forall|j:int| 0<=j<5 implies records@.contains_key(#[trigger] ids@[j]) by {
            if j<3 {assert(first@[j]==ids@[j]);}
        }
        assert(before.submap_of(records@));
        assert forall|id:ObjectId| before.contains_key(id) implies records@.contains_key(id) && records@[id]==before[id] by {}
        super::extend_file_at_depth(before,records@,file,bytes,header,0);
        assert(crate::hosted_catalog_charge::catalog_leaf_file(records@[leaf],name,file));
        reveal(super::catalog_path);
        assert(super::catalog_path(records@,name,leaf,leaf,Seq::empty()));
        assert forall|root:crate::RootState| root.commit==commit implies super::owner_file(records@,root,name,file) by {
            super::constructed_owner_file(records@,root,name,leaf,leaf,file,Seq::empty());
        }
    }
    (commit,file,records)
}

}
