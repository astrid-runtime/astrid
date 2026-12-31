//! Compose source overwrite construction with its actual catalog and encoded graph.
use super::*;

verus! {
pub(crate) open spec fn file_identity_pair<F:Fn(&crate::ObjectRecord)->ObjectId>(
    identify:F,chunk:ObjectId,file:ObjectId,
) -> bool {
    chunk!=file && forall|row:crate::ObjectRecord,id:ObjectId| #[trigger] identify.ensures((&row,),id) ==>
        (row.contents().0 is Chunk ==> id==chunk) && (row.contents().0 is File ==> id==file)
}

/// The selected descriptor and leaf obey the runtime's default one-chunk format.
#[verifier::opaque]
pub(crate) open spec fn selected_file_inputs(records:Map<ObjectId,crate::ObjectRecord>,file:ObjectId,
    version:ObjectFormatVersion) -> bool {
    records.contains_key(file) && exists|h:crate::file_wire::Header|
        #[trigger] crate::file_wire::supported_descriptor(records[file],version,h)
        && h.logical>0 && h.chunks==1 && crate::file_wire::kv_profile_fields(h.minimum,h.average,h.maximum,h.seed)
        && records.contains_key(records[file].contents().3[0].fields().1)
        && chunk_range::valid(records[records[file].contents().3[0].fields().1],version,h.logical,1,0)
}

/// Compose the two actual fresh insertions without expanding their graph into
/// the byte-construction function's solver context.
#[verifier::spinoff_prover]
proof fn ranked_file_insert<F>(before:Map<ObjectId,crate::ObjectRecord>,middle:Map<ObjectId,crate::ObjectRecord>,
    after:Map<ObjectId,crate::ObjectRecord>,root:ObjectId,file:ObjectId,record:crate::ObjectRecord,identify:F)
    where F:Fn(&crate::ObjectRecord)->ObjectId+Copy,
    requires middle.contains_key(root),middle[root].contents().0 is Chunk,middle[root].contents().3.len()==0,
        identify.ensures((&middle[root],),root),record.contents().0 is File,identify.ensures((&record,),file),
        after==middle.insert(file,record),record.contents().3.len()==1,
        record.contents().3[0].fields().1==root,record.contents().3[0].fields().2 is Owns,
        forall|id:ObjectId| before.contains_key(id) ==> middle.contains_key(id) && middle[id]==before[id],
        forall|id:ObjectId| middle.contains_key(id) && !before.contains_key(id) ==>
            identify.ensures((&(#[trigger] middle[id]),),id) && middle[id].contents().0 is Chunk,
        exists|chunk:ObjectId,file_id:ObjectId| #[trigger] file_identity_pair(identify,chunk,file_id)
            && !before.contains_key(chunk) && !before.contains_key(file_id),
    ensures forall|initial_rank:Map<ObjectId,nat>,bound:nat| #[trigger] rank::ranked_records(before,initial_rank,bound) ==>
        exists|next:Map<ObjectId,nat>| #[trigger] rank::ranked_records(after,next,bound+2),
{
    let (chunk,file_id)=choose|chunk:ObjectId,file_id:ObjectId| #[trigger] file_identity_pair(identify,chunk,file_id)
        && !before.contains_key(chunk) && !before.contains_key(file_id);
    assert(root==chunk && file==file_id);
    assert(middle =~= before.insert(root,middle[root]));
    reveal_with_fuel(crate::closure_walk::children,2);
    assert(crate::closure_walk::children(middle[root].contents().3)==Set::empty());
    assert(crate::closure_walk::children(record.contents().3)==Set::empty().insert(root));
    assert forall|initial_rank:Map<ObjectId,nat>,bound:nat| #[trigger] rank::ranked_records(before,initial_rank,bound)
        implies exists|next:Map<ObjectId,nat>| #[trigger] rank::ranked_records(after,next,bound+2) by {
        let middle_rank=rank::insert(before,middle,root,middle[root],initial_rank,bound);
        let next=rank::insert(middle,after,file,record,middle_rank,bound+1);
        assert(exists|r:Map<ObjectId,nat>| #[trigger] rank::ranked_records(after,r,bound+2)) by {
            assert(rank::ranked_records(after,next,bound+2));
        }
    }
}

/// Construct the selected overwrite file from its emitted bytes, staged chunks,
/// packed tree and computed descriptor. Profile and chunk boundaries remain
/// explicit; the returned file's bytes are proved, not a cold-reader premise.
#[verifier::spinoff_prover]
pub(crate) fn stage_overwrite_file<F>(
    records:&mut std::collections::BTreeMap<ObjectId,crate::ObjectRecord>,
    version:ObjectFormatVersion,original:&[u8],patch:&[u8],offset:usize,ends:&[usize],
    profile:(u32,u32,u32,u64),identify:F,
) -> (out:Option<ObjectId>)
    where F:Fn(&crate::ObjectRecord)->ObjectId+Copy,
    requires vstd::std_specs::btree::btree_map_inv(old(records)),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_eq::obeys_concrete_eq::<crate::ObjectRecord>(),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
        offset<original.len(),patch.len()>0,offset as int+patch.len()<=usize::MAX,
        original.len()<=u64::MAX,offset as int+patch.len()<=u64::MAX,
        0<ends.len()<=u64::MAX,
        ends@[ends.len() as int-1]==(if original.len()>offset as int+patch.len() {original.len() as int} else {offset as int+patch.len()}),
        forall|i:int| 0<=i<ends.len() ==> 0<(#[trigger] ends@[i])
            <=(if original.len()>offset as int+patch.len() {original.len() as int} else {offset as int+patch.len()})
            && (i>0 ==> ends@[i-1]<ends@[i]),
    ensures vstd::std_specs::btree::btree_map_inv(final(records)),
        ends.len()==1 && crate::journal_preload::closed_on(old(records)@,old(records)@.dom()) && out.is_some()
            ==> crate::journal_preload::closed_on(final(records)@,final(records)@.dom()),
        ends.len()==1 && out.is_some()
            && (exists|chunk:ObjectId,file:ObjectId| #[trigger] file_identity_pair(identify,chunk,file)
                && !old(records)@.contains_key(chunk) && !old(records)@.contains_key(file)) ==>
            forall|initial_rank:Map<ObjectId,nat>,bound:nat| #[trigger] rank::ranked_records(old(records)@,initial_rank,bound) ==>
                exists|next:Map<ObjectId,nat>| #[trigger] rank::ranked_records(final(records)@,next,bound+2),
        ends.len()==1 && old(records)@.is_empty()
            && (exists|chunk:ObjectId,file:ObjectId| #[trigger] file_identity_pair(identify,chunk,file))
            ==> out.is_some(),
        ends.len()==1 && (exists|chunk:ObjectId,file:ObjectId| #[trigger] file_identity_pair(identify,chunk,file)
            && !old(records)@.contains_key(chunk) && !old(records)@.contains_key(file)) ==> out.is_some(),
        ends.len()==1 && out.is_some() ==> final(records)@.len()<=old(records)@.len()+2,
        ends.len()==1 && out.is_some() ==> forall|id:ObjectId| final(records)@.contains_key(id) && !old(records)@.contains_key(id)
            ==> identify.ensures((&(#[trigger] final(records)@[id]),),id)
                && (final(records)@[id].contents().0 is Chunk || final(records)@[id].contents().0 is File),
        ends.len()==1 && out.is_some() ==> forall|id:ObjectId| final(records)@.contains_key(id) && !old(records)@.contains_key(id) ==> {
            let row=#[trigger] final(records)@[id];
            &&& row.contents().2.len()<=40+original.len()+patch.len()
            &&& row.contents().3.len()<=1 && crate::ObjectRecord::labels_ordered(row.contents().3)
            &&& forall|j:int| 0<=j<row.contents().3.len() ==> (#[trigger] row.contents().3[j]).fields().0.len()<=7
        },
        ends.len()==1 && old(records)@.is_empty() && out.is_some() ==> final(records)@.len()<=2,
        ends.len()==1 && old(records)@.is_empty() ==> forall|id:ObjectId| final(records)@.contains_key(id) ==>
            identify.ensures((&(#[trigger] final(records)@[id]),),id),
        ends.len()==1 && old(records)@.is_empty() && out.is_some() ==>
            forall|id:ObjectId| final(records)@.contains_key(id) ==> {
                let row=#[trigger] final(records)@[id];
                &&& row.contents().2.len()<=40+original.len()+patch.len()
                &&& row.contents().3.len()<=1 && crate::ObjectRecord::labels_ordered(row.contents().3)
                &&& forall|j:int| 0<=j<row.contents().3.len() ==> (#[trigger] row.contents().3[j]).fields().0.len()<=7
            },
        out matches Some(file) ==> (ends.len()==1
            && crate::file_wire::kv_profile_fields(profile.0,profile.1,profile.2,profile.3)
            && original.len()<=profile.2 && offset as int+patch.len()<=profile.2 ==>
                selected_file_inputs(final(records)@,file,version)),
        out matches Some(file) ==> crate::file_wire::file_record(final(records)@[file],version),
        out matches Some(file) ==> final(records)@[file].contents().3[0].fields().0==crate::file_wire::CONTENT@,
        out matches Some(file) ==> (ends.len()==1 && old(records)@.is_empty() ==> {
            let root=final(records)@[file].contents().3[0].fields().1;
            &&& final(records)@.contains_key(root)
            &&& final(records)@[root].contents().0 is Chunk
            &&& final(records)@[root].contents().1==version.number() && final(records)@[root].contents().3.len()==0
            &&& final(records)@[root].contents().4==0 && final(records)@[root].contents().5 is Data
        }),
        ends.len()==1 && old(records)@.is_empty() ==> forall|id:ObjectId| final(records)@.contains_key(id) ==>
            exists|record:crate::ObjectRecord| #[trigger] identify.ensures((&record,),id)
                && (record.contents().0 is Chunk || record.contents().0 is File),
        ends.len()==1 && old(records)@.is_empty() && out.is_none() ==> {
            &&& forall|id:ObjectId| final(records)@.contains_key(id) ==> exists|record:crate::ObjectRecord|
                #[trigger] identify.ensures((&record,),id) && record.contents().0 is Chunk
            &&& exists|id:ObjectId,record:crate::ObjectRecord| #[trigger] identify.ensures((&record,),id)
                && final(records)@.contains_key(id) && final(records)@[id]!=record
                && record.contents().0==crate::ObjectKind::File
                && record.contents().1==version.number()
        },
        out matches Some(file) ==> identify.ensures((&final(records)@[file],),file)
            && final(records)@[file].contents().0 is File,
        out matches Some(file) ==> file_bytes(final(records)@,file,
            crate::lease_model::hosted_owner_overwrite::overwrite_bytes(original@,patch@,offset as int)),
        out matches Some(file) ==> exists|id:ObjectId,depth:nat|
            complete(final(records)@,id,depth)
            && final(records)@[file].contents().3.len()==1
            && final(records)@[file].contents().3[0].fields().1==id
            && final(records)@[file].contents().3[0].fields().2 is Owns
            && depth==packing_depth(ends.len() as nat)
            && content_bytes(final(records)@,id,depth)
                ==crate::lease_model::hosted_owner_overwrite::overwrite_bytes(original@,patch@,offset as int),
        out matches Some(file) ==> exists|header:crate::file_wire::Header|
            header.wire()==final(records)@[file].contents().2
            && header.logical==(if original.len()>offset as int+patch.len() {original.len() as int} else {offset as int+patch.len()})
            && header.chunks==ends.len() && header.minimum==profile.0 && header.average==profile.1
            && header.maximum==profile.2 && header.seed==profile.3,
        forall|id:ObjectId| #[trigger] old(records)@.contains_key(id) ==>
            final(records)@.contains_key(id) && final(records)@[id]==old(records)@[id],
{
    hide(vstd::std_specs::btree::btree_map_inv);
    hide(vstd::laws_cmp::obeys_cmp_concrete_eq);
    proof {
        if exists|chunk:ObjectId,file:ObjectId| #[trigger] file_identity_pair(identify,chunk,file)
            && !old(records)@.contains_key(chunk) && !old(records)@.contains_key(file) {
            let (chunk,file)=choose|chunk:ObjectId,file:ObjectId| #[trigger] file_identity_pair(identify,chunk,file)
                && !old(records)@.contains_key(chunk) && !old(records)@.contains_key(file);
            assert forall|row:crate::ObjectRecord,id:ObjectId| #[trigger] identify.ensures((&row,),id)
                && row.contents().0 is Chunk implies !old(records)@.contains_key(id) by {}
        }
    }
    let (ids,chunks)=match stage_overwrite_chunks(records,version,original,patch,offset,ends,identify) {
        Some(value)=>value,None=>{assert(!(ends.len()==1 && old(records)@.is_empty()));return None;},
    };
    let ghost chunk_ids=ids@;
    let ghost chunk_records=records@;
    let ghost parts=chunks@.map(|i:int,v:Vec<u8>| v@);
    let rows=source_chunk_rows(chunks.as_slice());
    let (root,depth)=match pack_to_root(records,version,ids,rows,Ghost(parts),identify) {
        Some(value)=>value,None=>{assert(ends.len()!=1);return None;},
    };
    let ghost packed=records@;
    let length=original.len().max(offset+patch.len()) as u64;
    let header=crate::file_wire::Header {minimum:profile.0,average:profile.1,maximum:profile.2,
        seed:profile.3,logical:length,chunks:chunks.len() as u64};
    proof {depth_capacity(chunks.len() as u64);}
    let ghost before_file=records@;
    let file=match stage_constructed_file(records,version,header,Some(root),
        Ghost(concatenated(parts,parts.len() as int)),Ghost(depth as nat),identify) {
        Ok(file)=>file,Err(id)=>{
            proof {
                if ends.len()==1 && (exists|chunk:ObjectId,file:ObjectId| #[trigger] file_identity_pair(identify,chunk,file)
                    && !old(records)@.contains_key(chunk) && !old(records)@.contains_key(file)) {
                    let (chunk,file)=choose|chunk:ObjectId,file:ObjectId| #[trigger] file_identity_pair(identify,chunk,file)
                        && !old(records)@.contains_key(chunk) && !old(records)@.contains_key(file);
                    let row=choose|row:crate::ObjectRecord| #[trigger] identify.ensures((&row,),id)
                        && before_file[id]!=row && row.contents().0 is File;
                    assert(id==file);
                    assert(!old(records)@.contains_key(id));
                    assert(identify.ensures((&before_file[id],),id));
                    assert(before_file[id].contents().0 is Chunk);
                    assert(id==chunk);
                    assert(false);
                }
                if ends.len()==1 && old(records)@.is_empty()
                    && (exists|chunk:ObjectId,file:ObjectId| #[trigger] file_identity_pair(identify,chunk,file)) {
                    let (chunk,file)=choose|chunk:ObjectId,file:ObjectId| #[trigger] file_identity_pair(identify,chunk,file);
                    let row=choose|row:crate::ObjectRecord| #[trigger] identify.ensures((&row,),id)
                        && before_file[id]!=row && row.contents().0 is File;
                    let earlier=choose|earlier:crate::ObjectRecord| #[trigger] identify.ensures((&earlier,),id)
                        && earlier.contents().0 is Chunk;
                    assert(id==file && id==chunk);
                    assert(false);
                }
            }
            return None;
        },
    };
    proof {
        let record=final(records)@[file];
        assert(identify.ensures((&record,),file));
        assert(final(records)@==before_file.insert(file,record));
        assert(record.contents().0 is File);
        if ends.len()==1 && (exists|chunk:ObjectId,file_id:ObjectId| #[trigger] file_identity_pair(identify,chunk,file_id)
            && !old(records)@.contains_key(chunk) && !old(records)@.contains_key(file_id)) {
            assert(root==chunk_ids[0] && packed==chunk_records);
            ranked_file_insert(old(records)@,chunk_records,final(records)@,root,file,record,identify);
        }
        if ends.len()==1 && crate::journal_preload::closed_on(old(records)@,old(records)@.dom()) {
            assert(packed==chunk_records);
            reveal_with_fuel(crate::closure_walk::children,2);
            assert(crate::closure_walk::children(record.contents().3)==Set::empty().insert(root));
            complete_member(before_file,root,depth as nat);
            insert_closed(before_file,final(records)@,file,record);
        }

        if ends.len()==1 && crate::file_wire::kv_profile_fields(profile.0,profile.1,profile.2,profile.3)
            && original.len()<=profile.2 && offset as int+patch.len()<=profile.2 {
            assert(root==chunk_ids[0] && depth==0);
            assert(chunk_records.contains_key(root));
            assert(packed==chunk_records);
            assert(final(records)@[root]==packed[root]);
            assert(chunk_range::valid(final(records)@[root],version,length,1,0));
            assert(crate::file_wire::supported_descriptor(record,version,header));
            reveal(selected_file_inputs);
            assert(selected_file_inputs(final(records)@,file,version));
        }

        if ends.len()==1 {
            vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
            assert forall|id:ObjectId| final(records)@.contains_key(id) && !old(records)@.contains_key(id) implies {
                let row=#[trigger] final(records)@[id];
                &&& row.contents().2.len()<=40+original.len()+patch.len()
                &&& row.contents().3.len()<=1 && crate::ObjectRecord::labels_ordered(row.contents().3)
                &&& forall|j:int| 0<=j<row.contents().3.len() ==> (#[trigger] row.contents().3[j]).fields().0.len()<=7
            } by {
                if id==file {reveal_byteslit(b"content");assert(header.wire().len()==40);}
                else {assert(final(records)@[id]==before_file[id]);}
            }
            assert forall|id:ObjectId| final(records)@.contains_key(id) && !old(records)@.contains_key(id)
                implies identify.ensures((&(#[trigger] final(records)@[id]),),id)
                    && (final(records)@[id].contents().0 is Chunk || final(records)@[id].contents().0 is File) by {
                if id==file {assert(final(records)@[id]==record);}
                else {assert(final(records)@[id]==before_file[id]);}
            }
        }
        if ends.len()==1 && old(records)@.is_empty() {
            assert(packed[root].contents().0 is Chunk);
            assert(final(records)@[root]==packed[root]);
            assert forall|id:ObjectId| final(records)@.contains_key(id) implies {
                let row=#[trigger] final(records)@[id];
                &&& row.contents().2.len()<=40+original.len()+patch.len()
                &&& row.contents().3.len()<=1 && crate::ObjectRecord::labels_ordered(row.contents().3)
                &&& forall|j:int| 0<=j<row.contents().3.len() ==> (#[trigger] row.contents().3[j]).fields().0.len()<=7
            } by {
                if id==file {
                    vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
                    assert(header.wire().len()==40);
                    reveal_byteslit(b"content");
                } else {
                    assert(final(records)@[id]==before_file[id]);
                    assert(before_file[id].contents().3.len()==0);
                    assert(before_file.len()<=1);
                    assert(before_file.contains_key(root));
                    assert(id==root) by {
                        if id!=root {
                            let pair=Set::empty().insert(id).insert(root);
                            assert(pair.subset_of(before_file.dom()));
                            vstd::set_lib::lemma_len_subset(pair,before_file.dom());
                        }
                    }
                    reveal_with_fuel(packing_depth,1);
                    assert(depth==0);
                    assert(complete(before_file,id,0));
                    reveal_with_fuel(content_bytes,1);
                    reveal(crate::lease_model::hosted_owner_overwrite::overwrite_bytes);
                }
            }

            super::native_overwrite::file_provenance(before_file,final(records)@,file,identify);
            assert forall|id:ObjectId| final(records)@.contains_key(id) implies
                identify.ensures((&(#[trigger] final(records)@[id]),),id) by {
                if id!=file {assert(final(records)@[id]==before_file[id]);}
            }
        }
    }
    Some(file)
}

#[verifier::opaque]
pub(crate) open spec fn owner_identity_set<F:Fn(&crate::ObjectRecord)->ObjectId>(
    identify:F,ids:[ObjectId;5],
) -> bool {
    &&& forall|i:int,j:int| 0<=i<j<5 ==> (#[trigger] ids@[i])!=(#[trigger] ids@[j])
    &&& forall|row:crate::ObjectRecord,id:ObjectId| #[trigger] identify.ensures((&row,),id) ==> {
        &&& (row.contents().0 is Chunk ==> id==ids@[0])
        &&& (row.contents().0 is File ==> id==ids@[1])
        &&& (row.contents().0 is Directory ==> id==ids@[2])
        &&& (row.contents().0 is PrincipalState ==> id==ids@[3])
        &&& (row.contents().0 is Commit ==> id==ids@[4])
    }
}

#[verifier::opaque]
pub(crate) open spec fn fresh_owner_identities<F:Fn(&crate::ObjectRecord)->ObjectId>(
    records:Map<ObjectId,crate::ObjectRecord>,version:ObjectFormatVersion,identify:F,ids:[ObjectId;5],
) -> bool {
    &&& forall|i:int,j:int| 0<=i<j<5 ==> (#[trigger] ids@[i])!=(#[trigger] ids@[j])
    &&& forall|i:int| 0<=i<5 ==> !records.contains_key(#[trigger] ids@[i])
    &&& file_identity_pair(identify,ids@[0],ids@[1])
    &&& forall|row:crate::ObjectRecord,id:ObjectId| #[trigger] identify.ensures((&row,),id) ==> {
        &&& (row.contents().0 is Directory ==> id==ids@[2])
        &&& (super::staging::owner::selected_metadata(row,version) ==>
            (row.contents().0 is PrincipalState ==> id==ids@[3]) && (row.contents().0 is Commit ==> id==ids@[4]))
    }
}

/// Immutable catalog/metadata staging preserves the selected descriptor and leaf.
pub(crate) proof fn preserve_selected_file(before:Map<ObjectId,crate::ObjectRecord>,after:Map<ObjectId,crate::ObjectRecord>,
    file:ObjectId,version:ObjectFormatVersion)
    requires selected_file_inputs(before,file,version),
        forall|id:ObjectId| #[trigger] before.contains_key(id) ==> after.contains_key(id) && after[id]==before[id],
    ensures selected_file_inputs(after,file,version),
{
    reveal(selected_file_inputs);
    let h=choose|h:crate::file_wire::Header| #[trigger] crate::file_wire::supported_descriptor(before[file],version,h)
        && h.logical>0 && h.chunks==1 && crate::file_wire::kv_profile_fields(h.minimum,h.average,h.maximum,h.seed)
        && before.contains_key(before[file].contents().3[0].fields().1)
        && chunk_range::valid(before[before[file].contents().3[0].fields().1],version,h.logical,1,0);
    assert(after[file]==before[file]);
    let chunk=before[file].contents().3[0].fields().1;
    assert(after[chunk]==before[chunk]);
}

/// Compose overwrite file construction with its catalog and owner metadata.
/// The returned commit selects the file built from the exact overwrite bytes.
#[verifier::spinoff_prover]
#[verifier::rlimit(60)]
pub(crate) fn stage_overwrite_owner<F>(
    records:&mut std::collections::BTreeMap<ObjectId,crate::ObjectRecord>,
    version:ObjectFormatVersion,catalog_version:ObjectFormatVersion,graph_version:ObjectFormatVersion,
    original:&[u8],patch:&[u8],offset:usize,ends:&[usize],
    profile:(u32,u32,u32,u64),name:&crate::ContentName,path:&[(u64,ObjectId,[u64;6])],
    components:Vec<crate::ObjectReference>,prior:Vec<crate::ObjectReference>,
    predecessor:Option<crate::RootState>,identify:F,
) -> (out:Option<(ObjectId,ObjectId)>)
    where F:Fn(&crate::ObjectRecord)->ObjectId+Copy,
    requires vstd::std_specs::btree::btree_map_inv(old(records)),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_eq::obeys_concrete_eq::<crate::ObjectRecord>(),
        vstd::laws_cmp::obeys_cmp::<crate::ObjectReference>(),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
        offset<original.len(),patch.len()>0,offset as int+patch.len()<=usize::MAX,
        original.len()<=u64::MAX,offset as int+patch.len()<=u64::MAX,
        0<ends.len()<=u64::MAX,
        ends@[ends.len() as int-1]==(if original.len()>offset as int+patch.len() {original.len() as int} else {offset as int+patch.len()}),
        forall|i:int| 0<=i<ends.len() ==> 0<(#[trigger] ends@[i])
            <=(if original.len()>offset as int+patch.len() {original.len() as int} else {offset as int+patch.len()})
            && (i>0 ==> ends@[i-1]<ends@[i]),
        vstd::utf8::encode_utf8(name.spelling()).len()<=u64::MAX,
        forall|i:int,j:int| 0<=i<j<path.len() ==> (#[trigger] path@[i]).0<(#[trigger] path@[j]).0,
    ensures vstd::std_specs::btree::btree_map_inv(final(records)),
        ends.len()==1 && path.len()==0 && components.len()==0 && prior.len()==0 && out.is_some()
            && crate::journal_preload::closed_on(old(records)@,old(records)@.dom())
            ==> crate::journal_preload::closed_on(final(records)@,final(records)@.dom()),
        ends.len()==1 && path.len()==0 && components.len()==0 && prior.len()==0 && predecessor.is_some() && out.is_some()
            && (exists|ids:[ObjectId;5]| #[trigger] fresh_owner_identities(old(records)@,graph_version,identify,ids)) ==>
            forall|initial_rank:Map<ObjectId,nat>,bound:nat| #[trigger] rank::ranked_records(old(records)@,initial_rank,bound) ==>
                exists|next:Map<ObjectId,nat>| #[trigger] rank::ranked_records(final(records)@,next,bound+5),
        ends.len()==1 && path.len()==0 && components.len()==0 && prior.len()==0 && predecessor.is_some()
            && (exists|ids:[ObjectId;5]| #[trigger] fresh_owner_identities(old(records)@,graph_version,identify,ids)) ==> out.is_some(),
        ends.len()==1 && path.len()==0 && out.is_some() ==> final(records)@.len()<=old(records)@.len()+5,
        ends.len()==1 && path.len()==0 && components.len()==0 && prior.len()==0 && out.is_some() ==>
            forall|id:ObjectId| final(records)@.contains_key(id) && !old(records)@.contains_key(id) ==> {
                let row=#[trigger] final(records)@[id];
                &&& identify.ensures((&row,),id)
                &&& row.contents().2.len()<=57+original.len()+patch.len()+vstd::utf8::encode_utf8(name.spelling()).len()
                &&& row.contents().3.len()<=2 && crate::ObjectRecord::labels_ordered(row.contents().3)
                &&& forall|j:int| 0<=j<row.contents().3.len() ==> (#[trigger] row.contents().3[j]).fields().0.len()<=7
            },
        old(records)@.is_empty() && ends.len()==1 && path.len()==0 && components.len()==0 && prior.len()==0
            && (exists|ids:[ObjectId;5]| #[trigger] owner_identity_set(identify,ids)) ==> out.is_some(),
        old(records)@.is_empty() && ends.len()==1 && path.len()==0 && out.is_some()
            ==> final(records)@.len()<=5 && forall|id:ObjectId| final(records)@.contains_key(id) ==>
                identify.ensures((&(#[trigger] final(records)@[id]),),id),
        old(records)@.is_empty() && ends.len()==1 && path.len()==0 && components.len()==0 && prior.len()==0 && out.is_some() ==>
            forall|id:ObjectId| final(records)@.contains_key(id) ==> {
                let row=#[trigger] final(records)@[id];
                &&& row.contents().2.len()<=40+original.len()+patch.len()+17+vstd::utf8::encode_utf8(name.spelling()).len()
                &&& row.contents().3.len()<=2 && crate::ObjectRecord::labels_ordered(row.contents().3)
                &&& forall|j:int| 0<=j<row.contents().3.len() ==> (#[trigger] row.contents().3[j]).fields().0.len()<=7
            },
        out matches Some((commit,file)) ==> (ends.len()==1
            && crate::file_wire::kv_profile_fields(profile.0,profile.1,profile.2,profile.3)
            && original.len()<=profile.2 && offset as int+patch.len()<=profile.2 ==>
                selected_file_inputs(final(records)@,file,version)),
        out matches Some((commit,file)) ==> (path.len()==0 && components.len()==0 ==>
            super::staging::single_leaf_owner(final(records)@,commit,name,file)),
        out matches Some((commit,file)) ==> super::staging::owner_layout(final(records)@,commit,graph_version,components.len()==0),
        out matches Some((commit,file)) ==> file_bytes(final(records)@,file,
            crate::lease_model::hosted_owner_overwrite::overwrite_bytes(original@,patch@,offset as int)),
        out matches Some((commit,file)) ==> forall|root:crate::RootState| root.commit==commit ==>
            owner_file(final(records)@,root,name,file),
        out matches Some((commit,file)) ==> {
            let depth=packing_depth(ends.len() as nat);
            exists|header:crate::file_wire::Header| header.wire()==final(records)@[file].contents().2
            && header.logical==(if original.len()>offset as int+patch.len() {original.len() as int} else {offset as int+patch.len()})
            && header.chunks==ends.len() && depth==packing_depth(ends.len() as nat)
            && header.chunks<=child_range::tier_capacity(depth)
            && (depth==0 || child_range::tier_capacity((depth-1) as nat)<header.chunks)
            && final(records)@[file].contents().3.len()==1
            && final(records)@[file].contents().3[0].fields().2 is Owns
            && complete(final(records)@,final(records)@[file].contents().3[0].fields().1,depth)
            && content_bytes(final(records)@,final(records)@[file].contents().3[0].fields().1,depth)
                ==crate::lease_model::hosted_owner_overwrite::overwrite_bytes(original@,patch@,offset as int)
        },
        forall|id:ObjectId| #[trigger] old(records)@.contains_key(id) ==>
            final(records)@.contains_key(id) && final(records)@[id]==old(records)@[id],
{
    proof {
        reveal(owner_identity_set);
        if exists|ids:[ObjectId;5]| #[trigger] owner_identity_set(identify,ids) {
            let ids=choose|ids:[ObjectId;5]| #[trigger] owner_identity_set(identify,ids);
            assert(file_identity_pair(identify,ids@[0],ids@[1]));
        }
    }
    proof {
        reveal(fresh_owner_identities);
        if exists|ids:[ObjectId;5]| #[trigger] fresh_owner_identities(old(records)@,graph_version,identify,ids) {
            let ids=choose|ids:[ObjectId;5]| #[trigger] fresh_owner_identities(old(records)@,graph_version,identify,ids);
            assert(exists|chunk:ObjectId,file:ObjectId| #[trigger] file_identity_pair(identify,chunk,file)
                && !old(records)@.contains_key(chunk) && !old(records)@.contains_key(file)) by {
                assert(file_identity_pair(identify,ids@[0],ids@[1]));
            }
        }
    }
    let file=stage_overwrite_file(records,version,original,patch,offset,ends,profile,identify)?;
    let ghost staged=records@;
    proof {
        if old(records)@.is_empty() && ends.len()==1
            && (exists|ids:[ObjectId;5]| #[trigger] owner_identity_set(identify,ids)) {
            let ids=choose|ids:[ObjectId;5]| #[trigger] owner_identity_set(identify,ids);
            assert forall|id:ObjectId| staged.contains_key(id) implies id==ids@[0] || id==ids@[1] by {
                let row=choose|row:crate::ObjectRecord| #[trigger] identify.ensures((&row,),id)
                    && (row.contents().0 is Chunk || row.contents().0 is File);
            }
            reveal(super::staging::fresh_catalog_owner);
            assert(super::staging::fresh_catalog_owner(staged,graph_version,identify)) by {
                assert(!staged.contains_key(ids@[2]) && !staged.contains_key(ids@[3]) && !staged.contains_key(ids@[4]));
            }
        }
    }
    proof {
        if ends.len()==1 && (exists|ids:[ObjectId;5]| #[trigger] fresh_owner_identities(old(records)@,graph_version,identify,ids)) {
            let ids=choose|ids:[ObjectId;5]| #[trigger] fresh_owner_identities(old(records)@,graph_version,identify,ids);
            assert forall|id:ObjectId| staged.contains_key(id) && !old(records)@.contains_key(id)
                implies id==ids@[0] || id==ids@[1] by {
                assert(identify.ensures((&staged[id],),id));
            }
            reveal(super::staging::fresh_selected_catalog);
            assert(super::staging::fresh_selected_catalog(staged,graph_version,identify)) by {
                assert(!staged.contains_key(ids@[2]) && !staged.contains_key(ids@[3]) && !staged.contains_key(ids@[4]));
            }
        }
    }
    let length=original.len().max(offset+patch.len()) as u64;
    let commit=stage_file_catalog_root(records,catalog_version,graph_version,name,file,length,path,components,prior,predecessor,identify)?;
    proof {
        if ends.len()==1 && path.len()==0 && components.len()==0 && prior.len()==0 && predecessor.is_some()
            && (exists|ids:[ObjectId;5]| #[trigger] fresh_owner_identities(old(records)@,graph_version,identify,ids)) {
            assert(staged.contains_key(file));
            assert(super::staging::fresh_selected_catalog(staged,graph_version,identify));
            assert forall|initial_rank:Map<ObjectId,nat>,bound:nat| #[trigger] rank::ranked_records(old(records)@,initial_rank,bound)
                implies exists|next:Map<ObjectId,nat>| #[trigger] rank::ranked_records(final(records)@,next,bound+5) by {
                let middle_rank=choose|r:Map<ObjectId,nat>| #[trigger] rank::ranked_records(staged,r,bound+2);
                let middle_bound:nat=bound+2;
                assert(rank::ranked_records(staged,middle_rank,middle_bound));
                assert(exists|r:Map<ObjectId,nat>| #[trigger] rank::ranked_records(final(records)@,r,middle_bound+3));
                let next=choose|r:Map<ObjectId,nat>| #[trigger] rank::ranked_records(final(records)@,r,middle_bound+3);
                assert(rank::ranked_records(final(records)@,next,bound+5));
            }
        }

        if old(records)@.is_empty() && ends.len()==1 && path.len()==0 {
            assert(staged.len()<=2);
            assert forall|id:ObjectId| final(records)@.contains_key(id) implies
                identify.ensures((&(#[trigger] final(records)@[id]),),id) by {
                if staged.contains_key(id) {assert(staged[id]==final(records)@[id]);}
            }
        }
        if old(records)@.is_empty() && ends.len()==1 && path.len()==0 && components.len()==0 && prior.len()==0 {
            assert forall|id:ObjectId| final(records)@.contains_key(id) implies {
                let row=#[trigger] final(records)@[id];
                &&& row.contents().2.len()<=40+original.len()+patch.len()+17+vstd::utf8::encode_utf8(name.spelling()).len()
                &&& row.contents().3.len()<=2 && crate::ObjectRecord::labels_ordered(row.contents().3)
                &&& forall|j:int| 0<=j<row.contents().3.len() ==> (#[trigger] row.contents().3[j]).fields().0.len()<=7
            } by {
                if staged.contains_key(id) {assert(staged[id]==final(records)@[id]);}
            }
        }
        if ends.len()==1 && path.len()==0 && components.len()==0 && prior.len()==0 {
            assert forall|id:ObjectId| final(records)@.contains_key(id) && !old(records)@.contains_key(id) implies {
                let row=#[trigger] final(records)@[id];
                &&& identify.ensures((&row,),id)
                &&& row.contents().2.len()<=57+original.len()+patch.len()+vstd::utf8::encode_utf8(name.spelling()).len()
                &&& row.contents().3.len()<=2 && crate::ObjectRecord::labels_ordered(row.contents().3)
                &&& forall|j:int| 0<=j<row.contents().3.len() ==> (#[trigger] row.contents().3[j]).fields().0.len()<=7
            } by {
                if staged.contains_key(id) {assert(staged[id]==final(records)@[id]);}
            }
        }
        if selected_file_inputs(staged,file,version) {
            preserve_selected_file(staged,final(records)@,file,version);
        }
        let bytes=crate::lease_model::hosted_owner_overwrite::overwrite_bytes(original@,patch@,offset as int);
        let header=choose|h:crate::file_wire::Header| h.wire()==staged[file].contents().2
            && h.logical==(if original.len()>offset as int+patch.len() {original.len() as int} else {offset as int+patch.len()}) && h.chunks==ends.len();
        let depth=packing_depth(ends.len() as nat);
        let id=staged[file].contents().3[0].fields().1;
        assert(complete(staged,id,depth));
        assert(content_bytes(staged,id,depth)==bytes);
        depth_capacity(ends.len() as u64);
        assert(header.chunks==ends.len());
        assert(depth==0 || child_range::tier_capacity((depth-1) as nat)<header.chunks);
        extend_file_at_depth(staged,final(records)@,file,bytes,header,depth);
        extend_completed_tree(staged,final(records)@,id,depth);
        assert(exists|h:crate::file_wire::Header|
            h.wire()==final(records)@[file].contents().2
            && h.logical==(if original.len()>offset as int+patch.len() {original.len() as int} else {offset as int+patch.len()})
            && h.chunks==ends.len() && depth==packing_depth(ends.len() as nat)
            && h.chunks<=child_range::tier_capacity(depth)
            && (depth==0 || child_range::tier_capacity((depth-1) as nat)<h.chunks)
            && final(records)@[file].contents().3.len()==1
            && final(records)@[file].contents().3[0].fields().2 is Owns
            && complete(final(records)@,final(records)@[file].contents().3[0].fields().1,depth)
            && content_bytes(final(records)@,final(records)@[file].contents().3[0].fields().1,depth)
                ==crate::lease_model::hosted_owner_overwrite::overwrite_bytes(original@,patch@,offset as int)) by {
            assert(header.wire()==final(records)@[file].contents().2);
        }

        assert forall|id:ObjectId| old(records)@.contains_key(id) implies
            final(records)@.contains_key(id) && final(records)@[id]==old(records)@[id] by {}
    }
    Some((commit,file))
}


/// Construct the owner graph and encode that actual map into the arena/index
/// staging buffers before any root journal publication is attempted.
pub(crate) fn stage_and_encode_overwrite<F,H>(
    records:&mut std::collections::BTreeMap<ObjectId,crate::ObjectRecord>,
    encoded:&mut Vec<u8>,index:&mut std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    delta:&mut Vec<(ObjectId,crate::ArenaLocation)>,version:ObjectFormatVersion,
    catalog_version:ObjectFormatVersion,graph_version:ObjectFormatVersion,
    original:&[u8],patch:&[u8],offset:usize,ends:&[usize],profile:(u32,u32,u32,u64),
    name:&crate::ContentName,path:&[(u64,ObjectId,[u64;6])],
    components:Vec<crate::ObjectReference>,prior:Vec<crate::ObjectReference>,
    predecessor:Option<crate::RootState>,identify:F,scheme:crate::root_wire::Scheme,
    magic:[u8;8],frame_version:u16,hash:H,
) -> (out:Option<(ObjectId,ObjectId)>)
    where F:Fn(&crate::ObjectRecord)->ObjectId+Copy,
        H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
    requires vstd::std_specs::btree::btree_map_inv(old(records)),
        vstd::std_specs::btree::btree_map_inv(old(index)),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_eq::obeys_concrete_eq::<crate::ObjectRecord>(),
        vstd::laws_cmp::obeys_cmp::<crate::ObjectReference>(),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
        forall|n:u64,p:&[u8]| #[trigger] hash.requires((magic,n,p)),
        scheme.algorithm@ != seq![0u8,0u8],scheme.construction@ != seq![0u8,0u8],
        offset<original.len(),patch.len()>0,offset as int+patch.len()<=usize::MAX,
        original.len()<=u64::MAX,offset as int+patch.len()<=u64::MAX,
        0<ends.len()<=u64::MAX,
        ends@[ends.len() as int-1]==(if original.len()>offset as int+patch.len() {original.len() as int} else {offset as int+patch.len()}),
        forall|i:int| 0<=i<ends.len() ==> 0<(#[trigger] ends@[i])
            <=(if original.len()>offset as int+patch.len() {original.len() as int} else {offset as int+patch.len()})
            && (i>0 ==> ends@[i-1]<ends@[i]),
        vstd::utf8::encode_utf8(name.spelling()).len()<=u64::MAX,
        forall|i:int,j:int| 0<=i<j<path.len() ==> (#[trigger] path@[i]).0<(#[trigger] path@[j]).0,
    ensures vstd::std_specs::btree::btree_map_inv(final(records)),
        forall|id:ObjectId| #[trigger] old(records)@.contains_key(id) ==>
            final(records)@.contains_key(id) && final(records)@[id]==old(records)@[id],
        ends.len()==1 && path.len()==0 && out.is_some() ==> final(records)@.len()<=old(records)@.len()+5,
        ends.len()==1 && path.len()==0 && components.len()==0 && prior.len()==0 && out.is_some() ==>
            forall|id:ObjectId| final(records)@.contains_key(id) && !old(records)@.contains_key(id) ==> {
                let row=#[trigger] final(records)@[id];
                &&& identify.ensures((&row,),id)
                &&& row.contents().2.len()<=57+original.len()+patch.len()+vstd::utf8::encode_utf8(name.spelling()).len()
                &&& row.contents().3.len()<=2 && crate::ObjectRecord::labels_ordered(row.contents().3)
                &&& forall|j:int| 0<=j<row.contents().3.len() ==> (#[trigger] row.contents().3[j]).fields().0.len()<=7
            },
        ends.len()==1 && path.len()==0 && components.len()==0 && prior.len()==0 && out.is_some()
            && crate::journal_preload::closed_on(old(records)@,old(records)@.dom())
            ==> crate::journal_preload::closed_on(final(records)@,final(records)@.dom()),
        ends.len()==1 && path.len()==0 && components.len()==0 && prior.len()==0 && predecessor.is_some() && out.is_some()
            && (exists|ids:[ObjectId;5]| #[trigger] fresh_owner_identities(old(records)@,graph_version,identify,ids)) ==>
            forall|initial_rank:Map<ObjectId,nat>,bound:nat| #[trigger] rank::ranked_records(old(records)@,initial_rank,bound) ==>
                exists|next:Map<ObjectId,nat>| #[trigger] rank::ranked_records(final(records)@,next,bound+5),
        ends.len()==1 && path.len()==0 && components.len()==0 && prior.len()==0 && predecessor.is_some()
            && (exists|ids:[ObjectId;5]| #[trigger] fresh_owner_identities(old(records)@,graph_version,identify,ids))
            && old(encoded).len() as int+(old(records)@.len()+5)*(290+original.len()+patch.len()+vstd::utf8::encode_utf8(name.spelling()).len())<=isize::MAX
            && (forall|id:ObjectId| old(records)@.contains_key(id) ==> {
                let row=#[trigger] old(records)@[id];
                &&& row.contents().2.len()<=57+original.len()+patch.len()+vstd::utf8::encode_utf8(name.spelling()).len()
                &&& row.contents().3.len()<=2 && crate::ObjectRecord::labels_ordered(row.contents().3)
                &&& forall|j:int| 0<=j<row.contents().3.len() ==> (#[trigger] row.contents().3[j]).fields().0.len()<=7
            }) ==> out.is_some(),
        old(records)@.is_empty() && ends.len()==1 && path.len()==0 && components.len()==0 && prior.len()==0
            && (exists|ids:[ObjectId;5]| #[trigger] owner_identity_set(identify,ids))
            && old(encoded).len() as int+5*(290+original.len()+patch.len()+vstd::utf8::encode_utf8(name.spelling()).len())<=isize::MAX
            ==> out.is_some(),
        old(records)@.is_empty() && ends.len()==1 && path.len()==0 && components.len()==0 && prior.len()==0 && out.is_some() ==>
            final(records)@.len()<=5 && forall|id:ObjectId| final(records)@.contains_key(id) ==> {
                let row=#[trigger] final(records)@[id];
                &&& identify.ensures((&row,),id)
                &&& row.contents().2.len()<=57+original.len()+patch.len()+vstd::utf8::encode_utf8(name.spelling()).len()
                &&& row.contents().3.len()<=2 && crate::ObjectRecord::labels_ordered(row.contents().3)
                &&& forall|j:int| 0<=j<row.contents().3.len() ==> (#[trigger] row.contents().3[j]).fields().0.len()<=7
            },
        out matches Some((commit,file)) ==> (ends.len()==1
            && crate::file_wire::kv_profile_fields(profile.0,profile.1,profile.2,profile.3)
            && original.len()<=profile.2 && offset as int+patch.len()<=profile.2 ==>
                selected_file_inputs(final(records)@,file,version)),
        out matches Some((commit,file)) ==> (path.len()==0 && components.len()==0 ==>
            super::staging::single_leaf_owner(final(records)@,commit,name,file)),
        out matches Some((commit,file)) ==> super::staging::owner_layout(final(records)@,commit,graph_version,components.len()==0),
        vstd::std_specs::btree::btree_map_inv(final(index)),
        out matches Some((commit,file)) ==> file_bytes(final(records)@,file,
            crate::lease_model::hosted_owner_overwrite::overwrite_bytes(original@,patch@,offset as int)),
        out matches Some((commit,file)) ==> forall|root:crate::RootState| root.commit==commit ==>
            owner_file(final(records)@,root,name,file),
        out matches Some((commit,file)) ==> {
            let depth=packing_depth(ends.len() as nat);
            exists|header:crate::file_wire::Header| header.wire()==final(records)@[file].contents().2
            && header.logical==(if original.len()>offset as int+patch.len() {original.len() as int} else {offset as int+patch.len()})
            && header.chunks==ends.len() && header.chunks<=child_range::tier_capacity(depth)
            && (depth==0 || child_range::tier_capacity((depth-1) as nat)<header.chunks)
            && final(records)@[file].contents().3.len()==1
            && final(records)@[file].contents().3[0].fields().2 is Owns
            && complete(final(records)@,final(records)@[file].contents().3[0].fields().1,depth)
            && content_bytes(final(records)@,final(records)@[file].contents().3[0].fields().1,depth)
                ==crate::lease_model::hosted_owner_overwrite::overwrite_bytes(original@,patch@,offset as int)
        },
        out matches Some((commit,file)) ==> constructed(final(records)@,commit,file,name,
            crate::lease_model::hosted_owner_overwrite::overwrite_bytes(original@,patch@,offset as int),ends.len() as nat),
        out.is_some() ==> forall|bound:nat| #[trigger] super::persistence::record_encoding_bound(final(records)@,scheme,bound) ==>
            final(encoded).len()<=old(encoded).len() as int+final(records)@.len()*(52+bound),
        out.is_some() ==> super::persistence::staged_index_domain(old(index)@.dom(),final(index)@,final(records)@),
        out.is_some() ==> forall|id:ObjectId| final(records)@.contains_key(id) ==> {
            let loc=#[trigger] final(index)@[id];
            &&& super::preload_success::framed_record(final(encoded)@,id,loc,magic,frame_version,scheme,final(records)@[id])
            &&& crate::arena_frame::hashed(hash,magic,crate::recovered_record::encoding(scheme,id,final(records)@[id]),loc.checksum)
        },
        out.is_some() ==> crate::hosted_journal_history::backed_by_arena(
            final(encoded)@,final(index)@,scheme,final(records)@),
{
    let result=stage_overwrite_owner(records,version,catalog_version,graph_version,original,patch,offset,ends,profile,
        name,path,components,prior,predecessor,identify)?;
    proof {
        if old(records)@.is_empty() && ends.len()==1 && path.len()==0 && components.len()==0 && prior.len()==0
            && old(encoded).len() as int+5*(290+original.len()+patch.len()+vstd::utf8::encode_utf8(name.spelling()).len())<=isize::MAX {
            assert forall|id:ObjectId| records@.contains_key(id) implies {
                &&& crate::ObjectRecord::labels_ordered(records@[id].contents().3)
                &&& records@.len()*(52+crate::recovered_record::encoding(scheme,id,records@[id]).len())<=isize::MAX-old(encoded).len()
            } by {
                super::persistence::small_record_encoding(scheme,id,records@[id]);
                assert(records@.len()<=5);
                let count=records@.len() as int;
                let wire=52+crate::recovered_record::encoding(scheme,id,records@[id]).len();
                let bound=290+original.len()+patch.len()+vstd::utf8::encode_utf8(name.spelling()).len();
                assert(0<=wire<=bound);
                assert(count*wire<=5*bound) by (nonlinear_arith)
                    requires 0<=count<=5,0<=wire<=bound;
            }
            assert(super::persistence::staging_map_fits(old(encoded).len() as int,records@,scheme,records@.len()));
        }
    }
    proof {
        if ends.len()==1 && path.len()==0 && components.len()==0 && prior.len()==0
            && old(encoded).len() as int+(old(records)@.len()+5)*(290+original.len()+patch.len()+vstd::utf8::encode_utf8(name.spelling()).len())<=isize::MAX
            && (forall|id:ObjectId| old(records)@.contains_key(id) ==> {
                let row=#[trigger] old(records)@[id];
                &&& row.contents().2.len()<=57+original.len()+patch.len()+vstd::utf8::encode_utf8(name.spelling()).len()
                &&& row.contents().3.len()<=2 && crate::ObjectRecord::labels_ordered(row.contents().3)
                &&& forall|j:int| 0<=j<row.contents().3.len() ==> (#[trigger] row.contents().3[j]).fields().0.len()<=7
            }) {
            assert forall|id:ObjectId| records@.contains_key(id) implies {
                &&& crate::ObjectRecord::labels_ordered(records@[id].contents().3)
                &&& records@.len()*(52+crate::recovered_record::encoding(scheme,id,records@[id]).len())<=isize::MAX-old(encoded).len()
            } by {
                if old(records)@.contains_key(id) {assert(records@[id]==old(records)@[id]);}
                super::persistence::small_record_encoding(scheme,id,records@[id]);
                let count=records@.len() as int;
                let maximum=old(records)@.len()+5;
                let wire=52+crate::recovered_record::encoding(scheme,id,records@[id]).len();
                let bound=290+original.len()+patch.len()+vstd::utf8::encode_utf8(name.spelling()).len();
                assert(0<=count<=maximum && 0<=wire<=bound);
                assert(count*wire<=maximum*bound) by (nonlinear_arith)
                    requires 0<=count<=maximum,0<=wire<=bound;
            }
            assert(super::persistence::staging_map_fits(old(encoded).len() as int,records@,scheme,records@.len()));
        }
    }
    super::persistence::append_staging_map(encoded,records,index,delta,scheme,magic,frame_version,hash)?;
    proof {reveal(constructed);}
    Some(result)
}

}
