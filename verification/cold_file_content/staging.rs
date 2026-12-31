//! Construct immutable staged records and retain their exact byte meaning.
use super::*;

verus! {
pub(crate) use super::record_construction::{chunk as construct_staged_chunk,file as construct_staged_file};

pub(crate) proof fn staged_chunk_meaning(
    records:Map<ObjectId,crate::ObjectRecord>,id:ObjectId,record:crate::ObjectRecord,bytes:Seq<u8>,
)
    requires record.contents().2==bytes,
    ensures content_bytes(records.insert(id,record),id,0)==bytes,
{
    reveal_with_fuel(content_bytes,1);
}

/// The constructed descriptor gives the exact byte interpretation of its
/// constructed content tree at the canonical tier. This introduces no cold
/// reader or recovered byte argument.
pub(crate) proof fn staged_file_meaning(
    records:Map<ObjectId,crate::ObjectRecord>,file:ObjectId,header:crate::file_wire::Header,
    bytes:Seq<u8>,depth:nat,
)
    requires records.contains_key(file),records[file].contents().2==header.wire(),
        bytes.len()==header.logical,
        header.logical>0 ==> records[file].contents().3.len()==1
            && header.chunks<=child_range::tier_capacity(depth)
            && (depth==0 || child_range::tier_capacity((depth-1) as nat)<header.chunks)
            && bytes==content_bytes(records,records[file].contents().3[0].fields().1,depth),
    ensures file_bytes(records,file,bytes),
{
    reveal(file_bytes);
}

pub(crate) use super::catalog_construction::{construct_staged_leaf,construct_staged_branch};

/// Inserting an immutable row preserves closure when its owning children are present.
pub(crate) proof fn insert_closed(before:Map<ObjectId,crate::ObjectRecord>,after:Map<ObjectId,crate::ObjectRecord>,
    id:ObjectId,row:crate::ObjectRecord)
    requires crate::journal_preload::closed_on(before,before.dom()),after==before.insert(id,row),
        crate::closure_walk::children(row.contents().3).subset_of(after.dom()),
    ensures crate::journal_preload::closed_on(after,after.dom()),
{
    assert(before.dom().subset_of(after.dom()));
    assert forall|key:ObjectId| after.contains_key(key) implies
        #[trigger] crate::journal_preload::outgoing(after,key).subset_of(after.dom()) by {
        if key!=id {
            assert(before.contains_key(key) && after[key]==before[key]);
            assert(crate::journal_preload::outgoing(before,key).subset_of(before.dom()));
        }
    }
}

/// Stage the constructed chunk through the production immutable-record map.
/// A digest collision refuses publication and does not change prior records.
pub(crate) fn stage_constructed_chunk<F>(
    records:&mut std::collections::BTreeMap<ObjectId,crate::ObjectRecord>,
    version:ObjectFormatVersion,bytes:Vec<u8>,identify:F,
) -> (out:Result<ObjectId,ObjectId>)
    where F:FnOnce(&crate::ObjectRecord)->ObjectId,
    requires vstd::std_specs::btree::btree_map_inv(old(records)),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_eq::obeys_concrete_eq::<crate::ObjectRecord>(),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
    ensures vstd::std_specs::btree::btree_map_inv(final(records)),
        old(records)@.is_empty() ==> out.is_ok(),
        out matches Err(id) ==> exists|record:crate::ObjectRecord|
            #[trigger] identify.ensures((&record,),id)
            && old(records)@[id]!=record
            && record.contents()==(crate::ObjectKind::Chunk,version.number(),bytes@,Seq::empty(),0,crate::ObjectClass::Data),
        out matches Ok(id) ==> {
            &&& final(records)@.contains_key(id)
            &&& content_bytes(final(records)@,id,0)==bytes@
            &&& final(records)@[id].contents()==(crate::ObjectKind::Chunk,version.number(),bytes@,Seq::empty(),0,crate::ObjectClass::Data)
            &&& forall|prior:ObjectId| #[trigger] old(records)@.contains_key(prior) ==>
                final(records)@.contains_key(prior) && final(records)@[prior]==old(records)@[prior]
        },
        out matches Err(id) ==> final(records)@==old(records)@ && old(records)@.contains_key(id),
        out matches Ok(id) ==> exists|record:crate::ObjectRecord|
            #[trigger] identify.ensures((&record,),id) && final(records)@==old(records)@.insert(id,record),
{
    let Some(record)=construct_staged_chunk(version,bytes) else {assert(false);unreached()};
    let out=crate::transaction_records::stage(records,record,identify);
    if let Ok(id)=out {
        proof {
            reveal_with_fuel(content_bytes,1);
            assert forall|prior:ObjectId| old(records)@.contains_key(prior) implies
                final(records)@.contains_key(prior) && final(records)@[prior]==old(records)@[prior] by {}
        }
    }
    out
}

/// Concatenate staged child meanings in the exact reference order encoded by
/// the tree constructor, including repeated child identities at distinct slots.
pub(crate) open spec fn concatenated(parts:Seq<Seq<u8>>,n:int) -> Seq<u8>
    decreases n+1,
{
    if n<=0 || n>parts.len() {Seq::empty()}
    else {concatenated(parts,n-1)+parts[n-1]}
}

pub(crate) proof fn staged_children_meaning(
    records:Map<ObjectId,crate::ObjectRecord>,refs:Seq<crate::ObjectReference>,
    depth:nat,parts:Seq<Seq<u8>>,n:int,
)
    requires refs.len()==parts.len(),0<=n<=refs.len(),
        forall|i:int| 0<=i<refs.len() ==>
            content_bytes(records,(#[trigger] refs[i]).fields().1,depth)==parts[i],
    ensures child_bytes(records,refs,depth,n)==concatenated(parts,n),
    decreases n,
{
    reveal_with_fuel(child_bytes,1);
    if n>0 {staged_children_meaning(records,refs,depth,parts,n-1);}
}

pub(crate) proof fn staged_tree_meaning(
    records:Map<ObjectId,crate::ObjectRecord>,tree:ObjectId,depth:nat,parts:Seq<Seq<u8>>,
)
    requires records.contains_key(tree),depth>0,
        records[tree].contents().3.len()==parts.len(),
        forall|i:int| 0<=i<parts.len() ==> content_bytes(records,
            (#[trigger] records[tree].contents().3[i]).fields().1,(depth-1) as nat)==parts[i],
    ensures content_bytes(records,tree,depth)==concatenated(parts,parts.len() as int),
{
    reveal_with_fuel(content_bytes,1);
    staged_children_meaning(records,records[tree].contents().3,(depth-1) as nat,parts,parts.len() as int);
}

/// A completed staged subtree has no missing records at the interpreted depth.
pub(crate) closed spec fn complete(records:Map<ObjectId,crate::ObjectRecord>,id:ObjectId,depth:nat) -> bool
    decreases depth,
{
    records.contains_key(id) && (depth>0 ==> forall|i:int|
        0<=i<records[id].contents().3.len() ==> (#[trigger] records[id].contents().3[i]).fields().2 is Owns
            && complete(records,records[id].contents().3[i].fields().1,(depth-1) as nat))
}

pub(crate) proof fn completed_chunk(records:Map<ObjectId,crate::ObjectRecord>,id:ObjectId)
    requires records.contains_key(id),
    ensures complete(records,id,0),
{
    reveal_with_fuel(complete,1);
}

pub(crate) proof fn complete_member(records:Map<ObjectId,crate::ObjectRecord>,id:ObjectId,depth:nat)
    requires complete(records,id,depth),
    ensures records.contains_key(id),
{ reveal_with_fuel(complete,1); }

/// Immutable map extension cannot change a completed subtree's bytes. This
/// permits later chunks, file descriptors and catalog records to be staged.
pub(crate) proof fn extend_completed_tree(
    before:Map<ObjectId,crate::ObjectRecord>,after:Map<ObjectId,crate::ObjectRecord>,
    id:ObjectId,depth:nat,
)
    requires complete(before,id,depth),
        forall|key:ObjectId| #[trigger] before.contains_key(key) ==>
            after.contains_key(key) && after[key].contents()==before[key].contents(),
    ensures complete(after,id,depth),content_preserved(before,after,id,depth),
        content_bytes(before,id,depth)==content_bytes(after,id,depth),
    decreases depth,
{
    reveal_with_fuel(complete,1);
    reveal_with_fuel(content_preserved,1);
    assert(after.contains_key(id));
    assert(after[id].contents()==before[id].contents());
    if depth>0 {
        assert forall|i:int| 0<=i<before[id].contents().3.len() implies
            complete(after,(#[trigger] before[id].contents().3[i]).fields().1,(depth-1) as nat)
            && content_preserved(before,after,before[id].contents().3[i].fields().1,(depth-1) as nat) by {
            assert(complete(before,before[id].contents().3[i].fields().1,(depth-1) as nat));
            extend_completed_tree(before,after,before[id].contents().3[i].fields().1,(depth-1) as nat);
        }
        preserved_prefix(before,after,before[id].contents().3,(depth-1) as nat,
            before[id].contents().3.len() as int);
    }
    assert(complete(after,id,depth));
    assert(content_preserved(before,after,id,depth));
    preserved_content_meaning(before,after,id,depth);
}

proof fn preserved_prefix(
    before:Map<ObjectId,crate::ObjectRecord>,after:Map<ObjectId,crate::ObjectRecord>,
    refs:Seq<crate::ObjectReference>,depth:nat,n:int,
)
    requires 0<=n<=refs.len(),forall|i:int| 0<=i<refs.len() ==>
        content_preserved(before,after,(#[trigger] refs[i]).fields().1,depth),
    ensures super::children_preserved(before,after,refs,depth,n),
    decreases n,
{
    reveal_with_fuel(super::children_preserved,1);
    if n>0 {preserved_prefix(before,after,refs,depth,n-1);}
}

/// Construct and stage the descriptor after its complete content tree. Its
/// identity is returned by the actual collision-checking transaction map.
pub(crate) fn stage_constructed_file<F>(
    records:&mut std::collections::BTreeMap<ObjectId,crate::ObjectRecord>,
    version:ObjectFormatVersion,header:crate::file_wire::Header,root:Option<ObjectId>,
    Ghost(bytes):Ghost<Seq<u8>>,Ghost(depth):Ghost<nat>,identify:F,
) -> (out:Result<ObjectId,ObjectId>)
    where F:FnOnce(&crate::ObjectRecord)->ObjectId,
    requires vstd::std_specs::btree::btree_map_inv(old(records)),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_eq::obeys_concrete_eq::<crate::ObjectRecord>(),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
        (header.logical==0)==root.is_none(), bytes.len()==header.logical,
        root matches Some(id) ==> complete(old(records)@,id,depth)
            && content_bytes(old(records)@,id,depth)==bytes
            && header.chunks<=child_range::tier_capacity(depth)
            && (depth==0 || child_range::tier_capacity((depth-1) as nat)<header.chunks),
    ensures vstd::std_specs::btree::btree_map_inv(final(records)),
        old(records)@.is_empty() ==> out.is_ok(),
        out matches Ok(file) ==> identify.ensures((&final(records)@[file],),file),
        out matches Ok(file) ==> crate::ObjectRecord::labels_ordered(final(records)@[file].contents().3),
        out matches Ok(file) ==> file_bytes(final(records)@,file,bytes),
        out matches Ok(file) ==> final(records)@[file].contents().2==header.wire(),
        out matches Ok(file) ==> crate::file_wire::file_record(final(records)@[file],version),
        out matches Ok(file) ==> root matches Some(id) ==>
            final(records)@[file].contents().3[0].fields().0==crate::file_wire::CONTENT@,
        out matches Ok(file) ==> root matches Some(id) ==> complete(final(records)@,id,depth)
            && content_bytes(final(records)@,id,depth)==bytes
            && final(records)@[file].contents().3.len()==1
            && final(records)@[file].contents().3[0].fields().1==id
            && final(records)@[file].contents().3[0].fields().2 is Owns,
        out matches Err(id) ==> final(records)@==old(records)@ && old(records)@.contains_key(id)
            && exists|record:crate::ObjectRecord| #[trigger] identify.ensures((&record,),id)
                && old(records)@[id]!=record
                && record.contents().0==crate::ObjectKind::File
                && record.contents().1==version.number()
                && record.contents().2==header.wire(),
        out matches Ok(id) ==> exists|record:crate::ObjectRecord| #[trigger] identify.ensures((&record,),id)
            && final(records)@==old(records)@.insert(id,record),
        out.is_ok() ==> forall|prior:ObjectId| old(records)@.contains_key(prior) ==>
            final(records)@.contains_key(prior) && final(records)@[prior]==old(records)@[prior],
{
    let Some(record)=construct_staged_file(version,&header,root) else {assert(false);unreached()};
    let out=crate::transaction_records::stage(records,record,identify);
    if let Ok(file)=out {
        proof {
            assert forall|prior:ObjectId| old(records)@.contains_key(prior) implies
                final(records)@.contains_key(prior) && final(records)@[prior]==old(records)@[prior] by {}
            if let Some(id)=root {
                extend_completed_tree(old(records)@,final(records)@,id,depth);
            }
            staged_file_meaning(final(records)@,file,header,bytes,depth);
        }
    }
    out
}

pub(crate) use super::record_construction::{construct_staged_tree,tree_rows_wire};

/// Read back one encoded row by its slot, not by searching for a child ID.
proof fn encoded_tree_row(rows:Seq<(u64,u64)>,n:int,i:int)
    requires 0<=i<n<=rows.len(),
    ensures tree_rows_wire(rows,n).subrange(16*i,16*i+8)
            ==vstd::bytes::spec_u64_to_le_bytes(rows[i].0),
        tree_rows_wire(rows,n).subrange(16*i+8,16*i+16)
            ==vstd::bytes::spec_u64_to_le_bytes(rows[i].1),
        tree_rows_wire(rows,n).len()==16*n,
    decreases n,
{
    reveal_with_fuel(tree_rows_wire,1);
    vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
    encoded_rows_length(rows,n-1);
    if i<n-1 {encoded_tree_row(rows,n-1,i);}
    assert(tree_rows_wire(rows,n).len()==16*n);
    assert(tree_rows_wire(rows,n).subrange(16*i,16*i+8)
        =~= vstd::bytes::spec_u64_to_le_bytes(rows[i].0));
    assert(tree_rows_wire(rows,n).subrange(16*i+8,16*i+16)
        =~= vstd::bytes::spec_u64_to_le_bytes(rows[i].1));
}

proof fn encoded_rows_length(rows:Seq<(u64,u64)>,n:int)
    requires 0<=n<=rows.len(),
    ensures tree_rows_wire(rows,n).len()==16*n,
    decreases n,
{
    reveal_with_fuel(tree_rows_wire,1);
    if n>0 {
        encoded_rows_length(rows,n-1);
        vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
    }
}

/// Stage a constructed tree through the production collision-checking map,
/// carrying the meanings of each completed child into the new parent.
pub(crate) fn stage_constructed_tree<F>(
    records:&mut std::collections::BTreeMap<ObjectId,crate::ObjectRecord>,
    version:ObjectFormatVersion,children:&[ObjectId],rows:&[(u64,u64)],logical:u64,chunks:u64,
    Ghost(parts):Ghost<Seq<Seq<u8>>>,Ghost(depth):Ghost<nat>,identify:F,
) -> (out:Option<Result<ObjectId,ObjectId>>)
    where F:FnOnce(&crate::ObjectRecord)->ObjectId,
    requires vstd::std_specs::btree::btree_map_inv(old(records)),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_eq::obeys_concrete_eq::<crate::ObjectRecord>(),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
        children.len()==rows.len(),children.len()<=child_range::FANOUT,
        parts.len()==children.len(),depth>0,
        forall|i:int| 0<=i<children.len() ==>
            #[trigger] complete(old(records)@,children@[i],(depth-1) as nat),
        forall|i:int| 0<=i<children.len() ==>
            content_bytes(old(records)@,children@[i],(depth-1) as nat)==(#[trigger] parts[i]),
    ensures vstd::std_specs::btree::btree_map_inv(final(records)),out.is_some(),
        out matches Some(Err(id)) ==> old(records)@.contains_key(id)
            && exists|record:crate::ObjectRecord| #[trigger] identify.ensures((&record,),id)
                && old(records)@[id]!=record,
        out matches Some(Ok(tree)) ==> complete(final(records)@,tree,depth)
            && content_bytes(final(records)@,tree,depth)==concatenated(parts,parts.len() as int),
        out matches Some(Ok(_)) ==> forall|prior:ObjectId| #[trigger] old(records)@.contains_key(prior) ==>
            final(records)@.contains_key(prior) && final(records)@[prior]==old(records)@[prior],
        !(out matches Some(Ok(_))) ==> final(records)@==old(records)@,
{
    let record=construct_staged_tree(version,children,rows,logical,chunks)?;
    let out=crate::transaction_records::stage(records,record,identify);
    if let Ok(tree)=out {
        proof {
            assert forall|prior:ObjectId| old(records)@.contains_key(prior) implies
                final(records)@.contains_key(prior) && final(records)@[prior]==old(records)@[prior] by {}
            assert forall|i:int| 0<=i<children.len() implies
                complete(final(records)@,children@[i],(depth-1) as nat)
                && content_bytes(final(records)@,children@[i],(depth-1) as nat)==(#[trigger] parts[i]) by {
                extend_completed_tree(old(records)@,final(records)@,children@[i],(depth-1) as nat);
            }
            assert forall|i:int| 0<=i<final(records)@[tree].contents().3.len() implies
                complete(final(records)@,(#[trigger] final(records)@[tree].contents().3[i]).fields().1,(depth-1) as nat) by {
                assert(final(records)@[tree].contents().3[i].fields().1==children@[i]);
                extend_completed_tree(old(records)@,final(records)@,children@[i],(depth-1) as nat);
            }
            staged_tree_meaning(final(records)@,tree,depth,parts);
            reveal_with_fuel(complete,1);
            assert(complete(final(records)@,tree,depth));
        }
    }
    Some(out)
}

/// Stage a canonical catalog leaf, preserving every already-constructed file
/// and content record. The selected file edge is derived from this constructor.
pub(crate) fn stage_constructed_leaf<F>(
    records:&mut std::collections::BTreeMap<ObjectId,crate::ObjectRecord>,
    version:ObjectFormatVersion,name:&crate::ContentName,file:ObjectId,logical:u64,identify:F,
) -> (out:Result<ObjectId,ObjectId>)
    where F:FnOnce(&crate::ObjectRecord)->ObjectId,
    requires vstd::std_specs::btree::btree_map_inv(old(records)),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_eq::obeys_concrete_eq::<crate::ObjectRecord>(),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
        vstd::utf8::encode_utf8(name.spelling()).len()<=u64::MAX,
    ensures vstd::std_specs::btree::btree_map_inv(final(records)),
        old(records)@.is_empty() ==> out.is_ok(),
        (forall|row:crate::ObjectRecord,id:ObjectId| #[trigger] identify.ensures((&row,),id)
            && row.contents().0 is Directory ==> !old(records)@.contains_key(id)) ==> out.is_ok(),
        out matches Ok(leaf) ==> final(records)@[leaf].contents().2.len()==17+vstd::utf8::encode_utf8(name.spelling()).len()
            && crate::ObjectRecord::labels_ordered(final(records)@[leaf].contents().3),
        out matches Ok(leaf) ==> identify.ensures((&final(records)@[leaf],),leaf),
        out matches Ok(leaf) ==> final(records)@[leaf].contents().3.len()==1
            && final(records)@[leaf].contents().3[0].fields()==(b"file"@,file,crate::ReferenceKind::Owns)
            && final(records)@[leaf].contents().2.subrange(17,final(records)@[leaf].contents().2.len() as int)
                ==vstd::utf8::encode_utf8(name.spelling()),
        out matches Ok(leaf) ==> final(records)@.contains_key(leaf)
            && crate::hosted_catalog_charge::catalog_leaf_file(final(records)@[leaf],name,file)
            && final(records)@[leaf].contents().0 is Directory
            && crate::catalog_leaf_reference::supported_leaf(final(records)@[leaf]),
        out.is_ok() ==> forall|prior:ObjectId| #[trigger] old(records)@.contains_key(prior) ==>
            final(records)@.contains_key(prior) && final(records)@[prior]==old(records)@[prior],
        out matches Err(id) ==> final(records)@==old(records)@ && old(records)@.contains_key(id)
            && exists|record:crate::ObjectRecord| #[trigger] identify.ensures((&record,),id)
                && old(records)@[id]!=record && record.contents().0 is Directory,
        out matches Ok(id) ==> exists|record:crate::ObjectRecord| #[trigger] identify.ensures((&record,),id)
            && final(records)@==old(records)@.insert(id,record),
{
    let Some(record)=construct_staged_leaf(version,name,file,logical) else {assert(false);unreached()};
    proof {
        vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
        assert(record.contents().2.subrange(9,17) =~= vstd::bytes::spec_u64_to_le_bytes(
            vstd::utf8::encode_utf8(name.spelling()).len() as u64));
        assert(crate::catalog_leaf_reference::supported_leaf(record));
    }
    let out=crate::transaction_records::stage(records,record,identify);
    proof {
        if let Err(id)=out {
            if forall|row:crate::ObjectRecord,key:ObjectId| #[trigger] identify.ensures((&row,),key)
                && row.contents().0 is Directory ==> !old(records)@.contains_key(key) {
                assert(record.contents().0 is Directory);
                assert(identify.ensures((&record,),id));
                assert(!old(records)@.contains_key(id));
                assert(false);
            }
        }
    }
    if let Ok(leaf)=out {
        assert forall|prior:ObjectId| old(records)@.contains_key(prior) implies
            final(records)@.contains_key(prior) && final(records)@[prior]==old(records)@[prior] by {}
    }
    out
}

/// Intern a rebuilt catalog branch through the actual transaction map and
/// derive the selected child from the same name-bit operation as point lookup.
pub(crate) fn stage_constructed_branch<F>(
    records:&mut std::collections::BTreeMap<ObjectId,crate::ObjectRecord>,
    version:ObjectFormatVersion,name:&crate::ContentName,bit:u64,
    left:ObjectId,right:ObjectId,summaries:[u64;6],identify:F,
) -> (out:Option<Result<(ObjectId,ObjectId),ObjectId>>)
    where F:FnOnce(&crate::ObjectRecord)->ObjectId,
    requires vstd::std_specs::btree::btree_map_inv(old(records)),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_eq::obeys_concrete_eq::<crate::ObjectRecord>(),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
    ensures vstd::std_specs::btree::btree_map_inv(final(records)),
        out matches Some(Ok((branch,child))) ==> final(records)@.contains_key(branch)
            && crate::hosted_catalog_charge::catalog_route(final(records)@[branch],name,child)
            && vstd::bytes::spec_u64_from_le_bytes(final(records)@[branch].contents().2.subrange(1,9))==bit,
        out matches Some(Ok(_)) ==> forall|prior:ObjectId| #[trigger] old(records)@.contains_key(prior) ==>
            final(records)@.contains_key(prior) && final(records)@[prior]==old(records)@[prior],
        out matches Some(Ok((_,selected))) ==> {
            let key=vstd::utf8::encode_utf8(name.spelling());
            let byte=if bit/8<key.len() {key[(bit/8) as int]} else {0u8};
            selected==if byte & (0x80u8 >> (bit%8) as u8)!=0 {right} else {left}
        },
        !(out matches Some(Ok(_))) ==> final(records)@==old(records)@,
{
    let child=name.catalog_child(bit,left,right)?;
    let record=construct_staged_branch(version,bit,left,right,summaries)?;
    match crate::transaction_records::stage(records,record,identify) {
        Ok(branch) => {
            assert forall|prior:ObjectId| old(records)@.contains_key(prior) implies
                final(records)@.contains_key(prior) && final(records)@[prior]==old(records)@[prior] by {}
            Some(Ok((branch,child)))
        },
        Err(id) => Some(Err(id)),
    }
}

/// One native rebuild step: replace the selected child, intern the branch,
/// and extend the proof path using the branch actually stored in the map.
pub(crate) fn rebuild_selected_branch<F>(
    records:&mut std::collections::BTreeMap<ObjectId,crate::ObjectRecord>,
    version:ObjectFormatVersion,name:&crate::ContentName,bit:u64,child:ObjectId,sibling:ObjectId,
    summaries:[u64;6],leaf:ObjectId,Ghost(hops):Ghost<Seq<crate::hosted_catalog_charge::BranchHop>>,
    identify:F,
) -> (out:Option<Result<ObjectId,ObjectId>>)
    where F:FnOnce(&crate::ObjectRecord)->ObjectId,
    requires vstd::std_specs::btree::btree_map_inv(old(records)),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_eq::obeys_concrete_eq::<crate::ObjectRecord>(),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
        catalog_path(old(records)@,name,child,leaf,hops),
        hops.len()>0 ==> bit<hops[0].1,
    ensures vstd::std_specs::btree::btree_map_inv(final(records)),
        out matches Some(Ok(branch)) ==> catalog_path(final(records)@,name,branch,leaf,
            seq![(branch,bit,child)]+hops),
        out matches Some(Ok(_)) ==> forall|prior:ObjectId| #[trigger] old(records)@.contains_key(prior) ==>
            final(records)@.contains_key(prior) && final(records)@[prior]==old(records)@[prior],
        !(out matches Some(Ok(_))) ==> final(records)@==old(records)@,
{
    let rightward=name.catalog_bit(bit)?;
    let (left,right)=if rightward {(sibling,child)} else {(child,sibling)};
    match stage_constructed_branch(records,version,name,bit,left,right,summaries,identify)? {
        Ok((branch,selected)) => {
            assert(selected==child);
            proof {
                assert forall|prior:ObjectId| old(records)@.contains_key(prior) implies
                    final(records)@.contains_key(prior) && final(records)@[prior]==old(records)@[prior] by {}
                extend_catalog_path(old(records)@,final(records)@,name,child,leaf,hops);
                prepend_catalog_branch(final(records)@,name,branch,child,leaf,bit,hops);
            }
            Some(Ok(branch))
        },
        Err(id) => Some(Err(id)),
    }
}

/// Rebuild the overwrite's existing catalog route from the replacement leaf
/// outward, in the same reverse-path order as native rebuild_path.
pub(crate) fn rebuild_catalog_route<F>(
    records:&mut std::collections::BTreeMap<ObjectId,crate::ObjectRecord>,
    version:ObjectFormatVersion,name:&crate::ContentName,leaf:ObjectId,
    path:&[(u64,ObjectId,[u64;6])],identify:F,
) -> (out:Option<(ObjectId,Ghost<Seq<crate::hosted_catalog_charge::BranchHop>>)>)
    where F:Fn(&crate::ObjectRecord)->ObjectId+Copy,
    requires vstd::std_specs::btree::btree_map_inv(old(records)),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_eq::obeys_concrete_eq::<crate::ObjectRecord>(),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
        forall|i:int,j:int| 0<=i<j<path.len() ==> (#[trigger] path@[i]).0<(#[trigger] path@[j]).0,
    ensures vstd::std_specs::btree::btree_map_inv(final(records)),
        path.len()==0 ==> (out matches Some((root,hops)) && root==leaf && hops@.len()==0 && final(records)@==old(records)@),
        out matches Some((root,hops)) ==> catalog_path(final(records)@,name,root,leaf,hops@),
        forall|prior:ObjectId| #[trigger] old(records)@.contains_key(prior) ==>
            final(records)@.contains_key(prior) && final(records)@[prior]==old(records)@[prior],
{
    let mut child=leaf;
    let mut i=path.len();
    let ghost mut hops=Seq::<crate::hosted_catalog_charge::BranchHop>::empty();
    proof {reveal(catalog_path);}
    while i>0
        invariant i<=path.len(),
            path.len()==0 ==> child==leaf && hops.len()==0 && records@==old(records)@,
            vstd::std_specs::btree::btree_map_inv(records),
            vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
            vstd::laws_eq::obeys_concrete_eq::<crate::ObjectRecord>(),
            forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
            forall|a:int,b:int| 0<=a<b<path.len() ==> (#[trigger] path@[a]).0<(#[trigger] path@[b]).0,
            catalog_path(records@,name,child,leaf,hops),
            hops.len()==path.len()-i,
            hops.len()>0 ==> hops[0].1==path@[i as int].0,
            forall|prior:ObjectId| #[trigger] old(records)@.contains_key(prior) ==>
                records@.contains_key(prior) && records@[prior]==old(records)@[prior],
        decreases i,
    {
        i-=1;
        let (bit,sibling,summaries)=path[i];
        let branch=match rebuild_selected_branch(records,version,name,bit,child,sibling,
            summaries,leaf,Ghost(hops),identify)? {
            Ok(id)=>id,Err(_)=>return None,
        };
        proof {hops=seq![(branch,bit,child)]+hops;}
        child=branch;
    }
    Some((child,Ghost(hops)))
}

#[path = "staging/owner.rs"]
pub(crate) mod owner;
#[path = "staging/rank.rs"]
pub(crate) mod rank;
pub(crate) use owner::{fresh_owner_metadata,stage_owner_content_root};

/// File meaning survives later catalog and metadata staging when its content
/// tree is complete. Only immutable record preservation is needed afterwards.
pub(crate) proof fn extend_staged_file(
    before:Map<ObjectId,crate::ObjectRecord>,after:Map<ObjectId,crate::ObjectRecord>,
    file:ObjectId,bytes:Seq<u8>,
)
    requires file_bytes(before,file,bytes),
        forall|id:ObjectId| #[trigger] before.contains_key(id) ==>
            after.contains_key(id) && after[id]==before[id],
        forall|depth:nat| before[file].contents().3.len()==1
            && (exists|h:crate::file_wire::Header| h.wire()==before[file].contents().2
                && h.chunks<=child_range::tier_capacity(depth)
                && (depth==0 || child_range::tier_capacity((depth-1) as nat)<h.chunks)) ==>
            #[trigger] complete(before,before[file].contents().3[0].fields().1,depth),
    ensures file_bytes(after,file,bytes),
{
    reveal(file_bytes);
    let h=choose|h:crate::file_wire::Header| h.wire()==before[file].contents().2
        && bytes.len()==h.logical
        && if h.logical==0 {bytes.len()==0} else {exists|d:nat|
            h.chunks<=child_range::tier_capacity(d)
            && (d==0 || child_range::tier_capacity((d-1) as nat)<h.chunks)
            && before[file].contents().3.len()==1
            && bytes==content_bytes(before,before[file].contents().3[0].fields().1,d)};
    assert(after.contains_key(file));
    if h.logical>0 {
        let d=choose|d:nat| h.chunks<=child_range::tier_capacity(d)
            && (d==0 || child_range::tier_capacity((d-1) as nat)<h.chunks)
            && bytes==content_bytes(before,before[file].contents().3[0].fields().1,d);
        assert forall|id:ObjectId| before.contains_key(id) implies after.contains_key(id)
            && after[id].contents()==before[id].contents() by {}
        extend_completed_tree(before,after,before[file].contents().3[0].fields().1,d);
    }
}

/// Stored metadata layout produced by the owner constructor.
#[verifier::opaque]
pub(crate) open spec fn owner_layout(records:Map<ObjectId,crate::ObjectRecord>,commit:ObjectId,
    version:ObjectFormatVersion,single_content:bool) -> bool {
    &&& records.contains_key(commit)
    &&& crate::header_graph::structural(records[commit],crate::ObjectKind::Commit,version)
    &&& exists|state:ObjectId,edge:crate::ObjectReference|
        records.contains_key(state)
        && crate::header_graph::structural(records[state],crate::ObjectKind::PrincipalState,version)
        && crate::header_graph::state_edge(records[commit])==Some(edge)
        && edge.fields()==(b"state"@,state,crate::ReferenceKind::Owns)
        && (single_content ==> records[state].contents().3.len()==1
            && records[state].contents().3[0].fields().0==b"content"@
            && records[state].contents().3[0].fields().2 is Owns)
}

/// The stored owner state selects the actual constructed single-leaf catalog.
#[verifier::opaque]
pub(crate) open spec fn single_leaf_owner(records:Map<ObjectId,crate::ObjectRecord>,commit:ObjectId,
    name:&crate::ContentName,file:ObjectId) -> bool {
    exists|catalog:ObjectId,state:ObjectId,edge:crate::ObjectReference|
        records.contains_key(commit) && records.contains_key(state) && records.contains_key(catalog)
        && crate::header_graph::state_edge(records[commit])==Some(edge)
        && edge.fields()==(b"state"@,state,crate::ReferenceKind::Owns)
        && records[state].contents().3.len()==1
        && records[state].contents().3[0].fields()==(b"content"@,catalog,crate::ReferenceKind::Owns)
        && crate::catalog_leaf_reference::supported_leaf(records[catalog])
        && crate::hosted_catalog_charge::catalog_leaf_file(records[catalog],name,file)
        && records[catalog].contents().3.len()==1
        && records[catalog].contents().3[0].fields()==(b"file"@,file,crate::ReferenceKind::Owns)
        && records[catalog].contents().2.subrange(17,records[catalog].contents().2.len() as int)
            ==vstd::utf8::encode_utf8(name.spelling())
}

/// Fresh identities for the selected single-leaf catalog and its owner metadata.
#[verifier::opaque]
pub(crate) open spec fn fresh_catalog_owner<F:Fn(&crate::ObjectRecord)->ObjectId>(
    records:Map<ObjectId,crate::ObjectRecord>,version:ObjectFormatVersion,identify:F,
) -> bool {
    exists|leaf:ObjectId,state:ObjectId,commit:ObjectId|
        leaf!=state && leaf!=commit && state!=commit
        && !records.contains_key(leaf) && !records.contains_key(state) && !records.contains_key(commit)
        && forall|row:crate::ObjectRecord,id:ObjectId| #[trigger] identify.ensures((&row,),id) ==>
            (row.contents().0 is Directory ==> id==leaf)
            && (crate::header_graph::structural(row,crate::ObjectKind::PrincipalState,version) ==> id==state)
            && (crate::header_graph::structural(row,crate::ObjectKind::Commit,version) ==> id==commit)
}

#[verifier::opaque]
pub(crate) open spec fn fresh_selected_catalog<F:Fn(&crate::ObjectRecord)->ObjectId>(
    records:Map<ObjectId,crate::ObjectRecord>,version:ObjectFormatVersion,identify:F,
) -> bool {
    exists|leaf:ObjectId,state:ObjectId,commit:ObjectId|
        leaf!=state && leaf!=commit && state!=commit
        && !records.contains_key(leaf) && !records.contains_key(state) && !records.contains_key(commit)
        && forall|row:crate::ObjectRecord,id:ObjectId| #[trigger] identify.ensures((&row,),id) ==>
            (row.contents().0 is Directory ==> id==leaf)
            && (owner::selected_metadata(row,version) ==> (row.contents().0 is PrincipalState ==> id==state)
                && (row.contents().0 is Commit ==> id==commit))
}

/// Assemble the selected file's catalog and owning root from actual staged
/// records. File content is constructed before this operation, not supplied by
/// cold recovery. Metadata failures leave only unpublished immutable records.
pub(crate) fn stage_file_catalog_root<F>(
    records:&mut std::collections::BTreeMap<ObjectId,crate::ObjectRecord>,
    catalog_version:ObjectFormatVersion,graph_version:ObjectFormatVersion,
    name:&crate::ContentName,file:ObjectId,logical:u64,
    path:&[(u64,ObjectId,[u64;6])],components:Vec<crate::ObjectReference>,
    prior:Vec<crate::ObjectReference>,predecessor:Option<crate::RootState>,identify:F,
) -> (out:Option<ObjectId>)
    where F:Fn(&crate::ObjectRecord)->ObjectId+Copy,
    requires vstd::std_specs::btree::btree_map_inv(old(records)),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_eq::obeys_concrete_eq::<crate::ObjectRecord>(),
        vstd::laws_cmp::obeys_cmp::<crate::ObjectReference>(),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
        vstd::utf8::encode_utf8(name.spelling()).len()<=u64::MAX,
        forall|i:int,j:int| 0<=i<j<path.len() ==> (#[trigger] path@[i]).0<(#[trigger] path@[j]).0,
    ensures vstd::std_specs::btree::btree_map_inv(final(records)),
        path.len()==0 && components.len()==0 && prior.len()==0
            && fresh_catalog_owner(old(records)@,graph_version,identify) ==> out.is_some(),
        path.len()==0 && components.len()==0 && prior.len()==0 && predecessor.is_some()
            && fresh_selected_catalog(old(records)@,graph_version,identify) ==> out.is_some(),
        path.len()==0 && out.is_some() ==> final(records)@.len()<=old(records)@.len()+3,
        path.len()==0 && out.is_some() ==> forall|id:ObjectId| final(records)@.contains_key(id)
            && !old(records)@.contains_key(id) ==> identify.ensures((&(#[trigger] final(records)@[id]),),id)
                && (final(records)@[id].contents().0 is Directory || final(records)@[id].contents().0 is PrincipalState
                    || final(records)@[id].contents().0 is Commit),
        path.len()==0 && components.len()==0 && prior.len()==0 && out.is_some() ==>
            forall|id:ObjectId| final(records)@.contains_key(id) && !old(records)@.contains_key(id) ==> {
                let row=#[trigger] final(records)@[id];
                &&& row.contents().2.len()<=17+vstd::utf8::encode_utf8(name.spelling()).len()
                &&& row.contents().3.len()<=2 && crate::ObjectRecord::labels_ordered(row.contents().3)
                &&& forall|j:int| 0<=j<row.contents().3.len() ==> (#[trigger] row.contents().3[j]).fields().0.len()<=7
            },
        path.len()==0 && components.len()==0 && prior.len()==0 && old(records)@.contains_key(file)
            && crate::journal_preload::closed_on(old(records)@,old(records)@.dom()) && out.is_some()
            ==> crate::journal_preload::closed_on(final(records)@,final(records)@.dom()),
        path.len()==0 && components.len()==0 && prior.len()==0 && predecessor.is_some() && old(records)@.contains_key(file)
            && fresh_selected_catalog(old(records)@,graph_version,identify) && out.is_some() ==>
                forall|initial_rank:Map<ObjectId,nat>,bound:nat| #[trigger] rank::ranked_records(old(records)@,initial_rank,bound) ==>
                    exists|next:Map<ObjectId,nat>| #[trigger] rank::ranked_records(final(records)@,next,bound+3),
        out matches Some(commit) ==> (path.len()==0 && components.len()==0 ==>
            single_leaf_owner(final(records)@,commit,name,file)),
        out matches Some(commit) ==> owner_layout(final(records)@,commit,graph_version,components.len()==0),
        out matches Some(commit) ==> forall|root:crate::RootState| root.commit==commit ==>
            owner_file(final(records)@,root,name,file),
        forall|id:ObjectId| #[trigger] old(records)@.contains_key(id) ==>
            final(records)@.contains_key(id) && final(records)@[id]==old(records)@[id],
{
    proof {
        reveal(fresh_catalog_owner);
        reveal(fresh_selected_catalog);
        if fresh_selected_catalog(old(records)@,graph_version,identify) {
            assert forall|row:crate::ObjectRecord,id:ObjectId| #[trigger] identify.ensures((&row,),id)
                && row.contents().0 is Directory implies !old(records)@.contains_key(id) by {}
        }
        if fresh_catalog_owner(old(records)@,graph_version,identify) {
            assert forall|row:crate::ObjectRecord,id:ObjectId| #[trigger] identify.ensures((&row,),id)
                && row.contents().0 is Directory implies !old(records)@.contains_key(id) by {}
        }
    }
    let leaf=stage_constructed_leaf(records,catalog_version,name,file,logical,identify).ok()?;
    let ghost leaf_map=records@;
    let (catalog,Ghost(hops))=rebuild_catalog_route(records,catalog_version,name,leaf,path,identify)?;
    let ghost catalog_map=records@;
    proof {
        if path.len()==0 && old(records)@.contains_key(file)
            && crate::journal_preload::closed_on(old(records)@,old(records)@.dom()) {
            assert(catalog_map==leaf_map);
            assert(old(records)@.dom().subset_of(catalog_map.dom()));
            reveal_with_fuel(crate::closure_walk::children,2);
            assert(crate::closure_walk::children(catalog_map[leaf].contents().3)==Set::empty().insert(file));
            assert forall|id:ObjectId| catalog_map.contains_key(id) implies
                #[trigger] crate::journal_preload::outgoing(catalog_map,id).subset_of(catalog_map.dom()) by {
                if id!=leaf {
                    assert(old(records)@.contains_key(id));
                    assert(catalog_map[id]==old(records)@[id]);
                    assert(crate::journal_preload::outgoing(old(records)@,id).subset_of(old(records)@.dom()));
                }
            }
        }
    }
    proof {
        if path.len()==0 && fresh_catalog_owner(old(records)@,graph_version,identify) {
            let (directory,state,commit)=choose|directory:ObjectId,state:ObjectId,commit:ObjectId|
                directory!=state && directory!=commit && state!=commit
                && !old(records)@.contains_key(directory) && !old(records)@.contains_key(state) && !old(records)@.contains_key(commit)
                && forall|row:crate::ObjectRecord,id:ObjectId| #[trigger] identify.ensures((&row,),id) ==>
                    (row.contents().0 is Directory ==> id==directory)
                    && (crate::header_graph::structural(row,crate::ObjectKind::PrincipalState,graph_version) ==> id==state)
                    && (crate::header_graph::structural(row,crate::ObjectKind::Commit,graph_version) ==> id==commit);
            let row=choose|row:crate::ObjectRecord| #[trigger] identify.ensures((&row,),leaf)
                && leaf_map==old(records)@.insert(leaf,row);
            assert(row.contents().0 is Directory);
            assert(leaf==directory);
            reveal(fresh_owner_metadata);
            assert(fresh_owner_metadata(catalog_map,graph_version,identify)) by {
                assert(!catalog_map.contains_key(state) && !catalog_map.contains_key(commit));
            }
        }
    }
    proof {
        if path.len()==0 && fresh_selected_catalog(old(records)@,graph_version,identify) {
            let (directory,state,commit)=choose|directory:ObjectId,state:ObjectId,commit:ObjectId|
                directory!=state && directory!=commit && state!=commit
                && !old(records)@.contains_key(directory) && !old(records)@.contains_key(state) && !old(records)@.contains_key(commit)
                && forall|row:crate::ObjectRecord,id:ObjectId| #[trigger] identify.ensures((&row,),id) ==>
                    (row.contents().0 is Directory ==> id==directory)
                    && (owner::selected_metadata(row,graph_version) ==> (row.contents().0 is PrincipalState ==> id==state)
                        && (row.contents().0 is Commit ==> id==commit));
            let row=choose|row:crate::ObjectRecord| #[trigger] identify.ensures((&row,),leaf)
                && leaf_map==old(records)@.insert(leaf,row);
            assert(row.contents().0 is Directory);
            assert(leaf==directory);
            reveal(owner::fresh_selected_metadata);
            assert(owner::fresh_selected_metadata(catalog_map,graph_version,identify)) by {
                assert(!catalog_map.contains_key(state) && !catalog_map.contains_key(commit));
            }
        }
    }
    let commit=stage_owner_content_root(records,graph_version,catalog,components,prior,predecessor,identify).ok()?;
    proof {
        reveal(owner_layout);
        if path.len()==0 && components.len()==0 {
            let (state,edge)=choose|state:ObjectId,edge:crate::ObjectReference|
                final(records)@.contains_key(state)
                && crate::header_graph::structural(final(records)@[state],crate::ObjectKind::PrincipalState,graph_version)
                && crate::header_graph::state_edge(final(records)@[commit])==Some(edge)
                && edge.fields()==(b"state"@,state,crate::ReferenceKind::Owns)
                && final(records)@[state].contents().3.len()==1
                && final(records)@[state].contents().3[0].fields()==(b"content"@,catalog,crate::ReferenceKind::Owns);
            assert(catalog==leaf);
            reveal(single_leaf_owner);
            assert(single_leaf_owner(final(records)@,commit,name,file));
        }
        if path.len()==0 {
            assert forall|id:ObjectId| final(records)@.contains_key(id) && !old(records)@.contains_key(id)
                implies identify.ensures((&(#[trigger] final(records)@[id]),),id)
                    && (final(records)@[id].contents().0 is Directory || final(records)@[id].contents().0 is PrincipalState
                        || final(records)@[id].contents().0 is Commit) by {
                if catalog_map.contains_key(id) {
                    assert(id==leaf);
                    assert(final(records)@[id]==leaf_map[leaf]);
                }
            }
        }
        if path.len()==0 && components.len()==0 && prior.len()==0 {
            assert forall|id:ObjectId| final(records)@.contains_key(id) && !old(records)@.contains_key(id) implies {
                let row=#[trigger] final(records)@[id];
                &&& row.contents().2.len()<=17+vstd::utf8::encode_utf8(name.spelling()).len()
                &&& row.contents().3.len()<=2 && crate::ObjectRecord::labels_ordered(row.contents().3)
                &&& forall|j:int| 0<=j<row.contents().3.len() ==> (#[trigger] row.contents().3[j]).fields().0.len()<=7
            } by {
                if catalog_map.contains_key(id) {
                    assert(id==leaf);
                    assert(final(records)@[id]==leaf_map[leaf]);
                }
            }
        }
        if path.len()==0 && components.len()==0 && prior.len()==0 && predecessor.is_some()
            && old(records)@.contains_key(file) && fresh_selected_catalog(old(records)@,graph_version,identify) {
            let (directory,state,commit_id)=choose|directory:ObjectId,state:ObjectId,commit_id:ObjectId|
                directory!=state && directory!=commit_id && state!=commit_id
                && !old(records)@.contains_key(directory) && !old(records)@.contains_key(state) && !old(records)@.contains_key(commit_id)
                && forall|row:crate::ObjectRecord,id:ObjectId| #[trigger] identify.ensures((&row,),id) ==>
                    (row.contents().0 is Directory ==> id==directory)
                    && (owner::selected_metadata(row,graph_version) ==> (row.contents().0 is PrincipalState ==> id==state)
                        && (row.contents().0 is Commit ==> id==commit_id));
            assert(identify.ensures((&leaf_map[leaf],),leaf));
            assert(leaf==directory);
            assert(catalog_map==leaf_map);
            reveal_with_fuel(crate::closure_walk::children,2);
            assert(crate::closure_walk::children(leaf_map[leaf].contents().3)==Set::empty().insert(file));
            assert forall|initial_rank:Map<ObjectId,nat>,bound:nat| #[trigger] rank::ranked_records(old(records)@,initial_rank,bound)
                implies exists|next:Map<ObjectId,nat>| #[trigger] rank::ranked_records(final(records)@,next,bound+3) by {
                let leaf_rank=rank::insert(old(records)@,leaf_map,leaf,leaf_map[leaf],initial_rank,bound);
                assert(owner::fresh_selected_metadata(catalog_map,graph_version,identify));
                let leaf_bound: nat=bound+1;
                assert(rank::ranked_records(catalog_map,leaf_rank,leaf_bound));
                assert(catalog_map.contains_key(catalog));
                assert(exists|next:Map<ObjectId,nat>| #[trigger] rank::ranked_records(final(records)@,next,leaf_bound+2));
                let next=choose|next:Map<ObjectId,nat>| #[trigger] rank::ranked_records(final(records)@,next,leaf_bound+2);
                assert(rank::ranked_records(final(records)@,next,bound+3));
            }
        }
        extend_catalog_path(catalog_map,final(records)@,name,catalog,leaf,hops);
        assert(final(records)@.contains_key(leaf));
        assert(crate::hosted_catalog_charge::catalog_leaf_file(final(records)@[leaf],name,file));
        assert forall|root:crate::RootState| root.commit==commit implies
            owner_file(final(records)@,root,name,file) by {
            constructed_owner_file(final(records)@,root,name,catalog,leaf,file,hops);
        }
        assert forall|id:ObjectId| old(records)@.contains_key(id) implies
            final(records)@.contains_key(id) && final(records)@[id]==old(records)@[id] by {}
    }
    Some(commit)
}

pub(crate) use super::record_construction::{row_totals,compute_tree_totals};

/// Fully compute the tree's header totals from its rows before constructing
/// the immutable record. Canonical slot labels are generated internally;
/// construction refuses exactly when a computed total overflows.
pub(crate) fn construct_computed_tree(
    version:ObjectFormatVersion,children:&[ObjectId],rows:&[(u64,u64)],
) -> (out:Option<(crate::ObjectRecord,u64,u64)>)
    requires children.len()==rows.len(),children.len()<=child_range::FANOUT,
    ensures out.is_some()==(row_totals(rows@,rows.len() as int).0<=u64::MAX
            && row_totals(rows@,rows.len() as int).1<=u64::MAX),
        out matches Some((record,logical,chunks)) ==> {
        &&& logical==row_totals(rows@,rows.len() as int).0
        &&& chunks==row_totals(rows@,rows.len() as int).1
        &&& record.contents().0==crate::ObjectKind::ChunkTree
        &&& record.contents().3.len()==children.len()
        &&& forall|i:int| 0<=i<children.len() ==> (#[trigger] record.contents().3[i]).fields().1==children@[i]
        &&& record.contents().2==seq![(rows.len()%256) as u8,(rows.len()/256) as u8]
            +vstd::bytes::spec_u64_to_le_bytes(logical)
            +vstd::bytes::spec_u64_to_le_bytes(chunks)+tree_rows_wire(rows@,rows.len() as int)
    },
{
    let (logical,chunks)=compute_tree_totals(rows)?;
    let record=construct_staged_tree(version,children,rows,logical,chunks)?;
    Some((record,logical,chunks))
}

/// Compute, construct and intern one complete packed node. The resulting
/// identity carries the concatenated bytes and computed row totals together.
pub(crate) fn stage_computed_tree<F>(
    records:&mut std::collections::BTreeMap<ObjectId,crate::ObjectRecord>,
    version:ObjectFormatVersion,children:&[ObjectId],rows:&[(u64,u64)],
    Ghost(parts):Ghost<Seq<Seq<u8>>>,Ghost(depth):Ghost<nat>,identify:F,
) -> (out:Option<(ObjectId,u64,u64)>)
    where F:FnOnce(&crate::ObjectRecord)->ObjectId,
    requires vstd::std_specs::btree::btree_map_inv(old(records)),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_eq::obeys_concrete_eq::<crate::ObjectRecord>(),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
        children.len()==rows.len(),children.len()<=child_range::FANOUT,
        parts.len()==children.len(),depth>0,
        forall|i:int| 0<=i<children.len() ==>
            #[trigger] complete(old(records)@,children@[i],(depth-1) as nat),
        forall|i:int| 0<=i<children.len() ==>
            content_bytes(old(records)@,children@[i],(depth-1) as nat)==(#[trigger] parts[i]),
    ensures vstd::std_specs::btree::btree_map_inv(final(records)),
        out.is_none() ==> final(records)@==old(records)@,
        out.is_none() ==> row_totals(rows@,rows.len() as int).0>u64::MAX
            || row_totals(rows@,rows.len() as int).1>u64::MAX
            || exists|id:ObjectId,record:crate::ObjectRecord| old(records)@.contains_key(id)
                && #[trigger] identify.ensures((&record,),id) && old(records)@[id]!=record,
        out matches Some((tree,logical,chunks)) ==> complete(final(records)@,tree,depth)
            && content_bytes(final(records)@,tree,depth)==concatenated(parts,parts.len() as int)
            && logical==row_totals(rows@,rows.len() as int).0
            && chunks==row_totals(rows@,rows.len() as int).1,
        forall|id:ObjectId| #[trigger] old(records)@.contains_key(id) ==>
            final(records)@.contains_key(id) && final(records)@[id]==old(records)@[id],
{
    let (logical,chunks)=compute_tree_totals(rows)?;
    let result=stage_constructed_tree(records,version,children,rows,logical,chunks,
        Ghost(parts),Ghost(depth),identify);
    let tree=match result {
        Some(Ok(tree))=>tree,
        Some(Err(id))=>{
            assert(old(records)@.contains_key(id));
            return None;
        },
        None=>{assert(false);unreached()},
    };
    Some((tree,logical,chunks))
}

/// Child row lengths agree with the bytes being packed, so the parent's
/// computed logical length is derived from concatenation rather than supplied.
pub(crate) proof fn packed_length(rows:Seq<(u64,u64)>,parts:Seq<Seq<u8>>,n:int)
    requires rows.len()==parts.len(),0<=n<=rows.len(),
        forall|i:int| 0<=i<rows.len() ==> (#[trigger] parts[i]).len()==rows[i].0,
    ensures concatenated(parts,n).len()==row_totals(rows,n).0,
    decreases n,
{
    if n>0 {packed_length(rows,parts,n-1);}
}

/// Completed construction entails the owning-edge topology used by preload.
pub(crate) proof fn constructed_owning_tree(
    records:Map<ObjectId,crate::ObjectRecord>,id:ObjectId,depth:nat,
)
    requires complete(records,id,depth),
    ensures super::recovery::owning_tree(records,id,depth),
    decreases depth,
{
    reveal_with_fuel(complete,1);
    if depth>0 {
        assert forall|i:int| 0<=i<records[id].contents().3.len() implies
            (#[trigger] records[id].contents().3[i]).fields().2 is Owns
            && super::recovery::owning_tree(records,records[id].contents().3[i].fields().1,(depth-1) as nat) by {
            constructed_owning_tree(records,records[id].contents().3[i].fields().1,(depth-1) as nat);
        }
    }
    super::recovery::build_owning_tree(records,id,depth);
}

}
