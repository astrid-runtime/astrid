//! Read content bytes from the same physical arena that backs cold recovery.
use crate::{ObjectId,ObjectFormatVersion,child_range,chunk_range};
use vstd::prelude::*;

verus! {
/// Byte interpretation of retained content, preserving reference order.
pub(crate) closed spec fn content_bytes(records:Map<ObjectId,crate::ObjectRecord>,id:ObjectId,depth:nat) -> Seq<u8>
    decreases 2*depth+1,0int,
{
    if !records.contains_key(id) { Seq::empty() }
    else if depth == 0 { records[id].contents().2 }
    else { child_bytes(records,records[id].contents().3,(depth-1) as nat,records[id].contents().3.len() as int) }
}

pub(crate) closed spec fn child_bytes(records:Map<ObjectId,crate::ObjectRecord>,refs:Seq<crate::ObjectReference>,depth:nat,n:int) -> Seq<u8>
    decreases 2*depth+2,n+1,
{
    if n <= 0 || n > refs.len() { Seq::empty() }
    else { child_bytes(records,refs,depth,n-1) + content_bytes(records,refs[n-1].fields().1,depth) }
}

pub(crate) closed spec fn file_bytes(records:Map<ObjectId,crate::ObjectRecord>,file:ObjectId,bytes:Seq<u8>) -> bool {
    &&& records.contains_key(file)
    &&& exists|header:crate::file_wire::Header| header.wire() == records[file].contents().2
        && bytes.len() == header.logical
        && if header.logical == 0 { bytes.len() == 0 }
            else { exists|depth:nat| header.chunks <= child_range::tier_capacity(depth)
                && (depth == 0 || child_range::tier_capacity((depth-1) as nat) < header.chunks)
                && records[file].contents().3.len() == 1
                && bytes == content_bytes(records,records[file].contents().3[0].fields().1,depth) }
}

pub(crate) open spec fn owner_catalog(records:Map<ObjectId,crate::ObjectRecord>,root:crate::RootState,catalog:ObjectId) -> bool {
    records.contains_key(root.commit)
    && exists|state_id:ObjectId,i:int| records.contains_key(state_id)
        && (crate::header_graph::state_edge(records[root.commit]) matches Some(edge)
            && edge.fields() == (b"state"@,state_id,crate::ReferenceKind::Owns))
        && 0 <= i < records[state_id].contents().3.len()
        && records[state_id].contents().3[i].fields() == (b"content"@,catalog,crate::ReferenceKind::Owns)
}

proof fn same_selected_fields(a:Seq<crate::ObjectReference>,b:Seq<crate::ObjectReference>,label:Seq<u8>,lo:int,hi:int)
    requires a.len()==b.len(), 0 <= lo <= hi <= a.len(),
        forall|k:int| 0 <= k < a.len() ==> (#[trigger] a[k]).fields() == (#[trigger] b[k]).fields(),
    ensures match crate::reference_lookup::selected(a,label,lo,hi) {
        Some(edge) => crate::reference_lookup::selected(b,label,lo,hi) matches Some(other) && edge.fields()==other.fields(),
        None => crate::reference_lookup::selected(b,label,lo,hi).is_none(),
    },
    decreases hi-lo,
{
    if lo < hi {
        let mid = lo + (hi-lo)/2;
        if a[mid].fields().0 != label {
            if crate::ObjectRecord::label_before(a[mid].fields().0,label) {
                same_selected_fields(a,b,label,mid+1,hi);
            } else { same_selected_fields(a,b,label,lo,mid); }
        }
    }
}

proof fn same_child_bytes(records:Map<ObjectId,crate::ObjectRecord>,a:Seq<crate::ObjectReference>,b:Seq<crate::ObjectReference>,depth:nat,n:int)
    requires a.len()==b.len(),0 <= n <= a.len(),
        forall|k:int| 0 <= k < a.len() ==> (#[trigger] a[k]).fields()==(#[trigger] b[k]).fields(),
    ensures child_bytes(records,a,depth,n)==child_bytes(records,b,depth,n),
    decreases n,
{
    reveal_with_fuel(child_bytes,1);
    if n > 0 { same_child_bytes(records,a,b,depth,n-1); }
}

pub(crate) closed spec fn catalog_path(records:Map<ObjectId,crate::ObjectRecord>,name:&crate::ContentName,catalog:ObjectId,leaf:ObjectId,hops:Seq<crate::hosted_catalog_charge::BranchHop>) -> bool {
    &&& super::retained_path_ids(records,catalog,leaf,hops)
    &&& forall|i:int| 0 <= i < hops.len() ==> {
        let hop = #[trigger] hops[i];
        &&& (i > 0 ==> hops[i-1].2 == hop.0 && hops[i-1].1 < hop.1)
        &&& exists|row:crate::ObjectRecord| row.same_contents(&records[hop.0])
            && crate::hosted_catalog_charge::catalog_route(row,name,hop.2)
            && hop.1 == vstd::bytes::spec_u64_from_le_bytes(row.contents().2.subrange(1,9))
    }
}

pub(crate) closed spec fn owner_file(records:Map<ObjectId,crate::ObjectRecord>,root:crate::RootState,name:&crate::ContentName,file:ObjectId) -> bool {
    exists|catalog:ObjectId,leaf:ObjectId,hops:Seq<crate::hosted_catalog_charge::BranchHop>|
        owner_catalog(records,root,catalog)
        && catalog_path(records,name,catalog,leaf,hops)
        && records.contains_key(leaf)
        && crate::hosted_catalog_charge::catalog_leaf_file(records[leaf],name,file)
}

#[verifier::spinoff_prover]
proof fn retain_catalog_path<F>(fetch:F,owner:&u64,name:&crate::ContentName,root:ObjectId,leaf:ObjectId,
    hops:Seq<crate::hosted_catalog_charge::BranchHop>,records:Map<ObjectId,crate::ObjectRecord>)
    where F:Fn(&u64,ObjectId)->Result<Option<crate::ObjectRecord>,()>,
    requires crate::hosted_catalog_charge::fetched_catalog_path(fetch,owner,name,root,leaf,hops),
        forall|id:ObjectId,row:crate::ObjectRecord| #[trigger] fetch.ensures((owner,id),Ok(Some(row))) ==>
            records.contains_key(id) && row.same_contents(&records[id]),
    ensures catalog_path(records,name,root,leaf,hops),
{
    crate::hosted_catalog_charge::fetched_path_records(fetch,owner,name,root,leaf,hops,records);
    assert forall|i:int| 0 <= i < hops.len() implies records.contains_key((#[trigger] hops[i]).0) by {};
    assert(super::retained_path_ids(records,root,leaf,hops));
    reveal(catalog_path);
    crate::hosted_catalog_charge::fetched_path_topology(fetch,owner,name,root,leaf,hops);
    assert forall|i:int| 0 <= i < hops.len() implies {
        let hop = #[trigger] hops[i];
        (i > 0 ==> hops[i-1].2 == hop.0 && hops[i-1].1 < hop.1)
        && exists|row:crate::ObjectRecord| row.same_contents(&records[hop.0])
            && crate::hosted_catalog_charge::catalog_route(row,name,hop.2)
            && hop.1 == vstd::bytes::spec_u64_from_le_bytes(row.contents().2.subrange(1,9))
    } by {
        let hop = hops[i];
        let row = choose|row:crate::ObjectRecord|
            #[trigger] fetch.ensures((owner,hop.0),Ok(Some(row)))
            && row.same_contents(&records[hop.0])
            && crate::hosted_catalog_charge::catalog_route(row,name,hop.2)
            && hop.1 == vstd::bytes::spec_u64_from_le_bytes(row.contents().2.subrange(1,9));
        assert(row.same_contents(&records[hop.0]));
        assert(crate::hosted_catalog_charge::catalog_route(row,name,hop.2));
        assert(exists|r:crate::ObjectRecord| r.same_contents(&records[hop.0])
            && crate::hosted_catalog_charge::catalog_route(r,name,hop.2));
        if i > 0 {
            assert(hops[i-1].2 == hop.0 && hops[i-1].1 < hop.1);
        }
    };
}

/// Select content from the state recovered for this owner, rather than a
/// catalog callback supplied independently of the retained records.
#[verifier::spinoff_prover]
fn retained_catalog_root<M,H,I>(
    recovered:&crate::hosted_recovered_roots::Loaded<u64>,
    reader:&crate::read_admission::Reader<M>,
    index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    owner:&u64,version:ObjectFormatVersion,
    format:crate::indexed_frame::Format,hash:H,identify:I,
) -> (out:Option<ObjectId>)
    where M:crate::positional_read::Media,
        H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,
    requires crate::hosted_recovered_roots::retained(recovered,reader.file.image(),index@,format.scheme),
        vstd::std_specs::btree::btree_map_inv(index),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
    ensures out matches Some(id) ==> recovered.history@.contains_key(*owner)
        && owner_catalog(recovered.records@,recovered.history@[*owner].0,id),
{
    let graph = super::cold_graph_from_arena(recovered,owner,version,reader,index,format,hash,identify)?;
    let refs = graph.state.references();
    let mut i = 0usize;
    while i < refs.len()
        invariant i <= refs.len(), refs@ == graph.state.contents().3,
            recovered.history@.contains_key(*owner),
            recovered.records@.contains_key(graph.state_id),
            graph.state.same_contents(&recovered.records@[graph.state_id]),
            crate::header_graph::state_edge(*graph.commit) matches Some(edge)
                && edge.fields() == (b"state"@,graph.state_id,crate::ReferenceKind::Owns),
            recovered.records@.contains_key(recovered.history@[*owner].0.commit),
            graph.commit.same_contents(&recovered.records@[recovered.history@[*owner].0.commit]),
        decreases refs.len()-i,
    {
        let edge = &refs[i];
        if edge.label_bytes() == b"content" {
            if !matches!(edge.kind(),crate::ReferenceKind::Owns) { return None; }
            let target = edge.target();
            proof {
                assert(graph.state.contents().3[i as int].fields() == (b"content"@,target,crate::ReferenceKind::Owns));
                assert(recovered.records@[graph.state_id].contents().3[i as int].fields() == (b"content"@,target,crate::ReferenceKind::Owns));
                same_selected_fields(graph.commit.contents().3,recovered.records@[recovered.history@[*owner].0.commit].contents().3,b"state"@,0,graph.commit.contents().3.len() as int);
                assert(owner_catalog(recovered.records@,recovered.history@[*owner].0,target));
            }
            return Some(target);
        }
        i += 1;
    }
    None
}

/// Keep the physical read and owned-record copy behind a checked contract.
#[verifier::spinoff_prover]
fn retained_owned_record<M,H,I>(
    recovered:&crate::hosted_recovered_roots::Loaded<u64>,reader:&crate::read_admission::Reader<M>,
    index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,owner:&u64,id:ObjectId,
    format:crate::indexed_frame::Format,hash:H,identify:I,
) -> (out:Result<Option<crate::ObjectRecord>,()>)
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,
    requires crate::hosted_recovered_roots::retained(recovered,reader.file.image(),index@,format.scheme),
        vstd::std_specs::btree::btree_map_inv(index),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
    ensures out matches Ok(Some(row)) ==> recovered.records@.contains_key(id)
        && row.same_contents(&recovered.records@[id]),
{
    if !recovered.records.contains_key(&id) || !index.contains_key(&id) { return Ok(None); }
    match crate::hosted_recovered_roots::cold_read_retained(recovered,reader,index,owner,id,format,hash,identify) {
        Ok(Some(row)) => {
            let copy = row.owned_record();
            proof {
                assert forall|i:int| 0 <= i < copy.contents().3.len() implies
                    (#[trigger] copy.contents().3[i]).fields() == recovered.records@[id].contents().3[i].fields() by {
                    assert(copy.contents().3[i].fields() == row.contents().3[i].fields());
                };
                assert(copy.same_contents(&recovered.records@[id]));
            }
            Ok(Some(copy))
        },
        Ok(None) => Ok(None),
        Err(_) => Err(()),
    }
}

#[verifier::spinoff_prover]
proof fn retained_lookup_result<F>(fetch:F,owner:&u64,name:&crate::ContentName,catalog:ObjectId,leaf:ObjectId,file:ObjectId,
    records:Map<ObjectId,crate::ObjectRecord>) -> (hops:Seq<crate::hosted_catalog_charge::BranchHop>)
    where F:Fn(&u64,ObjectId)->Result<Option<crate::ObjectRecord>,()>,
    requires forall|id:ObjectId,row:crate::ObjectRecord| #[trigger] fetch.ensures((owner,id),Ok(Some(row))) ==>
            records.contains_key(id) && row.same_contents(&records[id]),
        exists|row:crate::ObjectRecord| #[trigger] fetch.ensures((owner,leaf),Ok(Some(row)))
            && crate::hosted_catalog_charge::catalog_leaf_file(row,name,file),
        exists|hops:Seq<crate::hosted_catalog_charge::BranchHop>|
            #[trigger] crate::hosted_catalog_charge::fetched_catalog_path(fetch,owner,name,catalog,leaf,hops),
    ensures records.contains_key(leaf),crate::hosted_catalog_charge::catalog_leaf_file(records[leaf],name,file),
        catalog_path(records,name,catalog,leaf,hops),
{
    let row = choose|row:crate::ObjectRecord| #[trigger] fetch.ensures((owner,leaf),Ok(Some(row)))
        && crate::hosted_catalog_charge::catalog_leaf_file(row,name,file);
    assert(row.same_contents(&records[leaf]));
    let hops = choose|hops:Seq<crate::hosted_catalog_charge::BranchHop>|
        #[trigger] crate::hosted_catalog_charge::fetched_catalog_path(fetch,owner,name,catalog,leaf,hops);
    retain_catalog_path(fetch,owner,name,catalog,leaf,hops,records);
    assert(catalog_path(records,name,catalog,leaf,hops));
    assert(exists|h:Seq<crate::hosted_catalog_charge::BranchHop>| catalog_path(records,name,catalog,leaf,h));
    assert(crate::hosted_catalog_charge::catalog_leaf_file(records[leaf],name,file));
    hops
}

/// Resolve the actual lookup through a provider bound to the retained records.
#[verifier::spinoff_prover]
fn lookup_retained_file<F,D>(records:Ghost<Map<ObjectId,crate::ObjectRecord>>,owner:&u64,name:&crate::ContentName,catalog:ObjectId,fetch:F,decode:D)
    -> (out:Option<(ObjectId,ObjectId,Ghost<Seq<crate::hosted_catalog_charge::BranchHop>>)>)
    where F:Fn(&u64,ObjectId)->Result<Option<crate::ObjectRecord>,()>+Copy,
        D:Fn(&[u8])->Option<crate::ContentName>+Copy,
    requires forall|id:ObjectId| #[trigger] fetch.requires((owner,id)),
        forall|id:ObjectId,row:crate::ObjectRecord| #[trigger] fetch.ensures((owner,id),Ok(Some(row))) ==>
            records@.contains_key(id) && row.same_contents(&records@[id]),
        forall|b:&[u8]| #[trigger] decode.requires((b,)),
        forall|b:&[u8],key:crate::ContentName| #[trigger] decode.ensures((b,),Some(key)) ==>
            vstd::utf8::encode_utf8(key.spelling()) == b@,
    ensures out matches Some((leaf,file,path)) ==> records@.contains_key(leaf)
        && crate::hosted_catalog_charge::catalog_leaf_file(records@[leaf],name,file)
        && catalog_path(records@,name,catalog,leaf,path@),
{
    let (leaf,file) = crate::hosted_catalog_charge::catalog_lookup_from_scoped_records(owner,catalog,name,fetch,decode)?;
    assert(exists|row:crate::ObjectRecord| #[trigger] fetch.ensures((owner,leaf),Ok(Some(row)))
        && crate::hosted_catalog_charge::catalog_leaf_file(row,name,file)) by {};
    let ghost hops = retained_lookup_result(fetch,owner,name,catalog,leaf,file,records@);
    Some((leaf,file,Ghost(hops)))
}

/// The catalog traversal fetches only records backed by this cold arena.
#[verifier::spinoff_prover]
pub(super) fn retained_file_identity<M,H,I,D>(
    recovered:&crate::hosted_recovered_roots::Loaded<u64>,
    reader:&crate::read_admission::Reader<M>,
    index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    owner:&u64,name:&crate::ContentName,version:ObjectFormatVersion,
    format:crate::indexed_frame::Format,hash:H,identify:I,decode:D,
) -> (out:Option<(ObjectId,ObjectId,ObjectId,Ghost<Seq<crate::hosted_catalog_charge::BranchHop>>)>)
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
    ensures
        out matches Some((catalog,leaf,file,path)) ==> recovered.history@.contains_key(*owner),
        out matches Some((catalog,leaf,file,path)) ==> owner_catalog(recovered.records@,recovered.history@[*owner].0,catalog),
        out matches Some((catalog,leaf,file,path)) ==> recovered.records@.contains_key(leaf),
        out matches Some((catalog,leaf,file,path)) ==> catalog_path(recovered.records@,name,catalog,leaf,path@),
        out matches Some((catalog,leaf,file,path)) ==>
            crate::hosted_catalog_charge::catalog_leaf_file(recovered.records@[leaf],name,file),
{
    let catalog = retained_catalog_root(recovered,reader,index,owner,version,format,hash,identify)?;
    let fetch = |p:&u64,id:ObjectId| -> (out:Result<Option<crate::ObjectRecord>,()>)
        ensures out matches Ok(Some(row)) ==> recovered.records@.contains_key(id)
            && row.same_contents(&recovered.records@[id]),
    {
        retained_owned_record(recovered,reader,index,p,id,format,hash,identify)
    };
    let (leaf,file,path) = lookup_retained_file(Ghost(recovered.records@),owner,name,catalog,fetch,decode)?;
    let ghost hops = path@;
    Some((catalog,leaf,file,Ghost(hops)))
}

/// Traverse a complete content tree in decoded child order. Every terminal
/// payload is read through the selected identity in the retained arena.
#[verifier::spinoff_prover]
fn retained_content_tree<M,H,I>(
    recovered:&crate::hosted_recovered_roots::Loaded<u64>,
    reader:&crate::read_admission::Reader<M>,
    index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    owner:&u64,id:ObjectId,version:ObjectFormatVersion,
    shape:child_range::RangeShape<()>,bounds:(u32,u32),
    format:crate::indexed_frame::Format,hash:H,identify:I,
) -> (out:Option<Vec<u8>>)
    where M:crate::positional_read::Media,
        H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,
    requires crate::hosted_recovered_roots::retained(recovered,reader.file.image(),index@,format.scheme),
        vstd::std_specs::btree::btree_map_inv(index),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
    ensures out matches Some(bytes) ==> bytes.len() == shape.logical_bytes
        && bytes@ == content_bytes(recovered.records@,id,shape.tree_depth as nat),
    decreases shape.tree_depth,
{
    if shape.tree_depth == 0 {
        return retained_chunk_bytes(recovered,reader,index,owner,id,version,shape,bounds,format,hash,identify);
    }
    if !recovered.records.contains_key(&id) || !index.contains_key(&id) { return None; }
    let row = match crate::hosted_recovered_roots::cold_read_retained(recovered,reader,index,owner,id,format,hash,identify) {
        Ok(Some(row)) => row,
        _ => return None,
    };
    let capacity = child_range::tree_capacity(shape.tree_depth-1);
    let children = match child_range::admit_tree(&row,version,&shape,child_range::FANOUT,capacity,bounds) {
        Ok(children) => children,
        Err(_) => return None,
    };
    reveal_with_fuel(child_bytes,1);
    let mut bytes = Vec::new();
    let mut i = 0usize;
    while i < children.len()
        invariant i <= children.len(), shape.tree_depth > 0,
            vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
            crate::hosted_recovered_roots::retained(recovered,reader.file.image(),index@,format.scheme),
            vstd::std_specs::btree::btree_map_inv(index),
            recovered.records@.contains_key(id),
            forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
            forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
            row.same_contents(&recovered.records@[id]),
            children.len() == row.contents().3.len(),
            forall|k:int| 0 <= k < children.len() ==> (#[trigger] children@[k]).0 == row.contents().3[k].fields().1,
            bytes@ == child_bytes(recovered.records@,row.contents().3,(shape.tree_depth-1) as nat,i as int),
        decreases children.len()-i,
    {
        let (child,length,count) = children[i];
        let child_shape = child_range::RangeShape {
            logical_bytes:length,chunk_count:count,tree_depth:shape.tree_depth-1,
            profile:(),ends_file:shape.ends_file && i+1 == children.len(),
        };
        let part = retained_content_tree(recovered,reader,index,owner,child,version,child_shape,bounds,format,hash,identify)?;
        if bytes.len() > usize::MAX - part.len() { return None; }
        let ghost previous = bytes@;
        let mut j = 0usize;
        while j < part.len()
            invariant j <= part.len(), bytes.len() <= usize::MAX - (part.len()-j),
                bytes@ == previous + part@.take(j as int),
            decreases part.len()-j,
        {
            bytes.push(part[j]);
            j += 1;
        }
        assert(bytes@ =~= previous + part@);
        reveal_with_fuel(child_bytes,1);
        i += 1;
    }
    reveal(content_bytes);
    reveal_with_fuel(child_bytes,1);
    proof {
        same_child_bytes(recovered.records@,row.contents().3,recovered.records@[id].contents().3,(shape.tree_depth-1) as nat,row.contents().3.len() as int);
    }
    if bytes.len() as u64 != shape.logical_bytes { return None; }
    Some(bytes)
}

/// Decode the retained file descriptor before selecting its content tree.
#[verifier::spinoff_prover]
pub(super) fn retained_file_bytes<M,H,I>(
    recovered:&crate::hosted_recovered_roots::Loaded<u64>,
    reader:&crate::read_admission::Reader<M>,
    index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    owner:&u64,file:ObjectId,version:ObjectFormatVersion,
    format:crate::indexed_frame::Format,hash:H,identify:I,
) -> (out:Option<Vec<u8>>)
    where M:crate::positional_read::Media,
        H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,
    requires crate::hosted_recovered_roots::retained(recovered,reader.file.image(),index@,format.scheme),
        vstd::std_specs::btree::btree_map_inv(index),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
    ensures out.is_some() ==> recovered.records@.contains_key(file)
        && crate::file_wire::file_record(recovered.records@[file],version)
        && file_bytes(recovered.records@,file,out->Some_0@),
{
    if !recovered.records.contains_key(&file) || !index.contains_key(&file) { return None; }
    let row = match crate::hosted_recovered_roots::cold_read_retained(recovered,reader,index,owner,file,format,hash,identify) {
        Ok(Some(row)) => row,
        _ => return None,
    };
    let ghost retained_record = recovered.records@[file];
    let profile = |minimum:u32,average:u32,maximum:u32,seed:u64| -> (out:Result<(u32,u32),u8>) {
        if minimum < 64 || minimum > 1_048_576 || average < 256 || average > 4_194_304
            || maximum < 1024 || maximum > 16_777_216 || minimum >= average || average >= maximum
            || (average & average.wrapping_sub(1)) != 0 { Err(0) }
        else { Ok((minimum,maximum)) }
    };
    let (bounds,length,count,content) = match crate::file_wire::parse(&row,version,profile) {
        Ok(decoded) => decoded,
        Err(_) => return None,
    };
    assert(crate::file_wire::file_record(recovered.records@[file],version));
    let ghost header = choose|h:crate::file_wire::Header| #[trigger] h.wire() == row.contents().2
        && h.logical == length && h.chunks == count;
    let Some(content) = content else {
        let bytes = Vec::new();
        reveal(file_bytes);
        assert(file_bytes(recovered.records@,file,bytes@));
        return Some(bytes);
    };
    let (depth,_) = child_range::canonical_tiers(count);
    assert(recovered.records@[file].contents().3[0].fields().1 == content);
    assert(header.chunks <= child_range::tier_capacity(depth as nat));
    assert(depth == 0 || child_range::tier_capacity((depth-1) as nat) < header.chunks);
    let shape = child_range::RangeShape {
        logical_bytes:length,chunk_count:count,tree_depth:depth,profile:(),ends_file:true,
    };
    let bytes = retained_content_tree(recovered,reader,index,owner,content,version,shape,bounds,format,hash,identify)?;
    proof {
        assert(header.wire() == retained_record.contents().2);
        assert(bytes@ == content_bytes(recovered.records@,content,depth as nat));
        assert(exists|d:nat| header.chunks <= child_range::tier_capacity(d)
            && (d == 0 || child_range::tier_capacity((d-1) as nat) < header.chunks)
            && bytes@ == content_bytes(recovered.records@,retained_record.contents().3[0].fields().1,d));
        reveal(file_bytes);
        assert(file_bytes(recovered.records@,file,bytes@));
    }
    Some(bytes)
}

/// Recover a named file and then its content using one retained arena view.
#[verifier::spinoff_prover]
pub(crate) fn recover_named_file<M,H,I,D>(
    recovered:&crate::hosted_recovered_roots::Loaded<u64>,
    reader:&crate::read_admission::Reader<M>,
    index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    owner:&u64,name:&crate::ContentName,version:ObjectFormatVersion,
    format:crate::indexed_frame::Format,hash:H,identify:I,decode:D,
) -> (out:Option<(ObjectId,Vec<u8>)>)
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
    ensures out matches Some((file,bytes)) ==> file_bytes(recovered.records@,file,bytes@),
        out matches Some((file,bytes)) ==> recovered.history@.contains_key(*owner)
            && owner_file(recovered.records@,recovered.history@[*owner].0,name,file),
        out matches Some((file,bytes)) ==> (exists|leaf:ObjectId|
            recovered.records@.contains_key(leaf)
            && crate::hosted_catalog_charge::catalog_leaf_file(recovered.records@[leaf],name,file)),
{
    let (catalog,leaf,file,path) = retained_file_identity(recovered,reader,index,owner,name,version,format,hash,identify,decode)?;
    let bytes = retained_file_bytes(recovered,reader,index,owner,file,version,format,hash,identify)?;
    assert(catalog_path(recovered.records@,name,catalog,leaf,path@));
    reveal(owner_file);
    assert(owner_file(recovered.records@,recovered.history@[*owner].0,name,file));
    Some((file,bytes))
}

/// Admission receives the record read at the selected retained chunk identity.
fn retained_chunk_bytes<M,H,I>(
    recovered:&crate::hosted_recovered_roots::Loaded<u64>,
    reader:&crate::read_admission::Reader<M>,
    index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    owner:&u64,id:ObjectId,version:ObjectFormatVersion,
    shape:child_range::RangeShape<()>,bounds:(u32,u32),
    format:crate::indexed_frame::Format,hash:H,identify:I,
) -> (out:Option<Vec<u8>>)
    where M:crate::positional_read::Media,
        H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,
    requires crate::hosted_recovered_roots::retained(recovered,reader.file.image(),index@,format.scheme),
        vstd::std_specs::btree::btree_map_inv(index),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
    ensures out matches Some(bytes) ==> recovered.records@.contains_key(id)
        && bytes@ == recovered.records@[id].contents().2
        && chunk_range::valid(recovered.records@[id],version,shape.logical_bytes,shape.chunk_count,shape.tree_depth),
{
    if !recovered.records.contains_key(&id) || !index.contains_key(&id) { return None; }
    let row = match crate::hosted_recovered_roots::cold_read_retained(
        recovered,reader,index,owner,id,format,hash,identify,
    ) {
        Ok(Some(row)) => row,
        _ => return None,
    };
    let chunk = match chunk_range::Chunk::admit_range(&row,version,&shape,bounds) {
        Ok(chunk) => chunk,
        Err(_) => return None,
    };
    let source = chunk.bytes();
    let mut bytes = Vec::new();
    let mut i = 0usize;
    while i < source.len()
        invariant i <= source.len(), bytes@ == source@.take(i as int),
        decreases source.len() - i,
    {
        bytes.push(source[i]);
        i += 1;
    }
    assert(bytes@ =~= source@);
    reveal(content_bytes);
    Some(bytes)
}
}
