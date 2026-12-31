//! Read content bytes from the same physical arena that backs cold recovery.
use crate::{ObjectId,ObjectFormatVersion,child_range,chunk_range};
use vstd::prelude::*;

#[path = "../crates/astrid-storage/src/content_dag/record_construction.rs"]
pub(crate) mod record_construction;

#[path = "../crates/astrid-storage/src/content/catalog/record_construction.rs"]
pub(crate) mod catalog_construction;

#[path = "cold_file_content/staging.rs"]
pub(crate) mod staging;
#[path = "cold_file_content/packing.rs"]
pub(crate) mod packing;

#[path = "cold_file_content/journal.rs"]
pub(crate) mod journal;
#[path = "cold_file_content/system_journal.rs"]
pub(crate) mod system_journal;
#[path = "cold_file_content/system_recovery.rs"]
pub(crate) mod system_recovery;
#[path = "cold_file_content/system_point.rs"]
pub(crate) mod system_point;
#[path = "cold_file_content/system_graph.rs"]
pub(crate) mod system_graph;
#[path = "cold_file_content/system_leaf.rs"]
pub(crate) mod system_leaf;
#[path = "cold_file_content/system_encoding.rs"]
pub(crate) mod system_encoding;

#[path = "cold_file_content/media.rs"]
pub(crate) mod media;

#[path = "cold_file_content/persistence.rs"]
pub(crate) mod persistence;

#[path = "cold_file_content/preload_success.rs"]
pub(crate) mod preload_success;

#[path = "cold_file_content/prepared_span.rs"]
pub(crate) mod prepared_span;
#[path = "cold_file_content/prepared_read.rs"]
pub(crate) mod prepared_read;
#[path = "cold_file_content/prepared_preload.rs"]
pub(crate) mod prepared_preload;
#[path = "cold_file_content/supported_named.rs"]
pub(crate) mod supported_named;
#[path = "cold_file_content/encoded_media.rs"]
pub(crate) mod encoded_media;
#[path = "cold_file_content/encoded_restart.rs"]
pub(crate) mod encoded_restart;
#[path = "cold_file_content/constructed_rows.rs"]
pub(crate) mod constructed_rows;
#[path = "cold_file_content/native_metadata.rs"]
pub(crate) mod native_metadata;
#[path = "cold_file_content/native_overwrite.rs"]
pub(crate) mod native_overwrite;
#[path = "cold_file_content/overwrite_system.rs"]
pub(crate) mod overwrite_system;
#[path = "cold_file_content/overwrite_restart.rs"]
pub(crate) mod overwrite_restart;

#[path = "cold_file_content/recovery.rs"]
pub(crate) mod recovery;

#[path = "cold_file_content/pooled.rs"]
pub(crate) mod pooled;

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

/// The staged and recovered observations are tied to identical indexed arena
/// locations. Canonical decoding, rather than an equality adapter premise,
/// establishes their record-content correspondence.
pub(crate) proof fn same_indexed_arena_records(
    image:Seq<u8>,index:Map<ObjectId,crate::ArenaLocation>,scheme:crate::root_wire::Scheme,
    staged:Map<ObjectId,crate::ObjectRecord>,retained:Map<ObjectId,crate::ObjectRecord>,
)
    requires crate::hosted_journal_history::backed_by_arena(image,index,scheme,staged),
        crate::hosted_journal_history::backed_by_arena(image,index,scheme,retained),
    ensures forall|id:ObjectId| staged.contains_key(id) && retained.contains_key(id) ==>
        (#[trigger] staged[id]).same_contents(&retained[id]),
{
    assert forall|id:ObjectId| staged.contains_key(id) && retained.contains_key(id) implies
        (#[trigger] staged[id]).same_contents(&retained[id]) by {
        crate::hosted_journal_history::same_media_record(image,(id,index[id]),scheme,staged[id],retained[id]);
    }
}

/// A physically retained encoder output establishes its indexed backing
/// certificate. The frame interval and index location are append outputs; this
/// lemma does not assume a recovered record or recovered content equality.
pub(crate) proof fn staged_payload_backing(
    image:Seq<u8>,id:ObjectId,location:crate::ArenaLocation,scheme:crate::root_wire::Scheme,
    payload:Seq<u8>,record:crate::ObjectRecord,
)
    requires 40<=payload.len()<=usize::MAX,location.payload_len==payload.len(),
        location.offset as int+52+payload.len()<=image.len(),
        image.subrange(location.offset as int+52,location.offset as int+52+payload.len())==payload,
        payload==crate::recovered_record::encoding(scheme,id,record),
        scheme.algorithm@ != seq![0u8,0u8],scheme.construction@ != seq![0u8,0u8],
        crate::ObjectRecord::labels_ordered(record.contents().3),
    ensures crate::hosted_journal_history::media_record(image,(id,location),scheme,record),
{
    crate::hosted_record_roundtrip::canonical_shape(payload,record,scheme,id);
    crate::hosted_journal_history::certify_media_record(image,(id,location),scheme,record);
}

/// Immutable record preservation carries the ordered byte interpretation from
/// a staging snapshot into its retained snapshot with the same record domain.
pub(crate) proof fn retained_content_bytes(
    staged:Map<ObjectId,crate::ObjectRecord>, retained:Map<ObjectId,crate::ObjectRecord>,
    id:ObjectId, depth:nat,
)
    requires staged.dom() == retained.dom(),
        forall|key:ObjectId| staged.contains_key(key) ==>
            (#[trigger] staged[key]).contents() == retained[key].contents(),
    ensures content_bytes(staged,id,depth) == content_bytes(retained,id,depth),
    decreases 2*depth+1,0int,
{
    reveal_with_fuel(content_bytes,1);
    if staged.contains_key(id) && depth > 0 {
        retained_child_bytes(staged,retained,staged[id].contents().3,
            (depth-1) as nat,staged[id].contents().3.len() as int);
    }
}

pub(crate) proof fn retained_child_bytes(
    staged:Map<ObjectId,crate::ObjectRecord>, retained:Map<ObjectId,crate::ObjectRecord>,
    refs:Seq<crate::ObjectReference>, depth:nat, n:int,
)
    requires staged.dom() == retained.dom(),
        forall|key:ObjectId| staged.contains_key(key) ==>
            (#[trigger] staged[key]).contents() == retained[key].contents(),
    ensures child_bytes(staged,refs,depth,n) == child_bytes(retained,refs,depth,n),
    decreases 2*depth+2,n+1,
{
    reveal_with_fuel(child_bytes,1);
    if 0 < n <= refs.len() {
        retained_child_bytes(staged,retained,refs,depth,n-1);
        retained_content_bytes(staged,retained,refs[n-1].fields().1,depth);
    }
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

/// Only records reached by this interpretation must survive recovery. Extra
/// staged records and unrelated retained owners do not affect selected bytes.
pub(crate) closed spec fn content_preserved(
    staged:Map<ObjectId,crate::ObjectRecord>, retained:Map<ObjectId,crate::ObjectRecord>,
    id:ObjectId,depth:nat,
) -> bool
    decreases 2*depth+1,0int,
{
    staged.contains_key(id) == retained.contains_key(id)
    && (staged.contains_key(id) ==> staged[id].contents() == retained[id].contents()
        && (depth > 0 ==> children_preserved(staged,retained,staged[id].contents().3,
            (depth-1) as nat,staged[id].contents().3.len() as int)))
}

closed spec fn children_preserved(
    staged:Map<ObjectId,crate::ObjectRecord>,retained:Map<ObjectId,crate::ObjectRecord>,
    refs:Seq<crate::ObjectReference>,depth:nat,n:int,
) -> bool
    decreases 2*depth+2,n+1,
{
    0 < n <= refs.len() ==> children_preserved(staged,retained,refs,depth,n-1)
        && content_preserved(staged,retained,refs[n-1].fields().1,depth)
}

pub(crate) proof fn preserved_content_meaning(
    staged:Map<ObjectId,crate::ObjectRecord>,retained:Map<ObjectId,crate::ObjectRecord>,
    id:ObjectId,depth:nat,
)
    requires content_preserved(staged,retained,id,depth),
    ensures content_bytes(staged,id,depth)==content_bytes(retained,id,depth),
    decreases 2*depth+1,0int,
{
    reveal_with_fuel(content_preserved,1);
    reveal_with_fuel(content_bytes,1);
    if staged.contains_key(id) && depth > 0 {
        preserved_children_meaning(staged,retained,staged[id].contents().3,
            (depth-1) as nat,staged[id].contents().3.len() as int);
    }
}

proof fn preserved_children_meaning(
    staged:Map<ObjectId,crate::ObjectRecord>,retained:Map<ObjectId,crate::ObjectRecord>,
    refs:Seq<crate::ObjectReference>,depth:nat,n:int,
)
    requires children_preserved(staged,retained,refs,depth,n),
    ensures child_bytes(staged,refs,depth,n)==child_bytes(retained,refs,depth,n),
    decreases 2*depth+2,n+1,
{
    reveal_with_fuel(children_preserved,1);
    reveal_with_fuel(child_bytes,1);
    if 0 < n <= refs.len() {
        preserved_children_meaning(staged,retained,refs,depth,n-1);
        preserved_content_meaning(staged,retained,refs[n-1].fields().1,depth);
    }
}

/// A file header's logical length and chunk count are fixed by its wire bytes.
proof fn header_lengths_unique(a:crate::file_wire::Header,b:crate::file_wire::Header)
    requires a.wire() == b.wire(),
    ensures a.logical == b.logical, a.chunks == b.chunks,
{
    vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
    assert(a.wire().subrange(24,32) =~= vstd::bytes::spec_u64_to_le_bytes(a.logical));
    assert(b.wire().subrange(24,32) =~= vstd::bytes::spec_u64_to_le_bytes(b.logical));
    assert(a.wire().subrange(32,40) =~= vstd::bytes::spec_u64_to_le_bytes(a.chunks));
    assert(b.wire().subrange(32,40) =~= vstd::bytes::spec_u64_to_le_bytes(b.chunks));
}

proof fn canonical_depth_unique(chunks:u64,a:nat,b:nat)
    requires chunks <= child_range::tier_capacity(a),
        a == 0 || child_range::tier_capacity((a-1) as nat) < chunks,
        chunks <= child_range::tier_capacity(b),
        b == 0 || child_range::tier_capacity((b-1) as nat) < chunks,
    ensures a == b,
{
    assert(a <= 10);
    assert(b <= 10);
}

/// Two successful readers interpreting the same file cannot select different
/// bytes. This is derived from the descriptor and ordered records, not a filter.
pub(crate) proof fn file_bytes_unique(
    records:Map<ObjectId,crate::ObjectRecord>,file:ObjectId,a:Seq<u8>,b:Seq<u8>,
)
    requires file_bytes(records,file,a),file_bytes(records,file,b),
    ensures a == b,
{
    reveal(file_bytes);
    let ah = choose|h:crate::file_wire::Header| h.wire()==records[file].contents().2
        && a.len()==h.logical
        && if h.logical==0 {a.len()==0} else {exists|d:nat|
            h.chunks <= child_range::tier_capacity(d)
            && (d==0 || child_range::tier_capacity((d-1) as nat)<h.chunks)
            && records[file].contents().3.len()==1
            && a==content_bytes(records,records[file].contents().3[0].fields().1,d)};
    let bh = choose|h:crate::file_wire::Header| h.wire()==records[file].contents().2
        && b.len()==h.logical
        && if h.logical==0 {b.len()==0} else {exists|d:nat|
            h.chunks <= child_range::tier_capacity(d)
            && (d==0 || child_range::tier_capacity((d-1) as nat)<h.chunks)
            && records[file].contents().3.len()==1
            && b==content_bytes(records,records[file].contents().3[0].fields().1,d)};
    header_lengths_unique(ah,bh);
    if ah.logical==0 { assert(a =~= b); }
    else {
        let ad = choose|d:nat| ah.chunks <= child_range::tier_capacity(d)
            && (d==0 || child_range::tier_capacity((d-1) as nat)<ah.chunks)
            && a==content_bytes(records,records[file].contents().3[0].fields().1,d);
        let bd = choose|d:nat| bh.chunks <= child_range::tier_capacity(d)
            && (d==0 || child_range::tier_capacity((d-1) as nat)<bh.chunks)
            && b==content_bytes(records,records[file].contents().3[0].fields().1,d);
        canonical_depth_unique(ah.chunks,ad,bd);
    }
}

/// Carry the selected file interpretation through recovery using only its
/// descriptor and reachable content closure, not an equal whole-store snapshot.
pub(crate) proof fn recovered_file_meaning(
    staged:Map<ObjectId,crate::ObjectRecord>,retained:Map<ObjectId,crate::ObjectRecord>,
    file:ObjectId,bytes:Seq<u8>,
)
    requires file_bytes(staged,file,bytes),
        retained.contains_key(file), staged[file].contents()==retained[file].contents(),
        forall|depth:nat| staged[file].contents().3.len()==1 ==>
            #[trigger] content_preserved(staged,retained,
                staged[file].contents().3[0].fields().1,depth),
    ensures file_bytes(retained,file,bytes),
{
    reveal(file_bytes);
    let header = choose|h:crate::file_wire::Header| h.wire()==staged[file].contents().2
        && bytes.len()==h.logical
        && if h.logical==0 {bytes.len()==0} else {exists|d:nat|
            h.chunks<=child_range::tier_capacity(d)
            && (d==0 || child_range::tier_capacity((d-1) as nat)<h.chunks)
            && staged[file].contents().3.len()==1
            && bytes==content_bytes(staged,staged[file].contents().3[0].fields().1,d)};
    if header.logical>0 {
        let depth = choose|d:nat| header.chunks<=child_range::tier_capacity(d)
            && (d==0 || child_range::tier_capacity((d-1) as nat)<header.chunks)
            && bytes==content_bytes(staged,staged[file].contents().3[0].fields().1,d);
        preserved_content_meaning(staged,retained,staged[file].contents().3[0].fields().1,depth);
    }
}

/// Preserve one constructed file at its actual canonical content depth.
/// The witness is produced during construction, not supplied by cold recovery.
pub(crate) proof fn extend_file_at_depth(
    before:Map<ObjectId,crate::ObjectRecord>,after:Map<ObjectId,crate::ObjectRecord>,
    file:ObjectId,bytes:Seq<u8>,header:crate::file_wire::Header,depth:nat,
)
    requires before.contains_key(file),before[file].contents().2==header.wire(),
        bytes.len()==header.logical,header.logical>0,
        before[file].contents().3.len()==1,
        header.chunks<=child_range::tier_capacity(depth),
        depth==0 || child_range::tier_capacity((depth-1) as nat)<header.chunks,
        content_bytes(before,before[file].contents().3[0].fields().1,depth)==bytes,
        staging::complete(before,before[file].contents().3[0].fields().1,depth),
        forall|id:ObjectId| #[trigger] before.contains_key(id) ==>
            after.contains_key(id) && after[id]==before[id],
    ensures file_bytes(after,file,bytes),
{
    assert forall|id:ObjectId| before.contains_key(id) implies after.contains_key(id)
        && after[id].contents()==before[id].contents() by {}
    staging::extend_completed_tree(before,after,before[file].contents().3[0].fields().1,depth);
    staging::staged_file_meaning(after,file,header,bytes,depth);
}

/// Transfer a constructed file's byte meaning without re-reading or accepting
/// a desired byte string from a recovery adapter.
pub(crate) proof fn retained_file_bytes_meaning(
    staged:Map<ObjectId,crate::ObjectRecord>, retained:Map<ObjectId,crate::ObjectRecord>,
    file:ObjectId, bytes:Seq<u8>,
)
    requires staged.dom() == retained.dom(),
        forall|key:ObjectId| staged.contains_key(key) ==>
            (#[trigger] staged[key]).contents() == retained[key].contents(),
        file_bytes(staged,file,bytes),
    ensures file_bytes(retained,file,bytes),
{
    reveal(file_bytes);
    let header = choose|header:crate::file_wire::Header|
        header.wire() == staged[file].contents().2
        && bytes.len() == header.logical
        && if header.logical == 0 { bytes.len() == 0 }
            else { exists|depth:nat| header.chunks <= child_range::tier_capacity(depth)
                && (depth == 0 || child_range::tier_capacity((depth-1) as nat) < header.chunks)
                && staged[file].contents().3.len() == 1
                && bytes == content_bytes(staged,staged[file].contents().3[0].fields().1,depth) };
    if header.logical > 0 {
        let depth = choose|depth:nat| header.chunks <= child_range::tier_capacity(depth)
            && (depth == 0 || child_range::tier_capacity((depth-1) as nat) < header.chunks)
            && staged[file].contents().3.len() == 1
            && bytes == content_bytes(staged,staged[file].contents().3[0].fields().1,depth);
        retained_content_bytes(staged,retained,staged[file].contents().3[0].fields().1,depth);
        assert(bytes == content_bytes(retained,retained[file].contents().3[0].fields().1,depth));
    }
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

/// Staging another immutable record cannot change a previously constructed
/// catalog route. Only the selected branch records need be retained.
pub(crate) proof fn extend_catalog_path(
    before:Map<ObjectId,crate::ObjectRecord>,after:Map<ObjectId,crate::ObjectRecord>,
    name:&crate::ContentName,root:ObjectId,leaf:ObjectId,
    hops:Seq<crate::hosted_catalog_charge::BranchHop>,
)
    requires catalog_path(before,name,root,leaf,hops),
        forall|id:ObjectId| #[trigger] before.contains_key(id) ==>
            after.contains_key(id) && after[id]==before[id],
    ensures catalog_path(after,name,root,leaf,hops),
{
    reveal(catalog_path);
    assert forall|i:int| 0<=i<hops.len() implies after.contains_key((#[trigger] hops[i]).0) by {
        assert(before.contains_key(hops[i].0));
    }
    assert forall|i:int| 0<=i<hops.len() implies {
        let hop=#[trigger] hops[i];
        &&& (i>0 ==> hops[i-1].2==hop.0 && hops[i-1].1<hop.1)
        &&& exists|row:crate::ObjectRecord| row.same_contents(&after[hop.0])
            && crate::hosted_catalog_charge::catalog_route(row,name,hop.2)
            && hop.1==vstd::bytes::spec_u64_from_le_bytes(row.contents().2.subrange(1,9))
    } by {
        assert(before.contains_key(hops[i].0));
        assert(after[hops[i].0]==before[hops[i].0]);
    }
}

/// Prepend one constructed branch to the selected catalog route. The bit
/// ordering is retained from the native descent path used during rebuilding.
pub(crate) proof fn prepend_catalog_branch(
    records:Map<ObjectId,crate::ObjectRecord>,name:&crate::ContentName,
    branch:ObjectId,child:ObjectId,leaf:ObjectId,bit:u64,
    hops:Seq<crate::hosted_catalog_charge::BranchHop>,
)
    requires records.contains_key(branch),
        crate::hosted_catalog_charge::catalog_route(records[branch],name,child),
        bit==vstd::bytes::spec_u64_from_le_bytes(records[branch].contents().2.subrange(1,9)),
        records[branch].contents().2.len()>=9,
        catalog_path(records,name,child,leaf,hops),
        hops.len()>0 ==> bit<hops[0].1,
    ensures catalog_path(records,name,branch,leaf,seq![(branch,bit,child)]+hops),
{
    reveal(catalog_path);
    let combined=seq![(branch,bit,child)]+hops;
    assert forall|i:int| 0<=i<combined.len() implies records.contains_key((#[trigger] combined[i]).0) by {}
    assert(combined[0].0==branch);
    if hops.len()==0 {assert(child==leaf);} else {assert(combined.last().2==hops.last().2);}
    assert forall|i:int| 0<=i<combined.len() implies {
        let hop=#[trigger] combined[i];
        &&& (i>0 ==> combined[i-1].2==hop.0 && combined[i-1].1<hop.1)
        &&& exists|row:crate::ObjectRecord| row.same_contents(&records[hop.0])
            && crate::hosted_catalog_charge::catalog_route(row,name,hop.2)
            && hop.1==vstd::bytes::spec_u64_from_le_bytes(row.contents().2.subrange(1,9))
    } by {
        if i==0 {
            assert(combined[i]==(branch,bit,child));
            let row=records[branch];
            assert(bit==vstd::bytes::spec_u64_from_le_bytes(row.contents().2.subrange(1,9)));
            assert(row.same_contents(&records[branch]));
            assert(crate::hosted_catalog_charge::catalog_route(row,name,child));
            assert(exists|w:crate::ObjectRecord| w.same_contents(&records[combined[i].0])
                && crate::hosted_catalog_charge::catalog_route(w,name,combined[i].2)
                && combined[i].1==vstd::bytes::spec_u64_from_le_bytes(w.contents().2.subrange(1,9))) by {
                assert(row.same_contents(&records[combined[i].0])
                    && crate::hosted_catalog_charge::catalog_route(row,name,combined[i].2)
                    && combined[i].1==vstd::bytes::spec_u64_from_le_bytes(row.contents().2.subrange(1,9)));
            }
        } else {
            assert(combined[i]==hops[i-1]);
            if i==1 {assert(hops[0].0==child);}
            else {assert(combined[i-1]==hops[i-2]);}
            let hop=hops[i-1];
            let row=choose|row:crate::ObjectRecord| row.same_contents(&records[hop.0])
                && crate::hosted_catalog_charge::catalog_route(row,name,hop.2)
                && hop.1==vstd::bytes::spec_u64_from_le_bytes(row.contents().2.subrange(1,9));
            assert(row.same_contents(&records[combined[i].0]));
            assert(exists|w:crate::ObjectRecord| w.same_contents(&records[combined[i].0])
                && crate::hosted_catalog_charge::catalog_route(w,name,combined[i].2)
                && combined[i].1==vstd::bytes::spec_u64_from_le_bytes(w.contents().2.subrange(1,9))) by {
                assert(row.same_contents(&records[combined[i].0]));
            }
        }
        assert(i>0 ==> combined[i-1].2==combined[i].0 && combined[i-1].1<combined[i].1);
    }
}

pub(crate) closed spec fn owner_file(records:Map<ObjectId,crate::ObjectRecord>,root:crate::RootState,name:&crate::ContentName,file:ObjectId) -> bool {
    exists|catalog:ObjectId,leaf:ObjectId,hops:Seq<crate::hosted_catalog_charge::BranchHop>|
        owner_catalog(records,root,catalog)
        && catalog_path(records,name,catalog,leaf,hops)
        && records.contains_key(leaf)
        && crate::hosted_catalog_charge::catalog_leaf_file(records[leaf],name,file)
}

/// Join the constructed owner metadata, rebuilt catalog route and staged leaf
/// into the file-selection predicate consumed by cold recovery.
pub(crate) proof fn constructed_owner_file(
    records:Map<ObjectId,crate::ObjectRecord>,root:crate::RootState,name:&crate::ContentName,
    catalog:ObjectId,leaf:ObjectId,file:ObjectId,
    hops:Seq<crate::hosted_catalog_charge::BranchHop>,
)
    requires owner_catalog(records,root,catalog),catalog_path(records,name,catalog,leaf,hops),
        records.contains_key(leaf),crate::hosted_catalog_charge::catalog_leaf_file(records[leaf],name,file),
    ensures owner_file(records,root,name,file),
{
    reveal(owner_file);
}

/// Immutable retention of a staging snapshot preserves the constructed file
/// selection. A selected-closure projection can invoke this on its own map.
pub(crate) proof fn preserve_constructed_owner_file(
    staged:Map<ObjectId,crate::ObjectRecord>,retained:Map<ObjectId,crate::ObjectRecord>,
    root:crate::RootState,name:&crate::ContentName,catalog:ObjectId,leaf:ObjectId,file:ObjectId,
    hops:Seq<crate::hosted_catalog_charge::BranchHop>,
)
    requires owner_catalog(staged,root,catalog),catalog_path(staged,name,catalog,leaf,hops),
        staged.contains_key(leaf),crate::hosted_catalog_charge::catalog_leaf_file(staged[leaf],name,file),
        forall|id:ObjectId| #[trigger] staged.contains_key(id) ==>
            retained.contains_key(id) && retained[id]==staged[id],
    ensures owner_file(retained,root,name,file),
{
    extend_catalog_path(staged,retained,name,catalog,leaf,hops);
    assert(owner_catalog(retained,root,catalog));
    constructed_owner_file(retained,root,name,catalog,leaf,file,hops);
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
    let resources=crate::indexed_frame::PreparedReads::open(Vec::new());
    let (_,catalog)=pooled::retained_catalog_root(recovered,reader,index,owner,version,format,hash,identify,resources)?;
    Some(catalog)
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
    let resources=crate::indexed_frame::PreparedReads::open(Vec::new());
    let (_,record)=pooled::retained_owned_record(recovered,reader,index,owner,id,format,hash,identify,resources)?;
    Ok(record)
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
    let resources=crate::indexed_frame::PreparedReads::open(Vec::new());
    let (_,catalog,leaf,file,path)=pooled::retained_file_identity(recovered,reader,index,owner,name,version,format,hash,identify,decode,resources)?;
    Some((catalog,leaf,file,path))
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
    let resources=crate::indexed_frame::PreparedReads::open(Vec::new());
    let (_,bytes)=pooled::retained_content_tree(recovered,reader,index,owner,id,version,shape,bounds,format,hash,identify,resources)?;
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
    let resources=crate::indexed_frame::PreparedReads::open(Vec::new());
    let (_,bytes)=pooled::retained_file_bytes(recovered,reader,index,owner,file,version,format,hash,identify,resources)?;
    Some(bytes)
}

/// Recover a named file and then its content using one retained arena view.
#[verifier::spinoff_prover]
pub(crate) fn recover_named_file<M,H,I,D>(
    recovered:&crate::hosted_recovered_roots::Loaded<u64>,
    reader:&crate::read_admission::Reader<M>,
    index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    owner:&u64,name:&crate::ContentName,graph_version:ObjectFormatVersion,version:ObjectFormatVersion,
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
    let resources=crate::indexed_frame::PreparedReads::open(Vec::new());
    let (_,file,bytes)=pooled::recover_named_file(recovered,reader,index,owner,name,graph_version,version,format,hash,identify,decode,resources)?;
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
    let resources=crate::indexed_frame::PreparedReads::open(Vec::new());
    let (_,bytes)=pooled::retained_chunk_bytes(recovered,reader,index,owner,id,version,shape,bounds,format,hash,identify,resources)?;
    Some(bytes)
}

}
