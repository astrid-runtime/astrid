//! Transfer the selected staged graph through the cold reader's owning closure.
use super::*;
use crate::closure_walk::Edge;

#[path = "recovery/selected.rs"]
pub(crate) mod selected;
verus! {
/// Membership of an owning wire edge follows from the actual reference slot.
proof fn owning_member(refs:Seq<crate::ObjectReference>,at:int)
    requires 0<=at<refs.len(),refs[at].fields().2 is Owns,
    ensures crate::closure_walk::children(refs).contains(refs[at].fields().1),
    decreases refs.len(),
{
    reveal_with_fuel(crate::closure_walk::children,1);
    if at>0 {
        owning_member(refs.skip(1),at-1);
        assert(refs.skip(1)[at-1]==refs[at]);
    } else {
        assert(refs.first()==refs[0]);
        assert(<crate::ObjectReference as Edge<ObjectId>>::target(&refs[0])==Some(refs[0].fields().1));
    }
}

/// Cold preload is closed under owning edges. Identical decoding of a parent
/// therefore forces its selected staged child into the cold record table.
pub(crate) proof fn retained_owned_child(
    staged:Map<ObjectId,crate::ObjectRecord>,retained:Map<ObjectId,crate::ObjectRecord>,
    parent:ObjectId,at:int,
)
    requires staged.contains_key(parent),retained.contains_key(parent),
        staged[parent].same_contents(&retained[parent]),
        0<=at<staged[parent].contents().3.len(),
        staged[parent].contents().3[at].fields().2 is Owns,
        crate::journal_preload::closed_on(retained,retained.dom()),
    ensures retained.contains_key(staged[parent].contents().3[at].fields().1),
{
    let refs=retained[parent].contents().3;
    owning_member(refs,at);
    assert(crate::journal_preload::outgoing(retained,parent).subset_of(retained.dom()));
}

/// Content trees contain owning references at every interpreted depth. This
/// structural fact is independent of desired overwrite bytes or cold outputs.
pub(crate) closed spec fn owning_tree(records:Map<ObjectId,crate::ObjectRecord>,id:ObjectId,depth:nat) -> bool
    decreases depth,
{
    records.contains_key(id) && (depth>0 ==> forall|i:int| 0<=i<records[id].contents().3.len() ==>
        (#[trigger] records[id].contents().3[i]).fields().2 is Owns
        && owning_tree(records,records[id].contents().3[i].fields().1,(depth-1) as nat))
}

pub(crate) proof fn build_owning_tree(records:Map<ObjectId,crate::ObjectRecord>,id:ObjectId,depth:nat)
    requires records.contains_key(id),depth>0 ==> forall|i:int| 0<=i<records[id].contents().3.len() ==>
        (#[trigger] records[id].contents().3[i]).fields().2 is Owns
        && owning_tree(records,records[id].contents().3[i].fields().1,(depth-1) as nat),
    ensures owning_tree(records,id,depth),
{ reveal_with_fuel(owning_tree,1); }

/// Prove byte preservation recursively along the cold owning closure. Parent
/// field equality is obtained from the common physical arena, not an adapter.
pub(crate) proof fn recovered_content(
    image:Seq<u8>,index:Map<ObjectId,crate::ArenaLocation>,scheme:crate::root_wire::Scheme,
    staged:Map<ObjectId,crate::ObjectRecord>,retained:Map<ObjectId,crate::ObjectRecord>,
    id:ObjectId,depth:nat,
)
    requires crate::hosted_journal_history::backed_by_arena(image,index,scheme,staged),
        crate::hosted_journal_history::backed_by_arena(image,index,scheme,retained),
        crate::journal_preload::closed_on(retained,retained.dom()),
        owning_tree(staged,id,depth),retained.contains_key(id),
    ensures content_bytes(staged,id,depth)==content_bytes(retained,id,depth),
    decreases depth,
{
    reveal_with_fuel(owning_tree,1);
    same_indexed_arena_records(image,index,scheme,staged,retained);
    assert(staged[id].same_contents(&retained[id]));
    reveal_with_fuel(content_bytes,1);
    if depth>0 {
        let refs=staged[id].contents().3;
        assert forall|i:int| 0<=i<refs.len() implies
            content_bytes(staged,(#[trigger] refs[i]).fields().1,(depth-1) as nat)
                ==content_bytes(retained,refs[i].fields().1,(depth-1) as nat) by {
            retained_owned_child(staged,retained,id,i);
            recovered_content(image,index,scheme,staged,retained,refs[i].fields().1,(depth-1) as nat);
        }
        recovered_children(staged,retained,refs,(depth-1) as nat,refs.len() as int);
        same_child_bytes(retained,refs,retained[id].contents().3,(depth-1) as nat,refs.len() as int);
    }
}

proof fn recovered_children(
    staged:Map<ObjectId,crate::ObjectRecord>,retained:Map<ObjectId,crate::ObjectRecord>,
    refs:Seq<crate::ObjectReference>,depth:nat,n:int,
)
    requires 0<=n<=refs.len(),forall|i:int| 0<=i<refs.len() ==>
        content_bytes(staged,(#[trigger] refs[i]).fields().1,depth)==content_bytes(retained,refs[i].fields().1,depth),
    ensures child_bytes(staged,refs,depth,n)==child_bytes(retained,refs,depth,n),
    decreases n,
{
    reveal_with_fuel(child_bytes,1);
    if n>0 {recovered_children(staged,retained,refs,depth,n-1);}
}
/// The file descriptor and its owning content root were emitted by staging.
/// Cold preload and common arena decoding determine the exact same contents.
pub(crate) proof fn recovered_file_at_depth(
    image:Seq<u8>,index:Map<ObjectId,crate::ArenaLocation>,scheme:crate::root_wire::Scheme,
    staged:Map<ObjectId,crate::ObjectRecord>,retained:Map<ObjectId,crate::ObjectRecord>,
    file:ObjectId,header:crate::file_wire::Header,depth:nat,bytes:Seq<u8>,
)
    requires crate::hosted_journal_history::backed_by_arena(image,index,scheme,staged),
        crate::hosted_journal_history::backed_by_arena(image,index,scheme,retained),
        crate::journal_preload::closed_on(retained,retained.dom()),
        staged.contains_key(file),retained.contains_key(file),
        staged[file].contents().2==header.wire(),bytes.len()==header.logical,header.logical>0,
        staged[file].contents().3.len()==1,staged[file].contents().3[0].fields().2 is Owns,
        staging::complete(staged,staged[file].contents().3[0].fields().1,depth),
        content_bytes(staged,staged[file].contents().3[0].fields().1,depth)==bytes,
        header.chunks<=child_range::tier_capacity(depth),
        depth==0 || child_range::tier_capacity((depth-1) as nat)<header.chunks,
    ensures file_bytes(retained,file,bytes),
{
    same_indexed_arena_records(image,index,scheme,staged,retained);
    assert(staged[file].same_contents(&retained[file]));
    retained_owned_child(staged,retained,file,0);
    let content=staged[file].contents().3[0].fields().1;
    staging::constructed_owning_tree(staged,content,depth);
    recovered_content(image,index,scheme,staged,retained,content,depth);
    staging::staged_file_meaning(retained,file,header,bytes,depth);
}

/// Canonical branch decoding fixes the selected owning target.
proof fn retained_route_child(
    staged:Map<ObjectId,crate::ObjectRecord>,retained:Map<ObjectId,crate::ObjectRecord>,
    branch:ObjectId,name:&crate::ContentName,child:ObjectId,
)
    requires staged.contains_key(branch),retained.contains_key(branch),
        staged[branch].same_contents(&retained[branch]),
        crate::hosted_catalog_charge::catalog_route(staged[branch],name,child),
        crate::journal_preload::closed_on(retained,retained.dom()),
    ensures retained.contains_key(child),
        crate::hosted_catalog_charge::catalog_route(retained[branch],name,child),
{
    let fields=staged[branch].contents();
    let bit=vstd::bytes::spec_u64_from_le_bytes(fields.2.subrange(1,9));
    let key=vstd::utf8::encode_utf8(name.spelling());
    let byte=if bit/8<key.len() {key[(bit/8) as int]} else {0u8};
    if byte & (0x80u8 >> (bit%8) as u8)!=0 {retained_owned_child(staged,retained,branch,1);}
    else {retained_owned_child(staged,retained,branch,0);}
}

proof fn retained_catalog_prefix(
    image:Seq<u8>,index:Map<ObjectId,crate::ArenaLocation>,scheme:crate::root_wire::Scheme,
    staged:Map<ObjectId,crate::ObjectRecord>,retained:Map<ObjectId,crate::ObjectRecord>,
    name:&crate::ContentName,catalog:ObjectId,leaf:ObjectId,
    hops:Seq<crate::hosted_catalog_charge::BranchHop>,n:nat,
)
    requires crate::hosted_journal_history::backed_by_arena(image,index,scheme,staged),
        crate::hosted_journal_history::backed_by_arena(image,index,scheme,retained),
        crate::journal_preload::closed_on(retained,retained.dom()),
        catalog_path(staged,name,catalog,leaf,hops),retained.contains_key(catalog),n<=hops.len(),
    ensures forall|i:int| 0<=i<n ==> retained.contains_key((#[trigger] hops[i]).0)
            && retained.contains_key(hops[i].2),
    decreases n,
{
    reveal(catalog_path);
    if n>0 {
        retained_catalog_prefix(image,index,scheme,staged,retained,name,catalog,leaf,hops,(n-1) as nat);
        let hop=hops[n-1];
        assert(retained.contains_key(hop.0));
        same_indexed_arena_records(image,index,scheme,staged,retained);
        let row=choose|row:crate::ObjectRecord| row.same_contents(&staged[hop.0])
            && crate::hosted_catalog_charge::catalog_route(row,name,hop.2)
            && hop.1==vstd::bytes::spec_u64_from_le_bytes(row.contents().2.subrange(1,9));
        assert(crate::hosted_catalog_charge::catalog_route(staged[hop.0],name,hop.2));
        retained_route_child(staged,retained,hop.0,name,hop.2);
    }
}

/// The selected catalog path survives through physical record correspondence
/// and owning closure, without retaining every unrelated staged record.
pub(crate) proof fn recovered_catalog_path(
    image:Seq<u8>,index:Map<ObjectId,crate::ArenaLocation>,scheme:crate::root_wire::Scheme,
    staged:Map<ObjectId,crate::ObjectRecord>,retained:Map<ObjectId,crate::ObjectRecord>,
    name:&crate::ContentName,catalog:ObjectId,leaf:ObjectId,
    hops:Seq<crate::hosted_catalog_charge::BranchHop>,
)
    requires crate::hosted_journal_history::backed_by_arena(image,index,scheme,staged),
        crate::hosted_journal_history::backed_by_arena(image,index,scheme,retained),
        crate::journal_preload::closed_on(retained,retained.dom()),
        catalog_path(staged,name,catalog,leaf,hops),retained.contains_key(catalog),
    ensures catalog_path(retained,name,catalog,leaf,hops),retained.contains_key(leaf),
{
    retained_catalog_prefix(image,index,scheme,staged,retained,name,catalog,leaf,hops,hops.len());
    same_indexed_arena_records(image,index,scheme,staged,retained);
    reveal(catalog_path);
    assert(super::super::retained_path_ids(retained,catalog,leaf,hops));
    assert forall|i:int| 0<=i<hops.len() implies {
        let hop=#[trigger] hops[i];
        &&& (i>0 ==> hops[i-1].2==hop.0 && hops[i-1].1<hop.1)
        &&& exists|row:crate::ObjectRecord| row.same_contents(&retained[hop.0])
            && crate::hosted_catalog_charge::catalog_route(row,name,hop.2)
            && hop.1==vstd::bytes::spec_u64_from_le_bytes(row.contents().2.subrange(1,9))
    } by {
        let hop=hops[i];
        let row=choose|row:crate::ObjectRecord| row.same_contents(&staged[hop.0])
            && crate::hosted_catalog_charge::catalog_route(row,name,hop.2)
            && hop.1==vstd::bytes::spec_u64_from_le_bytes(row.contents().2.subrange(1,9));
        assert(staged.contains_key(hop.0) && retained.contains_key(hop.0));
        assert(staged[hop.0].same_contents(&retained[hop.0]));
        assert forall|j:int| 0<=j<row.contents().3.len() implies
            (#[trigger] row.contents().3[j]).fields()==retained[hop.0].contents().3[j].fields() by {
            assert(row.contents().3[j].fields()==staged[hop.0].contents().3[j].fields());
        }
        assert(row.same_contents(&retained[hop.0]));
    }
}

proof fn selected_member(refs:Seq<crate::ObjectReference>,label:Seq<u8>,lo:int,hi:int)
    requires 0<=lo<=hi<=refs.len(),
    ensures crate::reference_lookup::selected(refs,label,lo,hi) matches Some(edge) ==> refs.contains(edge),
    decreases hi-lo,
{
    if lo<hi {
        let mid=lo+(hi-lo)/2;
        if refs[mid].fields().0==label {assert(refs.contains(refs[mid]));}
        else if crate::ObjectRecord::label_before(refs[mid].fields().0,label) {selected_member(refs,label,mid+1,hi);}
        else {selected_member(refs,label,lo,mid);}
    }
}

#[verifier::spinoff_prover]
#[verifier::rlimit(30)]
proof fn recovered_owner_catalog(
    image:Seq<u8>,index:Map<ObjectId,crate::ArenaLocation>,scheme:crate::root_wire::Scheme,
    staged:Map<ObjectId,crate::ObjectRecord>,retained:Map<ObjectId,crate::ObjectRecord>,
    root:crate::RootState,catalog:ObjectId,
)
    requires crate::hosted_journal_history::backed_by_arena(image,index,scheme,staged),
        crate::hosted_journal_history::backed_by_arena(image,index,scheme,retained),
        crate::journal_preload::closed_on(retained,retained.dom()),
        owner_catalog(staged,root,catalog),retained.contains_key(root.commit),
    ensures owner_catalog(retained,root,catalog),retained.contains_key(catalog),
{
    let (state,at)=choose|state:ObjectId,at:int| staged.contains_key(state)
        && (crate::header_graph::state_edge(staged[root.commit]) matches Some(edge)
            && edge.fields()==(b"state"@,state,crate::ReferenceKind::Owns))
        && 0<=at<staged[state].contents().3.len()
        && staged[state].contents().3[at].fields()==(b"content"@,catalog,crate::ReferenceKind::Owns);
    same_indexed_arena_records(image,index,scheme,staged,retained);
    let links=staged[root.commit].contents().3;
    let edge=crate::header_graph::state_edge(staged[root.commit]).unwrap();
    selected_member(links,b"state"@,0,links.len() as int);
    let state_at=links.index_of(edge);
    retained_owned_child(staged,retained,root.commit,state_at);
    assert(retained.contains_key(state));
    same_indexed_arena_records(image,index,scheme,staged,retained);
    retained_owned_child(staged,retained,state,at);
    assert(staged[state].same_contents(&retained[state]));
    assert(retained[state].contents().3[at].fields()==(b"content"@,catalog,crate::ReferenceKind::Owns));
    same_selected_fields(links,retained[root.commit].contents().3,b"state"@,0,links.len() as int);
    assert(crate::header_graph::state_edge(retained[root.commit]) matches Some(other)
        && other.fields()==(b"state"@,state,crate::ReferenceKind::Owns));
    assert(exists|sid:ObjectId,i:int| retained.contains_key(sid)
        && (crate::header_graph::state_edge(retained[root.commit]) matches Some(other)
            && other.fields()==(b"state"@,sid,crate::ReferenceKind::Owns))
        && 0<=i<retained[sid].contents().3.len()
        && retained[sid].contents().3[i].fields()==(b"content"@,catalog,crate::ReferenceKind::Owns)) by {
        assert(retained.contains_key(state));
    }
    assert(owner_catalog(retained,root,catalog));
}

/// Follow the publisher-bound commit's state and content edges into the cold
/// table. Journal recovery provides the commit; the arena provides its fields.
#[verifier::spinoff_prover]
#[verifier::rlimit(30)]
pub(crate) proof fn recovered_owner_file(
    image:Seq<u8>,index:Map<ObjectId,crate::ArenaLocation>,scheme:crate::root_wire::Scheme,
    staged:Map<ObjectId,crate::ObjectRecord>,retained:Map<ObjectId,crate::ObjectRecord>,
    root:crate::RootState,name:&crate::ContentName,file:ObjectId,
)
    requires crate::hosted_journal_history::backed_by_arena(image,index,scheme,staged),
        crate::hosted_journal_history::backed_by_arena(image,index,scheme,retained),
        crate::journal_preload::closed_on(retained,retained.dom()),
        owner_file(staged,root,name,file),retained.contains_key(root.commit),
    ensures owner_file(retained,root,name,file),retained.contains_key(file),
{
    reveal(owner_file);
    let (catalog,leaf,hops)=choose|catalog:ObjectId,leaf:ObjectId,hops:Seq<crate::hosted_catalog_charge::BranchHop>|
        owner_catalog(staged,root,catalog) && catalog_path(staged,name,catalog,leaf,hops)
            && staged.contains_key(leaf) && crate::hosted_catalog_charge::catalog_leaf_file(staged[leaf],name,file);
    recovered_owner_catalog(image,index,scheme,staged,retained,root,catalog);
    recovered_catalog_path(image,index,scheme,staged,retained,name,catalog,leaf,hops);
    same_indexed_arena_records(image,index,scheme,staged,retained);
    retained_owned_child(staged,retained,leaf,0);
    assert(crate::hosted_catalog_charge::catalog_leaf_file(retained[leaf],name,file));
    constructed_owner_file(retained,root,name,catalog,leaf,file,hops);
}

proof fn same_catalog_route(a:crate::ObjectRecord,b:crate::ObjectRecord,name:&crate::ContentName,left:ObjectId,right:ObjectId)
    requires a.same_contents(&b),crate::hosted_catalog_charge::catalog_route(a,name,left),
        crate::hosted_catalog_charge::catalog_route(b,name,right),
    ensures left==right,
{}

#[verifier::spinoff_prover]
#[verifier::rlimit(25)]
proof fn path_common_prefix(
    records:Map<ObjectId,crate::ObjectRecord>,name:&crate::ContentName,catalog:ObjectId,
    left:ObjectId,right:ObjectId,a:Seq<crate::hosted_catalog_charge::BranchHop>,
    b:Seq<crate::hosted_catalog_charge::BranchHop>,n:nat,
)
    requires catalog_path(records,name,catalog,left,a),catalog_path(records,name,catalog,right,b),
        n<=a.len(),n<=b.len(),
    ensures forall|i:int| 0<=i<n ==> (#[trigger] a[i]).0==b[i].0 && a[i].2==b[i].2,
    decreases n,
{
    reveal(catalog_path);
    if n>0 {
        path_common_prefix(records,name,catalog,left,right,a,b,(n-1) as nat);
        let i=n as int-1;
        assert(a[i].0==b[i].0);
        let ar=choose|row:crate::ObjectRecord| row.same_contents(&records[a[i].0])
            && crate::hosted_catalog_charge::catalog_route(row,name,a[i].2)
            && a[i].1==vstd::bytes::spec_u64_from_le_bytes(row.contents().2.subrange(1,9));
        let br=choose|row:crate::ObjectRecord| row.same_contents(&records[b[i].0])
            && crate::hosted_catalog_charge::catalog_route(row,name,b[i].2)
            && b[i].1==vstd::bytes::spec_u64_from_le_bytes(row.contents().2.subrange(1,9));
        assert(ar.same_contents(&br)) by {
            assert forall|j:int| 0<=j<ar.contents().3.len() implies
                (#[trigger] ar.contents().3[j]).fields()==br.contents().3[j].fields() by {
                assert(ar.contents().3[j].fields()==records[a[i].0].contents().3[j].fields());
            }
        }
        same_catalog_route(ar,br,name,a[i].2,b[i].2);
    }
}

proof fn catalog_file_unique(
    records:Map<ObjectId,crate::ObjectRecord>,name:&crate::ContentName,catalog:ObjectId,
    left_leaf:ObjectId,right_leaf:ObjectId,left:ObjectId,right:ObjectId,
    a:Seq<crate::hosted_catalog_charge::BranchHop>,b:Seq<crate::hosted_catalog_charge::BranchHop>,
)
    requires catalog_path(records,name,catalog,left_leaf,a),catalog_path(records,name,catalog,right_leaf,b),
        records.contains_key(left_leaf),records.contains_key(right_leaf),
        crate::hosted_catalog_charge::catalog_leaf_file(records[left_leaf],name,left),
        crate::hosted_catalog_charge::catalog_leaf_file(records[right_leaf],name,right),
    ensures left==right,
{
    let n=if a.len()<b.len() {a.len()} else {b.len()};
    path_common_prefix(records,name,catalog,left_leaf,right_leaf,a,b,n);
    reveal(catalog_path);
    if a.len()<b.len() {
        assert(b[n as int].0==left_leaf);
        let row=choose|row:crate::ObjectRecord| row.same_contents(&records[b[n as int].0])
            && crate::hosted_catalog_charge::catalog_route(row,name,b[n as int].2)
            && b[n as int].1==vstd::bytes::spec_u64_from_le_bytes(row.contents().2.subrange(1,9));
        assert(false);
    } else if b.len()<a.len() {
        assert(a[n as int].0==right_leaf);
        let row=choose|row:crate::ObjectRecord| row.same_contents(&records[a[n as int].0])
            && crate::hosted_catalog_charge::catalog_route(row,name,a[n as int].2)
            && a[n as int].1==vstd::bytes::spec_u64_from_le_bytes(row.contents().2.subrange(1,9));
        assert(false);
    } else {assert(left_leaf==right_leaf);}
}

/// Two named-file recoveries from one canonical owner graph cannot disagree
/// about file identity, regardless of the particular branch witness used.
pub(crate) proof fn owner_file_unique(
    records:Map<ObjectId,crate::ObjectRecord>,root:crate::RootState,name:&crate::ContentName,
    left:ObjectId,right:ObjectId,
)
    requires owner_file(records,root,name,left),owner_file(records,root,name,right),
        forall|id:ObjectId| #[trigger] records.contains_key(id) ==>
            crate::ObjectRecord::labels_ordered(records[id].contents().3),
    ensures left==right,
{
    reveal(owner_file);
    let (lc,ll,lh)=choose|c:ObjectId,l:ObjectId,h:Seq<crate::hosted_catalog_charge::BranchHop>|
        owner_catalog(records,root,c) && catalog_path(records,name,c,l,h)
            && records.contains_key(l) && crate::hosted_catalog_charge::catalog_leaf_file(records[l],name,left);
    let (rc,rl,rh)=choose|c:ObjectId,l:ObjectId,h:Seq<crate::hosted_catalog_charge::BranchHop>|
        owner_catalog(records,root,c) && catalog_path(records,name,c,l,h)
            && records.contains_key(l) && crate::hosted_catalog_charge::catalog_leaf_file(records[l],name,right);
    let (ls,li)=choose|state:ObjectId,at:int| records.contains_key(state)
        && (crate::header_graph::state_edge(records[root.commit]) matches Some(edge)
            && edge.fields()==(b"state"@,state,crate::ReferenceKind::Owns))
        && 0<=at<records[state].contents().3.len()
        && records[state].contents().3[at].fields()==(b"content"@,lc,crate::ReferenceKind::Owns);
    let (rs,ri)=choose|state:ObjectId,at:int| records.contains_key(state)
        && (crate::header_graph::state_edge(records[root.commit]) matches Some(edge)
            && edge.fields()==(b"state"@,state,crate::ReferenceKind::Owns))
        && 0<=at<records[state].contents().3.len()
        && records[state].contents().3[at].fields()==(b"content"@,rc,crate::ReferenceKind::Owns);
    assert(ls==rs);
    let refs=records[ls].contents().3;
    if li<ri {crate::ObjectRecord::ordered_pair(refs,li,ri);assert(false);}
    if ri<li {crate::ObjectRecord::ordered_pair(refs,ri,li);assert(false);}
    assert(lc==rc);
    catalog_file_unique(records,name,lc,ll,rl,left,right,lh,rh);
}

/// Canonical ordering follows from each cold record's physical decode.
pub(crate) proof fn recovered_labels(
    image:Seq<u8>,index:Map<ObjectId,crate::ArenaLocation>,scheme:crate::root_wire::Scheme,
    retained:Map<ObjectId,crate::ObjectRecord>,
)
    requires crate::hosted_journal_history::backed_by_arena(image,index,scheme,retained),
    ensures forall|id:ObjectId| #[trigger] retained.contains_key(id) ==>
        crate::ObjectRecord::labels_ordered(retained[id].contents().3),
{
    assert forall|id:ObjectId| retained.contains_key(id) implies
        crate::ObjectRecord::labels_ordered(retained[id].contents().3) by {
        crate::hosted_journal_history::indexed_payload_record(image,(id,index[id]),scheme,retained[id]);
    }
}

/// Join actual staged graph meaning to a successful cold reader. The reader's
/// observed identity and bytes are conclusions; no equality test filters them.
pub(crate) proof fn recovered_exact_file(
    image:Seq<u8>,index:Map<ObjectId,crate::ArenaLocation>,scheme:crate::root_wire::Scheme,
    staged:Map<ObjectId,crate::ObjectRecord>,retained:Map<ObjectId,crate::ObjectRecord>,
    root:crate::RootState,name:&crate::ContentName,file:ObjectId,
    header:crate::file_wire::Header,depth:nat,expected:Seq<u8>,observed:ObjectId,bytes:Seq<u8>,
)
    requires crate::hosted_journal_history::backed_by_arena(image,index,scheme,staged),
        crate::hosted_journal_history::backed_by_arena(image,index,scheme,retained),
        crate::journal_preload::closed_on(retained,retained.dom()),
        owner_file(staged,root,name,file),retained.contains_key(root.commit),
        staged.contains_key(file),staged[file].contents().2==header.wire(),
        expected.len()==header.logical,header.logical>0,
        staged[file].contents().3.len()==1,staged[file].contents().3[0].fields().2 is Owns,
        staging::complete(staged,staged[file].contents().3[0].fields().1,depth),
        content_bytes(staged,staged[file].contents().3[0].fields().1,depth)==expected,
        header.chunks<=child_range::tier_capacity(depth),
        depth==0 || child_range::tier_capacity((depth-1) as nat)<header.chunks,
        owner_file(retained,root,name,observed),file_bytes(retained,observed,bytes),
    ensures observed==file,bytes==expected,
{
    recovered_owner_file(image,index,scheme,staged,retained,root,name,file);
    recovered_labels(image,index,scheme,retained);
    owner_file_unique(retained,root,name,file,observed);
    recovered_file_at_depth(image,index,scheme,staged,retained,file,header,depth,expected);
    file_bytes_unique(retained,file,expected,bytes);
}

/// Bind the proved content result to the exact commit in a publisher receipt.
/// The staging record map supplies construction; cold preload supplies its
/// owning closure and physical bytes. The receipt supplies no file-byte premise.
pub(crate) proof fn receipt_content(
    image:Seq<u8>,index:Map<ObjectId,crate::ArenaLocation>,scheme:crate::root_wire::Scheme,
    staged:Map<ObjectId,crate::ObjectRecord>,loaded:&crate::hosted_recovered_roots::Loaded<u64>,
    published:&crate::hosted_acknowledged_root::owner_publication::PublishedOwnerJournal,
    owner:u64,name:&crate::ContentName,header:crate::file_wire::Header,depth:nat,
    expected:Seq<u8>,observed:ObjectId,bytes:Seq<u8>,
)
    requires crate::hosted_journal_history::backed_by_arena(image,index,scheme,staged),
        crate::hosted_recovered_roots::retained(loaded,image,index,scheme),
        loaded.history@.get(owner)==Some((published.commit.outcome.binding().0,published.commit.offset)),
        owner_file(staged,published.commit.outcome.binding().0,name,published.file),
        staged.contains_key(published.file),staged[published.file].contents().2==header.wire(),
        expected.len()==header.logical,header.logical>0,
        staged[published.file].contents().3.len()==1,staged[published.file].contents().3[0].fields().2 is Owns,
        staging::complete(staged,staged[published.file].contents().3[0].fields().1,depth),
        content_bytes(staged,staged[published.file].contents().3[0].fields().1,depth)==expected,
        header.chunks<=child_range::tier_capacity(depth),
        depth==0 || child_range::tier_capacity((depth-1) as nat)<header.chunks,
        owner_file(loaded.records@,loaded.history@[owner].0,name,observed),
        file_bytes(loaded.records@,observed,bytes),
    ensures observed==published.file,bytes==expected,
{
    let root=published.commit.outcome.binding().0;
    let scope=choose|scope:Set<ObjectId>| crate::journal_closure::admitted(&loaded.records,root.commit,scope)
        && scope.subset_of(loaded.known@);
    assert(loaded.records@.contains_key(root.commit));
    recovered_exact_file(image,index,scheme,staged,loaded.records@,root,name,published.file,
        header,depth,expected,observed,bytes);
}

/// A canonical supported content construction succeeds for a nonempty one-
/// chunk file. This witness uses actual constructors and a fresh staging map,
/// with separate typed IDs; no cold byte equality is assumed.
pub(crate) fn single_chunk_success(
    version:ObjectFormatVersion,bytes:Vec<u8>,chunk:ObjectId,file:ObjectId,
) -> (out:std::collections::BTreeMap<ObjectId,crate::ObjectRecord>)
    requires 0<bytes.len()<=crate::file_wire::V1_MAXIMUM,chunk!=file,
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_eq::obeys_concrete_eq::<crate::ObjectRecord>(),
    ensures vstd::std_specs::btree::btree_map_inv(&out),file_bytes(out@,file,bytes@),
        staging::complete(out@,chunk,0),content_bytes(out@,chunk,0)==bytes@,
        forall|id:ObjectId| #[trigger] out@.contains_key(id) ==> id==chunk || id==file,
        out@[file].contents().2==(crate::file_wire::Header {minimum:crate::file_wire::V1_MINIMUM,
            average:crate::file_wire::V1_AVERAGE,maximum:crate::file_wire::V1_MAXIMUM,
            seed:crate::file_wire::V1_SEED,logical:bytes.len() as u64,chunks:1}).wire(),
        out@[file].contents().3.len()==1,out@[file].contents().3[0].fields().1==chunk,
        out@[chunk].contents().3.len()==0,out@[file].contents().3[0].fields().2 is Owns,
        crate::file_wire::supported_descriptor(out@[file],version,crate::file_wire::Header {
            minimum:crate::file_wire::V1_MINIMUM,average:crate::file_wire::V1_AVERAGE,
            maximum:crate::file_wire::V1_MAXIMUM,seed:crate::file_wire::V1_SEED,
            logical:bytes.len() as u64,chunks:1}),
        crate::chunk_range::valid(out@[chunk],version,bytes.len() as u64,1,0),out@[chunk].contents().2==bytes@,
{
    let length=bytes.len() as u64;
    let ghost source=bytes@;
    let mut records=std::collections::BTreeMap::new();
    let identify_chunk=|_:&crate::ObjectRecord| -> (id:ObjectId) ensures id==chunk {chunk};
    let actual=match staging::stage_constructed_chunk(&mut records,version,bytes,identify_chunk) {
        Ok(id)=>id,Err(_)=>{assert(false);unreached()},
    };
    assert(actual==chunk);
    proof {staging::completed_chunk(records@,actual);}
    let header=crate::file_wire::Header {minimum:crate::file_wire::V1_MINIMUM,average:crate::file_wire::V1_AVERAGE,
        maximum:crate::file_wire::V1_MAXIMUM,seed:crate::file_wire::V1_SEED,logical:length,chunks:1};
    let identify_file=|_:&crate::ObjectRecord| -> (id:ObjectId) ensures id==file {file};
    match staging::stage_constructed_file(&mut records,version,header,Some(actual),Ghost(source),Ghost(0nat),identify_file) {
        Ok(_)=>{},Err(_)=>{assert(false);unreached()},
    }
    records
}

/// Unpack construction only at the recovery handoff, away from cancellation
/// accounting. Cold identity and content remain proved conclusions.
pub(crate) proof fn constructed_receipt_content(
    image:Seq<u8>,index:Map<ObjectId,crate::ArenaLocation>,scheme:crate::root_wire::Scheme,
    staged:Map<ObjectId,crate::ObjectRecord>,loaded:&crate::hosted_recovered_roots::Loaded<u64>,
    published:&crate::hosted_acknowledged_root::owner_publication::PublishedOwnerJournal,
    owner:u64,name:&crate::ContentName,count:nat,expected:Seq<u8>,observed:ObjectId,bytes:Seq<u8>,
)
    requires crate::hosted_journal_history::backed_by_arena(image,index,scheme,staged),
        crate::hosted_recovered_roots::retained(loaded,image,index,scheme),
        loaded.history@.get(owner)==Some((published.commit.outcome.binding().0,published.commit.offset)),
        packing::constructed(staged,published.commit.outcome.binding().0.commit,published.file,name,expected,count),
        owner_file(loaded.records@,loaded.history@[owner].0,name,observed),file_bytes(loaded.records@,observed,bytes),
    ensures observed==published.file,bytes==expected,
{
    reveal(packing::constructed);
    let file=published.file;
    let depth=packing::packing_depth(count);
    let h=choose|h:crate::file_wire::Header| h.wire()==staged[file].contents().2
        && h.logical==expected.len() && h.logical>0 && h.chunks==count
        && h.chunks<=child_range::tier_capacity(depth)
        && (depth==0 || child_range::tier_capacity((depth-1) as nat)<h.chunks)
        && staged[file].contents().3.len()==1 && staged[file].contents().3[0].fields().2 is Owns
        && staging::complete(staged,staged[file].contents().3[0].fields().1,depth)
        && content_bytes(staged,staged[file].contents().3[0].fields().1,depth)==expected;
    receipt_content(image,index,scheme,staged,loaded,published,owner,name,h,depth,expected,observed,bytes);
}

/// A supported small-file graph can reach its owner state and commit. The
/// witness uses distinct record identities at the declared identity boundary;
/// it does not assume a recovered file or a successful cold adapter.
#[verifier::spinoff_prover]
#[verifier::rlimit(25)]
pub(crate) fn single_owner_success(
    content_version:ObjectFormatVersion,catalog_version:ObjectFormatVersion,graph_version:ObjectFormatVersion,
    bytes:Vec<u8>,name:&crate::ContentName,ids:[ObjectId;5],
) -> (out:(crate::RootState,ObjectId,std::collections::BTreeMap<ObjectId,crate::ObjectRecord>))
    requires 0<bytes.len()<=crate::file_wire::V1_MAXIMUM,
        vstd::utf8::encode_utf8(name.spelling()).len()<=u64::MAX,
        forall|i:int,j:int| 0<=i<j<5 ==> (#[trigger] ids@[i])!=(#[trigger] ids@[j]),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_eq::obeys_concrete_eq::<crate::ObjectRecord>(),
    ensures vstd::std_specs::btree::btree_map_inv(&out.2),
        out.0.commit==ids@[4],out.1==ids@[1],
        owner_file(out.2@,out.0,name,out.1),file_bytes(out.2@,out.1,bytes@),
        out.2@.dom()==ids@.to_set(),
        out.2@[ids@[4]].contents().0 is Commit,
        out.2@[ids@[0]].contents().0 is Chunk,out.2@[ids@[1]].contents().0 is File,
        out.2@[ids@[2]].contents().0 is Directory,out.2@[ids@[3]].contents().0 is PrincipalState,
        out.2@[ids@[4]].contents().3.len()==1,
        out.2@[ids@[4]].contents().3[0].fields()==(b"state"@,ids@[3],crate::ReferenceKind::Owns),
        out.2@[ids@[3]].contents().3.len()==1,
        out.2@[ids@[3]].contents().3[0].fields()==(b"content"@,ids@[2],crate::ReferenceKind::Owns),
        crate::catalog_leaf_reference::supported_leaf(out.2@[ids@[2]]),
        out.2@[ids@[2]].contents().2.subrange(17,out.2@[ids@[2]].contents().2.len() as int)
            ==vstd::utf8::encode_utf8(name.spelling()),
        out.2@[ids@[2]].contents().3[0].fields().1==ids@[1],
        out.2@[ids@[1]].contents().3[0].fields().1==ids@[0],
        crate::file_wire::supported_descriptor(out.2@[ids@[1]],content_version,crate::file_wire::Header {
            minimum:crate::file_wire::V1_MINIMUM,average:crate::file_wire::V1_AVERAGE,
            maximum:crate::file_wire::V1_MAXIMUM,seed:crate::file_wire::V1_SEED,
            logical:bytes.len() as u64,chunks:1}),
        crate::chunk_range::valid(out.2@[ids@[0]],content_version,bytes.len() as u64,1,0),
        out.2@[ids@[0]].contents().2==bytes@,
        out.2@[ids@[1]].contents().2.len()==40,
        out.2@[ids@[2]].contents().2.len()==17+vstd::utf8::encode_utf8(name.spelling()).len(),
        out.2@[ids@[3]].contents().2.len()==0,out.2@[ids@[4]].contents().2.len()==0,
        forall|j:int| 1<=j<5 ==> (#[trigger] out.2@[ids@[j]]).contents().3[0].fields().0.len()<=7,
        forall|id:ObjectId| out.2@.contains_key(id) ==> (#[trigger] out.2@[id]).contents().3.len()<=1,
        forall|i:int| 0<=i<5 ==> crate::journal_preload::outgoing(out.2@,#[trigger] ids@[i])==
            if i==0 {Set::empty()} else {Set::empty().insert(ids@[i-1])},
{
    let length=bytes.len() as u64;
    let ghost source=bytes@;
    let mut records=single_chunk_success(content_version,bytes,ids[0],ids[1]);
    let ghost file_map=records@;
    let identify_leaf=|_:&crate::ObjectRecord| -> (id:ObjectId) ensures id==ids@[2] {ids[2]};
    let leaf=match staging::stage_constructed_leaf(&mut records,catalog_version,name,ids[1],length,identify_leaf) {
        Ok(leaf)=>leaf,Err(_)=>{assert(false);unreached()},
    };
    assert(leaf==ids@[2]);
    let ghost leaf_map=records@;
    assert forall|id:ObjectId| records@.contains_key(id) implies id==ids@[0] || id==ids@[1] || id==ids@[2] by {}
    let mut state_label=Vec::new();state_label.extend_from_slice(b"content");
    let mut state_refs=Vec::new();
    state_refs.push(crate::ObjectReference::owns(crate::ReferenceLabel::new(state_label),leaf));
    let ghost state_links=state_refs@;
    let identify_state=|_:&crate::ObjectRecord| -> (id:ObjectId) ensures id==ids@[3] {ids[3]};
    let state=match crate::commit_candidate::stage_metadata(&mut records,crate::ObjectKind::PrincipalState,
        graph_version,state_refs,identify_state) {
        Ok(state)=>state,Err(_)=>{assert(false);unreached()},
    };
    let ghost state_map=records@;
    assert forall|id:ObjectId| records@.contains_key(id) implies
        id==ids@[0] || id==ids@[1] || id==ids@[2] || id==ids@[3] by {}
    let mut commit_label=Vec::new();commit_label.extend_from_slice(b"state");
    let mut commit_refs=Vec::new();
    commit_refs.push(crate::ObjectReference::owns(crate::ReferenceLabel::new(commit_label),state));
    let ghost commit_links=commit_refs@;
    let identify_commit=|_:&crate::ObjectRecord| -> (id:ObjectId) ensures id==ids@[4] {ids[4]};
    let commit=match crate::commit_candidate::stage_metadata(&mut records,crate::ObjectKind::Commit,
        graph_version,commit_refs,identify_commit) {
        Ok(commit)=>commit,Err(_)=>{assert(false);unreached()},
    };
    let root=crate::RootState {generation:crate::RootGeneration::new(0),commit};
    proof {
        vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
        assert forall|id:ObjectId| file_map.contains_key(id) implies records@.contains_key(id)
            && records@[id]==file_map[id] by {}
        let header=crate::file_wire::Header {minimum:crate::file_wire::V1_MINIMUM,average:crate::file_wire::V1_AVERAGE,
            maximum:crate::file_wire::V1_MAXIMUM,seed:crate::file_wire::V1_SEED,logical:length,chunks:1};
        extend_file_at_depth(file_map,records@,ids@[1],source,header,0);
        reveal(catalog_path);
        assert(catalog_path(records@,name,leaf,leaf,Seq::empty()));
        assert(records@[state].contents().3==state_links);
        assert(records@[state].contents().3[0].fields()==(b"content"@,leaf,crate::ReferenceKind::Owns));
        assert(commit_links.len()==1);
        assert(records@[commit].contents().3==commit_links);
        assert(commit_links[0].fields().0==crate::header_graph::STATE@);
        crate::reference_lookup::canonical_row(commit_links,0,0,1);
        assert(crate::header_graph::state_edge(records@[commit])==Some(commit_links[0]));
        assert(crate::header_graph::state_edge(records@[commit]) matches Some(edge)
            && edge.fields()==(b"state"@,state,crate::ReferenceKind::Owns));
        assert(owner_catalog(records@,root,leaf));
        constructed_owner_file(records@,root,name,leaf,leaf,ids@[1],Seq::empty());
        ids@.to_set_ensures();
        assert(records@.dom() =~= ids@.to_set());
        assert(records@[ids@[0]]==file_map[ids@[0]]);
        assert(crate::chunk_range::valid(file_map[ids@[0]],content_version,source.len() as u64,1,0));
        assert(records@[leaf]==leaf_map[leaf]);
        assert(crate::catalog_leaf_reference::supported_leaf(leaf_map[leaf]));
        assert(records@[ids@[0]].contents().3.len()==0);
        assert(records@[ids@[1]].contents().3.len()==1);
        assert(records@[ids@[1]].contents().3[0].fields().1==ids@[0]);
        assert(records@[ids@[1]].contents().3[0].fields().2 is Owns);
        assert(records@[leaf].contents().3.len()==1);
        assert(records@[leaf].contents().3[0].fields().1==ids@[1]);
        assert(records@[leaf].contents().3[0].fields().2 is Owns);
        assert forall|i:int| 0<=i<5 implies crate::journal_preload::outgoing(records@,#[trigger] ids@[i])==
            if i==0 {Set::empty()} else {Set::empty().insert(ids@[i-1])} by {
            let refs=records@[ids@[i]].contents().3;
            reveal_with_fuel(crate::closure_walk::children,2);
            if i==0 {assert(refs =~= Seq::empty());}
            else {
                assert(refs.len()==1);
                assert(refs[0].fields().1==ids@[i-1] && refs[0].fields().2 is Owns);
                assert(refs.skip(1) =~= Seq::empty());
            }
        }
    }
    (root,ids[1],records)
}

/// Nonempty overwrite construction succeeds on the supported whole-file path.
/// Original bytes and patch feed the native emitter; the witness constructs
/// the selected owner graph from that output rather than an expected result.
pub(crate) fn overwrite_owner_success(
    content_version:ObjectFormatVersion,catalog_version:ObjectFormatVersion,graph_version:ObjectFormatVersion,
    original:&[u8],patch:&[u8],offset:usize,name:&crate::ContentName,ids:[ObjectId;5],
) -> (out:(crate::RootState,ObjectId,std::collections::BTreeMap<ObjectId,crate::ObjectRecord>))
    requires offset<original.len(),patch.len()>0,offset as int+patch.len()<=usize::MAX,
        original.len()<=crate::file_wire::V1_MAXIMUM,
        offset as int+patch.len()<=crate::file_wire::V1_MAXIMUM,
        content_version.number()==1,catalog_version.number()==2,
        graph_version.number()==crate::header_graph::CURRENT_VERSION,
        vstd::utf8::encode_utf8(name.spelling()).len()<=u64::MAX,
        forall|i:int,j:int| 0<=i<j<5 ==> (#[trigger] ids@[i])!=(#[trigger] ids@[j]),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_eq::obeys_concrete_eq::<crate::ObjectRecord>(),
    ensures vstd::std_specs::btree::btree_map_inv(&out.2),
        out.0.commit==ids@[4],out.1==ids@[1],owner_file(out.2@,out.0,name,out.1),
        file_bytes(out.2@,out.1,crate::lease_model::hosted_owner_overwrite::overwrite_bytes(original@,patch@,offset as int)),
{
    let bytes=crate::lease_model::hosted_owner_overwrite::owner_overwrite_stream(original,patch,offset,1);
    proof {reveal(crate::lease_model::hosted_owner_overwrite::overwrite_bytes);}
    single_owner_success(content_version,catalog_version,graph_version,bytes,name,ids)
}

}
