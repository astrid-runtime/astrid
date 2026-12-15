//! Concrete catalog charges compose without saturation or truncation.
use crate::catalog_summary::CatalogSummary;
use crate::quota_transition::{self, Refusal};
use vstd::prelude::*;

mod captured_source;

verus! {
fn extend(branch: CatalogSummary, name: &[u8], logical: u64) -> (out: Option<CatalogSummary>)
    ensures
        out.is_some() == (branch.logical_bytes + logical <= u64::MAX
            && branch.quota_bytes + logical + name.len() <= u64::MAX
            && branch.entries < u64::MAX),
        out matches Some(s) ==> s.logical_bytes == branch.logical_bytes + logical
            && s.quota_bytes == branch.quota_bytes + logical + name.len()
            && s.entries == branch.entries + 1,
{
    let leaf = CatalogSummary::leaf(name, logical)?;
    CatalogSummary::join(branch, leaf)
}

/// Compare both production policies to totals in mathematical integers. The
/// owner may already exceed the limit when a write shrinks or preserves usage.
fn owner_replacement(other:u64, old:u64, new:u64, limit:u64) -> (out:Result<(),Refusal>)
    ensures ({
        let before = other + old;
        let after = other + new;
        &&& (out == Ok(())) == (before <= u64::MAX && after <= u64::MAX && (after <= limit || new <= old))
        &&& (out == Err(Refusal::AccountingOverflow)) == (before > u64::MAX || after > u64::MAX)
        &&& out matches Err(Refusal::Exceeded {used,limit:l}) ==> used == after && l == limit
    }),
{
    quota_transition::replace(other,old,new,limit)
}

fn branch_replacement(catalog:u64, components:u64, old:u64, new:u64, limit:u64) -> (out:Result<(),Refusal>)
    ensures ({
        let before = catalog + components;
        let after = before - old + new;
        let invalid = old > components || before > u64::MAX || after > u64::MAX;
        &&& (out == Err(Refusal::AccountingOverflow)) == invalid
        &&& (out == Ok(())) == (!invalid && (after <= limit || new <= old))
        &&& out matches Err(Refusal::Exceeded {used,limit:l}) ==> used == after && l == limit
    }),
{
    quota_transition::replace_branch(catalog,components,old,new,limit)
}

/// Inserting a fresh leaf charges its name bytes as well as its payload.
fn branch_insert(catalog:u64, components:u64, branch:CatalogSummary, name:&[u8], logical:u64, limit:u64)
    -> (out:Result<(),Refusal>)
    requires branch.quota_bytes <= components, catalog + components <= u64::MAX,
        branch.entries < u64::MAX, branch.logical_bytes + logical <= u64::MAX,
    ensures ({
        let added = name.len() + logical;
        let after = catalog + components + added;
        &&& (out == Ok(())) == (after <= u64::MAX && (after <= limit || added == 0))
        &&& (out == Err(Refusal::AccountingOverflow)) == (after > u64::MAX)
        &&& out matches Err(Refusal::Exceeded {used,limit:l}) ==> used == after && l == limit
    }),
{
    let updated = extend(branch,name,logical).ok_or(Refusal::AccountingOverflow)?;
    branch_replacement(catalog,components,branch.quota_bytes,updated.quota_bytes,limit)
}

/// A published owner cannot gain uncharged bytes by consuming a branch. If the
/// merged catalog fits within the two replaced charges, a lowered limit permits it.
fn promotion(components:u64,catalog:u64,branch:u64,merged:u64,limit:u64) -> (out:Result<(),Refusal>)
    ensures ({
        let before = components + catalog;
        let after = components - branch + merged;
        let invalid = branch > components || before > u64::MAX || after > u64::MAX;
        &&& (out == Err(Refusal::AccountingOverflow)) == invalid
        &&& (out == Ok(())) == (!invalid && (after <= limit || merged <= catalog + branch))
        &&& out matches Err(Refusal::Exceeded { used, limit:l }) ==> used == after && l == limit
    }),
{
    quota_transition::promote(components,catalog,branch,merged,limit)
}
pub(super) open spec fn catalog_route(record: crate::ObjectRecord, name: &crate::ContentName,
    child: crate::ObjectId) -> bool {
    let r = record.contents();
    let bit = vstd::bytes::spec_u64_from_le_bytes(r.2.subrange(1,9));
    let key = vstd::utf8::encode_utf8(name.spelling());
    let byte = if bit / 8 < key.len() { key[(bit / 8) as int] } else { 0u8 };
    &&& r.2.len() >= 9
    &&& r.3.len() == 2
    &&& r.3[0].fields().0 == b"left"@ && r.3[0].fields().2 is Owns
    &&& r.3[1].fields().0 == b"right"@ && r.3[1].fields().2 is Owns
    &&& child == if byte & (0x80u8 >> (bit % 8) as u8) != 0 {
        r.3[1].fields().1
    } else { r.3[0].fields().1 }
}

/// Bind the branch bit and both child identities to the same stored record.
fn catalog_branch_route(record: &crate::ObjectRecord, name: &crate::ContentName)
    -> (out: Option<crate::ObjectId>)
    ensures out matches Some(child) ==> catalog_route(*record,name,child),
{
    let bit = crate::catalog_leaf_reference::branch_bit(record.canonical_bytes())?;
    let (left,right) = crate::catalog_leaf_reference::branch_targets(record)?;
    name.catalog_child(bit,left,right)
}

/// Resolve one branch and its selected child within the same owner's source.
fn load_catalog_branch_child<E,Load>(
    owner: &u64, root: crate::ObjectId, name: &crate::ContentName, load: Load,
) -> (out: Result<Option<(crate::ObjectId,crate::ObjectRecord)>,E>)
    where Load: Fn(&u64,crate::ObjectId)->Result<crate::ObjectRecord,E>,
    requires forall|id:crate::ObjectId| #[trigger] load.requires((owner,id)),
    ensures match out {
        Ok(Some((child,record))) => load.ensures((owner,child),Ok(record))
            && exists|parent:crate::ObjectRecord|
                #[trigger] load.ensures((owner,root),Ok(parent))
                && catalog_route(parent,name,child),
        Err(error) => load.ensures((owner,root),Err(error))
            || exists|parent:crate::ObjectRecord,child:crate::ObjectId|
                #![trigger load.ensures((owner,root),Ok(parent)), load.ensures((owner,child),Err(error))]
                load.ensures((owner,root),Ok(parent))
                && catalog_route(parent,name,child)
                && load.ensures((owner,child),Err(error)),
        Ok(None) => true,
    },
{
    let parent = load(owner,root)?;
    let Some(child) = catalog_branch_route(&parent,name) else { return Ok(None); };
    let record = load(owner,child)?;
    Ok(Some((child,record)))
}

/// An accepted descendant has strictly less remaining bit-position space.
fn catalog_descent_decreases(parent: u64, child: u64) -> (out: Option<u64>)
    ensures out.is_some() == (parent < child),
        out matches Some(remaining) ==> remaining < u64::MAX - parent,
{
    if !crate::catalog_leaf_reference::advances_bit(Some(parent),child) { return None; }
    Some(u64::MAX - child)
}

pub(super) type BranchHop = (crate::ObjectId,u64,crate::ObjectId);

spec fn observed_catalog_path<Load>(
    load: Load, owner: &u64, name: &crate::ContentName,
    root: crate::ObjectId, leaf: crate::ObjectId, hops: Seq<BranchHop>,
) -> bool
    where Load: Fn(&u64,crate::ObjectId,&crate::ContentName)
        -> Result<crate::catalog_leaf_reference::LookupStep<(u64,crate::ObjectId),crate::ObjectId>,()>,
{
    &&& if hops.len() == 0 { root == leaf } else { hops[0].0 == root && hops.last().2 == leaf }
    &&& forall|i:int| 0 <= i < hops.len() ==> {
        let hop = #[trigger] hops[i];
        &&& load.ensures((owner,hop.0,name),Ok(crate::catalog_leaf_reference::LookupStep::Branch((hop.1,hop.2))))
        &&& (i > 0 ==> hops[i-1].2 == hop.0 && hops[i-1].1 < hop.1)
    }
}

/// Continue a validated walk under the same owner and with an advancing bit.
/// The adapter reports the branch bit and child selected by the checked decoder.
fn catalog_walk<Load>(
    owner: &u64, root: crate::ObjectId, name: &crate::ContentName, load: Load,
) -> (out: Option<(crate::ObjectId,crate::ObjectId)>)
    where Load: Copy + Fn(&u64,crate::ObjectId,&crate::ContentName)
        -> Result<crate::catalog_leaf_reference::LookupStep<(u64,crate::ObjectId),crate::ObjectId>,()>,
    requires forall|id:crate::ObjectId| #[trigger] load.requires((owner,id,name)),
    ensures out matches Some((leaf,file)) ==>
        load.ensures((owner,leaf,name),Ok(crate::catalog_leaf_reference::LookupStep::Done(Some(file))))
        && exists|hops:Seq<BranchHop>| #[trigger] observed_catalog_path(load,owner,name,root,leaf,hops),
{
    let mut current = root;
    let mut parent = None::<u64>;
    let ghost mut hops: Seq<BranchHop> = Seq::empty();
    loop
        invariant forall|id:crate::ObjectId| #[trigger] load.requires((owner,id,name)),
            observed_catalog_path(load,owner,name,root,current,hops),
            parent == if hops.len() == 0 { None } else { Some(hops.last().1) },
        decreases match parent { Some(bit) => u64::MAX as int - bit as int, None => u64::MAX as int + 1 },
    {
        let step = crate::catalog_leaf_reference::lookup_step(
            current,name,
            |id:crate::ObjectId,key:&crate::ContentName|
                -> (out: Result<crate::catalog_leaf_reference::LookupStep<(u64,crate::ObjectId),crate::ObjectId>,()>)
                requires key == name,
                ensures load.ensures((owner,id,key),out)
            { load(owner,id,key) },
        ).ok()?;
        match step {
            crate::catalog_leaf_reference::LookupStep::Branch((bit,child)) => {
                if !crate::catalog_leaf_reference::advances_bit(parent,bit) { return None; }
                proof {
                    if let Some(previous) = parent { assert(previous < bit); }
                    let extended = hops.push((current,bit,child));
                    assert forall|i:int| 0 <= i < extended.len() implies {
                        let hop = #[trigger] extended[i];
                        &&& load.ensures((owner,hop.0,name),Ok(crate::catalog_leaf_reference::LookupStep::Branch((hop.1,hop.2))))
                        &&& (i > 0 ==> extended[i-1].2 == hop.0 && extended[i-1].1 < hop.1)
                    } by {
                        if i < hops.len() { assert(extended[i] == hops[i]); }
                    };
                    assert(observed_catalog_path(load,owner,name,root,child,extended));
                    hops = extended;
                }
                parent = Some(bit);
                current = child;
            },
            crate::catalog_leaf_reference::LookupStep::Done(file) => {
                assert(observed_catalog_path(load,owner,name,root,current,hops));
                return match file { Some(file) => Some((current,file)), None => None };
            },
        }
    }
}

pub(super) open spec fn catalog_leaf_file(record: crate::ObjectRecord, name: &crate::ContentName,
    file: crate::ObjectId) -> bool {
    let r = record.contents();
    &&& r.2.len() >= 17
    &&& r.2.subrange(17,r.2.len() as int) == vstd::utf8::encode_utf8(name.spelling())
    &&& vstd::bytes::spec_u64_from_le_bytes(r.2.subrange(1,9)) == r.4
    &&& r.3.len() == 1 && r.3[0].fields() == (b"file"@,file,crate::ReferenceKind::Owns)
}

/// A successful leaf lookup returns the file named by the actual stored bytes.
fn lookup_catalog_leaf<Decode>(
    record: &crate::ObjectRecord, name: &crate::ContentName, decode: Decode,
) -> (out: Option<crate::ObjectId>)
    where Decode: FnOnce(&[u8])->Option<crate::ContentName>,
    requires forall|bytes:&[u8]| #[trigger] decode.requires((bytes,)),
        forall|bytes:&[u8],key:crate::ContentName|
            #[trigger] decode.ensures((bytes,),Some(key)) ==>
                vstd::utf8::encode_utf8(key.spelling()) == bytes@,
    ensures out matches Some(file) ==> catalog_leaf_file(*record,name,file),
{
    let bytes = record.canonical_bytes();
    let (logical,length) = crate::catalog_leaf_reference::leaf_fields(bytes)?;
    let width = usize::try_from(length).ok()?;
    let spelling = crate::catalog_leaf_reference::leaf_name_bytes(bytes,width)?;
    let file = crate::catalog_leaf_reference::file_target(record)?;
    if record.logical_bytes() != logical { return None; }
    let stored = decode(spelling)?;
    stored.select_value(name,file)
}

spec fn recorded_catalog_path<Load>(
    load: Load, owner: &u64, name: &crate::ContentName,
    root: crate::ObjectId, leaf: crate::ObjectId, hops: Seq<BranchHop>,
) -> bool
    where Load: Fn(&u64,crate::ObjectId)->Option<crate::ObjectRecord>,
{
    &&& if hops.len() == 0 { root == leaf } else { hops[0].0 == root && hops.last().2 == leaf }
    &&& forall|i:int| 0 <= i < hops.len() ==> {
        let hop = #[trigger] hops[i];
        &&& (i > 0 ==> hops[i-1].2 == hop.0 && hops[i-1].1 < hop.1)
        &&& exists|record:crate::ObjectRecord| #[trigger] load.ensures((owner,hop.0),Some(record))
            && catalog_route(record,name,hop.2)
            && hop.1 == vstd::bytes::spec_u64_from_le_bytes(record.contents().2.subrange(1,9))
    }
}

/// Compose the owner-scoped walk with the stored-record decoder contracts.
fn catalog_record_lookup<Load,Decode>(
    owner: &u64, root: crate::ObjectId, name: &crate::ContentName,
    load: Load, decode: Decode,
) -> (out: Option<(crate::ObjectId,crate::ObjectId)>)
    where Load: Fn(&u64,crate::ObjectId)->Option<crate::ObjectRecord> + Copy,
        Decode: Fn(&[u8])->Option<crate::ContentName> + Copy,
    requires forall|id:crate::ObjectId| #[trigger] load.requires((owner,id)),
        forall|bytes:&[u8]| #[trigger] decode.requires((bytes,)),
        forall|bytes:&[u8],key:crate::ContentName|
            #[trigger] decode.ensures((bytes,),Some(key)) ==>
                vstd::utf8::encode_utf8(key.spelling()) == bytes@,
    ensures out matches Some((leaf,file)) ==> {
        &&& exists|record:crate::ObjectRecord| #[trigger] load.ensures((owner,leaf),Some(record))
            && catalog_leaf_file(record,name,file)
        &&& exists|hops:Seq<BranchHop>| #[trigger] recorded_catalog_path(load,owner,name,root,leaf,hops)
    },
{
    let read = |principal:&u64,id:crate::ObjectId,key:&crate::ContentName|
        -> (step: Result<crate::catalog_leaf_reference::LookupStep<(u64,crate::ObjectId),crate::ObjectId>,()>)
        requires principal == owner, key == name,
        ensures
            step matches Ok(crate::catalog_leaf_reference::LookupStep::Done(Some(file))) ==>
                exists|record:crate::ObjectRecord| #[trigger] load.ensures((principal,id),Some(record))
                    && catalog_leaf_file(record,key,file),
            step matches Ok(crate::catalog_leaf_reference::LookupStep::Branch((bit,child))) ==>
                exists|record:crate::ObjectRecord| #[trigger] load.ensures((principal,id),Some(record))
                    && catalog_route(record,key,child)
                    && bit == vstd::bytes::spec_u64_from_le_bytes(record.contents().2.subrange(1,9)),
    {
        let record = load(principal,id).ok_or(())?;
        let bytes = record.canonical_bytes();
        if bytes.len() == 0 { return Err(()); }
        match bytes[0] {
            0 => {
                let file = lookup_catalog_leaf(&record,key,decode).ok_or(())?;
                Ok(crate::catalog_leaf_reference::LookupStep::Done(Some(file)))
            },
            1 => {
                let bit = crate::catalog_leaf_reference::branch_bit(bytes).ok_or(())?;
                let child = catalog_branch_route(&record,key).ok_or(())?;
                Ok(crate::catalog_leaf_reference::LookupStep::Branch((bit,child)))
            },
            _ => Err(()),
        }
    };
    let out = catalog_walk(owner,root,name,read);
    proof {
        if let Some((leaf,file)) = out {
            let hops = choose|hops:Seq<BranchHop>| #[trigger] observed_catalog_path(read,owner,name,root,leaf,hops);
            assert forall|i:int| 0 <= i < hops.len() implies {
                let hop = #[trigger] hops[i];
                exists|record:crate::ObjectRecord| #[trigger] load.ensures((owner,hop.0),Some(record))
                    && catalog_route(record,name,hop.2)
                    && hop.1 == vstd::bytes::spec_u64_from_le_bytes(record.contents().2.subrange(1,9))
            } by {
                let hop = hops[i];
                assert(read.ensures((owner,hop.0,name),
                    Ok(crate::catalog_leaf_reference::LookupStep::Branch((hop.1,hop.2)))));
            };
            assert(recorded_catalog_path(load,owner,name,root,leaf,hops));
        }
    }
    out
}

pub(super) closed spec fn fetched_catalog_path<Fetch>(
    fetch: Fetch, owner: &u64, name: &crate::ContentName,
    root: crate::ObjectId, leaf: crate::ObjectId, hops: Seq<BranchHop>,
) -> bool
    where Fetch: Fn(&u64,crate::ObjectId)->Result<Option<crate::ObjectRecord>,()>,
{
    &&& if hops.len() == 0 { root == leaf } else { hops[0].0 == root && hops.last().2 == leaf }
    &&& forall|i:int| 0 <= i < hops.len() ==> {
        let hop = #[trigger] hops[i];
        &&& (i > 0 ==> hops[i-1].2 == hop.0 && hops[i-1].1 < hop.1)
        &&& exists|record:crate::ObjectRecord| #[trigger] fetch.ensures((owner,hop.0),Ok(Some(record)))
            && catalog_route(record,name,hop.2)
            && hop.1 == vstd::bytes::spec_u64_from_le_bytes(record.contents().2.subrange(1,9))
    }
}

/// Every source record in an authenticated path belongs to the retained table.
pub(super) proof fn fetched_path_records<Fetch>(
    fetch:Fetch,owner:&u64,name:&crate::ContentName,root:crate::ObjectId,
    leaf:crate::ObjectId,hops:Seq<BranchHop>,records:Map<crate::ObjectId,crate::ObjectRecord>,
)
    where Fetch:Fn(&u64,crate::ObjectId)->Result<Option<crate::ObjectRecord>,()>,
    requires fetched_catalog_path(fetch,owner,name,root,leaf,hops),
        forall|id:crate::ObjectId,record:crate::ObjectRecord|
            #[trigger] fetch.ensures((owner,id),Ok(Some(record))) ==>
                records.contains_key(id) && record.same_contents(&records[id]),
    ensures if hops.len() == 0 {root == leaf} else {hops[0].0 == root && hops.last().2 == leaf},
        forall|i:int| 0 <= i < hops.len() ==> {
        let hop = #[trigger] hops[i];
        records.contains_key(hop.0)
        && exists|record:crate::ObjectRecord| #[trigger] fetch.ensures((owner,hop.0),Ok(Some(record)))
            && record.same_contents(&records[hop.0]) && catalog_route(record,name,hop.2)
    },
{
    assert forall|i:int| 0 <= i < hops.len() implies {
        let hop = #[trigger] hops[i];
        records.contains_key(hop.0)
        && exists|record:crate::ObjectRecord| #[trigger] fetch.ensures((owner,hop.0),Ok(Some(record)))
            && record.same_contents(&records[hop.0]) && catalog_route(record,name,hop.2)
    } by {
        let hop = hops[i];
        let record = choose|record:crate::ObjectRecord| #[trigger] fetch.ensures((owner,hop.0),Ok(Some(record)))
            && catalog_route(record,name,hop.2)
            && hop.1 == vstd::bytes::spec_u64_from_le_bytes(record.contents().2.subrange(1,9));
        assert(record.same_contents(&records[hop.0]));
    };
}

/// Connect model lookup to the required-record adapter used by native storage.
pub(super) fn catalog_lookup_from_scoped_records<Fetch,Decode>(
    owner: &u64, root: crate::ObjectId, name: &crate::ContentName,
    fetch: Fetch, decode: Decode,
) -> (out: Option<(crate::ObjectId,crate::ObjectId)>)
    where Fetch: Fn(&u64,crate::ObjectId)->Result<Option<crate::ObjectRecord>,()> + Copy,
        Decode: Fn(&[u8])->Option<crate::ContentName> + Copy,
    requires forall|id:crate::ObjectId| #[trigger] fetch.requires((owner,id)),
        forall|bytes:&[u8]| #[trigger] decode.requires((bytes,)),
        forall|bytes:&[u8],key:crate::ContentName|
            #[trigger] decode.ensures((bytes,),Some(key)) ==>
                vstd::utf8::encode_utf8(key.spelling()) == bytes@,
    ensures out matches Some((leaf,file)) ==> {
        &&& exists|record:crate::ObjectRecord| #[trigger] fetch.ensures((owner,leaf),Ok(Some(record)))
            && catalog_leaf_file(record,name,file)
        &&& exists|hops:Seq<BranchHop>| #[trigger] fetched_catalog_path(fetch,owner,name,root,leaf,hops)
    },
{
    let load = |principal:&u64,id:crate::ObjectId| -> (record: Option<crate::ObjectRecord>)
        requires principal == owner,
        ensures record matches Some(value) ==> fetch.ensures((principal,id),Ok(Some(value))),
    {
        crate::catalog_leaf_reference::required_record(
            principal,id,
            |p:&u64, object:crate::ObjectId| -> (result:Result<Option<crate::ObjectRecord>,()>)
                requires p == principal,
                ensures fetch.ensures((p,object),result)
            { fetch(p,object) },
            |_| (),
        ).ok()
    };
    let out = catalog_record_lookup(owner,root,name,load,decode);
    proof {
        if let Some((leaf,_)) = out {
            let hops = choose|hops:Seq<BranchHop>| #[trigger] recorded_catalog_path(load,owner,name,root,leaf,hops);
            assert forall|i:int| 0 <= i < hops.len() implies {
                let hop = #[trigger] hops[i];
                exists|record:crate::ObjectRecord| #[trigger] fetch.ensures((owner,hop.0),Ok(Some(record)))
                    && catalog_route(record,name,hop.2)
                    && hop.1 == vstd::bytes::spec_u64_from_le_bytes(record.contents().2.subrange(1,9))
            } by {
                let hop = hops[i];
                let record = choose|record:crate::ObjectRecord| #[trigger] load.ensures((owner,hop.0),Some(record))
                    && catalog_route(record,name,hop.2)
                    && hop.1 == vstd::bytes::spec_u64_from_le_bytes(record.contents().2.subrange(1,9));
                assert(fetch.ensures((owner,hop.0),Ok(Some(record))));
            };
            assert(fetched_catalog_path(fetch,owner,name,root,leaf,hops));
        }
    }
    out
}

/// A decoded predecessor yields a file only through an owning content edge
/// and the record path reached from the catalog selected by that edge.
fn lookup_decoded_predecessor<L,F,Q,Fetch,Decode>(
    owner: &u64, prior: crate::RootState, version: crate::ObjectFormatVersion,
    name: &crate::ContentName, load: L, catalog: F, charge: Q, fetch: Fetch, decode: Decode,
) -> (out: Option<(crate::ObjectId,crate::ObjectId)>)
    where L: Fn(&u64,crate::ObjectId)->Result<std::sync::Arc<crate::ObjectRecord>,()>,
        F: Fn(&u64,crate::ObjectId,crate::RootState)->Result<crate::ObjectId,()>,
        Q: Fn(&u64,crate::header_components::Charge,&crate::ObjectReference,crate::RootState)->Result<u64,()>,
        Fetch: Fn(&u64,crate::ObjectId)->Result<Option<crate::ObjectRecord>,()> + Copy,
        Decode: Fn(&[u8])->Option<crate::ContentName> + Copy,
    requires forall|id:crate::ObjectId| #[trigger] load.requires((owner,id)),
        forall|id:crate::ObjectId| #[trigger] catalog.requires((owner,id,prior)),
        forall|k:crate::header_components::Charge,r:&crate::ObjectReference|
            #[trigger] charge.requires((owner,k,r,prior)),
        forall|id:crate::ObjectId| #[trigger] fetch.requires((owner,id)),
        forall|bytes:&[u8]| #[trigger] decode.requires((bytes,)),
        forall|bytes:&[u8],key:crate::ContentName|
            #[trigger] decode.ensures((bytes,),Some(key)) ==>
                vstd::utf8::encode_utf8(key.spelling()) == bytes@,
    ensures out matches Some((leaf,file)) ==> {
        &&& exists|record:crate::ObjectRecord| #[trigger] fetch.ensures((owner,leaf),Ok(Some(record)))
            && catalog_leaf_file(record,name,file)
        &&& exists|root:crate::ObjectId,hops:Seq<BranchHop>| #[trigger] fetched_catalog_path(fetch,owner,name,root,leaf,hops)
            && crate::hosted_header_components::predecessor_catalog_edge(owner,prior,load,catalog,root)
    },
{
    let root = crate::hosted_header_components::predecessor_content_catalog(owner,prior,version,load,catalog,charge)?;
    let out = catalog_lookup_from_scoped_records(owner,root,name,fetch,decode);
    proof {
        if let Some((leaf,_)) = out {
            assert(exists|hops:Seq<BranchHop>| #[trigger] fetched_catalog_path(fetch,owner,name,root,leaf,hops));
        }
    }
    out
}

/// Two completed child results collapse to the exact parent's row.
fn fold_validated_children<V>(
    results:&mut std::collections::BTreeMap<crate::ObjectId,V>,
    left:crate::ObjectId,right:crate::ObjectId,parent:crate::ObjectId,
    combine:impl FnOnce(V,V)->V,
) -> (out:bool)
    requires vstd::std_specs::btree::btree_map_inv(old(results)),
        vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
        left != right,
        old(results)@.contains_key(left) && old(results)@.contains_key(right) ==>
            combine.requires((old(results)@[left],old(results)@[right])),
    ensures vstd::std_specs::btree::btree_map_inv(final(results)),
        out == (old(results)@.contains_key(left) && old(results)@.contains_key(right)),
        out ==> exists|row:V| #[trigger] combine.ensures((old(results)@[left],old(results)@[right]),row)
            && final(results)@ == old(results)@.remove(right).remove(left).insert(parent,row),
        !out ==> final(results)@ == old(results)@.remove(right),
{
    let Some(r) = crate::catalog_leaf_reference::take_validation(results,right) else {return false};
    let Some(l) = crate::catalog_leaf_reference::take_validation(results,left) else {return false};
    let row = combine(l,r);
    crate::catalog_leaf_reference::record_validation(results,parent,row);
    true
}

/// A successful branch exit replaces the two child rows with their exact join.
fn fold_catalog_ranges<T>(
    results:&mut std::collections::BTreeMap<crate::ObjectId,crate::catalog_summary::ValidatedRange<T>>,
    left:crate::ObjectId,right:crate::ObjectId,parent:crate::ObjectId,
) -> (out:bool)
    requires vstd::std_specs::btree::btree_map_inv(old(results)),
        vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
        left != right,
    ensures vstd::std_specs::btree::btree_map_inv(final(results)),
        out ==> ({
            let before = old(results)@;
            let l = before[left];
            let r = before[right];
            let joined = final(results)@[parent];
            &&& before.contains_key(left) && before.contains_key(right)
            &&& final(results)@ == before.remove(right).remove(left).insert(parent,joined)
            &&& joined.min == l.min && joined.max == r.max
            &&& joined.summary.logical_bytes == l.summary.logical_bytes + r.summary.logical_bytes
            &&& joined.summary.quota_bytes == l.summary.quota_bytes + r.summary.quota_bytes
            &&& joined.summary.entries == l.summary.entries + r.summary.entries
        }),
{
    let Some(r) = crate::catalog_leaf_reference::take_validation(results,right) else {return false};
    let Some(l) = crate::catalog_leaf_reference::take_validation(results,left) else {return false};
    let Some(joined) = crate::catalog_summary::ValidatedRange::join(l,r) else {return false};
    crate::catalog_leaf_reference::record_validation(results,parent,joined);
    true
}

/// Account a named catalog leaf only after its exact file descriptor agrees.
fn validate_catalog_leaf<Decode,Load,Profile,P,E>(
    leaf:&crate::ObjectRecord,name:&crate::ContentName,version:crate::ObjectFormatVersion,
    decode:Decode,load:Load,profile:Profile,
) -> (out:Option<(crate::ObjectId,crate::catalog_summary::ValidatedRange<crate::ContentName>)>)
    where Decode:FnOnce(&[u8])->Option<crate::ContentName>,
        Load:FnOnce(crate::ObjectId)->Result<crate::ObjectRecord,E>,
        Profile:FnOnce(u32,u32,u32,u64)->Result<P,E>,
    requires forall|b:&[u8]| #[trigger] decode.requires((b,)),
        forall|b:&[u8],key:crate::ContentName| #[trigger] decode.ensures((b,),Some(key)) ==>
            vstd::utf8::encode_utf8(key.spelling()) == b@,
        forall|id:crate::ObjectId| #[trigger] load.requires((id,)),
        forall|a:u32,b:u32,c:u32,d:u64| #[trigger] profile.requires((a,b,c,d)),
    ensures out matches Some((file,range)) ==> {
        let logical = leaf.contents().4;
        &&& catalog_leaf_file(*leaf,name,file)
        &&& range.min.spelling() == name.spelling() && range.max.spelling() == name.spelling()
        &&& range.summary.logical_bytes == logical && range.summary.entries == 1
        &&& range.summary.quota_bytes == logical + vstd::utf8::encode_utf8(name.spelling()).len()
        &&& exists|record:crate::ObjectRecord,h:crate::file_wire::Header,p:P|
            #![trigger load.ensures((file,),Ok(record)),h.wire(),profile.ensures((h.minimum,h.average,h.maximum,h.seed),Ok(p))]
            load.ensures((file,),Ok(record)) && crate::file_wire::file_record(record,version)
            && h.wire() == record.contents().2 && h.logical == logical
            && profile.ensures((h.minimum,h.average,h.maximum,h.seed),Ok(p))
    },
{
    let file = lookup_catalog_leaf(leaf,name,decode)?;
    let logical = leaf.logical_bytes();
    let summary = crate::catalog_summary::CatalogSummary::leaf(name.as_str().as_bytes(),logical)?;
    let check = |id:crate::ObjectId,len:u64| -> (out:Result<(),crate::file_wire::LengthError<E,E>>)
        requires id == file, len == logical,
        ensures out.is_ok() ==> exists|r:crate::ObjectRecord,h:crate::file_wire::Header,p:P|
            #![trigger load.ensures((id,),Ok(r)),h.wire(),profile.ensures((h.minimum,h.average,h.maximum,h.seed),Ok(p))]
            load.ensures((id,),Ok(r)) && crate::file_wire::file_record(r,version)
            && h.wire() == r.contents().2 && h.logical == len
            && profile.ensures((h.minimum,h.average,h.maximum,h.seed),Ok(p)),
    { crate::file_wire::check_length(id,len,version,load,profile) };
    let duplicate = |key:&crate::ContentName| -> (out:crate::ContentName)
        ensures out.spelling() == key.spelling(),
    { key.duplicate() };
    let range = crate::catalog_summary::check_leaf(name,summary,file,logical,check,duplicate).ok()?;
    Some((file,range))
}

/// Successful postorder events preserve the exact pending stack at each step.
ghost enum WalkEvent<R,N> {
    Leaf(R,Option<u64>),
    Branch(R,Option<u64>,R,R,crate::ObjectId,N,u64),
    Exit(crate::ObjectId,N),
}

spec fn walk_transition<R,N>(
    before:Seq<crate::catalog_leaf_reference::ValidationVisit<R,N>>,
    event:WalkEvent<R,N>,
    after:Seq<crate::catalog_leaf_reference::ValidationVisit<R,N>>,
) -> bool {
    &&& before.len() > 0
    &&& match event {
        WalkEvent::Leaf(root,parent_bit) =>
            before.last() == crate::catalog_leaf_reference::ValidationVisit::Enter(root,parent_bit)
                && after == before.drop_last(),
        WalkEvent::Branch(root,parent_bit,left,right,id,node,bit) =>
            before.last() == crate::catalog_leaf_reference::ValidationVisit::Enter(root,parent_bit)
                && after == before.drop_last()
                    .push(crate::catalog_leaf_reference::ValidationVisit::Exit(id,node))
                    .push(crate::catalog_leaf_reference::ValidationVisit::Enter(right,Some(bit)))
                    .push(crate::catalog_leaf_reference::ValidationVisit::Enter(left,Some(bit))),
        WalkEvent::Exit(id,node) =>
            before.last() == crate::catalog_leaf_reference::ValidationVisit::Exit(id,node)
                && after == before.drop_last(),
    }
}

spec fn catalog_visit_trace<R,N>(
    root:R,events:Seq<WalkEvent<R,N>>,
    states:Seq<Seq<crate::catalog_leaf_reference::ValidationVisit<R,N>>>,
) -> bool {
    &&& states.len() == events.len() + 1
    &&& states[0] == seq![crate::catalog_leaf_reference::ValidationVisit::Enter(root,None)]
    &&& forall|i:int| 0 <= i < events.len() ==>
        #[trigger] walk_transition(states[i],events[i],states[i+1])
}

/// A successful scheduling step uses the same pop and push as the native loop.
fn schedule_catalog_branch<R,N>(
    stack:&mut Vec<crate::catalog_leaf_reference::ValidationVisit<R,N>>,
    left:R,right:R,id:crate::ObjectId,node:N,bit:u64,
)
    requires old(stack)@.len() > 0,
        old(stack)@.last() is Enter,
    ensures exists|root:R,parent:Option<u64>|
        #[trigger] walk_transition(old(stack)@,WalkEvent::Branch(root,parent,left,right,id,node,bit),final(stack)@),
{
    let Some(visit) = crate::catalog_leaf_reference::next_validation(stack) else { unreachable!() };
    let crate::catalog_leaf_reference::ValidationVisit::Enter(root,parent) = visit else { unreachable!() };
    crate::catalog_leaf_reference::push_branch(
        stack,
        crate::catalog_leaf_reference::ValidationVisit::Enter(left,Some(bit)),
        crate::catalog_leaf_reference::ValidationVisit::Enter(right,Some(bit)),
        crate::catalog_leaf_reference::ValidationVisit::Exit(id,node),
    );
    assert(walk_transition(old(stack)@,WalkEvent::Branch(root,parent,left,right,id,node,bit),stack@));
}

proof fn append_catalog_visit<R,N>(
    root:R,events:Seq<WalkEvent<R,N>>,
    states:Seq<Seq<crate::catalog_leaf_reference::ValidationVisit<R,N>>>,
    event:WalkEvent<R,N>,after:Seq<crate::catalog_leaf_reference::ValidationVisit<R,N>>,
)
    requires catalog_visit_trace(root,events,states),walk_transition(states.last(),event,after),
    ensures catalog_visit_trace(root,events.push(event),states.push(after)),
{
    assert forall|i:int| 0 <= i < events.push(event).len() implies
        #[trigger] walk_transition(states.push(after)[i],events.push(event)[i],states.push(after)[i+1]) by {
        if i < events.len() { assert(walk_transition(states[i],events[i],states[i+1])); }
    };
}

type CatalogVisit<N> = crate::catalog_leaf_reference::ValidationVisit<crate::catalog_summary::CatalogRoot,N>;

/// A branch visit enrolls its own object before adding the child work.
fn enter_catalog_branch(
    stack:&mut Vec<CatalogVisit<BranchChildren>>, seen:&mut std::collections::BTreeSet<crate::ObjectId>,
    left:crate::catalog_summary::CatalogRoot,right:crate::catalog_summary::CatalogRoot,bit:u64,
) -> (out:bool)
    requires old(stack)@.len() > 0, old(stack)@.last() is Enter,
        vstd::std_specs::btree::btree_set_inv(old(seen)),
        vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
    ensures vstd::std_specs::btree::btree_set_inv(final(seen)),
        match old(stack)@.last() {
            crate::catalog_leaf_reference::ValidationVisit::Enter(root,parent) => {
                &&& final(seen)@ == old(seen)@.insert(root.object)
                &&& out == (!old(seen)@.contains(root.object) && (parent matches Some(p) ==> p < bit))
                &&& if out {
                    walk_transition(old(stack)@,WalkEvent::Branch(root,parent,left,right,root.object,(left,right,bit),bit),final(stack)@)
                } else { final(stack)@ == old(stack)@.drop_last() }
            },
            _ => false,
        },
{
    let Some(visit) = crate::catalog_leaf_reference::next_validation(stack) else { unreachable!() };
    let crate::catalog_leaf_reference::ValidationVisit::Enter(root,parent) = visit else { unreachable!() };
    if !crate::catalog_leaf_reference::enter_node(seen,root.object) { return false; }
    if !crate::catalog_leaf_reference::schedule_validation_branch(stack,root,parent,left,right,bit) { return false; }
    assert(walk_transition(old(stack)@,WalkEvent::Branch(root,parent,left,right,root.object,(left,right,bit),bit),stack@));
    true
}

/// One accepted leaf visit records its checked range under the in-flight object.
fn enter_catalog_leaf<N,Check,E,T>(
    stack:&mut Vec<CatalogVisit<N>>,seen:&mut std::collections::BTreeSet<crate::ObjectId>,
    results:&mut std::collections::BTreeMap<crate::ObjectId,crate::catalog_summary::ValidatedRange<T>>,
    check:Check,
) -> (out:Result<bool,E>)
    where Check:FnOnce(crate::catalog_summary::CatalogRoot,Option<u64>)
        ->Result<crate::catalog_summary::ValidatedRange<T>,E>,
    requires old(stack)@.len() > 0, old(stack)@.last() is Enter,
        vstd::std_specs::btree::btree_set_inv(old(seen)),
        vstd::std_specs::btree::btree_map_inv(old(results)),
        vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
        match old(stack)@.last() {
            crate::catalog_leaf_reference::ValidationVisit::Enter(root,bit) =>
                !old(seen)@.contains(root.object) ==> check.requires((root,bit)),
            _ => false,
        },
    ensures vstd::std_specs::btree::btree_set_inv(final(seen)),
        vstd::std_specs::btree::btree_map_inv(final(results)),
        final(stack)@ == old(stack)@.drop_last(),
        match old(stack)@.last() {
            crate::catalog_leaf_reference::ValidationVisit::Enter(root,bit) => {
                &&& final(seen)@ == old(seen)@.insert(root.object)
                &&& match out {
                    Ok(false) => old(seen)@.contains(root.object) && final(results)@ == old(results)@,
                    Err(error) => !old(seen)@.contains(root.object)
                        && check.ensures((root,bit),Err(error)) && final(results)@ == old(results)@,
                    Ok(true) => !old(seen)@.contains(root.object)
                        && walk_transition(old(stack)@,WalkEvent::Leaf(root,bit),final(stack)@)
                        && exists|row:crate::catalog_summary::ValidatedRange<T>|
                            #[trigger] check.ensures((root,bit),Ok(row))
                            && final(results)@ == old(results)@.insert(root.object,row),
                }
            },
            _ => false,
        },
{
    let Some(visit) = crate::catalog_leaf_reference::next_validation(stack) else { unreachable!() };
    let crate::catalog_leaf_reference::ValidationVisit::Enter(root,bit) = visit else { unreachable!() };
    if !crate::catalog_leaf_reference::enter_node(seen,root.object) { return Ok(false); }
    let range = check(root,bit)?;
    crate::catalog_leaf_reference::record_validation(results,root.object,range);
    assert(walk_transition(old(stack)@,WalkEvent::Leaf(root,bit),stack@));
    Ok(true)
}

use crate::catalog_leaf_reference::BranchChildren;

/// Finish the exact scheduled parent using its two completed child slots.
fn exit_catalog_branch(
    stack:&mut Vec<CatalogVisit<BranchChildren>>,
    results:&mut std::collections::BTreeMap<crate::ObjectId,crate::catalog_summary::ValidatedRange<crate::ContentName>>,
) -> (out:bool)
    requires old(stack)@.len() > 0, old(stack)@.last() is Exit,
        vstd::std_specs::btree::btree_map_inv(old(results)),
        vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
    ensures vstd::std_specs::btree::btree_map_inv(final(results)),
        final(stack)@ == old(stack)@.drop_last(),
        out ==> match old(stack)@.last() {
            crate::catalog_leaf_reference::ValidationVisit::Exit(parent,(left,right,bit)) => {
                let before = old(results)@;
                let l = before[left.object];
                let r = before[right.object];
                let joined = final(results)@[parent];
                &&& walk_transition(old(stack)@,WalkEvent::Exit(parent,(left,right,bit)),final(stack)@)
                &&& left.object != right.object
                &&& before.contains_key(left.object) && before.contains_key(right.object)
                &&& l.summary == left.summary && r.summary == right.summary
                &&& crate::catalog_leaf_reference::canonical_partition(bit,&l,&r)
                &&& final(results)@ == before.remove(right.object).remove(left.object).insert(parent,joined)
                &&& joined.min == l.min && joined.max == r.max
                &&& joined.summary.logical_bytes == l.summary.logical_bytes + r.summary.logical_bytes
                &&& joined.summary.quota_bytes == l.summary.quota_bytes + r.summary.quota_bytes
                &&& joined.summary.entries == l.summary.entries + r.summary.entries
            },
            _ => false,
        },
{
    let Some(visit) = crate::catalog_leaf_reference::next_validation(stack) else { unreachable!() };
    let crate::catalog_leaf_reference::ValidationVisit::Exit(parent,(left,right,bit)) = visit else { unreachable!() };
    let out = crate::catalog_leaf_reference::finish_catalog_branch(results,parent,left,right,bit).is_ok();
    assert(walk_transition(old(stack)@,WalkEvent::Exit(parent,(left,right,bit)),stack@));
    out
}

spec fn persisted_child(bytes:Seq<u8>,at:int) -> CatalogSummary {
    CatalogSummary {
        logical_bytes: vstd::bytes::spec_u64_from_le_bytes(bytes.subrange(at,at+8)),
        quota_bytes: vstd::bytes::spec_u64_from_le_bytes(bytes.subrange(at+8,at+16)),
        entries: vstd::bytes::spec_u64_from_le_bytes(bytes.subrange(at+16,at+24)),
    }
}

spec fn retained_branch_visit(
    before:Seq<CatalogVisit<BranchChildren>>,after:Seq<CatalogVisit<BranchChildren>>,
    records:Map<crate::ObjectId,crate::ObjectRecord>,version:crate::ObjectFormatVersion,
) -> bool {
    &&& before.len() > 0
    &&& match before.last() {
        crate::catalog_leaf_reference::ValidationVisit::Enter(root,parent) => {
            let fields = records[root.object].contents();
            let bytes = fields.2;
            let bit = vstd::bytes::spec_u64_from_le_bytes(bytes.subrange(1,9));
            let left = crate::catalog_summary::CatalogRoot {
                object: fields.3[0].fields().1, summary:persisted_child(bytes,9),
            };
            let right = crate::catalog_summary::CatalogRoot {
                object: fields.3[1].fields().1, summary:persisted_child(bytes,33),
            };
            &&& records.contains_key(root.object)
            &&& fields.0 is Directory && fields.1 == version.number() && fields.5 is Metadata
            &&& fields.4 == 0 && bytes.len() == 57 && bytes[0] == 1 && fields.3.len() == 2
            &&& fields.3[0].fields() == (b"left"@,left.object,crate::ReferenceKind::Owns)
            &&& fields.3[1].fields() == (b"right"@,right.object,crate::ReferenceKind::Owns)
            &&& root.summary.logical_bytes == left.summary.logical_bytes + right.summary.logical_bytes
            &&& root.summary.quota_bytes == left.summary.quota_bytes + right.summary.quota_bytes
            &&& root.summary.entries == left.summary.entries + right.summary.entries
            &&& walk_transition(before,WalkEvent::Branch(root,parent,left,right,root.object,
                (left,right,bit),bit),after)
        },
        _ => false,
    }
}

/// Decode the split and children from the record loaded for this exact visit.
fn enter_recorded_catalog_branch<Fetch,E>(
    stack:&mut Vec<CatalogVisit<BranchChildren>>,seen:&mut std::collections::BTreeSet<crate::ObjectId>,
    owner:&u64,fetch:Fetch,version:crate::ObjectFormatVersion, missing:E,
    Ghost(records):Ghost<Map<crate::ObjectId,crate::ObjectRecord>>,
) -> (out:bool)
    where Fetch:Fn(&u64,crate::ObjectId)->Result<Option<crate::ObjectRecord>,E> + Copy,
    requires old(stack)@.len() > 0,
        match old(stack)@.last() {
            crate::catalog_leaf_reference::ValidationVisit::Enter(root,_) => fetch.requires((owner,root.object)),
            _ => false,
        },
        forall|id:crate::ObjectId,record:crate::ObjectRecord|
            #[trigger] fetch.ensures((owner,id),Ok(Some(record))) ==>
                records.contains_key(id) && record.same_contents(&records[id]),
        vstd::std_specs::btree::btree_set_inv(old(seen)),
        vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
    ensures vstd::std_specs::btree::btree_set_inv(final(seen)),
        out ==> retained_branch_visit(old(stack)@,final(stack)@,records,version),
        out ==> match old(stack)@.last() {
            crate::catalog_leaf_reference::ValidationVisit::Enter(root,parent) =>
                !old(seen)@.contains(root.object) && final(seen)@ == old(seen)@.insert(root.object)
                && exists|row:crate::ObjectRecord,left:crate::ObjectId,right:crate::ObjectId,bit:u64,left_summary:CatalogSummary,right_summary:CatalogSummary|
                    #![trigger fetch.ensures((owner,root.object),Ok(Some(row))), walk_transition(old(stack)@,
                        WalkEvent::Branch(root,parent,crate::catalog_summary::CatalogRoot {object:left,summary:left_summary},
                            crate::catalog_summary::CatalogRoot {object:right,summary:right_summary},root.object,(crate::catalog_summary::CatalogRoot {object:left,summary:left_summary},
                            crate::catalog_summary::CatalogRoot {object:right,summary:right_summary},bit),bit),final(stack)@)]
                    fetch.ensures((owner,root.object),Ok(Some(row)))
                    && records.contains_key(root.object) && row.same_contents(&records[root.object])
                    && row.contents().0 is Directory && row.contents().1 == version.number()
                    && row.contents().5 is Metadata && row.contents().4 == 0
                    && row.contents().2.len() == 57 && row.contents().2[0] == 1
                    && bit == vstd::bytes::spec_u64_from_le_bytes(row.contents().2.subrange(1,9))
                    && left_summary.logical_bytes == vstd::bytes::spec_u64_from_le_bytes(row.contents().2.subrange(9,17))
                    && left_summary.quota_bytes == vstd::bytes::spec_u64_from_le_bytes(row.contents().2.subrange(17,25))
                    && left_summary.entries == vstd::bytes::spec_u64_from_le_bytes(row.contents().2.subrange(25,33))
                    && right_summary.logical_bytes == vstd::bytes::spec_u64_from_le_bytes(row.contents().2.subrange(33,41))
                    && right_summary.quota_bytes == vstd::bytes::spec_u64_from_le_bytes(row.contents().2.subrange(41,49))
                    && right_summary.entries == vstd::bytes::spec_u64_from_le_bytes(row.contents().2.subrange(49,57))
                    && row.contents().3.len() == 2
                    && row.contents().3[0].fields() == (b"left"@,left,crate::ReferenceKind::Owns)
                    && row.contents().3[1].fields() == (b"right"@,right,crate::ReferenceKind::Owns)
                    && walk_transition(old(stack)@,WalkEvent::Branch(root,parent,
                        crate::catalog_summary::CatalogRoot {object:left,summary:left_summary},
                        crate::catalog_summary::CatalogRoot {object:right,summary:right_summary},
                        root.object,(crate::catalog_summary::CatalogRoot {object:left,summary:left_summary},
                            crate::catalog_summary::CatalogRoot {object:right,summary:right_summary},bit),bit),final(stack)@),
            _ => false,
        },
{
    let crate::catalog_leaf_reference::ValidationVisit::Enter(root,_) = &stack[stack.len()-1] else { unreachable!() };
    let load = |id:crate::ObjectId| -> (out:Result<crate::ObjectRecord,E>)
        requires id == root.object,
        ensures out matches Ok(record) ==> fetch.ensures((owner,id),Ok(Some(record))),
    {
        crate::catalog_leaf_reference::required_record(
            owner,id,
            |p:&u64,key:crate::ObjectId| -> (out:Result<Option<crate::ObjectRecord>,E>)
                requires p == owner && key == id,
                ensures fetch.ensures((p,key),out),
            { fetch(p,key) },
            |_| missing,
        )
    };
    let identity = |_:crate::ObjectId,record:crate::ObjectRecord| -> (out:Result<crate::ObjectRecord,E>)
        ensures out == Ok(record),
    { Ok(record) };
    let Ok(record) = crate::catalog_leaf_reference::load_validation_node(*root,load,identity)
        else { return false; };
    assert(fetch.ensures((owner,root.object),Ok(Some(record))));
    assert(records.contains_key(root.object) && record.same_contents(&records[root.object]));
    if !crate::catalog_leaf_reference::catalog_node_type(&record,version) || record.logical_bytes() != 0 { return false; }
    let bytes = record.canonical_bytes();
    if bytes.len() != 57 || bytes[0] != 1 { return false; }
    let Some(bit) = crate::catalog_leaf_reference::branch_bit(bytes) else { return false; };
    let Some((left,right)) = crate::catalog_leaf_reference::branch_targets(&record) else { return false; };
    let Some(left_summary) = crate::catalog_summary::decode_summary(bytes,9) else { return false; };
    let Some(right_summary) = crate::catalog_summary::decode_summary(bytes,33) else { return false; };
    if crate::catalog_summary::matches_branch_summary(root.summary,left_summary,right_summary) != Some(true) {
        return false;
    }
    let left = crate::catalog_summary::CatalogRoot::from_summary(left,left_summary);
    let right = crate::catalog_summary::CatalogRoot::from_summary(right,right_summary);
    enter_catalog_branch(stack,seen,left,right,bit)
}

proof fn preserve_record_contents(first:&crate::ObjectRecord,middle:&crate::ObjectRecord,last:&crate::ObjectRecord)
    requires first.same_contents(middle), middle.same_contents(last),
    ensures first.same_contents(last),
{
    let a = first.contents().3;
    let b = middle.contents().3;
    let c = last.contents().3;
    assert forall|i:int| 0 <= i < a.len() implies
        (#[trigger] a[i]).fields() == (#[trigger] c[i]).fields() by {
        assert(a[i].fields() == b[i].fields());
        assert(b[i].fields() == c[i].fields());
    };
}

/// Schedule a retained catalog branch using the checked cold arena read.
fn enter_recovered_catalog_branch<M,H,I>(
    stack:&mut Vec<CatalogVisit<BranchChildren>>, seen:&mut std::collections::BTreeSet<crate::ObjectId>,
    recovered:&crate::hosted_recovered_roots::Loaded<u64>,
    reader:&crate::read_admission::Reader<M>,
    index:&std::collections::BTreeMap<crate::ObjectId,crate::ArenaLocation>,
    owner:&u64,format:crate::indexed_frame::Format,hash:H,identify:I,version:crate::ObjectFormatVersion,
) -> (out:bool)
    where M:crate::positional_read::Media,
        H:Fn([u8;8],u64,&[u8])->[u8;32] + Copy, I:Fn(&crate::ObjectRecord)->[u8;32] + Copy,
    requires old(stack)@.len() > 0, old(stack)@.last() is Enter,
        crate::hosted_recovered_roots::retained(recovered,reader.file.image(),index@,format.scheme),
        vstd::std_specs::btree::btree_map_inv(index),vstd::std_specs::btree::btree_set_inv(old(seen)),
        vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
    ensures vstd::std_specs::btree::btree_set_inv(final(seen)),
        out ==> retained_branch_visit(old(stack)@,final(stack)@,recovered.records@,version),
{
    let fetch = |principal:&u64,id:crate::ObjectId| -> (out:Result<Option<crate::ObjectRecord>,
        crate::indexed_frame::SingleError<M::Error>>)
        ensures out matches Ok(Some(row)) ==>
            recovered.records@.contains_key(id) && row.same_contents(&recovered.records@[id]),
    {
        if !recovered.records.contains_key(&id) { return Ok(None); }
        proof {
            assert(recovered.known@.contains(id));
            assert(index@.contains_key(id));
        }
        let shared = crate::hosted_recovered_roots::cold_read_retained(
            recovered,reader,index,principal,id,format,hash,identify,
        );
        let ghost selected = shared;
        let out = crate::read_admission::owned_read(shared);
        proof {
            if let Ok(Some(row)) = &out {
                assert(selected is Ok && selected->Ok_0 is Some);
                let cached = selected->Ok_0->Some_0;
                assert(row.same_contents(&*cached));
                let retained = recovered.records@[id];
                assert(cached.same_contents(&retained));
                preserve_record_contents(row,&*cached,&retained);
            }
        }
        out
    };
    enter_recorded_catalog_branch(
        stack,seen,owner,fetch,version,crate::indexed_frame::SingleError::Placement,Ghost(recovered.records@),
    )
}


}
