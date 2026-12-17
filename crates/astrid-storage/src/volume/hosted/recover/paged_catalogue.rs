//! Namespace publication for a verified paged checkpoint.
use std::collections::{BTreeMap, BTreeSet};
use vstd::prelude::*;

verus! {

/// Dispatch the authenticated snapshot without changing its bytes or address.
pub(super) fn decode_snapshot<'a,N,E,L,P>(
    payload:&'a [u8],offset:u64,sequence:u64,paged:bool,legacy:L,decode_paged:P,
) -> (out:Result<N,E>)
    where L:FnOnce(&'a [u8],u64)->Result<N,E>,
        P:FnOnce(&'a [u8],u64,u64)->Result<N,E>,
    requires
        paged ==> decode_paged.requires((payload,offset,sequence)),
        !paged ==> legacy.requires((payload,offset)),
    ensures if paged { decode_paged.ensures((payload,offset,sequence),out) }
        else { legacy.ensures((payload,offset),out) },
{
    if paged {
        decode_paged(payload,offset,sequence)
    } else {
        legacy(payload,offset)
    }
}

/// Release a namespace only after validation of the catalogue decoded from
/// this payload and Commit boundary.
pub(super) fn decode_paged_namespace<'a,C,N,E,D,V>(
    payload:&'a [u8],offset:u64,sequence:u64,decode:D,validate:V,
) -> (out:Result<N,E>)
    where D:FnOnce(&'a [u8],u64,u64)->Result<C,E>,
        V:FnOnce(C,u64,u64)->Result<N,E>,
    requires decode.requires((payload,offset,sequence)),
        forall|catalogue:C| #[trigger] decode.ensures((payload,offset,sequence),Ok(catalogue))
            ==> validate.requires((catalogue,offset,sequence)),
    ensures out matches Ok(namespace) ==> exists|catalogue:C|
        #[trigger] decode.ensures((payload,offset,sequence),Ok(catalogue))
        && validate.ensures((catalogue,offset,sequence),Ok(namespace)),
{
    let decoded=decode(payload,offset,sequence);
    let catalogue=decoded?;
    assert(decode.ensures((payload,offset,sequence),Ok(catalogue)));
    validate(catalogue,offset,sequence)
}

/// Build the replacement privately. Each source entry must pass the caller's
/// complete region check before it can become part of the returned namespace.
pub(super) fn validate_catalogue<'a,K:Ord,V,W,E,F,C>(
    source:&'a BTreeMap<K,V>,check:F,copy_key:C,
) -> (out:Result<BTreeMap<K,W>,E>)
    where F:Fn(&'a V)->Result<W,E>, C:Fn(&'a K)->K,
    requires vstd::std_specs::btree::btree_map_inv(source),
        vstd::laws_cmp::obeys_cmp::<K>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<K>(),
        forall|key:&'a K| #[trigger] copy_key.requires((key,)),
        forall|key:&'a K, cloned:K| #[trigger] copy_key.ensures((key,),cloned) ==> cloned==*key,
        forall|value:&'a V| #[trigger] check.requires((value,)),
    ensures out matches Ok(result) ==> {
        &&& result@.dom()==source@.dom()
        &&& forall|key:K| #[trigger] source@.contains_key(key) ==> exists|value:&'a V|
            *value==source@[key] && #[trigger] check.ensures((value,),Ok(result@[key]))
    },
{
    #[cfg(verus_keep_ghost)]
    use vstd::std_specs::{btree::into_iter,iter::IteratorSpec};
    broadcast use vstd::std_specs::btree::group_btree_axioms;
    let mut iter=source.iter();
    let ghost rows=into_iter(iter);
    let ghost refs=iter.remaining();
    let ghost index=0int;
    let mut result=BTreeMap::new();
    loop
        invariant
            0<=index<=refs.len(), iter.remaining()==refs.skip(index),
            refs.unref().to_set()==source@.kv_pairs(),
            refs.unref()==rows, rows.len()==refs.len(),
            forall|i:int| 0<=i<refs.len() ==> source@.contains_key(*refs[i].0)
                && source@[*refs[i].0]==*refs[i].1,
            forall|i:int| 0<=i<index ==> result@.contains_key(*refs[i].0),
            forall|key:K| #[trigger] result@.contains_key(key) ==>
                source@.contains_key(key) && exists|value:&'a V|
                *value==source@[key] && #[trigger] check.ensures((value,),Ok(result@[key])),
            forall|key:&'a K| #[trigger] copy_key.requires((key,)),
            forall|key:&'a K, cloned:K| #[trigger] copy_key.ensures((key,),cloned) ==> cloned==*key,
            forall|value:&'a V| #[trigger] check.requires((value,)),
            vstd::std_specs::btree::btree_map_inv(&result),
            vstd::laws_cmp::obeys_cmp::<K>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<K>(),
        decreases rows.len()-index,
    {
        let Some((key,value))=iter.next() else {
            proof {
                assert(refs.skip(index).len()==0);
                assert(index==refs.len());
                refs.unref().to_set_ensures();
                assert forall|key:K| #[trigger] source@.contains_key(key)
                    implies result@.contains_key(key) by {
                    let pair=(key,source@[key]);
                    assert(source@.kv_pairs().contains(pair));
                    assert(refs.unref().contains(pair));
                    let i=choose|i:int| 0<=i<refs.len() && refs.unref()[i]==pair;
                    assert(refs.unref()[i]==(*refs[i].0,*refs[i].1));
                    assert(result@.contains_key(*refs[i].0));
                }
                assert(result@.dom() =~= source@.dom());
            }
            return Ok(result);
        };
        assert((key,value)==refs[index]);
        assert(source@.contains_key(*key) && source@[*key]==*value);
        let state=check(value)?;
        let ghost previous=result@;
        let cloned=copy_key(key);
        assert(cloned==*key);
        result.insert(cloned,state);
        proof {
            assert(result@==previous.insert(*key,state));
            assert forall|i:int| 0<=i<index+1 implies
                result@.contains_key(#[trigger] *refs[i].0) by {
                if i<index { assert(previous.contains_key(*refs[i].0)); }
                else { assert(*refs[i].0==*key); }
            }
            assert(check.ensures((value,),Ok(state)));
            assert forall|k:K| #[trigger] result@.contains_key(k) implies
                source@.contains_key(k) && exists|v:&'a V|
                *v==source@[k] && #[trigger] check.ensures((v,),Ok(result@[k])) by {
                if k==*key {
                    assert(check.ensures((value,),Ok(result@[k])));
                } else {
                    assert(previous.contains_key(k));
                    assert(previous[k]==result@[k]);
                }
            }
            index=index+1;
        };
    }
}

/// Give the region constructor only the descriptor whose tree was checked.
pub(super) fn validated_region<R:Copy,W,E,V,C>(
    length:u64,root:Option<R>,verify:V,construct:C,
) -> (out:Result<W,E>)
    where V:FnOnce(R)->Result<(),E>, C:FnOnce(u64,Option<R>)->W,
    requires
        root matches Some(reference) ==> verify.requires((reference,)),
        (match root { None=>true, Some(reference)=>verify.ensures((reference,),Ok(())) })
            ==> construct.requires((length,root)),
    ensures match out {
        Ok(region)=>construct.ensures((length,root),region)
            && match root { None=>true, Some(reference)=>verify.ensures((reference,),Ok(())) },
        Err(error)=>root matches Some(reference) && verify.ensures((reference,),Err(error)),
    },
{
    if let Some(reference)=root {
        let checked=verify(reference);
        checked?;
        assert(verify.ensures((reference,),Ok(())));
    }
    Ok(construct(length,root))
}

pub(super) enum ClaimError { Overflow, Overlap }

pub(super) open spec fn disjoint_pages(offsets:Set<u64>,width:u64) -> bool {
    forall|left:u64,right:u64| #[trigger] offsets.contains(left) && #[trigger] offsets.contains(right)
        && left<right ==> left as int+width<=right
}

pub(super) open spec fn adjacent_pages(
    offsets:Set<u64>,start:u64,previous:Option<u64>,next:Option<u64>,
) -> bool {
    &&& match previous {
        Some(p)=>p<=start && offsets.contains(p)
            && forall|prior:u64| #[trigger] offsets.contains(prior) && prior<=start ==> prior<=p,
        None=>forall|prior:u64| #[trigger] offsets.contains(prior) ==> prior>start,
    }
    &&& match next {
        Some(n)=>n>=start && offsets.contains(n)
            && forall|prior:u64| #[trigger] offsets.contains(prior) && prior>=start ==> prior>=n,
        None=>forall|prior:u64| #[trigger] offsets.contains(prior) ==> prior<start,
    }
}

/// Check the adjacent starts reported by the ordered set before claiming a page.
pub(super) fn claim_page<N>(
    offsets:&mut BTreeSet<u64>,start:u64,width:u64,neighbors:N,
) -> (out:Result<(),ClaimError>)
    where N:Fn(&BTreeSet<u64>,u64)->(Option<u64>,Option<u64>),
    requires width>0, vstd::std_specs::btree::btree_set_inv(old(offsets)),
        disjoint_pages(old(offsets)@,width),
        forall|prior:u64| #[trigger] old(offsets)@.contains(prior) ==> prior as int+width<=u64::MAX,
        forall|set:&BTreeSet<u64>| #[trigger] neighbors.requires((set,start)),
        forall|set:&BTreeSet<u64>,observed:(Option<u64>,Option<u64>)|
            #[trigger] neighbors.ensures((set,start),observed) ==>
                adjacent_pages(set@,start,observed.0,observed.1),
    ensures
        vstd::std_specs::btree::btree_set_inv(final(offsets)),
        disjoint_pages(final(offsets)@,width),
        forall|prior:u64| #[trigger] final(offsets)@.contains(prior) ==> prior as int+width<=u64::MAX,
        out.is_err() ==> final(offsets)@==old(offsets)@,
        out.is_ok() ==> final(offsets)@==old(offsets)@.insert(start)
            && !old(offsets)@.contains(start),
{
    broadcast use vstd::std_specs::btree::group_btree_axioms;
    let Some(end)=start.checked_add(width) else { return Err(ClaimError::Overflow); };
    let (previous,next)=neighbors(offsets,start);
    if match previous { Some(p)=>p.saturating_add(width)>start, None=>false } {
        return Err(ClaimError::Overlap);
    }
    if match next { Some(n)=>n<end, None=>false } {
        return Err(ClaimError::Overlap);
    }
    proof {
        assert(adjacent_pages(offsets@,start,previous,next));
        assert forall|prior:u64| #[trigger] offsets@.contains(prior) implies
            prior as int+width<=start || end<=prior by {
            if prior<=start {
                assert(previous is Some);
                let p=previous->Some_0;
                assert(prior<=p && offsets@.contains(p));
                assert(p as int+width<=u64::MAX);
            } else {
                assert(next is Some);
                assert(prior>=next->Some_0);
            }
        }
        assert(!offsets@.contains(start));
    }
    offsets.insert(start);
    proof {
        assert forall|a:u64,b:u64| #[trigger] offsets@.contains(a) && #[trigger] offsets@.contains(b)
            && a<b implies a as int+width<=b by {
            if a==start { assert(old(offsets)@.contains(b)); }
            else if b==start { assert(old(offsets)@.contains(a)); }
            else {
                assert(old(offsets)@.contains(a));
                assert(old(offsets)@.contains(b));
            }
        }
    }
    Ok(())
}

}
