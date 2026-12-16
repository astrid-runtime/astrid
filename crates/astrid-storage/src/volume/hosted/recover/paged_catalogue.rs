//! Namespace publication for a verified paged checkpoint.
use std::collections::BTreeMap;
use vstd::prelude::*;

verus! {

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

}
