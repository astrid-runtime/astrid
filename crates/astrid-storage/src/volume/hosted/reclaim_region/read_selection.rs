//! Borrow the exact selected region while reading from one volume state.
use std::collections::BTreeMap;
use vstd::prelude::*;

verus! {

/// Read only the region selected by the exact key from this namespace.
pub(in super::super) fn select_read_region<'a,K:Ord,V>(
    regions:&'a BTreeMap<K,V>,key:&K,
) -> (out:Option<&'a V>)
    requires vstd::std_specs::btree::btree_map_inv(regions),
        vstd::laws_cmp::obeys_cmp::<K>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<K>(),
    ensures
        out.is_some()==regions@.contains_key(*key),
        out matches Some(selected) ==> *selected==regions@[*key],
{
    broadcast use vstd::std_specs::btree::group_btree_axioms;
    regions.get(key)
}

/// Run the read while borrowing the selected entry from the same state.
pub(in super::super) fn with_read_region<'a,K:Ord,V,T,E,Read,Missing>(
    regions:&'a BTreeMap<K,V>,key:&K,read:Read,missing:Missing,
) -> (out:Result<T,E>)
    where Read:FnOnce(&'a V)->Result<T,E>,Missing:FnOnce()->E,
    requires vstd::std_specs::btree::btree_map_inv(regions),
        vstd::laws_cmp::obeys_cmp::<K>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<K>(),
        missing.requires(()),
        forall|v:&'a V| regions@.contains_key(*key) && *v==regions@[*key]
            ==> #[trigger] read.requires((v,)),
    ensures if regions@.contains_key(*key) {
        exists|v:&'a V| *v==regions@[*key] && #[trigger] read.ensures((v,),out)
    } else {
        out matches Err(e) && missing.ensures((),e)
    },
{
    let Some(selected)=select_read_region(regions,key) else { return Err(missing()); };
    let out=read(selected);
    assert(exists|v:&'a V| *v==regions@[*key] && #[trigger] read.ensures((v,),out));
    out
}

}
