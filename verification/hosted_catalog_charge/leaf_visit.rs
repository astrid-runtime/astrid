//! Bind a scheduled leaf visit to its catalog row and owning file record.
use crate::{ContentName,ObjectId,ObjectRecord,ObjectFormatVersion,catalog_leaf_reference as catalog,
    catalog_summary::{CatalogRoot,ValidatedRange},file_wire};
use std::collections::{BTreeMap,BTreeSet};
use vstd::{prelude::*,laws_cmp::{obeys_cmp,obeys_cmp_concrete_eq},std_specs::btree::{btree_map_inv,btree_set_inv}};

verus! {

fn enter_recorded_leaf<N,L,F,D,P,A,E>(
    stack:&mut Vec<super::CatalogVisit<N>>,seen:&mut BTreeSet<ObjectId>,
    results:&mut BTreeMap<ObjectId,ValidatedRange<ContentName>>,
    catalog_version:ObjectFormatVersion, file_version:ObjectFormatVersion,
    leaf:L, file:F, decode:D, profile:A, missing:E,
) -> (out:Result<bool,E>)
    where L:Fn(ObjectId)->Result<ObjectRecord,E> + Copy,
        F:Fn(ObjectId)->Result<ObjectRecord,E> + Copy,
        D:for<'a> Fn(&'a [u8])->Option<&'a str> + Copy,
        A:Fn(u32,u32,u32,u64)->Result<P,E> + Copy, E:Copy,
    requires old(stack)@.len() > 0, old(stack)@.last() is Enter,
        btree_set_inv(old(seen)), btree_map_inv(old(results)),
        obeys_cmp::<ObjectId>(), obeys_cmp_concrete_eq::<ObjectId>(),
        forall|id:ObjectId| #[trigger] leaf.requires((id,)),
        forall|id:ObjectId| #[trigger] file.requires((id,)),
        forall|b:&[u8]| #[trigger] decode.requires((b,)),
        forall|a:u32,b:u32,c:u32,d:u64| #[trigger] profile.requires((a,b,c,d)),
    ensures btree_set_inv(final(seen)), btree_map_inv(final(results)),
        final(stack)@ == old(stack)@.drop_last(),
        out == Ok(true) ==> match old(stack)@.last() {
            catalog::ValidationVisit::Enter(root,bit) => {
                let range = final(results)@[root.object];
                &&& super::walk_transition(old(stack)@,super::WalkEvent::Leaf(root,bit),final(stack)@)
                &&& !old(seen)@.contains(root.object) && final(seen)@ == old(seen)@.insert(root.object)
                &&& final(results)@ == old(results)@.insert(root.object,range)
                &&& range.summary == root.summary
                &&& range.min.spelling() == range.max.spelling()
                &&& exists|row:ObjectRecord,owned:ObjectId,descriptor:ObjectRecord,h:file_wire::Header,p:P|
                    #![trigger leaf.ensures((root.object,),Ok(row)),file.ensures((owned,),Ok(descriptor)),
                        h.wire(),profile.ensures((h.minimum,h.average,h.maximum,h.seed),Ok(p))]
                    leaf.ensures((root.object,),Ok(row))
                    && row.contents().0 is Directory && row.contents().1 == catalog_version.number()
                    && row.contents().5 is Metadata && super::catalog_leaf_file(row,&range.min,owned)
                    && file.ensures((owned,),Ok(descriptor)) && file_wire::file_record(descriptor,file_version)
                    && h.wire() == descriptor.contents().2 && h.logical == root.summary.logical_bytes
                    && profile.ensures((h.minimum,h.average,h.maximum,h.seed),Ok(p))
            },
            _ => false,
        },
{
    let check = |root:CatalogRoot,_:Option<u64>| -> (out:Result<ValidatedRange<ContentName>,E>)
        ensures out matches Ok(range) ==> range.summary == root.summary
            && range.min.spelling() == range.max.spelling()
            && exists|row:ObjectRecord,owned:ObjectId,descriptor:ObjectRecord,h:file_wire::Header,p:P|
                #![trigger leaf.ensures((root.object,),Ok(row)),file.ensures((owned,),Ok(descriptor)),
                    h.wire(),profile.ensures((h.minimum,h.average,h.maximum,h.seed),Ok(p))]
                leaf.ensures((root.object,),Ok(row))
                && row.contents().0 is Directory && row.contents().1 == catalog_version.number()
                && row.contents().5 is Metadata && super::catalog_leaf_file(row,&range.min,owned)
                && file.ensures((owned,),Ok(descriptor)) && file_wire::file_record(descriptor,file_version)
                && h.wire() == descriptor.contents().2 && h.logical == root.summary.logical_bytes
                && profile.ensures((h.minimum,h.average,h.maximum,h.seed),Ok(p)),
    {
        let read = |_:(),id:ObjectId| -> (out:Result<((),ObjectRecord),E>)
            ensures out matches Ok(((),row)) ==> leaf.ensures((id,),Ok(row)),
        { Ok(((),leaf(id)?)) };
        let check_file = |_:(),id:ObjectId,len:u64| -> (out:Result<(),E>)
            ensures out.is_ok() ==> exists|descriptor:ObjectRecord,h:file_wire::Header,p:P|
                #![trigger file.ensures((id,),Ok(descriptor)),h.wire(),
                    profile.ensures((h.minimum,h.average,h.maximum,h.seed),Ok(p))]
                file.ensures((id,),Ok(descriptor)) && file_wire::file_record(descriptor,file_version)
                && h.wire() == descriptor.contents().2 && h.logical == len
                && profile.ensures((h.minimum,h.average,h.maximum,h.seed),Ok(p)),
        {
            match file_wire::check_length(id,len,file_version,file,profile) {
                Ok(()) => Ok(()),
                Err(_) => Err(missing),
            }
        };
        let Ok(catalog::CheckedEnter::Leaf(range)) =
            catalog::load_node_entry(root,(),catalog_version,read,decode,check_file)
            else { return Err(missing); };
        Ok(range)
    };
    super::enter_catalog_leaf(stack,seen,results,check)
}

}
