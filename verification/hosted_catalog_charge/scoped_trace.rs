//! Compose the production traversal with one owner-scoped record provider.
use super::driver_trace::{self, Visit};
use crate::{
    ObjectFormatVersion, ObjectId, ObjectRecord, catalog_leaf_reference as catalog,
    catalog_summary::{CatalogRoot, CatalogValidation}, file_wire,
};
use vstd::{laws_cmp::{obeys_cmp, obeys_cmp_concrete_eq}, prelude::*};

verus! {

pub(super) open spec fn retained_record(
    records:Map<ObjectId,ObjectRecord>, id:ObjectId, record:ObjectRecord,
) -> bool {
    records.contains_key(id) && record.same_contents(&records[id])
}

pub(super) open spec fn retained_file(
    records:Map<ObjectId,ObjectRecord>, id:ObjectId, len:u64, version:ObjectFormatVersion,
) -> bool {
    exists|row:ObjectRecord,header:file_wire::Header|
        #![trigger retained_record(records,id,row), header.wire()]
        retained_record(records,id,row)
        && file_wire::file_record(row,version)
        && header.wire() == row.contents().2 && header.logical == len
}

pub(super) open spec fn retained_entry(
    records:Map<ObjectId,ObjectRecord>, root:CatalogRoot, version:ObjectFormatVersion,
    file_version:ObjectFormatVersion, action:catalog::CheckedEnter,
) -> bool {
    exists|row:ObjectRecord| #[trigger] retained_record(records,root.object,row)
        && catalog::checked_node_fields(root,&row,version,
            |id,len| retained_file(records,id,len,file_version),action)
}

fn check_scoped_entry<F,D,A,P>(
    root:CatalogRoot, fetch:F, decode:D, profile:A,
    version:ObjectFormatVersion, file_version:ObjectFormatVersion,
    Ghost(records):Ghost<Map<ObjectId,ObjectRecord>>,
) -> (out:Result<catalog::CheckedEnter,u8>)
    where F:Fn(ObjectId)->Result<ObjectRecord,u8> + Copy,
        D:for<'a> Fn(&'a [u8])->Option<&'a str> + Copy,
        A:Fn(u32,u32,u32,u64)->Result<P,u8> + Copy,
    requires forall|id:ObjectId| #[trigger] fetch.requires((id,)),
        forall|id:ObjectId,row:ObjectRecord|
            #[trigger] fetch.ensures((id,),Ok(row)) ==> retained_record(records,id,row),
        forall|bytes:&[u8]| #[trigger] decode.requires((bytes,)),
        forall|a:u32,b:u32,c:u32,d:u64| #[trigger] profile.requires((a,b,c,d)),
    ensures out matches Ok(action) ==> retained_entry(records,root,version,file_version,action),
{
    let read = |_:(),id:ObjectId| -> (out:Result<((),ObjectRecord),u8>)
        ensures out matches Ok(((),row)) ==> retained_record(records,id,row),
    {
        Ok(((),fetch(id)?))
    };
    let file = |_:(),id:ObjectId,len:u64| -> (out:Result<(),u8>)
        ensures out.is_ok() ==> retained_file(records,id,len,file_version),
    {
        match file_wire::check_length(id,len,file_version,fetch,profile) {
            Ok(()) => Ok(()),
            Err(_) => Err(0),
        }
    };
    match catalog::load_node_entry(root,(),version,read,decode,file) {
        Ok(action) => {
            proof {
                let (state,row) = choose|state:(),row:ObjectRecord|
                    #[trigger] read.ensures(((),root.object),Ok((state,row)))
                    && catalog::checked_node_fields(root,&row,version,
                        |id,len| file.ensures((state,id,len),Ok(())),action);
                assert(catalog::checked_node_fields(root,&row,version,
                    |id,len| retained_file(records,id,len,file_version),action));
            }
            Ok(action)
        },
        Err(_) => Err(0),
    }
}

pub(super) open spec fn retained_catalog_trace(
    root:CatalogRoot,records:Map<ObjectId,ObjectRecord>,
    version:ObjectFormatVersion,file_version:ObjectFormatVersion,
) -> bool {
    let admitted = |node:CatalogRoot,action:catalog::CheckedEnter|
        retained_entry(records,node,version,file_version,action);
    exists|stacks:Seq<Seq<Visit>>,states:Seq<catalog::CatalogState>|
        #[trigger] driver_trace::admitted_trace(root,stacks,states,admitted)
}

pub(super) fn validate_scoped_catalog<F,D,A,P>(
    root:CatalogRoot, fetch:F, decode:D, profile:A,
    version:ObjectFormatVersion, file_version:ObjectFormatVersion,
    Ghost(records):Ghost<Map<ObjectId,ObjectRecord>>,
) -> (out:Result<CatalogValidation,catalog::ValidationError<catalog::VisitError<u8>>>)
    where F:Fn(ObjectId)->Result<ObjectRecord,u8> + Copy,
        D:for<'a> Fn(&'a [u8])->Option<&'a str> + Copy,
        A:Fn(u32,u32,u32,u64)->Result<P,u8> + Copy,
    requires obeys_cmp::<ObjectId>(), obeys_cmp_concrete_eq::<ObjectId>(),
        forall|id:ObjectId| #[trigger] fetch.requires((id,)),
        forall|id:ObjectId,row:ObjectRecord|
            #[trigger] fetch.ensures((id,),Ok(row)) ==> retained_record(records,id,row),
        forall|bytes:&[u8]| #[trigger] decode.requires((bytes,)),
        forall|a:u32,b:u32,c:u32,d:u64| #[trigger] profile.requires((a,b,c,d)),
    ensures out matches Ok(validation) ==> validation.root == Some(root.object)
        && validation.summary == root.summary
        && retained_catalog_trace(root,records,version,file_version),
{
    let table = &Ghost(records);
    let check = |node:CatalogRoot| -> (out:Result<catalog::CheckedEnter,u8>)
        ensures out matches Ok(action) ==> retained_entry(table@,node,version,file_version,action),
    {
        check_scoped_entry(node,fetch,decode,profile,version,file_version,*table)
    };
    let ghost admitted = |node:CatalogRoot,action:catalog::CheckedEnter|
        retained_entry(records,node,version,file_version,action);
    proof {
        assert forall|node:CatalogRoot| #[trigger] check.requires((node,)) by {};
        assert forall|node:CatalogRoot,action:catalog::CheckedEnter|
            #[trigger] check.ensures((node,),Ok(action)) implies admitted(node,action) by {};
    }
    driver_trace::validate(root,check,Ghost(admitted))
}

/// Carry the exact successful traversal result through the checked memo gate.
fn publish_scoped_catalog<F,D,A,P,E,Sample,Publish>(
    root:CatalogRoot, fetch:F, decode:D, profile:A,
    versions:(ObjectFormatVersion,ObjectFormatVersion),
    owner:&u64, expected:Option<crate::RootState>,
    epochs:(crate::memo_admission::MemoEpoch,crate::memo_admission::MemoEpoch),
    sample:Sample, publish:Publish, Ghost(records):Ghost<Map<ObjectId,ObjectRecord>>,
) -> (published:bool)
    where F:Fn(ObjectId)->Result<ObjectRecord,u8> + Copy,
        D:for<'a> Fn(&'a [u8])->Option<&'a str> + Copy,
        A:Fn(u32,u32,u32,u64)->Result<P,u8> + Copy,
        Sample:FnOnce(&u64)->Result<Option<crate::RootState>,E>,
        Publish:FnOnce(&u64,CatalogValidation),
    requires obeys_cmp::<ObjectId>(), obeys_cmp_concrete_eq::<ObjectId>(),
        forall|id:ObjectId| #[trigger] fetch.requires((id,)),
        forall|id:ObjectId,row:ObjectRecord|
            #[trigger] fetch.ensures((id,),Ok(row)) ==> retained_record(records,id,row),
        forall|bytes:&[u8]| #[trigger] decode.requires((bytes,)),
        forall|a:u32,b:u32,c:u32,d:u64| #[trigger] profile.requires((a,b,c,d)),
        sample.requires((owner,)),
        forall|value:CatalogValidation| #[trigger] publish.requires((owner,value)),
    ensures published ==> epochs.0.value() < u64::MAX && epochs.0.value() == epochs.1.value()
        && sample.ensures((owner,),Ok(expected))
        && retained_catalog_trace(root,records,versions.0,versions.1)
        && exists|value:CatalogValidation| #[trigger] publish.ensures((owner,value),())
            && value.root == Some(root.object) && value.summary == root.summary,
{
    let Ok(validation) = validate_scoped_catalog(
        root,fetch,decode,profile,versions.0,versions.1,Ghost(records),
    ) else { return false; };
    epochs.0.publish_if_current(epochs.1,owner,expected,validation,sample,publish)
}


}
