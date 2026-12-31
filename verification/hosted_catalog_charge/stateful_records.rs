//! Decode records through the shared state-carrying catalog walk.
use super::*;
verus! {
pub(crate) open spec fn recorded_path<S,Load>(load:Load,owner:&u64,name:&crate::ContentName,
    root:crate::ObjectId,leaf:crate::ObjectId,hops:Seq<BranchHop>) -> bool
    where Load:Fn(S,&u64,crate::ObjectId)->Option<(S,crate::ObjectRecord)>,
{
    &&& if hops.len()==0 {root==leaf} else {hops[0].0==root && hops.last().2==leaf}
    &&& forall|i:int| 0<=i<hops.len() ==> {
        let hop=#[trigger] hops[i];
        &&& (i>0 ==> hops[i-1].2==hop.0 && hops[i-1].1<hop.1)
        &&& exists|before:S,after:S,record:crate::ObjectRecord|
            #[trigger] load.ensures((before,owner,hop.0),Some((after,record)))
            && record_action(record,name,crate::catalog_leaf_reference::LookupStep::Branch((hop.1,hop.2)))
    }
}
/// The loaded row justifies the returned action, independent of closure syntax.
pub(crate) closed spec fn record_action(record:crate::ObjectRecord,key:&crate::ContentName,
    action:crate::catalog_leaf_reference::LookupStep<(u64,crate::ObjectId),crate::ObjectId>) -> bool {
    match action {
        crate::catalog_leaf_reference::LookupStep::Done(Some(file))=>catalog_leaf_file(record,key,file),
        crate::catalog_leaf_reference::LookupStep::Branch((bit,child))=>catalog_route(record,key,child)
            && bit==vstd::bytes::spec_u64_from_le_bytes(record.contents().2.subrange(1,9)),
        _=>true,
    }
}
/// Unpack a checked branch certificate at consumers that need its wire fields.
pub(crate) proof fn branch_fields(record:crate::ObjectRecord,key:&crate::ContentName,bit:u64,child:crate::ObjectId)
    requires record_action(record,key,crate::catalog_leaf_reference::LookupStep::Branch((bit,child))),
    ensures catalog_route(record,key,child)
        && bit==vstd::bytes::spec_u64_from_le_bytes(record.contents().2.subrange(1,9)),
{ reveal(record_action); }
pub(super) open spec fn read_certificate<S,Load>(load:Load,state:S,principal:&u64,id:crate::ObjectId,key:&crate::ContentName,
    result:Result<(S,crate::catalog_leaf_reference::LookupStep<(u64,crate::ObjectId),crate::ObjectId>),()>) -> bool
    where Load:Fn(S,&u64,crate::ObjectId)->Option<(S,crate::ObjectRecord)>,
{
    match result {
        Ok((after,action))=>exists|record:crate::ObjectRecord| #![trigger record_action(record,key,action)]
            load.ensures((state,principal,id),Some((after,record))) && record_action(record,key,action),
        Err(())=>true,
    }
}
proof fn certify_read<S,Load>(load:Load,state:S,principal:&u64,id:crate::ObjectId,key:&crate::ContentName,
    after:S,action:crate::catalog_leaf_reference::LookupStep<(u64,crate::ObjectId),crate::ObjectId>,record:crate::ObjectRecord)
    where Load:Fn(S,&u64,crate::ObjectId)->Option<(S,crate::ObjectRecord)>,
    requires load.ensures((state,principal,id),Some((after,record))),record_action(record,key,action),
    ensures read_certificate(load,state,principal,id,key,Ok((after,action))),
{
    reveal(read_certificate);
    assert(exists|row:crate::ObjectRecord| #[trigger] load.ensures((state,principal,id),Some((after,row)))
        && record_action(row,key,action)) by {
        assert(load.ensures((state,principal,id),Some((after,record))));
    }
}
/// Read the concrete terminal fact without opening wire predicates in the walk.
proof fn terminal_file(record:crate::ObjectRecord,key:&crate::ContentName,file:crate::ObjectId)
    requires record_action(record,key,crate::catalog_leaf_reference::LookupStep::Done(Some(file))),
    ensures catalog_leaf_file(record,key,file),
{ reveal(record_action); }
/// Forget only the ghost record value, retaining its checked read provenance.
proof fn erase_record<S,Load>(load:Load,state:S,principal:&u64,id:crate::ObjectId,key:&crate::ContentName,
    after:S,action:crate::catalog_leaf_reference::LookupStep<(u64,crate::ObjectId),crate::ObjectId>,record:crate::ObjectRecord)
    where Load:Fn(S,&u64,crate::ObjectId)->Option<(S,crate::ObjectRecord)>,
    requires load.ensures((state,principal,id),Some((after,record))),
        match action {
            crate::catalog_leaf_reference::LookupStep::Done(Some(file))=>catalog_leaf_file(record,key,file),
            crate::catalog_leaf_reference::LookupStep::Branch((bit,child))=>catalog_route(record,key,child)
                && bit==vstd::bytes::spec_u64_from_le_bytes(record.contents().2.subrange(1,9)),
            _=>true,
        },
    ensures exists|row:crate::ObjectRecord| #[trigger] load.ensures((state,principal,id),Some((after,row)))
        && record_action(row,key,action),
{
    reveal(record_action);
}

#[verifier::spinoff_prover]
pub(super) fn decode_step<S,Load,Decode>(state:S,principal:&u64,id:crate::ObjectId,key:&crate::ContentName,owner:&u64,name:&crate::ContentName,load:Load,decode:Decode)
        -> (step:Result<(S,crate::catalog_leaf_reference::LookupStep<(u64,crate::ObjectId),crate::ObjectId>,Ghost<crate::ObjectRecord>),()>)
        where Load:Fn(S,&u64,crate::ObjectId)->Option<(S,crate::ObjectRecord)>+Copy,
            Decode:Fn(&[u8])->Option<crate::ContentName>+Copy,
        requires principal==owner,key==name,
            load.requires((state,principal,id)),
            forall|bytes:&[u8]| #[trigger] decode.requires((bytes,)),
            forall|bytes:&[u8],value:crate::ContentName| #[trigger] decode.ensures((bytes,),Some(value)) ==> vstd::utf8::encode_utf8(value.spelling())==bytes@,
        ensures (forall|last:S,row:crate::ObjectRecord| #[trigger] load.ensures((state,principal,id),Some((last,row))) ==>
                crate::catalog_leaf_reference::supported_leaf(row)
                && row.contents().2.subrange(17,row.contents().2.len() as int)==vstd::utf8::encode_utf8(name.spelling()))
            && !load.ensures((state,principal,id),None)
            && (forall|bytes:&[u8],value:Option<crate::ContentName>|
                bytes@==vstd::utf8::encode_utf8(name.spelling()) && #[trigger] decode.ensures((bytes,),value)
                    ==> (value matches Some(key) && key.spelling()==name.spelling()))
            ==> (step matches Ok((_,crate::catalog_leaf_reference::LookupStep::Done(Some(_)),_))),
            step matches Ok((after,action,record)) ==> {
            &&& load.ensures((state,principal,id),Some((after,record@)))
            &&& match action {
                crate::catalog_leaf_reference::LookupStep::Done(Some(file))=>catalog_leaf_file(record@,key,file),
                crate::catalog_leaf_reference::LookupStep::Branch((bit,child))=>catalog_route(record@,key,child)
                    && bit==vstd::bytes::spec_u64_from_le_bytes(record@.contents().2.subrange(1,9)),
                _=>true,
            }
        },
    {
        let (after,record)=load(state,principal,id).ok_or(())?;
        let bytes=record.canonical_bytes();
        if bytes.len()==0 {return Err(());}
        match bytes[0] {
            0=>{
                let file=lookup_catalog_leaf(&record,key,decode).ok_or(())?;
                proof {
                    assert(load.ensures((state,principal,id),Some((after,record))));
                    assert(exists|row:crate::ObjectRecord| #[trigger] load.ensures((state,principal,id),Some((after,row)))
                        && catalog_leaf_file(row,key,file)) by {assert(catalog_leaf_file(record,key,file));}
                }
                Ok((after,crate::catalog_leaf_reference::LookupStep::Done(Some(file)),Ghost(record)))
            },
            1=>{
                let bit=crate::catalog_leaf_reference::branch_bit(bytes).ok_or(())?;
                let child=catalog_branch_route(&record,key).ok_or(())?;
                proof {
                    assert(load.ensures((state,principal,id),Some((after,record))));
                    assert(exists|row:crate::ObjectRecord| #[trigger] load.ensures((state,principal,id),Some((after,row)))
                        && catalog_route(row,key,child)
                        && bit==vstd::bytes::spec_u64_from_le_bytes(row.contents().2.subrange(1,9))) by {
                        assert(catalog_route(record,key,child));
                    }
                }
                Ok((after,crate::catalog_leaf_reference::LookupStep::Branch((bit,child)),Ghost(record)))
            },
            _=>Err(()),
        }
    }

/// Project the checked decoder result without changing the executable action.
#[verifier::spinoff_prover]
fn read_step<S,Load,Decode>(state:S,principal:&u64,id:crate::ObjectId,key:&crate::ContentName,owner:&u64,name:&crate::ContentName,load:Load,decode:Decode)
    -> (out:Result<(S,crate::catalog_leaf_reference::LookupStep<(u64,crate::ObjectId),crate::ObjectId>),()>)
    where Load:Fn(S,&u64,crate::ObjectId)->Option<(S,crate::ObjectRecord)>+Copy,
        Decode:Fn(&[u8])->Option<crate::ContentName>+Copy,
    requires principal==owner,key==name,load.requires((state,principal,id)),
        forall|bytes:&[u8]| #[trigger] decode.requires((bytes,)),
        forall|bytes:&[u8],value:crate::ContentName| #[trigger] decode.ensures((bytes,),Some(value)) ==> vstd::utf8::encode_utf8(value.spelling())==bytes@,
    ensures (forall|last:S,row:crate::ObjectRecord| #[trigger] load.ensures((state,principal,id),Some((last,row))) ==>
                crate::catalog_leaf_reference::supported_leaf(row)
                && row.contents().2.subrange(17,row.contents().2.len() as int)==vstd::utf8::encode_utf8(name.spelling()))
            && !load.ensures((state,principal,id),None)
            && (forall|bytes:&[u8],value:Option<crate::ContentName>|
                bytes@==vstd::utf8::encode_utf8(name.spelling()) && #[trigger] decode.ensures((bytes,),value)
                    ==> (value matches Some(key) && key.spelling()==name.spelling()))
            ==> (out matches Ok((_,crate::catalog_leaf_reference::LookupStep::Done(Some(_))))),
        read_certificate(load,state,principal,id,key,out),
{
    hide(catalog_leaf_file);hide(catalog_route);
    let (after,action,evidence)=decode_step(state,principal,id,key,owner,name,load,decode)?;
    proof { erase_record(load,state,principal,id,key,after,action,evidence@); }
    proof {
        let row=choose|row:crate::ObjectRecord| load.ensures((state,principal,id),Some((after,row)))
            && record_action(row,key,action);
        certify_read(load,state,principal,id,key,after,action,row);
    }
    let out=Ok((after,action));
    assert(read_certificate(load,state,principal,id,key,out));
    out
}

/// Project observed walk steps to the exact stored rows without opening codecs.
#[verifier::spinoff_prover]
proof fn project_walk<S,Load,Read>(load:Load,read:Read,owner:&u64,name:&crate::ContentName,
    root:crate::ObjectId,leaf:crate::ObjectId,file:crate::ObjectId,initial:S,after:S,
    prior:S,hops:Seq<BranchHop>,states:Seq<(S,S)>) -> (terminal:crate::ObjectRecord)
    where Load:Fn(S,&u64,crate::ObjectId)->Option<(S,crate::ObjectRecord)>,
        Read:Fn(S,&u64,crate::ObjectId,&crate::ContentName)->Result<(S,crate::catalog_leaf_reference::LookupStep<(u64,crate::ObjectId),crate::ObjectId>),()>,
    requires stateful_walk::observed_path(read,owner,name,root,leaf,initial,prior,hops,states),
        read.ensures((prior,owner,leaf,name),Ok((after,crate::catalog_leaf_reference::LookupStep::Done(Some(file))))),
        forall|state:S,id:crate::ObjectId,result:Result<(S,crate::catalog_leaf_reference::LookupStep<(u64,crate::ObjectId),crate::ObjectId>),()>|
            #[trigger] read.ensures((state,owner,id,name),result) ==> read_certificate(load,state,owner,id,name,result),
    ensures recorded_path(load,owner,name,root,leaf,hops),
        load.ensures((prior,owner,leaf),Some((after,terminal))),catalog_leaf_file(terminal,name,file),
{
    hide(catalog_leaf_file);hide(catalog_route);
    let terminal=choose|row:crate::ObjectRecord|
        load.ensures((prior,owner,leaf),Some((after,row)))
            && record_action(row,name,crate::catalog_leaf_reference::LookupStep::Done(Some(file)));
    terminal_file(terminal,name,file);
    assert forall|i:int| 0<=i<hops.len() implies {
        let hop=#[trigger] hops[i];
        &&& (i>0 ==> hops[i-1].2==hop.0 && hops[i-1].1<hop.1)
        &&& exists|before:S,last:S,record:crate::ObjectRecord|
            #[trigger] load.ensures((before,owner,hop.0),Some((last,record)))
            && record_action(record,name,crate::catalog_leaf_reference::LookupStep::Branch((hop.1,hop.2)))
    } by {
        let pair=states[i];
        assert(read.ensures((pair.0,owner,hops[i].0,name),Ok((pair.1,crate::catalog_leaf_reference::LookupStep::Branch((hops[i].1,hops[i].2))))));
    }
    terminal
}

#[verifier::spinoff_prover]
pub(crate) fn lookup<S,Load,Decode>(owner:&u64,root:crate::ObjectId,name:&crate::ContentName,initial:S,load:Load,decode:Decode)
    -> (out:Option<(S,crate::ObjectId,crate::ObjectId,Ghost<(Seq<BranchHop>,S,crate::ObjectRecord)>)>)
    where Load:Fn(S,&u64,crate::ObjectId)->Option<(S,crate::ObjectRecord)>+Copy,
        Decode:Fn(&[u8])->Option<crate::ContentName>+Copy,
    requires forall|state:S,id:crate::ObjectId| #[trigger] load.requires((state,owner,id)),
        forall|bytes:&[u8]| #[trigger] decode.requires((bytes,)),
        forall|bytes:&[u8],key:crate::ContentName| #[trigger] decode.ensures((bytes,),Some(key)) ==>
            vstd::utf8::encode_utf8(key.spelling())==bytes@,
    ensures (forall|last:S,row:crate::ObjectRecord| #[trigger] load.ensures((initial,owner,root),Some((last,row))) ==>
                crate::catalog_leaf_reference::supported_leaf(row)
                && row.contents().2.subrange(17,row.contents().2.len() as int)==vstd::utf8::encode_utf8(name.spelling()))
            && !load.ensures((initial,owner,root),None)
            && (forall|bytes:&[u8],value:Option<crate::ContentName>|
                bytes@==vstd::utf8::encode_utf8(name.spelling()) && #[trigger] decode.ensures((bytes,),value)
                    ==> (value matches Some(key) && key.spelling()==name.spelling()))
            ==> (out matches Some((after,leaf,file,evidence)) && leaf==root && evidence@.1==initial && evidence@.0.len()==0),
        out matches Some((after,leaf,file,evidence)) ==> {
        &&& load.ensures((evidence@.1,owner,leaf),Some((after,evidence@.2)))
        &&& catalog_leaf_file(evidence@.2,name,file)
        &&& recorded_path(load,owner,name,root,leaf,evidence@.0)
    },
{
    hide(catalog_leaf_file); hide(catalog_route);
    let read=|state:S,principal:&u64,id:crate::ObjectId,key:&crate::ContentName|
        -> (step:Result<(S,crate::catalog_leaf_reference::LookupStep<(u64,crate::ObjectId),crate::ObjectId>),()>)
        requires principal==owner,key==name,
        ensures (forall|last:S,row:crate::ObjectRecord| #[trigger] load.ensures((state,principal,id),Some((last,row))) ==>
                crate::catalog_leaf_reference::supported_leaf(row)
                && row.contents().2.subrange(17,row.contents().2.len() as int)==vstd::utf8::encode_utf8(name.spelling()))
            && !load.ensures((state,principal,id),None)
            && (forall|bytes:&[u8],value:Option<crate::ContentName>|
                bytes@==vstd::utf8::encode_utf8(name.spelling()) && #[trigger] decode.ensures((bytes,),value)
                    ==> (value matches Some(key) && key.spelling()==name.spelling()))
            ==> (step matches Ok((_,crate::catalog_leaf_reference::LookupStep::Done(Some(_))))),
            read_certificate(load,state,principal,id,key,step),
    {
        read_step(state,principal,id,key,owner,name,load,decode)
    };
    let (after,leaf,file,evidence)=stateful_walk::catalog_walk(owner,root,name,initial,read)?;
    let ghost hops=evidence@.1;
    let ghost terminal=project_walk(load,read,owner,name,root,leaf,file,initial,after,evidence@.0,hops,evidence@.2);
    Some((after,leaf,file,Ghost((hops,evidence@.0,terminal))))
}
}
