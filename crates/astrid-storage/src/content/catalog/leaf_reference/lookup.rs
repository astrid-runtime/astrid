//! Keep owned read resources across the same selected catalog lookup step.
use super::{LookupStep, ObjectId};
use vstd::prelude::*;
verus! {
pub(in super::super) fn lookup_step_state<S,C,V,E,Read>(state:S,object:ObjectId,name:&super::super::ContentName,read:Read)
    -> (out:Result<(S,LookupStep<C,V>),E>)
    where Read:FnOnce(S,ObjectId,&super::super::ContentName)->Result<(S,LookupStep<C,V>),E>,
    requires read.requires((state,object,name)),
    ensures read.ensures((state,object,name),out),
{ read(state,object,name) }
/// Run one catalog step using the exact requested object and key.
pub(in super::super) fn lookup_step<C,V,E,Read>(
    object: ObjectId, name: &super::super::ContentName, read: Read,
) -> (out: Result<LookupStep<C,V>,E>)
    where Read: FnOnce(ObjectId,&super::super::ContentName)->Result<LookupStep<C,V>,E>,
    requires read.requires((object,name)),
    ensures read.ensures((object,name),out),
{
    let load=|():(),object:ObjectId,name:&super::super::ContentName| -> (out:Result<((),LookupStep<C,V>),E>)
        requires read.requires((object,name)),
        ensures match out {
            Ok(((),step))=>read.ensures((object,name),Ok(step)),
            Err(error)=>read.ensures((object,name),Err(error)),
        },
    { Ok(((),read(object,name)?)) };
    let ((),step)=lookup_step_state((),object,name,load)?;
    Ok(step)
}


}
