//! Bind a reclaimed region's destination extent to its streamed copy.
use vstd::prelude::*;

verus! {

/// Leave an empty region empty. Install nonempty bytes using the exact
/// destination offset returned by copying the selected source.
pub(super) fn copy_region<K,S,E,C>(key:&K,source:&S,length:u64,copy:C)
    -> (out:Result<Option<(u64,u64)>,E>)
    where C:FnOnce(&K,&S,u64)->Result<u64,E>,
    requires length!=0 ==> copy.requires((key,source,length)),
    ensures match out {
        Ok(None)=>length==0,
        Ok(Some((width,at)))=>length>0 && width==length && copy.ensures((key,source,length),Ok(at)),
        Err(error)=>length>0 && copy.ensures((key,source,length),Err(error)),
    },
{
    if length==0 {
        return Ok(None);
    }
    let at=copy(key,source,length)?;
    Ok(Some((length,at)))
}

}
