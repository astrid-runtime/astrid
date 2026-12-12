//! Confirm one directory descriptor while its pathname still identifies it.
use vstd::prelude::*;

verus! {

pub(super) fn confirm<D,P: ?Sized,E,V,S>(
    directory: &D, path: &P, verify: V, sync: S,
) -> (out: Result<(),E>)
    where V: Fn(&D,&P)->Result<(),E>, S: FnOnce(&D)->Result<(),E>,
    requires verify.requires((directory,path)),
        verify.ensures((directory,path),Ok(())) ==> sync.requires((directory,)),
    ensures match out {
        Ok(()) => verify.ensures((directory,path),Ok(())) && sync.ensures((directory,),Ok(())),
        Err(error) => verify.ensures((directory,path),Err(error))
            || (verify.ensures((directory,path),Ok(())) && sync.ensures((directory,),Err(error))),
    },
{
    verify(directory,path)?;
    assert(verify.ensures((directory,path),Ok(())));
    sync(directory)?;
    verify(directory,path)
}

}
