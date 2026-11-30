//! Carry the file named by a successful profile write through device-session drain.
use vstd::prelude::*;

verus! {

/// A device removal published at a specific profile path.
#[derive(Debug, Eq, PartialEq)]
pub struct PublishedRemoval<P,K> {
    target:P,
    key:K,
}

impl<P,K> PublishedRemoval<P,K> {
    pub closed spec fn publication(&self) -> (P,K) { (self.target,self.key) }

    pub(super) fn publish<R,E,W>(target:P, key:K, profile:&R, write:W)
        -> (out:Result<Self,E>)
        where W:FnOnce(&P,&R)->Result<(),E>,
        requires write.requires((&target,profile)),
        ensures match out {
            Ok(p)=>p.publication()==(target,key) && write.ensures((&target,profile),Ok(())),
            Err(e)=>write.ensures((&target,profile),Err(e)),
        },
    {
        write(&target,profile)?;
        Ok(Self {target,key})
    }

    /// Principal and fingerprint selected for retirement.
    pub fn subject(&self) -> (key:&K)
        ensures *key==self.publication().1,
    { &self.key }

    /// Release the supplied retirement receipt after confirming the published path.
    ///
    /// # Errors
    /// Returns the barrier error for that path.
    pub fn confirm<T,E,F>(&self,receipt:T,barrier:F) -> (out:Result<T,E>)
        where F:FnOnce(&P)->Result<(),E>,
        requires barrier.requires((&self.publication().0,)),
        ensures match out {
            Ok(r)=>r==receipt && barrier.ensures((&self.publication().0,),Ok(())),
            Err(e)=>barrier.ensures((&self.publication().0,),Err(e)),
        },
    {
        barrier(&self.target)?;
        Ok(receipt)
    }
}

}
