//! Materialize the issued destination projection for hosted proof consumers.
use super::*;
verus! {
impl<L,T:Copy,H:Copy> Destinations<L,&T,&H> {
    pub(crate) fn copied(self) -> (out:Destinations<L,T,H>)
        ensures out.parts()==(self.parts().0,*self.parts().1,*self.parts().2),
    {Destinations {lease:self.lease,mount:*self.mount,backing:*self.backing}}
}

}
