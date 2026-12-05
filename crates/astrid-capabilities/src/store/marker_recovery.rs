//! Keep recovered token authority private until both marker namespaces have been read.
use super::{
    authority::{self, Marker, TokenStatus},
    marker_batch,
};
use std::{collections::HashMap, hash::Hash};
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::{
    laws_eq::obeys_concrete_eq,
    std_specs::hash::{hash_map_inv, obeys_key_model},
};

verus! {
broadcast use vstd::std_specs::hash::group_hash_axioms;

pub(super) struct Pending<K> {
    kind:Marker,
    groups:HashMap<K,Vec<Marker>>,
}

pub(super) enum Progress<K> {
    Pending(Pending<K>),
    Ready(HashMap<K,TokenStatus>),
}

impl<K:Eq+Hash> Pending<K> {
    pub(super) closed spec fn groups(&self) -> Map<K,Vec<Marker>> {self.groups@}
    pub(super) closed spec fn kind(&self) -> Marker {self.kind}
    pub(super) closed spec fn valid(&self) -> bool {hash_map_inv(&self.groups)}

    pub(super) fn start() -> (out:Self)
        requires obeys_key_model::<K>(),
        ensures out.valid(),out.kind() is Revoked,out.groups()==Map::<K,Vec<Marker>>::empty(),
    {
        Self{kind:Marker::recovery_order()[0],groups:HashMap::new()}
    }

    pub(super) fn namespace(&self) -> (name:&'static str)
        ensures name@==match self.kind() {Marker::Revoked=>"caps:revoked"@,Marker::Consumed=>"caps:used"@},
    {
        self.kind.namespace()
    }

    pub(super) fn accept<T,E,D:Fn(&T)->Result<K,E>>(self,keys:&[T],decode:D)
        -> (out:Result<Progress<K>,E>)
        requires self.valid(),obeys_key_model::<K>(),obeys_concrete_eq::<K>(),
            forall|i:int| 0<=i<keys.len() ==> decode.requires((&keys@[i],)),
        ensures exists|ids:Seq<K>,groups:Map<K,Vec<Marker>>|
            #[trigger] marker_batch::grouped(self.groups(),groups,ids,self.kind()) &&
            marker_batch::decoded(keys@,ids,decode) && match out {
                Err(e)=>ids.len()<keys.len() && decode.ensures((&keys@[ids.len() as int],),Err(e)),
                Ok(Progress::Pending(next))=>ids.len()==keys.len() && self.kind() is Revoked &&
                    next.kind() is Consumed && next.valid() && next.groups()==groups,
                Ok(Progress::Ready(live))=>ids.len()==keys.len() && self.kind() is Consumed &&
                    hash_map_inv(&live) && live@.dom()==groups.dom() &&
                    forall|id:K| groups.contains_key(id) ==> (#[trigger] live@[id].revoked(),live@[id].used())==authority::replay(groups[id]@),
            },
    {
        let mut groups=self.groups;
        let result=marker_batch::group(&mut groups,keys,self.kind,decode);
        let ghost ids=choose|ids:Seq<K>| #[trigger] marker_batch::grouped(self.groups(),groups@,ids,self.kind()) &&
            marker_batch::decoded(keys@,ids,decode) && match result {
                Ok(())=>ids.len()==keys.len(),
                Err(e)=>ids.len()<keys.len() && decode.ensures((&keys@[ids.len() as int],),Err(e)),
            };
        result?;
        match self.kind {
            Marker::Revoked=>Ok(Progress::Pending(Self{kind:Marker::recovery_order()[1],groups})),
            Marker::Consumed=>Ok(Progress::Ready(authority::recover_authority(groups))),
        }
    }
}

}
