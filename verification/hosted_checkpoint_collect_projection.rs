//! Tie checkpoint collector slot selection to the projection reader.
use super::*;
verus! {

/// Connect the native collector certificate to every complete projection
/// walk reading the same owner and head through that decoder.
pub(crate) proof fn collected_slot_for_projection<P,E,Read>(
    owner:&P,head:ObjectId,tree:Option<ObjectId>,steps:Seq<Step>,end:Option<ObjectId>,
    read:Read,key:Seq<u8>,
)
    where Read:Fn(&P,ObjectId)->Result<crate::delta_chain::Head,E>,
    requires crate::checkpoint_fold::follows(owner,Some(head),steps,end,read),
        crate::checkpoint_fold::ends_at(owner,steps,end,tree,read),
        agreeing_reads(owner,read,read),
    ensures forall|chain:crate::delta_chain::Chain,terminal:Option<ObjectId>|
        #[trigger] crate::delta_chain::complete(owner,head,chain,terminal,read)
            ==> chain.tree==tree && terminal==end
                && crate::checkpoint_fold::chain_slots(steps).get(key)
                    == crate::checkpoint_fold::chain_slots(chain.newest_first@).get(key),
{
    use crate::delta_chain::{self,Head};
    let totals=match end {
        Some(id)=>choose|t:crate::checkpoint_totals::NodeTotals|
            #[trigger] read.ensures((owner,id),Ok(Head::Checkpoint {tree,totals:t})),
        None=>crate::checkpoint_totals::NodeTotals {entries:0,logical_bytes:0,quota_bytes:0},
    };
    let folded=ReplayTrace {steps,tree,totals};
    assert(trace_complete(owner,head,folded,end,read));
    assert forall|chain:delta_chain::Chain,terminal:Option<ObjectId>|
        #[trigger] delta_chain::complete(owner,head,chain,terminal,read)
            implies chain.tree==tree && terminal==end
                && crate::checkpoint_fold::chain_slots(steps).get(key)
                    == crate::checkpoint_fold::chain_slots(chain.newest_first@).get(key) by {
        complete_replays_agree(owner,head,folded,end,read,trace(chain),terminal,read);
    }
}

}
