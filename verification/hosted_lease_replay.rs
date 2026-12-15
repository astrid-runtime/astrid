//! Tie the recoverable mounted acknowledgement to its exact storage receipt.
use crate::{RootState, ObjectId, commit_outcome::CommitOutcome, root_transition, storage_callback};
use vstd::prelude::*;

verus! {

// A valid journal transition for an admitted replacement may apply to the
// predecessor, recognize an already published successor, or refuse a conflict.
pub(super) fn mount_root_replay_preserves_the_admitted_transition(
    held: crate::ObjectId, observed: Option<crate::ObjectId>,
    prior: crate::RootState, receipt: crate::commit_outcome::CommitOutcome,
    recovered: Option<crate::RootState>,
) -> (decision: Option<crate::root_transition::Replay>)
    ensures decision.is_some() == (observed == Some(held)
        && receipt.binding().0.generation.value() as int == prior.generation.value() as int + 1),
        decision matches Some(result) ==> {
            &&& (result is Apply) == (recovered == Some(prior))
            &&& (result is AlreadyPublished) == (recovered == Some(receipt.binding().0))
            &&& (result is Conflict) == (recovered != Some(prior) && recovered != Some(receipt.binding().0))
        },
{
    use crate::root_transition::{self, matches_root};
    let replacement = receipt.complete(
        |root:crate::RootState,_:u64| -> (out:crate::RootState)
            ensures out == root,
        { root },
    );
    if !crate::RootState::matches_entry(Some(held), observed)
        || !root_transition::valid_successor(Some(prior), replacement) {
        return None;
    }
    let actual = root_transition::optional(recovered);
    let expected = root_transition::version(prior);
    let next = root_transition::version(replacement);
    proof {
        if let Some(recovered_root) = recovered {
            if matches_root(actual, Some(expected)) {
                recovered_root.generation.same_value(prior.generation);
                assert(recovered_root.commit.digest() =~= prior.commit.digest());
                crate::ObjectId::same_digest(recovered_root.commit, prior.commit);
            }
            if matches_root(actual, Some(next)) {
                recovered_root.generation.same_value(replacement.generation);
                assert(recovered_root.commit.digest() =~= replacement.commit.digest());
                crate::ObjectId::same_digest(recovered_root.commit, replacement.commit);
            }
        }
    }
    Some(root_transition::replay(actual, Some(expected), next))
}

/// Replay of the acknowledged successor recognizes that exact root.
fn mounted_receipt_round_trips_through_acknowledgement(
    held:ObjectId, prior:RootState, receipt:CommitOutcome, length:u64,
) -> (out:(Result<(RootState,u64),u8>,Option<root_transition::Replay>))
    requires receipt.binding().0.generation.value() as int == prior.generation.value() as int + 1,
    ensures out.0 == Ok((receipt.binding().0,length)),
        out.1 matches Some(root_transition::Replay::AlreadyPublished),
{
    let root = receipt.root();
    let reply = storage_callback::acknowledge_write(Ok(root),length,
        |committed:RootState,bytes:u64| -> (ack:(RootState,u64))
            ensures ack == (committed,bytes),
        { (committed,bytes) });
    let replay = mount_root_replay_preserves_the_admitted_transition(held,Some(held),prior,receipt,Some(root));
    (reply,replay)
}

}
