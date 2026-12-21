//! Tie the recoverable mounted acknowledgement to its exact storage receipt.
use crate::{RootState, ObjectId, commit_outcome::CommitOutcome, root_transition, storage_callback};
use vstd::prelude::*;

verus! {

// A valid journal transition for an admitted replacement may apply to the
// predecessor, recognize an already published successor, or refuse a conflict.
pub(crate) fn mount_root_replay_preserves_the_admitted_transition(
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

/// Compose the checked worker and completion path with replay of a committed write.
/// The backend supplies the committed receipt after persistence succeeds.
fn admitted_write_acknowledgement_replays(
    lease:u64, backing:u64, retained:Option<u64>, fresh:Option<u64>, fence:Option<u64>,
    live:bool, operation:crate::storage_filesystem::StorageFilesystemOperationV1,
    held:ObjectId, prior:RootState, receipt:CommitOutcome, length:u64,
) -> (out:Option<((RootState,u64),root_transition::Replay)>)
    requires storage_callback::access_class(operation) == storage_callback::OperationClass::Write,
        receipt.binding().0.generation.value() as int == prior.generation.value() as int + 1,
    ensures out.is_some() == (live && retained == Some(lease) && fresh == Some(lease)
        && fence == Some(backing)),
        out matches Some((reply,replay)) ==> reply == (receipt.binding().0,length)
            && replay is AlreadyPublished,
{
    use crate::storage_callback::OperationClass;
    use crate::storage_filesystem::StorageFilesystemOperationV1 as Operation;
    let worker = storage_callback::prepare_worker(fence,live,(lease,backing),operation,
        |guard:&u64,target:&(u64,u64)| -> (matches:bool)
            ensures matches == (*guard == target.1),
        { *guard == target.1 },
    )?;
    let retained = retained?;
    let worker = worker.retain_matching(retained,
        |permit:&u64, selected:&((u64,u64),Operation,OperationClass)| -> (matches:bool)
            ensures matches == (*permit == selected.0.0),
        { *permit == selected.0.0 },
    )?;
    let (admitted,reply) = worker.acquire_and_run(
        |_:&((u64,u64),Operation,OperationClass)| -> (out:Option<u64>)
            ensures out == fresh,
        { fresh },
        |permit:&u64, selected:&((u64,u64),Operation,OperationClass)| -> (matches:bool)
            ensures matches == (*permit == selected.0.0),
        { *permit == selected.0.0 },
        |permit:&u64, guard:&(Option<u64>,u64), selected:((u64,u64),Operation,OperationClass)|
            -> (out:(RootState,u64))
            ensures out == (receipt.binding().0,length),
        {
            let result = storage_callback::complete_filesystem(
                (permit,guard),selected.0,selected.1,selected.2,
                |_:&u64,_:&(Option<u64>,u64),_:(u64,u64),_:Operation|
                    -> (out:Result<RootState,u8>)
                    ensures out == Ok(receipt.binding().0),
                { Ok(receipt.root()) },
                |_:Option<bool>| {},
            );
            let reply = storage_callback::acknowledge_write(result,length,
                |root:RootState,n:u64| -> (ack:(RootState,u64))
                    ensures ack == (root,n),
                { (root,n) });
            match reply {
                Ok(ack) => ack,
                Err(_) => { assert(false); unreached() },
            }
        },
    );
    assert(admitted@ == fresh);
    let ack = reply?;
    let replay = mount_root_replay_preserves_the_admitted_transition(
        held,Some(held),prior,receipt,Some(ack.0),
    );
    match replay {
        Some(decision) => Some((ack,decision)),
        None => { assert(false); unreached() },
    }
}


type StorageResult = Result<CommitOutcome,u64>;

/// Observe the selected result through the storage receipt's one-shot transitions.
pub(crate) fn poll_mount_receipt(selected:u64,row:(u64,StorageResult),interrupted:bool)
    -> (out:Option<StorageResult>)
    ensures out == if selected == row.0 && !interrupted { Some(row.1) } else { None },
{
    use crate::group_receipt::{Slot,Action};
    let mut slot = Slot::Waiting;
    if selected == row.0 {
        let notified = slot.complete(row.1);
        assert(notified);
    }
    if interrupted {
        // The receipt can still complete after reply delivery is abandoned.
        assert(selected == row.0 ==> slot == Slot::Ready(row.1));
        return None;
    }
    let result = match slot.poll() {
        Some(Action::Complete(value)) => Some(value),
        _ => None,
    };
    let repeated = slot.poll();
    assert(repeated.is_none());
    result
}

/// A mounted acknowledgement from the checked batch frontier uses the root
/// published for that submission, even if a later row updates the same owner.
fn mounted_group_acknowledgement<D,P,F>(
    batch:Vec<crate::guest_kv_model::AcceptedRoot>,
    writer:crate::guest_kv_model::WriterRoots,persist:P,advance:F,
    submission:(usize,u64),length:u64,unavailable:u64,
) -> (out:(u64,Result<(RootState,u64),u64>))
    where P:FnOnce(&Vec<crate::guest_kv_model::AcceptedRoot>)->Result<D,u64>,
        F:FnOnce(D)->Result<(),u64>,
    requires submission.0 < batch.len(), batch@[submission.0 as int].receipt == submission.1, vstd::std_specs::btree::btree_map_inv(&writer),
        vstd::laws_cmp::obeys_cmp::<u64>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
        vstd::pervasive::obeys_clone_eq::<u64>(),
        persist.requires((&batch,)),forall|d:D| #[trigger] persist.ensures((&batch,),Ok(d)) ==> advance.requires((d,)),
    ensures out.0 == submission.1,
        out.1 matches Ok((root,extent)) ==>
            root == batch@[submission.0 as int].prepared.binding().2 && extent == length
            && exists|d:D| #[trigger] persist.ensures((&batch,),Ok(d)) && advance.ensures((d,),Ok(())),
        out.1 matches Err(reply) ==> exists|error:u64|
            (persist.ensures((&batch,),Err(error))
                || (exists|d:D| #[trigger] persist.ensures((&batch,),Ok(d)) && advance.ensures((d,),Err(error))))
            && reply == if submission.0 == 0 { error } else { unavailable },
{
    let (_,done) = crate::guest_kv_model::group_root_receipts(batch,writer,persist,advance,unavailable);
    let row = done[submission.0];
    let Some(result) = poll_mount_receipt(submission.1,row,false) else {
        assert(false);
        unreached()
    };
    let receipt = match result {
        Ok(receipt) => receipt,
        Err(error) => return (row.0,Err(error)),
    };
    let reply = storage_callback::acknowledge_write(Ok(receipt.root()),length,
        |root:RootState,n:u64| -> (ack:(RootState,u64))
            ensures ack == (root,n),
        { (root,n) },
    );
    (row.0,reply)
}

/// A committed root can outlive reply delivery. The transport observes a
/// success only for the selected lease, request and extent while the gate is live.
pub(crate) fn poll_committed_mount_reply(
    gate:&crate::runtime_work_state::State,lease:u64,request:u64,
    row:(u64,StorageResult),selected:u64,interrupted:bool,live:bool,
    extent:u64,stale_message:&str,
) -> (out:Option<(u64,u64,RootState,u64)>)
    ensures out.is_some() == (selected == row.0 && !interrupted
        && row.1.is_ok() && !gate.parts().0 && live),
        out matches Some((l,q,root,n)) ==> l == lease && q == request
            && row.1.unwrap().binding().0 == root && n == extent,
{
    use crate::mount_wire_reply::{StorageFilesystemSuccessV2 as Success,StorageFilesystemOutcomeV2 as Outcome};
    let Some(Ok(receipt)) = poll_mount_receipt(selected,row,interrupted) else { return None; };
    let root = receipt.root();
    let reply = storage_callback::acknowledge_write(Ok::<RootState,u64>(root),extent,
        |committed:RootState,n:u64| -> (out:(RootState,Success))
            ensures out == (committed,Success::Written(n)),
        { (committed,Success::Written(n)) },
    );
    let Ok((ack,outcome)) = reply else { assert(false); unreached() };
    crate::hosted_mount_reply_transport::poll_bound_mount_success(
        gate,lease,request,outcome,live,stale_message,
        |l:u64,q:u64,payload:Outcome| -> (sent:(u64,u64,RootState,u64))
            requires payload == Outcome::Success(Success::Written(extent)),
            ensures sent == (l,q,ack,extent),
        { (l,q,ack,extent) },
    )
}


}
