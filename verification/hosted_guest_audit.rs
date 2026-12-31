//! Guest audit queue admission composes the alias scope and the UID guard.
use crate::route_scope::{Scope, accepts_audit};
use vstd::prelude::*;

verus! {

fn self_audit_admission(
    subscriber: &[u8],
    publisher: Option<&[u8]>,
    authenticated: bool,
    owner: Option<&[u8; 32]>,
    actor: Option<&[u8; 32]>,
) -> (admitted: bool)
    ensures admitted == (
        authenticated
        && (publisher matches Some(alias) && alias@ == subscriber@)
        && (owner matches Some(expected) && (actor matches Some(actual) && expected@ == actual@))
    ),
{
    // Runtime routes also allow system messages in the general IPC scope.
    // A hosted self-only audit record must nevertheless have a named actor.
    publisher.is_some()
        && Scope::PrincipalOrSystem(subscriber).accepts(publisher)
        && accepts_audit(authenticated, false, owner, actor)
}

// Once a timeout wins the mutex, no late writer can admit the call.
/// The waited lane preserves the original completion and its observer. If the
/// lane cannot reserve a slot, it forwards the same record to ordinary admission.
fn http_completion_lane(
    closed:bool, queued:usize, capacity:usize, entry:u128, observer:u64,
) -> (out:(u128,Option<u64>))
    ensures out == (entry,if closed || queued >= capacity { None } else { Some(observer) }),
{
    use crate::audit_admission_state::{HttpCompletionAdmission,http_completion_admission};
    match http_completion_admission(closed,queued,capacity,entry,observer) {
        HttpCompletionAdmission::Waited(record,receipt) => (record,Some(receipt)),
        HttpCompletionAdmission::Fallback(record) => (record,None),
    }
}

/// Failed append releases exactly the original observer without acknowledgement.
fn failed_http_completion(observer:Option<u64>) -> (out:(Option<u64>,Option<u64>,bool))
    ensures out == (observer,None,false),
{
    use crate::audit_admission_state::{completion_ack,take_completion_observer};
    let mut pending = observer;
    let taken = take_completion_observer(&mut pending);
    (taken,pending,completion_ack(taken,false,|_:u64| ()))
}

/// Both settlement and retry refer to the original ordered batch.
fn preserve_http_completion_batch<S,T>(slots:Vec<S>, results:Vec<Result<T,u8>>)
    -> (out:(Vec<S>,bool))
    ensures out.0@ == slots@,
        out.1 == (results@.len() == slots@.len() &&
            forall|i:int| 0 <= i < results@.len() ==> (#[trigger] results@[i]).is_ok()),
{
    use crate::audit_admission_state::{audit_batch_settlement,BatchOutcome};
    let (selected,outcome) = audit_batch_settlement(slots,results);
    (selected,matches!(outcome,BatchOutcome::Complete))
}

fn audit_admission_abandonment_is_terminal(written: Result<(), String>) -> (next: Option<crate::audit_admission_state::AdmitState>)
    ensures next.is_none(),
{
    use crate::audit_admission_state::AdmitState;
    match AdmitState::Pending.abandon() {
        Some(abandoned) => abandoned.settle(written),
        None => unreachable!(),
    }
}

// Conversely, a timely settlement cannot be overwritten by timeout.
fn audit_admission_settlement_is_terminal(written: Result<(), String>) -> (next: Option<crate::audit_admission_state::AdmitState>)
    ensures next.is_none(),
{
    use crate::audit_admission_state::AdmitState;
    match AdmitState::Pending.settle(written) {
        Some(settled) => settled.abandon(),
        None => unreachable!(),
    }
}

fn audit_batch_releases_only_exact_successes(
    results: Vec<Result<(), u8>>, expected: usize,
) -> (released: bool)
    ensures released ==> (results@.len() == expected
        && forall|i: int| 0 <= i < results@.len() ==> (#[trigger] results@[i]).is_ok()),
{
    matches!(crate::audit_admission_state::batch_outcome(results, expected),
        crate::audit_admission_state::BatchOutcome::Complete)
}

fn audit_log_emits_ids_only_for_complete_storage_acknowledgements(
    acknowledgements: &[bool], count: usize,
) -> (committed: bool)
    ensures committed ==> (acknowledgements@.len() == count
        && forall|i: int| 0 <= i < acknowledgements@.len() ==> #[trigger] acknowledgements@[i]),
{
    crate::audit_batch_commit::complete(acknowledgements, count)
}

fn audit_log_receipts_keep_each_signed_id(
    entries: Vec<(u64,u64)>,
) -> (ids: Vec<Result<u64, u8>>)
    ensures ids@.len() == entries@.len(),
        forall|i: int| 0 <= i < ids@.len() ==> #[trigger] ids@[i] == Ok(entries@[i].1),
{
    crate::audit_batch_commit::receipts(entries,
        |entry: (u64,u64)| -> (id: u64) ensures id == entry.1 { entry.1 })
}

/// Compose the storage acknowledgement, log receipt order and writer
/// settlement. Each signed entry's ID stays at its original position.
fn settle_host_audit_receipts(entries:Vec<(u64,u64)>, acknowledgements:&[bool])
    -> (out:Option<(Vec<(u64,u64)>,Vec<Result<u64,u8>>)>)
    ensures ({
        let complete = acknowledgements@.len()==entries@.len()
            && forall|i:int| 0 <= i < acknowledgements@.len() ==> #[trigger] acknowledgements@[i];
        if complete {
            out matches Some((settled,ids)) && settled@==entries@ && ids@.len()==entries@.len()
            && forall|i:int| 0 <= i < ids@.len() ==> #[trigger] ids@[i] == Ok(entries@[i].1)
        } else { out.is_none() }
    }),
{
    if !crate::audit_batch_commit::complete(acknowledgements,entries.len()) {
        return None;
    }
    let mut copy = Vec::new();
    let mut index = 0;
    while index < entries.len()
        invariant index <= entries@.len(), copy@ == entries@.take(index as int),
        decreases entries@.len() - index,
    {
        copy.push(entries[index]);
        assert(copy@ =~= entries@.take(index as int + 1));
        index += 1;
    }
    assert(copy@ =~= entries@);
    let ghost copied = copy@;
    let ids = audit_log_receipts_keep_each_signed_id(copy);
    let mut output = Vec::new();
    let mut receipt = 0;
    while receipt < ids.len()
        invariant receipt <= ids@.len(), output@ == ids@.take(receipt as int),
        decreases ids@.len() - receipt,
    {
        output.push(ids[receipt]);
        assert(output@ =~= ids@.take(receipt as int + 1));
        receipt += 1;
    }
    assert(output@ =~= ids@);
    assert forall|i:int| 0 <= i < output@.len() implies #[trigger] output@[i] == Ok(entries@[i].1) by {
        assert(ids@[i] == Ok(copied[i].1));
    }
    let (settled,complete) = preserve_http_completion_batch(entries,ids);
    assert(complete);
    Some((settled,output))
}

fn atomic_audit_route(count:usize, limit:usize, supported:bool) -> (atomic:bool)
    ensures atomic == (count <= limit && supported),
{
    crate::audit_batch_commit::use_atomic_batch(count,limit,
        || -> (capable:bool) ensures capable == supported, { supported })
}

/// The two hosted callers keep the KV count within its ceiling, including
/// the pending-index mutation and a segment seal for each record.
fn hosted_audit_record_limits() -> (out:(usize,usize))
    ensures out.0 as int * 9 + 4 <= 1024, out.1 as int * 11 + 2 <= 1024,
        (out.0 as int + 1) * 9 + 4 > 1024,
        (out.1 as int + 1) * 11 + 2 > 1024,
{
    let live = crate::audit_batch_commit::bounded_audit_records(1024,4,9,128);
    let restart = crate::audit_batch_commit::bounded_audit_records(1024,2,11,128);
    (live,restart)
}

/// Startup can batch every receipt in the selected page within the proven
/// mixed-session ceiling even when each response adds a pending-index write.
fn bounded_http_restart_page(page:Vec<u64>) -> (out:Result<Vec<u64>,u8>)
    ensures out matches Ok(rows) ==> rows == page && rows.len() as int * 11 + 2 <= 1024,
        out matches Err(error) ==> error == 1 && page.len() > 92,
{
    let limits = hosted_audit_record_limits();
    assert(limits.1 == 92) by(nonlinear_arith)
        requires limits.1 as int * 11 + 2 <= 1024,
            (limits.1 as int + 1) * 11 + 2 > 1024;
    let out = crate::audit_admission_state::bound_recovery_page(page,limits.1,
        || -> (error:u8) ensures error == 1, { 1 });
    if let Ok(rows) = &out {
        assert(rows.len() as int * 11 + 2 <= 1024) by(nonlinear_arith)
            requires rows.len() <= limits.1, limits.1 == 92;
    }
    out
}

/// Every fallback append uses the pair at the current ordered result prefix.
fn audit_fallback_append(entries:&[(u64,Option<u64>)], completed:usize)
    -> (out:Option<(u64,Option<u64>)>)
    ensures out == if completed < entries@.len() { Some(entries@[completed as int]) } else { None },
{
    crate::audit_batch_commit::next_fallback_append(entries,completed,
        |entry:u64, head:Option<u64>| -> (out:(u64,Option<u64>))
            ensures out == (entry,head), { (entry,head) })
}

/// For a nonempty atomic batch, the backend's apply result is the
/// necessary and sufficient observation for writer settlement.
fn settle_atomic_host_audit(entries:Vec<(u64,u64)>, applied:bool)
    -> (out:Option<(Vec<(u64,u64)>,Vec<Result<u64,u8>>)>)
    requires entries@.len() > 0,
    ensures out.is_some() == applied,
        out matches Some((settled,ids)) ==> settled@ == entries@ && ids@.len() == entries@.len()
            && forall|i:int| 0 <= i < ids@.len() ==> #[trigger] ids@[i] == Ok(entries@[i].1),
{
    let acknowledgements = crate::audit_batch_commit::atomic_acknowledgements(entries.len(),applied);
    assert(acknowledgements@[0] == applied);
    settle_host_audit_receipts(entries,&acknowledgements)
}

/// A changed atomic audit batch releases no successful acknowledgement
/// until the root publisher confirms the exact staged mutation vector.
fn changed_audit_batch_after_root_publication(
    count:usize, matched:bool, changes:Vec<u64>, publication:Result<bool,u8>,
) -> (out:Result<Option<Vec<bool>>,u8>)
    requires changes.len() > 0,
    ensures match publication {
        Err(error) => out == Err(error),
        Ok(false) => out == Ok(None),
        Ok(true) => out matches Ok(Some(acks)) && acks.len() == count
            && forall|i:int| 0 <= i < count ==> (#[trigger] acks@[i]) == matched,
    },
{
    let committed = crate::mutation_ack::finish_batch(matched,changes,
        |rows:Vec<u64>| -> (published:Result<bool,u8>)
            requires rows == changes,
            ensures published == publication,
        { publication })?;
    let Some(receipt) = committed else { return Ok(None); };
    let applied = |receipt:bool| -> (observed:bool)
        ensures observed == receipt,
    { receipt };
    let acks = crate::audit_batch_commit::acknowledge_atomic_store(count,Ok::<bool,u8>(receipt),applied)?;
    assert forall|i:int| 0 <= i < count implies #[trigger] acks@[i] == matched by {
        let observed = choose|observed:bool| #[trigger] applied.ensures((receipt,),observed)
            && forall|j:int| 0 <= j < count ==> (#[trigger] acks@[j]) == observed;
        assert(observed == matched);
    }
    Ok(Some(acks))
}

/// For a changed response batch, restart can advance its cursor only if the
/// exact storage publication succeeded and the audit store matched its conditions.
fn restart_cursor_after_atomic_publication(
    page:Vec<u64>, changes:Vec<u64>, matched:bool, publication:Result<bool,u8>,
) -> (out:Result<Option<u64>,u8>)
    requires page.len() > 0, changes.len() > 0,
    ensures match publication {
        Err(error) => out == Err(error),
        Ok(false) => out == Err(1),
        Ok(true) => if matched { out == Ok(Some(page@.last())) } else { out == Err(1) },
    },
{
    let select = |id:&u64| -> (cursor:u64) ensures cursor == *id, { *id };
    let prepare = |id:u64| -> (out:Result<(u64,u64),u8>) ensures out == Ok((id,id)), { Ok((id,id)) };
    let prepared = crate::audit_admission_state::prepare_recovery_batch(page,select,prepare);
    assert(prepared.is_ok()) by {
        if let Err(error) = prepared {
            let i = choose|i:int| 0 <= i < page.len() && #[trigger] prepare.ensures((page@[i],),Err(error));
            assert(prepare.ensures((page@[i],),Err(error)));
        }
    }
    let batch = prepared.unwrap().unwrap();
    let (responses,append) = batch.start_append();
    assert(responses.len() == page.len());
    assert(append.count() == page.len());
    assert(append.cursor() == page@[page.len()-1]);
    assert(page@.last() == page@[page.len()-1]);
    let Some(acks) = changed_audit_batch_after_root_publication(responses.len(),matched,changes,publication)?
        else { return Err(1); };
    assert(acks.len() == responses.len());
    if matched {
        assert forall|i:int| 0 <= i < acks.len() implies #[trigger] acks@[i] by {
            assert(acks@[i] == matched);
        }
    } else {
        assert(!acks@[0]);
    }
    let settled = settle_host_audit_receipts(responses,&acks);
    assert(settled.is_some() == matched);
    let Some((_,receipts)) = settled else { return Err(1); };
    assert(receipts.len() == append.count());
    assert forall|i:int| 0 <= i < receipts.len() implies (#[trigger] receipts@[i]).is_ok() by {
        assert(receipts@[i].is_ok());
    }
    let cursor = append.acknowledge(receipts,|| -> (error:u8) ensures error == 1, { 1 });
    assert(cursor == Ok(Some(page@.last())));
    cursor
}

/// A restart continuation requires the acknowledged root to name the
/// submitted commit and the exact successor generation.
fn restart_cursor_after_root_receipt(
    page:Vec<u64>,changes:Vec<u64>,matched:bool,
    prior:Option<crate::RootState>,commit:crate::ObjectId,receipt:crate::RootState,
) -> (out:Result<Option<u64>,u8>)
    requires page.len()>0, changes.len()>0,
    ensures out == if receipt.commit != commit {
        Err(2)
    } else if receipt.generation.value() as int != match prior {
        Some(root) => root.generation.value() as int + 1, None => 0int,
    } {
        Err(3)
    } else if matched { Ok(Some(page@.last())) } else { Err(1) },
{
    let publication = match crate::kv_commit_receipt::validate(prior,commit,receipt) {
        Ok(_) => Ok(true),
        Err(crate::kv_commit_receipt::Mismatch::Commit) => Err(2),
        Err(crate::kv_commit_receipt::Mismatch::Generation) => Err(3),
    };
    restart_cursor_after_atomic_publication(page,changes,matched,publication)
}

/// A response root must pass both durable-group gates before its validated
/// commit receipt can release a restart continuation.
fn restart_cursor_after_group_frontier(
    page:Vec<u64>,changes:Vec<u64>,matched:bool,
    prior:Option<crate::RootState>,commit:crate::ObjectId,receipt:crate::RootState,
    persisted:Result<u64,u8>,frontier:Result<(),u8>,
) -> (out:Result<Option<u64>,u8>)
    requires page.len()>0, changes.len()>0,
    ensures out == match (persisted,frontier) {
        (Err(error),_) => Err(error),
        (Ok(_),Err(error)) => Err(error),
        (Ok(_),Ok(())) => if receipt.commit != commit { Err(2) }
            else if receipt.generation.value() as int != match prior {
                Some(root) => root.generation.value() as int + 1, None => 0int,
            } { Err(3) }
            else if matched { Ok(Some(page@.last())) } else { Err(1) },
    },
{
    use crate::group_frontier::PersistedGroup;
    let group = PersistedGroup::persist(changes,
        |submitted:&Vec<u64>| -> (out:Result<u64,u8>)
            requires *submitted == changes,
            ensures out == persisted,
        { persisted });
    let group = match group { Ok(group) => group, Err((_,error)) => return Err(error) };
    let published = group.publish(
        |durable:u64| -> (out:Result<(),u8>)
            requires persisted == Ok(durable),
            ensures out == frontier,
        { frontier });
    let (published,()) = match published { Ok(pair) => pair, Err((_,error)) => return Err(error) };
    let durable_changes = published.into_batch();
    assert(durable_changes == changes);
    restart_cursor_after_root_receipt(page,durable_changes,matched,prior,commit,receipt)
}

/// A conflicting recovery projection prevents startup from reading the index
/// version. Successful recovery passes the exact version address.
fn audit_startup_after_projection<'a>(
    projection_namespace:&'a str, projection_key:&'a str,
    expected:Option<&'a [u8]>, intended:&'a [u8],
    observed:Result<(bool,Option<&'a [u8]>),u8>, conflict:u8,
    index_address:(&'a str,&'a str),
) -> (out:Result<(&'a str,&'a str),u8>)
    ensures out == match observed {
        Err(error) => Err(error),
        Ok((swapped,current)) =>
            if swapped || (current matches Some(bytes) && bytes@ == intended@) {
                Ok(index_address)
            } else { Err(conflict) },
    },
{
    let recovered = crate::hosted_audit_replay::recover_projection(
        projection_namespace,projection_key,expected,intended,observed,conflict,
    );
    crate::audit_binding::after_write(index_address,recovered,
        |address:(&'a str,&'a str)| -> (read:(&'a str,&'a str))
            ensures read == address, { address })
}

/// Startup classifies the version only after the exact projection is recovered.
fn audit_index_after_recovery(
    observed:Result<(bool,Option<&[u8]>),u8>, intended:&[u8],
    version:Result<Option<Vec<u8>>,u8>, supported:u8, conflict:u8, unsupported:u8,
) -> (out:Result<bool,u8>)
    ensures out == match observed {
        Err(error) => Err(error),
        Ok((swapped,current)) => {
            if !swapped && !(current matches Some(bytes) && bytes@ == intended@) {
                Err(conflict)
            } else {
                match version {
                    Err(error) => Err(error),
                    Ok(None) => Ok(false),
                    Ok(Some(bytes)) =>
                        if bytes@ == seq![supported] { Ok(true) } else { Err(unsupported) },
                }
            }
        },
    },
{
    let address = audit_startup_after_projection(
        "projection","head",None,intended,observed,conflict,("index","version"),
    )?;
    let observed_version = crate::audit_binding::after_write(address,Ok::<(),u8>(()),
        |selected:(&str,&str)| -> (read:Result<Option<Vec<u8>>,u8>)
            requires selected == ("index","version"),
            ensures read == version, { version })??;
    crate::audit_binding::pending_index_ready(observed_version,supported,
        || -> (error:u8) ensures error == unsupported, { unsupported })
}

/// Only a missing version followed by a successful rebuild publishes a version.
fn publish_audit_index_after_recovery(
    observed:Result<(bool,Option<&[u8]>),u8>, intended:&[u8],
    version:Result<Option<Vec<u8>>,u8>, rebuilt:Result<(),u8>,
) -> (out:Result<Option<(&'static str,&'static str,u8)>,u8>)
    ensures out == match observed {
        Err(error) => Err(error),
        Ok((swapped,current)) => {
            if !swapped && !(current matches Some(bytes) && bytes@ == intended@) {
                Err(7u8)
            } else {
                match version {
                    Err(error) => Err(error),
                    Ok(Some(bytes)) => if bytes@ == seq![b'1'] { Ok(None) } else { Err(8u8) },
                    Ok(None) => match rebuilt {
                        Err(error) => Err(error),
                        Ok(()) => Ok(Some(("audit:http_pending_meta","version",b'1'))),
                    },
                }
            }
        },
    },
{
    if audit_index_after_recovery(observed,intended,version,b'1',7,8)? {
        return Ok(None);
    }
    let write = crate::audit_binding::publish_pending_version(
        rebuilt,"audit:http_pending_meta","version",b'1',
        |namespace:&'static str, key:&'static str, version:u8|
            -> (selected:(&'static str,&'static str,u8))
            ensures selected == (namespace,key,version), { (namespace,key,version) },
    )?;
    Ok(Some(write))
}

/// Restart advances to the selected page cursor only after a complete append.
fn reconciled_audit_page(results:Vec<Result<(),u8>>,count:usize,last:u64)
    -> (out:Result<Option<u64>,u8>)
    ensures
        out.is_ok() == (results@.len() == count
            && forall|i:int| 0 <= i < results@.len() ==> (#[trigger] results@[i]).is_ok()),
        out matches Ok(next) ==> next == Some(last),
        results@.len() != count ==> out == Err(1u8),
{
    crate::audit_admission_state::reconcile_page(results,count,last,
        || -> (error:u8) ensures error == 1u8, {1u8})
}

/// Only a reconciled audit log can reach the native producer factory.
fn native_producer_log(log:u64,reconciled:Result<(),u8>) -> (out:Result<u64,u8>)
    ensures out == match reconciled { Ok(()) => Ok(log), Err(error) => Err(error) },
{
    let ready = crate::audit_admission_state::PreparedAudit::after_reconcile(log,reconciled)?;
    Ok(ready.into_log())
}

/// Native producers receive the exact selected log when the authenticated
/// recovery page is exhausted, with no producer log on read failure.
fn producer_log_after_recovery_read(
    log:u64, read:Result<Vec<u64>,u8>,
) -> (out:Result<u64,u8>)
    ensures out == match read {
        Err(error) => Err(error),
        Ok(page) if page.len() == 0 => Ok(log),
        Ok(_) => Err(1u8),
    },
{
    let page = read?;
    let prepared = crate::audit_admission_state::PreparedAudit::after_exhaustion(log,page.len(),1u8)?;
    Ok(prepared.into_log())
}

/// Restart preserves a recorded UID and rejects an incompatible audit format.
fn recovered_audit_identity(principal:Option<u64>,uid:Option<u128>,supports_uid:bool)
    -> (out:Result<(u64,Option<u128>),u8>)
    ensures out == if !supports_uid && uid.is_some() { Err(1u8) }
        else { match principal { Some(owner) => Ok((owner,uid)), None => Err(2u8) } },
{
    crate::audit_admission_state::admit_recovery_principal(principal,uid,supports_uid,
        || -> (error:u8) ensures error == 1u8, {1u8},
        || -> (error:u8) ensures error == 2u8, {2u8})
}

/// Recovery copies the receipt linkage and request observations into the response.
fn recovered_audit_response(id:u128,run:u64,sequence:u64,actor:Option<u64>)
    -> (out:crate::audit_admission_state::RecoveryRequest<Option<u128>,u64,u64>)
    ensures out.id == Some(id), out.run == run, out.sequence == sequence, out.actor == actor,
{
    crate::audit_admission_state::RecoveryRequest { id,run,sequence,actor }.linked_response()
}

/// Restart submits the ordered responses prepared from this exact receipt page.
fn prepared_restart_page(page:Vec<u64>,bad:u64) -> (out:Result<Option<(Vec<u64>,u64)>,u8>)
    ensures match out {
        Ok(None) => page.len() == 0,
        Ok(Some(parts)) => page.len() > 0 && parts.0@ == page@ && parts.1 == page@.last()
            && forall|i:int| 0 <= i < page.len() ==> #[trigger] parts.0@[i] != bad,
        Err(error) => error == 1u8 && page@.contains(bad),
    },
{
    let select = |id:&u64| -> (cursor:u64) ensures cursor == *id, { *id };
    let prepare = |id:u64| -> (out:Result<u64,u8>) ensures out == if id == bad {Err(1u8)} else {Ok(id)},
        { if id == bad {Err(1u8)} else {Ok(id)} };
    match crate::audit_admission_state::prepare_recovery_batch(page,select,prepare) {
        Ok(None) => Ok(None),
        Ok(Some(batch)) => {
            let parts = batch.into_parts();
            assert(select.ensures((&page@[page.len()-1],),parts.1));
            assert(page@.last() == page@[page.len()-1]);
            assert(parts.0@ =~= page@) by {
                assert forall|i:int| 0 <= i < page.len() implies parts.0@[i] == page@[i] by {
                    assert(prepare.ensures((page@[i],),Ok(parts.0@[i])));
                }
            }
            assert forall|i:int| 0 <= i < page.len() implies #[trigger] parts.0@[i] != bad by {
                assert(prepare.ensures((page@[i],),Ok(parts.0@[i])));
            }
            Ok(Some(parts))
        },
        Err(error) => {
            let ghost i = choose|i:int| 0 <= i < page.len() && #[trigger] prepare.ensures((page@[i],),Err(error));
            assert(page@[i] == bad);
            assert(page@.contains(bad));
            Err(error)
        },
    }
}

/// Every admitted restart response must receive a success before its
/// original page cursor can be used for the next read.
fn settled_restart_batch(page:Vec<u64>,results:Vec<Result<(),u8>>)
    -> (out:Result<Option<u64>,u8>)
    ensures if page.len() == 0 { out == Ok(None) } else {
        (out.is_ok() == (results.len() == page.len()
            && forall|i:int| 0 <= i < results@.len() ==> (#[trigger] results@[i]).is_ok()))
        && (out matches Ok(next) ==> next == Some(page@.last()))
    },
{
    let select = |id:&u64| -> (cursor:u64) ensures cursor == *id, { *id };
    let prepare = |id:u64| -> (out:Result<u64,u8>) ensures out == Ok(id), { Ok(id) };
    let prepared = crate::audit_admission_state::prepare_recovery_batch(page,select,prepare);
    assert(prepared.is_ok()) by {
        if let Err(error) = prepared {
            let i = choose|i:int| 0 <= i < page.len() && #[trigger] prepare.ensures((page@[i],),Err(error));
            assert(prepare.ensures((page@[i],),Err(error)));
        }
    }
    let Some(batch) = prepared.unwrap() else { return Ok(None); };
    let (_,append) = batch.start_append();
    assert(append.cursor() == page@[page.len()-1]);
    assert(page@.last() == page@[page.len()-1]);
    append.acknowledge(results,|| -> (error:u8) ensures error == 1, { 1 })
}

/// Only a fully acknowledged page supplies the exact cursor and proven
/// record bound to the next hosted restart read.
fn next_restart_read(page:Vec<u64>,results:Vec<Result<(),u8>>)
    -> (out:Result<Option<(Option<u64>,usize)>,u8>)
    ensures if page.len() == 0 { out == Ok(None) } else {
        (out.is_ok() == (results.len() == page.len()
            && forall|i:int| 0 <= i < results@.len() ==> (#[trigger] results@[i]).is_ok()))
        && (out matches Ok(next) ==> next == Some((Some(page@.last()),92usize)))
    },
{
    let cursor = settled_restart_batch(page,results)?;
    if cursor.is_none() {
        return Ok(None);
    }
    let limits = hosted_audit_record_limits();
    assert(limits.1 == 92) by(nonlinear_arith)
        requires limits.1 as int * 11 + 2 <= 1024,
            (limits.1 as int + 1) * 11 + 2 > 1024;
    Ok(Some(crate::audit_admission_state::read_recovery_page(cursor,limits.1,
        |after:Option<u64>,limit:usize| -> (out:(Option<u64>,usize))
            ensures out == (after,limit), { (after,limit) })))
}

/// The selected cursor comes from the last receipt and requires all appends.
fn recovered_audit_page(page:&[u64],results:Vec<Result<(),u8>>) -> (out:Result<Option<u64>,u8>)
    ensures if page.len() == 0 { out == Ok(None) } else {
        (out.is_ok() == (results@.len() == page.len()
            && forall|i:int| 0 <= i < results@.len() ==> (#[trigger] results@[i]).is_ok()))
        && (out matches Ok(next) ==> next == Some(page@[page.len() - 1]))
    },
{
    let Some(last) = crate::audit_admission_state::recovery_page_cursor(page,
        |id:&u64| -> (cursor:u64) ensures cursor == *id, { *id })
        else { return Ok(None); };
    crate::audit_admission_state::reconcile_page(results,page.len(),last,
        || -> (error:u8) ensures error == 1u8, {1u8})
}

}
