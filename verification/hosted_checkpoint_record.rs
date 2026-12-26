//! Canonical record fields determine page classification, retained charge, and the returned handle.
use crate::{ObjectClass, ObjectFormatVersion, ObjectId, ObjectKind, ObjectRecord,
    checkpoint_page::{Handle, Node}, checkpoint_record::{self, EnvelopeError, PageKind, SizeError}};
use vstd::prelude::*;

verus! {
fn classify(record: &ObjectRecord, version: ObjectFormatVersion) -> (out: Result<PageKind, EnvelopeError>)
    ensures ({
        let (kind, schema, _, _, logical, class) = record.contents();
        if logical != 0 || class != ObjectClass::Metadata || schema != version.number() {
            out == Err(EnvelopeError::Header)
        } else {
            match kind {
                ObjectKind::KvLeaf => out == Ok(PageKind::Leaf),
                ObjectKind::KvBranch => out == Ok(PageKind::Branch),
                _ => out == Err(EnvelopeError::Kind),
            }
        }
    }),
{ checkpoint_record::classify(record, version) }

fn single_edge<T,V>(record: &ObjectRecord, id: ObjectId, page: Node<ObjectId,T,V>)
    -> (out: Result<Handle<ObjectId,T,V>, SizeError>)
    requires record.contents().3.len() == 1,
    ensures ({
        let (_, _, bytes, refs, _, _) = record.contents();
        let cost = 29 + bytes.len() + 41 + refs[0].fields().0.len();
        let split = match page {
            Node::Leaf(l) => l.entries.len() >= 2,
            Node::Branch(b) => b.children.len() >= 4,
        };
        if cost > u64::MAX { out == Err(SizeError::Overflow) }
        else if cost > 4096 && split { out == Err(SizeError::Oversize) }
        else { out matches Ok(h) && h.object == id && h.node == page }
    }),
{
    proof { reveal_with_fuel(ObjectRecord::reference_charge, 2); }
    checkpoint_record::finish(id, record, page)
}
fn read<E,F:Fn(&[u8])->Result<(),E>+Copy>(id:ObjectId, record:&ObjectRecord, v:ObjectFormatVersion, validate:F)
    -> (out:Result<Handle<ObjectId,crate::checkpoint_totals::NodeTotals,crate::checkpoint_value::ValueSlot>,checkpoint_record::ReadError<E>>)
    requires forall|k:&[u8]| #[trigger] validate.requires((k,)),
    ensures ({
        let f = record.contents();
        if f.1 != v.number() || f.4 != 0 || f.5 != ObjectClass::Metadata {
            out matches Err(checkpoint_record::ReadError::Envelope(EnvelopeError::Header))
        } else if !(f.0 is KvLeaf) && !(f.0 is KvBranch) {
            out matches Err(checkpoint_record::ReadError::Envelope(EnvelopeError::Kind))
        } else {
            out matches Ok(h) ==> h.object == id && checkpoint_record::parsed(record,h.node,validate) &&
                record.retained_cost() <= u64::MAX &&
                (record.retained_cost() <= 4096 || match h.node {
                    Node::Leaf(l) => l.entries.len() <= 1, Node::Branch(b) => b.children.len() <= 3,
                })
        }
    }),
{ checkpoint_record::read(id,record,v,validate) }

// The production range reader must discharge the walker's rank precondition from
// the requested record even when its source is adversarial or unreadable.
fn range_reader<E,F:Fn(&[u8])->Result<(),E>+Copy,L:FnOnce(ObjectId)->Result<ObjectRecord,E>>(
    page:&crate::checkpoint_range::Page<ObjectId,crate::checkpoint_totals::NodeTotals>,
    v:ObjectFormatVersion,load:L,validate:F,
) -> (out:Result<crate::checkpoint_walk::Contents<ObjectId,crate::checkpoint_totals::NodeTotals,crate::checkpoint_value::ValueSlot>,
    checkpoint_record::ScheduledError<E>>)
    requires load.requires((crate::checkpoint_page::object(*page),)),
        forall|k:&[u8]| #[trigger] validate.requires((k,)),
        vstd::laws_eq::obeys_concrete_eq::<ObjectId>(),vstd::laws_eq::obeys_concrete_eq::<crate::checkpoint_totals::NodeTotals>(),
    ensures out matches Ok(crate::checkpoint_walk::Contents::Branch(level,children)) ==> level > 0 &&
        (*page matches crate::checkpoint_range::Page::Child(child) ==> child.level == level) &&
        forall|i:int| 0 <= i < children.len() ==> (#[trigger] children@[i]).level as nat + 1 == level,
        out matches Ok(body) ==> exists|record:ObjectRecord| #[trigger] load.ensures((crate::checkpoint_page::object(*page),),Ok(record)) &&
            record.contents().1 == v.number() && exists|node:Node<ObjectId,crate::checkpoint_totals::NodeTotals,crate::checkpoint_value::ValueSlot>|
                #[trigger] checkpoint_record::parsed(&record,node,validate) && checkpoint_record::ordered(node) && node.contents() == body &&
                crate::checkpoint_page::agrees(*page,Handle {object:crate::checkpoint_page::object(*page),node}),
        out matches Err(checkpoint_record::ScheduledError::Record(e)) ==> exists|record:ObjectRecord|
            #[trigger] load.ensures((crate::checkpoint_page::object(*page),),Ok(record)) &&
            checkpoint_record::refusal(&record,validate,e) &&
            (e matches checkpoint_record::ReadError::Envelope(EnvelopeError::Kind) ==> record.contents().1 == v.number() &&
                record.contents().4 == 0 && record.contents().5 == ObjectClass::Metadata &&
                !(record.contents().0 is KvLeaf) && !(record.contents().0 is KvBranch)),
        out matches Err(checkpoint_record::ScheduledError::Summary) ==> exists|record:ObjectRecord|
            #[trigger] load.ensures((crate::checkpoint_page::object(*page),),Ok(record)) &&
            exists|node:Node<ObjectId,crate::checkpoint_totals::NodeTotals,crate::checkpoint_value::ValueSlot>|
                #[trigger] checkpoint_record::parsed(&record,node,validate) && checkpoint_record::ordered(node) &&
                checkpoint_record::descending(node) && record.contents().1 == v.number() &&
                !crate::checkpoint_page::agrees(*page,Handle {object:crate::checkpoint_page::object(*page),node}),
        out matches Err(checkpoint_record::ScheduledError::Source(e)) ==> load.ensures((crate::checkpoint_page::object(*page),),Err(e)),
{
    // This consumer uses the loader's contract without unfolding page decoding.
    hide(checkpoint_record::parsed);
    hide(checkpoint_record::ordered);
    hide(checkpoint_record::descending);
    hide(crate::checkpoint_page::agrees);
    hide(checkpoint_record::refusal);
    checkpoint_record::load_scheduled(page,v,load,validate)
}

// A denied owner and an absent ID take distinct paths; a staged body at the
// scheduled address wins even when the backing reader would deny this owner.
fn owner_selection<F:Fn(&[u8])->Result<(),u8>+Copy>(
    staged:&std::collections::BTreeMap<ObjectId,ObjectRecord>,owner:u64,allowed:u64,
    page:&crate::checkpoint_range::Page<ObjectId,crate::checkpoint_totals::NodeTotals>,
    version:ObjectFormatVersion,address:ObjectId,record:ObjectRecord,validate:F,
) -> (out:Result<crate::checkpoint_walk::Contents<ObjectId,crate::checkpoint_totals::NodeTotals,crate::checkpoint_value::ValueSlot>,
        checkpoint_record::ScheduledError<u8>>)
    requires vstd::std_specs::btree::btree_map_inv(staged),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        forall|k:&[u8]| #[trigger] validate.requires((k,)),
        vstd::laws_eq::obeys_concrete_eq::<ObjectId>(),vstd::laws_eq::obeys_concrete_eq::<crate::checkpoint_totals::NodeTotals>(),
    ensures ({
        let id = crate::checkpoint_page::object(*page);
        if staged@.contains_key(id) { checkpoint_record::scheduled_result(page,&staged@[id],version,validate,out) }
        else if owner != allowed { out == Err(checkpoint_record::ScheduledError::Source(1u8)) }
        else if id != address { out == Err(checkpoint_record::ScheduledError::Source(2u8)) }
        else { checkpoint_record::scheduled_result(page,&record,version,validate,out) }
    }),
{
    let engine = |p:&u64,k:ObjectId| -> (r:Result<Option<ObjectRecord>,u8>)
        ensures r == (if *p != allowed {Err(1u8)} else if k == address {Ok(Some(record))} else {Ok(None)}),
    {
        if *p != allowed {Err(1u8)} else if k.same(&address) {Ok(Some(record))} else {Ok(None)}
    };
    checkpoint_record::owner_page(staged,&owner,page,version,engine,
        |_id:ObjectId| -> (e:u8) ensures e == 2u8, {2u8},validate)
}

// The two maps may differ at every owner, including the selected owner. The
// cold result carries the exact projection and certificate for that decode.
fn projection_for_root(
    before:&std::collections::BTreeMap<u64,crate::memo_projection::Projection<u64>>,
    now:&std::collections::BTreeMap<u64,crate::memo_projection::Projection<u64>>,
    owner:u64,head:ObjectId,cold:Result<(crate::memo_projection::Projection<u64>,u32),u8>,
) -> (out:Result<(crate::memo_projection::Projection<u64>,Option<u32>),u8>)
    requires vstd::std_specs::btree::btree_map_inv(before),vstd::std_specs::btree::btree_map_inv(now),
    ensures if before@.contains_key(owner) && before@[owner].head==Some(head) {out == Ok((before@[owner],None))}
        else if now@.contains_key(owner) && now@[owner].head==Some(head) {out == Ok((now@[owner],None))}
        else {match cold {
            Ok((p,c)) if p.head == Some(head) => out==Ok((p,Some(c))),
            Ok(_) => out==Err(3u8),
            Err(e) => out==Err(e),
        }},
{
    assert(vstd::laws_cmp::obeys_cmp::<u64>());
    assert(vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>());
    let captured = crate::memo_projection::capture(before,&owner);
    let lookup = |p:&u64,id:ObjectId| -> (r:Option<crate::memo_projection::Projection<u64>>)
        ensures r == if now@.contains_key(*p) && now@[*p].head==Some(id) {Some(now@[*p])} else {None},
    { crate::memo_projection::current(now,p,id) };
    let decode = |p:&u64,id:ObjectId| -> (r:Result<(crate::memo_projection::Projection<u64>,u32),u8>)
        requires *p==owner && id==head, ensures r==cold, {cold};
    assert(lookup.requires((&owner,head)) && decode.requires((&owner,head)));
    assert forall|m:crate::memo_projection::Projection<u64>|
        #[trigger] lookup.ensures((&owner,head),Some(m)) implies m.head == Some(head) by {
        assert(m == now@[owner]);
    }
    crate::memo_projection::resolve(&owner,head,captured,lookup,decode,
        |_: ObjectId| -> (error: u8) ensures error == 3u8, { 3u8 },
    )
}

/// On an unchanged root and component, a published memo yields the exact
/// immutable projection produced by the earlier decode.
fn select_published_owner_projection(
    memos: &mut std::collections::BTreeMap<u64,crate::memo_projection::Projection<u64>>,
    owner: u64, root: crate::RootState, component: ObjectId,
    decoded: crate::memo_projection::Projection<u64>,
    start: crate::memo_admission::MemoEpoch, current: crate::memo_admission::MemoEpoch,
    observed: Result<Option<crate::RootState>,u8>,
) -> (out: Option<crate::memo_projection::Projection<u64>>)
    requires vstd::std_specs::btree::btree_map_inv(old(memos)), decoded.head == Some(component),
    ensures vstd::std_specs::btree::btree_map_inv(final(memos)),
        if start.value() < u64::MAX && start.value() == current.value() && observed == Ok(Some(root)) {
            final(memos)@ == old(memos)@.insert(owner,decoded) && out == Some(decoded)
        } else {
            final(memos)@ == old(memos)@ && out.is_none()
        },
{
    use crate::memo_projection;
    let sample = |selected: &u64| -> (out: Result<Option<crate::RootState>,u8>)
        requires *selected == owner,
        ensures out == observed,
    { observed };
    let publish = |principal:&u64,value:crate::memo_projection::Projection<u64>|
        -> (out:(u64,crate::memo_projection::Projection<u64>))
        ensures out == (*principal,value),
    { (*principal,value) };
    let Some((selected_owner,projection)) =
        start.publish_value_if_current(current,&owner,Some(root),decoded,sample,publish)
    else {
        return None;
    };
    memo_projection::install(memos,selected_owner,projection);
    let selected = memo_projection::current(memos,&owner,component);
    assert(selected == Some(decoded));
    selected
}

/// Startup can reuse an identity-load memo only at the component of the
/// recovered root. A rejected publication leaves the cold decode in charge.
fn select_startup_projection_after_identity_read(
    system:u64, root:crate::RootState, component:ObjectId,
    identity:crate::memo_projection::Projection<u64>,
    cold:crate::memo_projection::Projection<u64>,
    epoch:crate::memo_admission::MemoEpoch,
    observed_epoch:crate::memo_admission::MemoEpoch,
    observed_root:Result<Option<crate::RootState>,u8>,
    checked_checkpoint:Option<(Option<ObjectId>,u64)>,
) -> (out:Result<(crate::memo_projection::Projection<u64>,Option<u32>),u8>)
    requires identity.head == Some(component), cold.head == Some(component),
        vstd::laws_cmp::obeys_cmp::<u64>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
    ensures out == if epoch.value() < u64::MAX && epoch.value() == observed_epoch.value()
        && observed_root == Ok(Some(root))
        && (checked_checkpoint matches Some((tree,certificate)) ==>
            identity.tree == tree && identity.boundary == Some(certificate)) {
            Ok((identity,None))
        } else {
            Ok((cold,Some(1u32)))
        },
{
    let mut table = crate::memo_projection::empty_table::<u64,u64>();
    if crate::memo_projection::accepts_checkpoint(
        &identity,checked_checkpoint,
        |left:&u64,right:&u64| -> (out:bool) ensures out == (*left == *right), {*left == *right},
    ) {
        let _ = select_published_owner_projection(
            &mut table,system,root,component,identity,epoch,observed_epoch,observed_root,
        );
    }
    projection_for_root(&table,&table,system,component,Ok((cold,1u32)))
}

/// Reusing a memo published by an earlier decode of the same projection
/// preserves all three inputs to the point reader, even if publication fails.
fn startup_point_inputs_after_memo_publication(
    system:u64, root:crate::RootState, component:ObjectId,
    decoded:crate::memo_projection::Projection<(Option<ObjectId>,u64)>,
    epoch:crate::memo_admission::MemoEpoch,
    observed_epoch:crate::memo_admission::MemoEpoch,
    observed_root:Result<Option<crate::RootState>,u8>,
) -> (out:Result<crate::memo_projection::PointProjection<(Option<ObjectId>,u64)>,u8>)
    requires decoded.head == Some(component),
        vstd::laws_cmp::obeys_cmp::<u64>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
    ensures out matches Ok(point) && point.tree == decoded.tree
        && point.overlay == decoded.overlay
        && point.boundary == match decoded.boundary {
            Some(certificate) if certificate.0 == decoded.tree => Some(certificate),
            _ => None,
        },
{
    use crate::memo_projection::{self,Projection};
    let mut table = memo_projection::empty_table::<u64,(Option<ObjectId>,u64)>();
    let publish = |owner:&u64,value:Projection<(Option<ObjectId>,u64)>|
        -> (out:(u64,Projection<(Option<ObjectId>,u64)>))
        ensures out == (*owner,value),
    { (*owner,value) };
    if let Some((owner,value)) = epoch.publish_value_if_current(
        observed_epoch,&system,Some(root),decoded.snapshot(),
        |principal:&u64| -> (out:Result<Option<crate::RootState>,u8>)
            requires *principal == system,
            ensures out == observed_root,
        { observed_root },
        publish,
    ) {
        memo_projection::install(&mut table,owner,value);
    }
    assert(table@.get(system) == Some(decoded) || !table@.contains_key(system));
    let pinned = memo_projection::capture(&table,&system);
    let lookup = |owner:&u64,id:ObjectId| -> (out:Option<Projection<(Option<ObjectId>,u64)>>)
        ensures out == if table@.contains_key(*owner) && table@[*owner].head == Some(id) {
            Some(table@[*owner])
        } else { None },
    { memo_projection::current(&table,owner,id) };
    let replay = |_:&u64,_:ObjectId| -> (out:Result<(Projection<(Option<ObjectId>,u64)>,()),u8>)
        ensures out == Ok((decoded,())),
    { Ok((decoded,())) };
    let (projection,_) = memo_projection::resolve(
        &system,component,pinned,lookup,replay,|_:ObjectId| -> (out:u8) ensures out == 3u8, { 3u8 },
    )?;
    assert(projection == decoded);
    Ok(projection.into_point_projection(
        |certificate:&(Option<ObjectId>,u64)| -> (out:Option<ObjectId>)
            ensures out == certificate.0,
        { certificate.0 },
    ))
}

/// Read the canonical watermark key from the point projection selected during
/// startup. Both cache paths use the same retained checkpoint reader.
fn startup_watermark_after_memo_publication<Read>(
    system:u64, root:crate::RootState, component:ObjectId,
    decoded:crate::memo_projection::Projection<(Option<ObjectId>,u64)>,
    epoch:crate::memo_admission::MemoEpoch,
    observed_epoch:crate::memo_admission::MemoEpoch,
    observed_root:Result<Option<crate::RootState>,u8>,
    checkpoint:Read,
) -> (out:Result<Option<Vec<u8>>,u8>)
    where Read:FnOnce(Option<ObjectId>, &[u8])->Result<Option<Vec<u8>>,u8>,
    requires decoded.head == Some(component),
        vstd::laws_cmp::obeys_cmp::<u64>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
        forall|key:&[u8]| key@ == crate::hosted_mount_generation::mount_watermark_address()
            ==> #[trigger] checkpoint.requires((decoded.tree,key)),
    ensures match decoded.overlay.value_at(crate::hosted_mount_generation::mount_watermark_address()) {
        Some(None) => out == Ok(None),
        Some(Some(value)) => out matches Ok(Some(bytes)) && bytes@ == value@,
        None => exists|key:&[u8]| key@ == crate::hosted_mount_generation::mount_watermark_address()
            && #[trigger] checkpoint.ensures((decoded.tree,key),out),
    },
{
    let point = startup_point_inputs_after_memo_publication(
        system,root,component,decoded.snapshot(),epoch,observed_epoch,observed_root,
    )?;
    let (namespace,key) = crate::mount_watermark_codec::mount_watermark_location();
    let address = crate::encoding::composite(namespace,key);
    let key = address.as_slice();
    assert(key@ == crate::hosted_mount_generation::mount_watermark_address());
    crate::related_selection::read_projected(
        &point.overlay,key,
        |address:&[u8]| -> (out:Result<Option<Vec<u8>>,u8>)
            requires address == key, checkpoint.requires((decoded.tree,address)),
            ensures checkpoint.ensures((decoded.tree,address),out),
        { checkpoint(point.tree,address) },
    )
}

/// The retained owner projection can seed the destination only when it
/// describes the recovered component and carries its matching certificate.
pub(super) fn rebind_checkpoint_projection(
    table:&mut std::collections::BTreeMap<u64,crate::memo_projection::Projection<u64>>,
    owner:u64, sampled_root:Result<Option<crate::RootState>,u8>,
    graph_head:Result<Option<ObjectId>,u8>,
    projection:crate::memo_projection::Projection<u64>,
    tree:Option<ObjectId>, certificate:u64,
    captured_epoch:crate::memo_admission::MemoEpoch,
    current_epoch:crate::memo_admission::MemoEpoch,
    rechecked_root:Result<Option<crate::RootState>,u8>,
) -> (accepted:bool)
    requires vstd::std_specs::btree::btree_map_inv(old(table)),
        vstd::laws_cmp::obeys_cmp::<u64>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
    ensures vstd::std_specs::btree::btree_map_inv(final(table)),
        accepted ==> (projection.tree == tree && projection.boundary == Some(certificate)
            && captured_epoch.value() < u64::MAX
            && captured_epoch.value() == current_epoch.value()
            && rechecked_root == sampled_root && match sampled_root {
                Ok(Some(_)) => graph_head == Ok(projection.head),
                Ok(None) => projection.head.is_none() && projection.tree.is_none(),
                Err(_) => false,
            }),
        final(table)@ == if accepted { old(table)@.insert(owner,projection) } else { old(table)@ },
{
    use crate::memo_projection;
    if !memo_projection::accepts_checkpoint(
        &projection,Some((tree,certificate)),
        |left:&u64,right:&u64| -> (out:bool) ensures out == (*left == *right), { *left == *right },
    ) {
        return false;
    }
    let Ok(live_root) = memo_projection::observe_handoff_root(
        &owner,&projection,
        |principal:&u64| -> (out:Result<Option<crate::RootState>,u8>)
            requires *principal == owner,
            ensures out == sampled_root,
        { sampled_root },
        |principal:&u64,root:crate::RootState| -> (out:Result<Option<ObjectId>,u8>)
            requires *principal == owner, sampled_root == Ok(Some(root)),
            ensures out == graph_head,
        { graph_head },
    ) else {
        return false;
    };
    let Some((selected,value)) = captured_epoch.publish_value_if_current(
        current_epoch,&owner,live_root,projection,
        |principal:&u64| -> (out:Result<Option<crate::RootState>,u8>)
            requires *principal == owner,
            ensures out == rechecked_root,
        { rechecked_root },
        |principal:&u64,value:crate::memo_projection::Projection<u64>|
            -> (out:(u64,crate::memo_projection::Projection<u64>))
            ensures out == (*principal,value),
        { (*principal,value) },
    ) else {
        return false;
    };
    memo_projection::install(table,selected,value);
    true
}

/// An eviction after publication removes the memo and fences a late retry,
/// even if both root samples still return the same committed System root.
fn startup_after_identity_memo_purge(
    table:&mut std::collections::BTreeMap<u64,crate::memo_projection::Projection<u64>>,
    owner:u64, root:crate::RootState, component:ObjectId,
    decoded:crate::memo_projection::Projection<u64>, epoch:u64,
) -> (out:Option<crate::memo_projection::Projection<u64>>)
    requires vstd::std_specs::btree::btree_map_inv(old(table)),decoded.head==Some(component),
        vstd::laws_cmp::obeys_cmp::<u64>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
    ensures vstd::std_specs::btree::btree_map_inv(final(table)),
        final(table)@==old(table)@.remove(owner),out.is_none(),
{
    use crate::memo_admission::MemoEpoch;
    let original=MemoEpoch::new(epoch);
    let _ = select_published_owner_projection(
        table,owner,root,component,decoded.snapshot(),original,original,Ok(Some(root)),
    );
    let next=MemoEpoch::new(original.after_purge());
    crate::memo_projection::forget(table,&owner);
    let late = select_published_owner_projection(
        table,owner,root,component,decoded,original,next,Ok(Some(root)),
    );
    assert(late.is_none());
    crate::memo_projection::current(table,&owner,component)
}

/// A checkpoint publisher retires only the selected owner's prior projection.
fn replace_checkpoint_projection(
    table:&mut std::collections::BTreeMap<u64,crate::memo_projection::Projection<u64>>,
    owner:u64,projection:crate::memo_projection::Projection<u64>,
    acknowledged:crate::RootState,commit:ObjectId,tree:Option<ObjectId>,certificate:u64,
    ticket:crate::memo_admission::MemoEpoch,current:crate::memo_admission::MemoEpoch,
    projection_lock:Option<u8>,tree_lock:Option<u8>,
) -> (retired:Option<crate::memo_projection::Projection<u64>>)
    requires vstd::std_specs::btree::btree_map_inv(old(table)),
        vstd::laws_cmp::obeys_cmp::<u64>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
    ensures vstd::std_specs::btree::btree_map_inv(final(table)),
        if ticket.value()<u64::MAX && ticket.value()==current.value()
            && acknowledged.commit==commit && projection.tree==tree && projection.boundary==Some(certificate)
            && projection_lock.is_some() && tree_lock.is_some() {
            final(table)@==old(table)@.insert(owner,projection) && retired==old(table)@.get(owner)
        } else {
            final(table)@==old(table)@ && retired.is_none()
        },
{
    if !crate::memo_projection::accepts_committed_checkpoint(acknowledged,commit,&projection,tree,certificate,
        |left:&u64,right:&u64| -> (same:bool) ensures same==(*left==*right), {*left==*right},
    ) {
        return None;
    }
    crate::memo_projection::checkpoint_guards(
        projection_lock,
        |_:&u8| -> (same:bool) ensures same==(ticket.value()<u64::MAX && ticket.value()==current.value()),
        { ticket.is_current(current) },
        |_:&u8| -> (out:Option<u8>) ensures out==tree_lock, { tree_lock },
    )?;
    crate::memo_projection::install(table,owner,projection)
}

/// The durable acknowledgement passes its newly installed root to the cache gate.
fn checkpoint_gate_at_durable_acknowledgement(
    prepared:&crate::root_transition::PreparedRoot<u64,crate::RootState>,
    writer:&mut std::collections::BTreeMap<u64,crate::RootState>,
    projection:&crate::memo_projection::Projection<u64>, token:Option<ObjectId>,
    tree:Option<ObjectId>,certificate:u64,
) -> (out:(crate::commit_outcome::Acknowledged<()>,bool))
    requires vstd::std_specs::btree::btree_map_inv(old(writer)),
        vstd::laws_cmp::obeys_cmp::<u64>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
        vstd::pervasive::obeys_clone_eq::<u64>(),
    ensures vstd::std_specs::btree::btree_map_inv(final(writer)),
        final(writer)@==old(writer)@.insert(prepared.binding().0,prepared.binding().2),
        out.0.binding().0.binding().0==prepared.binding().2,
        out.1 == (token matches Some(commit) && prepared.binding().2.commit==commit
            && projection.tree==tree && projection.boundary==Some(certificate)),
{
    let memo = |roots:&std::collections::BTreeMap<u64,crate::RootState>,
        owner:&u64, root:crate::RootState| -> (accepted:bool)
        requires root==prepared.binding().2, *owner==prepared.binding().0,
            roots@.get(*owner)==Some(root),
        ensures accepted==(token matches Some(commit) && root.commit==commit
            && projection.tree==tree && projection.boundary==Some(certificate)),
    {
        let publish = |commit:ObjectId,root:crate::RootState| -> (out:Option<()>)
            ensures out.is_some() == (root.commit==commit && projection.tree==tree
                && projection.boundary==Some(certificate)),
        {
            if crate::memo_projection::accepts_committed_checkpoint(root,commit,projection,tree,certificate,
                |left:&u64,right:&u64| -> (same:bool) ensures same==(*left==*right), {*left==*right},
            ) { Some(()) } else { None }
        };
        crate::root_transition::publish_checkpoint(token,root,publish).is_some()
    };
    prepared.acknowledge(writer,0,None::<()>,memo,|_,_,_|())
}

/// A recovered header reconciles the exact graph component with the pinned owner memo.
fn header_uses_pinned_projection(
    owner:u64,root:crate::RootState,component:Option<ObjectId>,
    pinned:Option<crate::memo_projection::Projection<u64>>,
    decoded:crate::memo_projection::Projection<u64>,certificate:u32,empty:crate::memo_projection::Projection<u64>,
) -> (out:Result<(crate::memo_projection::Projection<u64>,Option<u32>),u8>)
    requires empty.head.is_none(),
    ensures out == match component {
        None => Ok((empty,None)),
        Some(id) => if pinned matches Some(p) && p.head == Some(id) { Ok((pinned.unwrap(),None)) }
            else if decoded.head == Some(id) { Ok((decoded,Some(certificate))) } else { Err(3u8) },
    },
{
    use crate::memo_projection::{self,Projection};
    let graph = |subject:&u64,at:crate::RootState| -> (result:Result<((),Option<ObjectId>),u8>)
        requires *subject == owner, at == root,
        ensures result == Ok(((),component)),
    { Ok(((),component)) };
    let empty_projection = || -> (out:(Projection<u64>,Option<u32>))
        ensures out == (empty,None),
    { (empty,None) };
    let resolve = |subject:&u64,id:ObjectId,captured:Option<Projection<u64>>|
        -> (out:Result<(Projection<u64>,Option<u32>),u8>)
        requires *subject == owner, component == Some(id),
        ensures out == if captured matches Some(p) && p.head == Some(id) { Ok((captured.unwrap(),None)) }
            else if decoded.head == Some(id) { Ok((decoded,Some(certificate))) } else { Err(3u8) },
    {
        memo_projection::resolve(subject,id,captured,
            |_:&u64,_:ObjectId| -> (out:Option<Projection<u64>>) ensures out.is_none(), { None },
            |_:&u64,_:ObjectId| -> (out:Result<(Projection<u64>,u32),u8>)
                ensures out == Ok((decoded,certificate)), { Ok((decoded,certificate)) },
            |_:ObjectId| -> (out:u8) ensures out == 3u8, { 3u8 })
    };
    match memo_projection::read_root_with_memo(&owner,root,pinned,graph,empty_projection,resolve) {
        Ok(((),projection)) => Ok(projection),
        Err(error) => Err(error),
    }
}

/// A native header keeps the selected overlay and tree, dropping a
/// certificate for a different checkpoint before any point read.
fn point_header_preserves_projection(
    projection: crate::memo_projection::Projection<(Option<ObjectId>, u64)>,
) -> (header: crate::memo_projection::PointProjection<(Option<ObjectId>, u64)>)
    ensures
        header.tree == projection.tree,
        header.overlay == projection.overlay,
        header.boundary == match projection.boundary {
            Some(certificate) if certificate.0 == projection.tree => Some(certificate),
            _ => None,
        },
{
    projection.into_point_projection(
        |certificate: &(Option<ObjectId>, u64)| -> (root: Option<ObjectId>)
            ensures root == certificate.0,
        { certificate.0 },
    )
}

}
