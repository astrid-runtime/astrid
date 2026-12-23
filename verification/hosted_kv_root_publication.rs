//! Bind KV writer edges and marker identity to the commit selected by root CAS.
use crate::{header_graph,header_writer,root_declaration,root_transition,transaction_records,
    ObjectFormatVersion,ObjectId,ObjectRecord,ObjectReference,ReferenceKind,RootState};
use std::collections::BTreeMap;
use vstd::{prelude::*,std_specs::btree::btree_map_inv,laws_cmp::{obeys_cmp,obeys_cmp_concrete_eq},laws_eq::obeys_concrete_eq};

#[path = "hosted_retired_watermark.rs"]
mod retired_watermark;
#[path = "hosted_kv_publication_rows.rs"]
mod publication_rows;
pub(crate) use publication_rows::{canonical_rows, fresh_rows};

verus! {

type Rows=Vec<(ObjectId,ObjectRecord)>;


pub(crate) struct Graph<P> {
    pub(crate) selected:root_transition::SelectedRoot<P>,
    pub(crate) component:ObjectId,
    pub(crate) state:ObjectId,
    pub(crate) records:BTreeMap<ObjectId,ObjectRecord>,
}

pub(crate) enum Error { State, Commit, Collision(ObjectId), Selection(root_transition::SelectionError) }

impl<P> Graph<P> {
    pub(crate) open spec fn retained(&self,state_refs:Seq<ObjectReference>,commit_refs:Seq<ObjectReference>) -> bool {
        let (_,prior,root)=self.selected.binding();
        let state=self.records@[self.state];
        let commit=self.records@[root.commit];
        let kv=header_graph::kv_edge(state).unwrap();
        let owned=header_graph::state_edge(commit).unwrap();
        &&& state.contents().3.to_multiset()==state_refs.to_multiset().insert(kv)
        &&& match prior {
            None=>commit.contents().3.to_multiset()==commit_refs.to_multiset().insert(owned),
            Some(old)=>exists|parent:ObjectReference| parent.fields()==(header_writer::PARENT@,old.commit,ReferenceKind::Lineage)
                && commit.contents().3.to_multiset()==commit_refs.to_multiset().insert(parent).insert(owned),
        }
    }

    pub(crate) open spec fn links(&self,owner:P,prior:Option<RootState>,record:ObjectRecord,v:ObjectFormatVersion) -> bool {
        let bound=self.selected.binding();
        let rows=self.records@;
        &&& bound.0==owner && bound.1==prior
        &&& rows.dom()==set![self.component,self.state,bound.2.commit]
        &&& rows[self.component]==record
        &&& header_graph::structural(rows[self.state],crate::ObjectKind::PrincipalState,v)
        &&& header_graph::structural(rows[bound.2.commit],crate::ObjectKind::Commit,v)
        &&& header_graph::state_edge(rows[bound.2.commit]) matches Some(e) && e.fields()==(header_graph::STATE@,self.state,ReferenceKind::Owns)
        &&& header_graph::kv_edge(rows[self.state]) matches Some(e) && e.fields()==(header_graph::KV@,self.component,ReferenceKind::Owns)
        &&& match prior {None=>bound.2.generation.value()==0,Some(p)=>bound.2.generation.value() as int==p.generation.value() as int+1}
    }
}

/// Build the actual component, state and commit declarations before selecting the
/// replacement generation. Other retained references may point to existing objects.
pub(crate) fn prepare<P:Ord,I:Fn(&ObjectRecord)->ObjectId+Copy>(
    owner:P,prior:Option<RootState>,component:ObjectRecord,state_refs:Vec<ObjectReference>,commit_refs:Vec<ObjectReference>,
    v:ObjectFormatVersion,identify:I,pending:&BTreeMap<P,RootState>,published:&BTreeMap<P,RootState>)
    -> (out:Result<Graph<P>,Error>)
    requires obeys_cmp::<ObjectReference>(),obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
        obeys_concrete_eq::<ObjectRecord>(),obeys_cmp::<P>(),obeys_cmp_concrete_eq::<P>(),
        btree_map_inv(pending),btree_map_inv(published),forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
    ensures out matches Ok(g) ==> g.links(owner,prior,component,v) && g.retained(state_refs@,commit_refs@) && btree_map_inv(&g.records) &&
        (if pending@.contains_key(owner) {Some(pending@[owner])} else {published@.get(owner)})==prior &&
        forall|id:ObjectId| g.records@.contains_key(id) ==> #[trigger] identify.ensures((&g.records@[id],),id),
        out matches Err(Error::Selection(root_transition::SelectionError::Conflict{expected,actual})) ==> expected==prior &&
            actual!=expected && actual==(if pending@.contains_key(owner) {Some(pending@[owner])} else {published@.get(owner)}),
{
    let head=transaction_records::identify(component,identify);
    let id=head.0;
    let insert=|mut rows:Rows,record:ObjectRecord| -> (out:Result<(Rows,ObjectId),()>)
        ensures out matches Ok((next,k)) && next@==rows@.push((k,record)) && identify.ensures((&record,),k),
    {
        let row=transaction_records::identify(record,identify);
        let k=row.0;
        rows.push(row);
        Ok((rows,k))
    };
    let initial=vec![head];
    let (staged,commit_id)=match header_writer::stage_headers(initial,state_refs,commit_refs,id,prior,v,insert) {
        Ok(t)=>t,
        Err(header_writer::StageError::State)=>return Err(Error::State),
        Err(header_writer::StageError::Commit)=>return Err(Error::Commit),
        Err(header_writer::StageError::Insert(()))=>{proof {reveal(header_writer::insert_error);} assert(false);unreached()},
    };
    proof {reveal(header_writer::finished);}
    let ghost (middle,sid,state_record,commit_record)=choose|mid:Rows,sid:ObjectId,state:ObjectRecord,commit:ObjectRecord|
        #[trigger] header_writer::staged(insert,initial,mid,staged,id,sid,commit_id,state,commit,prior,v,state_refs@,commit_refs@);
    assert(staged@ =~= seq![head,(sid,state_record),(commit_id,commit_record)]);
    assert(staged.len()==3);

    let state_id=staged[1].0;
    let ghost state=staged@[1];
    let ghost commit=staged@[2];
    let rows=staged;
    let table=match transaction_records::unique(rows) {Ok(t)=>t,Err(k)=>return Err(Error::Collision(k))};
    proof {
        assert(rows@[0]==head && rows@[1]==state && rows@[2]==(commit_id,commit.1));
        assert(table@.contains_key(rows@[0].0) && table@.contains_key(rows@[2].0));
        assert(table@.contains_key(id) && table@[id]==head.1);
        assert(table@.contains_key(state_id) && table@[state_id]==state.1);
        assert(table@.contains_key(commit_id) && table@[commit_id]==commit.1);
        assert forall|k:ObjectId| #[trigger] table@.contains_key(k) implies k==id || k==state_id || k==commit_id by {
            let j=choose|j:int| 0<=j<rows.len() && #[trigger] rows@[j].0==k;
            if j==0 {} else if j==1 {} else {assert(j==2);}
        }
        assert(table@.dom() =~= set![id,state_id,commit_id]);
    }
    let ghost source=table@;
    let declaration=root_declaration::Declaration::from_staged(owner,prior,commit_id,table,Some(()));
    let ghost payload=declaration.payload();
    let ghost kept=choose|m:Map<ObjectId,ObjectRecord>| crate::staged_closure::exact_rows(source,commit_id,m,payload.records@);
    let same=|a:&(),b:&()| -> (yes:bool) ensures yes {true};
    let (update,_)=match declaration.admit(&(),same,identify) {
        Ok(v)=>v,
        Err(_)=>{assert(false);unreached()},
    };
    let (selected,admitted)=match root_transition::select_update(pending,published,update) {Ok(v)=>v,Err(e)=>return Err(Error::Selection(e))};
    let records=match transaction_records::unique(admitted) {Ok(t)=>t,Err(k)=>return Err(Error::Collision(k))};
    proof {
        kept_edge(source,kept.dom(),commit_id,commit_id,header_graph::STATE@,state_id);
        kept_edge(source,kept.dom(),commit_id,state_id,header_graph::KV@,id);
        assert(kept.dom().contains(commit_id) && kept.dom().contains(state_id) && kept.dom().contains(id));
        assert(kept.dom() =~= source.dom());
        assert forall|k:ObjectId| source.contains_key(k) implies kept[k]==#[trigger] source[k] by {
            assert(kept.contains_key(k));
        }
        assert(kept =~= source);
    }
    proof {
        admitted@.to_set_ensures();
        assert forall|k:ObjectId| kept.contains_key(k) implies #[trigger] records@.contains_key(k) by {
            assert(admitted@.to_set().contains((k,kept[k])));
            assert(admitted@.contains((k,kept[k])));
            let i=admitted@.index_of((k,kept[k]));
            assert(admitted@[i].0==k);
        }
        assert forall|k:ObjectId| records@.contains_key(k) implies kept.contains_key(k) && #[trigger] records@[k]==kept[k] by {
            let i=choose|i:int| 0<=i<admitted.len() && #[trigger] admitted@[i].0==k;
            assert(admitted@.contains(admitted@[i]));
            assert(admitted@.to_set().contains(admitted@[i]));
        }
        assert(records@ =~= kept);
    }
    Ok(Graph{selected,component:id,state:state_id,records})
}

pub(crate) enum DeltaGraphError {
    Encoding,
    Graph(Error),
    Receipt(crate::kv_commit_receipt::Mismatch),
}

/// A selected root retains the exact delta encoded for the attempted batch.
fn prepare_delta<P:Ord,I:Fn(&ObjectRecord)->ObjectId+Copy>(
    owner:P,prior:Option<RootState>,predecessor:&crate::delta_writer::DeltaPredecessor,
    rows:&[crate::delta_mutation::Mutation],totals:crate::checkpoint_totals::NodeTotals,
    state_refs:Vec<ObjectReference>,commit_refs:Vec<ObjectReference>,v:ObjectFormatVersion,
    identify:I,pending:&BTreeMap<P,RootState>,published:&BTreeMap<P,RootState>,receipt:RootState,
) -> (out:Result<Graph<P>,DeltaGraphError>)
    requires obeys_cmp::<ObjectReference>(),obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
        obeys_concrete_eq::<ObjectRecord>(),obeys_cmp::<P>(),obeys_cmp_concrete_eq::<P>(),
        btree_map_inv(pending),btree_map_inv(published),
        forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
    ensures out matches Ok(g) ==> g.selected.binding().2 == receipt
        && g.links(owner,prior,g.records@[g.component],v)
        && crate::delta_writer::encodes(g.records@[g.component],v,
            predecessor.head,predecessor.depth,predecessor.bytes,rows@,totals),
{
    let insert = |record:ObjectRecord| -> (out:Result<Graph<P>,DeltaGraphError>)
        requires forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
        ensures out matches Ok(g) ==> g.links(owner,prior,record,v),
    {
        match prepare(owner,prior,record,state_refs,commit_refs,v,identify,pending,published) {
            Ok(graph) => Ok(graph),
            Err(error) => Err(DeltaGraphError::Graph(error)),
        }
    };
    let out = crate::delta_writer::stage(v,predecessor,rows,totals,
        |_:&crate::delta_writer::EncodeError| -> DeltaGraphError { DeltaGraphError::Encoding },insert);
    proof {
        if let Ok(g) = &out {
            let record = choose|r:ObjectRecord| crate::delta_writer::encodes(r,v,
                predecessor.head,predecessor.depth,predecessor.bytes,rows@,totals)
                && #[trigger] insert.ensures((r,),Ok(*g));
            assert(g.links(owner,prior,record,v));
        }
    }
    let graph = out?;
    let commit = graph.selected.replacement();
    let acknowledged = match crate::kv_commit_receipt::validate(prior,commit.commit,receipt) {
        Ok(root) => root,
        Err(error) => return Err(DeltaGraphError::Receipt(error)),
    };
    proof { acknowledged.generation.same_value(commit.generation); }
    assert(acknowledged == commit);
    Ok(graph)
}

/// Acknowledging the watermark requires the selected System root to own
/// the exact delta that encodes the advancing row.
fn publish_watermark_delta<Identify>(
    system: u64, prior: RootState, namespace: u64, sequence: u64, observed: Option<Vec<u8>>,
    predecessor: &crate::delta_writer::DeltaPredecessor,
    totals: crate::checkpoint_totals::NodeTotals,
    state_refs: Vec<ObjectReference>, commit_refs: Vec<ObjectReference>,
    version: ObjectFormatVersion, identify: Identify,
    pending: &BTreeMap<u64, RootState>, published: &BTreeMap<u64, RootState>,
    receipt: RootState,
) -> (out: Result<Option<bool>, u8>)
    where Identify: Fn(&ObjectRecord) -> ObjectId + Copy,
    requires namespace < (1u64 << 58),
        obeys_cmp::<ObjectReference>(), obeys_cmp::<ObjectId>(), obeys_cmp_concrete_eq::<ObjectId>(),
        obeys_concrete_eq::<ObjectRecord>(), obeys_cmp::<u64>(), obeys_cmp_concrete_eq::<u64>(),
        btree_map_inv(pending), btree_map_inv(published),
        forall|r: &ObjectRecord| #[trigger] identify.requires((r,)),
    ensures out == Ok(Some(true)) ==> {
        &&& sequence < u64::MAX
        &&& observed.is_some()
        &&& exists|g: Graph<u64>, rows: Seq<crate::delta_mutation::Mutation>|
            g.links(system, Some(prior), g.records@[g.component], version)
            && g.selected.binding().2 == receipt
            && #[trigger] crate::delta_writer::encodes(g.records@[g.component], version,
                predecessor.head, predecessor.depth, predecessor.bytes, rows, totals)
            && rows.len() == 1
            && rows[0].key@ == crate::hosted_mount_generation::mount_watermark_address()
            && (rows[0].value matches Some(crate::checkpoint_value::ValueSlot::Inline(value))
                && crate::mount_watermark_codec::decoded_mount_watermark(value@)
                    == Some((namespace, (sequence + 1) as u64))
                && crate::hosted_mount_generation::watermark_row_advances(observed.unwrap()@, value@))
    },
{
    use crate::hosted_mount_generation::{acknowledge_native_watermark_cas, mount_watermark_address};
    use crate::kv_replacement::Replacement;
    let publish = |sampled: RootState, replacements: Vec<Replacement>| -> (out: Result<bool, u8>)
        requires sampled == prior, replacements.len() == 1,
            replacements@[0].fields().0 == mount_watermark_address(),
        ensures out == Ok(true) ==> exists|g: Graph<u64>, rows: Seq<crate::delta_mutation::Mutation>|
            g.links(system, Some(prior), g.records@[g.component], version)
            && g.selected.binding().2 == receipt
            && #[trigger] crate::delta_writer::encodes(g.records@[g.component], version,
                predecessor.head, predecessor.depth, predecessor.bytes, rows, totals)
            && rows.len() == 1 && rows[0].key@ == replacements@[0].fields().0
            && (rows[0].value matches Some(crate::checkpoint_value::ValueSlot::Inline(value))
                && replacements@[0].fields().1 == Some(value@)),
    {
        let mut incoming = replacements;
        let row = incoming.pop().ok_or(2u8)?;
        assert(row == replacements@[0]);
        let (key, _, value) = row.into_parts();
        let value = value.ok_or(2u8)?;
        let slot = crate::delta_mutation::encode(value.as_slice(), |_: &[u8], _: u64|
            -> (out: Result<ObjectId, u8>) ensures out == Err(2u8) { Err(2u8) })?;
        let rows = [crate::delta_mutation::Mutation {
            key, value: Some(slot),
        }];
        let graph = prepare_delta(
            system, Some(sampled), predecessor, &rows, totals, state_refs, commit_refs,
            version, identify, pending, published, receipt,
        );
        match graph {
            Ok(g) => {
                assert(rows@[0].value matches Some(crate::checkpoint_value::ValueSlot::Inline(inline))
                    && inline@ == value@);
                assert(g.links(system, Some(prior), g.records@[g.component], version));
                Ok(true)
            },
            Err(DeltaGraphError::Graph(Error::Selection(root_transition::SelectionError::Conflict{..}))) => Ok(false),
            Err(_) => Err(2),
        }
    };
    let receipt = acknowledge_native_watermark_cas(prior, namespace, sequence, Ok(observed), 1u8, publish);
    let out = match receipt {
        Ok((ack,_)) => Ok(ack),
        Err(error) => Err(error),
    };
    proof {
        if let Ok((Some(true),successor)) = receipt {
            assert(successor == Some((namespace, (sequence + 1) as u64)));
            assert(observed.is_some());
            let replacements = choose|replacements: Vec<Replacement>|
                #[trigger] publish.ensures((prior, replacements), Ok(true))
                && replacements.len() == 1 && replacements@[0].fields().0 == mount_watermark_address()
                && (replacements@[0].fields().1 matches Some(next)
                    && crate::mount_watermark_codec::decoded_mount_watermark(next)
                        == Some((namespace, (sequence + 1) as u64))
                    && crate::hosted_mount_generation::watermark_row_advances(observed.unwrap()@, next));
            assert(publish.ensures((prior, replacements), Ok(true)));
        }
    }
    out
}

/// Read the advancing row from a cold-loaded copy of the exact selected
/// KV delta. Recovery must establish the component's identity and fields.
pub(super) fn read_cold_watermark_row_bytes(
    cold_component: &ObjectRecord,
    predecessor: &crate::delta_writer::DeltaPredecessor,
    totals: crate::checkpoint_totals::NodeTotals, version: ObjectFormatVersion,
    Ghost(rows): Ghost<Seq<crate::delta_mutation::Mutation>>,
    Ghost(expected): Ghost<Seq<u8>>,
) -> (out: Result<Vec<u8>, ()>)
    requires
        crate::delta_writer::encodes(*cold_component, version,
            predecessor.head, predecessor.depth, predecessor.bytes, rows, totals),
        rows.len() == 1,
        rows[0].key@ == crate::hosted_mount_generation::mount_watermark_address(),
        rows[0].value matches Some(crate::checkpoint_value::ValueSlot::Inline(value))
            && value@ == expected && expected.len() == 16,
    ensures out matches Ok(value) ==> value@ == expected,
{
    use crate::{checkpoint_key_field, checkpoint_value::ValueSlot, delta_mutation, storage_words};
    let bytes = cold_component.canonical_bytes();
    let refs = cold_component.references();
    let mut cursor = 37usize;
    let row = delta_mutation::Mutation::decode(bytes, &mut cursor, refs, 0,
        |_: &[u8]| -> (out: Option<()>) ensures out.is_none() { None },
    ).map_err(|_| ())?;
    proof {
        let address = crate::hosted_mount_generation::mount_watermark_address();
        let n = address.len() as int;
        let tag = 41 + n;
        reveal_with_fuel(crate::delta_writer::body_prefix, 2);
        vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
        assert(bytes@.subrange(37,41) =~= storage_words::word32(n as u32));
        checkpoint_key_field::encoded_length(bytes@,37,n as u32);
        assert(bytes@.subrange(41,tag) =~= address);
        assert(bytes@[tag] == delta_mutation::INLINE);
        assert(bytes@.subrange(tag+1,tag+9) =~= vstd::bytes::spec_u64_to_le_bytes(16));
        assert(bytes@.subrange(tag+9,tag+25) =~= expected);
        assert(row.key@ == address);
        assert(row.value matches Some(ValueSlot::Inline(value)) && value@ == expected);
    }
    let Some(ValueSlot::Inline(value)) = row.value else { return Err(()); };
    Ok(value)
}

pub(super) fn read_cold_watermark_delta(
    cold_component: &ObjectRecord,
    predecessor: &crate::delta_writer::DeltaPredecessor,
    totals: crate::checkpoint_totals::NodeTotals, version: ObjectFormatVersion,
    Ghost(rows): Ghost<Seq<crate::delta_mutation::Mutation>>,
    Ghost(expected): Ghost<Seq<u8>>,
) -> (out: Result<(u64, u64), ()>)
    requires
        crate::delta_writer::encodes(*cold_component, version,
            predecessor.head, predecessor.depth, predecessor.bytes, rows, totals),
        rows.len() == 1,
        rows[0].key@ == crate::hosted_mount_generation::mount_watermark_address(),
        rows[0].value matches Some(crate::checkpoint_value::ValueSlot::Inline(value))
            && value@ == expected && expected.len() == 16,
    ensures out.is_ok() ==> crate::mount_watermark_codec::decoded_mount_watermark(expected)
        == out.ok(),
{
    let bytes = read_cold_watermark_row_bytes(
        cold_component, predecessor, totals, version, Ghost(rows), Ghost(expected),
    )?;
    crate::mount_watermark_codec::read_mount_watermark_bytes(bytes.as_slice()).ok_or(())
}

/// Use the production root walker to obtain the cold watermark component
/// from the exact System owner and root, without an independent component input.
pub(super) fn read_watermark_row_at_cold_system_root<P, Load>(
    graph: &Graph<P>, system: &P, root: RootState, load: Load,
    predecessor: &crate::delta_writer::DeltaPredecessor,
    totals: crate::checkpoint_totals::NodeTotals, version: ObjectFormatVersion,
    Ghost(rows): Ghost<Seq<crate::delta_mutation::Mutation>>,
    Ghost(expected): Ghost<Seq<u8>>,
) -> (out: Result<Vec<u8>, ()>)
    where Load: Fn(&P, ObjectId) -> Result<std::sync::Arc<ObjectRecord>, ()> + Copy,
    requires
        graph.selected.binding().2 == root,
        graph.links(*system, graph.selected.binding().1, graph.records@[graph.component], version),
        forall|id: ObjectId| #[trigger] load.requires((system, id)),
        forall|id: ObjectId, record: std::sync::Arc<ObjectRecord>|
            graph.records@.contains_key(id) && #[trigger] load.ensures((system, id), Ok(record))
            ==> crate::hosted_record_roundtrip::same_fields(*record, graph.records@[id]),
        crate::delta_writer::encodes(graph.records@[graph.component], version,
            predecessor.head, predecessor.depth, predecessor.bytes, rows, totals),
        rows.len() == 1,
        rows[0].key@ == crate::hosted_mount_generation::mount_watermark_address(),
        rows[0].value matches Some(crate::checkpoint_value::ValueSlot::Inline(value))
            && value@ == expected && expected.len() == 16,
    ensures
        out matches Ok(value) ==> value@ == expected,
        out.is_ok() ==> exists|record: std::sync::Arc<ObjectRecord>|
            #[trigger] load.ensures((system, graph.component), Ok(record))
            && crate::hosted_record_roundtrip::same_fields(*record, graph.records@[graph.component]),
{
    let (resolved, component) = header_graph::read_kv(system, root, version, load).map_err(|_| ())?;
    proof {
        let commit = graph.records@[root.commit];
        let state = graph.records@[graph.state];
        assert(crate::hosted_record_roundtrip::same_fields(*resolved.commit, commit));
        let left = resolved.commit.contents().3;
        let right = commit.contents().3;
        same_selected_reference(left, right, header_graph::STATE@, 0, left.len() as int);
        assert(header_graph::state_edge(*resolved.commit) matches Some(edge)
            && edge.fields() == (header_graph::STATE@, graph.state, ReferenceKind::Owns));
        assert(resolved.state_id == graph.state);
        assert(crate::hosted_record_roundtrip::same_fields(*resolved.state, state));
        let left = resolved.state.contents().3;
        let right = state.contents().3;
        same_selected_reference(left, right, header_graph::KV@, 0, left.len() as int);
        assert(header_graph::kv_edge(*resolved.state) matches Some(edge)
            && edge.fields() == (header_graph::KV@, graph.component, ReferenceKind::Owns));
        assert(component == Some(graph.component));
    }
    let component = component.ok_or(())?;
    let loaded = load(system, component)?;
    assert(crate::hosted_record_roundtrip::same_fields(*loaded, graph.records@[graph.component]));
    proof {
        let actual = loaded.contents().3;
        let expected = graph.records@[graph.component].contents().3;
        assert(actual.map_values(crate::delta_writer::ref_fields())
            =~= expected.map_values(crate::delta_writer::ref_fields())) by {
            assert forall|i: int| 0 <= i < actual.len() implies
                #[trigger] actual[i].fields() == expected[i].fields() by {};
        }
        assert forall|i: int| 0 < i < actual.len() implies
            #[trigger] crate::ObjectRecord::label_before(actual[i-1].fields().0, actual[i].fields().0) by {
            assert(actual[i-1].fields() == expected[i-1].fields());
            assert(actual[i].fields() == expected[i].fields());
            assert(crate::ObjectRecord::label_before(expected[i-1].fields().0, expected[i].fields().0));
        }
        assert(crate::delta_writer::encodes(*loaded, version, predecessor.head,
            predecessor.depth, predecessor.bytes, rows, totals));
    }
    read_cold_watermark_row_bytes(&loaded, predecessor, totals, version, Ghost(rows), Ghost(expected))
}

/// Compose the cold root walk with the arena certification of the records
/// retained by journal recovery. A read of another frame cannot supply a row.
pub(super) fn read_watermark_row_from_retained_arena<P: Ord, Load>(
    recovered: &crate::hosted_recovered_roots::Loaded<P>, graph: &Graph<P>,
    system: &P, load: Load, predecessor: &crate::delta_writer::DeltaPredecessor,
    totals: crate::checkpoint_totals::NodeTotals, version: ObjectFormatVersion,
    scheme: crate::root_wire::Scheme,
    Ghost(image): Ghost<Seq<u8>>, Ghost(index): Ghost<Map<ObjectId, crate::ArenaLocation>>,
    Ghost(rows): Ghost<Seq<crate::delta_mutation::Mutation>>,
    Ghost(expected): Ghost<Seq<u8>>,
) -> (out: Result<Vec<u8>, ()>)
    where Load: Fn(&P, ObjectId) -> Result<std::sync::Arc<ObjectRecord>, ()> + Copy,
    requires
        crate::hosted_recovered_roots::retained(recovered, image, index, scheme),
        obeys_cmp::<P>(), obeys_cmp_concrete_eq::<P>(),
        recovered.history@.contains_key(*system),
        graph.selected.binding().2 == recovered.history@[*system].0,
        graph.links(*system, graph.selected.binding().1, graph.records@[graph.component], version),
        graph.records@.dom().subset_of(recovered.records@.dom()),
        forall|id: ObjectId| #[trigger] graph.records@.contains_key(id) ==>
            recovered.records@[id] == graph.records@[id],
        forall|id: ObjectId| #[trigger] load.requires((system, id)),
        forall|id: ObjectId, record: std::sync::Arc<ObjectRecord>|
            graph.records@.contains_key(id) && #[trigger] load.ensures((system, id), Ok(record))
            ==> crate::hosted_journal_history::media_record(image, (id, index[id]), scheme, *record),
        crate::delta_writer::encodes(graph.records@[graph.component], version,
            predecessor.head, predecessor.depth, predecessor.bytes, rows, totals),
        rows.len() == 1,
        rows[0].key@ == crate::hosted_mount_generation::mount_watermark_address(),
        rows[0].value matches Some(crate::checkpoint_value::ValueSlot::Inline(value))
            && value@ == expected && expected.len() == 16,
    ensures
        out matches Ok(value) ==> value@ == expected,
        out.is_ok() ==> exists|record: std::sync::Arc<ObjectRecord>|
            #[trigger] load.ensures((system, graph.component), Ok(record))
            && crate::hosted_journal_history::media_record(
                image, (graph.component, index[graph.component]), scheme, *record),
{
    let root = *recovered.roots.get(system).ok_or(())?;
    let ghost media_image = &image;
    let ghost media_index = &index;
    let read = |owner: &P, id: ObjectId| -> (out: Result<std::sync::Arc<ObjectRecord>, ()>)
        requires owner == system,
        ensures load.ensures((owner, id), out),
            graph.records@.contains_key(id) ==> (out matches Ok(record)
                ==> crate::hosted_record_roundtrip::same_fields(*record, graph.records@[id])),
    {
        let out = load(owner, id);
        proof {
            if let Ok(record) = &out {
                if graph.records@.contains_key(id) {
                    reread_retained_record_at(
                        recovered, media_image, media_index, scheme, id, record,
                    );
                }
            }
        }
        out
    };
    let out = read_watermark_row_at_cold_system_root(
        graph, system, root, read, predecessor, totals, version, Ghost(rows), Ghost(expected),
    );
    proof {
        if out.is_ok() {
            let record = choose|r: std::sync::Arc<ObjectRecord>|
                #[trigger] read.ensures((system, graph.component), Ok(r))
                && crate::hosted_record_roundtrip::same_fields(*r, graph.records@[graph.component]);
            assert(load.ensures((system, graph.component), Ok(record)));
        }
    }
    out
}

fn read_watermark_from_retained_arena<P: Ord, Load>(
    recovered: &crate::hosted_recovered_roots::Loaded<P>, graph: &Graph<P>,
    system: &P, load: Load, predecessor: &crate::delta_writer::DeltaPredecessor,
    totals: crate::checkpoint_totals::NodeTotals, version: ObjectFormatVersion,
    scheme: crate::root_wire::Scheme,
    Ghost(image): Ghost<Seq<u8>>, Ghost(index): Ghost<Map<ObjectId, crate::ArenaLocation>>,
    Ghost(rows): Ghost<Seq<crate::delta_mutation::Mutation>>,
    Ghost(expected): Ghost<Seq<u8>>,
) -> (out: Result<(RootState, (u64, u64)), ()>)
    where Load: Fn(&P, ObjectId) -> Result<std::sync::Arc<ObjectRecord>, ()> + Copy,
    requires
        crate::hosted_recovered_roots::retained(recovered, image, index, scheme),
        obeys_cmp::<P>(), obeys_cmp_concrete_eq::<P>(),
        recovered.history@.contains_key(*system),
        graph.selected.binding().2 == recovered.history@[*system].0,
        graph.links(*system, graph.selected.binding().1, graph.records@[graph.component], version),
        graph.records@.dom().subset_of(recovered.records@.dom()),
        forall|id: ObjectId| #[trigger] graph.records@.contains_key(id) ==>
            recovered.records@[id] == graph.records@[id],
        forall|id: ObjectId| #[trigger] load.requires((system, id)),
        forall|id: ObjectId, record: std::sync::Arc<ObjectRecord>|
            graph.records@.contains_key(id) && #[trigger] load.ensures((system, id), Ok(record))
            ==> crate::hosted_journal_history::media_record(image, (id, index[id]), scheme, *record),
        crate::delta_writer::encodes(graph.records@[graph.component], version,
            predecessor.head, predecessor.depth, predecessor.bytes, rows, totals),
        rows.len() == 1,
        rows[0].key@ == crate::hosted_mount_generation::mount_watermark_address(),
        rows[0].value matches Some(crate::checkpoint_value::ValueSlot::Inline(value))
            && value@ == expected && expected.len() == 16,
    ensures
        out matches Ok((root, value)) ==> root == recovered.history@[*system].0
            && crate::mount_watermark_codec::decoded_mount_watermark(expected) == Some(value),
        out.is_ok() ==> exists|record: std::sync::Arc<ObjectRecord>|
            #[trigger] load.ensures((system, graph.component), Ok(record))
            && crate::hosted_journal_history::media_record(
                image, (graph.component, index[graph.component]), scheme, *record),
{
    let bytes = read_watermark_row_from_retained_arena(
        recovered, graph, system, load, predecessor, totals, version, scheme,
        Ghost(image), Ghost(index), Ghost(rows), Ghost(expected),
    )?;
    let root = graph.selected.replacement();
    let (selected, value) = crate::mount_watermark_codec::decode_rooted_observation(
        Ok((Some(root), Some(bytes))), (),
        |row: Option<Vec<u8>>| -> (decoded: Result<Option<(u64, u64)>, ()>)
            requires row matches Some(raw) && raw@ == expected,
            ensures decoded.is_ok() ==> decoded.ok().unwrap()
                == crate::mount_watermark_codec::decoded_mount_watermark(expected),
        { crate::mount_watermark_codec::decode_mount_watermark_observation(Ok(row), ()) },
    )?;
    Ok((selected.ok_or(())?, value.ok_or(())?))
}

/// Read the mount watermark only from the System root selected by the
/// acknowledged, retained root-journal entry.
#[verifier::spinoff_prover]
pub(crate) fn read_acknowledged_system_watermark<P,D,C,H,Load,W>(
    recovered:&crate::hosted_recovered_roots::Loaded<P>,graph:&Graph<P>,system:&P,
    ack:crate::commit_outcome::Acknowledged<crate::group_receipt::Publication<crate::ArenaLocation,W>>,
    frame:crate::ArenaLocation, load:Load,
    predecessor:&crate::delta_writer::DeltaPredecessor,totals:crate::checkpoint_totals::NodeTotals,
    version:ObjectFormatVersion,scheme:crate::root_wire::Scheme,
    Ghost(arena):Ghost<Seq<u8>>,Ghost(index):Ghost<Map<ObjectId,crate::ArenaLocation>>,
    Ghost(journal):Ghost<Seq<u8>>,Ghost(journal_body):Ghost<Seq<u8>>,limit:u64,
    Ghost(decode):Ghost<D>,Ghost(recode):Ghost<C>,Ghost(hash):Ghost<H>,
    Ghost(rows):Ghost<Seq<crate::delta_mutation::Mutation>>,Ghost(expected):Ghost<Seq<u8>>,
) -> (out:Result<(RootState,(u64,u64)),()>)
    where P:Ord,D:Fn(&[u8])->Option<P>,C:Fn(&P)->Vec<u8>,
        H:Fn([u8;8],u64,&[u8])->[u8;32],
        Load:Fn(&P,ObjectId)->Result<std::sync::Arc<ObjectRecord>,()>+Copy,
    requires
        recovered.journal@ matches Some((_,bytes)) && bytes==journal,
        crate::hosted_journal_scan::recovered(recovered.history@,journal,recovered.end,limit,scheme,decode,recode,hash),
        crate::hosted_recovered_roots::retained(recovered,arena,index,scheme),
        obeys_cmp::<P>(),obeys_cmp_concrete_eq::<P>(),
        recovered.history@.contains_key(*system),
        ack.binding().1==Some(crate::group_receipt::Publication::Journal(frame)),
        recovered.history@[*system]==(ack.binding().0.binding().0,frame.offset),
        frame.payload_len==journal_body.len(),frame.offset as int+52+frame.payload_len<=journal.len(),
        journal.subrange(frame.offset as int,frame.offset as int+52+frame.payload_len)
            ==crate::arena_frame::header_bytes(crate::arena_frame::ROOT_MAGIC,
                crate::arena_frame::FRAME_VERSION,frame.payload_len,frame.checksum)+journal_body,
        graph.selected.binding().2==recovered.history@[*system].0,
        graph.links(*system,graph.selected.binding().1,graph.records@[graph.component],version),
        graph.records@.dom().subset_of(recovered.records@.dom()),
        forall|id:ObjectId| #[trigger] graph.records@.contains_key(id) ==> recovered.records@[id]==graph.records@[id],
        forall|id:ObjectId| #[trigger] load.requires((system,id)),
        forall|id:ObjectId,record:std::sync::Arc<ObjectRecord>|
            graph.records@.contains_key(id) && #[trigger] load.ensures((system,id),Ok(record))
            ==> crate::hosted_journal_history::media_record(arena,(id,index[id]),scheme,*record),
        crate::delta_writer::encodes(graph.records@[graph.component],version,
            predecessor.head,predecessor.depth,predecessor.bytes,rows,totals),
        rows.len()==1,rows[0].key@==crate::hosted_mount_generation::mount_watermark_address(),
        rows[0].value matches Some(crate::checkpoint_value::ValueSlot::Inline(value))
            && value@==expected && expected.len()==16,
    ensures out matches Ok((root, value)) ==> {
        &&& root==ack.binding().0.binding().0
        &&& crate::mount_watermark_codec::decoded_mount_watermark(expected)==Some(value)
        &&& crate::frame_scan::authentic(journal,frame.offset,journal_body,crate::arena_frame::ROOT_MAGIC,
            crate::arena_frame::FRAME_VERSION,limit,hash)
        &&& frame.offset as int+52+frame.payload_len<=recovered.end
        &&& exists|record:std::sync::Arc<ObjectRecord>|
            #[trigger] load.ensures((system,graph.component),Ok(record))
            && crate::hosted_journal_history::media_record(arena,(graph.component,index[graph.component]),scheme,*record)
    },
{
    proof {
        crate::hosted_recovered_roots::acknowledged_owner_frame(
            recovered.history@,journal,recovered.end,limit,scheme,decode,recode,hash,*system,ack,frame,journal_body,
        );
    }
    read_watermark_from_retained_arena(recovered,graph,system,load,predecessor,totals,version,scheme,
        Ghost(arena),Ghost(index),Ghost(rows),Ghost(expected))
}

/// Bind the commit group's durable acknowledgement and its exact System
/// delta to the durable reservation step, even when delivery is lost.
#[verifier::spinoff_prover]
fn acknowledge_durable_watermark_step<P, Publication>(
    graph:&Graph<P>, system:&P, previous:RootState, namespace:u64, sequence:u64,
    ack:crate::commit_outcome::Acknowledged<Publication>,
    publication:Publication, registry_checked:bool, delivered:bool,
    predecessor:&crate::delta_writer::DeltaPredecessor, totals:crate::checkpoint_totals::NodeTotals,
    version:ObjectFormatVersion, Ghost(rows):Ghost<Seq<crate::delta_mutation::Mutation>>,
) -> (out:(crate::hosted_mount_id_history::DurableMountRoot,Option<u64>))
    requires
        graph.links(*system,Some(previous),graph.records@[graph.component],version),
        ack.binding().0.binding().0==graph.selected.binding().2,
        ack.binding().1==Some(publication),
        registry_checked,
        sequence<u64::MAX,
        crate::delta_writer::encodes(graph.records@[graph.component],version,
            predecessor.head,predecessor.depth,predecessor.bytes,rows,totals),
        rows.len()==1, rows[0].key@==crate::hosted_mount_generation::mount_watermark_address(),
        rows[0].value matches Some(crate::checkpoint_value::ValueSlot::Inline(bytes))
            && crate::mount_watermark_codec::decoded_mount_watermark(bytes@)
                ==Some((namespace,(sequence+1) as u64)),
    ensures
        out.0.root==ack.binding().0.binding().0,
        out.0.sequence as int==sequence as int+1,
        out.1==if delivered {Some(out.0.sequence)} else {None},
        crate::hosted_mount_id_history::worker_step(
            crate::hosted_mount_id_history::DurableMountRoot {root:previous,sequence},
            crate::hosted_mount_id_history::WorkerCommit {
                sampled:crate::hosted_mount_id_history::DurableMountRoot {root:previous,sequence},
                replacement:graph.selected.binding().2.commit, observed_sequence:sequence,
                registry_checked, deliver:delivered,
            },out.0),
{
    use crate::hosted_mount_id_history::{DurableMountRoot,WorkerCommit,delivered_worker_sequence};
    let before=DurableMountRoot {root:previous,sequence};
    let root=ack.outcome().root();
    let next=sequence+1;
    let after=DurableMountRoot {root,sequence:next};
    let attempt=WorkerCommit {sampled:before,replacement:root.commit,observed_sequence:sequence,
        registry_checked,deliver:delivered};
    let received=if delivered {Some(root)} else {None};
    (after,delivered_worker_sequence(before,after,attempt,received))
}

/// Compose the exact staged watermark replacement with the durable worker
/// acknowledgement before releasing the successful CAS result.
pub(super) fn finish_watermark_from_durable_ack<P, Publication>(
    graph: &Graph<P>, system: &P, previous: RootState, namespace: u64, sequence: u64,
    ack: crate::commit_outcome::Acknowledged<Publication>,
    publication: Publication, delivered: bool, observed: Option<Vec<u8>>,
    predecessor: &crate::delta_writer::DeltaPredecessor, totals: crate::checkpoint_totals::NodeTotals,
    version: ObjectFormatVersion, Ghost(rows): Ghost<Seq<crate::delta_mutation::Mutation>>,
) -> (result: Result<Option<u64>, u8>)
    requires
        graph.links(*system, Some(previous), graph.records@[graph.component], version),
        ack.binding().1 == Some(publication),
        sequence < u64::MAX, namespace < (1u64 << 58),
        crate::delta_writer::encodes(graph.records@[graph.component], version,
            predecessor.head, predecessor.depth, predecessor.bytes, rows, totals),
        rows.len() == 1, rows[0].key@ == crate::hosted_mount_generation::mount_watermark_address(),
        rows[0].value matches Some(crate::checkpoint_value::ValueSlot::Inline(bytes))
            && crate::mount_watermark_codec::decoded_mount_watermark(bytes@)
                == Some((namespace, (sequence + 1) as u64)),
    ensures
        result == if !crate::hosted_mount_generation::contains_native_watermark(observed, namespace, sequence) {
            Ok(None)
        } else if ack.binding().0.binding().0 != graph.selected.binding().2 {
            Err(1)
        } else if delivered { Ok(Some((sequence + 1) as u64)) } else { Ok(None) },
        result matches Ok(Some(next)) ==> next > sequence
            && graph.selected.binding().1 == Some(previous)
            && ack.binding().0.binding().0 == graph.selected.binding().2
            && ack.binding().1 == Some(publication),
{
    use crate::kv_commit_receipt::{CommitResult, submit};
    use crate::kv_replacement::Replacement;

    let (planned, expected_row, replacement_row) =
        crate::mount_watermark_codec::MountWatermarkCommit::prepare(namespace, sequence).unwrap();
    let next = planned.sequence();
    let (control, key) = crate::mount_watermark_codec::mount_watermark_location();
    let address = crate::encoding::composite(control, key);
    proof {
        if let Some(bytes) = &observed {
            if crate::mount_watermark_codec::decoded_mount_watermark(bytes@) == Some((namespace, sequence)) {
                crate::mount_watermark_codec::canonical_mount_watermark(bytes@, expected_row@, namespace, sequence);
            }
        }
    }
    let (matched, staged, changed) = Replacement::compare_at(
        &previous, address.as_slice(), Some(expected_row.as_slice()), replacement_row.as_slice(),
        |_: &RootState, _: &[u8]| -> (out: Result<Option<Vec<u8>>, u8>)
            ensures out == Ok(observed),
        { Ok(observed) },
    )?;
    assert(matched == crate::hosted_mount_generation::contains_native_watermark(observed, namespace, sequence));
    if !matched { return Ok(None); }
    assert(changed && staged.len() == 1);
    assert(staged@[0].fields().0 == address@ && staged@[0].fields().1 == Some(replacement_row@));
    proof {
        if let Some(crate::checkpoint_value::ValueSlot::Inline(durable_row)) = rows[0].value {
            crate::mount_watermark_codec::canonical_mount_watermark(
                durable_row@, replacement_row@, namespace, next,
            );
            assert(staged@[0].fields().0 == rows[0].key@);
            assert(staged@[0].fields().1 == Some(durable_row@));
        }
    }

    let expected = graph.selected.replacement();
    let returned = ack.outcome().root();
    let validated = submit(
        system, Some(previous), expected.commit, (),
        |(): ()| -> (out: Result<RootState, u8>) ensures out == Ok(returned) { Ok(returned) },
        |_: &u8| -> (retry: bool) ensures !retry { false },
    );
    let Ok(CommitResult::Published { owner, root }) = validated else { return Err(1); };
    assert(owner == system && root == returned);
    assert(root.commit == expected.commit);
    assert(root.generation.value() == expected.generation.value());
    proof { root.generation.same_value(expected.generation); }
    assert(root == expected);
    let (_, accepted) = acknowledge_durable_watermark_step(
        graph, system, previous, namespace, sequence, ack, publication, true, delivered,
        predecessor, totals, version, Ghost(rows),
    );
    let ghost selected = staged;
    let result = crate::mutation_ack::finish(next, staged, changed,
        |replacements: Vec<Replacement>| -> (published: Result<bool, u8>)
            requires replacements == selected,
            ensures published == Ok(delivered),
        { Ok(accepted == Some(next)) },
    )?;
    let reserved = planned.finish(result.is_some());
    assert(result.is_some() == delivered);
    match reserved {
        Some((_, sequence)) => Ok(Some(sequence)),
        None => Ok(None),
    }
}

/// Carry the acknowledged System watermark into the first post-restart mount lookup.
#[verifier::spinoff_prover]
pub(crate) fn deny_retired_sync_after_acknowledged_restart<P,D,C,H,Load,W>(
    recovered:&crate::hosted_recovered_roots::Loaded<P>,graph:&Graph<P>,system:&P,
    ack:crate::commit_outcome::Acknowledged<crate::group_receipt::Publication<crate::ArenaLocation,W>>,
    frame:crate::ArenaLocation, load:Load,
    predecessor:&crate::delta_writer::DeltaPredecessor,totals:crate::checkpoint_totals::NodeTotals,
    version:ObjectFormatVersion,scheme:crate::root_wire::Scheme,
    Ghost(arena):Ghost<Seq<u8>>,Ghost(index):Ghost<Map<ObjectId,crate::ArenaLocation>>,
    Ghost(journal):Ghost<Seq<u8>>,Ghost(journal_body):Ghost<Seq<u8>>,limit:u64,
    Ghost(decode):Ghost<D>,Ghost(recode):Ghost<C>,Ghost(hash):Ghost<H>,
    Ghost(rows):Ghost<Seq<crate::delta_mutation::Mutation>>,Ghost(expected):Ghost<Seq<u8>>,
    inspected:Result<(),u8>,configured:Result<(),u8>,claimed:bool,listener:Option<u64>,
    retired_id:u128,retired_sequence:u64,admissions:&[(u64,u128,u64,bool)],
    recovery_failed:u8,missing:u8,no_listener:u8,
) -> (out:Result<u64,u8>)
    where P:Ord,D:Fn(&[u8])->Option<P>,C:Fn(&P)->Vec<u8>,
        H:Fn([u8;8],u64,&[u8])->[u8;32],
        Load:Fn(&P,ObjectId)->Result<std::sync::Arc<ObjectRecord>,()>+Copy,
    requires
        recovered.journal@ matches Some((_,bytes)) && bytes==journal,
        crate::hosted_journal_scan::recovered(recovered.history@,journal,recovered.end,limit,scheme,decode,recode,hash),
        crate::hosted_recovered_roots::retained(recovered,arena,index,scheme),
        obeys_cmp::<P>(),obeys_cmp_concrete_eq::<P>(),
        recovered.history@.contains_key(*system),
        ack.binding().1==Some(crate::group_receipt::Publication::Journal(frame)),
        recovered.history@[*system]==(ack.binding().0.binding().0,frame.offset),
        frame.payload_len==journal_body.len(),frame.offset as int+52+frame.payload_len<=journal.len(),
        journal.subrange(frame.offset as int,frame.offset as int+52+frame.payload_len)
            ==crate::arena_frame::header_bytes(crate::arena_frame::ROOT_MAGIC,
                crate::arena_frame::FRAME_VERSION,frame.payload_len,frame.checksum)+journal_body,
        graph.selected.binding().2==recovered.history@[*system].0,
        graph.links(*system,graph.selected.binding().1,graph.records@[graph.component],version),
        graph.records@.dom().subset_of(recovered.records@.dom()),
        forall|id:ObjectId| #[trigger] graph.records@.contains_key(id) ==> recovered.records@[id]==graph.records@[id],
        forall|id:ObjectId| #[trigger] load.requires((system,id)),
        forall|id:ObjectId,record:std::sync::Arc<ObjectRecord>|
            graph.records@.contains_key(id) && #[trigger] load.ensures((system,id),Ok(record))
            ==> crate::hosted_journal_history::media_record(arena,(id,index[id]),scheme,*record),
        crate::delta_writer::encodes(graph.records@[graph.component],version,
            predecessor.head,predecessor.depth,predecessor.bytes,rows,totals),
        rows.len()==1,rows[0].key@==crate::hosted_mount_generation::mount_watermark_address(),
        rows[0].value matches Some(crate::checkpoint_value::ValueSlot::Inline(value))
            && value@==expected && expected.len()==16,
        (retired_id & 0x3fff_ffff_ffff_ffff) | (((retired_id >> 64) & 3) << 62)
            == retired_sequence as u128,
        crate::mount_watermark_codec::decoded_mount_watermark(expected) matches Some((_,watermark)),
        retired_sequence <= crate::mount_watermark_codec::decoded_mount_watermark(expected).unwrap().1,
        forall|i:int| 0<=i<admissions@.len() ==>
            (#[trigger] admissions@[i]).0 > crate::mount_watermark_codec::decoded_mount_watermark(expected).unwrap().1
            && ((admissions@[i].1 & 0x3fff_ffff_ffff_ffff)
                | (((admissions@[i].1 >> 64) & 3) << 62)) == admissions@[i].0 as u128,
    ensures out == Err(recovery_failed) || out == match inspected {
        Err(error) => Err(error),
        Ok(()) => if claimed && listener.is_some() {
            match configured { Ok(()) => Err(missing), Err(error) => Err(error) }
        } else { Err(no_listener) },
    },
{
    let watermark=read_acknowledged_system_watermark::<P,D,C,H,Load,W>(
        recovered,graph,system,ack,frame,load,predecessor,totals,version,scheme,
        Ghost(arena),Ghost(index),Ghost(journal),Ghost(journal_body),limit,
        Ghost(decode),Ghost(recode),Ghost(hash),Ghost(rows),Ghost(expected),
    );
    let observation=match watermark {
        Ok((root, (namespace,sequence))) => (root,namespace,sequence),
        Err(()) => return Err(recovery_failed),
    };
    crate::hosted_mount_boot_recovery::fresh_mount_ingress_denies_retired_sync(
        Ok(observation),inspected,None,configured,claimed,listener,retired_id,retired_sequence,admissions,missing,no_listener,
    )
}

proof fn reread_retained_record_at<P: Ord>(
    recovered: &crate::hosted_recovered_roots::Loaded<P>, image: &Seq<u8>,
    index: &Map<ObjectId, crate::ArenaLocation>, scheme: crate::root_wire::Scheme,
    id: ObjectId, record: &ObjectRecord,
)
    requires crate::hosted_recovered_roots::retained(recovered, *image, *index, scheme),
        recovered.records@.contains_key(id),
        crate::hosted_journal_history::media_record(*image, (id, (*index)[id]), scheme, *record),
    ensures record.same_contents(&recovered.records@[id]),
{
    crate::hosted_recovered_roots::reread_retained_record(recovered, *image, *index, scheme, id, record);
}

pub(super) proof fn same_selected_reference(
    left: Seq<ObjectReference>, right: Seq<ObjectReference>, label: Seq<u8>, lo: int, hi: int,
)
    requires left.len() == right.len(), 0 <= lo <= hi <= left.len(),
        forall|i: int| 0 <= i < left.len() ==> (#[trigger] left[i]).fields() == right[i].fields(),
    ensures match (crate::reference_lookup::selected(left, label, lo, hi),
        crate::reference_lookup::selected(right, label, lo, hi)) {
        (Some(a), Some(b)) => a.fields() == b.fields(),
        (None, None) => true,
        _ => false,
    },
    decreases hi - lo,
{
    if lo < hi {
        let mid = lo + (hi - lo) / 2;
        assert(lo <= mid < hi);
        assert(left[mid].fields() == right[mid].fields());
        if left[mid].fields().0 != label {
            if ObjectRecord::label_before(left[mid].fields().0, label) {
                same_selected_reference(left, right, label, mid + 1, hi);
            } else {
                same_selected_reference(left, right, label, lo, mid);
            }
        }
    }
}

proof fn selected_member(refs:Seq<ObjectReference>,label:Seq<u8>,lo:int,hi:int,edge:ObjectReference)
    requires crate::reference_lookup::selected(refs,label,lo,hi)==Some(edge),
    ensures refs.contains(edge),
    decreases hi-lo,
{
    let mid=lo+(hi-lo)/2;
    if refs[mid].fields().0==label {assert(refs[mid]==edge);}
    else if ObjectRecord::label_before(refs[mid].fields().0,label) {selected_member(refs,label,mid+1,hi,edge);}
    else {selected_member(refs,label,lo,mid,edge);}
}

proof fn staged_target(refs:Seq<ObjectReference>,edge:ObjectReference)
    requires refs.contains(edge),edge.fields().2 is Owns,
    ensures crate::staged_closure::targets(refs).contains(edge.fields().1),
    decreases refs.len(),
{
    if refs.last()!=edge {
        let at=refs.index_of(edge);
        assert(refs.drop_last()[at]==edge);
        staged_target(refs.drop_last(),edge);
    } else {
        assert(crate::staged_closure::targets(refs)==crate::staged_closure::targets(refs.drop_last()).insert(edge.fields().1));
    }
}

proof fn kept_edge(table:Map<ObjectId,ObjectRecord>,kept:Set<ObjectId>,root:ObjectId,parent:ObjectId,label:Seq<u8>,child:ObjectId)
    requires crate::staged_closure::closed(table,root,kept),kept.contains(parent),
        table.contains_key(parent),table.contains_key(child),
        crate::reference_lookup::selected(table[parent].contents().3,label,0,table[parent].contents().3.len() as int)
            matches Some(e) && e.fields()==(label,child,ReferenceKind::Owns),
    ensures kept.contains(child),
{
    let refs=table[parent].contents().3;
    let edge=crate::reference_lookup::selected(refs,label,0,refs.len() as int).unwrap();
    selected_member(refs,label,0,refs.len() as int,edge);
    staged_target(refs,edge);
    assert(crate::staged_closure::targets(refs).intersect(table.dom()).subset_of(kept));
}

pub(super) proof fn owning_child(refs:Seq<ObjectReference>,i:int)
    requires 0<=i<refs.len(),refs[i].fields().2 is Owns,
    ensures crate::closure_walk::children(refs).contains(refs[i].fields().1),
    decreases i,
{
    if i>0 {
        assert(refs.skip(1)[i-1]==refs[i]);
        owning_child(refs.skip(1),i-1);
    }
}

pub(super) proof fn selected_child(record:ObjectRecord,label:Seq<u8>,id:ObjectId)
    requires crate::reference_lookup::selected(record.contents().3,label,0,record.contents().3.len() as int)
        matches Some(e) && e.fields()==(label,id,ReferenceKind::Owns),
    ensures crate::closure_walk::children(record.contents().3).contains(id),
{
    let refs=record.contents().3;
    let edge=crate::reference_lookup::selected(refs,label,0,refs.len() as int).unwrap();
    selected_member(refs,label,0,refs.len() as int,edge);
    owning_child(refs,choose|i:int| 0<=i<refs.len() && refs[i]==edge);
}

pub(crate) open spec fn owning_edges(table:Map<ObjectId,ObjectRecord>) -> Map<ObjectId,Set<ObjectId>> {
    table.map_values(|r:ObjectRecord| crate::closure_walk::children(r.contents().3))
}

proof fn recovered_child(source:ObjectRecord,decoded:ObjectRecord,label:Seq<u8>,id:ObjectId)
    requires crate::hosted_record_roundtrip::same_fields(decoded,source),
        crate::reference_lookup::selected(source.contents().3,label,0,source.contents().3.len() as int)
            matches Some(e) && e.fields()==(label,id,ReferenceKind::Owns),
    ensures crate::closure_walk::children(decoded.contents().3).contains(id),
{
    let refs=source.contents().3;
    let edge=crate::reference_lookup::selected(refs,label,0,refs.len() as int).unwrap();
    selected_member(refs,label,0,refs.len() as int,edge);
    let i=choose|i:int| 0<=i<refs.len() && refs[i]==edge;
    assert(decoded.contents().3[i].fields()==edge.fields());
    owning_child(decoded.contents().3,i);
}

/// Run the recovery materializer on a preloaded table. Other retained references
/// can lead outside the declaration. A successful closure must include the
/// selected marker even when those references lead to additional records.
pub(crate) fn materialize<'a,P>(Ghost(g):Ghost<&Graph<P>>,table:&'a BTreeMap<ObjectId,ObjectRecord>,root:ObjectId,v:ObjectFormatVersion)
    -> (out:Result<Vec<(ObjectId,&'a ObjectRecord)>,crate::closure_walk::Failure<ObjectId,ObjectId>>)
    requires root==g.selected.binding().2.commit,g.links(g.selected.binding().0,g.selected.binding().1,g.records@[g.component],v),
        obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),btree_map_inv(table),
        forall|id:ObjectId| #[trigger] g.records@.contains_key(id) ==> table@.contains_key(id) && crate::hosted_record_roundtrip::same_fields(table@[id],g.records@[id]),
    ensures out matches Ok(rows) ==> {
        let ids=crate::closure_load::row_ids(rows@).to_set();
        &&& crate::closure_walk::closed(root,Set::empty(),owning_edges(table@),ids)
        &&& exists|rank:Map<ObjectId,nat>| rank.dom()==ids && #[trigger] crate::closure_walk::ranked(
            owning_edges(table@),Set::empty(),rank)
        &&& ids.subset_of(table@.dom())
        &&& ids.contains(g.selected.binding().2.commit) && ids.contains(g.state) && ids.contains(g.component)
        &&& forall|i:int| 0<=i<rows.len() ==> (#[trigger] rows@[i]).1.contents()==table@[rows@[i].0].contents()
    },
    out matches Err(crate::closure_walk::Failure::Source(id,missing)) ==> id==missing && !table@.contains_key(id),
    out matches Err(crate::closure_walk::Failure::Cycle(k)) ==> crate::closure_walk::reaches(
        owning_edges(table@),Set::empty(),k,k),
    !(out matches Err(crate::closure_walk::Failure::Root(_))),
{
    let rows=crate::closure_load::materialize(table,root)?;
    proof {
        assert(g.records@.dom().contains(root));
        assert(g.records@.dom().contains(g.state));
        recovered_child(g.records@[root],table@[root],header_graph::STATE@,g.state);
        recovered_child(g.records@[g.state],table@[g.state],header_graph::KV@,g.component);
        let ids=crate::closure_load::row_ids(rows@).to_set();
        use crate::closure_walk::Source;
        let edges=crate::closure_load::Preload(table).edges();
        assert(edges =~= owning_edges(table@));
        let rank=choose|r:Map<ObjectId,nat>| r.dom()==ids && #[trigger] crate::closure_walk::ranked(edges,Set::empty(),r);
        assert(crate::closure_walk::ranked(owning_edges(table@),Set::empty(),rank));
        assert(edges.contains_key(root) && edges.contains_key(g.state));
        assert(edges[root].contains(g.state));
        assert(edges[g.state].contains(g.component));
        assert(ids.contains(g.state));
        assert(ids.contains(g.component));
        assert forall|k:ObjectId| ids.contains(k) implies table@.contains_key(k) by {
            let i=choose|i:int| 0<=i<rows.len() && crate::closure_load::row_ids(rows@)[i]==k;
            assert(rows@[i].0==k);
        }
    }
    Ok(rows)
}

}
