"""Proof mutations for recovery of published KV projections and token markers."""

from pathlib import Path

from .common import replace_once


def consumer_defects():
    marker = Path("verification/hosted_delta_mutation.rs")
    for label, clause, weaker in [
        ("address", "row.key@==key@ && (row.value matches", "true && (row.value matches"),
        ("payload", "row.value matches Some(ValueSlot::Inline(v)) && v@==seq![1u8])",
         "row.value matches Some(ValueSlot::Inline(_)))"),
        ("unchanged read", "#[trigger] read.ensures((header,key),Ok(Some(v))) && v@==seq![1u8]",
         "#[trigger] crate::kv_replacement::bytes(Some(v))==Some(seq![1u8])"),
    ]:
        yield (
            f"marker assignment loses {label}", marker,
            lambda s, a=clause, b=weaker: replace_once(s, a, b), marker,
        )
    startup = Path("crates/astrid-capabilities/src/store/marker_recovery.rs")
    loading = Path("verification/hosted_token_recovery.rs")
    for label, before, after in [
        ("required first namespace", "out.kind() is Revoked", "true"),
        ("required second namespace", "next.kind() is Consumed && next.valid()", "next.valid()"),
        ("failed decoder row", "decode.ensures((&keys@[ids.len() as int],),Err(e)),\n                Ok(Progress::Pending", "true,\n                Ok(Progress::Pending"),
        ("live token flags", "==authority::replay(groups[id]@)", "== (live@[id].revoked(),live@[id].used())"),
    ]:
        yield (
            f"token startup loader loses {label}", startup,
            lambda s, a=before, b=after: replace_once(s, a, b), loading,
        )
    declaration = Path("crates/astrid-storage/src/engine/root_declaration.rs")
    for label, clause in [
        ("sealed checkpoint origin", "make.ensures((&self.payload().principal,self.payload().commit),hint)"),
        ("untrusted checkpoint exclusion", "IdentityProof::Untrusted => *final(slot) == *old(slot)"),
    ]:
        weaker = "IdentityProof::Untrusted => true" if label.startswith("untrusted") else "true"
        yield (
            label, declaration, lambda s, a=clause, b=weaker: replace_once(s, a, b),
            Path("verification/hosted_wal_writer_trace.rs"),
        )
    recovery = Path("verification/hosted_retirement_recovery.rs")
    stage = Path("crates/astrid-storage/src/kv/tree/overlay/update.rs")
    delta = Path("crates/astrid-storage/src/kv/tree/delta_mutation.rs")
    for label, path, clause, weaker, consumer in [
        ("fallback binding", declaration, "target.binding() == (self.payload().principal,self.payload().commit)", "true", Path("verification/hosted_wal_writer_trace.rs")),
        ("fallback eligibility", declaration, "out.is_some() == (root.commit == self.binding().1)", "true", Path("verification/hosted_wal_writer_trace.rs")),
        ("fallback recipient", declaration, "publish.ensures((self.binding().0,root),result)", "true", Path("verification/hosted_wal_writer_trace.rs")),
        ("delta key", stage, "row.key@ == key@", "true", recovery),
        ("delta value", stage, "encode.ensures((&data,),Ok(slot))", "true", recovery),
        ("delta deletion", stage, "None => row.value.is_none()", "None => true", recovery),
        ("delta overlay", stage, "if q == key@ {Some(replacement)} else {lookup_spec(*old(root),q)}", "lookup_spec(*final(root),q)", recovery),
        ("delta error preservation", stage, "*final(root) == *old(root) && (replacement", "true && (replacement", recovery),
        ("delta inline bytes", delta, "&& v@ == data@", "", recovery),
        ("delta spill length", delta, "length == data.len() && spill.ensures", "spill.ensures", recovery),
        ("delta spill identity", delta, "spill.ensures((data,length),Ok(object))", "true", recovery),
    ]:
        yield (
            f"retirement storage loses {label}", path,
            lambda s, a=clause, b=weaker: replace_once(s, a, b), consumer,
        )
    for label, clause, weaker in [
        ("row encoding", "out.is_ok() ==> final(bytes)@ == old(bytes)@ + self.payload()", "true"),
        ("edge target", "final(refs)@.last().fields() == (label_bytes(index as u32),object,super::ReferenceKind::Owns)", "true"),
        ("edge prefix", "final(refs)@.drop_last() == old(refs)@ &&", "true &&"),
        ("parse eligibility", "out.is_ok() == valid(bytes@,*old(cursor) as int)", "true"),
        ("delete extent", "*final(cursor) as int == start+1,", "true,"),
        ("inline content", "data@ == bytes@.subrange(start+9,*final(cursor) as int)", "true"),
        ("spill length", "&& length == n,", ","),
        ("spill lookup", "==> out == Ok(refs@[i].fields().1)", "==> true"),
        ("index label", "label.value()@ == label_bytes(index as u32)", "true"),
    ]:
        yield (
            f"delta wire loses {label}", delta,
            lambda s, a=clause, b=weaker: replace_once(s, a, b), Path("verification/hosted_delta_mutation.rs"),
        )
    for label, clause, weaker in [
        ("assembled key", "has_key && row.key@ == key && valid", "has_key && valid"),
        ("validator refusal", "has_key && validated(validate,key,Some(e))", "has_key"),
        ("validation before operation", "validated(validate,key,None) && !valid(bytes@,key_end)", "!valid(bytes@,key_end)"),
        ("validation before edge", "validated(validate,key,None) && valid(bytes@,key_end) && bytes@", "valid(bytes@,key_end) && bytes@"),
        ("accepted key", "&&& validated(validate,key,None)", "&&& true"),
        ("assembled inline data", "data@ == bytes@.subrange(key_end+9,finish as int)", "true"),
        ("assembled spill identity", "r.fields() == (label,object,super::ReferenceKind::Owns)", "r.fields().0 == label"),
        ("assembled spill length", "n == length && index <= u32::MAX", "index <= u32::MAX"),
    ]:
        yield (
            f"delta decoder loses {label}", delta,
            lambda s, a=clause, b=weaker: replace_once(s, a, b), Path("verification/hosted_delta_mutation.rs"),
        )
    batch = Path("crates/astrid-storage/src/kv/tree/delta_batch.rs")
    for label, clause, weaker in [
        ("declared count", "rows.len() == count && exists|path", "exists|path"),
        ("contiguous extent", "rows.len() == count && exists|path", "rows.len() == count && true || exists|path"),
        ("failure position", "Err(e) => exists|rows:Seq<Mutation>", "Err(e) => true || exists|rows:Seq<Mutation>"),
        ("strict order", "out == if !ordered(rows@)", "!ordered(rows@) || out == if !ordered(rows@)"),
        ("charge limit", "out == if !ordered(rows@)", "n > delta_bytes || out == if !ordered(rows@)"),
        ("charge overflow", "out == if !ordered(rows@)", "n > u64::MAX || out == if !ordered(rows@)"),
        ("reference count", "out == if !ordered(rows@)", "expected != edges || out == if !ordered(rows@)"),
    ]:
        yield (
            f"delta batch loses {label}", batch,
            lambda s, a=clause, b=weaker: replace_once(s, a, b), Path("verification/hosted_delta_mutation.rs"),
        )
    header = Path("crates/astrid-storage/src/kv/tree/delta_header.rs")
    for label, clause, weaker in [
        ("encoded fields", "final(bytes)@ == old(bytes)@ + self.wire()", "final(bytes).len() == old(bytes).len() + 36"),
        ("decoded fields", "bytes@.subrange(1,37) == h.wire()", "true"),
        ("row offset", "end == 37 && bytes@", "bytes@"),
        ("acceptance", "out.is_ok() == (bytes.len() >= 37)", "out.is_ok() ==> (bytes.len() >= 37)"),
        ("truncation", "out.is_err() ==> out == Err(ReadError::Truncated)", "true"),
    ]:
        yield (
            f"delta header loses {label}", header,
            lambda s, a=clause, b=weaker: replace_once(s, a, b), Path("verification/hosted_delta_mutation.rs"),
        )
    recovery = Path("crates/astrid-storage/src/kv/tree/delta_recovery.rs")
    for label, path, clause, weaker in [
        ("predecessor output", header, "out == match reference_lookup::selected", "true || out == match reference_lookup::selected"),
        ("predecessor encoding", header, "refs@[0].fields() == (PREVIOUS@,id,super::ReferenceKind::Owns)", "true"),
        ("logical bytes", recovery, "r.totals.logical_bytes == stored.4", "true"),
        ("physical row layout", recovery, "&&& batch::layout(bytes,refs,37,bytes.len(),r.rows@,path,validate)", "&&& true"),
        ("predecessor identity", recovery, "r.previous == Some(edge.fields().1)", "r.previous.is_some()"),
        ("rejection evidence", recovery, "!(e is Truncated) ==> exists|h:", "!(e is Truncated) ==> true || exists|h:"),
        ("current charge overflow", recovery, "out == if depth != next_depth", "charge > u64::MAX || out == if depth != next_depth"),
        ("cumulative charge overflow", recovery, "out == if depth != next_depth", "prior_bytes as nat + charge > u64::MAX || out == if depth != next_depth"),
        ("predecessor contribution", recovery, "out == if depth != next_depth", "prior_bytes as nat + charge != bytes || out == if depth != next_depth"),
        ("prior depth", recovery, "out == if depth != next_depth", "depth != next_depth || out == if depth != next_depth"),
    ]:
        yield (
            f"delta recovery loses {label}", path,
            lambda s, a=clause, b=weaker: replace_once(s, a, b), Path("verification/hosted_delta_mutation.rs"),
        )
    totals = Path("crates/astrid-storage/src/kv/tree/delta_totals.rs")
    overlay = Path("crates/astrid-storage/src/kv/tree/overlay/update.rs")
    for label, path, clause, weaker in [
        ("accounting exactness", totals, "out == changed(old,key as nat", "true || out == changed(old,key as nat"),
        ("unchanged refusal", totals, "out == Err(ReplayError::Unchanged)", "true"),
        ("accounting rejection", totals, "Err(e) => out == Err(ReplayError::Accounting(e))", "Err(e) => true"),
        ("resolved key", totals, "p.key@ == key@ && p.value == value", "p.value == value"),
        ("resolved value", totals, "p.value == value && p.totals == t", "p.totals == t"),
        ("prepared totals", totals, "&& p.totals == t", ""),
        ("installed totals", overlay, "ensures *final(totals) == change.totals", "ensures true"),
        ("unrelated overlay keys", overlay, "Some(change.value)} else {lookup_spec(*old(root),q)}", "Some(change.value)} else {lookup_spec(*final(root),q)}"),
    ]:
        yield (
            f"replay application loses {label}", path,
            lambda s, a=clause, b=weaker: replace_once(s, a, b), Path("verification/hosted_delta_mutation.rs"),
        )
    spill = Path("crates/astrid-storage/src/kv/tree/spill_record.rs")
    for label, clause, weaker in [
        ("opaque writer bytes", "r.contents() == (ObjectKind::KvLeaf,version.number(),data@", "true || r.contents() == (ObjectKind::KvLeaf,version.number(),data@"),
        ("owning file", "fields.3[0].fields() == (CONTENT@,file,super::ReferenceKind::Owns)", "true"),
        ("reference refusal", "ensures out == file_target(record,length,maximum),", "ensures (record.contents().3[0].fields().2 is Owns) ==> out == file_target(record,length,maximum),"),
        ("file identity", "ensures out == file_target(record,length,maximum),", "ensures file_target(record,length,maximum).is_err() ==> out == file_target(record,length,maximum),"),
        ("inline bytes", "out matches Ok(v) && v@ == data@", "out.is_ok()"),
        ("loaded bytes", "valid_payload(&r,plain,length) && v@ == r.contents().2", "valid_payload(&r,plain,length)"),
        ("load error", "load.ensures((object,),Err(e)) ||", "true || load.ensures((object,),Err(e)) ||"),
        ("invalid spill identity", "id == object &&", "true &&"),
        ("chunk callback", "chunk.ensures((object,length,&r),Ok(v))", "true"),
    ]:
        yield (
            f"spill recovery loses {label}", spill,
            lambda s, a=clause, b=weaker: replace_once(s, a, b), Path("verification/hosted_spill_record.rs"),
        )
    for label, path, clause, weaker in [
        ("writer admission", totals, "out == if unchanged ||", "true || out == if unchanged ||"),
        ("applied totals", overlay, "out.is_ok() && totals == t &&", "out.is_ok() &&"),
        ("overlay occupancy", overlay, "if prior == next {out == Err(ApplyError", "if found.is_some() {true} else if prior == next {out == Err(ApplyError"),
        ("fallback error provenance", overlay, "&& load.ensures((&row.key,&row.value,found.is_none()),Err(e))", ""),
        ("atomic error", overlay, "after == initial && totals == old_totals && load.ensures", "load.ensures"),
    ]:
        yield (
            f"addressed replay loses {label}", path,
            lambda s, a=clause, b=weaker: replace_once(s, a, b), Path("verification/hosted_delta_mutation.rs"),
        )
    chain = Path("crates/astrid-storage/src/kv/tree/delta_chain.rs")
    for label, clause, weaker in [
        ("per-index owner read", "ids(steps).no_duplicates(), step_read(owner,steps,end,read,i),", "ids(steps).no_duplicates(),"),
        ("checkpoint endpoint", "&&\n            read.ensures((owner,id),Ok(Head::Checkpoint {tree:c.tree,totals:c.totals}))", ""),
        ("genesis totals", "c.tree.is_none() && zero(c.totals)", "c.tree.is_none()"),
        ("head origin", "if steps.len() == 0 {next == Some(head)}", "if steps.len() == 0 {true}"),
        ("source failure", "&& read.ensures((owner,id),Err(cause))", ""),
        ("cycle address", "k == id && ids(steps).contains(id)", "ids(steps).contains(id)"),
        ("complete linked path", "follows(owner,head,c.newest_first@,end,read) && match end", "true && match end"),
    ]:
        yield (
            f"delta chain loses {label}", chain,
            lambda s, a=clause, b=weaker: replace_once(s, a, b), Path("verification/hosted_delta_chain.rs"),
        )
    source = Path("crates/astrid-storage/src/kv/tree/record_source.rs")
    record = Path("crates/astrid-storage/src/storage_model/object_record.rs")
    for label, path, clause, weaker in [
        ("staged contents", source, "out matches Ok(t) && copy.ensures((&staged@[id],),t)", "out is Ok"),
        ("engine value", source, "Ok(t) => engine.ensures((owner,id),Ok(Some(t)))", "Ok(t) => true"),
        ("missing address", source, "k == id && engine.ensures", "engine.ensures"),
        ("engine error", source, "Err(Error::Source(e)) => engine.ensures((owner,id),Err(e))", "Err(Error::Source(e)) => true"),
        ("canonical payload", record, "a.2 == b.2 && a.4", "a.4"),
        ("logical size", record, "a.4 == b.4 && a.5", "a.5"),
        ("reference sequence", record, "a.3.len() == b.3.len()", "true"),
        ("reference fields", record, "(#[trigger] a.3[i]).fields() == (#[trigger] b.3[i]).fields()", "(#[trigger] a.3[i]).fields().1 == (#[trigger] b.3[i]).fields().1"),
    ]:
        yield (
            f"staged record source loses {label}", path,
            lambda s, a=clause, b=weaker: replace_once(s, a, b), Path("verification/hosted_record_source.rs"),
        )
    batch = Path("crates/astrid-storage/src/kv/tree/overlay/batch.rs")
    for label, clause, weaker in [
        ("initial context", "&& states[0]==initial", ""),
        ("all successful mutations", "Ok(s) => h.len()==rows.len()+1 && h.last()==s", "Ok(s) => h.last()==s"),
        ("failure position", "i<rows.len() && h.len()==i+1 && transition", "i<rows.len() && transition"),
        ("containing object", "k==id && match e", "match e"),
        ("successful checkpoint resolution", "&&& replay_values::resolved(before.0,tree,&row.key,", "&&& true || replay_values::resolved(before.0,tree,&row.key,"),
        ("installed overlay", "&&& update::changed(before.1,next.1,row,before.2,next.2,pair,Ok(()))", "&&& true"),
        ("refused lookup", "ApplyError::Load(e) => replay_values::resolved", "ApplyError::Load(e) => true || replay_values::resolved"),
        ("refused change", "&& update::changed(before.1,before.1,row,before.2,before.2,p,Err(e))", "&& true"),
    ]:
        yield (
            f"addressed batch replay loses {label}", batch,
            lambda s, a=clause, b=weaker: replace_once(s, a, b), Path("verification/hosted_overlay_batch.rs"),
        )
    graph = Path("crates/astrid-storage/src/ownership/graph_read.rs")
    for label, clause, weaker in [
        ("storage refusal", "Err(e) => out==Err(e),", "Err(e) => out.is_err(),"),
        ("missing input", "None=>missing.ensures((),g)", "None=>true"),
        ("decoded graph", "Some(bytes)=>decode.ensures((bytes,),Ok(g))", "Some(bytes)=>true"),
        ("validation", "selected(raw,missing,decode,g) && validate.ensures((&g,),Ok(()))", "selected(raw,missing,decode,g)"),
        ("decoder refusal", "raw matches Some(bytes) && decode.ensures((bytes,),Err(e))", "raw.is_some()"),
        ("validation refusal", "selected(raw,missing,decode,g) && validate.ensures((&g,),Err(e))", "selected(raw,missing,decode,g)"),
    ]:
        yield (
            f"startup graph admission loses {label}", graph,
            lambda s, a=clause, b=weaker: replace_once(s, a, b), Path("verification/hosted_retirement_recovery.rs"),
        )
    reservations = Path("crates/astrid-storage/src/ownership/reservation_validation.rs")
    for label, clause, weaker in [
        ("retired owner exclusion", "rows@.contains_key(k) ==> !owners@.contains_key(k) &&", "rows@.contains_key(k) ==> true &&"),
        ("existing fleet", "(rows@[k].fleet matches Some(f) ==> fleets@.contains_key(f)))", "true)"),
        ("unique retained name", "named(rows@,j,n,name) ==> i==j", "named(rows@,j,n,name) ==> true"),
        ("missing fleet refusal", "Err(Error::Fleet(f)) => !fleets@.contains_key(f) &&", "Err(Error::Fleet(f)) => true &&"),
        ("owned generation refusal", "rows@.contains_key(k) && owners@.contains_key(k),", "rows@.contains_key(k),"),
        ("duplicate identities", "Err(Error::Alias(n,i,j)) => i!=j &&", "Err(Error::Alias(n,i,j)) => true &&"),
    ]:
        yield (
            f"retirement reservation validation loses {label}", reservations,
            lambda s, a=clause, b=weaker: replace_once(s, a, b), Path("verification/hosted_retirement_recovery.rs"),
        )
    mutations = Path("crates/astrid-storage/src/kv/tree/mutation_replay.rs")
    for label, clause, weaker in [
        ("initial state", "states[0] == initial", "true"),
        ("encoded mutation", "f.ensures(((#[trigger] states[i]),tree,id,&rows[i]),Ok(states[i+1]))", "f.ensures(((#[trigger] states[i]),tree,id,&rows[i]),Ok(states[i+1])) || f.ensures((states[i],tree,id,&rows[0]),Ok(states[i+1]))"),
        ("last state", "states.len() == rows.len()+1 && states.last() == s", "states.len() == rows.len()+1"),
        ("all mutations", "states.len() == rows.len()+1 && states.last() == s", "states.last() == s"),
        ("failing mutation", "apply.ensures((states.last(),tree,id,&rows@[states.len()-1]),Err(e))", "true"),
    ]:
        yield (
            f"ordered mutation replay loses {label}", mutations,
            lambda s, a=clause, b=weaker: replace_once(s, a, b),
            mutations if label == "encoded mutation" else Path("verification/hosted_replay_values.rs"),
        )
    reader = Path("crates/astrid-storage/src/engine/durable/read_admission.rs")
    for label, clause, weaker in [
        ("stale retry", "Ok(None) => self.generation != expected,", "Ok(None) => true,"),
        ("matching generation", "Ok(Some(r)) => self.generation == expected && decode.", "Ok(Some(r)) => decode."),
        ("indexed read", "decode.ensures((&self.file,id,location),Ok(r))", "true"),
        ("indexed error", "decode.ensures((&self.file,id,location),Err(e))", "true"),
    ]:
        yield (
            f"generation-bound reader loses {label}", reader,
            lambda s, a=clause, b=weaker: replace_once(s, a, b), Path("verification/hosted_batch_slots.rs"),
        )
    source = Path("crates/astrid-storage/src/engine/durable/wal/overlay_object.rs")
    for label, clause, weaker in [
        ("address", "ensures s.id == id,s.generation == generation,", "ensures s.generation == generation,"),
        ("generation", "ensures s.id == id,s.generation == generation,", "ensures s.id == id,"),
        ("arena placement", "s.location == (if index@.contains_key(id) {Some(index@[id])} else {None}),", "s.location.is_some() == index@.contains_key(id),"),
        ("WAL contents", " && r.same_contents(&*objects@[id].record)", ""),
        ("WAL presence", "None => !objects@.contains_key(id),", "None => true,"),
    ]:
        yield (
            f"locked object snapshot loses {label}", source,
            lambda s, a=clause, b=weaker: replace_once(s, a, b), Path("verification/hosted_batch_slots.rs"),
        )
    cache = Path("crates/astrid-storage/src/kv/tree/checkpoint_cache.rs")
    for label, clause, weaker in [
        ("hit contents", "image(final(self).contents()[id]) == image(h)", "true"),
        ("hit availability", "final(self).contents() == old(self).contents() && out.is_ok()", "final(self).contents() == old(self).contents()"),
        ("decoded source", "record::parsed(&r,h.node,validate) && r.contents().1 == version.number()", "r.contents().1 == version.number()"),
        ("source format", "record::parsed(&r,h.node,validate) && r.contents().1 == version.number()", "record::parsed(&r,h.node,validate)"),
        ("decode refusal", "&& record::refusal(&r,validate,e),", "&& true,"),
        ("source refusal", "&& load.ensures((old(self).owner(),id),Err(e))", "&& true"),
        ("initial contents", "c.contents() == Map::<ObjectId,Loaded>::empty(),", "true,"),
        ("owner binding", "c.owner() == principal,", "true,"),
        ("canonical hit", "out matches Ok(h) ==> h.object == id && record::ordered(h.node) &&", "out matches Ok(h) ==> h.object == id &&"),
    ]:
        yield (
            f"decoded cache loses {label}", cache,
            lambda s, a=clause, b=weaker: replace_once(s, a, b), Path("verification/hosted_checkpoint_leaf_record.rs"),
        )
    descent = Path("crates/astrid-storage/src/kv/tree/checkpoint_descent.rs")
    for label, clause, weaker in [
        ("scheduled root", "== (initial,Page::Root(root))", "== (if path.len()==0 {at} else {path[0].0})"),
        ("child identity", "to == Page::Child(rows@[i])", "to is Child"),
        ("level decrement", "child.level as nat+1 == level &&", "true &&"),
        ("leaf result", "&& slot(rows@,key,v)", "&& true"),
        ("load refusal", "Err(Error::Source(e)) => read.ensures((at.0,id(at.1)),Err(e))", "Err(Error::Source(e)) => true"),
        ("refused branch address", "Err(Error::Branch(k)) => k == id(at.1) && exists", "Err(Error::Branch(k)) => exists"),
    ]:
        yield (
            f"point descent loses {label}", descent,
            lambda s, a=clause, b=weaker: replace_once(s, a, b), Path("verification/hosted_checkpoint_descent.rs"),
        )
    yield (
        "point descent loses loaded root identity", Path("crates/astrid-storage/src/kv/tree/checkpoint_page.rs"),
        lambda s: replace_once(s, "Page::Root(id) => id == handle.object", "Page::Root(_) => true"),
        Path("verification/hosted_checkpoint_page.rs"),
    )
    for label, clause, weaker in [
        ("authenticated handle", "checkpoint_page::agrees(at.1,handle) && handle.node.contents() == body", "handle.node.contents() == body"),
        ("mismatch address", "Err(Error::Mismatch(k)) => k == id(at.1) && exists", "Err(Error::Mismatch(k)) => exists"),
        ("mismatch evidence", "&& !checkpoint_page::agrees(at.1,h)", ""),
    ]:
        yield (
            f"point descent loses {label}", descent,
            lambda s, a=clause, b=weaker: replace_once(s, a, b), Path("verification/hosted_checkpoint_descent.rs"),
        )
    point = Path("crates/astrid-storage/src/kv/tree/checkpoint_point.rs")
    for label, clause, weaker in [
        ("raw selected index", "index == self::index(children@,key@),", "true,"),
        ("hit key", "(#[trigger] input@[i]).key@ == key@ && input@[i].value == v", "(#[trigger] input@[i]).value == v"),
        ("hit slot", "(#[trigger] input@[i]).key@ == key@ && input@[i].value == v", "(#[trigger] input@[i]).key@ == key@"),
        ("canonical membership", "(#[trigger] input@[i]).key@ == key@ ==> out == Some(input@[i].value)", "(#[trigger] input@[i]).key@ == key@ ==> true"),
        ("lower fence", "index > 0 ==>\n                !encoding::below(key@,(#[trigger] children@[i]).lower_bound@)", "index > 0 ==> children@[i].level == (#[trigger] children@[i]).level"),
        ("upper fence", "encoding::below(key@,(#[trigger] children@[i]).lower_bound@)\n        },", "(#[trigger] children@[i]).level == children@[i].level\n        },"),
    ]:
        yield (
            f"checkpoint point lookup loses {label}", point,
            lambda s, a=clause, b=weaker: replace_once(s, a, b),
            Path("verification/hosted_checkpoint_point.rs"),
        )
    values = Path("crates/astrid-storage/src/kv/tree/replay_values.rs")
    for label, clause, weaker in [
        ("prior bytes", "pair.0 == prior && replacement", "replacement"),
        ("deletion", "None => out == Ok(None)", "None => true"),
        ("value resolution", "Ok(Some(bytes)) => value.ensures((context,v),Ok(bytes))", "Ok(Some(bytes)) => true"),
        ("value failure", "Err(e) => value.ensures((context,v),Err(e))", "Err(e) => true"),
        ("lookup failure", "out matches Err(e) && lookup.ensures((context,tree,key),Err(e))", "out is Err"),
        ("overlay hit", "else {after_prior(context,None,slot,value,out)}", "else {true}"),
    ]:
        yield (
            f"replay value resolution loses {label}", values,
            lambda s, a=clause, b=weaker: replace_once(s, a, b), Path("verification/hosted_replay_values.rs"),
        )
    fold = Path("crates/astrid-storage/src/kv/tree/delta_replay.rs")
    for label, clause, weaker in [
        ("success history", "out matches Ok(c) ==> replayed(initial,base,tree,input@,0,apply,c)", "out matches Ok(c) ==> true"),
        ("error prefix", "out matches Err(e) ==> failed(initial,base,tree,input@,apply,e)", "out matches Err(e) ==> true"),
        ("final depth", "end.depth == row.depth && end.bytes", "end.bytes"),
        ("final bytes", "end.bytes == row.delta_bytes && end.totals", "end.totals"),
        ("totals agreement", "end.totals == row.totals", "true"),
        ("counter admission", "&&& counter(prior,row).is_none()", "&&& true"),
        ("mutation result", "&&& apply.ensures((prior.state,tree,row.object,&row.mutations,prior.totals),Ok((end.state,end.totals)))", "&&& true"),
        ("counter refusal address", "id == row.object && counter(prior,row) == Some(c)", "counter(prior,row) == Some(c)"),
        ("apply refusal", "apply.ensures(args,Err(e))", "true"),
        ("totals refusal address", "Error::Totals(id) => id == row.object &&", "Error::Totals(id) =>"),
    ]:
        yield (
            f"chronological replay loses {label}", fold,
            lambda s, a=clause, b=weaker: replace_once(s, a, b), Path("verification/hosted_delta_replay.rs"),
        )
    cold = Path("crates/astrid-storage/src/kv/tree/projection_recovery.rs")
    for label, old, new in [
        ("component head", "out.0.head == Some(head)", "out.0.head.is_some()"),
        ("checkpoint tree", "out.0.tree == chain.tree", "true"),
        ("replayed overlay", "out.0.overlay == cursor.state.1", "true"),
        ("empty replay base", "empty.is_empty_snapshot() &&\n                    #[trigger] delta_replay::replayed((s,empty),m.totals,m.root,chain.", "true &&\n                    #[trigger] delta_replay::replayed((s,empty),m.totals,m.root,chain."),
        ("replay depth", "out.0.depth == cursor.depth", "true"),
        ("boundary", "out.0.boundary == Some(m.boundary)", "out.0.boundary.is_some()"),
        ("validation result", "out.1 == m.validation", "true"),
        ("measured totals rejection", "=> m.root == chain.tree && m.totals != chain.totals", "=> m.root == chain.tree"),
    ]:
        yield (
            f"cold projection loses {label}", cold,
            lambda s, a=old, b=new: replace_once(s, a, b), Path("verification/hosted_cold_projection.rs"),
        )

    replay = Path("verification/hosted_token_recovery.rs")
    for label, path, old, new, consumer in [
        ("batch last write", Path("crates/astrid-storage/src/kv/tree/overlay/batch.rs"),
         "after_rows(rows@,rows.len() as nat,key,presence(initial.1,key)),", "presence(s.1,key),",
         Path("crates/astrid-storage/src/kv/tree/overlay/snapshot.rs")),
        ("recovered key", cold, "pair.0.overlay.presence(key) == after_chain(c.newest_first@,c.newest_first.len() as nat,key)",
         "pair.0.overlay.presence(key) == pair.0.overlay.presence(key)", cold),
        ("projection result", cold, "out matches Ok(pair) ==> recovered(owner,head,load,measure,pair)",
         "out matches Ok(pair) ==> pair.0.head == Some(head)", replay),
        ("owner-scoped predecessor link", cold, "previous==Some(path[i+1]) &&", "true &&", cold),
        ("untouched newer key", cold, "super::overlay_batch::after_rows(mutations@,mutations.len() as nat,key,None).is_none())", "true)", cold),
        ("addressed marker write", cold, "&& head_writes(owner,path.last(),load,key,present)", "&& true", cold),
        ("retained marker", cold, "ensures pair.0.overlay.presence(key)==Some(present)",
         "ensures pair.0.overlay.presence(key).is_some()", replay),
        ("reopen decision", replay, "(kind is Revoked ==> a is Revoked) && (single_use ==> !(a is Allowed)),\n        Err",
         "(single_use ==> !(a is Allowed)),\n        Err", replay),
    ]:
        yield (
            f"cold marker recovery loses {label}", path,
            lambda s, a=old, b=new: replace_once(s, a, b), consumer,
        )

    for label, path, clause, weaker in [
        ("cold refusal", replay,
         "ensures out matches Ok(a) ==> (kind is Revoked ==> a is Revoked) && (single_use ==> !(a is Allowed)),",
         "ensures out matches Ok(a) ==> (single_use ==> !(a is Allowed)),"),
        ("component address", Path("verification/hosted_workspace_references.rs"),
         "ensures out matches Ok((g,Some(id))) && id == head && g.commit == commit && g.state_id == state_id && g.state == state,",
         "ensures out matches Ok((g,Some(id))) && g.commit == commit && g.state_id == state_id && g.state == state,"),
        ("missing decision", replay, "Ok(a)=>Ok(Some(a)),Err(e)=>Err(CapturedError::Reopen(e)),",
         "Ok(_)=>Ok(None),Err(e)=>Err(CapturedError::Reopen(e)),"),
    ]:
        yield (
            f"cold captured admission loses {label}", path,
            lambda s, a=clause, b=weaker: replace_once(s, a, b), replay,
        )

    writer = Path("crates/astrid-storage/src/kv/tree/delta_writer.rs")
    typed = Path("verification/hosted_delta_mutation.rs")
    for label, path, clause, weaker, consumer in [
        ("row bytes", writer, "f.2==seq![DELTA]+header.wire()+body_prefix(rows@,rows.len() as nat)",
         "f.2.len()==37+body_prefix(rows@,rows.len() as nat).len()", typed),
        ("owning reference targets", writer, "f.3.map_values(ref_fields())==edge_prefix(previous,rows@,rows.len() as nat)",
         "f.3.len()==edge_prefix(previous,rows@,rows.len() as nat).len()", typed),
        ("logical bytes", writer, "f.4==totals.logical_bytes &&", "true &&", typed),
        ("canonical metadata class", writer, "f.5==ObjectClass::Metadata", "true", typed),
        ("predecessor of emitted marker", typed, "&& p==previous && depth==prior_depth+1", "&& depth==prior_depth+1", replay),
        ("physical presence byte", Path("crates/astrid-capabilities/src/store/authority.rs"),
         "const PRESENCE_MARKER: [u8;1] = [1]", "const PRESENCE_MARKER: [u8;1] = [0]", typed),
    ]:
        yield (
            f"cold delta writer loses {label}", path,
            lambda s, a=clause, b=weaker: replace_once(s, a, b), consumer,
        )

    checkpoint = Path("crates/astrid-storage/src/kv/tree/checkpoint_replay.rs")
    for label, clause, weaker in [
        ("root refusal", "(out is Err && out->Err_0 is Root) == (chain.tree != root)", "chain.tree != root ==> (out is Err && out->Err_0 is Root)"),
        ("accounting refusal", "(out is Err && out->Err_0 is Totals) == (chain.tree == root && measured != chain.totals)", "chain.tree == root && measured != chain.totals ==> (out is Err && out->Err_0 is Totals)"),
        ("initial state", "out matches Ok(c) ==> exists|s:S| #[trigger] start.ensures((),s) &&", "out matches Ok(c) ==> exists|s:S|"),
        ("application failure history", "delta_replay::failed(s,measured,root,chain.newest_first@,apply,e)", "true"),
    ]:
        yield (
            f"checkpoint replay loses {label}", checkpoint,
            lambda s, a=clause, b=weaker: replace_once(s, a, b), Path("verification/hosted_projection_record.rs"),
        )
    envelope = Path("crates/astrid-storage/src/kv/tree/projection_record.rs")
    for label, clause, weaker, target in [
        ("checkpoint physical bytes", "f.2 == checkpoint_bytes(totals) && f.4", "f.4", "hosted_projection_record"),
        ("checkpoint root", "f.3[0].fields() == (label@,id,super::ReferenceKind::Owns)", "true", "hosted_projection_record"),
        ("type refusal", "{out == Err(Error::Type)}", "{true}", "hosted_projection_record"),
        ("unknown tag", "else {out == Err(Error::Tag)}", "else {true}", "hosted_projection_record"),
        ("checkpoint trailing", "bytes.len() > 17 {out == Err(Error::Trailing)}", "bytes.len() > 17 {true}", "hosted_projection_record"),
        ("load source", "=> load.ensures((owner,id),Err(e))", "=> true", "hosted_projection_record"),
        ("decoded load", "valid(&*r,version,label,check,Ok(h))", "true", "hosted_projection_record"),
        ("delta contents", "#[trigger] delta::admitted(record,check,r,b,refs,p)", "true || #[trigger] delta::admitted(record,check,r,b,refs,p)", "hosted_delta_mutation"),
    ]:
        yield (
            f"projection envelope loses {label}", envelope,
            lambda s, a=clause, b=weaker: replace_once(s, a, b), Path(f"verification/{target}.rs"),
        )
