"""Consumer mutations for token and marker authority."""

from pathlib import Path

from .common import AUTHORITY, MODEL, replace_once


def live_token_consumers():
    for label, argument in [
        ("namespace", '"caps:used",key,value'),
        ("token", "namespace,[0u8;36],value"),
        ("presence", "namespace,key,[0u8]"),
    ]:
        yield (
            f"revocation submission changes {label}", AUTHORITY,
            lambda s, arg=argument: replace_once(s, "let result=write(namespace,key,value);", f"let result=write({arg});"), AUTHORITY,
        )
    for label, clause in [
        ("marker namespace", 'address.0@ == "caps:revoked"@'),
        ("marker identity", "*address.1 == *id"),
        ("prior consumption", "final(authority)@[*id].used() == (old(authority)@.contains_key(*id) && old(authority)@[*id].used())"),
        ("live refusal", "final(authority)@[*id].revoked()"),
        ("peer isolation", "final(authority)@ == old(authority)@.insert(*id, final(authority)@[*id])"),
    ]:
        yield (
            f"token revocation fence loses {label}", AUTHORITY,
            lambda s, clause=clause: replace_once(s, clause, "true"), MODEL,
        )
    for label, clause in [
        ("CAS address", "*out.1 == self.target()"),
        ("admission", "admitted == (won && !revoked && !used)"),
        ("live consumption", "final(authority)@[id].used()"),
        ("prior revocation", "final(authority)@[id].revoked() == revoked"),
        ("peer isolation", "final(authority)@ == old(authority)@.insert(id,final(authority)@[id])"),
    ]:
        yield (
            f"single-use completion loses {label}", AUTHORITY,
            lambda s, clause=clause: replace_once(s, clause, "true"), MODEL,
        )


def marker_batch_consumers():
    membership = Path("verification/hosted_checkpoint_membership.rs")
    for label, clause, weaker in [
        ("reader stability", "requires stable(read),\n    ensures image", "requires true,\n    ensures image"),
        ("leaf row", "contains(rows@,rows@.len(),key,start,end)\n    } else", "true\n    } else"),
        ("selected child", "scheduled(c@,0,start,end).contains(pages.drop_last().last())\n        &&&", "true\n        &&&"),
        ("complete path", "&&& path(read,pages.drop_last(),key,start,end)",
         "&&& (pages.len() == 2 || path(read,pages.drop_last(),key,start,end))"),
    ]:
        yield (
            f"checkpoint membership loses {label}", membership,
            lambda s, a=clause, b=weaker: replace_once(s, a, b), membership,
        )
    projection = Path("crates/astrid-storage/src/kv/tree/memo_projection.rs")
    yield (
        "root header can lose the pinned projection",
        projection,
        lambda text: replace_once(text,
            "Some(id) => resolve.ensures((owner,id,captured),Ok((p,c))),",
            "Some(id) => exists|other:Option<Projection<B>>| #[trigger] resolve.ensures((owner,id,other),Ok((p,c))),"),
        Path("verification/hosted_checkpoint_record.rs"),
    )
    for label, clause, weaker in [
        ("captured snapshot", "out == Ok((captured.unwrap(),None))", "out.is_ok()"),
        ("current snapshot", "p.head == Some(id) && lookup.ensures((owner,id),Some(p))", "p.head == Some(id)"),
        ("cold projection", "None) && decode.ensures((owner,id),Ok((p,c))),", "None),"),
        ("cold rejection", "decode.ensures((owner,id),Err(e))\n                ||", "true\n                ||"),
    ]:
        yield (
            f"KV projection selection loses {label}", projection,
            lambda s, a=clause, b=weaker: replace_once(s, a, b), Path("verification/hosted_checkpoint_record.rs"),
        )
    record = Path("crates/astrid-storage/src/kv/tree/checkpoint_record.rs")
    record_reader = Path("verification/hosted_checkpoint_record.rs")
    for label, clause, weaker in [
        ("staged page", "scheduled_result(page,&staged@[id],version,validate,out)", "true"),
        ("engine owner and ID", "#[trigger] engine.ensures((owner,id),Ok(Some(r)))",
         "(#[trigger] engine.ensures((owner,id),Ok(Some(r))) || true)"),
        ("missing ID", "engine.ensures((owner,id),Ok(None)) && missing.ensures((id,),e)",
         "engine.ensures((owner,id),Ok(None))"),
    ]:
        yield (
            f"owner page selection loses {label}", record,
            lambda s, a=clause, b=weaker: replace_once(s, a, b), record_reader,
        )
    for label, clause, weaker in [
        ("scheduled summary", "checkpoint_page::agrees(*page,Handle {object:checkpoint_page::object(*page),node:n}) &&", "true &&"),
        ("decode rejection", "=> refusal(record,validate,e) && match e", "=> true && match e"),
        ("summary mismatch", "!checkpoint_page::agrees(*page,Handle {object:checkpoint_page::object(*page),node:n})", "true"),
        ("kind error precedence", "EnvelopeError::Kind) => record.contents().1 == version.number() &&",
         "EnvelopeError::Kind) => true &&"),
        ("record version", "&&& record.contents().1 == version.number() &&", "&&& true &&"),
        ("record binding", "body == n.contents()", "true"),
        ("source failure", "=> load.ensures((checkpoint_page::object(*page),),Err(e))", "=> true"),
    ]:
        yield (
            f"scheduled record reader loses {label}", record,
            lambda s, a=clause, b=weaker: replace_once(s, a, b), record_reader,
        )
    walk = Path("verification/hosted_checkpoint_walk.rs")
    replay = Path("verification/hosted_token_recovery.rs")
    for label, path, clause, weaker, consumer in [
        ("namespace boundary", Path("crates/astrid-storage/src/kv/encoding.rs"),
         "prefix.len() == 0 ==> end@ == namespace@ + seq![1u8]", "prefix.len() == 0 ==> end.len() == namespace.len()+1", walk),
        ("range confinement", walk, "==> #[trigger] encoding::matches_prefix(k,ns@ + seq![0u8])",
         "==> (#[trigger] encoding::matches_prefix(k,ns@ + seq![0u8]) || true)", replay),
        ("root membership", walk, "(table.deep_view().get(k) == Some(true)) == (root matches Some(id) && h(Page::Root(id)))",
         "(table.deep_view().get(k) == Some(true)) ==> (root matches Some(id) && h(Page::Root(id)))", replay),
        ("reopened consumption", replay, "single_use && marker_in_snapshot(Marker::Consumed,target,used_id,used_read,crate::traversal::deref_option(used_overlay)) ==> !(decision is Allowed)",
         "true", replay),
        ("reopened revocation", replay, "marker_in_snapshot(Marker::Revoked,target,rev_id,rev_read,crate::traversal::deref_option(rev_overlay)) ==> decision is Revoked",
         "true", replay),
    ]:
        yield (
            f"checkpoint marker scan loses {label}", path,
            lambda s, a=clause, b=weaker: replace_once(s, a, b), consumer,
        )
    mixed = Path("verification/hosted_token_recovery.rs")
    for label, clause, weaker in [
        ("earlier namespace", "out matches Ok(step) ==> forall|m:Marker| marker_batch::has(pending.groups(),target,m) ||", "out matches Ok(step) ==> forall|m:Marker| false ||"),
        ("canonical row", "(pending.kind()==m && listed(rows@,target)) ==>", "false ==>"),
        ("rejected row address", "exists|i:int,k:&[u8]| 0 <= i < rows.len() && #[trigger] rows@[i]@ == k@ &&",
         "exists|i:int,k:&[u8]| 0 <= i < rows.len() && #[trigger] rows@[i]@.len() >= 0 &&"),
    ]:
        yield (
            f"mixed marker recovery loses {label}", mixed,
            lambda s, a=clause, b=weaker: replace_once(s, a, b), mixed,
        )
    for label, path, clause, weaker in [
        ("overlay precedence", "verification/hosted_overlay_range.rs", "{ Some(found.unwrap().is_some()) }",
         "{ final(keys).deep_view().get(key) }"),
        ("checkpoint fallback", "verification/hosted_overlay_range.rs", "else { old(keys).deep_view().get(key) }",
         "else { final(keys).deep_view().get(key) }"),
        ("canonical encoding", "crates/astrid-core/src/uuid_text.rs", "ensures a == b,", "ensures true,"),
        ("physical source", "verification/hosted_key_projection.rs",
         "keys.deep_view().get(namespace@ + seq![0u8] + #[trigger] logical@[i]@) == Some(true)",
         "#[trigger] logical@[i]@.len() >= 0"),
    ]:
        yield (
            f"marker image recovery loses {label}", Path(path),
            lambda s, a=clause, b=weaker: replace_once(s, a, b),
            Path("verification/hosted_token_recovery.rs"),
        )
    for label, clause, weaker in [
        ("complete enumeration", "Ok(()) => ids.len() == keys.len()", "Ok(()) => ids.len() <= keys.len()"),
        ("decoded identity", "&& decoded(keys@,ids,decode) && match out", "&& match out"),
        ("failed row", "&& decode.ensures((&keys@[ids.len() as int],),Err(e))", ""),
        ("namespace membership", "#[trigger] has(after,id,tag) ==",
         "#[trigger] has(after,id,tag) ==>"),
    ]:
        yield (
            f"token marker batch loses {label}", Path("crates/astrid-capabilities/src/store/marker_batch.rs"),
            lambda s, clause=clause, weaker=weaker: replace_once(s, clause, weaker),
            Path("verification/hosted_token_recovery.rs"),
        )
