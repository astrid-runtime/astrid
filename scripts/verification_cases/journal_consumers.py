"""Mutation cases for journal recovery contracts."""

from pathlib import Path

from .common import replace_once


def journal_snapshot_consumers():
    path = Path("crates/astrid-storage/src/engine/durable/journal_snapshot.rs")
    for label, clause, weaker in [
        ("unknown header tag", "Err(HeaderError::UnknownRecord) => bytes.len() >= 9 && first == SENTINEL && bytes@[8] != RECORD", "Err(HeaderError::UnknownRecord) => true"),
        ("transition length", "transition && length == first &&", "transition &&"),
        ("transition cursor", "length == first && *final(cursor) == 8", "length == first"),
        ("snapshot cursor", "snapshot && n == count && *final(cursor) == 17", "snapshot && n == count"),
        ("header count", "snapshot && n == count &&", "snapshot &&"),
        ("scan count", "result matches Ok(v) ==> v.len() == count && exists", "result matches Ok(v) ==> exists"),
        ("contiguous spans", "ends[i+1] as int == ends[i] as int + row_bytes(rows[i],scheme).len()", "true"),
        ("scan layout", "result matches Ok(v) && matches_rows(v@,expected)", "result matches Ok(v) ==> matches_rows(v@,expected)"),
        ("scanned identities", "&& matches_rows(v@,expected) &&", "&&"),
        ("scan end", "&& *final(cursor) == ends[count as int]),", "),"),
        ("required order", "valid == ordered(rows@)", "valid ==> ordered(rows@)"),
        ("invalid order", "valid == ordered(rows@)", "valid <== ordered(rows@)"),
        ("row acceptance", "(out matches Ok(r) && r.0@ == name && journal_history::represents(w,r.1))", "(out matches Ok(r) ==> r.0@ == name && journal_history::represents(w,r.1))"),
        ("parsed owner", "Ok(r) && r.0@ == name &&", "Ok(r) &&"),
        ("parsed root", "r.0@ == name && journal_history::represents(w,r.1)", "r.0@ == name"),
        ("next cursor", "+ row_bytes(row,scheme).len(),", "+ (*final(cursor) as int - *old(cursor) as int),"),
        ("serializer image", "bytes@ == prefix(rows@,rows.len() as nat,scheme)", "true"),
        ("serialized header", "to_le_bytes(SENTINEL) + seq![RECORD]", "to_le_bytes(SENTINEL) + seq![0u8]"),
        ("serialized length", "spec_u64_to_le_bytes(row.0.len() as u64)", "spec_u64_to_le_bytes(0)"),
        ("serialized generation", "spec_u64_to_le_bytes(row.1.generation.value())", "spec_u64_to_le_bytes(0)"),
        ("error atomicity", "out.is_err() ==> final(history)@ == old(history)@", "true"),
        ("initial position", "== (offset != 0 || !old(history)@.is_empty())", "==> (offset != 0 || !old(history)@.is_empty())"),
        ("accepted payload", "Ok(wire)) && wire@ == payload@) &&", "Ok(wire))) &&"),
        ("decoded identities", "&& decoded(rows@,ids,decode) && #[trigger] image", "&& #[trigger] image"),
        ("owner domain", "history.dom() == ids.to_set()", "true"),
        ("stored root", "Some((rows[i].1,0u64))", "history.get(ids[i])"),
        ("duplicate evidence", "Err(SnapshotError::Duplicate) => exists", "Err(SnapshotError::Duplicate) => true || exists"),
    ]:
        yield (
            f"journal snapshot loses {label}", path,
            lambda text, clause=clause, weaker=weaker: replace_once(text, clause, weaker),
            Path("verification/hosted_journal_history.rs"),
        )


def journal_history_consumers():
    path = Path("crates/astrid-storage/src/engine/durable/journal_history.rs")
    for label, clause, weaker in [
        ("accepted principal", "decode.ensures((bytes,),Some(p)) && exists", "exists"),
        ("principal encoding", "encode.ensures((&p,),v) && v@ == bytes@", "encode.ensures((&p,),v)"),
        ("principal refusal", "encode.ensures((&p,),v) && v@ != bytes@", "encode.ensures((&p,),v)"),
        ("acceptance", "out.is_ok() == (actual == expected", "out.is_ok() <== (actual == expected"),
        ("replacement and offset", "old(history)@.insert(owner,(replacement,offset))", "final(history)@"),
        ("rejected history", "else {old(history)@}", "else {final(history)@}"),
        ("observed conflict", "seen == actual && seen != expected", "seen != expected"),
        ("generation exhaustion", "actual == expected && next > u64::MAX", "true"),
        ("wrong generation", "actual == expected && next <= u64::MAX && replacement.generation.value() != next", "true"),
    ]:
        yield (
            f"journal history loses {label}", path,
            lambda text, clause=clause, weaker=weaker: replace_once(text, clause, weaker),
            Path("verification/hosted_journal_history.rs"),
        )
