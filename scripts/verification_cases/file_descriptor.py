"""Downstream obligations for the file charge and immutable content edge."""
from pathlib import Path

from .common import edit_function, replace_once


def defects():
    yield (
        "positional authentication may return an unchecked checksum",
        Path("crates/astrid-storage/src/engine/durable/format/positional_read.rs"),
        lambda s: edit_function(
            s, "authenticated_frame<M:Media,H>",
            "ensures out matches Ok((p,sum)) ==> authenticated(media,offset,magic,version,limit,hash,p,sum),",
            "ensures out matches Ok((p,sum)) ==> p.len() <= limit,",
        ),
        Path("crates/astrid-storage/src/engine/durable/format/indexed_frame.rs"),
    )
    yield (
        "single indexed read may substitute its decoded record",
        Path("crates/astrid-storage/src/engine/durable/format/indexed_frame.rs"),
        lambda s: replace_once(
            s,
            "        record::record_at(bytes@,40,format.scheme,r) &&\n"
            "        (exists|digest:[u8;32]|",
            "        (exists|digest:[u8;32]|",
        ),
        Path("verification/hosted_arena_append.rs"),
    )

    yield (
        "single indexed read may lose the authenticated media interval",
        Path("crates/astrid-storage/src/engine/durable/format/indexed_frame.rs"),
        lambda s: replace_once(
            s,
            "super::positional_read::authenticated(media,loc.offset,format.magic,format.version,\n"
            "            format.limit,hash,bytes,loc.checksum) &&",
            "true &&",
        ),
        Path("verification/hosted_arena_append.rs"),
    )

    yield (
        "indexed read may accept a stale arena generation",
        Path("crates/astrid-storage/src/engine/durable/format/indexed_frame.rs"),
        lambda s: replace_once(
            s, "ensures reader.generation != generation ==> out == Ok(None),", "ensures true,"
        ),
        Path("verification/hosted_arena_append.rs"),
    )

    yield (
        "indexed cache retention may ignore current membership",
        Path("crates/astrid-storage/src/engine/durable/read_admission.rs"),
        lambda s: replace_once(
            s,
            "ensures out.is_some() == (generations.0 == generations.1 &&\n"
            "        (index@.contains_key(id) || pending@.contains_key(id))),",
            "ensures out.is_some() ==> generations.0 == generations.1,",
        ),
        Path("verification/hosted_batch_slots.rs"),
    )

    yield (
        "cache hit may bypass lifecycle recovery",
        Path("crates/astrid-storage/src/engine/durable/read_admission.rs"),
        lambda s: replace_once(
            s,
            "(observed == LIFECYCLE_USABLE || recover.ensures((),Ok(()))) && probe.ensures((),value)",
            "probe.ensures((),value)",
        ),
        Path("verification/hosted_batch_slots.rs"),
    )

    yield (
        "cache lookup may lose the requesting owner or object",
        Path("crates/astrid-storage/src/engine/durable/read_admission.rs"),
        lambda s: replace_once(s, "            probe.ensures((owner,object),result),", "            true,"),
        Path("verification/hosted_batch_slots.rs"),
    )

    source = Path("crates/astrid-storage/src/content_dag/file_wire.rs")
    trace = Path("verification/hosted_file_descriptor.rs")
    for name, old, new in [
        ("writer may change the descriptor", "ensures bytes@ == self.wire()", "ensures bytes.len() == LENGTH"),
        ("reader may refuse a canonical header", "out.is_some() == (bytes.len()", "out.is_some() ==> (bytes.len()"),
        ("catalog may select a different file", "#[trigger] load.ensures((file,),Ok(r)) && file_record(r,version)", "#[trigger] file_record(r,version)"),
        ("catalog may accept another record kind", "&& file_record(r,version)", "&& true"),
        ("catalog may charge another length", "&& h.logical == declared", "&& true"),
        ("catalog may mask a loader error", "==> load.ensures((file,),Err(e))", "==> true"),
        ("catalog may report a spurious mismatch", "h.wire() == r.contents().2 && h.logical != declared,", "h.wire() == r.contents().2,"),
        ("nonempty file may point elsewhere", "r.3[0].fields() == (CONTENT@,id,super::ReferenceKind::Owns)", "r.3[0].fields().0 == CONTENT@"),
        ("empty file may carry references", "count == 0 && root.is_none() && r.3.len() == 0", "count == 0 && root.is_none()"),
    ]:
        yield (
            f"file descriptor {name}", source,
            lambda s, a=old, b=new: replace_once(s, a, b), trace,
        )

    source = Path("crates/astrid-storage/src/content_dag/chunk_range.rs")
    local = Path("verification/hosted_file_descriptor.rs")
    tree = Path("verification/hosted_chunk_tree_range.rs")
    for name, old, new, trace in [
        ("can accept another chunk shape", "out.is_some() == valid(", "out.is_some() <== valid(", tree),
        ("can return another payload", "c.payload() == record.contents().2", "c.payload().len() == record.contents().2.len()", local),
        ("buffer can substitute bytes", "b == a+s,", "b.len() == a.len()+s.len(),", local),
        ("count can lose bytes", "b == a+s.len()", "b >= a", local),
        ("failure can change the sink", "Err(_) => final(output).snapshot() == old(output).snapshot()", "Err(_) => true", local),
        ("can refuse a valid interval", "out.is_ok() == (base + data.len()", "out.is_ok() ==> (base + data.len()", local),
    ]:
        yield (
            f"chunk range {name}", source,
            lambda s, a=old, b=new: replace_once(s, a, b), trace,
        )

    source = Path("crates/astrid-storage/src/content_dag/child_range.rs")
    for name, old, new in [
        ("ordered read may substitute a row",
         "forall|i:int| 0 <= i < ids.len() ==> #[trigger] read.ensures((ids@[i],),Ok(rows@[i]))",
         "true"),
        ("can omit an overlapping child", "plan@ == visits(children@,base,start,end)", "plan.len() <= children.len()"),
        ("can refuse a representable tree", "out.is_some() == (base + length(children@)", "out.is_some() ==> (base + length(children@)"),
    ]:
        yield (
            f"chunk range {name}", source,
            lambda s, a=old, b=new: replace_once(s, a, b),
            Path("verification/hosted_chunk_range_append.rs")
            if name == "can refuse a representable tree" else tree,
        )

    trace = Path("verification/hosted_batch_slots.rs")
    source = Path("crates/astrid-storage/src/engine/durable/batch_slots.rs")
    for name, old, new in [
        ("cache scan may forget the requested owner and ID", "#[trigger] lookup.ensures((owner,ids@[i]),out.records@[i])", "#[trigger] out.records@[i] == out.records@[i]"),
        ("a cache miss may be absent from the index", "out.records@[i].is_none() == waiting(out.missing@,ids@[i],i)", "waiting(out.missing@,ids@[i],i) ==> out.records@[i].is_none()"),
        ("publication may overwrite a cache hit", "if waiting(old(batch).missing@,id,j) { Some(cached) } else { old(batch).records@[j] }", "if waiting(old(batch).missing@,id,j) { Some(cached) } else { final(batch).records@[j] }"),
    ]:
        yield (
            f"storage batch {name}", source,
            lambda s, a=old, b=new: replace_once(s, a, b), trace,
        )
    source = Path("crates/astrid-storage/src/content_dag/child_range.rs")
    for name, old, new in [
        ("can pair a child with another record", "rows@[i] == Some(pairs@[i].1)),", "rows@[i].is_some()),"),
        ("can hide a missing predecessor", "forall|j:int| 0 <= j < i ==> (#[trigger] rows@[j]).is_some(),", "true,"),
        ("can report an arbitrary source failure", "read.ensures((ids,),Err(e)),", "true,"),
        ("can reject a complete batch for length", "rows.len() != plan.len(),", "true,"),
    ]:
        yield (
            f"storage batch {name}", source,
            lambda s, a=old, b=new: replace_once(s, a, b), trace,
        )
