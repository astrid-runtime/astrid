"""Downstream proof checks for canonical recovery, frame repair and physical frame validation."""

from pathlib import Path

from . import storage_projection, storage_wal_acknowledgement
from .common import replace_once


def consumer_defects():
    yield (
        "volume rollback clears restore state without flushing the restored name",
        Path("crates/astrid-storage/src/volume/hosted/reclaim_region.rs"),
        lambda s: replace_once(s, "        restore()?;\n        sync()?;\n", "        restore()?;\n"),
    )
    yield (
        "volume publication clears pending without syncing its active name",
        Path("crates/astrid-storage/src/volume/hosted/reclaim_region.rs"),
        lambda s: replace_once(s, "    sync()?;\n    cleanup()?;", "    cleanup()?;"),
    )
    yield (
        "volume recovery returns a promotion handle without checking the active path",
        Path("crates/astrid-storage/src/volume/hosted/reclaim_region.rs"),
        lambda s: replace_once(s, "    check_active(&file)?;\n", ""),
    )
    yield (
        "volume recovery prefers staging over an existing predecessor",
        Path("crates/astrid-storage/src/volume/hosted/reclaim_region.rs"),
        lambda s: replace_once(s, "else if previous { RecoveryArtifact::Previous }",
                               "else if previous { RecoveryArtifact::Temporary }"),
    )
    yield (
        "volume truncate misses the extent crossing the new end",
        Path("crates/astrid-storage/src/volume/hosted/reclaim_region.rs"),
        lambda s: replace_once(s, "    start>=length || stop>length\n", "    start>=length && stop>length\n"),
    )
    yield (
        "volume truncate keeps a selected suffix entry",
        Path("crates/astrid-storage/src/volume/hosted/reclaim_region.rs"),
        lambda s: replace_once(s, "        rows.remove(&row.start);\n        if let Some(kept)", "        if let Some(kept)"),
    )
    yield (
        "volume overwrite fails to install the new extent",
        Path("crates/astrid-storage/src/volume/hosted/reclaim_region.rs"),
        lambda s: replace_once(s, "    rows.insert(write.start,Extent{logical_end:write.stop,physical_offset:write.physical});\n", ""),
    )
    yield (
        "volume overwrite keeps the replaced map entry",
        Path("crates/astrid-storage/src/volume/hosted/reclaim_region.rs"),
        lambda s: replace_once(s, "    rows.remove(&row.start);\n    if let Some(part)=left", "    if let Some(part)=left"),
    )
    yield (
        "volume truncate exposes previously clipped base bytes",
        Path("crates/astrid-storage/src/volume/hosted/reclaim_region.rs"),
        lambda s: replace_once(s, "    base.min(length)\n", "    base.max(length)\n"),
    )
    yield (
        "volume overwrite loses the retained suffix position",
        Path("crates/astrid-storage/src/volume/hosted/reclaim_region.rs"),
        lambda s: replace_once(s, "physical:row.physical.saturating_add(end.saturating_sub(row.start))",
                               "physical:row.physical"),
    )
    yield (
        "volume overlay selection drops an overlapping extent",
        Path("crates/astrid-storage/src/volume/hosted/reclaim_region.rs"),
        lambda s: replace_once(s, "if row.start<end && row.stop>offset {\n        rows.push(row);",
                               "if row.start<end && row.start>offset {\n        rows.push(row);"),
    )
    yield (
        "volume extent application uses the wrong disk bytes",
        Path("crates/astrid-storage/src/volume/hosted/reclaim_region.rs"),
        lambda s: replace_once(s, "match fill_extent(source,at,from,to,buffer)", "match fill_extent(source,0,from,to,buffer)"),
    )
    yield (
        "volume overlay fold repeats the first selected extent",
        Path("crates/astrid-storage/src/volume/hosted/reclaim_region.rs"),
        lambda s: replace_once(s, "let row=rows[index];", "let row=rows[0];"),
    )
    yield (
        "volume overlay selection drops a crossing predecessor",
        Path("crates/astrid-storage/src/volume/hosted/reclaim_region.rs"),
        lambda s: replace_once(s, "match predecessor {\n        Some((start,end)) if end>offset=>start,",
                               "match predecessor {\n        Some((_start,end)) if end>offset=>offset,"),
    )
    yield (
        "volume sparse read loses overlay precedence",
        Path("crates/astrid-storage/src/volume/hosted/reclaim_region.rs"),
        lambda s: replace_once(s, "source.base(buffer)?;\n    let ghost base=buffer@;\n    source.overlay(buffer)?;",
                               "source.overlay(buffer)?;\n    let ghost base=buffer@;\n    source.base(buffer)?;"),
    )
    yield (
        "volume extent fills the destination from the wrong physical offset",
        Path("crates/astrid-storage/src/volume/hosted/reclaim_region.rs"),
        lambda s: replace_once(s, "source.read(at,part)?;", "source.read(0,part)?;"),
    )
    yield (
        "volume extent copy loses the clipped source offset",
        Path("crates/astrid-storage/src/volume/hosted/reclaim_region.rs"),
        lambda s: replace_once(s, "physical.checked_add(first.saturating_sub(start))", "physical.checked_add(0)"),
    )
    yield (
        "volume streaming skips the read chunk",
        Path("crates/astrid-storage/src/volume/hosted/reclaim_region.rs"),
        lambda s: replace_once(s, "hash_and_write(sink,part)?;", "hash_and_write(sink,&[])?;"),
    )
    yield (
        "volume streaming writes bytes different from the checksum input",
        Path("crates/astrid-storage/src/volume/hosted/reclaim_region.rs"),
        lambda s: replace_once(s, "sink.write(bytes)", "sink.write(&[])"),
    )
    yield (
        "volume reclaim repeats the first logical interval",
        Path("crates/astrid-storage/src/volume/hosted/reclaim_region.rs"),
        lambda s: replace_once(s, "let result=read(start,length);", "let result=read(0,length);"),
    )
    yield (
        "volume reclaim loses the copied extent offset",
        Path("crates/astrid-storage/src/volume/hosted/reclaim_region.rs"),
        lambda s: replace_once(s, "Ok(Some((length,at)))", "Ok(Some((length,0)))"),
    )
    footer = Path("crates/astrid-storage/src/volume/hosted/footer.rs")
    for label, old, new in [
        ("position", " || boundary.end!=offset", ""),
        ("checkpoint extent", " || boundary.checkpoint>=boundary.end", ""),
        ("checksum", "footer[32..]!=digest || ", ""),
        ("write position", "sink.seek_to(boundary.end)?;", "sink.seek_to(0)?;"),
        ("written checksum", "sink.write_bytes(&digest)?;", "sink.write_bytes(&prefix)?;"),
        ("flush failure", "flush(backing)?;", "let _=flush(backing);"),
        ("read offset", "let bytes=read_at(offset)?;", "let bytes=read_at(0)?;"),
        ("tail sequence", "if observed!=previous.saturating_add(1) {", "if observed<previous.saturating_add(1) {"),
        ("tail extent", "if end>limit {", "if end<limit {"),
        ("tail application", "Err(error)=>Err(ReplayError::Apply(error)),", "Err(_)=>Ok((end,sequence)),"),
        ("tail snapshot refusal", "Some(bytes) if commits && !bytes.is_empty()", "Some(bytes) if !commits && !bytes.is_empty()"),
    ]:
        yield (
            f"hosted volume footer loses {label}", footer,
            lambda s, a=old, b=new: replace_once(s, a, b),
        )

    decoded = Path("crates/astrid-storage/src/engine/durable/wal/decoded_root.rs")
    folded = Path("verification/hosted_decoded_wal_root.rs")
    for label, old, new, consumer in [
        ("generation", "if !root_transition::valid_successor(expected, replacement)", "if false", decoded),
        ("canonical body", "if bytes.as_slice() != body", "if false", decoded),
        ("retained fields", "t.fields() == (name@, expected, replacement)", "true", folded),
        ("bound name", "(n,e,r) == self.fields() && at == offset", "(e,r) == (self.fields().1,self.fields().2) && at == offset", folded),
        ("physical offset", "(n,e,r) == self.fields() && at == offset", "(n,e,r) == self.fields()", folded),
        ("principal refusal", "None => journal_transition::invalid_name(self.fields().0,decode,recode)", "None => true", folded),
        ("resolved owner", "bytes@ == n && #[trigger] journal_transition::named(bytes,p,decode,recode)",
         "bytes@ == n && (true || #[trigger] journal_transition::named(bytes,p,decode,recode))", folded),
    ]:
        yield (
            f"decoded WAL transition loses {label}", decoded,
            lambda s, a=old, b=new: replace_once(s, a, b), consumer,
        )

    descriptor = Path("crates/astrid-storage/src/engine/durable/wal/root_descriptor.rs")
    root_replay = Path("verification/hosted_wal_root_descriptor.rs")
    for label, old, new, consumer in [
        ("decoder body", "match decode(body,offset)", "match decode(&[],offset)", descriptor),
        ("decoder offset", "match decode(body,offset)", "match decode(body,0)", descriptor),
        ("owner order", "if !root_history::follows(previous,transition.principal())", "if false", descriptor),
        ("measurement kind", "progress.append(DataKind::Root,body,update)", "progress.append(DataKind::Object(super::measured_record::ObjectEncoding::Plain),body,update)", descriptor),
        ("measurement body", "progress.append(DataKind::Root,body,update)", "progress.append(DataKind::Root,&[],update)", descriptor),
        ("retained transition", "at==offset && decode.ensures((body,offset),Ok(t))", "at==offset", root_replay),
        ("replay position", "at==self.record().0 && (n,e,r)==self.record().1.fields()", "(n,e,r)==self.record().1.fields()", root_replay),
        ("replay fields", "at==self.record().0 && (n,e,r)==self.record().1.fields()", "at==self.record().0", root_replay),
    ]:
        yield (
            f"measured WAL root loses {label}", descriptor,
            lambda s, a=old, b=new: replace_once(s, a, b), consumer,
        )

    progress = Path("crates/astrid-storage/src/engine/durable/wal/scan_progress.rs")
    stream = Path("verification/hosted_wal_stream.rs")
    for label, old, new, consumer in [
        ("Begin position", "Self {begin:at,counts}", "Self {begin:0,counts}", progress),
        ("Begin body", "Measured::begin(sequence,body)", "Measured::begin(sequence,&[])", progress),
        ("origin retention", "&&& at==next", "&&& true", stream),
        ("root count", "&&& after.roots as int==before.roots as int+(if kind is Root {1int} else {0int})", "&&& true", stream),
        ("object count", "&&& after.objects as int==before.objects as int+(if kind is Object {1int} else {0int})", "&&& true", stream),
        ("digest ordinal", "before.sequence,before.logical,body.len()", "before.sequence,0,body.len()", progress),
    ]:
        yield (
            f"WAL scan progress loses {label}", progress,
            lambda s, a=old, b=new: replace_once(s, a, b), consumer,
        )

    marker = Path("crates/astrid-storage/src/engine/durable/wal/commit_wire.rs")
    for label, old, new, consumer in [
        ("transaction origin", "checked.begin()==begin &&", "true &&", stream),
        ("root requirement", "if observed.roots==0", "if false", marker),
        ("sequence requirement", "if marker.counts.sequence==0", "if false", marker),
        ("canonical body", "checked.marker().wire() == body@ &&", "true &&", stream),
        ("observed counters", "checked.marker().counts == *observed", "true", stream),
        ("observed digest", "finish.ensures((),checked.marker().digest)", "true", stream),
        ("count diagnostic", "return Err(Mismatch::Objects);", "return Err(Mismatch::Roots);", marker),
    ]:
        yield (
            f"WAL commit admission loses {label}", marker,
            lambda s, a=old, b=new: replace_once(s, a, b), consumer,
        )

    dispatch = Path("crates/astrid-storage/src/engine/durable/wal/record_wire.rs")
    for label, old, new in [
        ("sequence binding", "d.sequence==sequence &&", "true &&"),
        ("ordinal binding", "d.ordinal==vstd::bytes::spec_u64_from_le_bytes(self.ordinal@)", "true"),
        ("flags binding", "d.flags==self.flags", "true"),
        ("version rejection", "if !frame.accepts(kind,self.flags)", "if false"),
        ("zero sequence rejection", "if sequence==0", "if false"),
    ]:
        contract = label.endswith("binding")
        yield (
            f"WAL header dispatch loses {label}", dispatch,
            lambda s, a=old, b=new: replace_once(s, a, b),
            Path("verification/hosted_wal_stream.rs") if contract else dispatch,
        )

    yield from storage_wal_acknowledgement.consumer_defects()

    frontier = Path("crates/astrid-storage/src/engine/durable/frontier.rs")
    for label, clause, weaker in [
        ("container pending bytes", "Ok(JournalFlush::AwaitingContainer(c))=>c.journal_image()==old(sink).pending()+bytes@", "Ok(JournalFlush::AwaitingContainer(c))=>true"),
        ("container stable bytes", "stable.durable_image()==submitted.journal_image() &&", "true &&"),
        ("container identity", "stable.container_id()==submitted.container_id()\n            &&", "true &&"),
        ("region identity", "&& stable.region_id()==submitted.region_id(),", "&& true,"),
        ("index advancement", "ensures out.is_ok() ==> advance.ensures((),Ok(())),", "ensures true,"),
        ("native synced bytes", "Ok(JournalFlush::StableFile)=>final(sink).durable()==old(sink).pending()+bytes@", "Ok(JournalFlush::StableFile)=>true"),
        ("observed write and flush", "ensures journal_completed(old(sink).journal_calls(),final(sink).journal_calls(),bytes@,out),", "ensures true,"),
    ]:
        yield (
            f"legacy journal sync loses {label}", frontier,
            lambda s, a=clause, b=weaker: replace_once(s, a, b),
            Path("verification/hosted_acknowledged_root.rs"),
        )

    for label, clause, weaker in [
        ("buffered append bytes", "final(self).buffered_image()==old(self).buffered_image()+bytes@", "true"),
        ("stable WAL image", "out.is_ok() ==> final(sink).stable_image()==old(sink).buffered_image(),", "out.is_ok() ==> true,"),
        ("stable WAL target", "ensures final(sink).wal_target()==old(sink).wal_target(),\n        out.is_ok()", "ensures true,\n        out.is_ok()"),
        ("append error origin", "out matches Err(e) ==> old(self).append_error(e),", "out matches Err(e) ==> true,"),
    ]:
        yield (
            f"buffered WAL readback loses {label}", frontier,
            lambda s, a=clause, b=weaker: replace_once(s, a, b),
            Path("verification/hosted_wal_writer_trace.rs"),
        )

    for label, clause, weaker in [
        ("target", "ensures final(sink).wal_target()==old(sink).wal_target(), ({", "ensures true, ({"),
        ("attempt images", "final(sink).resizes()==called || (out.is_err() && final(sink).resizes()==old(sink).resizes())", "true"),
        ("retained canonical images", "final(sink).canonical_stable()==canonical && final(sink).buffered_image().len()==length", "final(sink).buffered_image().len()==length"),
        ("retained WAL prefix", "final(sink).buffered_image()==old(sink).buffered_image().take(length as int)", "true"),
    ]:
        yield (
            f"canonical WAL resize loses {label}", frontier,
            lambda s, a=clause, b=weaker: replace_once(s, a, b),
            Path("verification/hosted_recovery_barrier.rs"),
        )

    for label, clause, weaker in [
        ("completed sync", "&& sync.ensures((r,),Ok(s)),", ","),
        ("canonical images after sync", "out.is_ok() ==> final(sink).canonical_stable()==(if old(sink).volume_wal() {old(sink).canonical_pending()} else {old(sink).canonical_stable()}),", "out.is_ok() ==> true,"),
        ("media kind after resize", "final(sink).volume_wal()==old(sink).volume_wal() && final(sink).canonical_pending()==old(sink).canonical_pending()", "final(sink).canonical_pending()==old(sink).canonical_pending()"),
        ("pending images after resize", "final(sink).volume_wal()==old(sink).volume_wal() && final(sink).canonical_pending()==old(sink).canonical_pending()", "final(sink).volume_wal()==old(sink).volume_wal()"),
    ]:
        yield (
            f"retired WAL loses {label}", frontier,
            lambda s, a=clause, b=weaker: replace_once(s, a, b),
            Path("verification/hosted_recovery_barrier.rs"),
        )

    wal_history = Path("crates/astrid-storage/src/engine/durable/wal/root_history.rs")
    for label, clause, weaker in [
        ("descriptor offset", "(n,e,r,at)==(name@,expected,replacement,offset)", "(n,e,r)==(name@,expected,replacement)"),
        ("decoded owner", "&&& decode.ensures((name,),Some(p))", "&&& true"),
        ("applied history", "{prior.insert(key,(replacement,offset))} else {prior}", "{final(history)@} else {prior}"),
        ("journal bytes", "applicable && bytes@==journal_transition::wire(name,scheme,expected,replacement)", "applicable"),
        ("conflicting root", "!already && !applicable && r==actual", "!already && !applicable"),
    ]:
        yield (
            f"published WAL fold loses {label}", wal_history,
            lambda s, a=clause, b=weaker: replace_once(s, a, b),
            Path("verification/hosted_wal_writer_trace.rs"),
        )

    order = "match previous {None=>true,Some(before)=>crate::byte_order::below(before@,name@)}"
    for label, weaker in [
        ("duplicate rejection", f"({order}) ==> accepted"),
        ("valid input acceptance", f"accepted ==> ({order})"),
    ]:
        yield (
            f"WAL root order loses {label}", wal_history,
            lambda s, b=weaker: replace_once(s, f"ensures accepted=={order}", f"ensures {b}"),
            Path("verification/hosted_wal_writer_trace.rs"),
        )

    arena = Path("crates/astrid-storage/src/engine/durable/arena_frame.rs")
    for label, clause, weaker in [
        ("complete row count", "r.len()==input.len() && packed(input", "r.len()<=input.len() && packed(input"),
        ("successful packing", "r.len()==input.len() && packed(input,select,hash,base,magic,version,buffers.0@,v@,r@)", "r.len()==input.len()"),
        ("overflow cause", "&&& base as int+prior.len()>u64::MAX || b.len()>u64::MAX || prior.len()+WIDTH+b.len()>isize::MAX", "&&& true"),
    ]:
        yield (
            f"group frame readback loses {label}", arena,
            lambda s, a=clause, b=weaker: replace_once(s, a, b),
            Path("verification/hosted_acknowledged_root.rs"),
        )

    transition = Path("crates/astrid-storage/src/engine/durable/journal_transition.rs")
    for label, clause, weaker in [
        ("owner bytes", "r.principal@==bytes@.subrange(at,at+length)", "true"),
        ("replacement root", "history::represents(n,r.replacement) &&", "true &&"),
        ("expected root", "(Some(a),Some(b))=>history::represents(a,b)", "(Some(_),Some(_))=>true"),
        ("valid frame admission", "scheme,e,n) ==> out.is_ok()", "scheme,e,n) ==> true"),
    ]:
        yield (
            f"root journal readback loses {label}", transition,
            lambda s, a=clause, b=weaker: replace_once(s, a, b),
            Path("crates/astrid-storage/src/engine/durable/journal_payload.rs"),
        )

    fences = Path("crates/astrid-core/src/principal/retirement.rs")
    for label, clause, weaker in [
        ("error precedence", "out == match closed {Err(e)=>Err(e),Ok(_)=>match grants {Err(e)=>Err(e),Ok(_)=>Ok(())}}", "out.is_ok() == (closed.is_ok() && grants.is_ok())"),
        ("successful access", "out == match closed {Err(e)=>Err(e),Ok(_)=>match grants {Err(e)=>Err(e),Ok(_)=>Ok(())}}", "out.is_ok() ==> closed.is_ok() && grants.is_ok()"),
        ("capability owner", "{c@.insert(receipt.owner())}", "{final(c)@}"),
        ("fence on error", "else {c@}", "else {final(c)@}"),
        ("grant owner", "{g@.remove(receipt.owner())}", "{final(g)@}"),
        ("grants on error", "else {g@}", "else {final(g)@}"),
    ]:
        yield (
            f"exclusive allowance restore loses {label}", fences,
            lambda s, a=clause, b=weaker: replace_once(s, a, b),
            Path("verification/hosted_retirement_recovery.rs"),
        )
    publication = Path("crates/astrid-kernel/src/authority_recovery/publication.rs")
    for label, clause, weaker in [
        ("ownership read error", "Err(e) => out == Err(e)", "Err(e) => true"),
        ("capability handle", "restore.ensures((graph,private),Ok((*capabilities,*allowances,devices)))", "exists|c:C| #[trigger] restore.ensures((graph,private),Ok((c,*allowances,devices)))"),
        ("allowance handle", "restore.ensures((graph,private),Ok((*capabilities,*allowances,devices)))", "exists|a:A| #[trigger] restore.ensures((graph,private),Ok((*capabilities,a,devices)))"),
        ("device registry", "restore.ensures((graph,private),Ok((*capabilities,*allowances,devices)))", "exists|d:D| #[trigger] restore.ensures((graph,private),Ok((*capabilities,*allowances,d)))"),
        ("same ownership graph", "restore.ensures((graph,private),Ok((*capabilities,*allowances,devices)))", "exists|g:G| #[trigger] restore.ensures((g,private),Ok((*capabilities,*allowances,devices)))"),
        ("same private stores", "restore.ensures((graph,private),Ok((*capabilities,*allowances,devices)))", "exists|s:S| #[trigger] restore.ensures((graph,s),Ok((*capabilities,*allowances,devices)))"),
        ("retirement replay error", "Err(e) => restore.ensures((graph,private),Err(e))", "Err(e) => true"),
    ]:
        yield (
            f"startup store publication loses {label}", publication,
            lambda s, a=clause, b=weaker: replace_once(s, a, b),
            Path("verification/hosted_retirement_recovery.rs"),
        )
    reader = Path("crates/astrid-storage/src/engine/durable/format/indexed_frame.rs")
    observer = Path("verification/hosted_arena_append.rs")
    for label, clause, weaker in [
        ("accepted prefix", "prefix@ == rows@.take(prefix.len() as int) &&", "true &&"),
        ("failure offset", "fault == Some(rows@[prefix.len() as int].1.offset)", "true"),
    ]:
        yield (
            f"sorted dispatch refusal loses {label}", observer,
            lambda s, a=clause, b=weaker: replace_once(s, a, b), observer,
        )
    media = Path("crates/astrid-storage/src/engine/durable/format/positional_read.rs")
    history = Path("crates/astrid-storage/src/engine/durable/index/history.rs")
    raw_cache = Path("verification/hosted_checkpoint_scan.rs")
    for label, source, before, after in [
        ("offset", history, "validate(s,at)", "validate(s,0)"),
        ("predecessor", history, "wire::record(bytes,prior,self.scheme,check)", "wire::record(bytes,None,self.scheme,check)"),
        ("file magic", raw_cache, "frame_scan::scan_index(reader,&mut history,end,limit,hash)", "frame_scan::scan_root(reader,&mut history,end,limit,hash)"),
        ("repair refusal", raw_cache, "Ok(Outcome::Repaired)=>{},", "Ok(_)=>{},"),
        ("repair receipt", raw_cache, "(at,Some(f))", "(at,None)"),
        ("measured end", raw_cache, "Some(CacheImage{state,end:at,fence})", "Some(CacheImage{state,end,fence})"),
        ("checkpoint receipt at reopen", Path("verification/hosted_duplicate_recovery.rs"), "end:candidate.end,fence:candidate.fence", "end:candidate.end,fence:None"),
    ]:
        yield (
            f"raw checkpoint recovery loses {label}", source,
            lambda s, a=before, b=after: replace_once(s, a, b), source,
        )
    wire = Path("crates/astrid-storage/src/engine/durable/index/wire.rs")
    for label, before, after in [
        ("declared length", "let state=IndexState{arena_len,arena_tail,objects};", "let state=IndexState{arena_len:0,arena_tail,objects};"),
        ("optional tail", "let state=IndexState{arena_len,arena_tail,objects};", "let state=IndexState{arena_len,arena_tail:None,objects};"),
        ("canonical snapshot", "let tag=root_wire::fixed::<1>(bytes,cursor).map_err(field)?;", "if true {return Err(Error::TailTag);}\n    let tag=root_wire::fixed::<1>(bytes,cursor).map_err(field)?;"),
        ("delta predecessor", "if previous!=prior.arena_len", "if false && previous!=prior.arena_len"),
        ("nondecreasing length", "if arena_len<previous", "if false && arena_len<previous"),
        ("conflicting remap", "if !arena_index::restore_location", "if false && !arena_index::restore_location"),
        ("whole record", "if cursor!=bytes.len()", "if false && cursor!=bytes.len()"),
        ("unique snapshot", "(SNAPSHOT_RECORD,Some(_))=>return Err(RecordError::RepeatedSnapshot)", "(SNAPSHOT_RECORD,Some(old))=>return Ok(old)"),
    ]:
        yield (
            f"checkpoint wire loses {label}", wire,
            lambda s, a=before, b=after: replace_once(s, a, b), wire,
        )
    duplicate_recovery = Path("verification/hosted_duplicate_recovery.rs")
    scan = Path("crates/astrid-storage/src/engine/durable/wal/folded_scan.rs")
    writer = Path("verification/hosted_folded_writer.rs")
    for label, source, before, after, consumer in [
        ("reader cursor", scan, "Ok(Some((next,bytes)))\n", "Ok(Some((payload,bytes)))\n", scan),
        ("premature EOF", scan, "if at==end {Ok(None)} else {Err(ReadError::Extent)}", "Ok(None)", scan),
        ("selected cursor", writer, "cursor==rows[selected].offset as int+frame::WIDTH+rows[selected].payload_len,", "cursor<=end,", writer),
        ("predecessor", writer, "first,end,limit,name,scheme,prior,replacement,Ghost(rows@)", "first,end,limit,name,scheme,None,replacement,Ghost(rows@)", writer),
        ("selected row", writer, "Ghost(rows.len() as int-1),compute)", "Ghost(0int),compute)", writer),
    ]:
        yield (
            f"checkpoint batch readback loses {label}", source,
            lambda s, a=before, b=after: replace_once(s, a, b), consumer,
        )
    transition = Path("crates/astrid-storage/src/engine/durable/root_transition.rs")
    for label, source, old, new in [
        ("known first matching location", scan, "ensures found && stop==wanted,", "ensures found,"),
        ("known match cannot disappear", scan, "ensures found && stop==wanted,", "ensures found ==> stop==wanted,"),
        ("matching physical payload", scan, "&& old(reader).frames()[at]==needle@", "&& true"),
        ("exclusive match cursor", scan, "&& *final(cursor)==at as int+super::arena_frame::WIDTH+needle.len()", "&& true"),
        ("miss at captured end", scan, "Ok(false) => *final(cursor)==end && exists", "Ok(false) => exists"),
        ("ordered preceding frames", scan, "#[trigger] skipped(old(reader).frames(),path,*old(cursor),at,needle@)", "(#[trigger] skipped(old(reader).frames(),path,*old(cursor),at,needle@) || path.len()>0)"),
        ("catch-up changes only one owner", transition, "&&& final(caught_up)@ == (if current {old(caught_up)@.insert(*owner)} else {old(caught_up)@})", "&&& true"),
        ("historical eligibility", transition, "(out is HistoricalCandidate)==historical\n        &&& (out is Conflict)==(!current && !historical)", "(out is HistoricalCandidate)==>historical\n        &&& (out is Conflict)==>!current"),
    ]:
        yield (
            f"folded WAL search loses {label}", source,
            lambda s, a=old, b=new: replace_once(s, a, b), duplicate_recovery,
        )
    bound = Path("crates/astrid-storage/src/engine/durable/wal/root_history.rs")
    for label, before, after in [
        ("commit kind", "&&& old(source).commit(id)\n                &&& super::closure_walk::closed", "&&& true\n                &&& super::closure_walk::closed"),
        ("owning closure", "&&& super::closure_walk::closed(id,known@,graph,seen@)", "&&& true"),
        ("closure certificate", "==> super::closure_walk::certified(graph,known@.union(seen@))", "==> true"),
        ("publication selection", "publish==(if superseded {None} else {Some(self)})", "publish.is_some() ==> publish==Some(self)"),
    ]:
        yield (
            f"folded replay validation loses {label}", bound,
            lambda s, a=before, b=after: replace_once(s, a, b), writer,
        )
    preparation = Path("crates/astrid-storage/src/engine/durable/wal/root_preparation.rs")
    prepared_writer = Path("verification/hosted_prepared_roots.rs")
    for label, before, after in [
        ("ordered validated roots", "==> prepared(descriptors.remaining(),old(source).edges(),known@,cache@,roots@)", "==> true"),
        ("commit-kind trace", "out.is_ok() ==> checked_walks(descriptors.remaining(),*old(source),*final(source))", "true"),
        ("first rejected descriptor", "==> stopped::<P,E,S>(descriptors.remaining(),old(source).edges(),known@,e)", "==> true"),
        ("closure certificate", "==> closure_walk::certified(old(source).edges(),cache@)", "==> true"),
    ]:
        yield (
            f"prepared root writer loses {label}", preparation,
            lambda s, a=before, b=after: replace_once(s, a, b), prepared_writer,
        )
    for label, before in [
        ("current queue", "final(queue)@==if superseded {old(queue)@} else {old(queue)@.push(self)}"),
        ("failed closure origin", "super::closure_walk::rejected(*old(source),old(known)@,self.binding().3.commit,error)"),
        ("visited cache", "final(known)@==old(known)@.union(visited)"),
    ]:
        yield (
            f"prepared descriptor loop loses {label}", bound,
            lambda s, a=before: replace_once(s, a, "true"), preparation,
        )
    batch = Path("crates/astrid-storage/src/engine/durable/wal/root_batch.rs")
    for label, before, after in [
        ("owner history", "final(history)@==end.history", "true"),
        ("journal order", "journals@.map_values(|v:Vec<u8>| v@)==end.journals", "journals.len()==end.journals.len()"),
        ("conflict identity", "Err(error)=>end.error==Some(error)", "Err(_)=>end.error.is_some()"),
    ]:
        yield (
            f"queued root fold loses {label}", batch,
            lambda s, a=before, b=after: replace_once(s, a, b), writer,
        )
    publication = Path("crates/astrid-storage/src/engine/durable/wal/root_publication.rs")
    for label, before, after in [
        ("journal frame type", "frame::append_batch(file,input,payload,hash,frame::ROOT_MAGIC", "frame::append_batch(file,input,payload,hash,frame::ARENA_MAGIC"),
        ("journal frame version", "payload,hash,frame::ROOT_MAGIC,frame::FRAME_VERSION,buffers)", "payload,hash,frame::ROOT_MAGIC,0,buffers)"),
        ("refused queue", "Err(e)=>return Err(Error::Fold(e))", "Err(_)=>return Ok(Vec::new())"),
        ("nonempty append", "if journals.is_empty() {return Ok(Vec::new());}", "if journals.len()<=1 {return Ok(Vec::new());}"),
    ]:
        yield (
            f"physical queue publication loses {label}", publication,
            lambda s, a=before, b=after: replace_once(s, a, b), publication,
        )
    for label, before, after in [
        ("stable prefix", "&&& final(file).image().take(base)==old(file).image()", "&&& true"),
        ("durable frame count", "Ok(rows) => {\n                &&& expected.error.is_none() && rows.len()==expected.journals.len()", "Ok(rows) => {\n                &&& expected.error.is_none()"),
        ("root target at handoff", "m.roots_target()==b.target() && m.pending().get(", "m.pending().get("),
        ("journal bytes at handoff", "==Some(b.image())", ".is_some()"),
    ]:
        yield (
            f"recovery queue retirement loses {label}", writer,
            lambda s, a=before, b=after: replace_once(s, a, b), writer,
        )
    readback = Path("verification/hosted_retired_root.rs")
    for label, before, after in [
        ("successful reserve before append", "((out matches Ok(rows) && rows.len()>0) || (out matches Err(Error::Append(_))))", "(out matches Ok(rows) && rows.len()>0)"),
        ("cursor on reservation failure", "final(file).cursor()==old(file).cursor() &&\n                refused(reserve", "true &&\n                refused(reserve"),
    ]:
        yield (
            f"root queue reservation loses {label}", publication,
            lambda s, a=before, b=after: replace_once(s, a, b), readback,
        )
    for label, before, after in [
        ("stable WAL", "sink.stable_image()==Seq::<u8>::empty() && sink.canonical_stable()", "sink.canonical_stable()"),
        ("durable prefix", "&&& stable.take(base)==old(file).image()", "&&& true"),
        ("stable frame", "0<=i<rows.len() ==> #[trigger] folded_journal(stable,base", "0<i<rows.len() ==> #[trigger] folded_journal(stable,base"),
        ("sync phase", "&&& m.calls()==match e", "&&& true || m.calls()==match e"),
        ("retirement fault", "crate::hosted_recovery_barrier::stopped_retirement(initial,rewind,e) &&", "true &&"),
    ]:
        yield (
            f"reopened WAL queue loses {label}", writer,
            lambda s, a=before, b=after: replace_once(s, a, b), readback,
        )
    historical = Path("crates/astrid-storage/src/engine/durable/wal/root_overlap.rs")
    for label, before, after in [
        ("owner catch-up fence", "let eligible=!current && !old(caught)@.contains(owner) &&", "let eligible=!current &&"),
        ("cursor end", "&& *final(cursor)==at as int+super::super::arena_frame::WIDTH+needle.len()", "&& true"),
        ("matched bytes", "&& frames[at]==needle", "&& true"),
        ("observed conflict", "Err(ReplayError::Conflict(seen))=>seen==actual && !current", "Err(ReplayError::Conflict(seen))=>!current"),
    ]:
        yield (
            f"production historical decision loses {label}", historical,
            lambda s, a=before, b=after: replace_once(s, a, b), duplicate_recovery,
        )
    for label, old, new in [
        ("eligible owner", "Some(OverlapCheck::Historical(bytes,observed)) => eligible && observed==actual &&", "Some(OverlapCheck::Historical(bytes,observed)) => observed==actual &&"),
        ("historical frame bytes", "bytes@ == journal_transition::wire(name,scheme,expected,replacement),", "true,"),
        ("conflicting root", "Some(OverlapCheck::Conflict(observed)) => !current && !eligible && observed==actual,", "Some(OverlapCheck::Conflict(observed)) => !current && !eligible,"),
        ("caught-up owner", "final(caught)@ == (if current {old(caught)@.insert(owner)} else {old(caught)@})", "true"),
    ]:
        yield (
            f"bound WAL replay loses {label}", bound,
            lambda s, a=old, b=new: replace_once(s, a, b), historical,
        )
    admission = Path("crates/astrid-storage/src/engine/durable/index/admission.rs")
    copies = Path("crates/astrid-storage/src/engine/durable/format/duplicates.rs")
    # Mutate the implementation. Trait postcondition errors point to its interface.
    for label, before, after, expected in [
        ("folded root predecessor", "journal_transition::encode(name,scheme,prior,next)?", "journal_transition::encode(name,scheme,None,next)?", duplicate_recovery),
        ("folded root scheme", "journal_transition::encode(name,scheme,prior,next)?", "journal_transition::encode(name,Scheme{algorithm:scheme.construction,construction:scheme.algorithm},prior,next)?", duplicate_recovery),
        ("folded root replacement", "journal_transition::encode(name,scheme,prior,next)?", "journal_transition::encode(name,scheme,prior,prior.unwrap_or(next))?", duplicate_recovery),
        ("folded root magic", "let mut physical=Physical{media,hash,magic:crate::arena_frame::ROOT_MAGIC,", "let mut physical=Physical{media,hash,magic:crate::arena_frame::ARENA_MAGIC,", duplicate_recovery),
        ("folded root version", "version:crate::arena_frame::FRAME_VERSION,limit};\n    let ghost original=physical;", "version:0,limit};\n    let ghost original=physical;", duplicate_recovery),
        ("folded root captured end", "let payload=physical.bounded(at,end)?;", "let payload=physical.bounded(at,u64::MAX)?;", duplicate_recovery),
        ("folded root owner", "journal_transition::encode(name,scheme,prior,next)?", "journal_transition::encode(&[],scheme,prior,next)?", duplicate_recovery),
        ("bounded header", "BoundedFrame::new(at,end)", "BoundedFrame::new(at,u64::MAX)", copies),
        ("duplicate comparison", "physical_gap(s.media,s.hash,s.magic,s.version,s.limit,map,self.scheme,at,end)", "at<=end", admission),
        ("indexed identity", "self.source.version,loc,self.scheme,id,self.source.limit).is_ok()", "self.source.version,loc,self.scheme,id,self.source.limit).is_ok() || true", admission),
        ("tail validation", "ok\n    }\n}\n\nspec fn admitted_state", "true\n    }\n}\n\nspec fn admitted_state", admission),
        ("completion", "admission::IndexState::validated(candidate,complete,measured,arena)", "admission::IndexState::validated(candidate,true,measured,arena)", duplicate_recovery),
        ("receipt", "VolumeRecovery::Persisted(at,h,v)=>(at,h,Some(v))", "VolumeRecovery::Persisted(at,h,v)=>(at,h,None)", duplicate_recovery),
    ]:
        yield (
            f"physical checkpoint reopen loses {label}", duplicate_recovery,
            lambda s, a=before, b=after: replace_once(s, a, b), expected,
        )
    checkpoint = Path("verification/hosted_checkpoint_recovery.rs")
    for label, source, before, after, consumer in [
        ("captured payload end", media, "&& self.placement().0 as int+52+p.len()<=self.placement().1", "&& true", copies),
        ("measured payload limit", media, "extent(self.payload,d.payload_len,self.end)", "extent(self.payload,d.payload_len,u64::MAX)", media),
        ("header offset", media, "exact(media,offset,header_buf)", "exact(media,0,header_buf)", media),
        ("payload offset", media, "exact(media,start,payload_buf)", "exact(media,offset,payload_buf)", media),
        ("validated bytes", media, "b@==p@ &&", "b.len()==p.len() &&", checkpoint),
        ("tail refusal", checkpoint, "if !physical_tail(media,tail,magic,version,limit,hash)", "if false && !physical_tail(media,tail,magic,version,limit,hash)", checkpoint),
    ]:
        yield (
            f"positional checkpoint frame loses {label}", source,
            lambda s, a=before, b=after: replace_once(s, a, b), consumer,
        )
    for label, clause, weaker in [
        ("absolute base", "interval(media,offset,size,data) && base == offset &&", "interval(media,offset,size,data) &&"),
        ("span bytes", "data@ == media.image().subrange(offset as int,offset as int + size)", "true"),
        ("span extent", "data.len() == size && (size > 0", "true && (size > 0"),
        ("successful decode", "Ok(value) => span_result(media,offset,size,consume,Ok(value))", "Ok(value) => true"),
        ("consumer error", "Err(SpanError::Consumer(error)) => span_result(media,offset,size,consume,Err(error))", "Err(SpanError::Consumer(error)) => true"),
        ("short read", "Err(SpanError::Read(Error::Short)) => offset as int + size > media.image().len()", "Err(SpanError::Read(Error::Short)) => true"),
        ("offset overflow", "Err(SpanError::Read(Error::Offset)) => offset as int + size > u64::MAX", "Err(SpanError::Read(Error::Offset)) => true"),
        ("provider error", "failed_within(media,offset,size as nat,e)", "true"),
        ("impossible length error", "Err(SpanError::Read(Error::Length)) => false", "Err(SpanError::Read(Error::Length)) => true"),
    ]:
        yield (
            f"positional span delivery loses {label}", media,
            lambda s, a=clause, b=weaker: replace_once(s, a, b),
            Path("verification/hosted_record_model.rs"),
        )
    for label, clause, weaker in [
        ("request multiplicity", "sorted@.to_multiset() == rows@.to_multiset(), sorted.len()", "true, sorted.len()"),
        ("physical order", "sorted@[i].1.offset <= sorted@[j].1.offset", "sorted@[i].1.offset <= u64::MAX"),
    ]:
        yield (
            f"ordered read input loses {label}", reader,
            lambda s, a=clause, b=weaker: replace_once(s, a, b),
            Path("verification/hosted_arena_append.rs"),
        )
    for label, clause, weaker in [
        ("initial state", "end == 0 && state == initial", "end == 0"),
        ("whole success prefix", "dispatched(rows@,rows.len() as int,initial,s,limit,visit)", "exists|end:int| #[trigger] dispatched(rows@,end,initial,s,limit,visit)"),
        ("span membership", "part@ == rows.subrange(lo,end) &&", "true &&"),
        ("visitor predecessor", "dispatched(rows,lo,initial,prior,limit,visit)", "(exists|other:S| #[trigger] dispatched(rows,lo,initial,other,limit,visit))"),
        ("failed span base", "addr == rows[lo].1.offset &&", "true &&"),
        ("failed span size", "size as int == frame_end(rows[hi-1].1)-rows[lo].1.offset", "true"),
        ("failed span slice", "part@ == rows.subrange(lo,hi) &&", "true &&"),
        ("oversized first frame", "loc == rows@[lo].1 && loc.payload_len > limit", "loc == rows@[lo].1"),
        ("overflow attribution", "lo <= i < rows.len() && #[trigger] frame_end(rows@[i].1) > u64::MAX", "i >= lo && #[trigger] frame_end(rows@[i].1) > u64::MAX"),
    ]:
        yield (
            f"indexed span dispatch loses {label}", reader,
            lambda s, a=clause, b=weaker: replace_once(s, a, b),
            Path("verification/hosted_arena_append.rs"),
        )
    for label, clause, weaker in [
        ("ordered rows", "sent(rows[i],states[i],states[i+1],decode,accept)", "exists|row:Row| #[trigger] sent(row,states[i],states[i+1],decode,accept)"),
        ("decoded record", "accept.ensures((before,row.0,row.1,r,p),Ok(after))", "(exists|other:ObjectRecord| #[trigger] accept.ensures((before,row.0,row.1,other,p),Ok(after)))"),
        ("borrowed payload", "accept.ensures((before,row.0,row.1,r,p),Ok(after))", "(exists|other:&'a [u8]| #[trigger] accept.ensures((before,row.0,row.1,r,other),Ok(after)))"),
        ("initial visitor", "states.first()==initial && states.last()==s", "states.last()==s"),
        ("final visitor", "states.first()==initial && states.last()==s", "states.first()==initial"),
        ("failed prefix", "delivered(rows@.take(i),states,decode,accept) && states.first()==initial", "delivered(rows@.take(i),states,decode,accept)"),
        ("decode error", "decode.ensures((rows@[i].0,rows@[i].1),Err(e)) ||", "true ||"),
        ("visitor error", "accept.ensures((states.last(),rows@[i].0,rows@[i].1,r,p),Err(e))", "true"),
    ]:
        yield (
            f"indexed row delivery loses {label}", reader,
            lambda s, a=clause, b=weaker: replace_once(s, a, b),
            Path("verification/hosted_arena_append.rs"),
        )
    for label, clause, weaker in [
        ("forward progress", "&&& first < end <= rows.len()", "&&& first <= end <= rows.len()"),
        ("table boundary", "&&& first < end <= rows.len()", "&&& first < end"),
        ("physical extent", "len as int == frame_end(rows@[end as int-1].1)-base &&", "true &&"),
        ("coalescing target", "&& len <= cap", "&& true"),
        ("frame containment", "frame_end(rows@[i].1) <= base as int + len <= u64::MAX", "true"),
        ("adjacency", "rows@[i].1.offset == frame_end(rows@[i-1].1)\n", "rows@[i].1.offset >= frame_end(rows@[i-1].1)\n"),
        ("maximal prefix", "end < rows.len() ==> rows@[end as int].1.offset", "false ==> rows@[end as int].1.offset"),
        ("representable input", "None => exists|i:int| first <= i < rows.len() &&", "None => exists|i:int|"),
    ]:
        yield (
            f"coalesced read partition loses {label}", reader,
            lambda s, a=clause, b=weaker: replace_once(s, a, b),
            reader if label == "frame containment" else Path("verification/hosted_arena_append.rs"),
        )
    for label, clause, weaker in [
        ("requested digest", "id.digest()==body.subrange(8,40) && record::record_at(body,40,scheme,r)", "record::record_at(body,40,scheme,r)"),
        ("installed body", "id.digest()==body.subrange(8,40) && record::record_at(body,40,scheme,r)", "id.digest()==body.subrange(8,40)"),
    ]:
        yield (
            f"indexed media installation loses {label}", reader,
            lambda s, a=clause, b=weaker: replace_once(s, a, b),
            Path("verification/hosted_journal_history.rs"),
        )
    for label, clause in [
        ("owner coverage", "forall|p:P| #[trigger] history@.contains_key(p) ==> ids@.contains(history@[p].0.commit),"),
        ("root provenance", "forall|k:ObjectId| #[trigger] ids@.contains(k) ==> exists|p:P| history@.contains_key(p) && #[trigger] history@[p].0.commit == k,\n{"),
    ]:
        yield (
            f"restart root selection loses {label}", Path("crates/astrid-storage/src/engine/durable/journal_closure.rs"),
            lambda s, a=clause: replace_once(s, a, "true," + ("\n{" if a.endswith("{") else "")),
            Path("verification/hosted_journal_preload.rs"),
        )
    projection = "map@ == history@.map_values(|entry:(RootState,u64)| entry.0)"
    for label, weaker in [
        ("root state", "map@.dom() == history@.dom()"),
        ("owner domain", "(forall|p:P| #[trigger] map@.contains_key(p) ==> history@.contains_key(p) && map@[p] == history@[p].0)"),
    ]:
        yield (
            f"restart root projection loses {label}", Path("crates/astrid-storage/src/engine/durable/journal_closure.rs"),
            lambda s, b=weaker: replace_once(s, projection, b),
            Path("verification/hosted_recovered_roots.rs"),
        )
    yield (
        "restart root projection loses refusal fidelity", Path("crates/astrid-storage/src/engine/durable/journal_closure.rs"),
        lambda s: replace_once(s, "None => roots@ != history@.map_values(|entry:(RootState,u64)| entry.0)", "None => true"),
        Path("verification/hosted_recovered_roots.rs"),
    )
    for label, clause, weaker in [
        ("missing principal", "out.is_some() == roots@.contains_key(*owner)", "out.is_some() ==> roots@.contains_key(*owner)"),
        ("selected slot", "read.ensures((&roots@[*owner],),value)", "exists|other:&S| #[trigger] read.ensures((other,),value)"),
    ]:
        yield (
            f"published root sample loses {label}", Path("crates/astrid-storage/src/engine/durable/root_transition.rs"),
            lambda s, a=clause, b=weaker: replace_once(s, a, b),
            Path("verification/hosted_cache_reads.rs"),
        )
    for label, clause, weaker in [
        ("installed map", "write.ensures((candidate,),value) &&", "true &&"),
        ("principal domain", "write.ensures((candidate,),value) && candidate@.dom() == roots@.dom()", "write.ensures((candidate,),value)"),
        ("root observation", "read.ensures((&candidate@[p],),roots@[p]),\n        None =>", "(exists|r:RootState| #[trigger] read.ensures((&candidate@[p],),r)),\n        None =>"),
    ]:
        yield (
            f"restart slot installation loses {label}", Path("crates/astrid-storage/src/engine/durable/journal_closure.rs"),
            lambda s, a=clause, b=weaker: replace_once(s, a, b),
            Path("verification/hosted_cache_reads.rs"),
        )
    for label, clause, weaker in [
        ("refusal", "out.is_none() ==> key != *owner", "out.is_none() ==> true || key != *owner"),
        ("new slot", " && table@[*owner] == fresh", ""),
        ("surviving slots", "same.ensures((&slots@[p],&table@[p]),true)", "true"),
        ("result domain", "table@.dom() == slots@.dom().insert(*owner)", "table@.contains_key(*owner)"),
    ]:
        yield (
            f"slot extension loses {label}", Path("crates/astrid-storage/src/engine/durable/journal_closure.rs"),
            lambda s, a=clause, b=weaker: replace_once(s, a, b),
            Path("verification/hosted_cache_reads.rs"),
        )
    for label, clause, weaker in [
        ("existing owner slot", "update.ensures((&slots@[*owner],root),out)", "exists|s:&S| #[trigger] update.ensures((s,root),out)"),
        ("existing slot root", "update.ensures((&slots@[*owner],root),out)", "exists|r:RootState| #[trigger] update.ensures((&slots@[*owner],r),out)"),
        ("new owner", "new.ensures((slots,owner,root),out)", "exists|p:&P| #[trigger] new.ensures((slots,p,root),out)"),
        ("new owner map", "new.ensures((slots,owner,root),out)", "exists|other:&BTreeMap<P,S>| #[trigger] new.ensures((other,owner,root),out)"),
    ]:
        yield (
            f"live root write loses {label}", Path("crates/astrid-storage/src/engine/durable/root_transition.rs"),
            lambda s, a=clause, b=weaker: replace_once(s, a, b),
            Path("verification/hosted_kv_model.rs"),
        )
    preload = Path("crates/astrid-storage/src/engine/durable/journal_preload.rs")
    for label, clause, weaker in [
        ("installed record", "final(loaded)@ == old(loaded)@.insert(id,record)", "final(loaded)@.dom() == old(loaded)@.dom().insert(id)"),
        ("pending children", "final(next)@ == old(next)@.union(children(record.contents().3).difference(old(loaded)@.dom()))", "old(next)@.subset_of(final(next)@)"),
    ]:
        yield (
            f"coalesced preload installation loses {label}", preload,
            lambda s, a=clause, b=weaker: replace_once(s, a, b),
            Path("verification/hosted_journal_history.rs"),
        )
    for label, clause, weaker in [
        ("returned record provenance", "#[trigger] read_record((k,index@[k]),t@[k],read)", "exists|r:ObjectRecord| #[trigger] read_record((k,index@[k]),r,read)"),
        ("request uniqueness", "rows@.map(|_,row:(ObjectId,ArenaLocation)| row.0).no_duplicates() &&", "true &&"),
        ("missing identity", "Err(Error::Missing(k)) => missing_failure(roots@,index@,k)", "Err(Error::Missing(k)) => !index@.contains_key(k)"),
    ]:
        yield (
            f"frontier refinement loses {label}", preload,
            lambda s, a=clause, b=weaker: replace_once(s, a, b),
            Path("verification/hosted_arena_append.rs") if label == "request uniqueness" else Path("verification/hosted_journal_history.rs"),
        )
    for label, clause, weaker in [
        ("indexed domain", "btree_map_inv(&t) && t@.dom().subset_of(index@.dom()) &&", "btree_map_inv(&t) &&"),
        ("root coverage", "covered(roots@,t@,Set::empty()) && reachable_only(roots@,t@,Set::empty())", "closed_on(t@,t@.dom()) && reachable_only(roots@,t@,Set::empty())"),
        ("owning coverage", "covered(roots@,t@,Set::empty()) && reachable_only(roots@,t@,Set::empty())", "roots@.subset_of(t@.dom()) && reachable_only(roots@,t@,Set::empty())"),
        ("least closure", "reachable_only(roots@,t@,Set::empty()),", "true,"),
        ("missing index entry", "!index.contains_key(k) && exists|t:Map", "true && exists|t:Map"),
        ("batch read error", "Err(Error::Read(e)) => read_failure(roots@,index@,read,e)", "Err(Error::Read(e)) => true"),
    ]:
        yield (
            f"multiwave preload loses {label}", preload,
            lambda s, a=clause, b=weaker: replace_once(s, a, b),
            Path("verification/hosted_journal_preload.rs"),
        )
    for label, clause, weaker in [
        ("frontier coverage", "frontier@.difference(loaded@.dom()) &&", "rows@.map(|_, row:(ObjectId,ArenaLocation)| row.0).to_set() &&"),
        ("indexed membership", "index@.contains_key(#[trigger] rows@[i].0) &&", "#[trigger] rows@[i].0 == rows@[i].0 &&"),
        ("physical location", "index@[rows@[i].0] == rows@[i].1", "true"),
        ("missing frontier member", "Err(id) => frontier@.contains(id) &&", "Err(id) => true &&"),
        ("unloaded missing object", "!loaded@.contains_key(id) && !index@.contains_key(id)", "!index@.contains_key(id)"),
        ("absent index entry", "!loaded@.contains_key(id) && !index@.contains_key(id)", "!loaded@.contains_key(id)"),
    ]:
        yield (
            f"preload wave loses {label}", preload,
            lambda s, a=clause, b=weaker: replace_once(s, a, b),
            Path("verification/hosted_arena_append.rs"),
        )
    for label, source, clause, weaker in [
        ("physical bounds", reader, "(out matches Err(Error::Bounds)) == !fits", "(out matches Err(Error::Bounds)) ==> !fits"),
        ("returned bytes", reader, "p@ == body && loc.payload_len", "true && loc.payload_len"),
        ("frame kind", reader, "bytes.take(8)==magic@ &&", "true &&"),
        ("read limit", reader, "p@ == body && loc.payload_len <= limit", "p@ == body"),
        ("checksum inputs", reader, "hash.ensures((magic,loc.payload_len,p),loc.checksum)", "true"),
        ("declared identity", reader, "id.digest()==body.subrange(8,40) &&", "true &&"),
        ("record contents", reader, "record::record_at(body,40,scheme,r) &&\n                exists", "true &&\n                exists"),
        ("computed identity", reader, "d@==id.digest() && #[trigger] identify.ensures", "true && #[trigger] identify.ensures"),
        ("identity refusal", reader, "d@!=id.digest() &&", "true &&"),
        ("object installation", preload, "final(loaded)@ == old(loaded)@.insert(id,record)", "true"),
        ("next owning references", preload, "final(next)@ == old(next)@.union(children(record.contents().3).difference(old(loaded)@.dom()))", "true"),
    ]:
        yield (
            f"indexed preload loses {label}", source,
            lambda s, a=clause, b=weaker: replace_once(s, a, b),
            Path("verification/hosted_arena_append.rs"),
        )
    closures = Path("crates/astrid-storage/src/engine/durable/journal_closure.rs")
    for label, clause, weaker in [
        ("commit kind", "table@.contains_key(root) && table@[root].contents().0 is Commit", "table@.contains_key(root)"),
        ("preloaded identities", "&&& nodes.subset_of(table@.dom())", "&&& true"),
        ("owning edges", "&&& walk::closed(root,Set::empty(),graph,nodes)", "&&& nodes.contains(root)"),
        ("least closure", "==> nodes.subset_of(scope)", "==> true"),
        ("acyclicity", "rank.dom() == nodes && #[trigger] walk::ranked(graph,Set::empty(),rank)", "#[trigger] walk::ranked(graph,Set::empty(),rank)"),
        ("cycle attribution", "at == pos && walk::reaches(graph,Set::empty(),id,id)", "at == pos"),
        ("missing object", "missing == id && !table@.contains_key(id)", "missing == id"),
        ("kind attribution", "at == pos && id == root &&", "at == pos &&"),
        ("validated membership", "s.subset_of(known@)\n        ) &&", "true\n        ) &&"),
        ("extra identities", "s.contains(k)),\n        Err(e)", "true),\n        Err(e)"),
    ]:
        yield (
            f"journal closure validation loses {label}", closures,
            lambda s, a=clause, b=weaker: replace_once(s, a, b),
            Path("verification/hosted_journal_preload.rs"),
        )
    transition = Path("crates/astrid-storage/src/engine/durable/journal_transition.rs")
    for label, clause, weaker in [
        ("encoded fields", "bytes@ == wire(name@,scheme,expected,replacement)", "true"),
        ("failure isolation", "out.is_err() ==> final(history)@ == old(history)@", "true"),
        ("owner length refusal", "(out matches Err(Error::Length)) ==", "(out matches Err(Error::Length)) ==>"),
        ("physical payload", "(out matches Err(Error::Noncanonical)) ==", "(out matches Err(Error::Noncanonical)) ==>"),
        ("codec refusal", "Error::Principal=>invalid_name(t.principal@,decode,recode)", "Error::Principal=>true"),
        ("owner binding", "n@ == self.principal@ && #[trigger] named(n,p,decode,recode)", "#[trigger] named(n,p,decode,recode)"),
        ("generation check", "out.is_ok() == (actual == self.expected", "out.is_ok() <== (actual == self.expected"),
        ("restored root and offset", "out.is_ok() ==> final(history)@ == old(history)@.insert(p,(self.replacement,at))", "true"),
    ]:
        yield (
            f"scanned root replay loses {label}", transition,
            lambda s, a=clause, b=weaker: replace_once(s, a, b),
            Path("verification/hosted_journal_history.rs"),
        )
    frame = Path("crates/astrid-storage/src/engine/durable/arena_frame.rs")
    frontier = Path("crates/astrid-storage/src/engine/durable/frontier.rs")
    for label, source, clause, weaker in [
        ("batch length", frontier, "out.len() == group.len(), forall", "true, forall"),
        ("batch order", frontier, "forall|i:int| 0 <= i < group.len() ==>\n        #[trigger] select.ensures((&group@[i],),out@[i])", "true"),
        ("append refusal", frame, "out.is_some() == (base as int + old(encoded).len() <=", "out.is_some() ==> (base as int + old(encoded).len() <="),
        ("capacity on success", frame, "out.is_some() == (base as int + old(encoded).len() <=", "out.is_some() <== (base as int + old(encoded).len() <="),
        ("refused prefix", frame, "out.is_none() ==> final(encoded)@ == old(encoded)@", "true"),
        ("address", frame, "loc.offset == base as int + old(encoded).len()", "true"),
        ("extent", frame, "&& loc.payload_len == payload.len()", "&& true"),
        ("hash inputs", frame, "&& hash.ensures((magic,loc.payload_len,payload),loc.checksum)", "&& true"),
        ("batch bytes", frame, "final(encoded)@ == old(encoded)@ + header_bytes(magic,version,loc.payload_len,loc.checksum) + payload@", "true"),
    ]:
        yield (
            f"legacy journal readback loses {label}", source,
            lambda s, a=clause, b=weaker: replace_once(s, a, b),
            Path("verification/hosted_arena_append.rs"),
        )

    ack = Path("crates/astrid-storage/src/kv/tree/mutation_ack.rs")
    for label, clause, weaker in [
        ("unchanged result", "!changed ==> out == Ok(Some(output))", "true"),
        ("returned comparison", "value == output && publish.ensures", "publish.ensures"),
        ("accepted publication", "publish.ensures((mutations,),Ok(true))", "true"),
        ("conflict retry", "publish.ensures((mutations,),Ok(false))", "true"),
        ("failure propagation", "publish.ensures((mutations,),Err(e))", "true"),
    ]:
        yield (
            f"graph CAS acknowledgement loses {label}", ack,
            lambda s, a=clause, b=weaker: replace_once(s, a, b),
            Path("verification/hosted_retirement_recovery.rs"),
        )

    receipt = Path("crates/astrid-storage/src/engine/durable/group/receipt.rs")
    for label, original, weaker in [
        ("submitter binding", "final(queue)@ == old(queue)@.push(Self {transaction,receipt:*receipt,observer})", "final(queue).len() == old(queue).len()+1"),
        ("leader election", "lead == !*old(active)", "true"),
        ("leader ownership", "*final(active), lead ==", "true, lead =="),
        ("FIFO drain", "batch@ == old(queue)@", "batch.len() == old(queue).len()"),
        ("drained queue", "final(queue)@ == Seq::<Self>::empty()", "true"),
        ("successor receipt", "out == if queue.len() == 0 {None} else {Some(queue@[0].receipt)}", "out.is_some() == (queue.len() > 0)"),
        ("successor election", "*final(active) == (queue.len() > 0 && *old(active))", "true"),
        ("departing entry", "out.0 == if owns_front && old(queue).len() > 0 {Some(old(queue)@[0])} else {None}", "true"),
        ("handoff survivors", "final(queue)@ == if owns_front && old(queue).len() > 0 {old(queue)@.skip(1)} else {old(queue)@}", "true"),
        ("handoff recipient", "out.1 == if final(queue).len() > 0 {Some(final(queue)@[0].receipt)} else {None}", "true"),
        ("handoff availability", "*final(active) == (final(queue).len() > 0)", "true"),
        ("prepared receipt", "a.receipt == self.receipt && a.observer == self.observer &&", "a.observer == self.observer &&"),
        ("prepared observer", "a.receipt == self.receipt && a.observer == self.observer &&", "a.receipt == self.receipt &&"),
        ("prepared transaction", "prepare.ensures((self.transaction,&self.observer),Ok(a.prepared))", "true"),
        ("rejected receipt", "receipt == self.receipt && prepare.ensures", "prepare.ensures"),
        ("rejected transaction", "receipt == self.receipt && prepare.ensures((self.transaction,&self.observer),Err(e))", "receipt == self.receipt"),
        ("published outcome", "#[trigger] publish.ensures((self.prepared,),(next,out)) &&", "true &&"),
        ("published receipt", "final(done)@ == old(done)@.push((self.receipt,Ok(out)))", "final(done)@.len() == old(done)@.len()+1"),
        ("failed receipt", "final(done)@ == old(done)@.push((self.receipt,Err(error)))", "final(done)@.len() == old(done)@.len()+1"),
        ("first completion", "*final(self) == if notify {Self::Ready(result)} else {*old(self)}", "true"),
        ("wake eligibility", "notify == (*old(self) is Waiting || *old(self) is Promoted)", "true"),
        ("promotion", "*final(self) == if notify {Self::Promoted} else {*old(self)}", "true"),
        ("leadership wake", "notify == (*old(self) is Waiting),", "true,"),
        ("poll result", "out == match *old(self)", "true || out == match *old(self)"),
        ("terminal state", "*final(self) == if *old(self) is Ready || *old(self) is Consumed {Self::Consumed} else {Self::Waiting}", "true"),
        ("batch identity", "ensures final(sink).sent() == old(sink).sent() + batch@", "ensures final(sink).sent().len() == old(sink).sent().len() + batch.len()"),
    ]:
        yield (
            f"group receipt loses {label}", receipt,
            lambda s, a=original, b=weaker: replace_once(s, a, b), Path("verification/hosted_kv_model.rs"),
        )
    for label, original, weaker in [
        ("submitter", "r.0==entries[i].receipt", "true"),
        ("state transition", "publish.ensures((states[i],entries[i].prepared),(states[i+1],value))", "true"),
        ("final writer", "states.last()==last,", "true,"),
        ("first error", "e==error} else {unavailable.ensures((),e)})\n        },\n{", "true} else {unavailable.ensures((),e)})\n        },\n{"),
        ("peer error", "e==error} else {unavailable.ensures((),e)})\n        },\n{", "e==error} else {true})\n        },\n{"),
    ]:
        yield (
            f"published group loses {label}", receipt,
            lambda s, a=original, b=weaker: replace_once(s, a, b), Path("verification/hosted_kv_model.rs"),
        )
    transition = Path("crates/astrid-storage/src/engine/durable/root_transition.rs")
    for label, clause in [
        ("earlier roots", "final(pending)@.drop_last()==old(pending)@"),
        ("accepted journal bytes", "kept.3@==submitted.3@"),
        ("folded payload", "bytes@==self.binding().3@"),
    ]:
        yield (
            f"retained WAL fold loses {label}", transition,
            lambda s, a=clause: replace_once(s, a, "true"), Path("verification/hosted_live_checkpoint.rs"),
        )
    for label, clause in [
        ("writer map", "final(writer)@ == old(writer)@.insert(self.binding().0,self.binding().2),"),
        ("visible receipt", "visible.ensures((&self.binding().0,self.binding().2,&result.1),()),"),
        ("writer invariant", "result.0 == self.binding().2, btree_map_inv(final(writer)),"),
    ]:
        weaker = "result.0 == self.binding().2," if label == "writer invariant" else ""
        yield (
            f"root publication loses {label}", transition,
            lambda s, a=clause, b=weaker: replace_once(s, a, b), Path("verification/hosted_kv_model.rs"),
        )
    yield (
        "durable root outcome can acknowledge the predecessor", transition,
        lambda s: replace_once(
            s, "CommitOutcome::published(root,objects_inserted)",
            "CommitOutcome::published(self.expected.unwrap_or(root),objects_inserted)",
        ),
    )
    yield (
        "durable root outcome loses the acknowledged root", transition,
        lambda s: replace_once(
            s, "out.0.binding() == (self.binding().2,objects_inserted)",
            "out.0.binding().1 == objects_inserted",
        ),
        Path("verification/hosted_acknowledged_root.rs"),
    )
    live = Path("verification/hosted_live_checkpoint.rs")
    for label, source, clause in [
        ("checkpoint prefix", live, "final(file).image().take(old(file).image().len() as int)==old(file).image()"),
        ("frame at end of file", live, "rows@.last().offset as int+crate::arena_frame::WIDTH+rows@.last().payload_len==final(file).image().len()"),
        ("encoded transition", transition, "                    bytes@==super::journal_transition::wire(n@,scheme,prior,next)"),
        ("selected owner and roots", transition, "(owner,prior,next)==self.binding()"),
    ]:
        yield (
            f"cold live checkpoint loses {label}", source,
            lambda s, a=clause: replace_once(s, a, "true"), live,
        )
    cold_scan = Path("verification/hosted_cold_journal.rs")
    for label, clause, weaker in [
        ("next checkpoint certificate", "certified(first,earlier+checkpoint_rows(transitions,names,locs),image,names,scheme,limit,hash)", "true"),
        ("complete recovered table", "table@==prefix(rows,rows.len()) &&", "true &&"),
        ("every predecessor admission", "prefix(rows,rows.len()) && consecutive(rows,rows.len()),", "prefix(rows,rows.len()),"),
        ("located failure", "failed::<R,P>(rows,old(reader).image(),old(reader).target(),at,e)", "true"),
        ("snapshot-rooted history", "snapshot::matches_history(img@,rows,table@)", "true"),
        ("snapshot transition refusal", "snapshot::transition_failure::<P,R>(img@,rows,old(reader).image(),old(reader).target(),at,e)", "true"),
        ("snapshot read refusal", "snapshot::read_failure::<R,P>(img@,old(reader).image(),old(reader).target(),e)", "true"),
    ]:
        yield (
            f"whole journal scan loses {label}", cold_scan,
            lambda s, a=clause, b=weaker: replace_once(s, a, b), live,
        )
    native = Path("verification/hosted_native_checkpoint.rs")
    for label, clause, defect in [
        ("length field", "image.subrange(at as int+12,at as int+20))==body.len()", "image.subrange(at as int+11,at as int+19))==body.len()"),
        ("payload start", "image.subrange(at as int+52,at as int+52+body.len())==body,", "image.subrange(at as int+51,at as int+51+body.len())==body,"),
        ("owner bytes", "bytes.subrange(8,at)==name", "bytes.subrange(7,at-1)==name"),
        ("expected predecessor", "Some(r)=>Some(wire_root(r)),None=>None", "Some(_)=>None,None=>None"),
    ]:
        yield (
            f"native checkpoint loses {label}", native,
            lambda s, a=clause, b=defect: replace_once(s, a, b), native,
        )
    for label, source, clause, weaker, consumer in [
        ("decoder row correspondence", Path("crates/astrid-storage/src/engine/durable/journal_apply.rs"),
         "rows.len()==count && snapshot::matches_rows(rows@,wire)", "rows.len()==count", Path("verification/hosted_cold_snapshot.rs")),
        ("restored owner table", native, "Some(img)=>snapshot::matches_history(img@,rows,t@)", "Some(_)=>true", live),
        ("physical start", live, "open(&media,0u64)", "open(&media,end)", live),
    ]:
        yield (
            f"native compacted checkpoint loses {label}", source,
            lambda s, a=clause, b=weaker: replace_once(s, a, b), consumer,
        )
    barrier = Path("verification/hosted_recovery_barrier.rs")
    frontier = Path("crates/astrid-storage/src/engine/durable/frontier.rs")
    for label, source, clause, weaker, consumer in [
        ("retirement evidence", barrier, "out matches Ok(Err(e)) ==> retirement_refused(initial,rewind,e)", "true", live),
        ("canonical sync refusal", barrier, "out matches Err(e) ==> fold_refused(initial,arena,representations,roots,volume,e)", "true", live),
        ("stable image at final file sync", frontier, "drained.canonical_stable()==old(sink).canonical_stable() && drained.file_image()",
         "drained.file_image()", barrier),
        ("truncate length", barrier, "resize_buffered(&mut s,0)?", "resize_buffered(&mut s,1)?", barrier),
        ("resize error source", frontier, "out matches Err(e) ==> old(self).resize_error(length,e)", "true", frontier),
    ]:
        yield (
            f"interrupted live checkpoint loses {label}", source,
            lambda s, a=clause, b=weaker: replace_once(s, a, b), consumer,
        )
    cold_snapshot = Path("verification/hosted_cold_snapshot.rs")
    for label, clause, consumer in [
        ("writer rows", "snapshot::matches_rows(roots@,img@.wire)", cold_snapshot),
        ("writer owners", "img@.keys==keys", cold_snapshot),
        ("physical record tag", "image[60]==snapshot::RECORD,", cold_scan),
    ]:
        weaker = "true," if clause.endswith(",") else "true"
        yield (
            f"checkpoint snapshot loses {label}", cold_snapshot,
            lambda s, a=clause, b=weaker: replace_once(s, a, b), consumer,
        )
    yield (
        "whole journal scan skips earlier checkpoints", live,
        lambda s: replace_once(s, "open(&media,0)", "open(&media,start)"),
        live,
    )
    yield from storage_projection.consumer_defects()
    materializer = Path("crates/astrid-storage/src/engine/durable/closure_load.rs")
    for label, clause, weaker in [
        ("commit admission", "rows@[i].1.contents().0 is Commit,", "true,"),
        ("reported kind", "rows@[i].1.contents().0 == kind,", "true,"),
        ("root absence", "Err(CommitError::Missing) => forall|i:int| 0 <= i < rows.len() ==> #[trigger] rows@[i].0 != root", "Err(CommitError::Missing) => true"),
        ("row order", "&&& in_id_order(row_ids(rows@))", "&&& true"),
        ("root membership", "&&& walk::closed(root,Set::empty(),graph,ids)", "&&& true"),
        ("minimality", "==> ids.subset_of(nodes)", "==> true"),
        ("acyclicity", "rank.dom() == ids && #[trigger] walk::ranked(graph,Set::empty(),rank)", "rank.dom() == ids"),
        ("record contents", "(#[trigger] rows@[i]).1.contents() == table@[rows@[i].0].contents()\n", "true\n"),
        ("missing identity", "id == e && !table@.contains_key(id)", "!table@.contains_key(id)"),
        ("cycle evidence", "=> walk::reaches(Preload(table).edges(),Set::empty(),id,id) &&", "=> true &&"),
    ]:
        yield (
            f"recovery materializer loses {label}", materializer,
            lambda s, a=clause, b=weaker: replace_once(s, a, b), Path("verification/hosted_closure_model.rs"),
        )
    append = Path("crates/astrid-storage/src/engine/durable/arena_frame.rs")
    readback = Path("verification/hosted_arena_append.rs")
    closure = Path("crates/astrid-storage/src/engine/durable/recovered_closure.rs")
    for label, clause, weaker in [
        ("load binding", "Ok(()) => exists|rows:Vec<(K,R)>| #[trigger] load.ensures((commit,offset),Ok(rows)) &&", "Ok(()) => exists|rows:Vec<(K,R)>|"),
        ("validation binding", "validate.ensures((&rows,commit,offset),Ok(())) &&", "true &&"),
        ("accepted IDs", "final(known)@ == old(known)@.union(ids(rows@))", "true"),
        ("failed collection", "Err(e) => final(known)@ == old(known)@ &&", "Err(e) =>"),
        ("load error", "load.ensures((commit,offset),Err(e)) ||", "true ||"),
        ("validation error", "&& validate.ensures((&rows,commit,offset),Err(e))", "&& true"),
    ]:
        yield (
            f"recovered closure loses {label}", closure,
            lambda s, a=clause, b=weaker: replace_once(s, a, b), Path("verification/hosted_recovery_barrier.rs"),
        )
    for label, clause, weaker in [
        ("owner coverage", "entries.to_set() == history@.kv_pairs() && entries.len() == history.len() &&", "entries.len() == history.len() &&"),
        ("owner validation", "forall|i:int| 0 <= i < entries.len() ==> #[trigger] accepted(entries[i].1,sets[i],load,validate)", "true"),
        ("object coverage", "known.contains(k) == #[trigger] recorded(sets,k)", "known.contains(k) ==> #[trigger] recorded(sets,k)"),
        ("object origin", "known.contains(k) == #[trigger] recorded(sets,k)", "known.contains(k) <== #[trigger] recorded(sets,k)"),
        ("error origin", "Err(e) => exists|p:P| #[trigger] history@.contains_key(p)", "Err(e) => true || exists|p:P| #[trigger] history@.contains_key(p)"),
    ]:
        yield (
            f"recovered closure loses {label}", closure,
            lambda s, a=clause, b=weaker: replace_once(s, a, b), Path("verification/hosted_recovery_barrier.rs"),
        )
    barrier = Path("crates/astrid-storage/src/engine/durable/recovery_barrier.rs")
    for label, clause in [
        ("arena receipt", "#[trigger] arena.ensures((initial,),Ok(a)) &&\n            #[trigger] representations"),
        ("representation receipt", "#[trigger] representations.ensures((a,),Ok(r)) && #[trigger] roots"),
        ("root journal receipt", "#[trigger] roots.ensures((r,),Ok(j)) &&\n            volume"),
        ("volume receipt", "volume.ensures((j,),Ok(stable.wal()))"),
    ]:
        # Leave every existential witness in a valid trigger after dropping its callback relation.
        if label == "volume receipt":
            replacement = "true"
        else:
            start, suffix = clause.split(" &&", 1)
            replacement = f"(#[trigger] {start.removeprefix('#[trigger] ')} || true) &&{suffix}"
        yield (
            f"live WAL checkpoint loses {label}", barrier,
            lambda s, a=clause, b=replacement: replace_once(s, a, b), Path("verification/hosted_recovery_barrier.rs"),
        )
    for label, clause, weaker in [
        ("WAL identity", "stable.wal() == wal", "true"),
        ("handoff result", "ensures finish.ensures((self.wal(),),value)", "ensures true"),
        ("represented order", "final(files).calls() == all && (old(files).volume_id().is_none() ==> final(files).durable() == both.insert", "(old(files).volume_id().is_none() ==> final(files).durable() == both.insert"),
        ("unrepresented order", "final(files).calls() == roots && (old(files).volume_id().is_none() ==> final(files).durable() == both", "(old(files).volume_id().is_none() ==> final(files).durable() == both"),
        ("represented images", "final(files).durable() == both.insert(x,old(files).pending()[x])", "true"),
        ("unrepresented images", "final(files).durable() == both)}", "true)}"),
        ("arena failure", "Err(Error::Arena(_)) => final(files).calls() == arena", "Err(Error::Arena(_)) => true"),
        ("roots failure", "Err(Error::Roots(_)) => final(files).calls() == roots", "Err(Error::Roots(_)) => true"),
        ("representations failure", "old(files).has_representations() && final(files).calls() == all", "true"),
    ]:
        yield (
            f"recovery barrier loses {label}", barrier,
            lambda s, a=clause, b=weaker: replace_once(s, a, b), Path("verification/hosted_recovery_barrier.rs"),
        )
    repair = Path("crates/astrid-storage/src/engine/durable/frame_repair.rs")
    for label, clause, weaker in [
        ("committed protection", "w.protected == end && w.restore_cursor", "w.restore_cursor"),
        ("live protection", "w.protected == p && !w.restore_cursor", "!w.restore_cursor"),
        ("complete end", "n == next && offset < n", "offset < n"),
        ("oversize interior", "interior == (next <= end)", "true"),
        ("reject evidence", "(blocked || (probe && has_later::<M>(old(media).bytes(),offset,end,magic,limit)))", "true"),
        ("probe finding", "(probe ==> !has_later::<M>(old(media).bytes(),offset,end,magic,limit))", "true"),
        ("protected cutoff", "_ => !blocked &&", "_ => true &&"),
        ("resize failure", "Err(Error::Resize(_)) => final(media).calls() == prefix.push(Event::Resize(offset))", "Err(Error::Resize(_)) => true"),
        ("flush ordering", "_ => final(media).calls() == prefix.push(Event::Resize(offset)).push(Event::Flush)", "_ => true"),
        ("retained prefix", "final(media).bytes() == old(media).bytes().take(offset as int) &&", "true &&"),
        ("durable prefix", "final(media).durable() == final(media).bytes()", "true"),
    ]:
        yield (
            f"frame repair loses {label}", repair,
            lambda s, a=clause, b=weaker: replace_once(s, a, b), readback,
        )

    for label, clause, weaker in [
        ("frame domain", "ok == (bytes@.take(8) == magic@)", "true"),
        ("version refusal", "(out matches Err(HeaderError::Version)) == !current", "(out matches Err(HeaderError::Version)) ==> !current"),
        ("reserved bits", "(out matches Err(HeaderError::Reserved)) == (current && !clear)", "(out matches Err(HeaderError::Reserved)) ==> (current && !clear)"),
        ("declared length", "h.payload_len == vstd::bytes::spec_u64_from_le_bytes(bytes@.subrange(12,20))", "true"),
        ("saved checksum", "h.checksum@ == bytes@.subrange(20,52)", "true"),
        ("payload length", "(out matches Err(PayloadError::Length)) == (payload.len() != header.payload_len)", "(out matches Err(PayloadError::Length)) ==> (payload.len() != header.payload_len)"),
        ("accepted digest", "sum == header.checksum && hash.ensures", "hash.ensures"),
        ("hash arguments", "sum == header.checksum && hash.ensures((magic,header.payload_len,payload),sum)", "sum == header.checksum"),
        ("checksum refusal", "sum != header.checksum &&", "true &&"),
    ]:
        yield (
            f"physical frame loses {label}", append,
            lambda s, a=clause, b=weaker: replace_once(s, a, b), readback,
        )
