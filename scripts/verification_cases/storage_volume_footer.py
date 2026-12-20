"""Hosted volume footer encoding, admission, and replay mutations."""

from pathlib import Path

from .common import replace_once


def consumer_defects():
    footer = Path("crates/astrid-storage/src/volume/hosted/footer.rs")
    record = Path("crates/astrid-storage/src/volume/hosted/footer/record.rs")
    yield (
        "volume recovery header decodes a fixed operation instead of the record tag",
        record,
        lambda s: replace_once(s, "Operation::decode(fields.1)", "Operation::decode(1)"),
    )
    yield (
        "volume record name decoder substitutes a different portable name for the framed name",
        record,
        lambda s: replace_once(s, "decode_region_text(&bytes,invalid_utf8,invalid_name)", 'decode_region_text(b"other",invalid_utf8,invalid_name)'),
    )
    yield (
        "volume header materialization substitutes the physical record length",
        record,
        lambda s: replace_once(s, "start:span.start,total_len:span.total,sequence:fields.0", "start:span.start,total_len:0,sequence:fields.0"),
    )
    yield (
        "volume framed header reads from a different offset",
        record,
        lambda s: replace_once(s, "let fixed=read_fixed_record(media,offset)?;", "let fixed=read_fixed_record(media,0)?;"),
    )
    replay = Path("crates/astrid-storage/src/volume/hosted/footer/replay.rs")
    yield (
        "volume tail recovery substitutes the snapshot record length",
        replay,
        lambda s: replace_once(s, "finish_checkpoint(boundary,header.total_len,header.sequence,state,replay)", "finish_checkpoint(boundary,0,header.sequence,state,replay)"),
    )
    yield (
        "volume snapshot decoder substitutes a different header sequence",
        replay,
        lambda s: replace_once(s, "decode(payload,header.start,header.sequence)?", "decode(payload,header.start,0)?"),
    )
    yield (
        "volume checkpoint loader admits an empty commit as a snapshot",
        replay,
        lambda s: replace_once(s, "    if bytes.is_empty() { return Ok(None); }\n", ""),
    )
    yield (
        "volume checkpoint snapshot loses its selected header provenance",
        replay,
        lambda s: replace_once(s,
            "Ok(Some((header,bytes))) => read.ensures((media,offset,limit),Ok(Some(header)))",
            "Ok(Some((header,bytes))) => true"),
        Path("verification/hosted_volume_append_crash.rs"),
    )
    yield (
        "volume checkpoint loader reads beyond the selected durable limit",
        replay,
        lambda s: replace_once(s, "read(media,offset,limit)?", "read(media,offset,u64::MAX)?"),
    )
    yield (
        "cold volume repair truncates to a different length",
        footer,
        lambda s: replace_once(s, "    let shortened=truncate(backing,length)?;",
                               "    let shortened=truncate(backing,0)?;"),
    )
    yield (
        "volume confirmation loses the error boundary of its final backing flush",
        footer,
        lambda s: replace_once(s,
            "|| (prepare.ensures((backing,),Ok(())) && flush.ensures((backing,),Err(error)))",
            "|| prepare.ensures((backing,),Ok(()))"),
        Path("verification/hosted_volume_append_crash.rs"),
    )
    yield (
        "volume recovery probes the beginning instead of the footer at EOF",
        footer,
        lambda s: replace_once(s, "    load(offset,physical_len)", "    load(0,physical_len)"),
    )
    yield (
        "volume begins writing the footer before flushing its records",
        footer,
        lambda s: replace_once(s,
            "    let persisted=barrier(backing);\n    persisted?;\n"
            "    assert(barrier.ensures((backing,),Ok(())));\n",
            ""),
    )
    yield (
        "volume acknowledges the footer without flushing the prepared file",
        footer,
        lambda s: replace_once(s, "    state.confirm(backing,flush)", "    Ok(())"),
    )
    yield (
        "volume footer decodes a checkpoint at a different offset",
        footer,
        lambda s: replace_once(s, "    let value=decode(boundary.checkpoint,header,payload)?;",
                               "    let value=decode(boundary.end,header,payload)?;"),
    )
    for label, old, new in [
        ("position", " || boundary.end!=offset", ""),
        ("checkpoint extent", " || boundary.checkpoint>=boundary.end", ""),
        ("checksum", "footer[32..]!=digest || ", ""),
        ("published frontier sequence", "write(sink,boundary,hash)", "write(sink,&Boundary {checkpoint:boundary.checkpoint,end:boundary.end,sequence:0},hash)"),
        ("write position", "sink.seek_to(boundary.end)?;", "sink.seek_to(0)?;"),
        ("written checksum", "let result=sink.write_bytes(&digest);", "let result=sink.write_bytes(&prefix);"),
        ("flush failure", "flush(backing)?;", "let _=flush(backing);"),
        ("read offset", "let bytes=read_at(offset)?;", "let bytes=read_at(0)?;"),
        ("tail sequence", "if observed!=previous.saturating_add(1) {\n        return Err(TailError::Sequence);", "if observed<previous.saturating_add(1) {\n        return Err(TailError::Sequence);"),
        ("tail extent", "if end>limit {", "if end<limit {"),
        ("tail snapshot refusal", "Some(bytes) if commits && !bytes.is_empty()", "Some(bytes) if !commits && !bytes.is_empty()"),
    ]:
        yield (
            f"hosted volume footer loses {label}", footer,
            lambda s, a=old, b=new: replace_once(s, a, b),
        )
    yield (
        "hosted volume tail erases the verification provenance",
        Path("crates/astrid-storage/src/volume/hosted/footer.rs"),
        lambda s: replace_once(s, "Ok((receipt,payload))=>verify.ensures((record,),Ok(receipt)) && load.ensures",
                               "Ok((receipt,payload))=>load.ensures"),
        Path("crates/astrid-storage/src/volume/hosted/footer/replay.rs"),
    )
    yield (
        "hosted volume tail publishes its predecessor without applying the record",
        Path("crates/astrid-storage/src/volume/hosted/footer/replay.rs"),
        lambda s: replace_once(s, "let result=match apply(state,record,receipt,payload) {\n        Ok(result)=>result, Err(error)=>return Err(AuthenticatedReplayError::Apply(error)),\n    };",
                               "let result=state;"),
    )
