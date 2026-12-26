"""Verification mutations for acknowledged WAL publication and replay."""

from pathlib import Path

from .common import replace_once


def consumer_defects():
    yield (
        "retained WAL replay reads from the wrong physical offset",
        Path("verification/hosted_committed_wal_root.rs"),
        lambda s: replace_once(
            s,
            "    crate::positional_read::exact(media,0,buffer.as_mut_slice()).ok()?;",
            "    crate::positional_read::exact(media,1,buffer.as_mut_slice()).ok()?;",
        ),
    )
    yield (
        "WAL recovery accepts a mismatched opened handle",
        Path("crates/astrid-storage/src/engine/durable/frontier.rs"),
        lambda s: replace_once(s, "Ok(false)=>Err(WalBindingError::Changed),", "Ok(false)=>Ok(wal),"),
    )
    yield (
        "WAL append drops the physical record bytes",
        Path("crates/astrid-storage/src/engine/durable/frontier.rs"),
        lambda s: replace_once(s, "match sink.append_record(record) {",
            "match sink.append_record(&[]) {"),
    )
    yield (
        "WAL group sync releases descriptors after a count mismatch",
        Path("crates/astrid-storage/src/engine/durable/frontier.rs"),
        lambda s: replace_once(s, "if usize::try_from(count).ok()!=Some(descriptors.len()) || descriptors.len()!=accepted {",
            "if false {"),
    )
    yield (
        "shared WAL descriptor drops the physical frame length",
        Path("crates/astrid-storage/src/engine/durable/wal/commit_wire.rs"),
        lambda s: replace_once(s, "{ Self {begin,offset,length,marker} }", "{ Self {begin,offset,length:0,marker} }"),
    )
    yield (
        "commit release drops its paired WAL descriptor",
        Path("crates/astrid-storage/src/engine/durable/group/receipt.rs"),
        lambda s: replace_once(s, "prepared:(entry.prepared,descriptor)", "prepared:(entry.prepared,None)"),
    )
    yield (
        "WAL root acknowledgement omits the durably published descriptor",
        Path("verification/hosted_wal_prepared_batch.rs"),
        lambda s: replace_once(s,
            "Acknowledged::new(outcome,Some(publication.group.descriptor))",
            "Acknowledged::new(outcome,None)"),
    )
    yield (
        "flushed WAL publication substitutes Begin for its physical Commit offset",
        Path("verification/hosted_wal_batch_writer.rs"),
        lambda s: replace_once(s, "base,base+commit_at as u64,", "base,base,"),
    )
    yield (
        "durable acknowledgement discards WAL publication",
        Path("crates/astrid-storage/src/engine/commit_outcome.rs"),
        lambda s: replace_once(s, "{ Self { outcome, publication } }", "{ Self { outcome, publication:None } }"),
    )

    yield (
        "WAL descriptor uses the Commit offset as the transaction start",
        Path("crates/astrid-storage/src/engine/durable/wal/commit_wire.rs"),
        lambda s: replace_once(s, "{ (self.begin,self.offset.checked_add(self.length),self.marker) }",
            "{ (self.offset,self.offset.checked_add(self.length),self.marker) }"),
    )

    yield (
        "WAL scanner reads its payload from the header position",
        Path("verification/hosted_wal_physical_model.rs"),
        lambda s: replace_once(s,
            "read_payload_at(&mut source,start as u64,",
            "read_payload_at(&mut source,at as u64,"),
    )

    yield (
        "WAL seek accepts a provider's different restored position",
        Path("crates/astrid-storage/src/engine/durable/wal/read_buffer.rs"),
        lambda s: replace_once(s, "{ actual==expected }", "{ let _position=actual; let _requested=expected; true }"),
    )

    member = Path("verification/hosted_committed_wal_root.rs")
    yield (
        "acknowledged WAL replay reads the prefix from the wrong offset",
        member,
        lambda s: replace_once(s,
            "crate::positional_read::exact(media,0,buffer.as_mut_slice())",
            "crate::positional_read::exact(media,1,buffer.as_mut_slice())"),
    )
    for label, old, new in [
        ("transaction cursor", "scan_transaction(stream,start,limit,chunk_size", "scan_transaction(stream,0,limit,chunk_size"),
        ("publication media", "Ok(identify(*opened)==expected_media)",
         "Ok(identify(*opened)!=expected_media)"),
        ("publication start", "if start as u64 != publication.0 {return None;}",
         "if false {return None;}"),
        ("publication end", "if publication.1 != Some(scan.end as u64) {return None;}",
         "if false {return None;}"),
        ("publication marker", "if !scan.marker.matches_publication(&publication.2) {return None;}",
         "if false {return None;}"),
        ("released index", "replay_member(history,&scan,index,Ghost(stream@)", "replay_member(history,&scan,0,Ghost(stream@)"),
        ("start", "offset as u64,decoded,encoded", "r.next as u64,decoded,encoded"),
        ("bytes", "history,r.body,scheme", "history,&[],scheme"),
        ("application", "Some(resolve_and_fold(history,r.body,scheme,name,prior,next,offset as u64,decoded,encoded))",
         "Some(Replay::UnknownPrincipal)"),
    ]:
        yield (
            f"committed WAL member loses {label}", member,
            lambda s, a=old, b=new: replace_once(s, a, b), member,
        )
