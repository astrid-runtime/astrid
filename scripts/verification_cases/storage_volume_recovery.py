"""Proof checks for hosted volume publication, extent recovery and footers."""

from pathlib import Path

from .common import replace_once


def consumer_defects():
    yield (
        "volume rollback clears restore state without flushing the restored name",
        Path("crates/astrid-storage/src/volume/hosted/reclaim_cleanup.rs"),
        lambda s: replace_once(s, "        restore()?;\n        sync()?;\n", "        restore()?;\n"),
    )
    yield (
        "volume publication clears pending without syncing its active name",
        Path("crates/astrid-storage/src/volume/hosted/reclaim_region.rs"),
        lambda s: replace_once(s, "    sync()?;\n    cleanup()?;", "    cleanup()?;"),
    )
    yield (
        "volume recovery returns a promotion handle without checking the active path",
        Path("crates/astrid-storage/src/volume/hosted/reclaim_cleanup.rs"),
        lambda s: replace_once(
            s,
            "    match check_active(&file) {\n        Ok(_value)=>{ assert(_value==()); Ok(file) },"
            "\n        Err(error)=>Err(error),\n    }",
            "    Ok(file)",
        ),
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
        lambda s: replace_once(s, "    if row.start>=length || row.stop>length {\n",
                               "    if row.start>=length {\n"),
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
    yield (
        "volume reclaim installs a nonzero logical start",
        Path("crates/astrid-storage/src/volume/hosted/reclaim_region.rs"),
        lambda s: replace_once(s, "rows.insert(0,Extent{logical_end:length,physical_offset:at});",
                               "rows.insert(1,Extent{logical_end:length,physical_offset:at});"),
    )
    yield (
        "volume record prefix omits the header bytes",
        Path("crates/astrid-storage/src/volume/hosted/record/write.rs"),
        lambda s: replace_once(s, "file.write_prefix_bytes(header)?;",
                               "file.write_prefix_bytes(&[])?;"),
    )
    yield (
        "volume record checksum patch can extend beyond the header",
        Path("crates/astrid-storage/src/volume/hosted/reclaim_region.rs"),
        lambda s: replace_once(s, "Some(end) if end<=fixed=>start.checked_add(offset),",
                               "Some(_)=>start.checked_add(offset),"),
    )
    yield (
        "volume record checksum seeks past its confirmed slot",
        Path("crates/astrid-storage/src/volume/hosted/reclaim_region.rs"),
        lambda s: replace_once(s, "file.seek_checksum(at)?;",
                               "file.seek_checksum(at.saturating_add(1))?;"),
    )
    yield (
        "volume recovery cleanup skips active-name synchronization",
        Path("crates/astrid-storage/src/volume/hosted/reclaim_cleanup.rs"),
        lambda s: replace_once(
            s,
            "    match sync(file) {\n        Ok(_value)=>{ assert(_value==()); },\n"
            "        Err(error)=>return Err(CleanupError::BeforeRemoval(error)),\n    }\n",
            "",
        ),
    )
    yield (
        "volume recovery cleanup may replace the confirmed active image",
        Path("verification/hosted_reclaim_crash.rs"),
        lambda s: replace_once(s, "&& observed.active == confirmed.active",
                               "&& observed.active.complete()"),
    )
    yield (
        "volume replay accepts a duplicate create",
        Path("crates/astrid-storage/src/volume/hosted/recover/region_create.rs"),
        lambda s: replace_once(s, "    if regions.contains_key(&name) { return false; }\n", ""),
    )
    yield (
        "volume write replay shrinks an existing region",
        Path("crates/astrid-storage/src/volume/hosted/recover/region_create.rs"),
        lambda s: replace_once(s, "Some((end,old_length.max(end)))",
                               "Some((end,end))"),
    )
    yield (
        "volume first-write recovery substitutes its recorded physical offset",
        Path("crates/astrid-storage/src/volume/hosted/recover/region_create.rs"),
        lambda s: replace_once(s, "    install_reclaimed_extent(region,end,physical);",
                               "    install_reclaimed_extent(region,end,0);"),
    )
    yield (
        "volume cold replay installs a different physical offset",
        Path("crates/astrid-storage/src/volume/hosted/recover/region_create.rs"),
        lambda s: replace_once(s, "    install(start,end,payload.offset,length)",
                               "    install(start,end,0,length)"),
    )
    yield (
        "volume cold replay cannot find an existing region",
        Path("crates/astrid-storage/src/volume/hosted/recover/region_create.rs"),
        lambda s: replace_once(s, "    regions.get_mut(name)", "    None"),
    )
    yield (
        "volume snapshot replay accepts an extent beyond the physical image",
        Path("crates/astrid-storage/src/volume/hosted/recover/region_create.rs"),
        lambda s: replace_once(s, "Some(physical_end) => physical_end<=physical_limit,",
                               "Some(_physical_end) => true,"),
    )
    yield (
        "volume snapshot replay swaps the decoded logical and physical offsets",
        Path("crates/astrid-storage/src/volume/hosted/recover/region_create.rs"),
        lambda s: replace_once(s, "    Ok((start,end,physical))",
                               "    Ok((physical,end,start))"),
    )
    yield (
        "volume snapshot replay drops a decoded extent",
        Path("crates/astrid-storage/src/volume/hosted/recover/region_create.rs"),
        lambda s: replace_once(s,
            "        extents.insert(start,Extent {logical_end:end,physical_offset:physical});",
            ""),
    )
    yield (
        "volume snapshot catalogue accepts trailing bytes",
        Path("crates/astrid-storage/src/volume/hosted/recover/region_create.rs"),
        lambda s: replace_once(s,
            "    if position!=limit {\n        return Err(CatalogueError::TrailingBytes);\n    }\n",
            ""),
    )
    yield (
        "volume snapshot region header drops its decoded extent count",
        Path("crates/astrid-storage/src/volume/hosted/recover/region_create.rs"),
        lambda s: replace_once(s, "    Ok((length,count))", "    Ok((length,0))"),
    )
    yield (
        "volume snapshot region returns the initial cursor instead of its end",
        Path("crates/astrid-storage/src/volume/hosted/recover/region_create.rs"),
        lambda s: replace_once(s, "extents,next:cursor})", "extents,next:at})"),
    )
    yield (
        "volume snapshot catalogue substitutes a decoded region's logical length",
        Path("crates/astrid-storage/src/volume/hosted/recover/region_create.rs"),
        lambda s: replace_once(s, "        let value=build_region(region.length,region.extents);",
                               "        let value=build_region(0,region.extents);"),
    )
    yield (
        "volume legacy checkpoint restores a nonempty paged base limit",
        Path("crates/astrid-storage/src/volume/hosted/reclaim_region.rs"),
        lambda s: replace_once(s, "RegionState {length,extents,root:None,base_limit:0}",
                               "RegionState {length,extents,root:None,base_limit:1}"),
    )
    yield (
        "volume recovery accepts a decoded key with different name bytes",
        Path("crates/astrid-storage/src/volume/region_key.rs"),
        lambda s: replace_once(s, "        if left[i]!=right[i] { return false; }\n", ""),
    )
    yield (
        "volume recovery accepts an overlong two-byte UTF-8 scalar",
        Path("crates/astrid-storage/src/volume/region_key/utf8.rs"),
        lambda s: replace_once(s, "if code<0x80 { return None; }", "if code<0x7f { return None; }"),
    )
    yield (
        "volume recovery rejects a complete emitted metadata transaction",
        Path("crates/astrid-storage/src/volume/hosted/metadata_wire.rs"),
        lambda s: replace_once(s, "if cursor!=bytes.len() {", "if cursor==bytes.len() {"),
    )
    yield (
        "volume metadata admission allows transactions larger than the recovery bound",
        Path("crates/astrid-storage/src/volume/hosted/metadata_wire.rs"),
        lambda s: replace_once(s, "MAX_METADATA_MUTATIONS: usize = 1_024",
                               "MAX_METADATA_MUTATIONS: usize = 2_048"),
    )
    yield (
        "volume buffered append substitutes the name bytes for the payload",
        Path("crates/astrid-storage/src/volume/hosted/record/write.rs"),
        lambda s: replace_once(s, "match file.write_prefix_bytes(payload) {",
                               "match file.write_prefix_bytes(name) {"),
    )
    yield (
        "volume fixed header serializes the logical offset as the payload length",
        Path("crates/astrid-storage/src/volume/hosted/record/mod.rs"),
        lambda s: replace_once(s, "put(&mut header,35,&little_endian(payload_len));",
                               "put(&mut header,35,&little_endian(offset));"),
    )
    yield (
        "volume retained record authenticates bytes at the header rather than the payload",
        Path("crates/astrid-storage/src/volume/hosted/record/readback.rs"),
        lambda s: replace_once(s, "read_scan_payload(media,body,false,true,verify)",
                               "read_scan_payload(media,crate::hosted_volume_footer::PayloadSpan {offset:start,length:payload_len},false,true,verify)"),
    )
    yield (
        "volume footer crash retains only the pre-append record prefix",
        Path("verification/hosted_volume_append_crash.rs"),
        lambda s: replace_once(s, "AppendCut::WritingFooter=>retains_prefix(observed,records)",
                               "AppendCut::WritingFooter=>retains_prefix(observed,previous)"),
    )
    yield (
        "volume related prefix replay allows unrelated initial namespaces",
        Path("crates/astrid-storage/src/volume/hosted/footer/prefix.rs"),
        lambda s: replace_once(s, "        related(left_initial,right_initial),\n        forall|at",
                               "        forall|at"),
    )
    yield (
        "volume replayed namespace agreement permits mismatched initial regions",
        Path("crates/astrid-storage/src/volume/hosted/reclaim_region/overlay_replay.rs"),
        lambda s: replace_once(s,
                               "    requires namespaces_agree(before_left,before_right),\n        regions_agree(left,right),",
                               "    requires before_left.dom()==before_right.dom(),\n        regions_agree(left,right),"),
    )
    yield (
        "volume recovered region equality allows a changed base limit",
        Path("crates/astrid-storage/src/volume/hosted/reclaim_region/overlay_replay.rs"),
        lambda s: replace_once(s, "after_left.base_limit==before_left.base_limit, after_right.base_limit==before_right.base_limit,",
                               "after_left.base_limit==before_left.base_limit,"),
    )
    yield (
        "volume complete overlay selection admits unfiltered range rows",
        Path("crates/astrid-storage/src/volume/hosted/reclaim_region/overlay_replay.rs"),
        lambda s: replace_once(s,
            "        selected==observed.filter(|row:ReadExtent| row.start<write.stop && write.start<row.stop),",
            "        selected==observed,"),
    )
    yield (
        "volume overlay coverage allows the native range to omit its first key",
        Path("crates/astrid-storage/src/volume/hosted/reclaim_region/overlay_replay.rs"),
        lambda s: replace_once(s, "        observed==source.filter(|row:ReadExtent| first<=row.start<write.stop),",
                               "        observed==source.filter(|row:ReadExtent| first<row.start<write.stop),"),
    )
    yield (
        "volume bounded overlay filter drops a scanned row",
        Path("crates/astrid-storage/src/volume/hosted/reclaim_region/overlay_replay.rs"),
        lambda s: replace_once(s, "        push_overlap(&mut selected,row,write.start,write.stop);\n", ""),
    )
    yield (
        "volume bounded overlay scan permits skipping the overlapping predecessor",
        Path("crates/astrid-storage/src/volume/hosted/reclaim_region/overlay_replay.rs"),
        lambda s: s.replace("        first==if previous>=0 && source[previous].stop>write.start {source[previous].start} else {write.start},",
                            "        first==write.start,", 1),
    )
    yield (
        "volume overlay agreement permits an incomplete overlap selection",
        Path("crates/astrid-storage/src/volume/hosted/reclaim_region/overlay_replay.rs"),
        lambda s: replace_once(s, "    requires selects_write_overlaps(map,write,left), selects_write_overlaps(map,write,right),",
                               "    requires selects_write_overlaps(map,write,left),"),
    )
    yield (
        "volume retained write installation comparison permits different physical starts",
        Path("verification/hosted_volume_append_crash.rs"),
        lambda s: replace_once(s, "    requires left.offset==right.offset, left.length==right.length,",
                               "    requires left.length==right.length,"),
    )
    yield (
        "volume streamed replay comparison permits a different physical interval",
        Path("crates/astrid-storage/src/volume/hosted/footer/record.rs"),
        lambda s: replace_once(s,
            "        RecordSpan::payload.ensures((&right_span,),right_body),\n        final_hash_prefix(left",
            "        final_hash_prefix(left"),
    )
    yield (
        "volume replay record comparison drops the right header-to-payload binding",
        Path("crates/astrid-storage/src/volume/hosted/footer/record.rs"),
        lambda s: replace_once(s, "        RecordSpan::payload.ensures((&right_span,),right_body),\n        read_selected_payload.ensures((left",
                               "        read_selected_payload.ensures((left"),
    )
    yield (
        "volume retained payload comparison omits the equal-prefix premise",
        Path("crates/astrid-storage/src/volume/hosted/footer/record.rs"),
        lambda s: replace_once(s,
            "        left.image().take(end as int)==right.image().take(end as int),\n        span.offset as int+span.length<=end,",
            "        span.offset as int+span.length<=end,"),
    )
    yield (
        "volume composed barriered recovery reports the previous frontier",
        Path("crates/astrid-storage/src/volume/hosted/record/readback.rs"),
        lambda s: replace_once(s, "            Ok(Some((state,frontier,recovered)))",
                               "            Ok(Some((state,(start,0),recovered)))"),
    )
    yield (
        "volume fallback scans the barriered record without checking the replay sequence",
        Path("verification/hosted_volume_append_crash.rs"),
        lambda s: replace_once(s, "    if expected!=previous.saturating_add(1) { return Ok(None); }\n", ""),
    )
    yield (
        "volume fallback retains the old committed frontier after applying a barriered Commit",
        Path("crates/astrid-storage/src/volume/hosted/record/readback.rs"),
        lambda s: replace_once(s, "advance_commit_frontier(committed,progress,true)",
                               "advance_commit_frontier(committed,progress,false)"),
    )
    yield (
        "volume fallback reads the barriered record at a different offset",
        Path("verification/hosted_volume_append_crash.rs"),
        lambda s: replace_once(s, "let fixed=crate::hosted_volume_footer::read_fixed_record(media,offset)?;",
                               "let fixed=crate::hosted_volume_footer::read_fixed_record(media,0)?;"),
    )
    yield (
        "volume retained Commit application drops the record barrier requirement",
        Path("crates/astrid-storage/src/volume/hosted/record/readback.rs"),
        lambda s: s.replace("        !(cut@ is WritingRecord), start==previous@.len(),",
                            "        start==previous@.len(),", 1),
    )
    yield (
        "volume append cut claims that an unbarriered new record is retained",
        Path("verification/hosted_volume_append_crash.rs"),
        lambda s: replace_once(s,
            "|| (!(cut is WritingRecord) && selected_start==previous.len() && selected==new_record),",
            "|| (selected_start==previous.len() && selected==new_record),"),
    )
    yield (
        "volume retained paged witness drops authenticated payload equality",
        Path("crates/astrid-storage/src/volume/hosted/record/readback.rs"),
        lambda s: replace_once(s, "            recovered@==payload@ && bytes@==recovered@\n            && verify.ensures",
                               "            bytes@==recovered@\n            && verify.ensures"),
    )
    yield (
        "volume snapshot dispatch substitutes the paged Commit sequence",
        Path("crates/astrid-storage/src/volume/hosted/recover/paged_catalogue.rs"),
        lambda s: replace_once(s, "        decode_paged(payload,offset,sequence)",
                               "        decode_paged(payload,offset,0)"),
    )
    yield (
        "volume paged namespace validates the catalogue against a different Commit",
        Path("crates/astrid-storage/src/volume/hosted/recover/paged_catalogue.rs"),
        lambda s: replace_once(s, "    validate(catalogue,offset,sequence)", "    validate(catalogue,0,sequence)"),
    )
    yield (
        "volume paged region constructor drops its validated root",
        Path("crates/astrid-storage/src/volume/hosted/recover/paged_catalogue.rs"),
        lambda s: replace_once(s, "Ok(construct(length,root))", "Ok(construct(length,None))"),
    )
    yield (
        "volume paged checkpoint accepts a tree with a mismatching leaf count",
        Path("crates/astrid-storage/src/volume/hosted/extent_index/checkpoint_wire.rs"),
        lambda s: replace_once(s, "    if count!=expected { return Err(TreeCountError::Mismatch); }\n", ""),
    )
    yield (
        "volume referenced page loads before its envelope is admitted",
        Path("crates/astrid-storage/src/volume/hosted/extent_index/checkpoint_wire.rs"),
        lambda s: replace_once(s,
            "    let admission=admit(header);\n    admission?;\n    assert(admit.ensures((header,),Ok(())));\n    let loaded=read(header);",
            "    let loaded=read(header);\n    let admission=admit(header);\n    admission?;\n    assert(admit.ensures((header,),Ok(())));"),
    )
    yield (
        "volume index page envelope accepts a nonzero logical offset",
        Path("crates/astrid-storage/src/volume/hosted/operation.rs"),
        lambda s: replace_once(s, "&& logical_offset==0 && payload_length==page_length\n        && identical_journal_bytes",
                               "&& payload_length==page_length\n        && identical_journal_bytes"),
    )
    yield (
        "volume page reference constructor receives a substituted sequence",
        Path("crates/astrid-storage/src/volume/hosted/extent_index/checkpoint_wire.rs"),
        lambda s: replace_once(s, "match construct(fields) {",
                               "match construct(ReferenceFields { sequence:0,..fields }) {"),
    )
    yield (
        "volume paged catalogue admits a root past its region length",
        Path("crates/astrid-storage/src/volume/hosted/extent_index/checkpoint_wire.rs"),
        lambda s: replace_once(s, "    if root_end>region_length { return Err(CatalogueRootError::Range); }\n", ""),
    )
    yield (
        "volume paged catalogue row discards its root reference",
        Path("crates/astrid-storage/src/volume/hosted/extent_index/checkpoint_wire.rs"),
        lambda s: replace_once(s, "CatalogueRow { name,length,root,end:cursor }",
                               "CatalogueRow { name,length,root:None,end:cursor }"),
    )
    yield (
        "volume paged checkpoint releases a catalogue with unconsumed bytes",
        Path("crates/astrid-storage/src/volume/hosted/extent_index/checkpoint_wire.rs"),
        lambda s: replace_once(s, "    if cursor!=end { return Ok(None); }\n", ""),
    )
    yield (
        "volume paged checkpoint reads the catalogue count from the wrong position",
        Path("crates/astrid-storage/src/volume/hosted/extent_index/checkpoint_wire.rs"),
        lambda s: replace_once(s, "let mut cursor=8;", "let mut cursor=7;"),
    )
    yield (
        "volume checkpoint marker comparison ignores the final byte",
        Path("crates/astrid-storage/src/volume/hosted/footer/replay.rs"),
        lambda s: replace_once(s, "identical_journal_bytes(prefix,marker)",
                               "identical_journal_bytes(&prefix[..7],&marker[..7])"),
    )
    yield (
        "volume scan records the snapshot end as its starting address",
        Path("crates/astrid-storage/src/volume/hosted/footer/replay.rs"),
        lambda s: replace_once(s, "(classify(bytes),start,end)", "(classify(bytes),end,end)"),
    )
    yield (
        "volume fallback decodes a commit snapshot at the wrong record offset",
        Path("crates/astrid-storage/src/volume/hosted/footer/replay.rs"),
        lambda s: replace_once(s, "*current=decode(bytes,offset,sequence)?;",
                               "*current=decode(bytes,0,sequence)?;"),
    )
    yield (
        "volume terminal commit substitutes the initial namespace for its predecessor",
        Path("crates/astrid-storage/src/volume/hosted/footer/prefix.rs"),
        lambda s: replace_once(s, "terminal=Some((offset,record,length,old_state));",
                               "terminal=Some((offset,record,length,initial));"),
    )
    yield (
        "volume committed prefix accepts a terminal operation other than Commit",
        Path("crates/astrid-storage/src/volume/hosted/footer/prefix.rs"),
        lambda s: replace_once(s, "            if !committed {\n                return Err(PrefixError::Terminal);\n            }\n", ""),
    )
    yield (
        "volume retained commit applies the snapshot at a different address",
        Path("crates/astrid-storage/src/volume/hosted/record/readback.rs"),
        lambda s: replace_once(s, "current,Some(bytes),record.start,record.sequence,decode",
                               "current,Some(bytes),0,record.sequence,decode"),
    )
    yield (
        "volume retained commit readback substitutes a decoded logical offset",
        Path("crates/astrid-storage/src/volume/hosted/record/readback.rs"),
        lambda s: replace_once(s, "logical_offset:fields.2,",
                               "logical_offset:1,"),
    )
    yield (
        "volume recovery admits a commit at a nonzero logical offset",
        Path("crates/astrid-storage/src/volume/hosted/operation.rs"),
        lambda s: replace_once(s, " || logical_offset!=0 {",
                               " {"),
    )
    yield (
        "volume checkpoint tail accepts a write without checksum evidence",
        Path("crates/astrid-storage/src/volume/hosted/footer/record.rs"),
        lambda s: replace_once(s, "(true,None)=>Err(TailWriteSpanError::Missing),",
                               "(true,None)=>Ok(None),"),
    )
    yield (
        "volume streamed validation returns a different authenticated interval",
        Path("crates/astrid-storage/src/volume/hosted/footer/record.rs"),
        lambda s: replace_once(s, "Ok(AuthenticatedWrite(span))\n        },\n        Err(mismatch)",
                               "Ok(AuthenticatedWrite(PayloadSpan {offset:0,length:span.length}))\n        },\n        Err(mismatch)"),
    )
    yield (
        "volume streamed checksum sees bytes outside the selected payload",
        Path("crates/astrid-storage/src/volume/hosted/footer/record.rs"),
        lambda s: replace_once(s, "stream_payload_hash(media,span.offset,span.length,buffer,hash)",
                               "stream_payload_hash(media,span.offset,0,buffer,hash)"),
    )
    yield (
        "volume fallback omits the buffered payload of a metadata record",
        Path("crates/astrid-storage/src/volume/hosted/footer/record.rs"),
        lambda s: replace_once(s, "if streamed { return Ok(None); }",
                               "if !streamed { return Ok(None); }"),
    )
    yield (
        "volume fallback trace ends without requiring a terminal commit",
        Path("verification/hosted_volume_append_crash.rs"),
        lambda s: replace_once(s, "commits.last(), progress.last().end==committed_end",
                               "progress.last().end==committed_end"),
    )
    yield (
        "volume fallback uses the preceding sequence for a decoded record",
        Path("verification/hosted_volume_append_crash.rs"),
        lambda s: replace_once(s,
                               "image,previous,observed,span.total)",
                               "image,previous,previous,span.total)"),
    )
    yield (
        "volume fixed-header recovery drops the selected sequence",
        Path("crates/astrid-storage/src/volume/hosted/footer/record.rs"),
        lambda s: replace_once(s, "Some((span,record_fields(fixed)))",
                               "let (_,operation,logical,checksum)=record_fields(fixed);\n    Some((span,(0,operation,logical,checksum)))"),
    )
    yield (
        "volume fallback advances beyond the physical recovery image",
        Path("crates/astrid-storage/src/volume/hosted/footer.rs"),
        lambda s: replace_once(s, "if end<=offset || end>physical_end { return Err(ProgressError::Extent); }",
                               "if end<=offset { return Err(ProgressError::Extent); }"),
    )
    yield (
        "volume fallback advances a commit without applying its record",
        Path("crates/astrid-storage/src/volume/hosted/footer/replay.rs"),
        lambda s: replace_once(s, "let applied=match apply(state,header,&payload) {",
                               "let applied=match Ok(state) {"),
    )
    yield (
        "volume fallback misclassifies a retained record as a footer",
        Path("crates/astrid-storage/src/volume/hosted/footer.rs"),
        lambda s: replace_once(s, "identical_journal_bytes(&marker,&MAGIC)",
                               "identical_journal_bytes(&marker,b\"ASTREG1\\0\")"),
    )
    yield (
        "volume committed prefix replay drops the sequence from its terminal state",
        Path("crates/astrid-storage/src/volume/hosted/footer/prefix.rs"),
        lambda s: replace_once(s, "    Ok((sequence,state,Ghost(terminal)))", "    Ok((0,state,Ghost(terminal)))"),
    )
    yield (
        "volume header scan moves its committed frontier on a non-commit record",
        Path("crates/astrid-storage/src/volume/hosted/footer.rs"),
        lambda s: replace_once(s,
                               "if is_commit { (progress.end,progress.sequence) } else { previous }\n}",
                               "(progress.end,progress.sequence)\n}"),
    )
    yield (
        "volume repair truncate can discard previously acknowledged bytes",
        Path("verification/hosted_volume_append_crash.rs"),
        lambda s: replace_once(s, "RepairCut::Truncating=>retains_prefix(observed,records)",
                               "RepairCut::Truncating=>true"),
    )
    yield (
        "volume synced append reads the footer at the first record rather than EOF",
        Path("verification/hosted_volume_append_crash.rs"),
        lambda s: replace_once(s, "let bytes=read_footer_bytes(media,at)?;",
                               "let bytes=read_footer_bytes(media,first)?;"),
    )
    yield (
        "volume checkpoint tail is replayed with the checkpoint sequence as its final sequence",
        Path("crates/astrid-storage/src/volume/hosted/footer/replay.rs"),
        lambda s: replace_once(s, "match replay(state,sequence,next,boundary.end,boundary.sequence) {",
                               "match replay(state,sequence,next,boundary.end,sequence) {"),
    )
    yield (
        "shared recovery exact read repeats its initial offset after a short read",
        Path("crates/astrid-storage/src/engine/durable/format/positional_read.rs"),
        lambda s: replace_once(s, "media.read_at(position,part)", "media.read_at(offset,part)"),
    )
    footer = Path("crates/astrid-storage/src/volume/hosted/footer.rs")
    yield (
        "cold volume repair truncates to a different length",
        footer,
        lambda s: replace_once(s, "    let shortened=truncate(backing,length)?;",
                               "    let shortened=truncate(backing,0)?;"),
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
        "volume fallback treats a protected suffix as an uncommitted tail",
        footer,
        lambda s: replace_once(s, "Ok(protected)=>Ok(!protected)", "Ok(protected)=>Ok(protected)"),
    )
    yield (
        "volume suffix search protects a non-write record without authenticating it",
        footer,
        lambda s: replace_once(s, "    if is_write(&header) {", "    if !is_write(&header) {"),
    )
    yield (
        "volume suffix search reads the next byte instead of the current chunk",
        footer,
        lambda s: replace_once(s, "        buffer=read(offset,length,buffer)?;",
                               "        buffer=read(offset.saturating_add(1),length,buffer)?;"),
    )
    yield (
        "volume suffix search skips magic crossing a chunk boundary",
        footer,
        lambda s: replace_once(s, "start.saturating_add(length.saturating_sub(7) as u64)",
                               "start.saturating_add(length as u64)"),
    )
    yield (
        "volume committed-prefix replay leaves its cursor behind",
        Path("crates/astrid-storage/src/volume/hosted/footer/prefix.rs"),
        lambda s: replace_once(s, "        offset=next;\n        sequence=observed;",
                               "        sequence=observed;"),
    )
    yield (
        "volume fallback replays the uncommitted end instead of the committed prefix",
        footer,
        lambda s: replace_once(s, "else { replay(committed.0,committed.1)? }",
                               "else { replay(offset,committed.1)? }"),
    )
    volume_record = footer.with_suffix("") / "record.rs"
    yield (
        "volume recovery uses the record end as the payload start",
        volume_record,
        lambda s: replace_once(s, "payload_offset:offset.checked_add(header_len)?",
                               "payload_offset:offset.checked_add(total)?"),
    )
    yield (
        "volume recovery releases record bytes without checking the checksum",
        volume_record,
        lambda s: replace_once(s,
            "Err(error)=>Err(PayloadReadError::Verify(error)),",
            "Err(_)=>Ok(payload),"),
    )
    yield (
        "volume streamed checksum repeats the first payload chunk",
        volume_record,
        lambda s: replace_once(s, "let offset=start.saturating_add(consumed);",
                               "let offset=start;"),
    )
    yield (
        "volume rejects every otherwise valid footer",
        footer,
        lambda s: replace_once(s,
            "    let out=if footer[32..]!=digest || boundary.end!=offset",
            "    let out=if true || footer[32..]!=digest || boundary.end!=offset"),
    )
    yield (
        "volume footer read shifts the selected media interval",
        footer,
        lambda s: replace_once(s, "    positional::exact(media,offset,&mut bytes[..])?;",
                               "    positional::exact(media,offset.saturating_add(1),&mut bytes[..])?;"),
    )
    yield (
        "volume returns a terminal checkpoint with the wrong sequence",
        footer,
        lambda s: replace_once(s, "    if next==boundary.end && sequence!=boundary.sequence {",
                               "    if next==boundary.end && sequence==boundary.sequence {"),
    )
    yield (
        "volume accepts a tail whose last record is not a commit",
        footer.with_suffix("") / "replay.rs",
        lambda s: replace_once(s, "    if !last_was_commit {",
                               "    if offset==start {"),
    )
    yield (
        "volume records the predecessor namespace after applying a tail record",
        footer.with_suffix("") / "replay.rs",
        lambda s: replace_once(s, "rows=rows.push((next,next_sequence,commits,next_state));",
                               "rows=rows.push((next,next_sequence,commits,previous));"),
    )
    yield (
        "volume decodes a write tag as a truncate",
        Path("crates/astrid-storage/src/volume/hosted/operation.rs"),
        lambda s: replace_once(s, "            2 => Some(Self::Write),",
                               "            2 => Some(Self::Truncate),"),
    )
    yield (
        "volume moves a region without checking destination occupancy",
        Path("crates/astrid-storage/src/volume/hosted/region_move.rs"),
        lambda s: replace_once(s, "    if regions.contains_key(&destination)!=replace {",
                               "    if regions.contains_key(&destination)==replace {"),
    )
    yield (
        "volume metadata replay returns before processing every entry",
        Path("crates/astrid-storage/src/volume/hosted/region_move.rs"),
        lambda s: replace_once(s,
            "    let ghost mut states=seq![regions@];\n    while index<entries.len()",
            "    let ghost mut states=seq![regions@];\n    while index<entries.len().saturating_sub(1)"),
    )
    yield (
        "volume metadata preflight omits destination occupancy",
        Path("crates/astrid-storage/src/volume/hosted/region_move.rs"),
        lambda s: replace_once(s, "        if regions.contains_key(&step.destination) { out.insert(step.destination,()); }\n", ""),
    )
    yield (
        "volume metadata reports success without applying the journaled entries",
        Path("crates/astrid-storage/src/volume/hosted/region_move.rs"),
        lambda s: replace_once(s,
            "    let applied=apply(appended,entries);\n    applied?;",
            "    let applied:Result<(),E>=Ok(());"),
    )
    yield (
        "volume metadata reads a name from the wrong wire interval",
        Path("crates/astrid-storage/src/volume/hosted/metadata_wire.rs"),
        lambda s: replace_once(s, "    match storage_fields::take(bytes,cursor,usize::from(length)) {",
                               "    match storage_fields::take(bytes,cursor,usize::from(length).saturating_sub(1)) {"),
    )
    yield (
        "volume metadata writes the source in place of the destination",
        Path("crates/astrid-storage/src/volume/hosted/metadata_wire.rs"),
        lambda s: replace_once(s, "    append_name(output,entry.destination)?;",
                               "    append_name(output,entry.source)?;"),
    )
    yield (
        "volume metadata descriptor substitutes the source key for the destination",
        Path("crates/astrid-storage/src/volume/hosted/metadata_wire.rs"),
        lambda s: replace_once(s, "destination:destination.journal_bytes()",
                               "destination:source.journal_bytes()"),
    )
    yield (
        "volume metadata replay applies an empty batch instead of the decoded entries",
        Path("crates/astrid-storage/src/volume/hosted/metadata_replay.rs"),
        lambda s: replace_once(s, "match region_move::apply_metadata(regions,&items) {",
                               "match region_move::apply_metadata(regions,&[]) {"),
    )
    yield (
        "volume metadata passes the source bytes to the destination decoder",
        Path("crates/astrid-storage/src/volume/hosted/metadata_wire.rs"),
        lambda s: replace_once(s, "    let destination_result=decode(second);",
                               "    let destination_result=decode(first);"),
    )
    yield (
        "volume metadata accepts trailing transaction bytes",
        Path("crates/astrid-storage/src/volume/hosted/metadata_wire.rs"),
        lambda s: replace_once(s, "    if cursor!=bytes.len() {\n        return Err(TransactionReadError::Trailing);\n    }\n", ""),
    )
    yield (
        "volume metadata constructor swaps the source and destination",
        Path("crates/astrid-storage/src/volume/metadata_mutation.rs"),
        lambda s: replace_once(s, "            1=>Some(Self::Rename {source,destination}),",
                               "            1=>Some(Self::Rename {source:destination,destination:source}),"),
    )
    yield (
        "volume committed replay loses provenance of the selected application result",
        Path("crates/astrid-storage/src/volume/hosted/footer/replay.rs"),
        lambda s: replace_once(s,
                               "        Ok((applied,payload))=>load.ensures((header,),Ok(payload))\n            && apply.ensures((state,header,&payload),Ok(applied)),",
                               "        Ok((_,payload))=>load.ensures((header,),Ok(payload)),"),
    )
    yield (
        "volume footer recovery publishes without confirming the repaired backing",
        Path("verification/hosted_volume_append_crash.rs"),
        lambda s: replace_once(s,
                               "        &mut state,&backing,barrier,prepare,flush_footer,\n    )?;",
                               "        &mut state,&backing,barrier,prepare,flush_footer,\n    ).ok();"),
    )
    yield (
        "volume recovered tail repair also truncates a retained footer",
        Path("crates/astrid-storage/src/volume/hosted/footer.rs"),
        lambda s: replace_once(s, "    if footer_present || physical==selected {",
                               "    if physical==selected {"),
    )
    yield (
        "volume checksum header binding shifts the semantic field window",
        Path("crates/astrid-storage/src/volume/hosted/record/mod.rs"),
        lambda s: replace_once(s, ")==header@.subrange(16,43)+name,",
                               ")==header@.subrange(17,43)+name,"),
    )
    yield (
        "volume checksum prefix omits the logical write address",
        Path("crates/astrid-storage/src/volume/hosted/footer/record.rs"),
        lambda s: replace_once(s, "    hash.add(&crate::storage_words::little_endian(logical));\n", ""),
    )
    yield (
        "volume replayed overwrite updates an unrelated named region",
        Path("crates/astrid-storage/src/volume/hosted/reclaim_region/overlay_replay.rs"),
        lambda s: replace_once(s,
                               "        after_right==before_right.insert(name,*right),",
                               "        after_right==before_right,"),
    )
    yield (
        "volume truncate namespace replay loses the checked right-side update",
        Path("crates/astrid-storage/src/volume/hosted/reclaim_region/overlay_replay.rs"),
        lambda s: replace_once(s, "        recovered_truncate(before_right[name],right,right_selection,length),\n", ""),
    )
    yield (
        "volume truncate state update keeps the old base visibility",
        Path("crates/astrid-storage/src/volume/hosted/reclaim_region/state_update.rs"),
        lambda s: replace_once(s, "    state.base_limit=truncate_base(state.base_limit,length);\n", ""),
    )
    yield (
        "volume recovered overwrite stores a length that drops earlier data",
        Path("crates/astrid-storage/src/volume/hosted/reclaim_region/state_update.rs"),
        lambda s: replace_once(s, "install_overlay(&mut state.extents,selected,write);\n    state.length=length;",
                               "install_overlay(&mut state.extents,selected,write);\n    state.length=write.stop;"),
    )
    yield (
        "volume native write installation loses the selected logical address",
        Path("verification/hosted_volume_append_crash.rs"),
        lambda s: replace_once(s, "            install.ensures((logical,end,expected.offset,length),Ok(()))",
                               "            install.ensures((0u64,end,expected.offset,length),Ok(()))"),
    )
    yield (
        "volume write installer is called at a different physical location",
        Path("crates/astrid-storage/src/volume/hosted/footer/record.rs"),
        lambda s: replace_once(s, "    let result=install(span);", "    let result=install(PayloadSpan {offset:0,length:span.length});"),
    )
    yield (
        "volume authenticated write admission accepts a buffered payload",
        Path("crates/astrid-storage/src/volume/hosted/footer/record.rs"),
        lambda s: replace_once(s, "if has_buffered || span.length==0 {",
                               "if span.length==0 {"),
    )
    yield (
        "volume write installation accepts checksum evidence for a different length",
        Path("crates/astrid-storage/src/volume/hosted/footer/record.rs"),
        lambda s: replace_once(s, "span.0.offset!=expected.offset || span.0.length!=expected.length",
                               "span.0.offset!=expected.offset"),
    )
    yield (
        "volume streamed installation witness replaces authenticated bytes",
        Path("verification/hosted_volume_append_crash.rs"),
        lambda s: replace_once(s, "span@,fields@,name@,authenticated,bytes,",
                               "span@,fields@,name@,authenticated,Seq::empty(),"),
    )
    yield (
        "volume streamed observation starts one byte beyond its framed payload",
        Path("verification/hosted_volume_append_crash.rs"),
        lambda s: replace_once(
            s, "let payload=media.image().subrange(body.offset as int,body.offset as int+body.length);",
            "let payload=media.image().subrange(body.offset as int+1,body.offset as int+body.length);",
        ),
    )
    yield (
        "volume streamed write observation disconnects authenticated payload bytes",
        Path("verification/hosted_volume_append_crash.rs"),
        lambda s: replace_once(
            s,
            "        observation.payload==media.image().subrange(observation.payload_span.offset as int,\n            observation.payload_span.offset as int+observation.payload_span.length),\n",
            "",
        ),
    )
    yield (
        "volume positioned buffered read attaches an unrelated payload span",
        Path("crates/astrid-storage/src/volume/hosted/record/readback.rs"),
        lambda s: replace_once(
            s, "let ghost observation=replay_observation(span,fields,recovered_name@,body,recovered@);",
            "let ghost observation=replay_observation(span,fields,recovered_name@,crate::hosted_volume_footer::PayloadSpan {offset:0,length:body.length},recovered@);",
        ),
    )
    yield (
        "volume buffered observation compares a different physical payload span",
        Path("crates/astrid-storage/src/volume/hosted/footer/record.rs"),
        lambda s: replace_once(
            s, "==replay_observation(right_span,right_fields,right_name@,right_body,right_payload@),",
            "==replay_observation(right_span,right_fields,right_name@,PayloadSpan {offset:0,length:right_body.length},right_payload@),",
        ),
    )
    yield (
        "volume retained empty commit outcomes drop the matching record premise",
        Path("crates/astrid-storage/src/volume/hosted/record/readback.rs"),
        lambda s: replace_once(
            s,
            "            && #[trigger] prefix_row(read_right,at,start,r) ==> l.1==r.1 && l.2==r.2 && record_matches(l.0,r.0),",
            "            && #[trigger] prefix_row(read_right,at,start,r) ==> l.1==r.1,",
        ),
    )
    yield (
        "volume empty commit comparison permits a different recovered extent end",
        Path("crates/astrid-storage/src/volume/hosted/footer/prefix.rs"),
        lambda s: replace_once(s, "        left_frontier.0==record_end, right_frontier.0==record_end,",
                               "        left_frontier.0==record_end,"),
    )
    yield (
        "volume retained empty commit loses the replayed predecessor guarantee",
        Path("crates/astrid-storage/src/volume/hosted/record/readback.rs"),
        lambda s: replace_once(s, "            && (payload.len()==0 ==> *final(current)==*old(current))\n", ""),
    )
    yield (
        "volume empty commit replay allows snapshot payloads into the tail",
        Path("crates/astrid-storage/src/volume/hosted/footer/replay.rs"),
        lambda s: replace_once(
            s, "replay_authenticated_record(record,bounds,state,verify,load,apply)",
            "replay_authenticated_record(record,TailRecordBounds {commits:false,..bounds},state,verify,load,apply)",
        ),
    )
    yield (
        "volume metadata batch replay permits unrelated starting namespaces",
        Path("crates/astrid-storage/src/volume/hosted/reclaim_region/overlay_replay.rs"),
        lambda s: replace_once(s, "        namespaces_agree(left[0],right[0]), 0<=index<left.len(),",
                               "        0<=index<left.len(),"),
    )
    yield (
        "volume replace replay retains the prior destination region",
        Path("crates/astrid-storage/src/volume/hosted/reclaim_region/overlay_replay.rs"),
        lambda s: replace_once(
            s, "after_right==before_right.remove(source).insert(destination,before_right[source]),",
            "after_right==before_right.remove(source).insert(destination,before_right[destination]),",
        ),
    )
    yield (
        "volume create replay accepts a nonempty initial region",
        Path("crates/astrid-storage/src/volume/hosted/reclaim_region/overlay_replay.rs"),
        lambda s: replace_once(s, "right.length==0, right.extents@.is_empty(), right.root is None,",
                               "right.length==0, right.root is None,"),
    )
    yield (
        "volume remove replay leaves the deleted region present in one view",
        Path("crates/astrid-storage/src/volume/hosted/reclaim_region/overlay_replay.rs"),
        lambda s: replace_once(s, "        after_right==before_right.remove(name),",
                               "        after_right==before_right,"),
    )
    yield (
        "volume truncate filter drops extents starting after the new end",
        Path("crates/astrid-storage/src/volume/hosted/reclaim_region.rs"),
        lambda s: replace_once(s, "if row.start>=length || row.stop>length {\n        rows.push(row);",
                               "if row.start<length && row.stop>length {\n        rows.push(row);"),
    )
    yield (
        "volume truncate scan excludes its overlapping predecessor",
        Path("crates/astrid-storage/src/volume/hosted/reclaim_region/overlay_replay.rs"),
        lambda s: replace_once(
            replace_once(s, "observed==source.filter(|row:ReadExtent| first<=row.start),",
                         "observed==source.filter(|row:ReadExtent| first<row.start),"),
            "let suffix=|row:ReadExtent| first<=row.start;",
            "let suffix=|row:ReadExtent| first<row.start;",
        ),
    )
    yield (
        "volume truncate replay can expand the stored base visibility",
        Path("crates/astrid-storage/src/volume/hosted/reclaim_region/overlay_replay.rs"),
        lambda s: replace_once(s,
                               "after_right.base_limit==if before_right.base_limit<length {before_right.base_limit} else {length},",
                               "after_right.base_limit==length,"),
    )
    yield (
        "volume record framing substitutes a different physical start",
        Path("crates/astrid-storage/src/volume/hosted/footer/record.rs"),
        lambda s: replace_once(s, "        start:offset,", "        start:0,"),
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
        ("published frontier sequence", "write(sink,&Boundary {checkpoint,end,sequence},hash)", "write(sink,&Boundary {checkpoint,end,sequence:0},hash)"),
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
