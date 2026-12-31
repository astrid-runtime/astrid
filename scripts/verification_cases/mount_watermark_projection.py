"""Mutations for the mount watermark projection across recovery."""

from pathlib import Path

from .common import replace_once


def defects():
    return [
        (
            "buffered record checksum substitutes the header sequence",
            Path("crates/astrid-storage/src/volume/hosted/footer/record.rs"),
            lambda text: replace_once(
                text,
                "    add_record_checksum_prefix(hash,fields.0,fields.1,fields.2,fields.3,fields.4,name);",
                "    add_record_checksum_prefix(hash,0,fields.1,fields.2,fields.3,fields.4,name);",
            ),
        ),
        (
            "buffered record checksum omits the payload bytes",
            Path("crates/astrid-storage/src/volume/hosted/footer/record.rs"),
            lambda text: replace_once(
                text,
                "    hash.add(payload);",
                "    hash.add(&[]);",
            ),
        ),
        (
            "referenced index leaf omits the retained header digest comparison",
            Path("verification/hosted_reclaim_crash/readback.rs"),
            lambda text: replace_once(
                text,
                "        || !identical_journal_bytes(&digest,checksum) {",
                "        {",
            ),
        ),
        (
            "authenticated extent leaf reads from the start of the container",
            Path("verification/hosted_reclaim_crash/readback.rs"),
            lambda text: replace_once(
                text,
                "read_scan_payload(media,span,false,true,verify)",
                "read_scan_payload(media,crate::hosted_volume_footer::PayloadSpan{offset:0,length:span.length},false,true,verify)",
            ),
        ),
        (
            "terminal extent leaf accepts an entry past the validated upper bound",
            Path("verification/hosted_reclaim_crash/readback.rs"),
            lambda text: replace_once(
                text,
                "entry.start<terminal.1 || entry.stop>terminal.2 || entry.start>=entry.stop",
                "entry.start<terminal.1 || entry.start>=entry.stop",
            ),
        ),
        (
            "extent descendant path reverses the parent and child checks",
            Path("verification/hosted_reclaim_crash/readback.rs"),
            lambda text: replace_once(
                text,
                "child_summary_matches(path[index],path[index+1])",
                "child_summary_matches(path[index+1],path[index])",
            ),
        ),
        (
            "paged recovery discards a visible branch's descendant extents",
            Path("verification/hosted_reclaim_crash/readback.rs"),
            lambda text: replace_once(
                text,
                "                Ok(entries)=>Ok(entries),",
                "                Ok(_entries)=>Ok(Vec::new()),",
            ),
        ),
        (
            "paged branch visits the first child in place of later children",
            Path("crates/astrid-storage/src/volume/hosted/extent_index/range_visit.rs"),
            lambda text: replace_once(
                text,
                "        let child=children[index];",
                "        let child=children[0];",
            ),
        ),
        (
            "recovered leaf reader discards the selected base entries",
            Path("verification/hosted_reclaim_crash/readback.rs"),
            lambda text: replace_once(
                text,
                "read_recovered_paged_and_overlay(media,&selected.entries,overlay,offset,end,base_end,buffer)",
                "read_recovered_paged_and_overlay(media,&[],overlay,offset,end,base_end,buffer)",
            ),
        ),
        (
            "recovered paged region read ignores the base truncation boundary",
            Path("verification/hosted_reclaim_crash/readback.rs"),
            lambda text: replace_once(
                text,
                "        read_paged_extent(media,row,offset,end,base_end,buffer)?;",
                "        read_paged_extent(media,row,offset,end,end,buffer)?;",
            ),
        ),
        (
            "hosted recovered region selection refuses a present region",
            Path("crates/astrid-storage/src/volume/hosted/reclaim_region/read_selection.rs"),
            lambda text: replace_once(
                text,
                "    regions.get(key)\n",
                "    None\n",
            ),
        ),
        (
            "committed-prefix compaction applies its payload at a different offset",
            Path("verification/hosted_volume_compaction_replay.rs"),
            lambda text: replace_once(
                text,
                "    match replay_retained_compaction(\n"
                "        media,span,verify,&mut regions,target,payload,original,written,\n"
                "        staged_arena,active_arena,arena,staged_journal,active_journal,journal,\n"
                "    ) {\n"
                "        Ok(())=>Ok(regions),\n"
                "        Err(error)=>Err(PrefixReplayError::Payload(error)),",
                "    match replay_retained_compaction(\n"
                "        media,PayloadSpan { offset: 0, length: span.length },verify,&mut regions,target,payload,original,written,\n"
                "        staged_arena,active_arena,arena,staged_journal,active_journal,journal,\n"
                "    ) {\n"
                "        Ok(())=>Ok(regions),\n"
                "        Err(error)=>Err(PrefixReplayError::Payload(error)),",
            ),
        ),
        (
            "compaction watermark recovery scans the arena instead of the journal",
            Path("verification/hosted_volume_compaction_replay.rs"),
            lambda text: replace_once(
                text,
                "    let (_arena,mut journal)=match open_recovered_compaction_pair(",
                "    let (mut journal,_arena)=match open_recovered_compaction_pair(",
            ),
        ),
        (
            "compaction recovery swaps the opened arena and journal",
            Path("verification/hosted_volume_compaction_replay.rs"),
            lambda text: replace_once(
                text,
                "    opened\n}\n",
                "    opened.map(|(arena, journal)| (journal, arena))\n}\n",
            ),
        ),
        (
            "staged compaction returns the namespace without applying the selected payload",
            Path("verification/hosted_volume_compaction_replay.rs"),
            lambda text: replace_once(
                text,
                "    match replay_retained_compaction(\n"
                "        media,span,verify,&mut regions,target,payload,original,written,\n"
                "        staged_arena,active_arena,arena,staged_journal,active_journal,journal,\n"
                "    ) {\n"
                "        Ok(())=>Ok(regions),\n"
                "        Err(error)=>Err(StagedReplayError::Payload(error)),\n"
                "    }",
                "    Ok(regions)",
            ),
        ),
        (
            "compaction staging replay skips the last byte before the selected cursor",
            Path("verification/hosted_volume_compaction_replay.rs"),
            lambda text: replace_once(
                text,
                "footer::replay_tail_to(start,initial,offset,namespace,step)",
                "footer::replay_tail_to(start,initial,offset.saturating_sub(1),namespace,step)",
            ),
        ),
        (
            "compaction predecessor replay skips the record before the selected cursor",
            Path("verification/hosted_volume_compaction_replay.rs"),
            lambda text: replace_once(
                text,
                "        first,offset,initial,read,apply,is_commit,",
                "        first,offset.saturating_sub(1),initial,read,apply,is_commit,",
            ),
        ),
        (
            "metadata transaction recovery accepts a noncanonical region name",
            Path("crates/astrid-storage/src/volume/hosted/operation.rs"),
            lambda text: replace_once(
                text,
                "        && identical_journal_bytes(name,&METADATA_TRANSACTION_REGION_BYTES)",
                "",
            ),
        ),
        (
            "retained compaction header is read from a different scan cursor",
            Path("verification/hosted_volume_compaction_replay.rs"),
            lambda text: replace_once(
                text,
                "    let fixed=match footer::read_fixed_record(media,offset) {",
                "    let fixed=match footer::read_fixed_record(media,0) {",
            ),
        ),
        (
            "retained compaction replay reads a different physical interval",
            Path("verification/hosted_volume_compaction_replay.rs"),
            lambda text: replace_once(
                text,
                "let bytes=match read_scan_payload(media,span,false,fits,verify) {",
                "let bytes=match read_scan_payload(media,PayloadSpan { offset: 0, length: span.length },false,fits,verify) {",
            ),
        ),
        (
            "volume compaction cold replay disregards the writer's move trace",
            Path("verification/hosted_volume_compaction_replay.rs"),
            lambda text: replace_once(
                text,
                "wire::recovered_metadata_matches_writer(original,bytes@,written,items@,ends);",
                "wire::recovered_metadata_matches_writer(original,bytes@,Seq::empty(),items@,ends);",
            ),
        ),
        (
            "volume compaction replay substitutes the staged arena for the journal",
            Path("verification/hosted_volume_compaction_replay.rs"),
            lambda text: replace_once(
                text,
                "selected_pair(items@,states,staged_arena,active_arena,arena,staged_journal,active_journal,journal);",
                "selected_pair(items@,states,staged_arena,active_arena,arena,staged_journal,active_journal,arena);",
            ),
        ),
        (
            "replacement journal recovery interprets the snapshot as transitions only",
            Path("verification/hosted_native_checkpoint.rs"),
            lambda text: replace_once(
                text,
                "    success(table,Some(Ghost(image)),rows,bytes,end,scheme,limit,decode,recode,hash,names);",
                "    success(table,None,rows,bytes,end,scheme,limit,decode,recode,hash,names);",
            ),
        ),
        (
            "reclaimed journal opens the active name after selecting a predecessor",
            Path("verification/hosted_native_checkpoint.rs"),
            lambda text: replace_once(
                text,
                "    let reader=open(&selected)?;",
                "    let reader=open(&crate::hosted_volume_reclaim_region::RecoveryArtifact::Active)?;",
            ),
        ),
        (
            "journal tail ordering allows truncation of a certified frame",
            Path("verification/hosted_native_checkpoint.rs"),
            lambda text: replace_once(
                text,
                "        authenticated_frame_is_not_tail(reader,at,end,body,limit,hash,error);\n",
                "",
            ),
        ),
        (
            "ordinary volume journal recovery ignores the certified frame boundary",
            Path("verification/hosted_native_checkpoint.rs"),
            lambda text: replace_once(
                text,
                "                tail_stop_follows_certified_prefix(reader,at,end,ack_end,limit,hash,tail,calls,prefix);\n",
                "",
            ),
        ),
        (
            "cold journal read accepts a different reopened region",
            Path("verification/hosted_native_checkpoint.rs"),
            lambda text: replace_once(
                text,
                "    requires reader.target()==flushed_target,\n",
                "    requires\n",
            ),
        ),
        (
            "native journal payload collection repeats the first accepted entry",
            Path("crates/astrid-storage/src/engine/durable/frontier.rs"),
            lambda text: replace_once(
                text,
                "        frames.push(select(&group[i]));",
                "        frames.push(select(&group[0]));",
            ),
        ),
        (
            "journal publication returns a different submitter's completion",
            Path("verification/hosted_acknowledged_root.rs"),
            lambda text: replace_once(
                text,
                "    let (submitter,ack)=done.remove(selected);",
                "    let (submitter,ack)=done.remove(0);",
            ),
        ),
        (
            "native journal completion drops the submitter's descriptor",
            Path("verification/hosted_acknowledged_root.rs"),
            lambda text: replace_once(
                text,
                "let (ack,())=prepared.acknowledge(&mut roots,0,publication,|_,_,_|(),|_,_,_|());",
                "let (ack,())=prepared.acknowledge(&mut roots,0,None,|_,_,_|(),|_,_,_|());",
            ),
        ),
        (
            "native journal acknowledgement selects another batch member",
            Path("verification/hosted_acknowledged_root.rs"),
            lambda text: replace_once(
                text,
                "    let location=rows[index];",
                "    let location=rows[0];",
            ),
        ),
        (
            "native journal batch labels the container journal with the wrong region",
            Path("verification/acknowledged_root/native_batch.rs"),
            lambda text: replace_once(
                text,
                "Some(media)=>( (media.container_id(),media.region_id()),media.durable_image()),",
                "Some(media)=>( (media.container_id(),Seq::<u8>::empty()),media.durable_image()),",
            ),
        ),
        (
            "journal flush prefix records the commit end as the frame start",
            Path("verification/hosted_journal_scan.rs"),
            lambda text: replace_once(
                text,
                "    let calls=old.push((start,body));",
                "    let calls=old.push((finish,body));",
            ),
        ),
        (
            "cold journal acknowledgement reads its predecessor callback",
            Path("verification/hosted_native_checkpoint.rs"),
            lambda text: replace_once(
                text,
                "        states[index+1][row.key]==(ack.binding().0.binding().0,row.loc.offset),\n"
                "{\n"
                "    let call=calls[index];",
                "        states[index+1][row.key]==(ack.binding().0.binding().0,row.loc.offset),\n"
                "{\n"
                "    let call=calls[index-1];",
            ),
        ),
        (
            "retired checkpoint recovery reports the checkpoint root as the journal-selected KV head",
            Path("verification/hosted_checkpoint_cold_retirement.rs"),
            lambda text: replace_once(
                text,
                "        recovered, sink, image, index, scheme, *system, head, journal, folded, prior_resizes,",
                "        recovered, sink, image, index, scheme, *system, root, journal, folded, prior_resizes,",
            ),
        ),
        (
            "inherited mount read substitutes the root ID for the authenticated leaf",
            Path("verification/hosted_retired_watermark.rs"),
            lambda text: replace_once(
                text,
                "            recovered,system,root,leaf,address,version,scheme,load,validate,",
                "            recovered,system,root,root,address,version,scheme,load,validate,",
            ),
        ),
        (
            "inherited mount watermark bypasses the point lookup",
            Path("verification/hosted_retired_watermark.rs"),
            lambda text: replace_once(
                text,
                "    let bytes=crate::related_selection::read_projected(overlay,key,read_checkpoint)",
                "    let bytes=Ok::<_,E>(Some(Vec::new()))",
            ),
        ),
        (
            "mount projection permits unrelated replay to change the watermark value",
            Path("crates/astrid-storage/src/kv/tree/overlay/batch.rs"),
            lambda text: replace_once(
                text,
                "        forall|i:int| 0<=i<n ==> (#[trigger] rows[i]).key@!=key,",
                "",
            ),
        ),
    ]
