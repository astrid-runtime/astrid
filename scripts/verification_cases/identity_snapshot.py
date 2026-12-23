"""Identity snapshot and durable recovery handoff mutations."""

from pathlib import Path

from .common import replace_once


def consumer_defects():
    yield (
        "inline cache retirement can modify unrelated slots",
        Path("crates/astrid-storage/src/engine/durable_cache/resident.rs"),
        lambda s: replace_once(
            s,
            "out@ == slots@.update(i,None))\n    },",
            "true)\n    },",
        ),
        Path("verification/hosted_cache_reads.rs"),
    )
    yield (
        "cache membership demotion can lose its only survivor",
        Path("crates/astrid-storage/src/engine/durable_cache/resident.rs"),
        lambda s: replace_once(
            s,
            "forall|member:Arc<P>| #[trigger] shared@.contains(member) == (slots@[0] == Some(member))",
            "forall|member:Arc<P>| #[trigger] shared@.contains(member) || slots@[0] != Some(member)",
        ),
        Path("verification/hosted_cache_reads.rs"),
    )
    yield (
        "inline cache retirement can select an unrelated slot",
        Path("crates/astrid-storage/src/engine/durable_cache/resident.rs"),
        lambda s: replace_once(
            s,
            "out matches Some(i) ==> i < 3 && (exists|s:&P|\n"
            "            slots@[i as int] matches Some(member) && *member == *s &&\n"
            "                #[trigger] equal.ensures((s,principal),true)),",
            "out matches Some(i) ==> i < 3,",
        ),
        Path("verification/hosted_cache_reads.rs"),
    )
    yield (
        "shared cache retirement can drop an unrelated principal",
        Path("crates/astrid-storage/src/engine/durable_cache/resident.rs"),
        lambda s: replace_once(
            s,
            "forall|member:Arc<P>| #[trigger] final(shared)@.contains(member) ==\n            (old(shared)@.contains(member) && *member != *principal),\n{",
            "forall|member:Arc<P>| #[trigger] final(shared)@.contains(member) ==>\n            (old(shared)@.contains(member) && *member != *principal),\n{",
        ),
        Path("verification/hosted_cache_reads.rs"),
    )
    yield (
        "promoting cache membership can lose an existing principal",
        Path("crates/astrid-storage/src/engine/durable_cache/resident.rs"),
        lambda s: replace_once(
            s,
            "forall|member:Arc<P>| #[trigger] out@.contains(member) ==",
            "forall|member:Arc<P>| #[trigger] out@.contains(member) ==>",
        ),
        Path("verification/hosted_cache_reads.rs"),
    )
    yield (
        "inline cache membership may fill a hole before detecting a duplicate",
        Path("crates/astrid-storage/src/engine/durable_cache/resident.rs"),
        lambda s: replace_once(
            s,
            "(forall|j:int| 0 <= j < 3 && #[trigger] slots@[j].is_some() ==>\n"
            "                exists|s:&Arc<P>| slots@[j] == Some(*s) && #[trigger] equal.ensures((s,principal),false)),",
            "true,",
        ),
        Path("verification/hosted_cache_reads.rs"),
    )
    yield (
        "accepted cache attachment may omit the global count update",
        Path("crates/astrid-storage/src/engine/durable_cache/resident.rs"),
        lambda s: replace_once(
            s,
            "out.1 == if count == u64::MAX {u64::MAX} else {(count + 1) as u64},",
            "true,",
        ),
        Path("verification/hosted_cache_reads.rs"),
    )
    yield (
        "cache attachment may publish a different reverse principal",
        Path("crates/astrid-storage/src/engine/durable_cache/resident.rs"),
        lambda s: replace_once(
            s,
            "insert.ensures((principal,),out.1),",
            "exists|other:Arc<P>| #[trigger] insert.ensures((other,),out.1),",
        ),
        Path("verification/hosted_cache_reads.rs"),
    )
    yield (
        "admitted cache attachment may publish the wrong object or charge",
        Path("crates/astrid-storage/src/engine/durable_cache/resident.rs"),
        lambda s: replace_once(
            s,
            "final(partition).entries@ == old(partition).entries@.insert(id,PrincipalEntry {last_access:tick,projections}),",
            "true,",
        ),
        Path("verification/hosted_cache_reads.rs"),
    )
    yield (
        "cache charge check may permit an over-budget attachment",
        Path("crates/astrid-storage/src/engine/durable_cache/resident.rs"),
        lambda s: replace_once(
            s,
            "ensures out == match limit {None => true, Some(limit) => charged as int + added as int <= limit},",
            "ensures (match limit {None => true, Some(limit) => charged as int + added as int <= limit}) ==> out,",
        ),
        Path("verification/hosted_cache_reads.rs"),
    )
    yield (
        "already attached cache lookup may return an unrelated resident record",
        Path("verification/hosted_cache_reads.rs"),
        lambda s: replace_once(
            s,
            "ensures out == if requester == owner && request == stored {Some(record)} else {None},",
            "ensures out.is_some() == (requester == owner && request == stored),",
        ),
        Path("verification/hosted_cache_reads.rs"),
    )
    yield (
        "durable cache handoff can substitute a hit after admission",
        Path("verification/hosted_batch_slots.rs"),
        lambda s: replace_once(
            s,
            "crate::read_admission::owned_read(selected)",
            "crate::read_admission::owned_read(Ok(None))",
        ),
        Path("verification/hosted_batch_slots.rs"),
    )
    yield (
        "retry can be reported as missing by durable read completion",
        Path("crates/astrid-storage/src/engine/durable/read_admission.rs"),
        lambda s: replace_once(
            s,
            "ensures out == match attempt {",
            "ensures !(attempt is Retry) ==> out == match attempt {",
        ),
        Path("verification/hosted_record_source.rs"),
    )
    yield (
        "pending record retention can lose its current generation or membership",
        Path("crates/astrid-storage/src/engine/durable/read_admission.rs"),
        lambda s: replace_once(
            s,
            "ensures out.is_some() == (generations.0 == generations.1 &&\n"
            "        (index@.contains_key(id) || pending@.contains_key(id))),",
            "ensures (generations.0 == generations.1 &&\n"
            "        (index@.contains_key(id) || pending@.contains_key(id))) ==> out.is_some(),",
        ),
        Path("verification/hosted_batch_slots.rs"),
    )
    yield (
        "owned tree record may lose the authenticated frame provenance",
        Path("verification/hosted_batch_slots.rs"),
        lambda s: replace_once(
            s,
            "#[trigger] owned.same_contents(&record) &&",
            "true &&",
        ),
        Path("verification/hosted_record_source.rs"),
    )
    yield (
        "indexed attempt can retain a record from outside the captured frame",
        Path("crates/astrid-storage/src/engine/durable/read_admission.rs"),
        lambda s: replace_once(
            s,
            "#[trigger] offered(snapshot.id,snapshot.generation,snapshot.pending,snapshot.location,read,r) &&\n"
            "            retain.ensures((principal,snapshot.id,snapshot.generation,r),Ok(Some(c))),",
            "#[trigger] retain.ensures((principal,snapshot.id,snapshot.generation,r),Ok(Some(c))),",
        ),
        Path("verification/hosted_batch_slots.rs"),
    )
    yield (
        "durable record conversion can substitute the selected shared record",
        Path("crates/astrid-storage/src/engine/durable/read_admission.rs"),
        lambda s: replace_once(
            s,
            "Ok(Some(record)) => out matches Ok(Some(owned)) && owned.same_contents(&*record),",
            "Ok(Some(_)) => out matches Ok(Some(_)),",
        ),
        Path("verification/hosted_record_source.rs"),
    )
    yield (
        "spill resolution can substitute a length before opening content",
        Path("crates/astrid-storage/src/kv/tree/spill_record.rs"),
        lambda s: replace_once(
            s,
            "if r.contents().1 == chunked.number() {chunk.ensures((object,length,&r),Ok(v))}",
            "if r.contents().1 == chunked.number() {exists|other:u64| #[trigger] chunk.ensures((object,other,&r),Ok(v))}",
        ),
        Path("verification/hosted_spill_record.rs"),
    )
    yield (
        "persisted wrapper dispatch may open a different owning file",
        Path("crates/astrid-storage/src/kv/tree/spill_record.rs"),
        lambda s: replace_once(
            s,
            "Ok(file) => open.ensures((file,length),out),",
            "Ok(_) => exists|other: crate::ObjectId| #[trigger] open.ensures((other,length),out),",
        ),
        Path("verification/hosted_identity_dispatch.rs"),
    )
    yield (
        "chunked value opening can use a different wrapper file",
        Path("crates/astrid-storage/src/kv/tree/related_selection.rs"),
        lambda s: replace_once(
            s,
            "exists|opened: &Opened, metadata: (super::ObjectId,u64,bool)|\n"
            "            #[trigger] open.ensures((file,), Ok(*opened))",
            "exists|opened: &Opened, metadata: (super::ObjectId,u64,bool), other: super::ObjectId|\n"
            "            #[trigger] open.ensures((other,), Ok(*opened))",
        ),
        Path("verification/hosted_identity_dispatch.rs"),
    )
    yield (
        "opened checkpoint content can be released with the wrong declared length",
        Path("crates/astrid-storage/src/kv/tree/related_selection.rs"),
        lambda s: replace_once(
            s,
            "out == if metadata.0 == file && metadata.1 == declared && metadata.2 { Some(opened) } else { None },",
            "((metadata.0 == file && metadata.2 && metadata.1 != declared) ||\n"
            "            out == if metadata.0 == file && metadata.1 == declared && metadata.2 { Some(opened) } else { None }),",
        ),
        Path("verification/hosted_identity_dispatch.rs"),
    )
    yield (
        "certified read may use a different admitted descriptor",
        Path("crates/astrid-storage/src/kv/tree/related_selection.rs"),
        lambda s: replace_once(
            s,
            "&& #[trigger] read.ensures((admitted,), out)),",
            "&& (exists|different: Admitted| #[trigger] read.ensures((different,), out))),",
        ),
        Path("verification/hosted_identity_dispatch.rs"),
    )
    yield (
        "checkpoint slot authorization may drop the owner binding",
        Path("crates/astrid-storage/src/kv/tree/related_selection.rs"),
        lambda s: replace_once(
            s,
            "ensures if owner_matches && tree.is_some() && tree == sealed {",
            "ensures if tree.is_some() && tree == sealed && !owner_matches { true } else if owner_matches && tree.is_some() && tree == sealed {",
        ),
        Path("verification/hosted_identity_dispatch.rs"),
    )
    yield (
        "checkpoint value may come from a slot other than the selected slot",
        Path("crates/astrid-storage/src/kv/tree/related_selection.rs"),
        lambda s: replace_once(
            s,
            "*selected == slot && #[trigger] resolve.ensures((selected,), value) &&",
            "#[trigger] resolve.ensures((selected,), value) &&",
        ),
        Path("verification/hosted_identity_dispatch.rs"),
    )
    yield (
        "certified checkpoint routing may change the requested key",
        Path("crates/astrid-storage/src/kv/tree/related_selection.rs"),
        lambda s: replace_once(
            s,
            "if observed == tree { certified.ensures((state,tree,key,certificate),out) }",
            "if observed == tree { exists|other: &'a [u8]| certified.ensures((state,tree,other,certificate),out) }",
        ),
        Path("verification/hosted_identity_dispatch.rs"),
    )
    yield (
        "projected read may return bytes outside its overlay key",
        Path("crates/astrid-storage/src/kv/tree/related_selection.rs"),
        lambda s: replace_once(
            s,
            "Some(Some(value)) => out matches Ok(Some(bytes)) && bytes@ == value@,\n    },\n{\n    projected_value(",
            "Some(Some(_)) => out matches Ok(Some(_)),\n    },\n{\n    projected_value(",
        ),
        Path("crates/astrid-storage/src/kv/tree/related_selection.rs"),
    )
    yield (
        "related read can use a header other than the captured header",
        Path("crates/astrid-storage/src/kv/tree/root_capture.rs"),
        lambda s: replace_once(
            s,
            "ensures (out matches Err(error) && capture.ensures((owner,), Err(error))) ||\n"
            "        (exists|header: &H| #[trigger] capture.ensures((owner,), Ok(*header))\n"
            "            && #[trigger] read.ensures((header,), out)),",
            "ensures true,",
        ),
        Path("verification/hosted_identity_dispatch.rs"),
    )
    yield (
        "related user projection may substitute the admitted record",
        Path("crates/astrid-storage/src/identity/snapshot_address.rs"),
        lambda s: replace_once(s, "                project.ensures((value,),result),", "                true,"),
        Path("verification/hosted_identity_dispatch.rs"),
    )
    yield (
        "related user may come from bytes outside the accepted reply",
        Path("crates/astrid-storage/src/identity/snapshot_address.rs"),
        lambda s: replace_once(s, "                decode.ensures((&entry.value,),Ok(user)),", "                true,"),
        Path("verification/hosted_identity_dispatch.rs"),
    )
    yield (
        "identity snapshot errors may trigger compatibility lookup",
        Path("crates/astrid-storage/src/identity/snapshot_address.rs"),
        lambda s: replace_once(
            s, "        reply is Ok ==> mismatch.requires(()),\n    ensures match reply {\n        Err(error) => out == Err(error),\n        Ok(KvRelatedRead::Unsupported)",
            "        reply is Ok ==> mismatch.requires(()),\n    ensures match reply {\n        Err(_) => true,\n        Ok(KvRelatedRead::Unsupported)",
        ),
        Path("verification/hosted_identity_dispatch.rs"),
    )
    yield (
        "native related reply can replace a storage error with absence",
        Path("crates/astrid-storage/src/kv/entry.rs"),
        lambda s: replace_once(
            s,
            "ensures out == match entry {\n"
            "            Ok(Some(row)) => Ok(Self::Found(row)),\n"
            "            Ok(None) => Ok(Self::Missing),\n"
            "            Err(error) => Err(error),\n"
            "        },",
            "ensures entry.is_ok() ==> out == match entry {\n"
            "            Ok(Some(row)) => Ok(Self::Found(row)),\n"
            "            Ok(None) => Ok(Self::Missing),\n"
            "            Err(error) => Err(error),\n"
            "        },",
        ),
        Path("verification/hosted_identity_dispatch.rs"),
    )
    yield (
        "native related second-read failure can become absence",
        Path("crates/astrid-storage/src/kv/tree/related_selection.rs"),
        lambda s: replace_once(
            s,
            "                #[trigger] read.ensures((next,request.1,bytes),Ok(None))),",
            "                #[trigger] read.ensures((next,request.1,bytes),Ok(None)) ||\n"
            "                exists|e:E| #[trigger] read.ensures((next,request.1,bytes),Err(e))),",
        ),
        Path("verification/hosted_identity_dispatch.rs"),
    )
    yield (
        "native related read may load a different first key",
        Path("crates/astrid-storage/src/kv/tree/related_selection.rs"),
        lambda s: replace_once(
            s,
            "        exists|first:Vec<u8>,next:C,row:Row,text:&str,bytes:&Vec<u8>|\n"
            "            first@ == namespace.spec_bytes() + seq![0u8] + request.2.spec_bytes() &&",
            "        exists|first:Vec<u8>,next:C,row:Row,text:&str,bytes:&Vec<u8>|",
        ),
        Path("verification/hosted_identity_dispatch.rs"),
    )
    yield (
        "native related read may use a different physical key",
        Path("crates/astrid-storage/src/kv/tree/related_selection.rs"),
        lambda s: replace_once(
            s,
            "            text@ == entry.key@ && bytes@ == namespace.spec_bytes() + seq![0u8] + #[trigger] text.spec_bytes() &&\n"
            "            #[trigger] read.ensures((next,request.1,bytes),Ok(Some(entry.value))),",
            "            text@ == entry.key@ && bytes@.len() >= #[trigger] text.spec_bytes().len() &&\n"
            "            #[trigger] read.ensures((next,request.1,bytes),Ok(Some(entry.value))),",
        ),
        Path("verification/hosted_identity_dispatch.rs"),
    )
    yield (
        "native related row may replace the value read at the captured header",
        Path("crates/astrid-storage/src/kv/tree/related_selection.rs"),
        lambda s: replace_once(
            s,
            "        exists|first:Vec<u8>,next:C,row:Row,text:&str,bytes:&Vec<u8>|\n"
            "            first@ == namespace.spec_bytes() + seq![0u8] + request.2.spec_bytes() &&\n"
            "            #[trigger] load.ensures((request.0,request.1,first),Ok((next,Some(row)))) &&\n"
            "            #[trigger] select.ensures((row,),Ok(entry.key)) &&\n"
            "            text@ == entry.key@ && bytes@ == namespace.spec_bytes() + seq![0u8] + #[trigger] text.spec_bytes() &&\n"
            "            #[trigger] read.ensures((next,request.1,bytes),Ok(Some(entry.value))),",
            "        exists|first:Vec<u8>,next:C,row:Row|\n"
            "            first@ == namespace.spec_bytes() + seq![0u8] + request.2.spec_bytes() &&\n"
            "            #[trigger] load.ensures((request.0,request.1,first),Ok((next,Some(row)))) &&\n"
            "            #[trigger] select.ensures((row,),Ok(entry.key)),",
        ),
        Path("verification/hosted_identity_dispatch.rs"),
    )
    yield (
        "identity related result may substitute the selected key",
        Path("crates/astrid-storage/src/identity/snapshot_address.rs"),
        lambda s: replace_once(
            s,
            "ensures out == if selected matches Some(key) && key@ == observed@ {\n"
            "        Ok(row)\n"
            "    } else { Err(mismatch) },",
            "ensures out.is_ok() ==> out == Ok(row),",
        ),
        Path("verification/hosted_identity_dispatch.rs"),
    )
    yield (
        "dependent identity key may misrepresent the selected UUID",
        Path("crates/astrid-storage/src/identity/snapshot_address.rs"),
        lambda s: replace_once(
            s,
            "            #[trigger] identity.ensures((&bound,),id) && spells_user_key(id@,key@),",
            "            #[trigger] identity.ensures((&bound,),id),",
        ),
        Path("verification/hosted_identity_dispatch.rs"),
    )
    yield (
        "identity key encoder may spell a different UUID",
        Path("crates/astrid-storage/src/identity/snapshot_address.rs"),
        lambda s: replace_once(s, "ensures spells_user_key(id@,out@),", "ensures out.len() == 41,"),
        Path("verification/hosted_identity_dispatch.rs"),
    )
    yield (
        "snapshot link may accept a different derived address",
        Path("crates/astrid-storage/src/identity/record_binding.rs"),
        lambda s: replace_once(
            s,
            "ensures exists|actual:String| #[trigger] address.ensures((&row,),actual) &&\n"
            "        out == if actual@ == expected@ { Ok(row) } else { Err(mismatch) },",
            "ensures out.is_ok() ==> out == Ok(row),",
        ),
        Path("verification/hosted_identity_dispatch.rs"),
    )
    yield (
        "snapshot UUID binding may replace the decoded row",
        Path("crates/astrid-storage/src/identity/snapshot_address.rs"),
        lambda s: replace_once(s, "        decode.ensures((value,),Ok(row)) &&", "        true &&"),
        Path("verification/hosted_identity_dispatch.rs"),
    )
    yield (
        "snapshot user decode can replace the selected decoder error",
        Path("crates/astrid-storage/src/identity/snapshot_address.rs"),
        lambda s: replace_once(s, "decode.ensures((value,),Err(error))) ||", "true) ||"),
        Path("verification/hosted_identity_dispatch.rs"),
    )
    yield (
        "decoded user UUID may escape the addressed UUID",
        Path("crates/astrid-storage/src/identity/record_binding.rs"),
        lambda s: replace_once(
            s,
            "ensures exists|actual:[u8;16]| #[trigger] address.ensures((&row,),actual) &&\n"
            "        out == if actual@ == expected@ { Ok(row) } else { Err(mismatch) },",
            "ensures out.is_ok() ==> out == Ok(row),",
        ),
        Path("crates/astrid-storage/src/identity/snapshot_address.rs"),
    )
    yield (
        "checkpoint content can release an incomplete extent",
        Path("crates/astrid-storage/src/content_dag/file_wire.rs"),
        lambda text: replace_once(
            text,
            "    ensures if expected == written { out == Ok(result) }\n"
            "        else { out matches Err(error) && mismatch.ensures((), error) },",
            "    ensures out.is_ok() ==> out == Ok(result),",
        ),
        Path("verification/hosted_identity_dispatch.rs"),
    )
    yield (
        "certified full-file read requests a shifted range",
        Path("crates/astrid-storage/src/content_dag/file_wire.rs"),
        lambda text: replace_once(
            text,
            "    read(opened,0,length)",
            "    read(opened,1,length)",
        ),
    )
    yield (
        "certified file read loses the admitted reconstruction result",
        Path("crates/astrid-storage/src/content_dag/file_wire.rs"),
        lambda text: replace_once(
            text,
            "if file == member { read.ensures((opened,),out) }",
            "if file == member { true }",
        ),
        Path("verification/hosted_identity_dispatch.rs"),
    )
    yield (
        "checkpoint membership can release another opened descriptor",
        Path("crates/astrid-storage/src/content_dag/file_wire.rs"),
        lambda text: replace_once(
            text,
            "    ensures exists|file: ObjectId| #[trigger] identify.ensures((&opened,), file)\n"
            "        && out == if file == member { Some(opened) } else { None },",
            "    ensures out.is_none() || out == Some(opened),",
        ),
        Path("verification/hosted_identity_dispatch.rs"),
    )
    yield (
        "snapshot opened content can name a different spill file",
        Path("crates/astrid-storage/src/kv/tree/related_selection.rs"),
        lambda text: replace_once(
            text,
            "    ensures out == (file == opened && declared == observed && profile_matches),",
            "    ensures out ==> declared == observed && profile_matches,",
        ),
        Path("verification/hosted_identity_dispatch.rs"),
    )
    yield (
        "certified snapshot can ignore the carrying owner",
        Path("crates/astrid-storage/src/kv/tree/related_selection.rs"),
        lambda text: replace_once(
            text,
            "    ensures out == (owner_matches && certificate.is_some() && certificate == tree),",
            "    ensures out ==> certificate.is_some() && certificate == tree,",
        ),
        Path("verification/hosted_identity_dispatch.rs"),
    )
    yield (
        "snapshot can select a certificate for another checkpoint",
        Path("crates/astrid-storage/src/kv/tree/related_selection.rs"),
        lambda text: replace_once(
            text,
            "            && out == if observed == tree { Some(certificate) } else { None },",
            "            && (out.is_none() || out == Some(certificate)),",
        ),
        Path("verification/hosted_identity_dispatch.rs"),
    )
    yield (
        "snapshot can read through an overlay deletion",
        Path("crates/astrid-storage/src/kv/tree/related_selection.rs"),
        lambda text: replace_once(
            text,
            "            None => out == Ok(None),\n            Some(stored) =>",
            "            None => true,\n            Some(stored) =>",
        ),
        Path("verification/hosted_identity_dispatch.rs"),
    )
    yield (
        "dependent snapshot can discard a read or selection error",
        Path("crates/astrid-storage/src/kv/tree/related_selection.rs"),
        lambda text: replace_once(
            text,
            "        Err(error) => load.ensures((context, header, first), Err(error))\n"
            "            || (exists|next: C, row: Row|\n"
            "                #[trigger] load.ensures((context, header, first), Ok((next, Some(row))))\n"
            "                && #[trigger] select.ensures((row,), Err(error)))\n"
            "            || (exists|next: C, row: Row, key: Key|\n"
            "                #[trigger] load.ensures((context, header, first), Ok((next, Some(row))))\n"
            "                && #[trigger] select.ensures((row,), Ok(key))\n"
            "                && #[trigger] read.ensures((next, header, &key), Err(error))),",
            "        Err(_) => true,",
        ),
        Path("verification/hosted_identity_dispatch.rs"),
    )
    yield (
        "dependent snapshot target can leave its namespace",
        Path("crates/astrid-storage/src/kv/tree/related_selection.rs"),
        lambda text: replace_once(
            text,
            "    ensures out.0 == key, encode.ensures((namespace, &key), out.1),",
            "    ensures out.0 == key,",
        ),
        Path("verification/hosted_identity_dispatch.rs"),
    )
    yield (
        "dependent snapshot can return a different row",
        Path("crates/astrid-storage/src/kv/entry.rs"),
        lambda text: replace_once(
            text,
            "            Some(((key, _), value)) => out matches Some(row)\n                && row.namespace == namespace && row.key == key && row.value == value,",
            "            Some(_) => out.is_some(),",
        ),
        Path("verification/hosted_identity_dispatch.rs"),
    )
    yield (
        "identity snapshot link can select a target from different bytes",
        Path("crates/astrid-storage/src/identity/record_binding.rs"),
        lambda text: replace_once(
            text,
            "            #[trigger] decode.ensures((value,), Ok(row)) && #[trigger] bind.ensures((address, row), Ok(bound))",
            "            #[trigger] bind.ensures((address, row), Ok(bound))",
        ),
        Path("verification/hosted_identity_dispatch.rs"),
    )
    yield (
        "identity snapshot decoder loses the selected row bytes",
        Path("crates/astrid-storage/src/identity/snapshot_address.rs"),
        lambda text: replace_once(
            text,
            "            #[trigger] spells_user_key(id@, key@) && #[trigger] decode.ensures((value,), Ok(row))",
            "            #[trigger] spells_user_key(id@, key@)",
        ),
        Path("verification/hosted_identity_dispatch.rs"),
    )
    yield (
        "recovered arena reader can retain its previous generation",
        Path("crates/astrid-storage/src/engine/durable/read_admission.rs"),
        lambda text: replace_once(
            text,
            "        ensures reader.file == file, reader.generation != previous,\n            reader.generation == if previous == u64::MAX { 0 } else { previous + 1 },",
            "        ensures reader.file == file,",
        ),
        Path("verification/hosted_identity_dispatch.rs"),
    )
    yield (
        "recovery readiness loses the exact installed state",
        Path("crates/astrid-storage/src/engine/durable/recovery_barrier.rs"),
        lambda text: replace_once(
            text,
            "            && install.ensures((state,), installed) && ready.ensures((&installed,), ()),",
            "            && ready.ensures((&installed,), ()),",
        ),
        Path("verification/hosted_identity_dispatch.rs"),
    )
    yield (
        "in-process recovery loses the published root map",
        Path("crates/astrid-storage/src/engine/durable/recovery_barrier.rs"),
        lambda text: replace_once(
            text,
            "            Ok(installed) => installed == state && publish.ensures((&state,), Ok(())),",
            "            Ok(_) => publish.ensures((&state,), Ok(())),",
        ),
        Path("verification/hosted_identity_dispatch.rs"),
    )
    yield (
        "durable root read can admit an unavailable engine",
        Path("crates/astrid-storage/src/engine/durable/root_transition.rs"),
        lambda text: replace_once(
            text,
            "    ensures out == if poisoned { Err(recovery) } else if !has_files { Err(closed) } else { Ok(()) },",
            "    ensures true,",
        ),
        Path("verification/hosted_identity_dispatch.rs"),
    )
    yield (
        "durable root read can ignore the writer guard or owner",
        Path("crates/astrid-storage/src/engine/durable/root_transition.rs"),
        lambda text: replace_once(
            text,
            "        Ok(guard) => out matches Ok(root) && read.ensures((guard, owner), root),",
            "        Ok(_) => out.is_ok(),",
        ),
        Path("verification/hosted_identity_dispatch.rs"),
    )
    yield (
        "identity snapshot loses the sampled root and owner",
        Path("crates/astrid-storage/src/kv/tree/root_capture.rs"),
        lambda text: replace_once(
            text,
            "    ensures captured(owner, pin, sample, empty, decode, out),",
            "    ensures true,",
        ),
        Path("verification/hosted_identity_dispatch.rs"),
    )
    yield (
        "identity snapshot loses the namespace of the user key",
        Path("crates/astrid-storage/src/identity/snapshot_address.rs"),
        lambda text: replace_once(
            text,
            "        (out == Err(AddressError::Namespace)) == (expected@ != observed@),\n",
            "",
        ),
        Path("verification/hosted_identity_dispatch.rs"),
    )
