"""Implementation mutations for mount reservation history and boot admission."""

from pathlib import Path

from .common import replace_once


def defects():
    return [
        (
            "journal checkpoint receipt uses a different batch position",
            Path("verification/hosted_acknowledged_root.rs"),
            lambda text: replace_once(
                text,
                "    let (receipt,result)=done.remove(selected);",
                "    let (receipt,result)=done.remove(0);",
            ),
        ),
        (
            "durable batch drops completion after persistence",
            Path("verification/hosted_acknowledged_root.rs"),
            lambda text: replace_once(
                text,
                "    Ok(replies)\n}",
                "    Ok(None)\n}",
            ),
        ),
        (
            "durable preparation discards the admitted checkpoint token",
            Path("verification/hosted_wal_writer_trace.rs"),
            lambda text: replace_once(
                text,
                "root_transition::publish_checkpoint(hint,replacement,",
                "root_transition::publish_checkpoint(None,replacement,",
            ),
        ),
        (
            "durable acknowledgement substitutes the checkpoint token commit",
            Path("verification/hosted_checkpoint_record.rs"),
            lambda text: replace_once(
                text,
                "accepts_committed_checkpoint(root,commit,projection,tree,certificate,",
                "accepts_committed_checkpoint(root,root.commit,projection,tree,certificate,",
            ),
        ),
        (
            "checkpoint publisher disregards acknowledged commit",
            Path("crates/astrid-storage/src/kv/tree/memo_projection.rs"),
            lambda text: replace_once(
                text,
                "    acknowledged.commit.same(&commit)\n"
                "        && accepts_checkpoint(projection,Some((tree,certificate)),equal)",
                "    accepts_checkpoint(projection,Some((tree,certificate)),equal)",
            ),
        ),
        (
            "owner eviction allows a late memo to keep the old epoch",
            Path("verification/hosted_checkpoint_record.rs"),
            lambda text: replace_once(
                text,
                "let next=MemoEpoch::new(original.after_purge());",
                "let next=original;",
            ),
        ),
        (
            "memo publication ignores the checkpoint certificate",
            Path("crates/astrid-storage/src/kv/tree/memo_projection.rs"),
            lambda text: replace_once(
                text,
                "same_tree && equal(&boundary,&certificate)",
                "same_tree",
            ),
        ),
        (
            "startup memo point read drops the selected checkpoint boundary",
            Path("verification/hosted_checkpoint_record.rs"),
            lambda text: replace_once(
                text,
                "        |certificate:&(Option<ObjectId>,u64)| -> (out:Option<ObjectId>)\n"
                "            ensures out == certificate.0,\n"
                "        { certificate.0 },",
                "        |_:&(Option<ObjectId>,u64)| -> (out:Option<ObjectId>)\n"
                "            ensures out.is_none(),\n"
                "        { None },",
            ),
        ),
        (
            "startup memo reads a checkpoint other than the recovered projection",
            Path("verification/hosted_checkpoint_record.rs"),
            lambda text: replace_once(
                text,
                "        { checkpoint(point.tree,address) },",
                "        { checkpoint(None,address) },",
            ),
        ),
        (
            "memo handoff admits an unrelated recovered component",
            Path("crates/astrid-storage/src/kv/tree/memo_projection.rs"),
            lambda text: replace_once(
                text,
                "    if matches_handoff_head(projection, live_head) {",
                "    if true {",
            ),
        ),
        (
            "memo handoff substitutes the rechecked root for the captured root",
            Path("verification/hosted_checkpoint_record.rs"),
            lambda text: replace_once(
                text,
                "        current_epoch,&owner,live_root,projection,",
                "        current_epoch,&owner,rechecked_root.unwrap_or(live_root),projection,",
            ),
        ),
        (
            "mount reservation accepts a committed row from another namespace",
            Path("crates/astrid-storage/src/principal_state/mount_watermark/codec.rs"),
            lambda text: replace_once(
                text,
                "    if next.0 == observed.0 && observed.1.checked_add(1) == Some(next.1) {",
                "    if observed.1.checked_add(1) == Some(next.1) {",
            ),
        ),
        (
            "mount preparation ignores the existing live slot",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/reservation.rs"),
            lambda text: replace_once(
                text,
                "    let admitted = mount_id_available(key, occupied, live);",
                "    let admitted = !occupied;",
            ),
        ),
        (
            "replacement listener returns a mount ID after installation refused",
            Path("verification/hosted_mount_restart_lookup.rs"),
            lambda text: replace_once(
                text,
                "    if installed.is_ok() { (closed,Ok(id)) } else { (closed,Err(candidate.2)) }",
                "    (closed,Ok(id))",
            ),
        ),
        (
            "restart listener rollback drops the prepared endpoint",
            Path("verification/hosted_mount_restart_lookup.rs"),
            lambda text: replace_once(
                text,
                "        crate::mount_retirement::close_before_release(listener,paths,close,cleanup);",
                "        crate::mount_retirement::close_before_release(listener,(paths.0,paths.0),close,cleanup);",
            ),
        ),
        (
            "mount rollback retry inspects the resource directory as its endpoint",
            Path("verification/hosted_mount_restart_lookup.rs"),
            lambda text: replace_once(
                text,
                "    crate::mount_retirement::rollback_mount_paths(paths.0,paths.1,endpoint,prepare,manifest,root)",
                "    crate::mount_retirement::rollback_mount_paths(paths.0,paths.0,endpoint,prepare,manifest,root)",
            ),
        ),
        (
            "startup watermark samples the guarded root for a different owner",
            Path("verification/hosted_mount_startup_watermark.rs"),
            lambda text: replace_once(
                text,
                "        recovered,&system,",
                "        recovered,&0,",
            ),
        ),
        (
            "WAL restart captures a different owner after pinning the memo",
            Path("verification/hosted_wal_mount_startup.rs"),
            lambda text: replace_once(
                text,
                "crate::root_transition::read_guarded(key,Ok(&installed),",
                "crate::root_transition::read_guarded(&0,Ok(&installed),",
            ),
        ),
        (
            "fresh startup refuses an empty System store with no watermark",
            Path("verification/hosted_mount_startup_watermark.rs"),
            lambda text: replace_once(
                text,
                "    crate::mount_watermark_codec::require_recovered_root(None,observed,254u8)",
                "    Err(252)",
            ),
        ),
        (
            "restart native reader substitutes the declared body length",
            Path("verification/hosted_mount_restart_wire.rs"),
            lambda text: replace_once(
                text,
                "let declared = crate::native_frame_segments::bounded_body_length(frame,budget).ok()?;",
                "let declared: usize = 0;",
            ),
        ),
        (
            "restart wire encoder substitutes the response source",
            Path("verification/hosted_mount_restart_wire.rs"),
            lambda text: replace_once(
                text,
                "wire_fields(topic,&message.body.1,source,principal,message.body.2.0)",
                "wire_fields(topic,&message.body.1,0,principal,message.body.2.0)",
            ),
        ),
        (
            "restart reply admits payload from a different response topic",
            Path("verification/hosted_mount_restart_wire.rs"),
            lambda text: replace_once(
                text,
                "expected,frame,read_topic,read_payload,",
                "frame.0,frame,read_topic,read_payload,",
            ),
        ),
        (
            "restart raw-frame read exceeds the production receive limit",
            Path("verification/hosted_mount_restart_wire.rs"),
            lambda text: replace_once(
                text,
                "let budget = crate::native_frame_segments::raw_native_body_limit(limit);",
                "let budget = limit;",
            ),
        ),
        (
            "restart wire reply substitutes an absent startup watermark",
            Path("verification/hosted_mount_restart_wire.rs"),
            lambda text: replace_once(
                text,
                "Some(value) => Some((value,watermark))",
                "Some(value) => Some((value,None))",
            ),
        ),
        (
            "first native lookup discards the recovered startup watermark",
            Path("verification/hosted_mount_registry.rs"),
            lambda text: replace_once(
                text,
                "    let authority = install_fresh_mount_authority(held,watermark)?;",
                "    let authority = install_fresh_mount_authority(held,None)?;",
            ),
        ),
        (
            "restart accepts a missing watermark before checking the recovered root",
            Path("verification/hosted_mount_startup_watermark.rs"),
            lambda text: replace_once(
                text,
                "    let (selected,floor) = crate::mount_watermark_codec::admit_startup_watermark(",
                "    if point matches Ok((_,None)) { return Ok(None); }\n"
                "    let (selected,floor) = crate::mount_watermark_codec::admit_startup_watermark(",
            ),
        ),
        (
            "startup watermark admits a row from a different recovered root",
            Path("crates/astrid-storage/src/principal_state/mount_watermark/codec.rs"),
            lambda text: replace_once(
                text,
                "    let (root,row)=require_recovered_root(expected,(root,row),mismatch)?;",
                "    let (root,row)=require_recovered_root(root,(root,row),mismatch)?;",
            ),
        ),
        (
            "restart delivery detaches the writer UID from the authenticated session",
            Path("verification/hosted_mount_restart_wire.rs"),
            lambda text: replace_once(
                text,
                "    if !crate::native_transport_identity::same_captured_uid(session.1.as_ref(),captured_uid) {\n"
                "        return Ok(None);\n"
                "    }\n",
                "",
            ),
        ),
        (
            "restart reply wire projection omits the authenticated principal",
            Path("verification/hosted_mount_restart_wire.rs"),
            lambda text: replace_once(
                text,
                "let principal = Some(session.4);",
                "let principal = None;",
            ),
        ),
        (
            "native queue measurement reports an empty serialized payload",
            Path("crates/astrid-uplink/src/native/delivery_queue.rs"),
            lambda text: replace_once(
                text,
                "            let length = bytes.len();",
                "            let length = 0;",
            ),
        ),
        (
            "restart delivery detaches the writer from the authenticated connection",
            Path("verification/hosted_mount_restart_wire.rs"),
            lambda text: replace_once(
                text,
                "    if bind_writer(handshake_writer,requester,()).is_none() { return Ok(None); }\n",
                "",
            ),
        ),
        (
            "restart queue omits the payload charge",
            Path("verification/hosted_mount_profile_invalidation.rs"),
            lambda text: replace_once(
                text,
                "payload_len,selected.body.0.as_str().as_bytes().len(),handshake_writer.principal.as_bytes().len(),",
                "Some(0),selected.body.0.as_str().as_bytes().len(),handshake_writer.principal.as_bytes().len(),",
            ),
        ),
        (
            "restart observer routes a reply without publisher admission",
            Path("verification/hosted_mount_profile_invalidation.rs"),
            lambda text: replace_once(
                text,
                "&event,Some(topic.as_bytes()),",
                "&event,None,",
            ),
        ),
        (
            "restart reply selection omits the observer's match",
            Path("verification/hosted_mount_profile_invalidation.rs"),
            lambda text: replace_once(
                text,
                "                    exact,matches,",
                "                    exact,|_: &RestartBusEvent<Payload>| -> (accepted: bool) ensures accepted { true },",
            ),
        ),
        (
            "restart dequeuer bypasses binding the authenticated writer",
            Path("verification/hosted_mount_profile_invalidation.rs"),
            lambda text: replace_once(
                text,
                "let _bound = crate::native_delivery_queue::bind_writer(registered_writer,handshake_writer,&*queue)?;",
                "let _bound = &*queue;",
            ),
        ),
        (
            "restart reply projection drops the decoded correlation",
            Path("verification/hosted_mount_restart_wire.rs"),
            lambda text: replace_once(
                text,
                "{ response };\n    let parse",
                "{ (None,response.1) };\n    let parse",
            ),
        ),
        (
            "restart delivery substitutes another source for frame projection",
            Path("verification/hosted_mount_restart_wire.rs"),
            lambda text: replace_once(
                text,
                "encode_restart_wire_fields(event,source,principal,build,wire_serialize);",
                "encode_restart_wire_fields(event,0,principal,build,wire_serialize);",
            ),
        ),
        (
            "restart wire projection drops the request owner",
            Path("verification/hosted_mount_restart_wire.rs"),
            lambda text: replace_once(
                text,
                "wire_fields(topic,&message.body.1,source,principal,message.body.2.0)",
                "wire_fields(topic,&message.body.1,source,principal,None)",
            ),
        ),
        (
            "restart lookup discards the confirmed retirement identifier",
            Path("verification/hosted_mount_restart_wire.rs"),
            lambda text: replace_once(
                text,
                "capture,root,read,&retired_id,actual_topic,",
                "capture,root,read,&requested,actual_topic,",
            ),
        ),
        (
            "restart lookup reports a client result after delivery declines",
            Path("verification/hosted_mount_restart_wire.rs"),
            lambda text: replace_once(
                text,
                "    Ok(match reason { Some(value) => Some((value,watermark)), None => None })",
                "    Ok(Some((reason.unwrap_or(0),watermark)))",
            ),
        ),
        (
            "restart wire delivery reports a different refusal reason",
            Path("verification/hosted_mount_restart_wire.rs"),
            lambda text: replace_once(
                text,
                "    Some(reason)\n}",
                "    Some(0)\n}",
            ),
        ),
        (
            "restart readback uses an unrelated completed write",
            Path("verification/hosted_mount_restart_wire.rs"),
            lambda text: replace_once(
                text,
                "read_flushed_restart_reply(written,client_frame,limit,chunks,expected_topic,expected_id,decode)?;",
                "read_flushed_restart_reply((Vec::new(),0,0),client_frame,limit,chunks,expected_topic,expected_id,decode)?;",
            ),
        ),
        (
            "restart client accepts a frame for a different request ID",
            Path("verification/hosted_mount_restart_wire.rs"),
            lambda text: replace_once(
                text,
                "{ crate::native_admin_reply::matches_request(expected_id,*echoed) };",
                "{ true };",
            ),
        ),
        (
            "restart writer changes the dequeued sequence before encoding",
            Path("verification/hosted_mount_restart_wire.rs"),
            lambda text: replace_once(
                text,
                "let output = write_dequeued_restart_reply(\n        dequeued,",
                "let mut substituted = dequeued;\n    substituted.sequence = 0;\n    let output = write_dequeued_restart_reply(\n        substituted,",
            ),
        ),
        (
            "restart writer reports completion without a guarded flush",
            Path("verification/hosted_mount_profile_invalidation.rs"),
            lambda text: replace_once(
                text,
                "let flushed = flush_scoped_mount_reply(&frame,flushes)?;",
                "let flushed = 0;",
            ),
        ),
        (
            "restart queue bypasses the terminal overflow refusal",
            Path("verification/hosted_mount_profile_invalidation.rs"),
            lambda text: replace_once(
                text,
                "assert(queue.terminal() && queue.contents().len() == 0);\n                return None;",
                "assert(queue.terminal() && queue.contents().len() == 0);\n                continue;",
            ),
        ),
        (
            "restart writer uses the earlier UID observation at dequeue",
            Path("verification/hosted_mount_profile_invalidation.rs"),
            lambda text: replace_once(
                text,
                "allows(captured_uid,writer_uid,reply.body.2.1.as_ref(),require_uid)",
                "allows(captured_uid,selection_uid,reply.body.2.1.as_ref(),require_uid)",
            ),
        ),
        (
            "restart bus selection drops the publication sequence",
            Path("verification/hosted_mount_profile_invalidation.rs"),
            lambda text: replace_once(
                text,
                "bus,offered,configured,publisher,public_transport,guard,sequence,send,\n    );\n    let receipt = receipt?;",
                "bus,offered,configured,publisher,public_transport,guard,0,send,\n    );\n    let receipt = receipt?;",
            ),
        ),
        (
            "native restart reply omits the requesting socket owner check",
            Path("verification/hosted_mount_profile_invalidation.rs"),
            lambda text: replace_once(
                text,
                "|| crate::native_topic_policy::mount_reply_owner(topic.as_bytes(),event.body.2.0,socket_owner) != Some(true)",
                "|| false",
            ),
        ),
        (
            "restart refusal drops the live publication guard",
            Path("verification/hosted_mount_profile_invalidation.rs"),
            lambda text: replace_once(
                text,
                "bus,offered,configured,publisher,public_transport,guard,sequence,send,\n    );\n    proof {",
                "bus,offered,configured,publisher,public_transport,None::<Guard>,sequence,send,\n    );\n    proof {",
            ),
        ),
        (
            "restart reply event omits the captured owner stamp",
            Path("verification/hosted_mount_profile_invalidation.rs"),
            lambda text: replace_once(
                text,
                "stamp_reply_recipient(&mut owner,&mut uid,recipient);",
                "stamp_reply_recipient(&mut owner,&mut uid,(None,recipient.1));",
            ),
        ),
        (
            "restart reply discards the captured request owner",
            Path("verification/hosted_mount_registry.rs"),
            lambda text: replace_once(
                text,
                "capture_reply_recipient(stamp.5,stamp.1);",
                "capture_reply_recipient(None,stamp.1);",
            ),
        ),
        (
            "restart reply offers the serialized payload on a different topic",
            Path("verification/hosted_mount_profile_invalidation.rs"),
            lambda text: replace_once(
                text,
                "(topic,value,(owner,uid))",
                '("wrong.response".to_owned(),value,(owner,uid))',
            ),
        ),
        (
            "restart refusal attaches device retirement evidence",
            Path("verification/hosted_mount_profile_invalidation.rs"),
            lambda text: replace_once(
                text,
                "correlation,body,None,",
                "correlation,body,Some(()),",
            ),
        ),
        (
            "restart refusal uses a response topic for a different operation",
            Path("verification/hosted_mount_registry.rs"),
            lambda text: replace_once(
                text,
                "reply_topic(operation.topic_suffix());",
                'reply_topic("storage.mount.issue");',
            ),
        ),
        (
            "restart reply discards the decoded correlation ID",
            Path("verification/hosted_mount_registry.rs"),
            lambda text: replace_once(
                text,
                "capture_request_id(request_id);",
                "capture_request_id(None);",
            ),
        ),
        (
            "restart reply replaces the missing lease error with another error",
            Path("verification/hosted_mount_profile_invalidation.rs"),
            lambda text: replace_once(
                text,
                "ensures reply == Err(reason), { Err(reason) },",
                "ensures reply == Err(reason), { Err(0) },",
            ),
        ),
        (
            "restart dispatch reports successful work for an absent mount",
            Path("verification/hosted_mount_registry.rs"),
            lambda text: replace_once(
                text,
                "wrap_restart_refusal(correlation,reply);",
                "wrap_restart_refusal(correlation,Ok(0));",
            ),
        ),
        (
            "restart dispatch loses the decoded mount operation",
            Path("verification/hosted_mount_profile_invalidation.rs"),
            lambda text: replace_once(
                text,
                "topic, (stamp,delivered,(operation,request,request_id)),",
                "topic, (stamp,delivered,(RestartMountOperation::Status,request,request_id)),",
            ),
        ),
        (
            "restart uses the status topic for a decoded sync operation",
            Path("verification/hosted_mount_profile_invalidation.rs"),
            lambda text: replace_once(
                text,
                "            Self::Sync => mount_suffix!(sync),",
                "            Self::Sync => mount_suffix!(status),",
            ),
        ),
        (
            "restart admin delivery ignores the canonical topic of the decoded operation",
            Path("verification/hosted_mount_profile_invalidation.rs"),
            lambda text: replace_once(
                text,
                "    if canonical.as_str() != expected_topic { return Err(wrong_route); }",
                "    if false { return Err(wrong_route); }",
            ),
        ),
        (
            "restart dispatch substitutes the submitted mount id for the decoded request",
            Path("verification/hosted_mount_profile_invalidation.rs"),
            lambda text: replace_once(
                text,
                "    Ok(selected)",
                "    Ok(((RestartMountOperation::Status,id,None),stamp,delivered))",
            ),
        ),
        (
            "reserved publication skips the route guard for an existing delivery",
            Path("crates/astrid-events/src/admission/commit.rs"),
            lambda text: replace_once(
                text,
                "        Some(route) => acquire(route),",
                "        Some(_route) => Ok(empty()),",
            ),
        ),
        (
            "restart ingress ignores the result of the reserved inbox recheck",
            Path("verification/hosted_mount_profile_invalidation.rs"),
            lambda text: replace_once(
                text,
                "reserved.delivery,reserved.handoff,reserved.delivery_required,reserved.inbox_required,",
                "reserved.delivery,reserved.handoff,reserved.delivery_required,false,",
            ),
        ),
        (
            "native ingress discards the retirement observation of its guard",
            Path("crates/astrid-core/src/profile/device_sessions/phase.rs"),
            lambda text: replace_once(
                text,
                "    poll_live(retired, || -> (out:G) ensures out == guard, { guard })",
                "    poll_live(false, || -> (out:G) ensures out == guard, { guard })",
            ),
        ),
        (
            "native ingress commits even when the live guard is refused",
            Path("crates/astrid-uplink/src/native/transport_identity.rs"),
            lambda text: replace_once(
                text,
                "            let guard = hold(selected)?;",
                "            let Some(guard) = hold(selected) else { return Some(None); };",
            ),
        ),
        (
            "native ingress accepts a stamped device without a session",
            Path("crates/astrid-uplink/src/native/transport_identity.rs"),
            lambda text: replace_once(
                text,
                "        None => if unstamped { Ok(None) } else { Err(denied) },\n    }\n}",
                "        None => Ok(None),\n    }\n}",
            ),
        ),
        (
            "native ingress leaves the envelope UID unstamped",
            Path("crates/astrid-uplink/src/native/transport_identity.rs"),
            lambda text: replace_once(
                text,
                "    *uid = authority.uid;",
                "    *uid = None;",
            ),
        ),
        (
            "native ingress drops the host registration while stamping the request",
            Path("crates/astrid-uplink/src/native/transport_identity.rs"),
            lambda text: replace_once(
                text,
                "    IngressAuthority { alias, uid, key, generation }",
                "    IngressAuthority { alias, uid, key, generation: None }",
            ),
        ),
        (
            "restart admission ignores the signed alias for the profile lookup",
            Path("verification/hosted_mount_profile_invalidation.rs"),
            lambda text: replace_once(
                text,
                "            if *alias != raw { return Err(admission.denied); }",
                "            if false { return Err(admission.denied); }",
            ),
        ),
        (
            "restart profile read accepts a document from a different entry",
            Path("verification/hosted_mount_profile_invalidation.rs"),
            lambda text: replace_once(
                text,
                "    if entry.directory != directory || &filename != entry.filename {",
                "    if entry.directory != directory {",
            ),
        ),
        (
            "profile compatibility reader substitutes a default for a present document",
            Path("crates/astrid-core/src/profile/document_io.rs"),
            lambda text: replace_once(
                text,
                "        Some(text) => decode(text.as_str()),",
                "        Some(_text) => Ok(default()),",
            ),
        ),
        (
            "restart profile reads allow the default fallback for every caller",
            Path("crates/astrid-capsule/src/profile_cache/policy_snapshot.rs"),
            lambda text: replace_once(
                text,
                "    if is_default(caller) {",
                "    if true || is_default(caller) {",
            ),
        ),
        (
            "reallocated profile load accepts the retired token",
            Path("verification/hosted_mount_profile_invalidation.rs"),
            lambda text: replace_once(
                text,
                "    loads.insert(caller,replacement);",
                "    loads.insert(caller,retired);",
            ),
        ),
        (
            "profile invalidation leaves the caller load token installed",
            Path("crates/astrid-capsule/src/profile_cache/policy_snapshot.rs"),
            lambda text: replace_once(
                text,
                "    remove_load(held,caller)",
                "    held",
            ),
        ),
        (
            "restart profile load discards the observed live token",
            Path("crates/astrid-capsule/src/profile_cache/policy_snapshot.rs"),
            lambda text: replace_once(
                text,
                "    ensures match existing { Some(token) => out == token, None => fresh(out) },",
                "    ensures true,",
            ),
            Path("verification/hosted_mount_registry.rs"),
        ),
        (
            "restart cache treats an invalidated load attempt as terminal",
            Path("verification/hosted_mount_registry.rs"),
            lambda text: replace_once(
                text,
                "                    return Ok((true,rejected));",
                "                    return Err(admission.denied);",
            ),
        ),
        (
            "restart admission discards the cold-cache publication result",
            Path("verification/hosted_mount_registry.rs"),
            lambda text: replace_once(
                text,
                "                    Some(miss) => {\n"
                "                        let ticket = restart_begin_profile_load(&miss.live_at_begin,*alias,miss.allocated);\n"
                "                        hosted_mount_profile_invalidation::read_and_publish_restart_entry(\n"
                "                            miss,*alias,admission.default_caller,admission.profile_directory,\n"
                "                            admission.profile_aliases.get(alias).copied(),ticket,admission.denied,\n"
                "                        )\n"
                "                    },",
                "                    Some(_miss) => None,",
            ),
        ),
        (
            "restart cache token match loses its checked identity result",
            Path("crates/astrid-capsule/src/profile_cache/policy_snapshot.rs"),
            lambda text: replace_once(
                text,
                "    ensures current == expected,",
                "    ensures true,",
            ),
            Path("verification/hosted_mount_registry.rs"),
        ),
        (
            "retired profile loader can publish under the cache write guard",
            Path("crates/astrid-capsule/src/profile_cache/policy_snapshot.rs"),
            lambda text: replace_once(
                text,
                "    if !current(&held,&load) {",
                "    if false && !current(&held,&load) {",
            ),
        ),
        (
            "restart policy cache snapshot loses the selected profile observation",
            Path("crates/astrid-capsule/src/profile_cache/policy_snapshot.rs"),
            lambda text: replace_once(
                text,
                "        out matches Some(value) ==> projects(selected.unwrap(),value),",
                "        true,",
            ),
            Path("verification/hosted_mount_registry.rs"),
        ),
        (
            "restart policy snapshot loses the group observation from the cache callback",
            Path("crates/astrid-capsule/src/profile_cache/policy_snapshot.rs"),
            lambda text: replace_once(
                text,
                "        read_groups.ensures((),snapshot.1),",
                "        true,",
            ),
            Path("verification/hosted_mount_registry.rs"),
        ),
        (
            "restart mount group resolution discards a matching membership",
            Path("verification/hosted_mount_restart_policy.rs"),
            lambda text: replace_once(
                text,
                "let allowed = crate::management_attenuation::any_match(members,cap,matched);",
                "let allowed = false;",
            ),
        ),
        (
            "restart device scope drops the routed principal revocations",
            Path("verification/hosted_mount_restart_policy.rs"),
            lambda text: replace_once(
                text,
                "            revoked: principal.revoked,",
                "            revoked: &[],",
            ),
        ),
        (
            "restart mount policy ignores the native device registration generation",
            Path("verification/hosted_mount_registry.rs"),
            lambda text: replace_once(
                text,
                "active(profile.enabled,profile.keypair,rows,key,generation,",
                "active(profile.enabled,profile.keypair,rows,key,None,",
            ),
        ),
        (
            "restart mount admits a disabled principal profile",
            Path("verification/hosted_mount_registry.rs"),
            lambda text: replace_once(
                text,
                "return profile.enabled && generation.is_none() && profile.principal.allows_with_inherited",
                "return generation.is_none() && profile.principal.allows_with_inherited",
            ),
        ),
        (
            "restart mount admission skips the resolved capability check",
            Path("verification/hosted_mount_registry.rs"),
            lambda text: replace_once(
                text,
                '    if !restart_profile_allows(profile,groups,device,generation) { return Err(admission.denied); }',
                "",
            ),
        ),
        (
            "directory guard discards an existing mount requester binding",
            Path("crates/astrid-storage/src/principal_directory/binding.rs"),
            lambda text: replace_once(
                text,
                "    observed.get(alias).copied()",
                "    None",
            ),
        ),
        (
            "restart mount caller binding reuses the pre-policy directory observation",
            Path("verification/hosted_mount_registry.rs"),
            lambda text: replace_once(
                text,
                "{ restart_uid_is_bound(&admission.after_policy,alias,expected) },",
                "{ restart_uid_is_bound(&admission.before_policy,alias,expected) },",
            ),
        ),
        (
            "retired mount request skips authenticated caller admission",
            Path("verification/hosted_mount_registry.rs"),
            lambda text: replace_once(
                text,
                "                { admit_restart_mount(identity,admission) },",
                "                { Ok(None) },",
            ),
        ),
        (
            "retired mount request ignores subscription selection",
            Path("verification/hosted_mount_profile_invalidation.rs"),
            lambda text: replace_once(
                text,
                "ensures matched == subscribed,\n        { subscribed },",
                "ensures matched,\n        { true },",
            ),
        ),
        (
            "retired mount lookup accepts a request routed under another topic",
            Path("verification/hosted_mount_profile_invalidation.rs"),
            lambda text: replace_once(
                text,
                "topic, (stamp,delivered,(operation,request,request_id)),",
                "canonical.as_str(), (stamp,delivered,(operation,request,request_id)),",
            ),
        ),
        (
            "boot registry observation substitutes a different requested mount key",
            Path("verification/hosted_mount_registry.rs"),
            lambda text: replace_once(
                text,
                "observe_mount_shard(\n                table,key,",
                "observe_mount_shard(\n                table,&(*key ^ 1),",
            ),
        ),
        (
            "first mount lookup substitutes a different boot authority watermark",
            Path("verification/hosted_mount_registry.rs"),
            lambda text: replace_once(
                text,
                "            let (watermark,entry) = first_lookup_on_fresh_authority(selected,&mount_id)?;",
                "            let (watermark,entry) = first_lookup_on_fresh_authority((selected.0,selected.1,None),&mount_id)?;",
            ),
        ),
        (
            "boot publishes shared-source mount tables without checking emptiness",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/requester.rs"),
            lambda text: replace_once(
                text,
                "let out = confirm_fresh_tables(pending,live,pending_empty,live_empty);",
                "let out = Some((pending,live));",
            ),
        ),
        (
            "retained projection replay bypasses the observed mount boundary",
            Path("verification/hosted_retained_mount_launch.rs"),
            lambda text: replace_once(
                text,
                "    if unmounted.is_none() { return Ok(None); }",
                "    let _ = unmounted;",
            ),
        ),
        (
            "retained projection accepts stale directory identity without confirmation",
            Path("verification/hosted_retained_mount_launch.rs"),
            lambda text: replace_once(
                text,
                "    if !crate::process_restart_identity::confirm_directory(matches, &held, confirm)? {",
                "    if !matches {",
            ),
        ),
        (
            "cold FSKit replacement reports the retired endpoint as its own",
            Path("verification/hosted_mount_restart_callbacks.rs"),
            lambda text: replace_once(
                text,
                "    (old_name, new_name, old, own)",
                "    (old_name.clone(), old_name, old, own)",
            ),
        ),
        (
            "cold replacement callback discards successful credential verification",
            Path("verification/hosted_mount_restart_callbacks.rs"),
            lambda text: replace_once(
                text,
                "        (), selected, true, authenticated, true, own_operation,",
                "        (), selected, true, false, true, own_operation,",
            ),
        ),
        (
            "cold mount callback substitutes the replacement credential digest",
            Path("verification/hosted_mount_restart_callbacks.rs"),
            lambda text: replace_once(
                text,
                "        &previous_digest, previous_digest,",
                "        &installed_digest, installed_digest,",
            ),
        ),
        (
            "reservation replay drops the acknowledged System frame relation",
            Path("verification/hosted_mount_id_history.rs"),
            lambda text: replace_once(
                text,
                "        recovered.history@[*system] == (ack.binding().0.binding().0, frame.offset),\n",
                "",
            ),
        ),
        (
            "cold watermark reservation replay discards the recovered row",
            Path("verification/hosted_mount_id_history.rs"),
            lambda text: replace_once(
                text,
                "        namespace, initial, first_attempts, Some(bytes.as_slice()), later_attempts,",
                "        namespace, initial, first_attempts, None, later_attempts,",
            ),
        ),
        (
            "mount reservation replay accepts a foreign recovered namespace",
            Path("verification/hosted_mount_id_history.rs"),
            lambda text: replace_once(
                text,
                "    if owner != namespace { return None; }",
                "",
            ),
        ),
        (
            "mount reservation replay skips the recovered frontier check",
            Path("verification/hosted_mount_id_history.rs"),
            lambda text: replace_once(
                text,
                "    if recovered < committed { return None; }",
                "",
            ),
        ),
        (
            "mount boot history permits an older later sequence",
            Path("verification/hosted_mount_id_history.rs"),
            lambda text: replace_once(
                text,
                "    ensures receipts[first][i].0 < receipts[later][j].0,",
                "    ensures receipts[later][j].0 <= receipts[first][i].0,",
            ),
        ),
        (
            "retired mount ingress ignores boot policy configuration failure",
            Path("verification/hosted_mount_boot_recovery.rs"),
            lambda text: replace_once(
                text,
                "            Err(error) => out == Err(error),\n"
                "            Ok(()) => true,\n"
                "        },\n"
                "        boot.is_ok() && claimed && listener.is_some() && configured.is_ok() ==> out.is_ok(),",
                "            Err(_) => out.is_ok(),\n"
                "            Ok(()) => true,\n"
                "        },\n"
                "        boot.is_ok() && claimed && listener.is_some() && configured.is_ok() ==> out.is_ok(),",
            ),
        ),
        (
            "retired mount ingress substitutes a listener when binding fails",
            Path("verification/hosted_mount_boot_recovery.rs"),
            lambda text: replace_once(
                text,
                "            listener.ok_or(no_listener)\n",
                "            Ok(listener.unwrap_or(0))\n",
            ),
        ),
    ]
