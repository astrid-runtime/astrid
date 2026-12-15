"""Device identity, retirement, and consent proof mutations."""

from pathlib import Path

from .common import replace_once


def request_identity_defects():
    yield (
        "retirement lookup may ignore closed principal admission",
        Path("crates/astrid-approval/src/allowance/usage.rs"),
        lambda text: replace_once(text, "    if closed(&held,principal) {return None;}", "    let _ = closed(&held,principal);"),
        Path("crates/astrid-approval/src/allowance/usage.rs"),
    )
    yield (
        "session egress selector may suppress a reported writer failure",
        Path("crates/astrid-capsule/src/engine/wasm/host/egress_reply.rs"),
        lambda text: replace_once(
            text,
            "Ok(d) => d == decision && old(writer).result(store,target,Ok(())),",
            "Ok(d) => d == decision && (store == Store::Session || old(writer).result(store,target,Ok(()))),",
        ),
        Path("verification/hosted_egress_reply.rs"),
    )
    yield (
        "fresh session egress may suppress a startup publication failure",
        Path("verification/hosted_retirement_recovery.rs"),
        lambda text: replace_once(
            text,
            "Ok(lookup_empty_session_egress(&allowances.0,&allowances.1,owner,endpoint)),\n"
            "        Err(error) => Err(error),",
            "Ok(lookup_empty_session_egress(&allowances.0,&allowances.1,owner,endpoint)),\n"
            "        Err(_) => Ok(false),",
        ),
        Path("verification/hosted_retirement_recovery.rs"),
    )
    yield (
        "session cleanup may replace the disconnecting owner",
        Path("verification/hosted_egress_reply.rs"),
        lambda text: replace_once(
            text,
            "retain_allowance_after_connection_close(previous,disconnecting,owner,session_only)",
            "retain_allowance_after_connection_close(previous,owner,owner,session_only)",
        ),
        Path("verification/hosted_egress_reply.rs"),
    )
    yield (
        "serialized session dispatch may reuse the original one-use count",
        Path("verification/hosted_egress_reply.rs"),
        lambda text: replace_once(
            text,
            "principal,second_guard,second_retired,request,principal,grant,false,first.1,",
            "principal,second_guard,second_retired,request,principal,grant,false,Some(1),",
        ),
        Path("verification/hosted_egress_reply.rs"),
    )
    yield (
        "guarded session lookup returns without consuming the selected use",
        Path("verification/hosted_egress_reply.rs"),
        lambda text: replace_once(
            text,
            "Some((held,next)) => (Some((held,remaining)),next),",
            "Some((held,_next)) => (Some((held,remaining)),remaining),",
        ),
        Path("verification/hosted_egress_reply.rs"),
    )
    yield (
        "allowance use may ignore the selected workspace",
        Path("crates/astrid-approval/src/allowance/usage.rs"),
        lambda text: replace_once(text, "&& workspace(entry,request) && action(entry,request)", "&& action(entry,request)"),
        Path("crates/astrid-approval/src/allowance/usage.rs"),
    )
    yield (
        "finite allowance use may be returned without consumption",
        Path("crates/astrid-approval/src/allowance/usage.rs"),
        lambda text: replace_once(text, "*count = count.saturating_sub(1);", "*count = count.saturating_sub(0);"),
        Path("crates/astrid-approval/src/allowance/usage.rs"),
    )
    yield (
        "session egress may use an allowance after availability is lost",
        Path("verification/hosted_egress_reply.rs"),
        lambda text: replace_once(text, "{ selected==owner && available && network_allowance(grant,*action) }", "{ selected==owner && network_allowance(grant,*action) }"),
        Path("verification/hosted_egress_reply.rs"),
    )
    yield (
        "network session allowance may accept a different capsule",
        Path("crates/astrid-approval/src/allowance/network_match.rs"),
        lambda text: replace_once(text, "if !same_capsule(grant.0,request.0) || !same_host(grant.1,request.1)", "if !same_host(grant.1,request.1)"),
        Path("crates/astrid-approval/src/allowance/network_match.rs"),
    )
    yield (
        "session egress lookup may lose the selected owner or action",
        Path("crates/astrid-capsule/src/engine/wasm/host/egress_reply.rs"),
        lambda text: replace_once(text, "&& lookup.ensures((principal,&action),out),", ","),
        Path("verification/hosted_egress_reply.rs"),
    )
    yield (
        "endpoint wildcard may bypass the literal host match",
        Path("crates/astrid-capsule/src/security/endpoint_match.rs"),
        lambda text: replace_once(text, "    if !same_host(name,host) {return false;}", "    if !same_host(name,host) {return true;}"),
        Path("crates/astrid-capsule/src/security/endpoint_match.rs"),
    )
    yield (
        "remembered egress may substitute an unrelated endpoint decision",
        Path("crates/astrid-capsule/src/engine/wasm/host/egress_reply.rs"),
        lambda text: replace_once(text, "&& matches.ensures((entries,host,port),out),", ","),
        Path("verification/hosted_egress_reply.rs"),
    )
    yield (
        "egress persistence may admit a different disk-loaded profile",
        Path("crates/astrid-capsule/src/profile_cache/command.rs"),
        lambda text: replace_once(text, "Some(pinned) if !equivalent(pinned,&loaded) => None,", "Some(_) => Some(loaded),"),
        Path("crates/astrid-capsule/src/profile_cache/command.rs"),
    )
    yield (
        "command transaction may ignore a retired responder on the loaded profile",
        Path("crates/astrid-capsule/src/profile_cache/command.rs"),
        lambda text: replace_once(text, "&& current(&profile, devices[1])", ""),
        Path("crates/astrid-capsule/src/profile_cache/command.rs"),
    )
    yield (
        "command grant save may lose the exact profile and grant",
        Path("crates/astrid-capsule/src/profile_cache/command.rs"),
        lambda text: replace_once(text, "&& save.ensures((profile,grant),result)", "&& true"),
        Path("verification/hosted_device_profile.rs"),
    )
    yield (
        "approval writer may lose the selected message decision",
        Path("crates/astrid-capsule/src/engine/wasm/host/consent_reply.rs"),
        lambda text: replace_once(
            text,
            "#[trigger] decision.ensures((event,),wire) && {\n        let scope = scope(wire@);",
            "{\n        let scope = #[trigger] scope(wire@);",
        ),
        Path("verification/hosted_consent_reply.rs"),
    )
    yield (
        "approval persistence may lose the payload request correlation",
        Path("crates/astrid-capsule/src/engine/wasm/host/consent_identity.rs"),
        lambda text: replace_once(text, "&& actual@ == request@)),", ")),"),
        Path("verification/hosted_consent_reply.rs"),
    )
    yield (
        "approval wait may lose the payload request correlation",
        Path("crates/astrid-capsule/src/engine/wasm/host/consent_identity.rs"),
        lambda text: replace_once(text, "&& response@ == request@,", "&& true,"),
        Path("verification/hosted_consent_reply.rs"),
    )
    yield (
        "approval wait may lose the matched event identity",
        Path("crates/astrid-capsule/src/engine/wasm/host/consent_identity.rs"),
        lambda text: replace_once(text, "Some(selected) => selected == event && exists", "Some(_) => exists"),
        Path("verification/hosted_consent_reply.rs"),
    )
    yield (
        "async session poll may omit the observed retirement",
        Path("crates/astrid-core/src/profile/device_sessions/phase.rs"),
        lambda text: replace_once(
            text,
            "out.is_none() ==> exists|next: C|\n            #[trigger] retirement_ready.ensures((context,),(next,true)),",
            "true,",
        ),
        Path("verification/hosted_request_identity.rs"),
    )
    yield (
        "signed socket poll may refuse without authority evidence",
        Path("crates/astrid-capsule/src/engine/wasm/request_identity.rs"),
        lambda text: replace_once(
            text, "out.is_none() ==> bind.ensures((identity,uid),None) || hold_live.ensures((),None),", "true,",
        ),
        Path("verification/hosted_request_identity.rs"),
    )
    yield (
        "signed request identity may omit the reason for refusal",
        Path("crates/astrid-capsule/src/engine/wasm/request_identity.rs"),
        lambda text: replace_once(
            text,
            "out.is_none() ==> bind.ensures((identity,uid),None)\n            || hold_live.ensures((),None),",
            "true,",
        ),
        Path("verification/hosted_request_identity.rs"),
    )
    yield (
        "request context may return the wrong selected identity field",
        Path("crates/astrid-capsule/src/engine/wasm/request_identity.rs"),
        lambda text: replace_once(text, "Field::Owner => owner.ensures((identity,),out),", "Field::Owner => true,"),
        Path("verification/hosted_request_identity.rs"),
    )
    yield (
        "guest uplink registration may substitute the platform",
        Path("crates/astrid-capsule/src/engine/wasm/guest_uplink.rs"),
        lambda text: replace_once(text, "&& fields.platform == endpoint.1", "&& true"),
        Path("verification/hosted_uplink_model.rs"),
    )
    yield (
        "guest uplink message may substitute its platform user",
        Path("crates/astrid-capsule/src/engine/wasm/guest_uplink.rs"),
        lambda text: replace_once(text, "out.platform_user_id == event.0,", "true,"),
        Path("verification/hosted_uplink_model.rs"),
    )
    yield (
        "guest uplink enqueue may lose the exact constructed message",
        Path("crates/astrid-capsule/src/engine/wasm/guest_uplink.rs"),
        lambda text: replace_once(
            replace_once(text, "Some(c) => exists|m: M, queued: bool|", "Some(_) => exists|m: M|"),
            "&& #[trigger] enqueue.ensures((guard,c,m),queued)\n            && out == Ok(queued),",
            ",",
        ),
        Path("verification/hosted_uplink_model.rs"),
    )
    yield (
        "guest uplink preparation may lose policy evidence for the exact endpoint",
        Path("crates/astrid-capsule/src/engine/wasm/guest_uplink.rs"),
        lambda text: replace_once(
            text, "(policy matches Some(check) ==> check.ensures((capsule,&endpoint),true))",
            "true",
        ),
        Path("verification/hosted_uplink_model.rs"),
    )
    yield (
        "guest uplink may return an unrelated registered id",
        Path("crates/astrid-capsule/src/engine/wasm/guest_uplink.rs"),
        lambda text: replace_once(
            text, "(Ok(guard),Ok(id)) => identity.ensures((&descriptor,),id)",
            "(Ok(guard),Ok(id)) => true",
        ),
        Path("verification/hosted_uplink_model.rs"),
    )
    for label, clause in [
        ("signed session liveness", "lookup.ensures((rep,),Ok(Source::Signed(identity)))"),
        ("registered identity", "registered.ensures((rep,),identity)"),
        ("typed lookup error", "lookup.ensures((rep,),Err(e))"),
    ]:
        yield (
            f"request context loses {label}",
            Path("crates/astrid-capsule/src/engine/wasm/request_identity.rs"),
            lambda source, clause=clause: replace_once(source, clause, "true"),
            Path("verification/hosted_request_identity.rs"),
        )
    for label, clause in [
        ("all selected channels closed", "receipt.is_some() ==> forall|j: int| 0 <= j < self.handles().len() ==>\n                closed.ensures((&self.handles()[j],), true)"),
        ("an open channel on refusal", "receipt.is_none() ==> exists|j: int| 0 <= j < self.handles().len() &&\n                closed.ensures((&self.handles()[j],), false)"),
    ]:
        yield (
            f"device receipt loses {label}",
            Path("crates/astrid-core/src/profile/device_sessions/phase.rs"),
            lambda source, clause=clause: replace_once(source, clause, "true"),
            Path("verification/hosted_request_identity.rs"),
        )
    yield (
        "device receipt loses the certified registration scope",
        Path("crates/astrid-core/src/profile/device_sessions/phase.rs"),
        lambda source: replace_once(source, " && r.scope() == self.scope()", ""),
        Path("verification/hosted_request_identity.rs"),
    )
    publication = Path("crates/astrid-capsule/src/profile_cache/published_removal.rs")
    device_trace = Path("verification/hosted_request_identity.rs")
    for label, source, original, changed in [
        ("loses the lexical owner", Path("crates/astrid-core/src/dirs/profile_name.rs"), 'ensures name@ == owner@ + ".toml"@', 'ensures true'),
        ("loses the published path and key", publication, "p.publication()==(target,key) && ", ""),
        ("loses the retirement subject", publication, "*key==self.publication().1", "true"),
        ("loses write failure", publication, "Err(e)=>write.ensures((&target,profile),Err(e))", "Err(_)=>true"),
        ("loses barrier failure", publication, "Err(e)=>barrier.ensures((&self.publication().0,),Err(e))", "Err(_)=>true"),
        ("loses write success", publication, "&& write.ensures((&target,profile),Ok(()))", ""),
        ("loses the drained receipt", publication, "r==receipt && ", ""),
        ("loses barrier success", publication, "Ok(r)=>r==receipt && barrier.ensures((&self.publication().0,),Ok(()))", "Ok(r)=>r==receipt"),
    ]:
        yield (
            f"device publication {label}", source,
            lambda s, a=original, b=changed: replace_once(s, a, b),
            publication
            if label in {"loses barrier failure", "loses the drained receipt", "loses barrier success"}
            else device_trace,
        )


def edit_reply_before_projection(text, old, new):
    """Keep low-level reply mutations out of the composed projection contract."""
    before, boundary, projection = text.partition("pub(super) fn apply_from<")
    if not boundary:
        raise ValueError("missing approval reply projection")
    return replace_once(before, old, new) + boundary + projection


def consent_and_profile_defects():
    reply = Path("crates/astrid-capsule/src/engine/wasm/host/consent_reply.rs")
    trace = Path("verification/hosted_consent_reply.rs")
    for name, original, changed, target in [
        ("loses retirement rejection", "Err(()) => held.is_none(),\n        Ok(p)", "Err(()) => true,\n        Ok(p)", trace),
        ("loses caller retirement rejection", "Err(()) => held.is_none(),\n            Ok(c)", "Err(()) => true,\n            Ok(c)", trace),
        ("loses responder retirement rejection", "Err(()) => held.is_none(),\n            },", "Err(()) => true,\n            },", trace),
        ("routes denial to the session store", "if !matches!(decision, Decision::Session) { SessionRoute::Skip }",
         "if !matches!(decision, Decision::Session) { SessionRoute::Unstamped }", reply),
        ("skips a responder generation", " || responder.1.is_some() {", " {", reply),
        ("loses checked session routing", "else { SessionRoute::CheckProfile },", "else { r },", trace),
        ("drops live device admission", "held matches Some(h) && h.guards() == (p,c,s)", "true", trace),
        ("grants unknown decisions", "else {Decision::Deny}\n}\n\n/// Hosted", "else {Decision::Once}\n}\n\n/// Hosted", reply),
        ("skips persistent publication", "save_at(p,a,destination,writer)?;", "let _ = destination;", reply),
        ("reports the wrong scope", "Ok(decision)\n}", "Ok(Decision::Always)\n}", reply),
        ("loses persistent acknowledgement", "value == Decision::Always && old(writer).permits(p,a,d,Ok(()))", "value == Decision::Always", trace),
        ("loses the persistence error", "Err(error) => old(writer).permits(p,a,d,Err(error))", "Err(error) => true", trace),
        ("writes both workspace scopes", "Destination::Hosted(path) => writer.hosted(p,a,path)", "Destination::Hosted(path) => {let _ = writer.workspace(p,a); writer.hosted(p,a,path)}", reply),
        ("misroutes a hosted write", "Destination::Hosted(path) => writer.hosted(p,a,path)", "Destination::Hosted(path) => writer.workspace(p,a)", reply),
        ("writes after a nonpersistent reply", "save_at(p,a,destination,writer)?;\n    }", "save_at(p,a,destination,writer)?;\n    } else if let Ok(d) = target {let _ = save_at(p,a,d,writer);}", reply),
        ("loses the exclusive write history", "final(writer).attempts() == match target {", "true || final(writer).attempts() == match target {", trace),
        ("suppresses an unusable destination", "Err(e) => out == Err(e)", "Err(e) => true", trace),
    ]:
        yield (
            f"approval reply {name}", reply,
            lambda s, a=original, b=changed: edit_reply_before_projection(s, a, b), target,
        )
    registration = Path("crates/astrid-core/src/profile/device_registration.rs")
    profile_trace = Path("verification/hosted_device_profile.rs")
    for name, original, changed in [
        ("omits enabled profile policy", "Some(record) => enabled && keypair &&", "Some(record) => keypair &&"),
        ("forgets the selected generation", "&& generation.ensures((record,),expected)", ""),
        ("forgets the selected record", "&& *record == rows@[i],", ","),
        ("permits rejection of a live record", "None => !enabled || !keypair", "None => true || !enabled || !keypair"),
    ]:
        yield (
            f"device profile {name}", registration,
            lambda s, a=original, b=changed: replace_once(s, a, b), profile_trace,
        )
    for name, source, original, changed in [
        ("loses the survivor image", registration, "&& final(registrations)@ == old(registrations)@.remove(index)", "&& true"),
        ("rechecks the removed device instead of the requested one", profile_trace, "resolve(loaded.enabled,loaded.keypair,loaded.rows.as_slice(),queried,generation)", "resolve(loaded.enabled,loaded.keypair,loaded.rows.as_slice(),removed,generation)"),
        ("ignores the reopened profile enable flag", profile_trace, "resolve(loaded.enabled,loaded.keypair,", "resolve(true,loaded.keypair,"),
        ("ignores the reopened keypair policy", profile_trace, "resolve(loaded.enabled,loaded.keypair,", "resolve(loaded.enabled,true,"),
        ("forgets the generation at reopen", profile_trace, "resolve(loaded.enabled,loaded.keypair,loaded.rows.as_slice(),queried,generation)", "resolve(loaded.enabled,loaded.keypair,loaded.rows.as_slice(),queried,None)"),
        ("uses the queried fingerprint as the profile owner", profile_trace, "match reopen(owner,rows)", "match reopen(queried,rows)"),
        ("reports admission after a reopen error", profile_trace, "assert(reopen.ensures((owner,&*rows),Err(e))); return Err(e);", "let empty=ReopenedProfile { enabled:false,keypair:false,rows:Vec::new() }; return Ok(Some((true,Ghost(empty))));"),
    ]:
        yield (
            f"device restart {name}", source,
            lambda s, a=original, b=changed: replace_once(s, a, b), profile_trace,
        )
    for name, original, changed, expected_file in [
        ("loses signed lookup rejection", "ensures r.is_ok() == self.permitted()", "ensures true", trace),
        ("ignores a retiring registry", "&& bind_after_lookup(Vec::new(),0,self.principal,self.fingerprint,self.retirement) { Ok(self.generation)", "{ Ok(self.generation)", profile_trace),
    ]:
        yield (
            f"device profile {name}", profile_trace,
            lambda s, a=original, b=changed: replace_once(s, a, b),
            expected_file,
        )
    for name, original, changed, source, expected_file in [
        ("ignores rejected principal admission", "wire,owner_guard,caller.admission()", "wire,Ok(()),caller.admission()", trace, trace),
        ("retires an unrelated owner", "entries.as_mut_slice(),who,which", "entries.as_mut_slice(),key,which", profile_trace, profile_trace),
        ("ignores the observed retirement", "self.fingerprint,self.retirement) { Ok(self.generation)", "self.fingerprint,None) { Ok(self.generation)", profile_trace, profile_trace),
    ]:
        yield (
            f"approval registry {name}", source,
            lambda s, a=original, b=changed: replace_once(s, a, b), expected_file,
        )


def document_io_defects():
    document = Path("crates/astrid-core/src/profile/document_io.rs")
    trace = Path("verification/hosted_device_profile.rs")
    for name, clause in [
        ("disconnects the encoded UTF-8 from the writer", "data@ == vstd::utf8::encode_utf8(text@) && #[trigger] write.ensures"),
        ("disconnects the recovered text from the decoder", "input@ == text@ && #[trigger] decode.ensures"),
    ]:
        yield (
            name, document,
            lambda source, clause=clause: replace_once(source, clause, clause.split(" && ", 1)[1]),
            trace,
        )

    staged = Path("crates/astrid-core/src/profile/staged_replace.rs")
    publish = Path("verification/hosted_profile_replace.rs")
    for label, clause in [
        ("write success", "write.ensures((&f, data), Ok(())) && ("),
        ("sync success", "sync.ensures((f,), Ok(())) && rename.ensures"),
    ]:
        yield (
            f"profile replacement forgets {label}", staged,
            lambda source, clause=clause: replace_once(source, clause, clause.split(" && ", 1)[1]),
            publish,
        )
    yield (
        "profile replacement reverses the rename endpoints", staged,
        lambda source: replace_once(source, "    rename(stage, target)", "    rename(target, stage)"),
        staged,
    )
    yield (
        "grant recovery loses the exact updated image",
        publish,
        lambda source: replace_once(
            replace_once(source, "ensures out.is_ok() ==> out == Ok(*profile),", "ensures true,"),
            "exists|text: String, input: &str| #[trigger] read.ensures((&target,),Ok(text))\n"
            "                && input@ == text@ && vstd::utf8::encode_utf8(text@) == image && #[trigger] decode.ensures((input,),out)",
            "exists|text: String| #[trigger] read.ensures((&target,),Ok(text))\n"
            "                && vstd::utf8::encode_utf8(text@) == image",
        ),
        publish,
    )
    yield (
        "profile recovery ignores a failed directory sync",
        publish,
        lambda source: replace_once(source, "            r\n        },\n    );", "            Ok(())\n        },\n    );"),
        publish,
    )
    yield (
        "profile recovery confirms the target instead of its directory",
        publish,
        lambda source: replace_once(source, "{ Some(&path.1) },", "{ Some(&path.0) },"),
        publish,
    )
    yield (
        "profile duplicate grant ignores failed parent confirmation",
        publish,
        lambda source: replace_once(
            source, "    crate::profile_command::confirm_existing((), parent, sync_parent)?;",
            "    let _ = crate::profile_command::confirm_existing((), parent, sync_parent);",
        ),
        publish,
    )
    for label, original, changed in [
        ("reopens the staging path", "load(&target, read, decode)", "load(&stage, read, decode)"),
        ("reopens after failed publication", "    publication?;", "    let _ = publication;"),
    ]:
        yield (
            f"profile recovery {label}", publish,
            lambda source, a=original, b=changed: replace_once(source, a, b), publish,
        )
