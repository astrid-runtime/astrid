"""Check that the guest file proof consumes access and native builder guarantees."""
from pathlib import Path

from .common import replace_once


def defects():
    access = Path("crates/astrid-capsule/src/engine/wasm/host/fs/access.rs")
    options = Path("crates/astrid-vfs/src/open_options.rs")
    consumer = Path("verification/hosted_file_open.rs")
    yield (
        "unsupported guest file import may return success after error mapping",
        access.with_name("refusal.rs"),
        lambda s: replace_once(s, "    ensures result.is_err(),", "    ensures true,"),
        consumer,
    )
    for label, before, after in [
        ("retained access", "access == self && check.ensures", "check.ensures"),
        ("policy acceptance", "check.ensures((self.policy(),path),Ok(guard))", "true"),
        ("policy refusal", "check.ensures((self.policy(),path),Err(e))", "true"),
        ("dispatch availability", "out.is_some() == (self is Read", "out.is_some() ==> (self is Read"),
        ("dispatch arguments", "apply.ensures((dir,path,self is Write,self is Write),r)", "true"),
    ]:
        yield (f"guest file open loses {label}", access,
               lambda s, a=before, b=after: replace_once(s, a, b), consumer)
    yield (
        "guest probe admission may substitute its selected mount",
        Path("crates/astrid-capsule/src/engine/wasm/mount_selection.rs"),
        lambda s: replace_once(s, "                    && Some(mount) == selected && address == path,",
                               "                    && address == path,"),
        consumer,
    )
    yield (
        "strict guest mkdir may accept a failed native parent observation",
        consumer,
        lambda s: replace_once(s,
            "        Some(result) => Some(disclose_existence(result)),",
            "        Some(_) => Some(true),"),
    )
    yield (
        "strict guest mkdir may ignore a missing required parent",
        access,
        lambda s: replace_once(s,
            "    ensures admitted == if parent_exists == Some(false) { Err(missing) } else { Ok(target) },",
            "    ensures true,"),
        consumer,
    )
    yield (
        "guest filesystem audit admission may substitute its target",
        access,
        lambda s: replace_once(s,
            "    ensures result == match admission { Ok(()) => Ok(target), Err(error) => Err(error) },",
            "    ensures result.is_ok() == admission.is_ok(),"),
        consumer,
    )
    yield (
        "guest write dispatch may change the audited payload",
        access,
        lambda s: replace_once(s, "    ensures write.ensures((target, payload.bytes), result),",
                               "    ensures true,"),
        consumer,
    )
    yield (
        "guest read disclosure may substitute a different bounded buffer",
        access,
        lambda s: replace_once(s,
            "        Ok(Some(bytes)) if bytes@.len() <= maximum => result == Ok(bytes),",
            "        Ok(Some(bytes)) if bytes@.len() <= maximum => result.is_ok(),"),
        consumer,
    )
    yield (
        "guest filesystem dispatch may lose the admitted path",
        access,
        lambda s: replace_once(s, "            && held == guard && start.ensures((subject,), future),",
                               "            && held == guard,"),
        consumer,
    )
    yield (
        "guest filesystem dispatch may substitute the admitted device guard",
        access,
        lambda s: replace_once(s, "            && held == guard && start.ensures((subject,), future),",
                               "            && start.ensures((subject,), future),"),
        consumer,
    )
    yield (
        "guest existence may disclose a different backend result",
        access,
        lambda s: replace_once(s, "    ensures exists == (observed == Ok(true)),", "    ensures true,"),
        consumer,
    )
    yield (
        "guest metadata projection may substitute backend data",
        access,
        lambda s: replace_once(s, "Ok(value) => result matches Ok(mapped) && project.ensures((value,), mapped),",
                               "Ok(value) => result.is_ok(),"),
        consumer,
    )
    yield (
        "guest stat may substitute the observed modification time",
        Path("verification/hosted_vfs_address.rs"),
        lambda s: replace_once(s,
            "    ensures out == match if is_root { root } else { entry } {\n"
            "        Ok((is_dir,is_file,size,modified)) =>\n"
            "            Ok((is_dir,is_file,size,match modified { Some(s) => s, None => 0 })),\n"
            "        Err(error) => Err(error),\n"
            "    },",
            "    ensures match if is_root { root } else { entry } {\n"
            "        Ok((is_dir,is_file,size,_)) =>\n"
            "            out matches Ok((d,f,n,_)) && (d,f,n) == (is_dir,is_file,size),\n"
            "        Err(error) => out == Err(error),\n"
            "    },"),
        consumer,
    )
    yield (
        "native stat may change the selected metadata observation",
        Path("crates/astrid-vfs/src/host_address.rs"),
        lambda s: replace_once(s,
            "    ensures if is_root { root.ensures((directory,),observed) }\n"
            "        else { entry.ensures((directory,path),observed) },",
            "    ensures true,"),
        Path("verification/hosted_vfs_address.rs"),
    )
    yield (
        "guest stat may misclassify backend access denial as a missing file",
        access,
        lambda s: replace_once(s,
            "    pub(super) fn classify(self) -> (guest: GuestFailure<M>)\n"
            "        ensures guest == self.guest_error(),",
            "    pub(super) fn classify(self) -> (guest: GuestFailure<M>)\n"
            "        ensures true,"),
        consumer,
    )
    yield (
        "device-admitted stat may change the observed file size",
        consumer,
        lambda s: replace_once(s,
            "            && fields.size == size && fields.mode == 0\n"
            "            && fields.modified == Some((time as i64, 0u32))",
            "            && fields.mode == 0\n"
            "            && fields.modified == Some((time as i64, 0u32))"),
    )
    yield (
        "guest stat may supply an unobserved access time",
        access,
        lambda s: replace_once(s, "        stat.accessed.is_none(),", "        true,"),
        consumer,
    )
    yield (
        "guest stat may change the signed timestamp",
        access,
        lambda s: replace_once(s, "    ensures timestamp.0 == mtime as i64, timestamp.1 == 0,",
                               "    ensures timestamp.1 == 0,"),
        consumer,
    )
    yield (
        "guest stat may change the backend metadata fields",
        access,
        lambda s: replace_once(s, "        size, mtime,\n    ),", "        fields.1, fields.2,\n    ),"),
        consumer,
    )
    yield (
        "device-admitted enumeration may change the returned names",
        consumer,
        lambda s: replace_once(s,
            "        Ok(entries) => out matches Ok(names) && names@.len() == entries@.len()\n"
            "            && forall|i: int| 0 <= i < names@.len() ==> (#[trigger] names@[i])@ == entries@[i]@,",
            "        Ok(_) => out.is_ok(),"),
    )
    yield (
        "guest readdir may substitute a directory entry name",
        access,
        lambda s: replace_once(s,
            "        forall|i: int| 0 <= i < names@.len() ==> name.ensures((entries@[i],), names[i]),",
            "        true,"),
        consumer,
    )
    yield (
        "guest unlink may ignore audit refusal",
        consumer,
        lambda s: replace_once(s,
            "    let audited = admit_audited_target(audit, target)?;\n    let (guard, (actual, result))",
            "    let audited = target;\n    let (guard, (actual, result))"),
    )
    yield (
        "guest path mutation may substitute the admitted operation",
        access,
        lambda s: replace_once(s, "            out matches Some(result) ==> apply.ensures((dir,path,\n"
                               "                if self is Write { PathMutation::Mkdir } else { PathMutation::Unlink }), result),",
                               "            true,"),
        consumer,
    )
    yield (
        "guest read may accept an oversized observation",
        access,
        lambda s: replace_once(s, "    ensures fits == (size <= maximum),", "    ensures true,"),
        consumer,
    )
    yield (
        "guest write completion may ignore a close failure",
        access,
        lambda s: replace_once(
            s,
            "    ensures result == match written { Err(error) => Err(error), Ok(()) => closed },",
            "    ensures written matches Err(error) ==> result == Err(error),",
        ),
        consumer,
    )
    yield (
        "guest write digest may describe different bytes",
        access,
        lambda s: replace_once(s,
            "    ensures payload.bytes == bytes, digest.ensures((bytes,), payload.digest),",
            "    ensures payload.bytes == bytes,"),
        consumer,
    )
    flags = ["b.flags().0", "b.flags().1 == write", "b.flags().2 == write", "b.flags().3 == truncate"]
    for index, label in enumerate(("read", "write", "create", "truncate")):
        before = "ensures exists|b:B| b.flags() == (true,write,write,truncate)"
        after = "ensures exists|b:B| " + " && ".join(flags[:index] + flags[index + 1:])
        yield (f"guest file open loses native {label} option", options,
               lambda s, a=before, b=after: replace_once(s, a, b), consumer)
    storage_file = Path("crates/astrid-capsule/src/engine/wasm/storage_file.rs")
    for label, before, after in [
        ("destination", "f.destination() == path && f.position()", "true && f.position()"),
        ("writable flag", "f.can_write() == write,", "true,"),
        ("empty replacement", "f.buffered().len() == 0 && f.changed()", "f.changed()"),
        ("replacement publication", "f.buffered().len() == 0 && f.changed()", "f.buffered().len() == 0"),
        ("preserved contents", "b@ == f.buffered()", "true"),
        ("missing refusal", "out matches Err(OpenError::Missing)", "out.is_err()"),
        ("truncate refusal", "out matches Err(OpenError::TruncateDenied)", "out.is_err()"),
    ]:
        yield (f"storage file open loses {label}", storage_file,
               lambda s, a=before, b=after: replace_once(s, a, b), consumer)
    table = Path("crates/astrid-capsule/src/engine/wasm/storage_handles.rs")
    for label, before, after in [
        ("registration refusal", "fresh == !old(self).has(key@)", "fresh ==> !old(self).has(key@)"),
        ("lookup identity", "Some(v) ==> self.binds(key@, *v)", "Some(v) ==> self.has(key@)"),
        ("lookup availability", "value.is_some() == self.has(key@)", "value.is_some() ==> self.has(key@)"),
        ("retire binding", "old(self).binds(key@,v) && old(self).removed", "old(self).removed"),
        ("retired identity", "self.contents()[key] == value, next.contents()", "true, next.contents()"),
        ("remaining handles", "next.contents() == self.contents().remove(key),\n    {", "!next.contents().contains_key(key),\n    {"),
    ]:
        yield (f"storage close loses {label}", table,
               lambda s, a=before, b=after: replace_once(s, a, b), consumer)
    for label, before, after in [
        ("publication availability", "out.is_some() == (self.can_write() && self.changed())",
         "out.is_some() ==> (self.can_write() && self.changed())"),
        ("published bytes", "self.arguments().1@ == self.buffered(),", "true,"),
        ("publication destination", "*self.arguments().0 == self.destination(),", "true,"),
        ("backend result", "write.ensures(self.arguments(),r)", "true"),
    ]:
        yield (f"storage close loses {label}", storage_file,
               lambda s, a=before, b=after: replace_once(s, a, b), consumer)
    for source, function in [
        ("hosted_physical_path.rs", "gated_mount"),
        ("hosted_vfs_address.rs", "admitted_worker"),
        ("hosted_vfs_address.rs", "after_rebind"),
        ("hosted_file_open.rs", "guest"),
        ("hosted_file_open.rs", "storage_replace"),
        ("hosted_file_open.rs", "storage_handles"),
        ("hosted_file_open.rs", "retire_observed"),
    ]:
        proof = Path("verification", source)

        def contradict(text, name=function):
            start = text.index(f"\nfn {name}")
            opening = text.index("\n{\n", start) + 3
            return text[:opening] + "    assert(false);\n" + text[opening:]

        yield f"storage close vacuity check for {function}", proof, contradict, proof
    replacement = Path("crates/astrid-storage/src/filesystem/replacement.rs")
    for label, before, after in [
        ("parent admission", "Ok(write) => parent.ensures((path,),Ok(())) &&", "Ok(write) =>"),
        ("file admission", "&& directory.ensures((path,),Ok(false))\n            && key", "\n            && key"),
        ("key derivation", "key.ensures((path,),Ok(write.arguments().1))", "true"),
        ("owner and branch", "write.arguments().0 == destination", "true"),
        ("input bytes", "write.arguments().2 == bytes", "true"),
        ("parent refusal", "Err(error) => parent.ensures((path,),Err(error))", "Err(error) => true"),
        ("backend return", "put.ensures(self.arguments(),result)", "true"),
    ]:
        yield (f"catalog replacement loses {label}", replacement,
               lambda s, a=before, b=after: replace_once(s, a, b), consumer)
    name = Path("crates/astrid-storage/src/content/name.rs")
    for label, before, after in [
        ("catalog spelling", "name.spelling() == path@ &&", "true &&"),
        ("empty key rejection", "Err(ContentNameError::Empty) => path@.len() == 0", "Err(ContentNameError::Empty) => true"),
        ("null rejection", "Err(ContentNameError::ContainsNull) => path@.len() != 0 && vstd::utf8::encode_utf8(path@).contains(0u8)",
         "Err(ContentNameError::ContainsNull) => true"),
        ("emitted spelling", "ensures text@ == self.spelling(),\n    { self.0 }", "ensures true,\n    { self.0 }"),
    ]:
        yield (f"catalog replacement loses {label}", name,
               lambda s, a=before, b=after: replace_once(s, a, b), consumer)
