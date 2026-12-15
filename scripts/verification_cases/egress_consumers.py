"""Receipt consumers for hosted local egress."""

from pathlib import Path

from .common import replace_once


def defects():
    egress = Path("crates/astrid-capsule/src/engine/wasm/host/egress_reply.rs")
    egress_trace = Path("verification/hosted_egress_reply.rs")
    for name, original, changed, target in [
        ("writes on denial", "_ => {},", "_ => writer.install(Store::Session, target)?,", egress),
        ("loses a profile failure", "Decision::Always if has_profile => writer.install(Store::Profile, target)?,",
         "Decision::Always if has_profile => { let _ = writer.install(Store::Profile, target); },", egress),
        ("routes a cache-free persistent grant to disk", "Decision::Always => writer.install(Store::Session, target)?,",
         "Decision::Always => writer.install(Store::Profile, target)?,", egress),
        ("routes a session grant to disk", "Decision::Session => writer.install(Store::Session, target)?,",
         "Decision::Session => writer.install(Store::Profile, target)?,", egress),
        ("loses the unchanged history for one shot", "None => final(writer).attempts() == old(writer).attempts() && out == Ok(decision)",
         "None => out == Ok(decision)", egress_trace),
        ("loses which endpoint was written", "final(writer).attempts() == old(writer).attempts().push((store,target))\n                &&",
         "final(writer).attempts().len() == old(writer).attempts().len()+1\n                &&", egress_trace),
    ]:
        yield (
            f"local egress reply {name}", egress,
            lambda s, a=original, b=changed: replace_once(s, a, b), target,
        )
    yield (
        "local egress reply ignores profile device refusal", egress_trace,
        lambda s: replace_once(
            s,
            "match self.profile_devices {",
            "match None::<[bool;2]> {",
        ),
        egress,
    )
    yield (
        "local egress one-shot approval ignores profile refusal", egress,
        lambda s: replace_once(
            s,
            "let out = check(profile);\n    assert(check.ensures((profile,),out));",
            "let _ = check(profile);\n    let out = Ok(());",
        ),
        egress,
    )
    yield (
        "local egress audit treats a refused one-shot reply as approved", egress_trace,
        lambda s: replace_once(
            s,
            "            Err(error) => Err(error),\n        },\n        result => result,",
            "            Err(_) => Ok(Decision::Once),\n        },\n        result => result,",
        ),
        egress_trace,
    )
    allowance_usage = Path("crates/astrid-approval/src/allowance/usage.rs")
    yield (
        "allowance insertion inverts the retirement fence", allowance_usage,
        lambda s: replace_once(s, "    if fenced(held,&allowance) {", "    if !fenced(held,&allowance) {"),
        allowance_usage,
    )

    grant_consumer = Path("verification/hosted_consent_reply.rs")
    yield (
        "command allowance insertion selects the wrong owner bucket", grant_consumer,
        lambda s: replace_once(
            s,
            "{ (entry.0,entry.1) },",
            "{ (entry.1,entry.1) },",
        ),
        grant_consumer,
    )
    command_reply = Path("crates/astrid-capsule/src/engine/wasm/host/consent_reply.rs")
    for name, original, weakened in [
        (
            "ignores storage refusal",
            "SessionRoute::Unstamped => direct(install),",
            "SessionRoute::Unstamped => { let _ = direct(install); skipped },",
        ),
        (
            "ignores profile-checked storage refusal",
            "SessionRoute::CheckProfile => profiled(install),",
            "SessionRoute::CheckProfile => { let _ = profiled(install); skipped },",
        ),
        (
            "selects the unstamped writer for a profile-checked session",
            "SessionRoute::CheckProfile => profiled(install),",
            "SessionRoute::CheckProfile => direct(install),",
        ),
    ]:
        yield (
            f"command session reply {name}", command_reply,
            lambda s, before=original, after=weakened: replace_once(s, before, after),
            command_reply,
        )
    yield (
        "command session audit omits a failed write", command_reply,
        lambda s: replace_once(
            s,
            "let _value = record(Err(&error));\n            assert(record.ensures((Err(&error),),_value));",
            "",
        ),
        command_reply,
    )
    yield (
        "approval audit may claim the same decision twice", command_reply,
        lambda s: replace_once(
            s,
            "    *decided = true;\n    true\n",
            "    true\n",
        ),
        command_reply,
    )
    yield (
        "approval audit queues a decision with a committed prompt", command_reply,
        lambda s: replace_once(
            s,
            "Some(prompt) if may_block => {",
            "Some(prompt) if false => {",
        ),
        command_reply,
    )
