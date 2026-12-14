"""Production contracts for the native sandbox wrapper."""
from pathlib import Path

from .common import replace_once


def defects():
    yield (
        "native Bubblewrap launch may omit the command boundary",
        Path("crates/astrid-workspace/src/sandbox/bwrap_flags.rs"),
        lambda text: replace_once(
            text, 'encode.ensures(("--",),out@[3]),', "true,",
        ),
        Path("verification/hosted_sandbox_payload.rs"),
    )
    yield (
        "native descriptor option may lose the selected destination",
        Path("crates/astrid-workspace/src/sandbox/bwrap_flags.rs"),
        lambda text: replace_once(
            text, "args@[2] == target,\n        encode.ensures", "true,\n        encode.ensures",
        ),
        Path("verification/hosted_sandbox_payload.rs"),
    )
    yield (
        "Linux native grant acquisition may lose original access modes",
        Path("crates/astrid-workspace/src/sandbox/bwrap_flags.rs"),
        lambda text: replace_once(
            text, "ensures out@ == requests(read@,true) + requests(write@,false),", "ensures true,",
        ),
        Path("verification/hosted_sandbox_payload.rs"),
    )
    yield (
        "native sandbox path batch may attach an unrelated observation",
        Path("crates/astrid-workspace/src/sandbox/mask_policy.rs"),
        lambda text: replace_once(
            text, "&& resolve.ensures((paths@[i],),Ok(pairs@[i].1)),", ",",
        ),
        Path("verification/hosted_sandbox_payload.rs"),
    )
    yield (
        "native ancestor walk may start at an unrelated path",
        Path("crates/astrid-workspace/src/sandbox/ancestor.rs"),
        lambda text: replace_once(text, "&& visited[0] == request", "&& true"),
        Path("verification/hosted_sandbox_payload.rs"),
    )
    yield (
        "native injection target may lose its unresolved suffix",
        Path("crates/astrid-workspace/src/sandbox/mask_policy.rs"),
        lambda text: replace_once(
            text, "ensures final(path).appended() == old(path).appended() + missing@.reverse(),", "ensures true,",
        ),
        Path("verification/hosted_sandbox_payload.rs"),
    )
    yield (
        "native mask batch may skip a rejected entry",
        Path("crates/astrid-workspace/src/sandbox/mask_policy.rs"),
        lambda text: replace_once(
            text,
            """out.is_ok() ==> forall|i: int| 0 <= i < items@.len() ==> #[trigger]
            refusal.ensures((&items@[i],),None),""",
            "true,",
        ),
        Path("verification/hosted_sandbox_payload.rs"),
    )
    yield (
        "native home mask exception may omit resolved containment",
        Path("crates/astrid-workspace/src/sandbox/mask_policy.rs"),
        lambda text: replace_once(
            text, "&& contains.ensures((grant.resolved,home.resolved),true)),", "),",
        ),
        Path("verification/hosted_sandbox_payload.rs"),
    )
    yield (
        "Linux pre-exec success may omit an owned bind descriptor",
        Path("crates/astrid-workspace/src/sandbox/bind_source.rs"),
        lambda text: replace_once(
            text, "Ok(()) => final(hook).inherited() == old(hook).inherited() + files@,", "Ok(()) => true,",
        ),
        Path("verification/hosted_sandbox_payload.rs"),
    )
    yield (
        "Linux descriptor grant may omit matching pathname identity",
        Path("crates/astrid-workspace/src/sandbox/bind_source.rs"),
        lambda text: replace_once(
            text, "&& #[trigger] path_id.ensures((&source,),Ok(id)),", ",",
        ),
        Path("verification/hosted_sandbox_payload.rs"),
    )
    yield (
        "Linux native bind assembly may omit an acquired row",
        Path("crates/astrid-workspace/src/sandbox/bwrap_flags.rs"),
        lambda text: replace_once(
            text,
            """ensures final(sink).bindings() == old(sink).bindings() + Seq::new(
        grants@.len(), |i: int| &grants@[i],
    ),""",
            "ensures true,",
        ),
        Path("verification/hosted_sandbox_payload.rs"),
    )
    yield (
        "native sandbox command may retain inherited environment when clear was requested",
        Path("crates/astrid-workspace/src/sandbox/command_payload.rs"),
        lambda text: replace_once(
            text,
            "final(sink).inherits_environment() == (!clear_env && old(sink).inherits_environment()),",
            "true,",
        ),
        Path("verification/hosted_sandbox_payload.rs"),
    )
    yield (
        "native sandbox command may lose the prepared working directory",
        Path("crates/astrid-workspace/src/sandbox/command_payload.rs"),
        lambda text: replace_once(
            text,
            """final(sink).directory() == if payload.directory.is_some() {
            payload.directory
        } else {
            old(sink).directory()
        },""",
            "true,",
        ),
        Path("verification/hosted_sandbox_payload.rs"),
    )
    yield (
        "shared process directory may omit the exact projection grant",
        Path("crates/astrid-capsule/src/engine/wasm/host/process/command.rs"),
        lambda text: replace_once(
            text, "Ok(p) => out == Ok((p,Some(root))),",
            "Ok(p) => exists|grant: Option<R>| out == Ok((p,grant)),",
        ),
        Path("verification/hosted_process_command.rs"),
    )
    yield (
        "process working directory may lack containment evidence",
        Path("crates/astrid-capsule/src/engine/wasm/host/process/command.rs"),
        lambda text: replace_once(text, "&& contains.ensures((&p,&child),true),", "&& true,"),
        Path("verification/hosted_process_command.rs"),
    )
