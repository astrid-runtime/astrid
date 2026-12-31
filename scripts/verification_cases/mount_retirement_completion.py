"""Mutations for mount retirement registry, drain and cleanup completion."""

from pathlib import Path

from .common import replace_once


def defects():
    return [
        (
            "mount retirement ignores the registry slot observation",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
            lambda text: replace_once(
                text,
                "let receipt=cleanup_and_acknowledge(id,lease,observation,replaced,cleanup,remove);",
                "let receipt=cleanup_and_acknowledge(id,lease,RegistryObservation::Absent,replaced,cleanup,remove);",
            ),
        ),
        (
            "mount receipt observes a different registry key",
            Path("verification/hosted_mount_listener.rs"),
            lambda text: replace_once(
                text,
                "            selected,current,replaced,cleanup,removed,absent,removal_error,registry_guard,",
                "            (selected.0.wrapping_add(1),selected.1),current,replaced,cleanup,removed,absent,removal_error,registry_guard,",
            ),
        ),
        (
            "mount drain disregards the observed listener identity",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
            lambda text: replace_once(
                text,
                "acknowledge_listener_drain(same_lease,endpoint_matches,subject,drain)",
                "acknowledge_listener_drain(true,endpoint_matches,subject,drain)",
            ),
        ),
        (
            "mount listener exit evidence accepts an ordinary channel value",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
            lambda text: replace_once(
                text,
                "Some(Self { lease: observe_listener_exit(lease, observation)? })",
                "Some(Self { lease })",
            ),
        ),
        (
            "mount scheduling loses the queued pair provenance",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/worker.rs"),
            lambda text: replace_once(
                text,
                "        ensures exists|work: Self| work.binding() == (payload, callback)\n            && #[trigger] spawn.ensures((work,), handle),",
                "        ensures true,",
            ),
            Path("verification/hosted_runtime_work.rs"),
        ),
        (
            "mount revoke hands off a lease before sealing it",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"),
            lambda text: replace_once(text, "        seal(&lease);", "        let _ = seal;"),
        ),
        (
            "mount revoke accepts an inconsistent reverse requester binding",
            Path("crates/astrid-storage/src/principal_directory/binding.rs"),
            lambda text: replace_once(
                text,
                "            if !A::eq(owner,alias) { return None; }",
                "            let _ = owner;",
            ),
        ),
        (
            "mount revoke ignores the captured requester binding",
            Path("verification/hosted_mount_retirement_receipts.rs"),
            lambda text: replace_once(
                text,
                "    if !crate::principal_binding::matches_pair(alias,pinned,forward,reverse) {",
                "    if !cross_owner && !crate::principal_binding::matches_pair(alias,pinned,forward,reverse) {",
            ),
        ),
        (
            "Projection cleanup releases its permit before dropping kernel custody",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/shutdown.rs"),
            lambda text: replace_once(
                text,
                "    if !finished {\n        record(&owner);\n    }\n    drop_owner(owner);\n    release(permit);",
                "    if !finished {\n        record(&owner);\n    }\n    release(permit);\n    drop_owner(owner);",
            ),
        ),
        (
            "Projection cleanup interruption can be reported as success",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/shutdown.rs"),
            lambda text: replace_once(text, "    if interrupted { Err(error()) } else { Ok(()) }",
                                      "    if false { Err(error()) } else { Ok(()) }"),
        ),
    ]
