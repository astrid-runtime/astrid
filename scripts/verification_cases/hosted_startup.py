"""Mount handoff and startup recovery proof regression cases."""

from pathlib import Path

from .common import replace_once


def defects():
    return [
        (
            "restart watermark read uses an unrelated System root",
            Path("verification/hosted_mount_generation.rs"),
            lambda text: replace_once(
                text,
                "    let selected = *recovered.roots.get(&system).ok_or(missing)?;",
                "    let selected = *recovered.roots.get(&system.wrapping_add(1)).ok_or(missing)?;",
            ),
        ),
        (
            "rejected mount sync reports a drained gate with unrelated active work",
            Path("verification/hosted_mount_sync_worker.rs"),
            lambda text: replace_once(
                text,
                "    (error, state.observe_drain().is_some())",
                "    (error, true)",
            ),
        ),
        (
            "mount sync skips the post-wait fence before scheduling",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/worker.rs"),
            lambda text: replace_once(
                text,
                "        let (payload, callback) = after_sync_lock(work, live, retained_store, stale, unavailable)?;",
                "        let (payload, callback) = work;",
            ),
        ),
        (
            "mount sync queues a lease that became stale during the serializer wait",
            Path("crates/astrid-kernel/src/storage_mount/lease_authority/worker.rs"),
            lambda text: replace_once(
                text,
                "    if !live {\n        return Err(stale);\n    }\n",
                "",
            ),
        ),
        (
            "native boot may transform a failed watermark read into success",
            Path("crates/astrid-kernel/src/native_boot/recovered_store.rs"),
            lambda text: replace_once(
                text,
                "            Err(error) => out == Err(error),\n            Ok(value) => out matches Ok(observed)",
                "            Err(_) => true,\n            Ok(value) => out matches Ok(observed)",
            ),
            Path("verification/hosted_mount_boot_recovery.rs"),
        ),
        (
            "native listener receives recovered custody before retained-root inspection",
            Path("crates/astrid-kernel/src/native_boot/recovered_store.rs"),
            lambda text: replace_once(
                text,
                "    let (store, custody) = require_inspection_after_recovery(\n"
                "        recovered, custody, &home, inspect,\n"
                "    )?;",
                "    let store = recovered?;",
            ),
        ),
        (
            "daemon boot receives lifecycle custody after failed containment reconciliation",
            Path("crates/astrid-daemon/src/native_lifecycle.rs"),
            lambda text: replace_once(
                text,
                "    reconcile(&lifecycle)?;",
                "    let _ = reconcile(&lifecycle);",
            ),
        ),
        (
            "containment acknowledgement accepts a predecessor after the directory barrier",
            Path("verification/hosted_containment_crash.rs"),
            lambda text: replace_once(
                text,
                "PublicationCut::AfterDirectoryBarrier => recovered == Some(staged),",
                "PublicationCut::AfterDirectoryBarrier => recovered == predecessor || recovered == Some(staged),",
            ),
        ),
    ]
