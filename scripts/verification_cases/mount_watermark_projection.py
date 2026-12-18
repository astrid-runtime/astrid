"""Mutations for the mount watermark projection across recovery."""

from pathlib import Path

from .common import replace_once


def defects():
    return [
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
