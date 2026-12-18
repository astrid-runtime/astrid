"""Mutations for the mount watermark projection across recovery."""

from pathlib import Path

from .common import replace_once


def defects():
    return [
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
