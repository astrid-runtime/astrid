"""Mutations of guest sleep admission and timer completion."""

from pathlib import Path

from .common import replace_once


def defects():
    sleep = Path("crates/astrid-capsule/src/engine/wasm/host/sys/sleep_admission.rs")
    return [
        (
            "guest sleep may retain a different admitted device",
            sleep,
            lambda text: replace_once(text,
                "&& device.ensures((),Ok(session)),",
                "&& (exists|other:D| #[trigger] device.ensures((),Ok(other))),"),
            Path("verification/hosted_sleep_admission.rs"),
        ),
        (
            "composed sleep can mark progress after failed admission",
            Path("verification/hosted_sleep_admission.rs"),
            lambda text: replace_once(text,
                "Err(error) => Err(error),\n                Ok((_,session))",
                "Err(error) => { progress = true; Err(error) },\n                Ok((_,session))"),
            Path("verification/hosted_sleep_admission.rs"),
        ),
        (
            "cancelled sleep admission may report a capability denial",
            sleep,
            lambda text: replace_once(text,
                "if observed_cancelled { cancelled } else { denied }\n}",
                "denied\n}"),
        ),
        (
            "guest sleep may complete without its signed-device retirement guard",
            sleep,
            lambda text: replace_once(text,
                "let device_live = !matches!(&guard, Some(None));",
                "let device_live = true;"),
        ),
        (
            "guest timer may substitute its acquired host slot",
            sleep,
            lambda text: replace_once(text,
                "ensures timer.ensures((slot,duration),out),",
                "ensures exists|other:S| #[trigger] timer.ensures((other,duration),out),"),
            Path("verification/hosted_sleep_admission.rs"),
        ),
        (
            "guest sleep may wait for a different admitted duration",
            sleep,
            lambda text: replace_once(text,
                "else { wait.ensures((requested,),out) },",
                "else { exists|other:u64| #[trigger] wait.ensures((other,),out) },"),
            Path("verification/hosted_sleep_admission.rs"),
        ),
        (
            "cancelled guest sleep marks progress",
            sleep,
            lambda text: replace_once(text, "        return Err(cancelled);", "        *yielded = true;\n        return Err(cancelled);"),
        ),
        (
            "guest sleep succeeds after its device retires",
            sleep,
            lambda text: replace_once(text, "if !timer_elapsed || !invocation_live || !device_live {", "if !timer_elapsed || !invocation_live {"),
        ),
        (
            "guest sleep succeeds after its invocation cancels",
            sleep,
            lambda text: replace_once(text, "if !timer_elapsed || !invocation_live || !device_live {", "if !timer_elapsed || !device_live {"),
        ),
    ]
