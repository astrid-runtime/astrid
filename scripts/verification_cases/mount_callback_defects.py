"""Callback admission, worker, and expiry mutations for native mounts."""

from .common import LEASE_CALLBACK, LEASE_REQUESTER, MOUNT, replace_once


def defects():
    return [
        (
            "serialized worker accepts a stale lease after its wait",
            LEASE_CALLBACK,
            lambda source: replace_once(source, "        if !live_after_wait { return None; }\n", ""),
        ),
        (
            "serialized worker accepts a missing serialization guard",
            LEASE_CALLBACK,
            lambda source: replace_once(
                source,
                "        let held = guard.as_ref()?;\n        if !matches(held, &target) { return None; }\n",
                "        if let Some(held) = &guard {\n            if !matches(held, &target) { return None; }\n        }\n",
            ),
        ),
        (
            "serialized worker accepts another backing's guard",
            LEASE_CALLBACK,
            lambda source: replace_once(
                source,
                "        let held = guard.as_ref()?;\n        if !matches(held, &target) { return None; }\n",
                "        guard.as_ref()?;\n",
            ),
        ),
        (
            "failed mount write changes the dirty state",
            LEASE_CALLBACK,
            lambda source: replace_once(source, "        if !succeeded { return None; }\n", ""),
        ),
        (
            "filesystem operation is redirected to backing capacity",
            LEASE_CALLBACK,
            lambda text: replace_once(text, "operation => Effect::Filesystem", "Operation::Sync => Effect::Volume(destinations.lease, destinations.mount, destinations.backing),\n            operation => Effect::Filesystem"),
        ),
        (
            "callback admission issues a ticket for a read-only write",
            LEASE_CALLBACK,
            lambda text: replace_once(text, "else if !class.permits(writable)", "else if false"),
        ),
        (
            "read-only mount accepts a mutating callback",
            LEASE_CALLBACK,
            lambda text: replace_once(text, "Self::Write => writable", "Self::Write => true"),
        ),
        (
            "mount callback sync bypasses mutation serialization",
            LEASE_CALLBACK,
            lambda text: replace_once(text, "Self::Write | Self::Sync => true", "Self::Write => true, Self::Sync => false"),
        ),
        (
            "mount deadline clamps wall-clock overflow",
            LEASE_CALLBACK,
            lambda text: replace_once(text, "    let expires = wall?.checked_add(idle_secs)?;", "    let expires = wall?.saturating_add(idle_secs);"),
        ),
        (
            "mount renewal revives an expired lease",
            LEASE_CALLBACK,
            lambda text: replace_once(text,
                "        if self.observe(within_idle, now) {\n            if let Some((monotonic, epoch_secs)) = next() {",
                "        if true {\n            if let Some((monotonic, epoch_secs)) = next() {"),
        ),
        (
            "mount clock ignores monotonic idle expiration",
            LEASE_CALLBACK,
            lambda source: replace_once(source, "Some(sec) => self.within_idle && sec <= self.expires", "Some(sec) => sec <= self.expires"),
        ),
        (
            "mount clock admits an unavailable wall clock",
            LEASE_CALLBACK,
            lambda source: replace_once(source, "None => false,", "None => true,"),
        ),
        (
            "stale callback lease is admitted",
            LEASE_CALLBACK,
            lambda text: replace_once(text, "if !live { Admission::Stale }", "if false { Admission::Stale }"),
        ),
        (
            "callback drops the inclusive expiry boundary",
            LEASE_CALLBACK,
            lambda text: replace_once(text, "Some(sec) => self.within_idle && sec <= self.expires", "Some(sec) => self.within_idle && sec < self.expires"),
        ),
        (
            "private callback executes without token authentication",
            LEASE_CALLBACK,
            lambda text: replace_once(text, "else if !authenticated { Admission::Unauthorized }", "else if false { Admission::Unauthorized }"),
        ),
        (
            "missing lease requester can control a native mount",
            LEASE_REQUESTER,
            lambda text: replace_once(text, "else { return false; }", "else { return true; }"),
        ),
        (
            "lease control ignores the captured requester identity",
            LEASE_REQUESTER,
            lambda text: replace_once(text, "uid.as_slice() != owner.as_slice()", "uid.as_slice() != uid.as_slice()"),
        ),
        (
            "mount selection discards the invocation override",
            MOUNT,
            lambda text: replace_once(text, "Some(value) => Some(value), None => runtime", "Some(_) => runtime, None => runtime"),
        ),
        (
            "home file operation captures the workspace bundle",
            MOUNT,
            lambda text: replace_once(text, "            Self::Home => home,", "            Self::Home => workspace,"),
        ),
    ]
