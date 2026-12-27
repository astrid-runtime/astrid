#!/usr/bin/env python3
"""Capture and replay ext4 durability boundaries on disposable Linux loop devices."""

import argparse
from collections import Counter
from contextlib import contextmanager
from hashlib import file_digest
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile


MIB = 1024 * 1024
TEST = "engine::durable::wal::volume_crash_tests::hosted_default_journal_block_replay"
CONTAINMENT_TEST = (
    "principal_state::lifecycle::native_containment::tests::containment_journal_block_replay"
)
OWNER_OVERWRITE_TEST = (
    "storage_mount::tests::restart_tests::owner_overwrite_block_tests::owner_overwrite_journal_block_replay"
)
OWNER_OBSERVATION = r"^ASTRID_OWNER_OVERWRITE=(predecessor|successor):([0-9a-f]{80})$"
BEFORE = "astrid-seeded"
AFTER = "astrid-acknowledged"
CONTAINMENT_APPENDED = "astrid-containment-appended"
CONTAINMENT_RETIRED = "astrid-containment-retired"
CONTAINMENT_RESET = "astrid-containment-reset"
RECLAIMED = "astrid-reclaimed"
TORN_FOOTER = "astrid-torn-footer"
REPAIRED = "astrid-repaired"
WAL_PUBLISHED = "astrid-wal-published"
WAL_RETIRED = "astrid-wal-retired"
WAL_TAIL_TRIMMED = "astrid-wal-tail-trimmed"


def run(*args, **kwargs):
    return subprocess.run(args, check=True, text=True, **kwargs)


def output(*args):
    return run(*args, stdout=subprocess.PIPE).stdout.strip()


@contextmanager
def loop_device(image):
    device = output("losetup", "--find", "--show", image)
    try:
        yield device
    finally:
        run("losetup", "--detach", device)


@contextmanager
def mounted(device, mountpoint, *, report=False):
    run("mount", "-t", "ext4", device, mountpoint)
    try:
        if report:
            run("findmnt", "-n", "-o", "SOURCE,FSTYPE,OPTIONS", "--target", mountpoint)
        yield
    finally:
        run("umount", mountpoint)


@contextmanager
def log_mapping(name, device, log_device):
    sectors = output("blockdev", "--getsz", device)
    print(f"Data device: {sectors} 512-byte sectors", flush=True)
    run("dmsetup", "create", name, "--table", f"0 {sectors} log-writes {device} {log_device}")
    try:
        yield Path("/dev/mapper") / name
    finally:
        run("dmsetup", "remove", name)


def fixture(binary, mountpoint, phase, *, prefix=None, watermark=False, published_wal=None):
    wal_observation = phase.startswith(("wal-during-publish", "wal-after-publish", "wal-publication-confirmed", "wal-retirement-confirmed"))
    source_root = watermark and phase in ("seed", "source-retired")
    observe = wal_observation or source_root or (
        phase.startswith("explicit-flush-") and phase != "explicit-flush-write"
    )
    args = [binary, "--ignored", "--exact", TEST]
    if observe:
        args.append("--nocapture")
    result = subprocess.run(
        args,
        env=dict(
            os.environ,
            ASTRID_TEST_BLOCK_REPLAY_VOLUME=str(mountpoint / "astrid.volume"),
            ASTRID_TEST_BLOCK_REPLAY_PHASE=f"watermark-{phase}" if watermark else phase,
            ASTRID_TEST_BLOCK_REPLAY_PREFIX=str(prefix) if prefix is not None else "",
            ASTRID_TEST_BLOCK_REPLAY_PUBLISHED_WAL=str(published_wal) if published_wal is not None else "",
        ),
        stdout=subprocess.PIPE if observe else None,
        text=True,
        check=False,
    )
    if observe:
        print(result.stdout, end="", flush=True)
    expected = 86 if phase in {
        "append", "reclaim", "interrupt-repair", "interrupt-repair-after-write",
        "explicit-flush-write",
    } else 0
    if result.returncode != expected:
        raise RuntimeError(f"{phase} returned {result.returncode}, expected {expected}")
    if source_root:
        commits = re.findall(r"^ASTRID_SOURCE_SYSTEM_ROOT=([0-9a-f]{64})$", result.stdout, re.M)
        if len(commits) != 1:
            raise RuntimeError(f"{phase} must report its exact source System root")
        return commits[0]
    if wal_observation:
        roots = re.findall(r"^ASTRID_WAL_RECOVERED_ROOT=(predecessor|successor)$", result.stdout, re.M)
        wal = re.findall(r"^ASTRID_WAL_PRESENT_BEFORE_RECOVERY=(true|false)$", result.stdout, re.M)
        if len(roots) != 1 or len(wal) != 1:
            raise RuntimeError(f"{phase} must report exactly one root and one WAL observation")
        published = phase == "wal-publication-confirmed" or (
            phase == "wal-after-publish" and wal[0] == "true"
        )
        if result.stdout.splitlines().count("ASTRID_PUBLISHED_WAL_EXACT=true") != int(published):
            raise RuntimeError("unexpected published WAL byte observation from the native fixture")
        retired = phase.startswith("wal-retirement-confirmed") or (
            phase == "wal-after-publish" and wal[0] == "false"
        )
        if result.stdout.splitlines().count("ASTRID_RETIRED_CANONICAL_EXACT=true") != int(retired):
            raise RuntimeError("unexpected retired canonical byte observation from the native fixture")
        if watermark and result.stdout.splitlines().count("ASTRID_SYSTEM_WATERMARK_EXACT=true") != 1:
            raise RuntimeError("System watermark byte equality is missing from the native fixture")
        if watermark and result.stdout.splitlines().count("ASTRID_REPRESENTATION_CATALOGUE_ACTIVE=true") != 1:
            raise RuntimeError("active representation catalogue is missing from the native fixture")
        commits = re.findall(r"^ASTRID_SYSTEM_ROOT_COMMIT=([0-9a-f]{64})$", result.stdout, re.M)
        if watermark and len(commits) != 1:
            raise RuntimeError("System root commit is missing from the native fixture")
        return roots[0], wal[0] == "true", commits[0] if commits else None
    if observe:
        observations = re.findall(
            r"^ASTRID_EXPLICIT_FLUSH_OBJECT_PRESENT=(true|false)$", result.stdout, re.M
        )
        if len(observations) != 1:
            raise RuntimeError(f"{phase} must report exactly one recovery observation")
        return observations[0]
    return None


def containment_fixture(binary, mountpoint, phase):
    env = dict(
        os.environ,
        ASTRID_TEST_CONTAINMENT_REPLAY_HOME=str(mountpoint / "outer" / "inner" / "home"),
        ASTRID_TEST_BLOCK_REPLAY_PHASE=phase,
    )
    env.pop("ASTRID_RUN_DIR", None)
    result = run(
        binary, "--ignored", "--exact", CONTAINMENT_TEST, "--nocapture",
        env=env, stdout=subprocess.PIPE,
    )
    print(result.stdout, end="", flush=True)
    if phase in {"containment-first", "containment-append", "containment-retire", "containment-reset"}:
        return None
    observations = re.findall(r"^ASTRID_CONTAINMENT_RECORDS=([012])$", result.stdout, re.M)
    if len(observations) != 1:
        raise RuntimeError(f"{phase} must report exactly one journal observation")
    return int(observations[0])


def owner_overwrite_fixture(binary, mountpoint, phase):
    env = dict(
        os.environ,
        ASTRID_TEST_OWNER_REPLAY_HOME=str(mountpoint / "owner-overwrite"),
        ASTRID_TEST_BLOCK_REPLAY_PHASE=phase,
    )
    env.pop("ASTRID_RUN_DIR", None)
    result = run(
        binary, "--ignored", "--exact", OWNER_OVERWRITE_TEST, "--nocapture",
        env=env, stdout=subprocess.PIPE,
    )
    print(result.stdout, end="", flush=True)
    observations = re.findall(OWNER_OBSERVATION, result.stdout, re.M)
    if len(observations) != 1:
        raise RuntimeError(f"{phase} must report exactly one owner overwrite observation")
    return list(observations[0])


def trace_limits(replay_log, trace, scenario):
    """Return inclusive limits for a replay that starts at entry zero."""
    def find(*flags):
        result = output(replay_log, "--log", trace, "--find", *flags)
        if not re.fullmatch(r"[0-9]+@[0-9]+", result):
            raise RuntimeError(f"unexpected replay-log entry: {result!r}")
        return int(result.split("@", 1)[0])

    before = find("--end-mark", BEFORE)
    if scenario == "torn-wal-tail":
        trimmed = find("--end-mark", WAL_TAIL_TRIMMED)
        if trimmed <= before + 1:
            raise RuntimeError("trace has no block activity during WAL tail replacement")
        yield "seed", "tail-trim-recover", before + 1
        for entry in range(before + 1, trimmed + 1):
            yield "wal-tail-trim", "tail-trim-recover", entry + 1
        return
    if scenario == "retained-wal":
        published = find("--end-mark", WAL_PUBLISHED)
        retired = find("--end-mark", WAL_RETIRED)
        if published <= before + 1 or retired <= published + 1:
            raise RuntimeError("trace must contain WAL publication and retirement writes")
        yield "seed", "before", before + 1
        for entry in range(before + 1, published):
            yield "wal-publication", "wal-during-publish", entry + 1
        yield "wal-publication-confirmed", "wal-publication-confirmed", published + 1
        for entry in range(published + 1, retired):
            yield "wal-retirement", "wal-after-publish", entry + 1
        yield "wal-retirement-confirmed", "wal-retirement-confirmed", retired + 1
        return
    after = find("--end-mark", AFTER)
    if scenario == "owner-overwrite":
        if after <= before + 1:
            raise RuntimeError("trace has no block activity during the native overwrite")
        yield "seed", "owner-before", before + 1
        for entry in range(before + 1, after):
            yield "overwrite", "owner-during", entry + 1
        yield "acknowledged", "owner-after", after + 1
        return
    if scenario == "containment":
        appended = find("--end-mark", CONTAINMENT_APPENDED)
        retired = find("--end-mark", CONTAINMENT_RETIRED)
        reset = find("--end-mark", CONTAINMENT_RESET)
        yield "seed", "containment-empty", before + 1
        for phase, start, end, during, acknowledged in (
            ("first-publication", before, after, "during-first", "first-retained"),
            ("append", after, appended, "during-replace", "both-retained"),
            ("retirement", appended, retired, "during-replace", "first-retained"),
            ("startup-reset", retired, reset, "during-reset", "cleared"),
        ):
            if end <= start + 1:
                raise RuntimeError(f"trace has no block activity during containment {phase}")
            for entry in range(start + 1, end):
                yield phase, f"containment-{during}", entry + 1
            yield f"{phase}-acknowledged", f"containment-{acknowledged}", end + 1
        return
    if scenario == "explicit-flush":
        if after <= before + 1:
            raise RuntimeError("trace has no block activity before explicit flush acknowledgement")
        yield "seed", "explicit-flush-before", before + 1
        for entry in range(before + 1, after):
            yield "explicit-flush", "explicit-flush-during", entry + 1
        yield "acknowledged", "explicit-flush-after", after + 1
        return
    reclaimed = find("--end-mark", RECLAIMED)
    torn_footer = find("--end-mark", TORN_FOOTER)
    repaired = find("--end-mark", REPAIRED)
    if after <= before + 1:
        raise RuntimeError("trace has no block activity between seed and acknowledgement")
    if reclaimed <= after + 1:
        raise RuntimeError("trace has no block activity between acknowledgement and reclaim")
    if torn_footer <= reclaimed + 1:
        raise RuntimeError("trace has no block activity creating a torn footer")
    if repaired <= torn_footer + 1:
        raise RuntimeError("trace has no block activity repairing the torn footer")
    yield "seed", "before", before + 1
    # Include every logged entry, including writes adjacent to a barrier.
    # Enumerating every prefix also avoids treating an absent search result
    # for either flush or FUA as success after a trace-reading error.
    for entry in range(before + 1, after):
        yield "append", "during", entry + 1
    # After acknowledgement all three phases must retain the successor.
    for phase, first, last in (
        ("reclaim", after, reclaimed),
        ("tear-footer", reclaimed + 1, torn_footer),
        ("repair", torn_footer + 1, repaired),
    ):
        for entry in range(first, last + 1):
            yield phase, "after", entry + 1
    yield "interrupted repair", "after", after + 1
    yield "interrupted repair after write", "after", after + 1


def replay_prefix(replay_log, trace, device, limit):
    # xfstests also returns success when it reaches EOF before --limit.
    # Verbose mode reports the zero-based entry even for a mark or flush.
    report = output(
        replay_log, "--log", trace, "--replay", device, "--limit", str(limit), "-vv"
    )
    entries = [
        (match[1], int(match[2]))
        for match in re.finditer(r"^(replaying|skipping) ([0-9]+)@[0-9]+:", report, re.M)
    ]
    if entries != [("replaying", entry) for entry in range(limit)]:
        raise RuntimeError(f"expected replay entries 0..{limit - 1}; observed {entries!r}")
    # The replayer's own final fsync return value is unchecked. Require a
    # successful flush of the replay device before filesystem recovery.
    run("blockdev", "--flushbufs", device)


def sparse_file(path, size):
    with path.open("xb") as file:
        file.truncate(size)


def qualify(binary, replay_log, trace, scratch, scenario, prefix):
    source_roots = {}
    source = scratch / "source.img"
    copy = scratch / "replay.img"
    mountpoint = scratch / "mount"
    mountpoint.mkdir()
    sparse_file(source, (256 if scenario == "owner-overwrite" else 64) * MIB)
    name = f"astrid-journal-{scratch.name}"
    with loop_device(source) as data, loop_device(trace) as log:
        with log_mapping(name, data, log) as mapped:
            run(
                "mkfs.ext4", "-q", "-E",
                "nodiscard,lazy_itable_init=0,lazy_journal_init=0", mapped,
            )
            with mounted(mapped, mountpoint, report=True):
                if scenario == "torn-wal-tail":
                    fixture(binary, mountpoint, "tail-trim-prepare", prefix=prefix)
                elif scenario == "retained-wal":
                    source_roots["predecessor"] = fixture(binary, mountpoint, "seed", watermark=True)
                elif scenario == "owner-overwrite":
                    source_roots["predecessor"] = owner_overwrite_fixture(binary, mountpoint, "seed")[1]
                elif scenario != "containment":
                    fixture(binary, mountpoint, "seed")
                run("sync", "-f", mountpoint)
                run("dmsetup", "message", name, "0", "mark", BEFORE)
                if scenario == "owner-overwrite":
                    source_roots["successor"] = owner_overwrite_fixture(binary, mountpoint, "overwrite")[1]
                    run("dmsetup", "message", name, "0", "mark", AFTER)
                elif scenario == "containment":
                    for phase, mark in (
                        ("containment-first", AFTER),
                        ("containment-append", CONTAINMENT_APPENDED),
                        ("containment-retire", CONTAINMENT_RETIRED),
                        ("containment-reset", CONTAINMENT_RESET),
                    ):
                        containment_fixture(binary, mountpoint, phase)
                        run("dmsetup", "message", name, "0", "mark", mark)
                elif scenario == "torn-wal-tail":
                    fixture(binary, mountpoint, "wal-cut-after-tail-trim")
                    fixture(binary, mountpoint, "tail-trim-publish", prefix=prefix)
                    run("sync", "-f", mountpoint)
                    run("dmsetup", "message", name, "0", "mark", WAL_TAIL_TRIMMED)
                elif scenario == "retained-wal":
                    fixture(binary, mountpoint, "wal-cut-published", watermark=True)
                    run("dmsetup", "message", name, "0", "mark", WAL_PUBLISHED)
                    fixture(binary, mountpoint, "wal-capture-published", prefix=prefix, watermark=True)
                    fixture(binary, mountpoint, "wal-cut-after-retirement", watermark=True)
                    run("dmsetup", "message", name, "0", "mark", WAL_RETIRED)
                    fixture(binary, mountpoint, "wal-capture-retired-state", prefix=retired_state_path(trace), watermark=True)
                    source_roots["successor"] = fixture(binary, mountpoint, "source-retired", watermark=True)
                elif scenario == "explicit-flush":
                    fixture(binary, mountpoint, "explicit-flush-write")
                    run("dmsetup", "message", name, "0", "mark", AFTER)
                else:
                    fixture(binary, mountpoint, "append")
                    run("dmsetup", "message", name, "0", "mark", AFTER)
                    fixture(binary, mountpoint, "reclaim")
                    run("dmsetup", "message", name, "0", "mark", RECLAIMED)
                    fixture(binary, mountpoint, "tear-footer")
                    run("dmsetup", "message", name, "0", "mark", TORN_FOOTER)
                    fixture(binary, mountpoint, "after")
                    run("sync", "-f", mountpoint)
                    run("dmsetup", "message", name, "0", "mark", REPAIRED)

    run(replay_log, "--log", trace)
    completed = []
    for phase, expectation, limit in trace_limits(replay_log, trace, scenario):
        print(f"Replay through entry {limit - 1}: {phase}, expect {expectation}", flush=True)
        sparse_file(copy, source.stat().st_size)
        try:
            with loop_device(copy) as device:
                replay_prefix(replay_log, trace, device, limit)
                interruptions = {
                    "interrupted repair": ("interrupt-repair", 2),
                    "interrupted repair after write": ("interrupt-repair-after-write", 1),
                }
                if phase in interruptions:
                    interruption, count = interruptions[phase]
                    with mounted(device, mountpoint):
                        fixture(binary, mountpoint, "tear-footer")
                    for _ in range(count):
                        with mounted(device, mountpoint):
                            fixture(binary, mountpoint, interruption)
                with mounted(device, mountpoint):
                    if scenario == "owner-overwrite":
                        first = owner_overwrite_fixture(binary, mountpoint, "read")
                    elif scenario == "containment":
                        first = containment_fixture(binary, mountpoint, expectation)
                    else:
                        retirement = expectation in ("wal-after-publish", "wal-retirement-confirmed")
                        reference = retired_state_path(trace) if retirement else prefix
                        first = fixture(
                            binary, mountpoint, expectation, prefix=reference,
                            watermark=scenario == "retained-wal", published_wal=prefix,
                        )
                if expectation in ("wal-after-publish", "wal-retirement-confirmed"):
                    reopened = "wal-retirement-confirmed-settled"
                elif expectation == "wal-publication-confirmed":
                    reopened = "wal-after-publish-settled"
                elif expectation.startswith(("wal-", "explicit-flush-")):
                    reopened = f"{expectation}-settled"
                elif expectation == "tail-trim-recover":
                    reopened = "tail-trim-settled"
                elif expectation == "after":
                    reopened = "reopen-settled"
                else:
                    reopened = expectation
                with mounted(device, mountpoint):
                    if scenario == "owner-overwrite":
                        second = owner_overwrite_fixture(binary, mountpoint, "read")
                    elif scenario == "containment":
                        second = containment_fixture(binary, mountpoint, expectation)
                    else:
                        second = fixture(binary, mountpoint, reopened, prefix=reference, watermark=scenario == "retained-wal")
                if expectation.startswith("wal-"):
                    first_root, first_wal, first_commit = first
                    second_root, second_wal, second_commit = second
                    if first_root != second_root or first_commit != second_commit or second_wal:
                        raise RuntimeError(f"{phase} did not settle at the same recovered root")
                    if first_commit != source_roots[first_root]:
                        raise RuntimeError(f"{phase} recovered a different System root from the source")
                elif first != second:
                    raise RuntimeError(f"{phase} changed its recovered state across reopens")
            case = {"entry": limit - 1, "phase": phase, "expectation": expectation}
            if scenario == "owner-overwrite":
                case["owner_roots"] = [first, second]
            if scenario == "explicit-flush":
                case["object_present"] = [first == "true", second == "true"]
            if scenario == "containment":
                case["records"] = [first, second]
            if expectation.startswith("wal-"):
                case["roots"] = [first_root, second_root]
                case["system_root_commits"] = [first_commit, second_commit]
                case["wal_present_before_recovery"] = [first_wal, second_wal]
            completed.append(case)
            print(f"ASTRID_REPLAY_COMPLETED={json.dumps(case, sort_keys=True)}", flush=True)
        finally:
            copy.unlink()
    return completed, source_roots


def retired_state_path(trace):
    return trace.with_name(f"{trace.name}.retired-state.bin")


def evidence_digest(path):
    with path.open("rb") as file:
        return file_digest(file, "sha256").hexdigest()


def completed_cases_from_log(log_path):
    """Collect receipts emitted after both native opens complete."""
    prefix = "ASTRID_REPLAY_COMPLETED="
    with log_path.open() as log:
        return [json.loads(line[len(prefix):]) for line in log if line.startswith(prefix)]


def check_replay_log(log_path, cases, scenario, source_roots=None):
    if completed_cases_from_log(log_path) != cases:
        raise RuntimeError("completed cuts differ from the retained replay log")
    if scenario == "owner-overwrite":
        observed = [list(pair) for pair in re.findall(OWNER_OBSERVATION, log_path.read_text(), re.M)]
        expected = [[version, source_roots[version]] for version in ("predecessor", "successor")]
        expected.extend(pair for case in cases for pair in case["owner_roots"])
        if observed != expected:
            raise RuntimeError("owner overwrite observations differ from the retained replay log")
    if scenario == "explicit-flush" and explicit_observations_by_cut(log_path) != cases:
        raise RuntimeError("explicit flush observations differ from the retained replay log")
    if scenario == "retained-wal" and wal_observations_by_cut(log_path) != [
        (case.get("roots", []), case.get("wal_present_before_recovery", []),
         case["expectation"] == "wal-publication-confirmed" or (
             case["expectation"] == "wal-after-publish"
             and case.get("wal_present_before_recovery", [False])[0] is True
         ),
         retirement_observations(case))
        for case in cases
    ]:
        raise RuntimeError("recovered WAL observations differ from the retained replay log")
    if scenario == "retained-wal":
        if source_roots is not None:
            source_commits = re.findall(r"^ASTRID_SOURCE_SYSTEM_ROOT=([0-9a-f]{64})$", log_path.read_text(), re.M)
            if source_commits != [source_roots["predecessor"], source_roots["successor"]]:
                raise RuntimeError("source System roots differ from the retained replay log")
        expected = [[] if case["expectation"] == "before" else [0, 1] for case in cases]
        observed = []
        commits_by_cut = []
        catalogue_by_cut = []
        reopen = 0
        for line in log_path.read_text().splitlines():
            if line.startswith("Replay through entry "):
                observed.append([])
                commits_by_cut.append([])
                catalogue_by_cut.append([])
                reopen = 0
            if line == "ASTRID_SYSTEM_WATERMARK_EXACT=true":
                if not observed:
                    raise RuntimeError("System watermark observation precedes its replay cut")
                observed[-1].append(reopen)
            if line == "ASTRID_REPRESENTATION_CATALOGUE_ACTIVE=true":
                if not catalogue_by_cut:
                    raise RuntimeError("representation catalogue observation precedes its replay cut")
                catalogue_by_cut[-1].append(reopen)
            if line.startswith("ASTRID_SYSTEM_ROOT_COMMIT="):
                if not commits_by_cut:
                    raise RuntimeError("System root commit precedes its replay cut")
                commits_by_cut[-1].append(line.removeprefix("ASTRID_SYSTEM_ROOT_COMMIT="))
            if line.startswith("ASTRID_WAL_PRESENT_BEFORE_RECOVERY="):
                reopen += 1
        if observed != expected:
            raise RuntimeError("System watermark observations differ from the retained replay log")
        if commits_by_cut != [case.get("system_root_commits", []) for case in cases]:
            raise RuntimeError("System root commits differ from the retained replay log")
        if catalogue_by_cut != expected:
            raise RuntimeError("representation catalogue observations differ from the retained replay log")
    if scenario == "containment":
        observations = [int(count) for count in re.findall(
            r"^ASTRID_CONTAINMENT_RECORDS=([012])$", log_path.read_text(), re.M
        )]
        if observations != [count for case in cases for count in case["records"]]:
            raise RuntimeError("containment observations differ from the retained replay log")


def retirement_observations(case):
    if case["expectation"] not in ("wal-after-publish", "wal-retirement-confirmed"):
        return []
    wal = case.get("wal_present_before_recovery", [])
    return [index for index, present in enumerate(wal) if present is False]


def wal_observations_by_cut(log_path):
    cases = []
    for line in log_path.read_text().splitlines():
        if re.fullmatch(r"Replay through entry [0-9]+: .+, expect (?:before|wal-[\w-]+)", line):
            cases.append(([], [], False, []))
        if line == "ASTRID_PUBLISHED_WAL_EXACT=true":
            if not cases or cases[-1][2]:
                raise RuntimeError("misplaced published WAL byte observation")
            roots, wal, _, retired = cases[-1]
            cases[-1] = (roots, wal, True, retired)
        if line == "ASTRID_RETIRED_CANONICAL_EXACT=true":
            if not cases or len(cases[-1][1]) in cases[-1][3]:
                raise RuntimeError("misplaced retired canonical state byte observation")
            cases[-1][3].append(len(cases[-1][1]))
        root = re.fullmatch(r"ASTRID_WAL_RECOVERED_ROOT=(predecessor|successor)", line)
        wal = re.fullmatch(r"ASTRID_WAL_PRESENT_BEFORE_RECOVERY=(true|false)", line)
        if (root or wal) and not cases:
            raise RuntimeError("WAL observation precedes its replay cut")
        if root:
            cases[-1][0].append(root[1])
        if wal:
            cases[-1][1].append(wal[1] == "true")
    return cases


def explicit_observations_by_cut(log_path):
    """Read the two observations under each replay entry in an explicit-flush log."""
    cases = []
    for line in log_path.read_text().splitlines():
        cut = re.fullmatch(r"Replay through entry ([0-9]+): (.+), expect (explicit-flush-\w+)", line)
        if cut:
            entry, phase, expectation = cut.groups()
            cases.append({
                "entry": int(entry),
                "phase": phase,
                "expectation": expectation,
                "object_present": [],
            })
            continue
        observed = re.fullmatch(r"ASTRID_EXPLICIT_FLUSH_OBJECT_PRESENT=(true|false)", line)
        if observed:
            if not cases:
                raise RuntimeError("explicit flush observation precedes its replay cut")
            cases[-1]["object_present"].append(observed[1] == "true")
    return cases


def check_coverage(replay_log, trace, report, scenario):
    if report.get("scenario", "default") != scenario:
        raise RuntimeError("coverage report identifies a different crash scenario")
    # Check against the retained trace, not the report's own counts.
    expected = [
        {"entry": limit - 1, "phase": phase, "expectation": expectation}
        for phase, expectation, limit in trace_limits(replay_log, trace, scenario)
    ]
    if report["trace_sha256"] != evidence_digest(trace):
        raise RuntimeError("coverage report identifies a different block trace")
    if scenario in ("torn-wal-tail", "retained-wal"):
        prefix = trace.with_name(f"{trace.name}.wal-prefix.bin")
        if not prefix.stat().st_size or report["wal_prefix_sha256"] != evidence_digest(prefix):
            raise RuntimeError("coverage report identifies a different committed WAL prefix")
    cases = report["cases"]
    if scenario == "owner-overwrite":
        roots = report.get("source_owner_roots")
        if (not isinstance(roots, dict) or set(roots) != {"predecessor", "successor"}
                or any(not isinstance(root, str) or not re.fullmatch(r"[0-9a-f]{80}", root)
                       for root in roots.values()) or roots["predecessor"] == roots["successor"]):
            raise RuntimeError("invalid source owner roots")
        allowed = {
            "owner-before": ("predecessor",),
            "owner-during": ("predecessor", "successor"),
            "owner-after": ("successor",),
        }
        for case in cases:
            observations = case.get("owner_roots")
            expected_roots = [[[version, roots[version]]] * 2 for version in allowed.get(case["expectation"], ())]
            if observations not in expected_roots:
                raise RuntimeError("unexpected recovered owner root or bytes")
        cases = [{key: value for key, value in case.items() if key != "owner_roots"} for case in cases]
    if scenario == "retained-wal":
        retired = retired_state_path(trace)
        if not retired.stat().st_size or report["retired_state_sha256"] != evidence_digest(retired):
            raise RuntimeError("coverage report identifies a different retired canonical state")
        source_system_roots = report.get("source_system_roots")
        if (not isinstance(source_system_roots, dict) or set(source_system_roots) != {"predecessor", "successor"}
                or any(not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{64}", commit)
                       for commit in source_system_roots.values())
                or source_system_roots["predecessor"] == source_system_roots["successor"]):
            raise RuntimeError("invalid source System roots")
        allowed_roots = {
            "before": (None,),
            "wal-during-publish": (["predecessor", "predecessor"], ["successor", "successor"]),
            "wal-after-publish": (["successor", "successor"],),
            "wal-publication-confirmed": (["successor", "successor"],),
            "wal-retirement-confirmed": (["successor", "successor"],),
        }
        for case in cases:
            if case.get("roots") not in allowed_roots.get(case["expectation"], ()):
                raise RuntimeError("unexpected recovered WAL roots")
            wal = case.get("wal_present_before_recovery")
            if case["expectation"] == "before":
                if wal is not None:
                    raise RuntimeError("unexpected WAL evidence for the seed image")
                continue
            if not isinstance(wal, list) or len(wal) != 2 or type(wal[0]) is not bool or wal[1] is not False:
                raise RuntimeError("unexpected WAL presence across reopens")
            commits = case.get("system_root_commits")
            if (not isinstance(commits, list) or len(commits) != 2 or commits[0] != commits[1]
                    or not isinstance(commits[0], str) or not re.fullmatch(r"[0-9a-f]{64}", commits[0])):
                raise RuntimeError("unexpected System root commits across reopens")
            if commits[0] != source_system_roots[case["roots"][0]]:
                raise RuntimeError("recovered System root differs from the source")
            if case["phase"] == "wal-publication-confirmed" and not wal[0]:
                raise RuntimeError("published WAL missing before recovery")
            if case["phase"] == "wal-retirement-confirmed" and wal[0]:
                raise RuntimeError("retired WAL still present before recovery")
        cases = [
            {key: value for key, value in case.items() if key not in ("roots", "wal_present_before_recovery", "system_root_commits")}
            for case in cases
        ]
    if scenario == "containment":
        allowed = {
            "containment-empty": (0,),
            "containment-cleared": (0,),
            "containment-during-first": (0, 1),
            "containment-during-reset": (0, 1),
            "containment-first-retained": (1,),
            "containment-during-replace": (1, 2),
            "containment-both-retained": (2,),
        }
        for case in cases:
            counts = case.get("records")
            if (
                not isinstance(counts, list)
                or len(counts) != 2
                or any(type(count) is not int for count in counts)
                or counts[0] != counts[1]
                or counts[0] not in allowed.get(case["expectation"], ())
            ):
                raise RuntimeError("invalid recovered containment records")
        cases = [{key: value for key, value in case.items() if key != "records"} for case in cases]
    if scenario == "explicit-flush":
        for case in cases:
            observations = case.get("object_present")
            if observations not in ([False, False], [True, True]) or not all(
                isinstance(value, bool) for value in observations
            ):
                raise RuntimeError("explicit flush reopens must agree on staged-object presence")
            expectation = case["expectation"]
            if expectation == "explicit-flush-before" and observations[0]:
                raise RuntimeError("staged object exists before the explicit flush workload")
            if expectation == "explicit-flush-after" and not observations[0]:
                raise RuntimeError("acknowledged explicit flush lost the staged object")
        cases = [
            {key: value for key, value in case.items() if key != "object_present"}
            for case in cases
        ]
    if cases != expected:
        raise RuntimeError("coverage report does not enumerate the retained trace's planned cuts")
    if report["reopens_per_case"] != 2 or report["counts"] != dict(
        Counter(case["phase"] for case in expected)
    ):
        raise RuntimeError("coverage report has inconsistent reopen or phase counts")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("test_binary", type=Path)
    parser.add_argument("replay_log", type=Path)
    parser.add_argument("trace_output", type=Path, help="new file for the retained trace")
    parser.add_argument("--check-coverage", type=Path, metavar="REPORT")
    parser.add_argument("--check-replay-log", type=Path, metavar="LOG")
    parser.add_argument(
        "--scenario", choices=("default", "retained-wal", "explicit-flush", "torn-wal-tail", "containment", "owner-overwrite"),
        default="default",
    )
    args = parser.parse_args()
    if args.check_coverage is not None:
        report = json.loads(args.check_coverage.read_text())
        if report["test_binary_sha256"] != evidence_digest(args.test_binary):
            raise RuntimeError("coverage report identifies a different test binary")
        if report["replay_tool_sha256"] != evidence_digest(args.replay_log):
            raise RuntimeError("coverage report identifies a different replay tool")
        check_coverage(args.replay_log, args.trace_output, report, args.scenario)
        if args.check_replay_log is not None:
            check_replay_log(args.check_replay_log, report["cases"], args.scenario, report.get("source_owner_roots", report.get("source_system_roots")))
        print(f"Verified crash replay artifact coverage: {report['counts']}", flush=True)
        return
    if args.check_replay_log is not None:
        parser.error("--check-replay-log requires --check-coverage")
    if not hasattr(os, "uname") or os.uname().sysname != "Linux" or os.geteuid() != 0:
        parser.error("Linux root is required for the scratch loop devices and mounts")
    binary = args.test_binary.resolve(strict=True)
    replay_log = args.replay_log.resolve(strict=True)
    if not all(path.is_file() and os.access(path, os.X_OK) for path in (binary, replay_log)):
        parser.error("the test binary and replay-log must be executable files")
    trace = args.trace_output.absolute()
    run("modprobe", "dm-log-writes")
    run("dmsetup", "targets")
    run("uname", "-srmo")
    sparse_file(trace, 256 * MIB)
    prefix = trace.with_name(f"{trace.name}.wal-prefix.bin") if args.scenario in ("torn-wal-tail", "retained-wal") else None
    if prefix is not None and prefix.exists():
        parser.error("the retained WAL prefix path must be new")
    if args.scenario == "retained-wal" and retired_state_path(trace).exists():
        parser.error("the retired canonical state reference path must be new")
    with tempfile.TemporaryDirectory(prefix="astrid-block-") as scratch:
        completed, source_roots = qualify(binary, replay_log, trace, Path(scratch), args.scenario, prefix)
    report = {
        "kernel": os.uname().release,
        "filesystem": "ext4",
        "scenario": args.scenario,
        "trace_sha256": evidence_digest(trace),
        "test_binary_sha256": evidence_digest(binary),
        "replay_tool_sha256": evidence_digest(replay_log),
        "reopens_per_case": 2,
        "counts": dict(Counter(case["phase"] for case in completed)),
        "cases": completed,
    }
    if prefix is not None:
        report["wal_prefix_sha256"] = evidence_digest(prefix)
    if args.scenario == "retained-wal":
        report["retired_state_sha256"] = evidence_digest(retired_state_path(trace))
        report["source_system_roots"] = source_roots
    if args.scenario == "owner-overwrite":
        report["source_owner_roots"] = source_roots
    check_coverage(replay_log, trace, report, args.scenario)
    with trace.with_name(f"{trace.name}.coverage.json").open("x") as file:
        json.dump(report, file, indent=2)
        file.write("\n")
    print(f"Completed crash replay cases: {report['counts']}", flush=True)


if __name__ == "__main__":
    main()
