"""Regression tests for the retained journal replay evidence."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from subprocess import CompletedProcess

from scripts.verify_hosted_journal_block_replay import (
    AFTER,
    BEFORE,
    CONTAINMENT_APPENDED,
    CONTAINMENT_RETIRED,
    CONTAINMENT_RESET,
    WAL_PUBLISHED,
    WAL_RETIRED,
    WAL_TAIL_TRIMMED,
    check_coverage,
    check_replay_log,
    evidence_digest,
    fixture,
    retired_state_path,
    trace_limits,
)


class ReplayLogTests(unittest.TestCase):
    def test_owner_overwrite_enumerates_every_cut_through_acknowledgement(self):
        marks = {BEFORE: "12@0", AFTER: "15@0"}
        with patch("scripts.verify_hosted_journal_block_replay.output",
                   side_effect=lambda *flags: marks[flags[-1]]):
            cuts = list(trace_limits("replayer", "trace.img", "owner-overwrite"))
        self.assertEqual(cuts, [
            ("seed", "owner-before", 13),
            ("overwrite", "owner-during", 14),
            ("overwrite", "owner-during", 15),
            ("acknowledged", "owner-after", 16),
        ])

    def test_owner_overwrite_report_requires_exact_acknowledged_root_on_both_reopens(self):
        roots = {"predecessor": "1" * 80, "successor": "2" * 80}
        with TemporaryDirectory() as scratch:
            trace = Path(scratch) / "trace.img"
            trace.write_bytes(b"trace")
            case = {
                "entry": 15, "phase": "acknowledged", "expectation": "owner-after",
                "owner_roots": [["successor", roots["successor"]]] * 2,
            }
            report = {
                "scenario": "owner-overwrite", "trace_sha256": evidence_digest(trace),
                "source_owner_roots": roots, "cases": [case], "reopens_per_case": 2,
                "counts": {"acknowledged": 1},
            }
            with patch("scripts.verify_hosted_journal_block_replay.trace_limits", return_value=[
                ("acknowledged", "owner-after", 16),
            ]):
                check_coverage("unused", trace, report, "owner-overwrite")
                for observations in (
                    [["predecessor", roots["predecessor"]]] * 2,
                    [["successor", roots["predecessor"]]] * 2,
                    [["successor", roots["successor"]], ["predecessor", roots["predecessor"]]],
                ):
                    case["owner_roots"] = observations
                    with self.assertRaisesRegex(RuntimeError, "unexpected recovered owner root or bytes"):
                        check_coverage("unused", trace, report, "owner-overwrite")

    def test_owner_overwrite_log_checks_the_source_and_both_reopens(self):
        roots = {"predecessor": "1" * 80, "successor": "2" * 80}
        case = {"entry": 15, "phase": "acknowledged", "expectation": "owner-after",
                "owner_roots": [["successor", roots["successor"]]] * 2}
        before = f"ASTRID_OWNER_OVERWRITE=predecessor:{roots['predecessor']}\n"
        after = f"ASTRID_OWNER_OVERWRITE=successor:{roots['successor']}\n"
        completed = f"ASTRID_REPLAY_COMPLETED={json.dumps(case)}\n"
        with TemporaryDirectory() as scratch:
            log = Path(scratch) / "replay.log"
            log.write_text(before + after * 3 + completed)
            check_replay_log(log, [case], "owner-overwrite", roots)
            log.write_text(before + after * 2 + completed)
            with self.assertRaisesRegex(RuntimeError, "owner overwrite observations differ"):
                check_replay_log(log, [case], "owner-overwrite", roots)

    def test_containment_plan_distinguishes_acknowledged_images_from_intermediate_cuts(self):
        marks = {
            BEFORE: "12@0", AFTER: "15@0",
            CONTAINMENT_APPENDED: "18@0", CONTAINMENT_RETIRED: "21@0",
            CONTAINMENT_RESET: "24@0",
        }
        with patch("scripts.verify_hosted_journal_block_replay.output",
                   side_effect=lambda *flags: marks[flags[-1]]):
            cuts = list(trace_limits("replayer", "trace.img", "containment"))
        self.assertEqual([limit for _, _, limit in cuts], list(range(13, 26)))
        self.assertEqual([cut for cut in cuts if cut[0].endswith("-acknowledged")], [
            ("first-publication-acknowledged", "containment-first-retained", 16),
            ("append-acknowledged", "containment-both-retained", 19),
            ("retirement-acknowledged", "containment-first-retained", 22),
            ("startup-reset-acknowledged", "containment-cleared", 25),
        ])

    def test_containment_report_rejects_a_lost_acknowledged_record(self):
        with TemporaryDirectory() as scratch:
            trace = Path(scratch) / "trace.img"
            trace.write_bytes(b"trace")
            case = {
                "entry": 18, "phase": "append-acknowledged",
                "expectation": "containment-both-retained", "records": [2, 2],
            }
            report = {
                "scenario": "containment", "trace_sha256": evidence_digest(trace),
                "cases": [case], "reopens_per_case": 2, "counts": {"append-acknowledged": 1},
            }
            with patch("scripts.verify_hosted_journal_block_replay.trace_limits", return_value=[
                ("append-acknowledged", "containment-both-retained", 19),
            ]):
                check_coverage("unused", trace, report, "containment")
                case["records"] = [1, 1]
                with self.assertRaisesRegex(RuntimeError, "invalid recovered containment records"):
                    check_coverage("unused", trace, report, "containment")

    def test_every_scenario_requires_exact_ordered_completed_cuts(self):
        scenarios = (
            ("default", "append", "during-publish"),
            ("retained-wal", "wal-publication", "wal-during-publish"),
            ("torn-wal-tail", "wal-tail-trim", "tail-trim-recover"),
            ("explicit-flush", "explicit-flush", "explicit-flush-during"),
        )
        with TemporaryDirectory() as scratch:
            path = Path(scratch) / "replay.log"
            for scenario, phase, expectation in scenarios:
                with self.subTest(scenario=scenario):
                    cases = [
                        {"entry": entry, "phase": phase, "expectation": expectation}
                        for entry in (12, 13)
                    ]
                    observed = []
                    for case in cases:
                        lines = [f"Replay through entry {case['entry']}: {phase}, expect {expectation}\n"]
                        if scenario == "retained-wal":
                            case["roots"] = ["predecessor", "predecessor"]
                            case["system_root_commits"] = ["1" * 64] * 2
                            case["wal_present_before_recovery"] = [False, False]
                            lines += [f"ASTRID_SYSTEM_ROOT_COMMIT={'1' * 64}\nASTRID_SYSTEM_WATERMARK_EXACT=true\nASTRID_REPRESENTATION_CATALOGUE_ACTIVE=true\nASTRID_WAL_RECOVERED_ROOT=predecessor\nASTRID_WAL_PRESENT_BEFORE_RECOVERY=false\n"] * 2
                        if scenario == "explicit-flush":
                            case["object_present"] = [False, False]
                            lines += ["ASTRID_EXPLICIT_FLUSH_OBJECT_PRESENT=false\n"] * 2
                        lines.append(f"ASTRID_REPLAY_COMPLETED={json.dumps(case)}\n")
                        observed.append("".join(lines))
                    first, second = observed
                    path.write_text(first + second)
                    check_replay_log(path, cases, scenario)
                    for invalid in (first, first + first + second, second + first):
                        path.write_text(invalid)
                        with self.assertRaisesRegex(RuntimeError, "completed cuts differ"):
                            check_replay_log(path, cases, scenario)

    def test_retirement_fixture_requires_exact_bytes_for_the_available_source(self):
        for retained, evidence in (
            (True, "ASTRID_PUBLISHED_WAL_EXACT=true"),
            (False, "ASTRID_RETIRED_CANONICAL_EXACT=true"),
        ):
            with self.subTest(retained=retained):
                observations = (
                    "ASTRID_WAL_RECOVERED_ROOT=successor\n"
                    f"ASTRID_WAL_PRESENT_BEFORE_RECOVERY={str(retained).lower()}\n"
                )
                with patch("scripts.verify_hosted_journal_block_replay.subprocess.run") as run:
                    run.return_value = CompletedProcess([], 0, observations)
                    with self.assertRaisesRegex(RuntimeError, "unexpected .* byte observation"):
                        fixture("native-test", Path("/unused"), "wal-after-publish")
                    run.return_value = CompletedProcess([], 0, observations + evidence + "\n")
                    self.assertEqual(
                        fixture("native-test", Path("/unused"), "wal-after-publish"),
                        ("successor", retained, None),
                    )

    def test_retained_wal_rejects_a_root_change_or_missing_readback(self):
        with TemporaryDirectory() as scratch:
            trace = Path(scratch) / "trace.img"
            trace.write_bytes(b"trace")
            prefix = trace.with_name(f"{trace.name}.wal-prefix.bin")
            prefix.write_bytes(b"published WAL")
            retired_state_path(trace).write_bytes(b"retired roots")
            entry = {
                "entry": 15, "phase": "wal-retirement",
                "expectation": "wal-after-publish", "roots": ["successor", "successor"],
                "wal_present_before_recovery": [True, False],
                "system_root_commits": ["1" * 64] * 2,
            }
            report = {
                "scenario": "retained-wal", "trace_sha256": evidence_digest(trace),
                "source_system_roots": {"predecessor": "0" * 64, "successor": "1" * 64},
                "wal_prefix_sha256": evidence_digest(prefix),
                "retired_state_sha256": evidence_digest(retired_state_path(trace)), "cases": [entry], "reopens_per_case": 2, "counts": {"wal-retirement": 1},
            }
            log = trace.with_suffix(".log")
            log.write_text(
                "Replay through entry 15: wal-retirement, expect wal-after-publish\n"
                "ASTRID_WAL_RECOVERED_ROOT=successor\nASTRID_WAL_PRESENT_BEFORE_RECOVERY=true\n"
                f"ASTRID_REPLAY_COMPLETED={json.dumps(entry)}\n"
            )
            with self.assertRaisesRegex(RuntimeError, "recovered WAL observations differ"):
                check_replay_log(log, [entry], "retained-wal")
            with patch("scripts.verify_hosted_journal_block_replay.trace_limits", return_value=[
                ("wal-retirement", "wal-after-publish", 16),
            ]):
                check_coverage("unused", trace, report, "retained-wal")
                for roots in (["successor", "predecessor"], ["predecessor", "predecessor"]):
                    entry["roots"] = roots
                    with self.assertRaisesRegex(RuntimeError, "unexpected recovered WAL roots"):
                        check_coverage("unused", trace, report, "retained-wal")
                entry["roots"] = ["successor", "successor"]
                entry["system_root_commits"] = ["1" * 64, "2" * 64]
                with self.assertRaisesRegex(RuntimeError, "unexpected System root commits"):
                    check_coverage("unused", trace, report, "retained-wal")
                entry["system_root_commits"] = ["2" * 64] * 2
                with self.assertRaisesRegex(RuntimeError, "recovered System root differs from the source"):
                    check_coverage("unused", trace, report, "retained-wal")
                entry["system_root_commits"] = ["1" * 64] * 2
                entry["wal_present_before_recovery"] = [True, True]
                with self.assertRaisesRegex(RuntimeError, "unexpected WAL presence"):
                    check_coverage("unused", trace, report, "retained-wal")

    def test_retained_wal_checks_custody_at_the_two_confirmed_boundaries(self):
        marks = {BEFORE: "12@0", WAL_PUBLISHED: "15@0", WAL_RETIRED: "18@0"}
        with patch("scripts.verify_hosted_journal_block_replay.output",
                   side_effect=lambda *flags: marks[flags[-1]]):
            cuts = list(trace_limits("replayer", "trace.img", "retained-wal"))
        self.assertEqual([limit for _, _, limit in cuts], list(range(13, 20)))
        self.assertIn(("wal-publication-confirmed", "wal-publication-confirmed", 16), cuts)
        self.assertEqual(cuts[-1], ("wal-retirement-confirmed", "wal-retirement-confirmed", 19))

        with TemporaryDirectory() as scratch:
            trace = Path(scratch) / "trace.img"
            trace.write_bytes(b"trace")
            prefix = trace.with_name(f"{trace.name}.wal-prefix.bin")
            prefix.write_bytes(b"published WAL")
            retired_state_path(trace).write_bytes(b"retired roots")
            for phase, present, message in (
                ("wal-publication-confirmed", True, "published WAL missing"),
                ("wal-retirement-confirmed", False, "retired WAL still present"),
            ):
                with self.subTest(phase=phase):
                    expectation = phase
                    case = {
                        "entry": 15, "phase": phase, "expectation": expectation,
                        "roots": ["successor", "successor"],
                        "wal_present_before_recovery": [present, False],
                        "system_root_commits": ["1" * 64] * 2,
                    }
                    report = {
                        "scenario": "retained-wal", "trace_sha256": evidence_digest(trace),
                        "source_system_roots": {"predecessor": "0" * 64, "successor": "1" * 64},
                        "wal_prefix_sha256": evidence_digest(prefix),
                        "retired_state_sha256": evidence_digest(retired_state_path(trace)),
                        "cases": [case], "reopens_per_case": 2, "counts": {phase: 1},
                    }
                    with patch("scripts.verify_hosted_journal_block_replay.trace_limits",
                               return_value=[(phase, expectation, 16)]):
                        check_coverage("unused", trace, report, "retained-wal")
                        case["wal_present_before_recovery"] = [not present, False]
                        with self.assertRaisesRegex(RuntimeError, message):
                            check_coverage("unused", trace, report, "retained-wal")

    def test_retired_state_observation_must_appear_under_its_cut(self):
        with TemporaryDirectory() as scratch:
            log = Path(scratch) / "replay.log"
            case = {
                "entry": 19, "phase": "wal-retirement-confirmed",
                "expectation": "wal-retirement-confirmed", "roots": ["successor", "successor"],
                "wal_present_before_recovery": [False, False],
                "system_root_commits": ["1" * 64] * 2,
            }
            before = "Replay through entry 19: wal-retirement-confirmed, expect wal-retirement-confirmed\n"
            readback = "ASTRID_WAL_RECOVERED_ROOT=successor\nASTRID_WAL_PRESENT_BEFORE_RECOVERY=false\n"
            completed = f"ASTRID_REPLAY_COMPLETED={json.dumps(case)}\n"
            marker = "ASTRID_RETIRED_CANONICAL_EXACT=true\n"
            for first, second in (("", ""), (marker, ""), ("", marker)):
                log.write_text(before + first + readback + second + readback + completed)
                with self.assertRaisesRegex(RuntimeError, "recovered WAL observations differ"):
                    check_replay_log(log, [case], "retained-wal")
            log.write_text(before + (marker + readback) * 2 + completed)
            with self.assertRaisesRegex(RuntimeError, "System watermark observations differ"):
                check_replay_log(log, [case], "retained-wal")
            watermark = "ASTRID_SYSTEM_WATERMARK_EXACT=true\n"
            log.write_text(before + (marker + watermark + readback) * 2 + completed)
            with self.assertRaisesRegex(RuntimeError, "System root commits differ"):
                check_replay_log(log, [case], "retained-wal")
            commit = f"ASTRID_SYSTEM_ROOT_COMMIT={'1' * 64}\n"
            log.write_text(before + (marker + watermark + commit + readback) * 2 + completed)
            with self.assertRaisesRegex(RuntimeError, "representation catalogue observations differ"):
                check_replay_log(log, [case], "retained-wal")
            catalogue = "ASTRID_REPRESENTATION_CATALOGUE_ACTIVE=true\n"
            log.write_text(before + (marker + watermark + catalogue + commit + readback) * 2 + completed)
            check_replay_log(log, [case], "retained-wal")
            source = {"predecessor": "0" * 64, "successor": "1" * 64}
            with self.assertRaisesRegex(RuntimeError, "source System roots differ"):
                check_replay_log(log, [case], "retained-wal", source)
            anchors = "".join(f"ASTRID_SOURCE_SYSTEM_ROOT={value}\n" for value in source.values())
            log.write_text(anchors + log.read_text())
            check_replay_log(log, [case], "retained-wal", source)

    def test_torn_tail_plan_covers_every_entry_through_trim_publication(self):
        marks = {BEFORE: "12@0", WAL_TAIL_TRIMMED: "16@0"}

        def find_mark(_tool, _log, _trace, _find, _end_mark, mark):
            return marks[mark]

        with patch("scripts.verify_hosted_journal_block_replay.output", side_effect=find_mark):
            self.assertEqual(
                list(trace_limits("replayer", "trace.img", "torn-wal-tail")),
                [("seed", "tail-trim-recover", 13)]
                + [("wal-tail-trim", "tail-trim-recover", limit) for limit in range(14, 18)],
            )
            marks[WAL_TAIL_TRIMMED] = "13@0"
            with self.assertRaisesRegex(RuntimeError, "no block activity"):
                list(trace_limits("replayer", "trace.img", "torn-wal-tail"))

    def test_torn_tail_coverage_binds_the_retained_prefix(self):
        scenario = "torn-wal-tail"
        cases = [{"entry": 12, "phase": "seed", "expectation": "tail-trim-recover"}]
        with TemporaryDirectory() as scratch:
            trace = Path(scratch) / "trace.img"
            prefix = trace.with_name(f"{trace.name}.wal-prefix.bin")
            trace.write_bytes(b"trace")
            prefix.write_bytes(b"committed WAL")
            report = {
                "scenario": scenario,
                "trace_sha256": evidence_digest(trace),
                "wal_prefix_sha256": evidence_digest(prefix),
                "reopens_per_case": 2,
                "cases": cases,
                "counts": {"seed": 1},
            }
            with patch("scripts.verify_hosted_journal_block_replay.trace_limits", return_value=[
                ("seed", "tail-trim-recover", 13),
            ]):
                check_coverage("unused", trace, report, scenario)
                prefix.write_bytes(b"substituted WAL")
                with self.assertRaisesRegex(RuntimeError, "different committed WAL prefix"):
                    check_coverage("unused", trace, report, scenario)

    def test_explicit_receipt_must_match_the_native_observations(self):
        case = {
            "entry": 12,
            "phase": "explicit-flush",
            "expectation": "explicit-flush-during",
            "object_present": [True, True],
        }
        with TemporaryDirectory() as scratch:
            path = Path(scratch) / "replay.log"
            path.write_text(
                "Replay through entry 12: explicit-flush, expect explicit-flush-during\n"
                "ASTRID_EXPLICIT_FLUSH_OBJECT_PRESENT=true\n"
                "ASTRID_EXPLICIT_FLUSH_OBJECT_PRESENT=false\n"
                f"ASTRID_REPLAY_COMPLETED={json.dumps(case)}\n"
            )
            with self.assertRaisesRegex(RuntimeError, "explicit flush observations differ"):
                check_replay_log(path, [case], "explicit-flush")
