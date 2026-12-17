"""Regression tests for the retained journal replay evidence."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from scripts.verify_hosted_journal_block_replay import check_replay_log


class ReplayLogTests(unittest.TestCase):
    def test_every_scenario_requires_exact_ordered_completed_cuts(self):
        scenarios = (
            ("default", "append", "during-publish"),
            ("retained-wal", "wal-publication", "wal-during-publish"),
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
