#!/usr/bin/env python3
"""Unit tests for the edit and result helpers of the defect script."""

from __future__ import annotations

import io
import pathlib
import re
import subprocess
import tempfile
import unittest
from unittest.mock import patch


if __package__:
    from . import verification_defect_checks as checks
else:
    import verification_defect_checks as checks

TEXT = "\n".join(
    [
        "fn first(x: int)",
        "    requires x > 0,",
        "{",
        "    let anchor = 1;",
        "}",
        "",
        "proof fn witness() {",
        "    assert(true);",
        "}",
        "",
    ]
)


class ReplaceOnce(unittest.TestCase):
    def test_replaces_the_single_occurrence(self) -> None:
        self.assertEqual(checks.replace_once("a b a", "b", "c"), "a c a")

    def test_refuses_an_anchor_that_is_not_unique(self) -> None:
        with self.assertRaises(ValueError):
            checks.replace_once("a a", "a", "b")
        with self.assertRaises(ValueError):
            checks.replace_once("a", "b", "c")


class EditFunction(unittest.TestCase):
    def test_scope_includes_the_requires_clause(self) -> None:
        edited = checks.edit_function(TEXT, "first", "    requires x > 0,\n", "")
        self.assertIn("fn first(x: int)\n{", edited)

    def test_scope_ends_at_the_item(self) -> None:
        edited = checks.edit_function(TEXT, "first", "anchor", "other")
        self.assertEqual(edited.count("other"), 1)
        self.assertEqual(edited.count("anchor"), 0)

    def test_refuses_text_absent_from_the_item(self) -> None:
        with self.assertRaises(ValueError):
            checks.edit_function(TEXT, "first", "assert(true);", "")


class ContradictFunction(unittest.TestCase):
    def test_puts_the_assertion_first_in_the_body(self) -> None:
        contradicted = checks.contradict_function(TEXT, "witness")
        self.assertIn("proof fn witness() {\n    assert(false);\n", contradicted)


class Results(unittest.TestCase):
    def test_reads_the_counts(self) -> None:
        self.assertEqual(checks.verified_counts("verification results:: 3 verified, 2 errors\n"), (3, 2))

    def test_no_counts_without_a_result_line(self) -> None:
        self.assertIsNone(checks.verified_counts("error[E0063]: missing field"))

    def test_locates_an_error_by_file_name(self) -> None:
        output = "error: assertion failed\n   --> verification/../crates/astrid-capabilities/src/store/authority.rs:131:13\n"
        self.assertTrue(checks.error_in(output, checks.AUTHORITY))
        self.assertFalse(checks.error_in(output, checks.MODEL))

    def test_solver_limit_and_compiler_errors_do_not_reject_a_mutation(self) -> None:
        location = f"\n  --> {checks.AUTHORITY}:8:5\n"
        for diagnostic in (
            "error: function body check: resource limit (rlimit) exceeded",
            "error[E0308]: mismatched types",
            "error: cannot infer trigger",
        ):
            with self.subTest(diagnostic=diagnostic):
                self.assertFalse(checks.error_in(diagnostic + location, checks.AUTHORITY))
        self.assertTrue(checks.error_in("error: precondition not satisfied" + location, checks.AUTHORITY))

    def test_closure_postcondition_diagnostic_requires_the_expected_file(self) -> None:
        output = f"error: unable to prove post-condition of closure\n   --> {checks.MODEL}:728:17\n"
        self.assertTrue(checks.error_in(output, checks.MODEL))
        self.assertFalse(checks.error_in(output, checks.AUTHORITY))

    def test_loop_invariant_diagnostic_requires_the_expected_file(self) -> None:
        output = f"error: loop invariant not satisfied\n   --> {checks.MODEL}:353:25\n"
        self.assertTrue(checks.error_in(output, checks.MODEL))
        self.assertFalse(checks.error_in(output, checks.AUTHORITY))

    def test_invariant_close_and_dynamic_call_require_the_expected_file(self) -> None:
        for diagnostic in (
            "cannot show invariant holds at end of block",
            "Call to non-static function fails to satisfy `callee.requires(args)`",
        ):
            output = f"error: {diagnostic}\n   --> {checks.MODEL}:74:9\n"
            with self.subTest(diagnostic=diagnostic):
                self.assertTrue(checks.error_in(output, checks.MODEL))
                self.assertFalse(checks.error_in(output, checks.AUTHORITY))

    def test_same_basename_in_another_module_does_not_count(self) -> None:
        output = "error: assertion failed\n   --> another/module/authority.rs:131:13\n"
        self.assertFalse(checks.error_in(output, checks.AUTHORITY))

    def test_ignores_locations_that_are_not_errors(self) -> None:
        output = "\n".join(
            [
                "note: automatically chose triggers for this expression:",
                "   --> verification/hosted_authority_model.rs:449:5",
                "error: assertion failed",
                "   --> verification/../crates/astrid-capabilities/src/store/authority.rs:131:13",
            ]
        )
        self.assertFalse(checks.error_in(output, checks.MODEL))
        self.assertTrue(checks.error_in(output, checks.AUTHORITY))


class VerifierTimeout(unittest.TestCase):
    def test_timeout_kills_the_verifier_group_and_reaps_it(self) -> None:
        expired = subprocess.TimeoutExpired(["verus"], checks.VERIFIER_TIMEOUT_SECONDS)
        with patch.object(checks.subprocess, "Popen") as spawn, patch.object(checks.os, "killpg") as kill:
            process = spawn.return_value.__enter__.return_value
            process.pid = 1234
            process.communicate.side_effect = [expired, ("", "")]
            with self.assertRaises(subprocess.TimeoutExpired):
                checks.verify("verus", pathlib.Path("."))
            self.assertTrue(spawn.call_args.kwargs["start_new_session"])
            kill.assert_called_once_with(1234, checks.signal.SIGKILL)
            self.assertEqual(process.communicate.call_count, 2)

    def test_baseline_timeout_stops_the_shard(self) -> None:
        expired = subprocess.TimeoutExpired(["verus"], 600)
        with (
            patch.object(checks, "copy_inputs"),
            patch.object(checks, "verify", side_effect=expired),
            patch.object(checks, "check_defect") as run,
            patch("sys.argv", ["checks"]),
            patch("sys.stdout", new_callable=io.StringIO) as output,
        ):
            self.assertEqual(checks.main(), 1)
            run.assert_not_called()
            self.assertIn("unmodified sources: verifier timed out", output.getvalue())

    def test_mutation_timeout_names_the_case_and_stops_the_shard(self) -> None:
        relative = pathlib.Path("proof.rs")
        cases = [(name, relative, str.upper) for name in ("stalled case", "next case")]

        def copy_inputs(_source, destination):
            destination.mkdir(exist_ok=True)
            (destination / relative).write_text("source")

        expired = subprocess.TimeoutExpired(["verus"], 600)
        with (
            patch.object(checks, "defects", return_value=cases),
            patch.object(checks, "consumer_defects", return_value=[]),
            patch.object(checks, "copy_inputs", side_effect=copy_inputs),
            patch.object(checks, "verify", side_effect=[
                (0, "verification results:: 1 verified, 0 errors"), expired,
            ]) as verify,
            patch("sys.argv", ["checks"]),
            patch("sys.stdout", new_callable=io.StringIO) as output,
        ):
            self.assertEqual(checks.main(), 1)
            self.assertEqual(verify.call_count, 2)
            self.assertIn("stalled case: verifier timed out", output.getvalue())


class Defects(unittest.TestCase):
    def test_mutation_snapshot_contains_every_entry_module(self) -> None:
        def check_declarations(relative: pathlib.Path) -> None:
            selected_path = None
            for line in (copied / relative).read_text().splitlines():
                included = re.fullmatch(r'include!\("([^"]+)"\);', line)
                if included:
                    check_declarations(relative.parent / included.group(1))
                    continue
                path = re.fullmatch(r'#\[path = "([^"]+)"\]', line)
                if path:
                    selected_path = path.group(1)
                    continue
                module = re.fullmatch(r'(?:pub )?mod (\w+);', line)
                if module is None:
                    continue
                module_path = (relative.parent / (
                    selected_path if selected_path is not None else f"{module.group(1)}.rs"
                ))
                self.assertTrue((copied / module_path).is_file(), str(module_path))
                selected_path = None

        with tempfile.TemporaryDirectory(prefix="astrid-mutation-input-test-") as scratch:
            copied = pathlib.Path(scratch)
            checks.copy_inputs(checks.ROOT, copied)
            check_declarations(checks.ENTRY)

    def test_mutation_snapshot_contains_callback_projection_module(self) -> None:
        relative = pathlib.Path(
            "crates/astrid-kernel/src/storage_mount/lease_authority/callback/destination_copy.rs"
        )
        with tempfile.TemporaryDirectory(prefix="astrid-callback-input-test-") as scratch:
            copied = pathlib.Path(scratch)
            checks.copy_inputs(checks.ROOT, copied)
            self.assertEqual(
                (copied / relative).read_bytes(),
                (checks.ROOT / relative).read_bytes(),
            )

    def test_every_defect_applies_to_the_sources(self) -> None:
        for name, relative, defect, *_ in [*checks.defects(), *checks.consumer_defects()]:
            with self.subTest(defect=name):
                defect((checks.ROOT / relative).read_text())

    def test_durable_mount_recovery_registers_retained_wal_case(self) -> None:
        names = {case[0] for case in checks.defects()}
        self.assertIn(
            "retired WAL watermark read substitutes a constant for the retained KV value",
            names,
        )

    def test_hosted_matrix_covers_all_cases_within_budget(self) -> None:
        workflow = (checks.ROOT / ".github/workflows/proof-mutation-testing.yml").read_text()
        job = workflow.split("  defects:", 1)[1].split("    steps:", 1)[0]
        matrix = job.split("shard: [", 1)[1].split("]", 1)[0]
        shards = [int(value) for value in matrix.split(",") if value.strip()]
        self.assertEqual(shards, list(range(1, len(shards) + 1)))
        self.assertTrue(shards)
        names = [case[0] for case in [*checks.defects(), *checks.consumer_defects()]]
        self.assertEqual(len(set(names)), len(names))
        partitions = [names[i::len(shards)] for i in range(len(shards))]
        self.assertCountEqual([name for part in partitions for name in part], names)
        minutes = int(job.split("timeout-minutes:", 1)[1].split()[0])
        # Include the clean baseline and leave time for toolchain setup and copying.
        calls = 1 + max(map(len, partitions))
        self.assertLessEqual(calls * checks.VERIFIER_TIMEOUT_SECONDS, (minutes - 30) * 60)

    def test_baseline_only_verifies_the_complete_entry_once(self) -> None:
        with (
            patch("sys.argv", ["checks", "--baseline-only"]),
            patch.object(checks, "copy_inputs") as copy_inputs,
            patch.object(checks, "verify", return_value=(0, "verification results:: 1 verified, 0 errors")) as verify,
            patch.object(checks, "defects") as defects,
            patch.object(checks, "consumer_defects") as consumer_defects,
        ):
            self.assertEqual(checks.main(), 0)
        copy_inputs.assert_called_once()
        verify.assert_called_once()
        defects.assert_not_called()
        consumer_defects.assert_not_called()

    def test_shards_execute_every_registered_case_once(self) -> None:
        names = [case[0] for case in [*checks.defects(), *checks.consumer_defects()]]
        with (
            patch.object(checks, "copy_inputs"),
            patch.object(checks, "verify", return_value=(0, "verification results:: 1 verified, 0 errors")),
            patch.object(checks, "check_defect", return_value=True) as run,
            patch("sys.stdout", new_callable=io.StringIO),
        ):
            for index in range(8):
                with patch("sys.argv", ["checks", "--shard-index", str(index), "--shard-count", "8"]):
                    self.assertEqual(checks.main(), 0)
            self.assertCountEqual([call.args[2] for call in run.call_args_list], names)

    def test_each_defect_uses_the_verified_baseline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            relative = pathlib.Path("proof.rs")
            working, baseline = root / "working", root / "baseline"
            working.mkdir()
            (working / relative).write_text("original")
            with patch.object(checks, "INPUTS", [relative]), patch.object(checks, "ROOT", working):
                checks.copy_inputs(working, baseline)
                (working / relative).write_text("later edit")
                def inspect(_verus, tree):
                    self.assertEqual((tree / relative).read_text(), "modified original")
                    return 1, "error: assertion failed\n --> proof.rs:1:1\nverification results:: 0 verified, 1 errors"
                with patch.object(checks, "verify", inspect):
                    self.assertTrue(checks.check_defect("verus", baseline, "snapshot", relative, lambda text: "modified " + text))

    def test_names_are_unique(self) -> None:
        names = [case[0] for case in [*checks.defects(), *checks.consumer_defects()]]
        self.assertEqual(len(names), len(set(names)))

    def test_every_bridge_has_a_defect(self) -> None:
        source = (checks.ROOT / checks.MODEL).read_text()
        bridges = re.findall(r"^fn (\w+)\(", source, re.MULTILINE)
        self.assertTrue(bridges)
        changed = set()
        for _, relative, defect, *_ in checks.defects():
            if relative != checks.MODEL:
                continue
            edited = defect(source)
            for name in bridges:
                start, closing = checks.item(source, name)
                if source[start:closing] != edited[start:closing]:
                    changed.add(name)
        self.assertEqual(set(bridges), changed)


if __name__ == "__main__":
    unittest.main()
