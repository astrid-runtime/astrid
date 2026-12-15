"""Check shutdown failure reporting without launching or killing a real daemon."""

from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest


class ShutdownDiagnosticsTests(unittest.TestCase):
    def run_stop(self, scenario):
        helper = Path(__file__).parent / "e2e/runtime-process-helpers.sh"
        return subprocess.run(
            ["bash", "-c", r'''
set -euo pipefail
source "$1"
scenario=$2
DAEMON_PID=12345
killed=false
kill() {
  if [[ $1 == -KILL ]]; then killed=true; return 0; fi
  if [[ $1 == -0 ]]; then [[ $scenario == timeout ]]; return; fi
  return 0
}
sleep() { :; }
wait() {
  case $scenario in clean) return 0;; nonzero) return 7;; timeout) return 137;; esac
}
status=0
stop_daemon || status=$?
printf 'status=%s pid=%s killed=%s\n' "$status" "$DAEMON_PID" "$killed"
exit "$status"
''', "shutdown-test", str(helper), scenario],
            capture_output=True, text=True, check=False, timeout=5,
        )

    def test_clean_exit_stays_successful(self):
        result = self.run_stop("clean")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("pid= killed=false", result.stdout)
        self.assertEqual(result.stderr, "")

    def test_nonzero_exit_is_reported_and_remains_failure(self):
        result = self.run_stop("nonzero")
        self.assertEqual(result.returncode, 1)
        self.assertRegex(
            result.stderr,
            r"pid=12345 elapsed_seconds=\d+ exit_status=7 forced_kill=false",
        )
        self.assertIn("pid= killed=false", result.stdout)

    def test_timeout_is_reported_and_remains_failure(self):
        result = self.run_stop("timeout")
        self.assertEqual(result.returncode, 1)
        self.assertRegex(
            result.stderr,
            r"pid=12345 elapsed_seconds=\d+ exit_status=137 forced_kill=true",
        )
        self.assertIn("pid= killed=true", result.stdout)


    def test_terminate_and_wait_preserves_signal_and_natural_exit_status(self):
        helper = Path(__file__).parent / "e2e/runtime-process-helpers.sh"
        for scenario, expected in [("natural", 42), ("forced", 137)]:
            with self.subTest(scenario=scenario):
                result = subprocess.run(
                    ["bash", "-c", """
set -euo pipefail
source "$1"
scenario=$2
killed=false
kill() {
  if [[ $1 == -KILL ]]; then killed=true; return 0; fi
  if [[ $1 == -0 ]]; then [[ $scenario == forced ]]; return; fi
  return 0
}
sleep() { :; }
wait() { if [[ $killed == true ]]; then return 137; else return 42; fi; }
code=0
_terminate_and_wait 12345 || code=$?
printf 'status=%s killed=%s\n' "$code" "$killed"
""", "reaper-test", str(helper), scenario],
                    capture_output=True, text=True, check=False, timeout=5,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, f"status={expected} killed={str(scenario == 'forced').lower()}\n")

    def test_failure_cleanup_records_daemon_exit_status(self):
        helper = Path(__file__).parent / "e2e/runtime-process-helpers.sh"
        with TemporaryDirectory() as artifacts:
            for scenario, expected in [
                ("exited", "daemon failure cleanup: pid=12345 pid_present=false exit_status=7 harness_status=28"),
                ("running", "daemon failure cleanup: pid=12345 pid_present=true exit_status=7 harness_status=28"),
            ]:
                with self.subTest(scenario=scenario):
                    log = Path(artifacts) / "daemon.log"
                    log.write_text("")
                    result = subprocess.run(
                        ["bash", "-c", """
set -euo pipefail
source "$1"
ARTIFACTS=$2
scenario=$3
DAEMON_PID=12345
kill() { [[ $1 == -0 && $scenario == running ]]; }
wait() { return 7; }
_terminate_and_wait() { printf 'terminated %s\n' "$1"; return 7; }
cleanup_daemon_for_status 28
[[ -z "$DAEMON_PID" ]]
""", "cleanup-test", str(helper), artifacts, scenario],
                        capture_output=True, text=True, check=False, timeout=5,
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn(expected, log.read_text())
                    self.assertEqual(result.stdout, "terminated 12345\n" if scenario == "running" else "")


    def test_unwritable_diagnostic_does_not_interrupt_cleanup(self):
        helper = Path(__file__).parent / "e2e/runtime-process-helpers.sh"
        with TemporaryDirectory() as scratch:
            result = subprocess.run(
                ["bash", "-c", """
set -euo pipefail
source "$1"
ARTIFACTS=$2/missing
DAEMON_PID=12345
kill() { [[ $1 == -0 ]]; }
_terminate_and_wait() { printf 'terminated %s\n' "$1"; return 7; }
cleanup_daemon_for_status 28
[[ -z "$DAEMON_PID" ]]
""", "cleanup-test", str(helper), scratch],
                capture_output=True, text=True, check=False, timeout=5,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, "terminated 12345\n")


if __name__ == "__main__":
    unittest.main()
