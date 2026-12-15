#!/usr/bin/env bash

# Forced-failure staging regression. Runs once at harness start, before any real
# daemon exists, to prove that a failure stages redacted artifacts and captures
# daemon evidence before the daemon is terminated. The daemon-failure
# directory, the planted log and the held log are removed afterwards so forced
# evidence never reaches a later real failure upload. The transcript line below
# stays in cli-transcript.log for the rest of the run and is copied into every
# later staging, as on main.
#
# Every failure prints its reason: the harness runs this under `set -e`, so a
# bare `return 1` would only stop the job.
forced_regression_fail() {
  printf 'forced failure regression: %s\n' "$1" >&2
  return 1
}

run_forced_failure_staging_regression() {
  printf 'forced staging regression\n' > "$ARTIFACTS/cli-transcript.log"
  local planted_log="$ASTRID_HOME/log/forced-log-regression.log"
  local held_log="$ARTIFACTS/forced-open-fd.log"
  local staged="$REDACTED_UPLOAD/artifacts/daemon-failure/primary"
  mkdir -p "$ASTRID_HOME/log"
  printf 'forced log regression\n' > "$planted_log"
  printf 'forced open-fd regression\n' > "$held_log"
  # Stand in for a live daemon: a process that keeps an unlinked log open
  # for append, the mode the daemon's tracing log is written in.
  bash -c 'exec 9>>"$1" && rm -f "$1" && exec sleep 60' _ "$held_log" &
  DAEMON_PID=$!
  # Its exit status is not evidence; only the capture order is under test.
  disown "$DAEMON_PID" 2>/dev/null || true
  # The stand-in unlinks the log only after opening it, so its absence proves
  # the descriptor exists. Without this wait a slow runner could run cleanup
  # before the stand-in has opened anything.
  local waited=0
  while [[ -e "$held_log" ]]; do
    if (( waited >= 100 )); then
      terminate_pid "$DAEMON_PID"
      DAEMON_PID=""
      forced_regression_fail "stand-in did not open and unlink its log within 10 seconds"
    fi
    sleep 0.1
    waited=$((waited + 1))
  done
  if ASTRID_E2E_CLEANUP_STATUS=1 cleanup; then
    terminate_pid "$DAEMON_PID"
    forced_regression_fail "cleanup succeeded under a forced failure status"
  fi
  DAEMON_PID=""
  rm -f "$planted_log"
  rmdir "$ASTRID_HOME/log" 2>/dev/null || true
  # Nothing genuine has written these yet.
  rm -rf "$ARTIFACTS/daemon-failure" "$ARTIFACTS/astrid-log" "$ARTIFACTS/daemon.log"
  [[ -f "$REDACTED_UPLOAD/artifacts/cli-transcript.log" ]] \
    || forced_regression_fail "cli transcript was not staged"
  grep -q 'forced staging regression' \
    "$REDACTED_UPLOAD/artifacts/cli-transcript.log" \
    || forced_regression_fail "staged cli transcript lost its content"
  grep -q 'forced log regression' "$staged/home-log/forced-log-regression.log" \
    || forced_regression_fail "on-disk log was not staged"
  [[ -f "$staged/profiles-listing.txt" ]] \
    || forced_regression_fail "profile listing was not staged"
  if [[ -d /proc/self/fd ]]; then
    grep -q 'forced open-fd regression' "$staged/open-fd/9-forced-open-fd.log" \
      || forced_regression_fail "unlinked log was not recovered from the open descriptor"
  fi
  printf '==> forced failure staged redacted artifacts successfully\n'
}
