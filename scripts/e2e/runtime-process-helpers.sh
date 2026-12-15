#!/usr/bin/env bash

_terminate_and_wait() {
  local pid=$1 status=0
  [[ -n "$pid" ]] || return 0

  kill "$pid" 2>/dev/null || true
  for _ in {1..50}; do
    if ! kill -0 "$pid" 2>/dev/null; then
      wait "$pid" 2>/dev/null || status=$?
      return "$status"
    fi
    sleep 0.1
  done
  kill -KILL "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || status=$?
  return "$status"
}

terminate_pid() {
  _terminate_and_wait "$1" || true
}

wait_for_http() {
  local url=$1
  local timeout_secs=${2:-${ASTRID_E2E_HTTP_WAIT_SECS:-90}}
  local deadline=$((SECONDS + timeout_secs))
  until curl --connect-timeout 2 --max-time 5 -fsS "$url" >/dev/null 2>&1; do
    if (( SECONDS >= deadline )); then
      return 1
    fi
    sleep 1
  done
}

tail_daemon_diagnostics() {
  local log_file
  printf '\nrecent daemon stdout/stderr:\n' >&2
  tail -n 200 "$ARTIFACTS/daemon.log" >&2 || true
  for log_file in "$ASTRID_HOME"/log/* "$ASTRID_HOME"/home/*/.local/log/*; do
    [[ -f "$log_file" ]] || continue
    printf '\nrecent runtime log (%s):\n' "$log_file" >&2
    tail -n 120 "$log_file" >&2 || true
  done
}

start_daemon() {
  local label=$1
  note "$label"
  printf '\n==> %s\n' "$label" >> "$ARTIFACTS/daemon.log"
  "$CORE_DIR/target/debug/astrid-daemon" >> "$ARTIFACTS/daemon.log" 2>&1 &
  DAEMON_PID=$!
  wait_for_http "$GATEWAY/healthz" || {
    if ! kill -0 "$DAEMON_PID" 2>/dev/null; then
      wait "$DAEMON_PID" 2>/dev/null || true
      DAEMON_PID=""
    fi
    tail_daemon_diagnostics
    fail "daemon did not become healthy"
  }
  if ! kill -0 "$DAEMON_PID" 2>/dev/null; then
    wait "$DAEMON_PID" 2>/dev/null || true
    DAEMON_PID=""
    tail_daemon_diagnostics
    fail "launched daemon exited while another process answered health checks"
  fi
}

stop_daemon() {
  local pid=$DAEMON_PID
  [[ -n "$pid" ]] || return 0
  local started=$SECONDS

  # This process was launched directly by the harness, so exercise its native
  # signal-to-finalization path and wait beyond the daemon's eight-second hard
  # deadline. The generic process reaper waits only five seconds and can kill
  # the daemon while it is still packing the projection into astrid.volume.
  kill "$pid" 2>/dev/null || true
  for _ in {1..100}; do
    if ! kill -0 "$pid" 2>/dev/null; then
      local exit_status=0
      wait "$pid" 2>/dev/null || exit_status=$?
      DAEMON_PID=""
      if [[ "$exit_status" -ne 0 ]]; then
        printf 'daemon shutdown failed: pid=%s elapsed_seconds=%s exit_status=%s forced_kill=false\n' \
          "$pid" "$((SECONDS - started))" "$exit_status" >&2
        return 1
      fi
      return 0
    fi
    sleep 0.1
  done

  kill -KILL "$pid" 2>/dev/null || true
  local exit_status=0
  wait "$pid" 2>/dev/null || exit_status=$?
  DAEMON_PID=""
  printf 'daemon shutdown exceeded harness deadline: pid=%s elapsed_seconds=%s exit_status=%s forced_kill=true\n' \
    "$pid" "$((SECONDS - started))" "$exit_status" >&2
  return 1
}

cleanup_daemon_for_status() {
  local status=$1 pid=$DAEMON_PID
  [[ -n "$pid" ]] || return 0

  if [[ "$status" -eq 0 ]]; then
    stop_daemon
  else
    local exit_status=0 pid_present=false
    if kill -0 "$pid" 2>/dev/null; then
      pid_present=true
      _terminate_and_wait "$pid" || exit_status=$?
    else
      wait "$pid" 2>/dev/null || exit_status=$?
    fi
    printf '\ndaemon failure cleanup: pid=%s pid_present=%s exit_status=%s harness_status=%s\n' "$pid" "$pid_present" "$exit_status" "$status" >> "$ARTIFACTS/daemon.log" || true
    DAEMON_PID=""
  fi
}

wait_for_fake_port() {
  local file=$1
  local deadline=$((SECONDS + 10))
  until grep -q '^PORT=' "$file" 2>/dev/null; do
    if (( SECONDS >= deadline )); then
      return 1
    fi
    sleep 0.2
  done
}
