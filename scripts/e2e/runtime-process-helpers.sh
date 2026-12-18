#!/usr/bin/env bash

# A daemon that finalizes on exit takes its runtime log with it, so failure
# evidence has to be copied before the first signal reaches it. Copy what is on
# disk and any log the process still holds open, including an unlinked one.
snapshot_daemon_logs() {
  local pid=$1
  local home=$2
  local label=$3
  local fd
  local target
  # Nothing to capture into, or no home yet (the secondary daemon before it
  # is started).
  [[ -n "${ARTIFACTS:-}" && -n "$home" ]] || return 0
  local dest="$ARTIFACTS/daemon-failure/$label"
  mkdir -p "$dest" 2>/dev/null || return 0
  date -u '+%Y-%m-%dT%H:%M:%SZ' > "$dest/captured-at.txt" 2>/dev/null || true
  if [[ -d "$home/log" ]]; then
    mkdir -p "$dest/home-log"
    cp -a "$home/log/." "$dest/home-log/" 2>/dev/null || true
  fi
  [[ -n "$pid" ]] || return 0
  kill -0 "$pid" 2>/dev/null || return 0
  [[ -d "/proc/$pid/fd" ]] || return 0
  cp "/proc/$pid/status" "$dest/process-status.txt" 2>/dev/null || true
  ls -l "/proc/$pid/fd" > "$dest/open-fd.txt" 2>/dev/null || true
  mkdir -p "$dest/open-fd"
  for fd in "/proc/$pid/fd"/*; do
    target="$(readlink "$fd" 2>/dev/null)" || continue
    target="${target% (deleted)}"
    [[ "$target" == *.log || "$target" == */log/* ]] || continue
    # A FIFO or device with a log-like name would block the copy.
    [[ -f "$fd" ]] || continue
    cat "$fd" > "$dest/open-fd/${fd##*/}-${target##*/}" 2>/dev/null || true
  done
}

# Whether a failed mutating request took effect is answered by the roster and
# the profile directory, not by the request's own error. The forced staging
# regression runs before any daemon exists, so it withholds the roster request
# and keeps the listing, which needs no daemon.
snapshot_daemon_roster() {
  local label=$1
  [[ -n "${ARTIFACTS:-}" && -n "${ASTRID_HOME:-}" ]] || return 0
  local dest="$ARTIFACTS/daemon-failure/$label"
  mkdir -p "$dest" 2>/dev/null || return 0
  ls -la "$ASTRID_HOME/etc/profiles" > "$dest/profiles-listing.txt" 2>&1 || true
  [[ -z "${ASTRID_E2E_CLEANUP_STATUS:-}" ]] || return 0
  if declare -F bounded_principal_cli >/dev/null; then
    bounded_principal_cli default 10 "$dest/agent-roster.json" \
      agent list --format json || true
  fi
}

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
      snapshot_daemon_logs "$pid" "${ASTRID_HOME:-}" primary
      snapshot_daemon_roster primary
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
