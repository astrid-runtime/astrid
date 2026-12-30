# RC2 packaged Linux qualification

`RC2 packaged Linux qualification` exercises the GNU and musl x86_64 and aarch64 archives
from official release run `52771132070` on native hosted Ubuntu 24.04 runners.
It has no dispatch inputs and cannot publish, replace a tag, or select arbitrary
code. Dispatch it on main after review, or inspect its branch-push qualification
run while reviewing this harness.

The harness pins source `b08d1a55f66b585133d6b59781855add75933429`, signed annotated
tag object `473d4f27ecb7690e061b5ffae3c587f349b141af`, and `v2027.1.0-rc.2`.
Before executing any candidate code, it requires the expected repository,
release workflow, tag push, source, valid tag signature, successful native build
job, unexpired artifact from that source/run, and the downloaded artifact ZIP's
GitHub SHA256. Each artifact must contain precisely the expected archive; the
existing release archive validator rejects redirected, special, duplicate,
escaping, oversized, or incomplete archive members before extraction.
A failed Apple build does not invalidate a successful Linux build. A missing
Linux build or artifact fails this check; rerun after it is available.

The baseline is the byte-exact published 2026.10.1 archive for each target,
with its release asset SHA256 pinned in the harness. For musl targets, the
existing `certify_musl_release_archive.sh` runs first against that authenticated
candidate archive, using the existing pinned b3sum 1.8.5 setup and a short `/tmp`
base. It checks staged byte hashes, static ELF architecture, packaged version,
provider stdio, FUSE write/dirty/sync/unmount behavior, and authoritative stop.
The certificate log is uploaded, and the evidence marks certification passed
only after that script succeeds. No runtime product is rebuilt.

All four targets then run the same upgrade probe:

1. Starts the packaged RC in a new isolated home, requires JSON running status
   with the RC version and a live-form PID, then stops it.
2. Starts the published baseline in a separate isolated home, creates a principal,
   mounts that principal's own view (`--as rc-existing-principal`) through default
   management authority, writes its file, syncs, unmounts, and stops. All later
   data checks reopen that same principal view.
3. Starts the RC against that existing home, checks the principal and file,
   writes and syncs another file, and verifies both after a graceful restart.
   Running JSON status is required before and after restart, with a changed PID.
   This fixed candidate has no JSON restart disposition: its exact source-defined
   graceful-stop/start transcript is required, rejecting forced, already-stopped,
   recovery-warning, or otherwise unrecognised output.
4. Unmounts, checks the daemon PID's UID and executable, kills that daemon with
   SIGKILL, restarts it, records the running RC version/PID, and checks the
   previously synced files and principal.
5. While stopped, removes the RC daemon companion, requires startup to fail
   without a PATH fallback, rehashes the archive against its recorded digest,
   validates it again, reinstalls it, records the running RC version/PID, and
   verifies the existing data again.

The short `$RUNNER_TEMP/rc2` output root leaves room for the released provider's
Unix socket path. A preflight checks the 108-byte Linux `sun_path` bound, and
the explicit owned `ASTRID_HOME` is created mode 0700 before startup.

Each runtime command has a deadline, with partial output retained on timeout. `findmnt` must identify `fuse.astrid` before
fixture writes. Runtime child processes receive only ordinary host context from an environment
safelist; CI credentials are excluded.
Structured lifecycle observations are retained in the evidence.
The job preserves producer identity and archive hashes in `evidence.json`, completed
phases in `phases.json`, command output, and available daemon logs as a job artifact.
`result: passed` is written only after all phases and cleanup complete;
cleanup timeout or execution failure records a failed result. Logs and homes are
synthetic and dedicated to this check.

RC1 itself stays immutable: tag `v2027.1.0-rc.1`, tag object
`cc5cf3349d390a03eba18295f5554ad7e8450c51`, source
`c6f8189fd8a95b3f8f8095dc51fc74e904bd6fa8`, producer run `52714427471`.
Hosted run `52736116085` is that earlier qualification on both GNU architectures.
This harness does not retarget RC1 or rewrite that result.

This is an archive install/repair probe, not a signed-manifest updater test or
power-loss simulation. It checks already-synced data after daemon SIGKILL;
it does not claim interrupted-write atomicity, complete runtime proof, macOS
notarization, Codewall or Oracles enrollment/installed-hook
compatibility, or a public stable release. Those remain separate release gates.
