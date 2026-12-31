#!/usr/bin/env python3
"""Qualify fixed RC2 packaged Linux bytes; never accepts a source/run override."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
from pathlib import Path
import signal
import shutil
import subprocess
import tarfile
import time
import zipfile

from validate_release_archive import validate

REPO = "astrid-runtime/astrid"
SOURCE = "b08d1a55f66b585133d6b59781855add75933429"
TAG = "v2027.1.0-rc.2"
TAG_OBJECT = "473d4f27ecb7690e061b5ffae3c587f349b141af"
RUN = 52771132070
VERSION = "2027.1.0-rc.2"
BASELINE = "2026.10.1"
PRINCIPAL = "rc-existing-principal"
BASELINE_DIGESTS = {
    "x86_64-unknown-linux-gnu": "8e2f9ce7d30b2719c03b4f6aef455c13405514403c82b97aa1823f4aa1de0fcc",
    "aarch64-unknown-linux-gnu": "1f212db00e760aefd4a72d7897bc0b282d0272e976c9f6ed5223c9031bceafe0",
    "x86_64-unknown-linux-musl": "26760ac847e466349f06e5b16fe3ce834d4430749b3736c6d13904708601ea69",
    "aarch64-unknown-linux-musl": "f521b1758f16d120bcd0a9f5f1db43d276a6609355e3e8f6c6cd85be461d9575",
}


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def api(endpoint: str):
    return json.loads(subprocess.check_output(
        ["gh", "api", f"repos/{REPO}/{endpoint}"], timeout=120))


def bind_source(run: dict, ref: dict, tag: dict) -> None:
    require(run["id"] == RUN and run["head_sha"] == SOURCE, "release run source changed")
    require(run["repository"]["full_name"] == REPO, "wrong release repository")
    require(run["event"] == "push" and run["head_branch"] == TAG, "not the RC tag push")
    require(run["path"] == ".github/workflows/release.yml", "wrong producer workflow")
    require(ref["object"] == {"sha": TAG_OBJECT, "type": "tag", "url":
            f"https://api.github.com/repos/{REPO}/git/tags/{TAG_OBJECT}"}, "RC tag changed")
    require(tag["sha"] == TAG_OBJECT and tag["tag"] == TAG, "wrong annotated tag")
    require(tag["object"]["type"] == "commit" and tag["object"]["sha"] == SOURCE,
            "tag does not bind the candidate source")
    require(tag["verification"]["verified"] is True and
            tag["verification"]["reason"] == "valid", "RC tag signature is not valid")


def select_artifact(jobs: list[dict], artifacts: list[dict], target: str) -> dict:
    matching = [job for job in jobs if job["name"] == f"Build ({target})"]
    require(len(matching) == 1 and matching[0]["conclusion"] == "success" and
            matching[0]["head_sha"] == SOURCE, "target build is not successful on RC source")
    matching = [a for a in artifacts if a["name"] == f"binary-{target}"]
    require(len(matching) == 1 and not matching[0]["expired"], "artifact missing or expired")
    artifact = matching[0]
    require(artifact["workflow_run"]["id"] == RUN and
            artifact["workflow_run"]["head_sha"] == SOURCE, "artifact producer differs")
    digest = artifact.get("digest", "")
    require(isinstance(digest, str) and digest.startswith("sha256:") and len(digest) == 71 and
            all(c in "0123456789abcdef" for c in digest[7:]), "artifact has no SHA256")
    return artifact


def sha256(path: Path) -> str:
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def download_artifact(artifact: dict, root: Path, target: str) -> Path:
    archive_zip = root / "producer.zip"
    with archive_zip.open("xb") as output:
        subprocess.run(["gh", "api", f"repos/{REPO}/actions/artifacts/{artifact['id']}/zip"],
                       stdout=output, check=True, timeout=300)
    require("sha256:" + sha256(archive_zip)
            == artifact["digest"], "download differs from GitHub artifact digest")
    expected = f"astrid-{VERSION}-{target}.tar.gz"
    with zipfile.ZipFile(archive_zip) as bundle:
        entries = bundle.infolist()
        require(len(entries) == 1 and entries[0].filename == expected,
                "producer artifact must contain exactly the expected archive")
        require(entries[0].file_size <= 2 * 1024**3, "artifact exceeds size bound")
        output = root / expected
        with output.open("xb") as destination, bundle.open(entries[0]) as source:
            shutil.copyfileobj(source, destination)
    return output


def unpack(archive: Path, target: str, destination: Path) -> Path:
    validate(archive, target)
    destination.mkdir(mode=0o700)
    with tarfile.open(archive, "r:gz") as contents:
        contents.extractall(destination, filter="data")
    return destination / archive.name.removesuffix(".tar.gz")


def check_socket_path(root: Path) -> None:
    # Linux sun_path is 108 bytes including the terminating NUL. The released
    # provider uses this longest UUID control path, so reject unsuitable homes
    # before downloading or executing anything.
    socket = root / "home/.astrid/run/providers/fuse/00000000-0000-0000-0000-000000000000.sock"
    require(len(os.fsencode(socket)) < 108, "qualification root exceeds Linux provider SUN_LEN")


def reinstall(candidate: Path, target: str, digest: str, current: Path) -> None:
    require(sha256(candidate) == digest, "repair archive changed since authentication")
    validate(candidate, target)
    with tarfile.open(candidate, "r:gz") as archive:
        archive.extractall(current.parent, filter="data")


def unique_json_fields(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f"duplicate status field: {key}")
        result[key] = value
    return result


def require_graceful_transcript(output: str) -> None:
    # This fixed RC's restart.rs::run has no JSON disposition. These exact
    # Theme messages come from daemon.rs::print_stop_disposition (Graceful)
    # and spawn_persistent_daemon_inner. Forced/already-stopped recovery and
    # any unrecognised transcript must not certify a graceful shutdown.
    plain = re.sub(r"\x1b\[[0-9;]*m", "", output)
    require(plain.rstrip("\n").splitlines() == [
        "✓ Astrid runtime stopped.",
        "i Starting Astrid daemon (persistent mode)...",
        "✓ Astrid daemon started (persistent mode).",
    ], "restart did not report the fixed RC's exact graceful-stop disposition")


def finish_evidence(root: Path, evidence: dict, completed: bool, cleanup_errors: list[str]) -> None:
    evidence["cleanup_errors"] = cleanup_errors
    evidence["result"] = "passed" if completed and not cleanup_errors else "failed"
    (root / "evidence.json").write_text(json.dumps(evidence, indent=2) + "\n")
    require(not cleanup_errors, "runtime cleanup did not complete; see evidence.json")


def runtime_environment() -> dict[str, str]:
    return {key: value for key, value in os.environ.items() if key in (
        "PATH", "LANG", "LC_ALL", "TMPDIR", "XDG_RUNTIME_DIR", "USER", "LOGNAME", "TERM")}


def certify_musl(candidate: Path, target: str, root: Path) -> None:
    require(target in BASELINE_DIGESTS and target.endswith("-unknown-linux-musl"),
            "not a supported musl target")
    repo = Path(__file__).resolve().parent.parent
    env = runtime_environment()
    # The existing certificate chooses its own private runtime root. Keep its
    # supported temp base short enough for the released provider's Unix socket.
    env["RUNNER_TEMP"] = "/tmp"
    with (root / "musl-certification.log").open("x") as output:
        subprocess.run([
            "bash", str(repo / "scripts/certify_musl_release_archive.sh"),
            "--architecture", target.split("-", 1)[0], "--target", target,
            "--artifact-dir", str(candidate.parent), "--expected-version", VERSION,
        ], cwd=repo, env=env, stdout=output, stderr=subprocess.STDOUT, check=True, timeout=900)


class Probe:
    def __init__(self, root: Path, old: Path, current: Path):
        self.root, self.old, self.current = root, old, current
        self.home = root / "home"
        self.mount = root / "mount"
        self.workspace = root / "workspace"
        for path in (self.home, self.mount, self.workspace):
            path.mkdir(mode=0o700)
        (self.home / ".astrid").mkdir(mode=0o700)
        # Only the CLI download phase needs CI credentials. Runtime children
        # receive ordinary host context rather than inheriting the CI environment.
        self.env = runtime_environment()
        self.env.update(ASTRID_HOME=str(self.home / ".astrid"), HOME=str(self.home))
        self.phases: list[str] = []
        self.lifecycle: dict = {}

    def command(self, binary: Path, *args: str, timeout: int = 180) -> subprocess.CompletedProcess:
        command = [str(binary / "astrid"), "--principal", "default", *args]
        try:
            result = subprocess.run(command, env=self.env, cwd=self.workspace, text=True,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
        except subprocess.TimeoutExpired as error:
            output = error.stdout or ""
            if isinstance(output, bytes):
                output = output.decode(errors="replace")
            with (self.root / "commands.log").open("a") as log:
                log.write(f"{binary.name}: {args!r} -> timeout\n{output}\n")
            raise ValueError(f"command timed out: {args!r}; see commands.log") from error
        with (self.root / "commands.log").open("a") as log:
            log.write(f"{binary.name}: {args!r} -> {result.returncode}\n{result.stdout}\n")
        return result

    def run(self, binary: Path, *args: str, timeout: int = 180) -> str:
        result = self.command(binary, *args, timeout=timeout)
        require(result.returncode == 0, f"command failed: {args!r}; see commands.log")
        return result.stdout

    def running_status(self) -> dict:
        status = json.loads(self.run(self.current, "--format", "json", "status"),
                            object_pairs_hook=unique_json_fields)
        require(isinstance(status, dict) and status.get("state") == "running",
                "status did not confirm a running RC daemon")
        daemon = status.get("daemon")
        require(isinstance(daemon, dict) and daemon.get("version") == VERSION and
                type(daemon.get("pid")) is int and daemon["pid"] > 1,
                "running status does not identify the packaged RC daemon")
        return status

    def start_and_record_status(self, phase: str) -> None:
        self.run(self.current, "start")
        self.lifecycle[phase] = self.running_status()

    def graceful_restart(self) -> None:
        before = self.running_status()
        self.lifecycle["before_restart"] = before
        output = self.run(self.current, "restart")
        require_graceful_transcript(output)
        after = self.running_status()
        require(after["daemon"]["pid"] != before["daemon"]["pid"],
                "restart did not replace the previous daemon process")
        self.lifecycle["restart"] = {"disposition": "graceful", "status": after}

    def phase(self, name: str) -> None:
        self.phases.append(name)
        print(name, flush=True)
        (self.root / "phases.json").write_text(json.dumps(self.phases, indent=2) + "\n")

    def mounted(self, binary: Path) -> None:
        self.run(binary, "storage", "mount", "--as", PRINCIPAL, "--read-write", str(self.mount))
        filesystem = subprocess.check_output(
            ["findmnt", "-nro", "FSTYPE", "--target", str(self.mount)], text=True).strip()
        require(filesystem == "fuse.astrid", "write fixture is not on Astrid FUSE")

    def unmount(self, binary: Path) -> None:
        self.run(binary, "storage", "sync", str(self.mount))
        self.run(binary, "storage", "unmount", str(self.mount))

    def verify_data(self) -> None:
        require((self.mount / "baseline.txt").read_bytes() == b"published-2026.10.1-data\n",
                "published baseline file changed")
        agents = json.loads(self.run(self.current, "agent", "list", "--format", "json"),
                            object_pairs_hook=unique_json_fields)
        require(isinstance(agents, list) and any(
            isinstance(record, dict) and record.get("principal") == PRINCIPAL
            for record in agents), "baseline principal missing")

    def exercise(self) -> None:
        require(self.run(self.old, "--version").strip() == f"astrid {BASELINE}", "baseline version")
        require(self.run(self.current, "--version").strip() == f"astrid {VERSION}", "RC version")
        self.start_and_record_status("fresh_status")
        self.run(self.current, "stop")
        self.phase("fresh packaged RC start/status/stop passed")
        # Keep fresh-install evidence separate from the released-data upgrade home.
        (self.home / ".astrid").rename(self.home / "fresh-rc-home")
        (self.home / ".astrid").mkdir(mode=0o700)
        self.run(self.old, "start")
        self.run(self.old, "agent", "create", PRINCIPAL, "--yes")
        self.mounted(self.old)
        (self.mount / "baseline.txt").write_bytes(b"published-2026.10.1-data\n")
        self.unmount(self.old)
        self.run(self.old, "stop")
        self.phase("published 2026.10.1 principal and synced FUSE data created")
        self.run(self.current, "start")
        self.mounted(self.current)
        self.verify_data()
        (self.mount / "rc.txt").write_bytes(b"rc-synced-write\n")
        self.unmount(self.current)
        self.graceful_restart()
        self.mounted(self.current)
        self.verify_data()
        require((self.mount / "rc.txt").read_bytes() == b"rc-synced-write\n", "RC write lost")
        self.unmount(self.current)
        self.phase("released-data upgrade and graceful restart passed")
        pid_path = Path(self.env["ASTRID_HOME"]) / "run/system.pid"
        pid = int(pid_path.read_text().splitlines()[0])
        require(pid > 1 and Path(f"/proc/{pid}").stat().st_uid == os.getuid(), "unsafe PID")
        require(Path(f"/proc/{pid}/exe").resolve() == (self.current / "astrid-daemon").resolve(),
                "PID no longer identifies this packaged daemon")
        os.kill(pid, signal.SIGKILL)
        for _ in range(100):
            proc_stat = Path(f"/proc/{pid}/stat")
            if not proc_stat.exists() or proc_stat.read_text().rsplit(") ", 1)[1].startswith("Z"):
                break
            time.sleep(0.1)
        else:
            raise ValueError("killed daemon did not exit")
        self.start_and_record_status("after_sigkill")
        self.mounted(self.current)
        self.verify_data()
        require((self.mount / "rc.txt").read_bytes() == b"rc-synced-write\n", "crash lost synced data")
        self.unmount(self.current)
        self.run(self.current, "stop")
        self.phase("SIGKILL recovery retained previously synced data")

    def cleanup(self) -> list[str]:
        errors = []
        for binary in (self.current, self.old):
            try:
                # A stopped runtime can return nonzero. Deadline/exec failure
                # is different: cleanup is incomplete and cannot publish PASS.
                self.command(binary, "stop", timeout=30)
            except (ValueError, OSError) as error:
                errors.append(f"{binary.name}: {error}")
        return errors


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=BASELINE_DIGESTS, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    root = args.output.resolve()
    check_socket_path(root)
    root.mkdir(mode=0o700, parents=True, exist_ok=False)
    run = api(f"actions/runs/{RUN}")
    bind_source(run, api(f"git/ref/tags/{TAG}"), api(f"git/tags/{TAG_OBJECT}"))
    jobs_page = api(f"actions/runs/{RUN}/jobs?per_page=100")
    artifacts_page = api(f"actions/runs/{RUN}/artifacts?per_page=100")
    jobs, artifacts = jobs_page["jobs"], artifacts_page["artifacts"]
    require(jobs_page["total_count"] == len(jobs) and
            artifacts_page["total_count"] == len(artifacts), "producer census is incomplete")
    artifact = select_artifact(jobs, artifacts, args.target)
    archive_root = root / "archive"
    archive_root.mkdir(mode=0o700)
    candidate = download_artifact(artifact, archive_root, args.target)
    # Pin the published baseline archive itself, rather than trusting a moving asset name.
    baseline = root / f"astrid-{BASELINE}-{args.target}.tar.gz"
    subprocess.run(["gh", "release", "download", f"v{BASELINE}", "--repo", REPO,
                    "--pattern", baseline.name, "--dir", str(root)], check=True, timeout=300)
    require(sha256(baseline) ==
            BASELINE_DIGESTS[args.target], "published baseline digest changed")
    old = unpack(baseline, args.target, root / "baseline")
    current = unpack(candidate, args.target, root / "candidate")
    evidence = {"source": SOURCE, "tag": TAG, "tag_object": TAG_OBJECT, "run": RUN,
                "target": args.target, "artifact_id": artifact["id"],
                "artifact_digest": artifact["digest"],
                "archive_sha256": sha256(candidate),
                "baseline_sha256": BASELINE_DIGESTS[args.target], "result": "incomplete"}
    (root / "evidence.json").write_text(json.dumps(evidence, indent=2) + "\n")
    probe = Probe(root, old, current)
    completed = False
    try:
        if args.target.endswith("-unknown-linux-musl"):
            certify_musl(candidate, args.target, root)
            evidence["musl_archive_certification"] = "passed"
            probe.phase("existing musl packaged archive certification passed")
        probe.exercise()
        # Reinstall the exact archive over a deliberately removed companion while stopped.
        (current / "astrid-daemon").unlink()
        require(not (current / "astrid-daemon").exists(), "repair fixture did not remove daemon")
        require(shutil.which("astrid-daemon", path=probe.env.get("PATH", "")) is None,
                "runner PATH contains a daemon that would invalidate the missing-companion probe")
        missing = probe.command(current, "start", timeout=30)
        require(missing.returncode != 0, "missing companion unexpectedly started a daemon")
        reinstall(candidate, args.target, evidence["archive_sha256"], current)
        probe.start_and_record_status("after_repair")
        probe.mounted(current)
        probe.verify_data()
        probe.unmount(current)
        probe.run(current, "stop")
        probe.phase("same-archive companion repair retained released data")
        completed = True
    finally:
        cleanup_errors = probe.cleanup()
        evidence["lifecycle"] = probe.lifecycle
        finish_evidence(root, evidence, completed, cleanup_errors)


if __name__ == "__main__":
    main()
