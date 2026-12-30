#!/usr/bin/env python3
"""Qualify fixed RC1 packaged GNU Linux bytes; never accepts a source/run override."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import tarfile
import time
import zipfile

from validate_release_archive import validate

REPO = "astrid-runtime/astrid"
SOURCE = "c6f8189fd8a95b3f8f8095dc51fc74e904bd6fa8"
TAG = "v2027.1.0-rc.1"
TAG_OBJECT = "cc5cf3349d390a03eba18295f5554ad7e8450c51"
RUN = 52714427471
VERSION = "2027.1.0-rc.1"
BASELINE = "2026.10.1"
BASELINE_DIGESTS = {
    "x86_64-unknown-linux-gnu": "8e2f9ce7d30b2719c03b4f6aef455c13405514403c82b97aa1823f4aa1de0fcc",
    "aarch64-unknown-linux-gnu": "1f212db00e760aefd4a72d7897bc0b282d0272e976c9f6ed5223c9031bceafe0",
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
            import shutil
            shutil.copyfileobj(source, destination)
    return output


def unpack(archive: Path, target: str, destination: Path) -> Path:
    validate(archive, target)
    destination.mkdir(mode=0o700)
    with tarfile.open(archive, "r:gz") as contents:
        contents.extractall(destination, filter="data")
    return destination / archive.name.removesuffix(".tar.gz")


class Probe:
    def __init__(self, root: Path, old: Path, current: Path):
        self.root, self.old, self.current = root, old, current
        self.home = root / "home"
        self.mount = root / "mount"
        self.workspace = root / "workspace"
        for path in (self.home, self.mount, self.workspace):
            path.mkdir(mode=0o700)
        self.env = {**os.environ, "ASTRID_HOME": str(self.home / ".astrid"),
                    "HOME": str(self.home)}
        # Producer authentication is complete. Do not pass the read token to binaries.
        self.env.pop("GH_TOKEN", None)
        self.env.pop("GITHUB_TOKEN", None)
        self.phases: list[str] = []

    def run(self, binary: Path, *args: str, timeout: int = 180) -> str:
        result = subprocess.run([str(binary / "astrid"), "--principal", "default", *args],
                                env=self.env, cwd=self.workspace, text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
        with (self.root / "commands.log").open("a") as log:
            log.write(f"{binary.name}: {args!r} -> {result.returncode}\n{result.stdout}\n")
        require(result.returncode == 0, f"command failed: {args!r}; see commands.log")
        return result.stdout

    def phase(self, name: str) -> None:
        self.phases.append(name)
        print(name, flush=True)
        (self.root / "phases.json").write_text(json.dumps(self.phases, indent=2) + "\n")

    def mounted(self, binary: Path) -> None:
        self.run(binary, "storage", "mount", "--as", "default", "--read-write", str(self.mount))
        filesystem = subprocess.check_output(
            ["findmnt", "-nro", "FSTYPE", "--target", str(self.mount)], text=True).strip()
        require(filesystem == "fuse.astrid", "write fixture is not on Astrid FUSE")

    def unmount(self, binary: Path) -> None:
        self.run(binary, "storage", "sync", str(self.mount))
        self.run(binary, "storage", "unmount", str(self.mount))

    def verify_data(self) -> None:
        require((self.mount / "baseline.txt").read_bytes() == b"published-2026.10.1-data\n",
                "published baseline file changed")
        agents = json.loads(self.run(self.current, "agent", "list", "--format", "json"))
        require(isinstance(agents, list) and any(
            isinstance(record, dict) and record.get("principal") == "rc-existing-principal"
            for record in agents), "baseline principal missing")

    def exercise(self) -> None:
        require(self.run(self.old, "--version").strip() == f"astrid {BASELINE}", "baseline version")
        require(self.run(self.current, "--version").strip() == f"astrid {VERSION}", "RC version")
        self.run(self.current, "start")
        self.run(self.current, "status")
        self.run(self.current, "stop")
        self.phase("fresh packaged RC start/status/stop passed")
        # Keep fresh-install evidence separate from the released-data upgrade home.
        (self.home / ".astrid").rename(self.home / "fresh-rc-home")
        self.run(self.old, "start")
        self.run(self.old, "agent", "create", "rc-existing-principal", "--yes")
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
        self.run(self.current, "restart")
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
            if not proc_stat.exists() or proc_stat.read_text().split(") ", 1)[1].startswith("Z"):
                break
            time.sleep(0.1)
        else:
            raise ValueError("killed daemon did not exit")
        self.run(self.current, "start")
        self.mounted(self.current)
        self.verify_data()
        require((self.mount / "rc.txt").read_bytes() == b"rc-synced-write\n", "crash lost synced data")
        self.unmount(self.current)
        self.run(self.current, "stop")
        self.phase("SIGKILL recovery retained previously synced data")

    def cleanup(self) -> None:
        for binary in (self.current, self.old):
            subprocess.run([str(binary / "astrid"), "--principal", "default", "stop"],
                           cwd=self.workspace, env=self.env, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=30, check=False)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=BASELINE_DIGESTS, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    root = args.output.resolve()
    root.mkdir(mode=0o700, parents=True, exist_ok=False)
    run = api(f"actions/runs/{RUN}")
    bind_source(run, api(f"git/ref/tags/{TAG}"), api(f"git/tags/{TAG_OBJECT}"))
    jobs = api(f"actions/runs/{RUN}/jobs?per_page=100")["jobs"]
    artifacts = api(f"actions/runs/{RUN}/artifacts?per_page=100")["artifacts"]
    artifact = select_artifact(jobs, artifacts, args.target)
    candidate = download_artifact(artifact, root, args.target)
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
    try:
        probe.exercise()
        # Reinstall the exact archive over a deliberately removed companion while stopped.
        (current / "astrid-daemon").unlink()
        require(not (current / "astrid-daemon").exists(), "repair fixture did not remove daemon")
        missing = subprocess.run([str(current / "astrid"), "--principal", "default", "start"],
                                 env=probe.env, cwd=probe.workspace, text=True,
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30)
        with (root / "commands.log").open("a") as log:
            log.write(f"missing-daemon start -> {missing.returncode}\n{missing.stdout}\n")
        require(missing.returncode != 0, "missing companion unexpectedly started a daemon")
        with tarfile.open(candidate, "r:gz") as archive:
            archive.extractall(current.parent, filter="data")
        probe.run(current, "start")
        probe.mounted(current)
        probe.verify_data()
        probe.unmount(current)
        probe.run(current, "stop")
        probe.phase("same-archive companion repair retained released data")
        evidence["result"] = "passed"
        (root / "evidence.json").write_text(json.dumps(evidence, indent=2) + "\n")
    finally:
        probe.cleanup()


if __name__ == "__main__":
    main()
