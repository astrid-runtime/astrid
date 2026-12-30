#!/usr/bin/env python3
"""Producer trust mutations must fail before any candidate code is executed."""
import copy
import hashlib
from pathlib import Path
import tempfile
from unittest import mock
import zipfile
import unittest
from qualify_rc1_linux import (
    REPO, RUN, SOURCE, TAG, TAG_OBJECT, VERSION, bind_source, select_artifact, download_artifact, Probe,
)

TARGET = "x86_64-unknown-linux-gnu"


class ProducerTests(unittest.TestCase):
    def setUp(self):
        self.run = {"id": RUN, "head_sha": SOURCE, "repository": {"full_name": REPO},
                    "event": "push", "head_branch": TAG, "path": ".github/workflows/release.yml",
                    "conclusion": "failure"}
        self.ref = {"object": {"sha": TAG_OBJECT, "type": "tag", "url":
                               f"https://api.github.com/repos/{REPO}/git/tags/{TAG_OBJECT}"}}
        self.tag = {"sha": TAG_OBJECT, "tag": TAG, "object": {"type": "commit", "sha": SOURCE},
                    "verification": {"verified": True, "reason": "valid"}}
        self.jobs = [{"name": f"Build ({TARGET})", "head_sha": SOURCE, "conclusion": "success"}]
        self.artifact = {"name": f"binary-{TARGET}", "id": 42, "expired": False,
                         "digest": "sha256:" + "a" * 64,
                         "workflow_run": {"id": RUN, "head_sha": SOURCE}}

    def test_failed_darwin_does_not_block_successful_linux(self):
        bind_source(self.run, self.ref, self.tag)
        self.assertEqual(select_artifact(self.jobs, [self.artifact], TARGET), self.artifact)

    def test_producer_mutations_are_rejected(self):
        changes = [("id", RUN + 1), ("head_sha", "0" * 40), ("event", "pull_request"),
                   ("head_branch", "main"), ("path", ".github/workflows/other.yml"),
                   ("repository", {"full_name": "fork/astrid"})]
        for field, value in changes:
            with self.subTest(field=field), self.assertRaises(ValueError):
                run = {**self.run, field: value}
                bind_source(run, self.ref, self.tag)

    def test_moved_or_unsigned_tag_rejected(self):
        for field, value in [("sha", "0" * 40), ("type", "commit")]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                ref = copy.deepcopy(self.ref)
                ref["object"][field] = value
                bind_source(self.run, ref, self.tag)
        changes = [("sha", "0" * 40), ("tag", "v2027.1.0"),
                   ("object", {"type": "commit", "sha": "0" * 40}),
                   ("verification", {"verified": False, "reason": "unsigned"})]
        for field, value in changes:
            with self.subTest(field=field), self.assertRaises(ValueError):
                bind_source(self.run, self.ref, {**self.tag, field: value})

    def test_failed_changed_or_ambiguous_build_rejected(self):
        for jobs in [[], self.jobs * 2, [{**self.jobs[0], "conclusion": "failure"}],
                     [{**self.jobs[0], "head_sha": "0" * 40}]]:
            with self.subTest(jobs=jobs), self.assertRaises(ValueError):
                select_artifact(jobs, [self.artifact], TARGET)

    def test_expired_ambiguous_or_foreign_artifact_rejected(self):
        for artifacts in [[], [self.artifact] * 2, [{**self.artifact, "expired": True}],
                          [{**self.artifact, "digest": None}],
                          [{**self.artifact, "digest": "sha256:" + "z" * 64}],
                          [{**self.artifact, "workflow_run": {"id": RUN + 1, "head_sha": SOURCE}}],
                          [{**self.artifact, "workflow_run": {"id": RUN, "head_sha": "0" * 40}}]]:
            with self.subTest(artifacts=artifacts), self.assertRaises(ValueError):
                select_artifact(self.jobs, artifacts, TARGET)

    def test_download_digest_and_exact_zip_member_are_required(self):
        for member, matching_digest, accepted in [
            (f"astrid-{VERSION}-{TARGET}.tar.gz", True, True),
            (f"astrid-{VERSION}-{TARGET}.tar.gz", False, False),
            ("../candidate.tar.gz", True, False),
        ]:
            with self.subTest(member=member, digest=matching_digest), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                fixture = root / "fixture.zip"
                with zipfile.ZipFile(fixture, "w") as output:
                    output.writestr(member, b"archive fixture")
                payload = fixture.read_bytes()
                artifact = {**self.artifact, "digest": "sha256:" +
                            (hashlib.sha256(payload).hexdigest() if matching_digest else "0" * 64)}
                def fake_gh(*args, stdout, **kwargs):
                    stdout.write(payload)
                with mock.patch("qualify_rc1_linux.subprocess.run", side_effect=fake_gh):
                    if accepted:
                        result = download_artifact(artifact, root, TARGET)
                        self.assertEqual(result.read_bytes(), b"archive fixture")
                    else:
                        with self.assertRaises(ValueError):
                            download_artifact(artifact, root, TARGET)

    def test_data_checks_reject_corruption_and_missing_principal(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            probe = Probe(root, root / "old", root / "current")
            baseline = probe.mount / "baseline.txt"
            baseline.write_bytes(b"published-2026.10.1-data\n")
            with mock.patch.object(probe, "run", return_value='[{"principal":"rc-existing-principal"}]'):
                probe.verify_data()
                baseline.write_bytes(b"corrupted\n")
                with self.assertRaises(ValueError):
                    probe.verify_data()
                baseline.unlink()
                with self.assertRaises(FileNotFoundError):
                    probe.verify_data()
            baseline.write_bytes(b"published-2026.10.1-data\n")
            for agents in ['[]', '[{"principal":"different"}]',
                           '[{"groups":["rc-existing-principal"],"principal":"different"}]']:
                with self.subTest(agents=agents), mock.patch.object(probe, "run", return_value=agents):
                    with self.assertRaises(ValueError):
                        probe.verify_data()


if __name__ == "__main__":
    unittest.main()
