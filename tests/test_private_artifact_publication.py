from __future__ import annotations

import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import check_publication as publication  # noqa: E402
import reconstruct_ppu_capsule as capsule_tool  # noqa: E402


def git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True,
                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def add(repo: Path, name: str, data: bytes) -> None:
    path = repo / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    git(repo, "add", name)


SYNTHETIC_CAPSULE = json.dumps({
    "schema": "lbpk.ppu-reconstruction-capsule.v1",
    "fixture_kind": "synthetic; not derived from LBPK",
    "target": {"address": "0x00010000", "size_bytes": 8,
                "instruction_bytes_hex": "7c0802a64e800020"},
}, sort_keys=True).encode() + b"\n"


class PrivateArtifactPublicationTests(unittest.TestCase):
    def test_capsule_generator_rejects_output_outside_private_capsule_directory(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            stderr = io.StringIO()
            with patch.object(capsule_tool, "ROOT", root), contextlib.redirect_stderr(stderr):
                with self.assertRaises(SystemExit) as raised:
                    capsule_tool.main(["--address", "0x10000", "--output", str(root / "docs/capsule.json")])
            self.assertEqual(raised.exception.code, 2)
            self.assertIn("capsule output must remain under build/private/ppu_capsules", stderr.getvalue())

    def test_capsule_generator_accepts_only_private_output_root(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            output = root / "build/private/ppu_capsules/0x00010000.json"
            stderr = io.StringIO()
            with patch.object(capsule_tool, "ROOT", root), contextlib.redirect_stderr(stderr):
                result = capsule_tool.main(["--address", "0x10000", "--output", str(output)])
            # Missing inputs stop generation after the path check. Reaching
            # that error proves this destination passed the private-root guard.
            self.assertEqual(result, 1)
            self.assertIn("required capsule input is missing", stderr.getvalue())
            self.assertFalse(output.exists())

    def test_synthetic_address_and_instruction_bytes_cannot_enter_public_index(self):
        with tempfile.TemporaryDirectory() as temp:
            repo = Path(temp)
            git(repo, "init", "-q")
            git(repo, "config", "user.name", "Fixture")
            git(repo, "config", "user.email", "fixture@example.invalid")
            policy_path = ROOT / "registry/publication_policy.json"
            add(repo, "registry/publication_policy.json", policy_path.read_bytes())
            add(repo, "registry/lifter_optimizations.json", b'{"schema":1,"passes":[]}\n')
            git(repo, "commit", "-qm", "fixture policy")

            # A capsule under the only permitted output root is still private
            # and must be rejected if someone stages it for a public commit.
            add(repo, "build/private/ppu_capsules/synthetic.json", SYNTHETIC_CAPSULE)
            # The schema check also catches the same payload copied elsewhere.
            add(repo, "docs/copied-capsule.json", SYNTHETIC_CAPSULE)
            git(repo, "commit", "-qm", "attempt to publish private capsule")

            guard = publication.load_public_tree_guard(ROOT)
            findings = publication.scan_repo(repo, guard, check_registry_policy=True)
            self.assertTrue(any(f.startswith("build/private/ppu_capsules/synthetic.json: private generated/game-derived artifact")
                                for f in findings), findings)
            self.assertTrue(any("docs/copied-capsule.json: private game-derived JSON schema "
                                "lbpk.ppu-reconstruction-capsule.v1" in f for f in findings), findings)

    def test_generic_public_registry_remains_publishable(self):
        with tempfile.TemporaryDirectory() as temp:
            repo = Path(temp)
            git(repo, "init", "-q")
            git(repo, "config", "user.name", "Fixture")
            git(repo, "config", "user.email", "fixture@example.invalid")
            add(repo, "registry/publication_policy.json",
                (ROOT / "registry/publication_policy.json").read_bytes())
            add(repo, "registry/lifter_optimizations.json", b'{"schema":1,"passes":[]}\n')
            git(repo, "add", "registry")
            git(repo, "commit", "-qm", "public registry")
            guard = publication.load_public_tree_guard(ROOT)
            self.assertEqual(publication.scan_repo(repo, guard, check_registry_policy=True), [])


if __name__ == "__main__":
    unittest.main()
