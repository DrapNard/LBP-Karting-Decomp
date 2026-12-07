#!/usr/bin/env python3
"""Index-level tests for the public publication gate; fixtures contain no game data."""
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

import check_publication as gate


def run(repo: Path, *args: str, data: bytes | None = None):
    return subprocess.run(
        ["git", "-C", str(repo), *args], input=data,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True,
    ).stdout


class PublicationGateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="lbpk-publish-gate-")
        self.addCleanup(self.tmp.cleanup)
        self.repo = Path(self.tmp.name)
        run(self.repo, "init", "-q")
        run(self.repo, "config", "user.name", "Test")
        run(self.repo, "config", "user.email", "test@example.invalid")
        policy = {
            "schema": 1,
            "registries": {
                "public": {
                    "registry/lifter_optimizations.json": "Generic optimizer metadata.",
                    gate.POLICY_PATH: "Classification manifest.",
                },
                "private": {
                    "registry/ppu_symbols.json": "Game-derived PPU map.",
                },
            },
            "private_paths": [
                {"glob": "build/analysis/**", "rationale": "Cached game analysis."},
                {"glob": "build/private/**", "rationale": "Private evidence capsules."},
                {"glob": "generated/**", "rationale": "Generated game-derived code."},
                {"glob": "reports/lbpk/**", "rationale": "Game-derived reports."},
                {"glob": "tests/fixtures/ppu_claim_evidence_a5df74.json", "rationale": "LBPK-derived evidence."},
            ],
            "private_json_schemas": [
                "lbpk.claim-evidence.v1",
                "lbpk.local-llm-hypotheses.v1",
                "lbpk.ppu-reconstruction-capsule.v1",
            ],
        }
        self.add("registry/publication_policy.json", json.dumps(policy).encode())
        self.add("registry/lifter_optimizations.json", b'{"schema_version":1,"passes":[]}\n')
        self.add("README.md", b"Public source repository.\n")
        self.commit()
        self.guard = gate.load_public_tree_guard(Path(__file__).resolve().parents[1])

    def add(self, name: str, data: bytes):
        path = self.repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        run(self.repo, "add", name)

    def commit(self):
        run(self.repo, "commit", "-qm", "fixture")

    def findings(self):
        return gate.scan_repo(self.repo, self.guard, check_registry_policy=True)

    def test_explicitly_public_generic_registry_passes(self):
        self.assertEqual(self.findings(), [])

    def test_private_game_registry_blocks_publication(self):
        self.add("registry/ppu_symbols.json", b'{"symbols":[]}\n')
        self.commit()
        self.assertTrue(any("private/game-derived registry" in item for item in self.findings()))

    def test_unclassified_registry_blocks_publication(self):
        self.add("registry/new_game_map.json", b'{"symbols":[]}\n')
        self.commit()
        self.assertTrue(any("no explicit public/private classification" in item
                            for item in self.findings()))

    def test_tracked_game_image_blocks_publication(self):
        self.add("assets/EBOOT.ELF", b"synthetic")
        self.commit()
        self.assertTrue(any("forbidden file type .elf" in item for item in self.findings()))

    def test_checks_index_blob_not_unstaged_worktree_content(self):
        self.add("docs/note.txt", b"safe text\n")
        self.commit()
        (self.repo / "docs/note.txt").write_bytes(bytes((47,)) + b"home/user/EBOOT.ELF\n")
        self.assertEqual(self.findings(), [])
        run(self.repo, "add", "docs/note.txt")
        self.assertTrue(self.findings())

    def test_missing_manifest_blocks_publication(self):
        run(self.repo, "rm", "registry/publication_policy.json")
        run(self.repo, "commit", "-qm", "remove policy")
        self.assertTrue(any("publication policy is absent" in item for item in self.findings()))

    def test_analysis_capsule_and_generated_directories_are_private(self):
        fixtures = {
            "build/analysis/function_inventory.json": b'{"functions": []}\n',
            "build/private/ppu_capsules/0x00100000.json": b'{"claims": []}\n',
            "generated/ppu/ppu_recomp.c": b"generated code\n",
            "reports/lbpk/summary.json": b'{"frames": 10}\n',
        }
        for path, data in fixtures.items():
            self.add(path, data)
        self.commit()
        findings = self.findings()
        for path in fixtures:
            self.assertTrue(any(item.startswith(path + ": private generated/game-derived artifact")
                                for item in findings), path)

    def test_private_capsule_schema_is_blocked_even_outside_private_directory(self):
        self.add("docs/example.json", b'{"schema":"lbpk.ppu-reconstruction-capsule.v1"}\n')
        self.commit()
        self.assertTrue(any("private game-derived JSON schema lbpk.ppu-reconstruction-capsule.v1" in item
                            for item in self.findings()))

    def test_submodule_gitlink_is_checked_without_scanning_upstream_tree(self):
        child = self.repo / "ps3recomp"
        child.mkdir()
        run(child, "init", "-q")
        run(child, "config", "user.name", "Test")
        run(child, "config", "user.email", "test@example.invalid")
        (child / "manual.pdf").write_bytes(b"upstream-owned content")
        run(child, "add", "manual.pdf")
        run(child, "commit", "-qm", "upstream fixture")
        gitlink = run(child, "rev-parse", "HEAD").decode().strip()
        run(self.repo, "update-index", "--add", "--cacheinfo", "160000," + gitlink + ",ps3recomp")
        self.assertEqual(self.findings(), [])
        (child / "local.bak").write_text("untracked local file")
        self.assertTrue(any("submodule has local changes" in item for item in self.findings()))

    def test_private_claim_evidence_fixture_path_is_blocked(self):
        self.add("tests/fixtures/ppu_claim_evidence_a5df74.json", b'{"schema":"test"}\n')
        self.commit()
        self.assertTrue(any("private generated/game-derived artifact" in item for item in self.findings()))

    def test_registry_globs_are_rejected_so_exact_registry_policy_stays_authoritative(self):
        policy = json.loads((self.repo / "registry/publication_policy.json").read_text())
        policy["private_paths"].append({"glob": "registry/**", "rationale": "too broad"})
        with self.assertRaisesRegex(ValueError, "registry privacy must use the exact registries map"):
            gate.validate_registry_policy(policy)


if __name__ == "__main__":
    unittest.main()
