from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock


SCRIPT = Path(__file__).resolve().parents[1] / "tools" / "verify_spu_image_set.py"
SPEC = importlib.util.spec_from_file_location("verify_spu_image_set", SCRIPT)
verify_spu_image_set = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(verify_spu_image_set)


def record(image: bytes, source: str, image_id: int) -> dict:
    return {
        "fingerprint": verify_spu_image_set.fnv1a64(image),
        "kind": "raw_job",
        "size": len(image),
        "sha256": hashlib.sha256(image).hexdigest(),
        "image_id": image_id,
        "source": source,
        "registered": False,
    }


class SpuImageSetVerificationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "registry").mkdir()
        self.registry = self.root / "registry/spu.json"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def write_registry(self, records: list[dict]) -> None:
        self.registry.write_text(json.dumps({"schema": 1, "programs": records}))

    def test_hashes_sizes_and_exact_duplicate_pairs(self) -> None:
        image = b"\x00\x00\x00\x01synthetic-spu"
        paths = ["inputs/a.bin", "inputs/b.bin", "inputs/c.bin"]
        for path, data in zip(paths, (image, image, b"different bytes")):
            target = self.root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        self.write_registry([
            record(image, paths[0], 10),
            record(image, paths[1], 11),
            record(b"different bytes", paths[2], 12),
        ])

        report = verify_spu_image_set.verify_image_set(self.root, self.registry)
        self.assertEqual(report["summary"]["identity_verified"], 3)
        self.assertEqual(report["summary"]["exact_duplicate_groups"], 1)
        group, = report["exact_duplicate_groups"]
        self.assertTrue(group["byte_identical"])
        self.assertEqual(group["registry_indices"], [0, 1])
        self.assertEqual(report["images"][2]["duplicate_group"], None)
        self.assertFalse(report["semantic_roles_inferred"])

    def test_hash_collision_does_not_claim_distinct_bytes_are_duplicates(self) -> None:
        left, right = b"synthetic-A", b"synthetic-B"
        paths = ["inputs/a.bin", "inputs/b.bin"]
        for path, data in zip(paths, (left, right)):
            target = self.root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        rows = [record(left, paths[0], 1), record(right, paths[1], 2)]
        for row in rows:
            row["sha256"] = "0" * 64
        self.write_registry(rows)

        class FakeDigest:
            def hexdigest(self) -> str:
                return "0" * 64

        with mock.patch.object(verify_spu_image_set.hashlib, "sha256", return_value=FakeDigest()):
            report = verify_spu_image_set.verify_image_set(self.root, self.registry)
        self.assertEqual(report["summary"]["exact_duplicate_groups"], 0)

    def test_missing_and_mismatched_images_are_reported(self) -> None:
        data = b"expected"
        path = self.root / "inputs/image.bin"
        path.parent.mkdir(parents=True)
        path.write_bytes(b"not expected")
        self.write_registry([record(data, "inputs/image.bin", 1), record(data, "missing.bin", 2)])
        report = verify_spu_image_set.verify_image_set(self.root, self.registry)
        self.assertEqual(report["summary"]["missing"], 1)
        self.assertEqual(report["summary"]["identity_mismatched"], 1)

    def test_rejects_source_path_escape(self) -> None:
        self.write_registry([record(b"x", "../outside.bin", 1)])
        with self.assertRaisesRegex(ValueError, "escapes repository root"):
            verify_spu_image_set.verify_image_set(self.root, self.registry)

    def test_cli_rejects_public_report_destination(self) -> None:
        self.write_registry([])
        code = verify_spu_image_set.main([
            "--root", str(self.root), "--registry", str(self.registry),
            "--output", str(self.root / "reports/spu.json"),
        ])
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
