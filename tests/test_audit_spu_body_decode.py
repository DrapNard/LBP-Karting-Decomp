from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import audit_spu_body_decode as API
from inventory_spu import fnv1a64


class SpuBodyDecodeTests(unittest.TestCase):
    def test_merge_and_intersection_use_half_open_exact_ranges(self):
        left = API.merge_ranges([(0, 4), (4, 8), (16, 20)])
        right = API.merge_ranges([(2, 6), (18, 24)])
        self.assertEqual(left, [(0, 8), (16, 20)])
        self.assertEqual(API.intersect(left, right), [(2, 6), (18, 20)])

    def test_rejects_empty_or_negative_ranges(self):
        for item in ((0, 0), (-1, 2)):
            with self.subTest(item=item), self.assertRaises(ValueError):
                API.merge_ranges([item])

    def test_raw_unknown_words_are_correlated_to_exact_body_ranges(self):
        image = bytes.fromhex("3bc793003bc79300")
        result = API.classify_image(image, "raw_job", [(0, 4)], "synthetic",
                                    hashlib.sha256(image).hexdigest())
        self.assertEqual(result["scanned_bytes"], 8)
        self.assertEqual(result["ghidra_function_body_union_bytes"], 4)
        self.assertEqual(result["undecoded_bytes_inside_function_bodies"], 4)
        self.assertEqual(result["undecoded_bytes_outside_function_bodies"], 4)
        self.assertEqual(result["decoded_bytes_inside_function_bodies"], 0)

    def test_entrypoint_must_match_saved_ghidra_function_entry(self):
        ranges = [(0, 4), (8, 12)]
        entries = {0, 8}
        data = bytes.fromhex("3bc793003bc793003bc79300")
        matched = API.classify_image(data, "raw_job", ranges, "synthetic",
                                     hashlib.sha256(data).hexdigest(), 8, entries)
        unmatched = API.classify_image(data, "raw_job", ranges, "synthetic",
                                       hashlib.sha256(data).hexdigest(), 4, entries)
        self.assertTrue(matched["entry_exact_ghidra_function_match"])
        self.assertTrue(matched["entry_inside_ghidra_function_body"])
        self.assertFalse(unmatched["entry_exact_ghidra_function_match"])
        self.assertFalse(unmatched["entry_inside_ghidra_function_body"])

    def test_manifest_and_registry_are_hash_pinned_and_exactly_matched(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            data = bytes.fromhex("3bc793003bc79300")
            image = root / "image.bin"
            image.write_bytes(data)
            registry = root / "registry.json"
            registry.write_text(json.dumps({"programs": [{
                "fingerprint": fnv1a64(data), "kind": "raw_job", "source": "image.bin",
                "size": len(data), "sha256": hashlib.sha256(data).hexdigest(), "entry": 0,
            }]}), encoding="utf-8")
            ranges = root / "ranges.tsv"
            ranges.write_text(
                "entry\tentry_exec\tthunk\texternal\tbody_bytes\trange_min\trange_max\trange_bytes\n"
                "00000000\t1\t0\t0\t4\t00000000\t00000003\t4\n",
                encoding="utf-8")
            manifest = root / "manifest.json"
            manifest.write_text(json.dumps({
                "registry_sha256": API.sha256(registry),
                "results": [{"fingerprint": fnv1a64(data), "status": "ok", "ranges": str(ranges)}],
            }), encoding="utf-8")
            report = API.build_report(root, registry, manifest)
            self.assertEqual(report["totals"]["raw_job"]["undecoded_bytes_inside_function_bodies"], 4)
            self.assertEqual(report["totals"]["raw_job"]["images"], 1)
            self.assertEqual(report["totals"]["raw_job"]["entry_offset_present_images"], 1)
            self.assertEqual(report["totals"]["raw_job"]["entry_exact_ghidra_function_matches"], 1)
            manifest.write_text(json.dumps({"registry_sha256": "0" * 64, "results": []}), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "registry SHA-256"):
                API.build_report(root, registry, manifest)


if __name__ == "__main__":
    unittest.main()
