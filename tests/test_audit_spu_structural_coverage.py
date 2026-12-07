from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import audit_spu_structural_coverage as API


class SpuStructuralCoverageTests(unittest.TestCase):
    def test_function_ranges_report_union_and_overlap_separately(self):
        summary = API._function_range_summary({"functions": [[0, 8], [4, 12], [-1, 5], [20, 20]]})
        self.assertEqual(summary["reported_range_count"], 4)
        self.assertEqual(summary["valid_range_count"], 2)
        self.assertEqual(summary["span_bytes_sum"], 16)
        self.assertEqual(summary["range_union_bytes"], 12)
        self.assertEqual(summary["overlap_bytes"], 4)
        self.assertEqual(summary["invalid_range_count"], 2)

    def test_elf_and_raw_decode_denominators_are_not_mixed(self):
        fake = {"summary": {"bytes_scanned": 12, "decoded_instruction_count": 2,
                            "undecoded_word_count": 1, "executable_section_count": 1}}
        elf = API._decode_summary(fake, "elf")
        raw = API._decode_summary(fake, "raw_job")
        self.assertEqual(elf["basis"], "file_backed_executable_sections")
        self.assertEqual(elf["executable_section_count"], 1)
        self.assertNotIn("blob_bytes", elf)
        self.assertEqual(raw["basis"], "whole_raw_blob_code_data_boundary_unknown")
        self.assertEqual(raw["blob_bytes"], 12)
        self.assertFalse(raw["code_data_boundary_known"])

    def test_build_report_verifies_raw_image_and_keeps_unknown_boundary(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            image = bytes.fromhex("00000000")
            source = root / "generated/spu_raw/synth/images/job.bin"
            source.parent.mkdir(parents=True)
            source.write_bytes(image)
            report_path = root / "generated/spu_raw/synth/report.json"
            report_path.parent.mkdir(parents=True, exist_ok=True)
            report_path.write_text(json.dumps({"functions": [[0, 4]]}), encoding="utf-8")
            registry = root / "registry/spu.json"
            registry.parent.mkdir(parents=True)
            registry.write_text(json.dumps({"programs": [{
                "fingerprint": API.fnv1a64(image), "kind": "raw_job", "label": "synth",
                "source": "generated/spu_raw/synth/images/job.bin", "size": len(image),
                "sha256": hashlib.sha256(image).hexdigest(),
            }]}), encoding="utf-8")
            result = API.build_report(root, registry)
        row = result["images"][0]
        self.assertEqual(row["lifter_ranges"]["valid_range_count"], 1)
        self.assertFalse(row["decode"]["code_data_boundary_known"])
        self.assertEqual(result["summary"]["registered_image_count"], 1)
        self.assertEqual(result["summary"]["identity_verified_count"], 1)

    def test_output_must_be_under_ignored_build_roots(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.assertEqual(API.validate_output_path(root, root / "build/private/report.json"),
                             root / "build/private/report.json")
            with self.assertRaisesRegex(ValueError, "build/private"):
                API.validate_output_path(root, root / "reports/report.json")


if __name__ == "__main__":
    unittest.main()
