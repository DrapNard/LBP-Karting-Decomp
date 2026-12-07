from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODULE = ROOT / "tools/update_readme_coverage.py"
SPEC = importlib.util.spec_from_file_location("update_readme_coverage", MODULE)
API = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = API
SPEC.loader.exec_module(API)


def sample_report():
    return {
        "schema": "lbpk.structural-coverage-summary.v1",
        "ppu": {
            "generated_functions": 9,
            "functions_total": 10,
            "ghidra_listing_executable_block_bytes": 1000,
            "structural_byte_accounting": {
                "ghidra_instruction_bytes": 700,
                "ghidra_defined_data_bytes": 50,
                "ghidra_unclassified_bytes": 250,
                "total_bytes": 2000,
            },
            "generated_only_start_entry_word_checks": {
                "generated_entry_cfg_reachability": {
                    "instruction_evidence_bytes_including_reachable_cfg": 900,
                    "reachable_all_three_decoder_bytes": 200,
                    "remaining_ghidra_unclassified_bytes_after_cfg": 50,
                },
            },
        },
        "spu": {"structural_byte_coverage": {
            "elf": {"images": 2, "scanned_bytes": 100, "ghidra_function_body_union_bytes": 60,
                    "decoder_recognized_bytes": 100},
            "raw_job": {"images": 1, "scanned_bytes": 20, "ghidra_function_body_union_bytes": 10,
                        "decoder_recognized_bytes": 18},
        }},
        "hle_imports": {
            "stubs": 4,
            "generated_inventory_entries": 4,
            "exact_ghidra_start_count": 3,
        },
    }


class PublicCoverageReadmeTests(unittest.TestCase):
    def test_sanitizes_and_preserves_distinct_populations(self):
        metrics = API.public_metrics(sample_report())
        self.assertEqual(metrics["ppu"]["verified_instruction_evidence_percent_of_ghidra_blocks"], 90.0)
        self.assertEqual(metrics["ppu"]["verified_instruction_evidence_percent_of_elf_pf_x"], 45.0)
        self.assertEqual(metrics["spu"]["elf_images"]["function_body_percent"], 60.0)
        self.assertEqual(metrics["hle_import_stubs"]["exact_ghidra_start_percent"], 75.0)
        serialized = json.dumps(metrics)
        self.assertNotIn("addresses", serialized)
        self.assertNotIn("fingerprint", serialized)
        section = API.render_section(metrics)
        self.assertIn("not a single decompilation", section)
        self.assertIn("60.00%", section)

    def test_rejects_inconsistent_cfg_byte_total(self):
        report = sample_report()
        report["ppu"]["generated_only_start_entry_word_checks"][
            "generated_entry_cfg_reachability"]["reachable_all_three_decoder_bytes"] = 199
        with self.assertRaisesRegex(API.CoverageFormatError, "inconsistent"):
            API.public_metrics(report)

    def test_replaces_only_one_marker_pair(self):
        status = API.public_metrics(sample_report())
        original = "# Title\n\n<!-- structural-coverage:start -->\nold\n<!-- structural-coverage:end -->\n\nend\n"
        updated = API.replace_section(original, API.render_section(status))
        self.assertIn("# Title", updated)
        self.assertTrue(updated.endswith("\n\nend\n"))
        with self.assertRaisesRegex(API.CoverageFormatError, "exactly one"):
            API.replace_section(original + "\n" + API.START + "\n" + API.END, "x")

    def test_cli_writes_snapshot_and_check_detects_stale_readme(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            tmp = Path(temp_dir)
            report_path = tmp / "report.json"
            status_path = tmp / "status.json"
            readme_path = tmp / "README.md"
            report_path.write_text(json.dumps(sample_report()))
            readme_path.write_text(f"# Test\n\n{API.START}\nold\n{API.END}\n")
            self.assertEqual(API.main(["--summary", str(report_path), "--status-json", str(status_path),
                                       "--readme", str(readme_path)]), 0)
            self.assertEqual(API.main(["--check", "--status-json", str(status_path),
                                       "--readme", str(readme_path)]), 0)
            readme_path.write_text(readme_path.read_text().replace("90.00%", "89.00%"))
            self.assertEqual(API.main(["--check", "--status-json", str(status_path),
                                       "--readme", str(readme_path)]), 1)


if __name__ == "__main__":
    unittest.main()
