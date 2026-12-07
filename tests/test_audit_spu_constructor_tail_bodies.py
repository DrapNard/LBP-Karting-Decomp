from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import audit_spu_constructor_tail_bodies as API


class SpuConstructorTailBodyTests(unittest.TestCase):
    def setUp(self):
        self.data = bytearray(0x200)
        self.data[0x110:0x120] = bytes.fromhex("40800003 00200000 427FFF84 327FEB80")
        self.data[0x78:0x7C] = bytes.fromhex("40800083")
        self.functions = [{"entry": 0x3710, "ranges": [[0x3710, 0x3720]],
                           "candidate_body_boundary_checks_pass": True,
                           "candidate_body_last_mnemonic": "br"}]
        self.sections = [{"address": 0x3600, "size": len(self.data), "data": bytes(self.data)}]

    def test_derives_only_decoded_targets_of_checked_table_root_bodies(self):
        targets = API.derive_tail_targets(self.functions, {0x3710}, self.sections, [])
        self.assertEqual(targets, {0x3678: [0x3710]})

    def test_excludes_unvalidated_roots_saved_ranges_and_nonexecutive_targets(self):
        self.assertEqual(API.derive_tail_targets(self.functions, set(), self.sections, []), {})
        unvalidated = [{**self.functions[0], "candidate_body_boundary_checks_pass": False}]
        self.assertEqual(API.derive_tail_targets(unvalidated, {0x3710}, self.sections, []), {})
        self.assertEqual(API.derive_tail_targets(self.functions, {0x3710}, self.sections,
                                                 [(0x3678, 0x367C)]), {})
        short_section = [{"address": 0x3710, "size": 16, "data": bytes(self.data[0x110:0x120])}]
        self.assertEqual(API.derive_tail_targets(self.functions, {0x3710}, short_section, []), {})


if __name__ == "__main__":
    unittest.main()
