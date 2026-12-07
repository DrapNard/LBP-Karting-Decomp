from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODULE = ROOT / "tools/audit_ppu_generated_unclassified_cfg.py"
SPEC = importlib.util.spec_from_file_location("audit_ppu_generated_unclassified_cfg", MODULE)
API = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(API)


class FakeImage:
    def __init__(self, words):
        self.words = words

    def read_word(self, address):
        return self.words.get(address)

    def executable(self, address):
        return address in self.words


class GeneratedUnclassifiedCfgTests(unittest.TestCase):
    def test_follows_direct_branch_and_stops_at_indirect_return(self):
        image = FakeImage({0x1000: 0x60000000, 0x1004: 0x48000008,
                           0x1008: 0x60000000, 0x100C: 0x4E800020})
        result = API.trace_unclassified(image, [0x1000], [(0x1000, 0x1010)], [], [])
        self.assertEqual(result["reachable_addresses"], [0x1000, 0x1004, 0x100C])
        self.assertEqual(result["reachable_project_decoded_bytes"], 12)
        self.assertEqual(result["stop_reasons"]["indirect_exit"], 1)

    def test_calls_follow_fallthrough_and_record_direct_target(self):
        image = FakeImage({0x2000: 0x48000011, 0x2004: 0x4E800020,
                           0x2010: 0x60000000})
        result = API.trace_unclassified(image, [0x2000], [(0x2000, 0x2008)], [], [])
        self.assertEqual(result["reachable_addresses"], [0x2000, 0x2004])
        self.assertEqual(result["call_targets"], ["0x00002010"])

    def test_cfg_does_not_walk_into_ghidra_data_or_outside_unclassified(self):
        image = FakeImage({0x3000: 0x48000008, 0x3008: 0x60000000})
        result = API.trace_unclassified(image, [0x3000], [(0x3000, 0x3004)], [], [])
        self.assertEqual(result["reachable_addresses"], [0x3000])
        self.assertEqual(result["stop_reasons"]["outside_unclassified"], 1)
        data_result = API.trace_unclassified(image, [0x3000], [(0x3000, 0x300C)], [],
                                             [(0x3008, 0x300C)])
        self.assertEqual(data_result["reachable_addresses"], [0x3000])
        self.assertEqual(data_result["stop_reasons"]["ghidra_defined_data"], 1)


if __name__ == "__main__":
    unittest.main()
