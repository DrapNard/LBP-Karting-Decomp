#!/usr/bin/env python3
"""Unit tests for the Context-Comment & Small-LLM Function Rewrite Pipeline."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS_DIR = ROOT / "tools"
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from prepare_llm_rewrite_batch import (  # noqa: E402
    build_function_context_comment,
    build_rtti_by_addr,
    prepare_batch_records,
)
from run_llm_rewrite import (  # noqa: E402
    extract_cpp_code_block,
    run_batch,
    validate_cpp20_syntax,
)


class TestLLMRewritePipeline(unittest.TestCase):
    def test_build_function_context_comment_includes_all_metadata(self) -> None:
        rtti_data = {
            "classes": [
                {
                    "name": "KartVehicle",
                    "base_name": "PhysicsEntity",
                    "constructors": ["0x00100000"],
                }
            ],
            "vtables": [
                {
                    "vtable_va": "0x01200000",
                    "class_name": "KartVehicle",
                    "base_name": "PhysicsEntity",
                    "slots": [{"slot_index": 2, "func_va": "0x00100100"}],
                }
            ],
        }
        rtti_by_addr = build_rtti_by_addr(rtti_data)
        sym_by_addr = {
            "0x00100100": {"address": "0x00100100", "name": "KartVehicle_Update", "source_unit": "kart/vehicle.cpp"},
            "0x00200000": {"address": "0x00200000", "name": "RaceLoop_Tick"},
            "0x00300000": {"address": "0x00300000", "name": "Physics_Step"},
        }
        fn_meta = {
            "address": "0x00100100",
            "module": "UFG.Kart",
            "range_bytes": 128,
            "confidence": "direct_rtti",
        }
        inv_entry = {
            "address": "0x00100100",
            "callers": ["0x00200000"],
            "callees": ["0x00300000"],
        }
        dec_entry = {
            "address": "0x00100100",
            "body": (
                'u_1 = *(lbpk::u32 *)(arg0 + 0x10 /* field_10 */);\n'
                'log_msg(s_KartUpdate_01001000, DAT_01002000, PTR_vtable_01003000);'
            ),
        }

        comment = build_function_context_comment(
            fn_meta,
            sym_by_addr["0x00100100"],
            inv_entry,
            dec_entry,
            sym_by_addr=sym_by_addr,
            rtti_by_addr=rtti_by_addr,
        )

        self.assertIn("// [LBPK CONTEXT]", comment)
        self.assertIn("Module: UFG.Kart", comment)
        self.assertIn("SourceUnit: kart/vehicle.cpp", comment)
        self.assertIn("Addr: 0x00100100", comment)
        self.assertIn("Size: 128B", comment)
        self.assertIn("Confidence: direct_rtti", comment)
        self.assertIn("KartVehicle_Update", comment)
        self.assertIn("KartVehicle : PhysicsEntity (vtable_slot[2])", comment)
        self.assertIn("RaceLoop_Tick (0x00200000)", comment)
        self.assertIn("Physics_Step (0x00300000)", comment)
        self.assertIn("s_KartUpdate_01001000", comment)
        self.assertIn("DAT_01002000", comment)
        self.assertIn("PTR_vtable_01003000", comment)
        self.assertIn("field_10", comment)
        self.assertIn("-std=c++20 -Wall -Wextra -Werror", comment)

    def test_prepare_batch_records_filters_and_writes_jsonl(self) -> None:
        classification = {
            "functions": [
                {"address": "0x00010000", "module": "UFG.Core", "range_bytes": 32, "confidence": "high"},
                {"address": "0x00010020", "module": "UFG.Core", "range_bytes": 64, "confidence": "high"},
                {"address": "0x00010060", "module": "Havok", "range_bytes": 16, "confidence": "high"},
            ]
        }
        decompiled = {
            "0x00010000": {
                "address": "0x00010000",
                "normalized_signature": "lbpk::u32 fn_00010000(lbpk::u32 arg0)",
                "body": "return arg0 + 1;",
            },
            "0x00010020": {
                "address": "0x00010020",
                "normalized_signature": "undefined4 fn_00010020(void)",
                "body": "return 0;",
            },
            "0x00010060": {
                "address": "0x00010060",
                "normalized_signature": "void fn_00010060(void)",
                "body": "return;",
            },
        }
        records = prepare_batch_records(
            classification,
            rtti_data=None,
            inventory=None,
            decompiled_by_addr=decompiled,
            recovered_symbols={"0x00010000": {"address": "0x00010000", "name": "add_one"}},
            module="UFG.Core",
            only_clean_sig=True,
            max_body_chars=500,
        )
        self.assertEqual(len(records), 1)
        rec = records[0]
        self.assertEqual(rec["address"], "0x00010000")
        self.assertEqual(rec["module"], "UFG.Core")
        self.assertEqual(rec["symbol_name"], "add_one")
        self.assertIn("context_comment", rec)
        self.assertIn("signature", rec)
        self.assertIn("body", rec)
        self.assertIn("prompt", rec)

        with tempfile.TemporaryDirectory() as tmpdir:
            jsonl_path = Path(tmpdir) / "batch.jsonl"
            jsonl_path.write_text(json.dumps(rec) + "\n", encoding="utf-8")
            loaded = [json.loads(line) for line in jsonl_path.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(len(loaded), 1)
            self.assertEqual(loaded[0]["symbol_name"], "add_one")

    def test_extract_cpp_code_block(self) -> None:
        resp = "Here is the rewritten function:\n```cpp\nlbpk::u32 add_one(lbpk::u32 value) {\n    return value + 1U;\n}\n```\nDone!"
        self.assertEqual(
            extract_cpp_code_block(resp),
            "lbpk::u32 add_one(lbpk::u32 value) {\n    return value + 1U;\n}",
        )
        plain = "void noop() {}"
        self.assertEqual(extract_cpp_code_block(plain), plain)

    def test_validate_cpp20_syntax(self) -> None:
        valid_fn = "lbpk::u32 increment_count(lbpk::u32 count) { return count + 1U; }"
        ok, diag = validate_cpp20_syntax(valid_fn)
        self.assertTrue(ok, f"Expected valid C++20 syntax, got: {diag}")

        invalid_fn = "lbpk::u32 bad_fn(lbpk::u32 unused_param) { return 0U; }"
        ok_bad, diag_bad = validate_cpp20_syntax(invalid_fn)
        self.assertFalse(ok_bad)
        self.assertIn("unused", diag_bad.lower())

    def test_run_batch_dry_run(self) -> None:
        records = [
            {"address": "0x00010000", "module": "UFG.Core", "symbol_name": "add_one", "prompt": "Rewrite this"}
        ]
        out = run_batch(records, dry_run=True)
        self.assertTrue(out["dry_run"])
        self.assertEqual(out["stats"]["total"], 1)
        self.assertEqual(out["results"][0]["status"], "dry_run")


if __name__ == "__main__":
    unittest.main()
