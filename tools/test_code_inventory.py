#!/usr/bin/env python3
"""Exercise evidence joins and conservative classification for the inventory."""
import json
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

with tempfile.TemporaryDirectory(prefix="lbpk-code-inventory-") as temp:
    work = Path(temp)
    files = {
        "functions.json": [
            {"start": "0x1000", "end": "0x1010"},
            {"start": "0x2000", "end": "0x2020"},
        ],
        "ghidra.json": [
            {"addr": "0x1000", "name": "stale_ghidra_name", "thunk": False,
             "calling_convention": "ppc64"},
            {"addr": "0x2000", "name": "AK::SoundEngine::Render",
             "thunk": False, "calling_convention": "ppc64",
             "instruction_count": 4, "direct_call_count": 1,
             "structural_fingerprint": "a" * 64,
             "native_signature_candidate": {"return_type": "void",
                                            "parameters": [{"storage": "r3"}]},
             "referenced_strings": [{"addr": "0x3000", "value": "AK audio renderer"}],
             "callees": ["0x1000"], "callers": ["0x1000"]},
        ],
        "symbols.json": [{"address": "0x2000", "name": "FUN_00002000",
                          "source": "DEFAULT", "kind": "function_symbol"}],
        "strings.json": [{"addr": "0x3000", "val": "audio marker", "refs": ["0x2000"]}],
        "annotations.json": {"schema": 1, "symbols": [{
            "address": "0x1000", "name": "RSX::Submit", "category": "graphics.rsx",
            "confidence": "inferred", "middleware": None, "replacement": None,
        }]},
        "spu.json": {"schema": 1, "programs": [{
            "fingerprint": "0123456789ABCDEF", "kind": "raw_job", "size": 8,
            "registered": True, "lift_status": "registered", "registered_entries": 2,
        }]},
        "calls.json": [{"caller": "0x1000", "callee": "0x2000"}],
    }
    for name, value in files.items():
        (work / name).write_text(json.dumps(value))
    generated = work / "generated"
    generated.mkdir()
    (generated / "ppu_recomp_000.cpp").write_text(
        "void func_00001000(ppu_context* ctx) { }\n"
        "void func_00003000(ppu_context* ctx) { }\n")
    report_path = work / "report.json"
    modules_path = work / "modules.json"
    subprocess.run([
        "python3", str(ROOT / "tools/build_code_inventory.py"),
        "--functions", str(work / "functions.json"),
        "--generated-dir", str(generated),
        "--ghidra-functions", str(work / "ghidra.json"),
        "--symbols", str(work / "symbols.json"),
        "--strings", str(work / "strings.json"),
        "--annotations", str(work / "annotations.json"),
        "--spu", str(work / "spu.json"),
        "--callgraph", str(work / "calls.json"),
        "--modules-output", str(modules_path),
        "--output", str(report_path),
    ], check=True, stdout=subprocess.DEVNULL)
    report = json.loads(report_path.read_text())
    assert report["summary"]["ppu_function_count"] == 3
    assert report["summary"]["ppu_generated_function_count"] == 2
    assert report["summary"]["ppu_ghidra_function_count"] == 2
    assert report["summary"]["ppu_generated_ghidra_overlap"] == 1
    assert report["summary"]["ppu_generated_only"] == 1
    assert report["summary"]["ppu_ghidra_only"] == 1
    assert report["summary"]["spu_program_count"] == 1
    assert report["ppu_functions"][0]["category"] == "graphics.rsx"
    assert report["ppu_functions"][0]["name"] == "RSX::Submit"
    assert report["ppu_functions"][0]["provenance"] == "semantic_registry"
    assert report["ppu_functions"][0]["callees"] == ["0x00002000"]
    assert report["ppu_functions"][1]["library"] == "Wwise"
    assert report["ppu_functions"][1]["provenance"] == "ghidra_analysis"
    assert "AK audio renderer" in report["ppu_functions"][1]["string_references"]
    assert report["ppu_functions"][1]["instruction_count"] == 4
    assert report["ppu_functions"][1]["native_signature_candidate"]["parameters"][0]["storage"] == "r3"
    assert report["analysis_completeness"]["dead_function_claims"].startswith("none;")
    modules = json.loads(modules_path.read_text())
    assert modules == report["module_classification"]
    assert modules["summary"]["ppu_function_count"] == 3
    assert modules["summary"]["ppu_classified_function_count"] == 2
    assert modules["summary"]["ppu_direct_call_edge_count"] == 2
    assert modules["summary"]["ppu_unresolved_direct_edge_count"] == 0
    by_module = {row["module"]: row for row in modules["ppu_modules"]}
    assert by_module["subsystem/graphics.rsx"]["members"] == ["0x00001000"]
    assert by_module["middleware/Wwise"]["members"] == ["0x00002000"]
    assert modules["ppu_direct_module_edges"] == [{
        "from": "middleware/Wwise", "to": "subsystem/graphics.rsx", "direct_calls": 1,
    }, {
        "from": "subsystem/graphics.rsx", "to": "middleware/Wwise", "direct_calls": 1,
    }]
    assert modules["summary"]["spu_image_count"] == 1
    assert modules["spu_modules"][0]["fingerprints"] == ["0123456789ABCDEF"]
    assert modules["spu_modules"][0]["module"] == "spu-kind/raw_job"
    assert modules["spu_modules"][0]["semantic_name"] is None
print("PASS: PPU/SPU inventory evidence joins and conservative dead-code handling")
