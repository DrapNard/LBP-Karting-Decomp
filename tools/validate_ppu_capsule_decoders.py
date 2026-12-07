#!/usr/bin/env python3
"""Validate one private PPU capsule against Capstone and saved Ghidra decoding.

This tool only emits byte-level facts and decoder agreement. It does not infer a
function type or semantic role. The selected Ghidra export must have been made
from the existing project with read-only/no-analysis mode.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from check_evidence_ledger import decode_function, load_function  # noqa: E402
from reconstruct_ppu_capsule import (  # noqa: E402
    CAPSULE_SCHEMA,
    DEFAULT_ADDRESS,
    capsule_for,
    canonical_address,
    load_json,
    sha256,
    sha256_file,
)


def build_machine_ledger(address: str, code: bytes, elf_hash: str) -> dict:
    """An unresolved byte-census claim; deliberately carries no role/type claim."""
    instructions = decode_function(int(address, 16), code)
    return {
        "schema": "lbpk.claim-evidence.v1",
        "ledger_id": f"private-byte-census-{address}",
        "source": {"artifact": "EBOOT.elf", "elf_sha256": elf_hash},
        "target": {"address": address, "size_bytes": len(code), "bytes_sha256": sha256(code),
                   "instruction_count": len(instructions)},
        "claims": [{
            "id": "complete_machine_decode",
            "statement": "The pinned ELF range completely decodes as a fixed-width PowerPC instruction stream.",
            "verdict": "unresolved",
            "unresolved_reason": "No function type, purpose, or semantic role is asserted by this validator.",
            "evidence": [{"kind": "complete_function_decode", "relation": "context_only",
                          "address": address, "size_bytes": len(code),
                          "function_sha256": sha256(code), "instruction_count": len(instructions)}],
        }],
    }


def ghidra_call_targets(function: dict) -> list[str]:
    targets = set()
    for ref in function.get("references", []):
        kind = str(ref.get("type", "")).upper()
        if "CALL" in kind:
            try: targets.add(canonical_address(ref["to"]))
            except (KeyError, TypeError, ValueError): continue
    return sorted(targets)


def capstone_call_targets(instructions: list[Any]) -> list[str]:
    targets = set()
    for row in instructions:
        opcode = row.bytes[0] >> 2
        raw = int.from_bytes(bytes(row.bytes), "big")
        linked = bool(raw & 1)
        if not linked:
            continue
        if opcode in (16, 18):
            matches = re.findall(r"0x([0-9A-Fa-f]+)", row.op_str)
            if matches:
                targets.add(canonical_address(int(matches[-1], 16)))
    return sorted(targets)


def validate_decoders(address_value: str | int, code: bytes, inventory_row: dict,
                      decomp_doc: dict, expected_elf_sha256: str) -> dict:
    address = canonical_address(address_value)
    parsed = decode_function(int(address, 16), code)
    fn_rows = [row for row in decomp_doc.get("functions", [])
               if str(row.get("requested_address", "")).lower() == address.lower()]
    provenance = decomp_doc.get("provenance", {})
    if len(fn_rows) != 1:
        raise ValueError(f"Ghidra selected export must contain exactly one entry for {address}")
    if provenance.get("mode") != "existing_project_read_only_no_analysis":
        raise ValueError("Ghidra selected export is not marked read-only/no-analysis")
    if provenance.get("source_sha256") != expected_elf_sha256:
        raise ValueError("Ghidra selected export source hash does not match pinned ELF")
    if provenance.get("project_identity_sha256") is None:
        raise ValueError("Ghidra selected export lacks project identity provenance")
    ghidra = fn_rows[0]
    if ghidra.get("status") != "completed":
        raise ValueError(f"Ghidra selected decompilation is not complete: {ghidra.get('status')}")
    capstone_count = len(parsed)
    capstone_size = sum(row.size for row in parsed)
    inventory_address = canonical_address(inventory_row.get("addr", inventory_row.get("address", address)))
    comparisons = {
        "entry_address": {"capstone": address, "ghidra_inventory": inventory_address,
                           "ghidra_selected_export": ghidra.get("requested_address")},
        "function_size_bytes": {"capstone": capstone_size,
                                "ghidra_inventory": inventory_row.get("size_bytes"),
                                "ghidra_selected_export": ghidra.get("size_bytes")},
        "instruction_count": {"capstone": capstone_count,
                              "ghidra_inventory": inventory_row.get("instruction_count"),
                              "ghidra_selected_export": ghidra.get("instruction_count")},
        "direct_call_targets": {"capstone": capstone_call_targets(parsed),
                                 "ghidra_inventory": sorted(canonical_address(x)
                                                            for x in inventory_row.get("callees", [])),
                                 "ghidra_selected_export": ghidra_call_targets(ghidra)},
    }
    equal = all(left == right for left, right in (
        (comparisons["entry_address"]["capstone"], comparisons["entry_address"]["ghidra_inventory"]),
        (comparisons["entry_address"]["capstone"], comparisons["entry_address"]["ghidra_selected_export"]),
        (comparisons["function_size_bytes"]["capstone"], comparisons["function_size_bytes"]["ghidra_inventory"]),
        (comparisons["function_size_bytes"]["capstone"], comparisons["function_size_bytes"]["ghidra_selected_export"]),
        (comparisons["instruction_count"]["capstone"], comparisons["instruction_count"]["ghidra_inventory"]),
        (comparisons["instruction_count"]["capstone"], comparisons["instruction_count"]["ghidra_selected_export"]),
        (comparisons["direct_call_targets"]["capstone"], comparisons["direct_call_targets"]["ghidra_inventory"]),
        (comparisons["direct_call_targets"]["capstone"], comparisons["direct_call_targets"]["ghidra_selected_export"]),
    ))
    return {
        "status": "equivalent_at_available_decode_scope" if equal else "decoder_mismatch",
        "comparisons": comparisons,
        "decoders": [
            {"name": "Capstone PPC64 big-endian", "coverage_bytes": capstone_size,
             "instruction_count": capstone_count, "scope": "all bytes decoded and instruction facts below"},
            {"name": "Ghidra saved-project listing/decompiler export",
             "version": provenance.get("ghidra_version"), "source_sha256": provenance.get("source_sha256"),
             "inventory_instruction_count": inventory_row.get("instruction_count"),
             "inventory_size_bytes": inventory_row.get("size_bytes"),
             "instruction_count": ghidra.get("instruction_count"), "size_bytes": ghidra.get("size_bytes"),
             "scope": "independent listing coverage/count; export contains no per-instruction opcode transcript"},
        ],
        "instruction_facts": [{"address": f"0x{row.address:08X}",
                                "bytes_hex": bytes(row.bytes).hex(),
                                "mnemonic": row.mnemonic, "operands": row.op_str,
                                "size": row.size} for row in parsed],
        "semantic_interpretation": {"type": None, "role": None, "status": "unknown",
                                    "reason": "Decoder agreement establishes byte/extent facts only."},
        "limitations": ["Agreement is at full-byte coverage, instruction count, extent, and direct-call target level.",
                        "No pypcode installation or Ghidra per-instruction disassembly export was available.",
                        "A matching inferred decompiler prototype is not proof of ABI or semantic role."],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--address", required=True, help="exact PPU function entry")
    parser.add_argument("--decomp-export", type=Path,
                        help="selected Ghidra export; defaults to the private per-address export")
    parser.add_argument("--output", type=Path, help="private output capsule path")
    args = parser.parse_args(argv)
    address = canonical_address(args.address)
    private_root = (ROOT / "build/private/ppu_capsules").resolve()
    output = (args.output or private_root / f"{address}.validated.json").resolve()
    if output != private_root and private_root not in output.parents:
        parser.error("validated capsule output must remain under build/private/ppu_capsules")
    decomp_path = (args.decomp_export or private_root / f"decomp_{address}.json").resolve()
    try:
        required = {
            "elf": ROOT / "game/USRDIR/EBOOT.elf",
            "manifest": ROOT / "build/analysis/ghidra-ppu-export/analysis_manifest.json",
            "inventory": ROOT / "build/analysis/ghidra-ppu-export/function_inventory.json",
            "signatures": ROOT / "build/analysis/ghidra-ppu-export/symbol_provenance.json",
            "names": ROOT / "build/analysis/lifter-map/names.json",
            "registry": ROOT / "registry/ppu_symbols.consolidated.json",
            "code_inventory": ROOT / "build/analysis/code_inventory.json",
        }
        missing = [str(path) for path in [*required.values(), decomp_path] if not path.is_file()]
        if missing: raise FileNotFoundError("required saved input missing: " + ", ".join(missing))
        docs = {key: load_json(path) for key, path in required.items() if key != "elf"}
        inventory_rows = {canonical_address(row["addr"]): row for row in docs["inventory"].get("functions", [])}
        row = inventory_rows.get(address)
        if row is None: raise ValueError(f"saved Ghidra inventory has no exact function entry at {address}")
        elf = required["elf"].read_bytes()
        fn_address, code = load_function(elf, {"address": address, "size_bytes": row["size_bytes"]})
        if fn_address != int(address, 16): raise ValueError("ELF mapped function entry differs from request")
        elf_hash = sha256(elf)
        manifest = docs["manifest"]
        if manifest.get("elf_sha256") != elf_hash:
            raise ValueError("saved Ghidra analysis manifest does not match ELF bytes")
        decomp = load_json(decomp_path)
        decoder_report = validate_decoders(address, code, row, decomp, elf_hash)
        if decoder_report["status"] != "equivalent_at_available_decode_scope":
            raise ValueError("Capstone and Ghidra decode summaries disagree")

        ledger = build_machine_ledger(address, code, elf_hash)
        hashes = {key: sha256_file(path) for key, path in required.items()}
        hashes["selected_decomp"] = sha256_file(decomp_path)
        hashes["byte_ledger"] = sha256(json.dumps(ledger, sort_keys=True, separators=(",", ":")).encode())
        capsule = capsule_for(address, elf_path=required["elf"], manifest=manifest,
                              inventory=docs["inventory"], signatures_doc=docs["signatures"],
                              names_doc=docs["names"], registry_doc=docs["registry"],
                              code_inventory=docs["code_inventory"], ledger=ledger,
                              input_hashes=hashes, decomp=decomp, root=ROOT)
        capsule["decoder_validation"] = decoder_report
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(capsule, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
                          encoding="utf-8")
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
        print(json.dumps({"status": "error", "error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 1
    print(json.dumps({"status": decoder_report["status"], "output": output.relative_to(ROOT).as_posix(),
                      "address": address, "size_bytes": len(code),
                      "instruction_count": len(decoder_report["instruction_facts"]),
                      "semantic_type_role": "unknown"}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
