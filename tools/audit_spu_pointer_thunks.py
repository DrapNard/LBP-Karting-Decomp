#!/usr/bin/env python3
"""Independently verify simple SPU constructor-table thunk bodies.

This consumes saved isolated-Ghidra candidate bodies, but rechecks each
candidate against the hash-pinned ELF and local SPU decoder. Only exact
constructor/destructor table roots with a single straight-line block ending
in a direct branch to executable code or `bi $r0` are reported as verified
thunk bodies. It does not promote larger or disconnected Ghidra bodies.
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
sys.path.insert(0, str(ROOT / "ps3recomp/tools"))
from audit_spu_function_pointer_tables import parse_sections  # noqa: E402
from inventory_spu import fnv1a64  # noqa: E402
from spu_disasm import disassemble_spu  # noqa: E402

CONTROL_FLOW = {"br", "brsl", "brz", "brnz", "brhz", "brhnz", "bi",
                "bisl", "bisled", "iret", "stop"}
TABLE_SECTIONS = (".ctors", ".dtors", ".init_array", ".fini_array", ".preinit_array")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def validate_body(function: dict[str, Any], sections: list[dict[str, Any]],
                  table_targets: set[int]) -> dict[str, Any] | None:
    entry = function.get("entry")
    ranges = function.get("ranges")
    if (function.get("candidate_body_boundary_checks_pass") is not True
            or entry not in table_targets or not isinstance(entry, int)
            or function.get("body_starts_at_entry") is not True
            or function.get("entry_in_body") is not True
            or function.get("saved_body_overlap_bytes") != 0
            or not isinstance(ranges, list) or len(ranges) != 1):
        return None
    lo, hi = ranges[0]
    if lo != entry or lo % 4 or hi <= lo or hi % 4:
        return None
    section = next((row for row in sections if row["flags"] & 0x4 and row["data"]
                    and row["address"] <= lo and hi <= row["address"] + row["size"]), None)
    if section is None:
        return None
    offset = lo - section["address"]
    instructions = disassemble_spu(section["data"][offset:offset + hi - lo], lo)
    if (len(instructions) != (hi - lo) // 4
            or any(insn.mnemonic == ".word" for insn in instructions)
            or any(insn.addr != lo + index * 4 for index, insn in enumerate(instructions))
            or not instructions or instructions[0].addr != entry
            or any(insn.mnemonic in CONTROL_FLOW for insn in instructions[:-1])):
        return None

    terminal = instructions[-1]
    target: int | None = None
    if terminal.mnemonic == "bi" and terminal.operands.strip() == "$r0":
        form = "return_bi_r0"
    elif terminal.mnemonic == "br":
        match = re.fullmatch(r"\s*0x([0-9A-Fa-f]+)\s*", terminal.operands)
        if not match:
            return None
        target = int(match.group(1), 16)
        target_section = next((row for row in sections if row["flags"] & 0x4 and row["data"]
                               and row["address"] <= target
                               and target + 4 <= row["address"] + row["size"]), None)
        if (target % 4 or target_section is None or lo <= target < hi):
            return None
        target_offset = target - target_section["address"]
        decoded_target = disassemble_spu(target_section["data"][target_offset:target_offset + 4], target)
        if not decoded_target or decoded_target[0].mnemonic == ".word":
            return None
        form = "direct_tail_branch"
    else:
        return None
    return {"entry": entry, "range": [lo, hi], "bytes": hi - lo,
            "instruction_count": len(instructions), "terminal_form": form,
            "terminal_target": target}


def build_report(registry_path: Path, tables_path: Path, bodies_path: Path,
                 root: Path = ROOT) -> dict[str, Any]:
    registry = json.loads(registry_path.read_text(encoding="utf-8"))
    tables = json.loads(tables_path.read_text(encoding="utf-8"))
    bodies = json.loads(bodies_path.read_text(encoding="utf-8"))
    registry_hash, tables_hash, bodies_hash = map(sha256_file,
                                                    (registry_path, tables_path, bodies_path))
    if tables.get("schema") != "lbpk.spu-function-pointer-tables.v1" or bodies.get("schema") != "lbpk.spu-function-pointer-bodies.v1":
        raise ValueError("unsupported SPU pointer-table/body report schema")
    if tables.get("inputs", {}).get("registry_sha256") != registry_hash:
        raise ValueError("SPU pointer-table report does not match the registry")
    body_inputs = bodies.get("inputs", {})
    if (body_inputs.get("registry_sha256") != registry_hash
            or body_inputs.get("pointer_tables_sha256") != tables_hash):
        raise ValueError("SPU pointer-body report is stale or joined to different source evidence")
    registered = {str(row.get("fingerprint", "")).upper(): row
                  for row in registry.get("programs", []) if row.get("kind") == "elf"}
    table_rows = {str(row.get("fingerprint", "")).upper(): row
                  for row in tables.get("images", [])}
    body_rows = {str(row.get("fingerprint", "")).upper(): row
                 for row in bodies.get("images", [])}
    if registered.keys() != table_rows.keys() or registered.keys() != body_rows.keys():
        raise ValueError("SPU pointer reports do not cover the same registered ELF images")

    image_results = []
    total_functions = total_bytes = 0
    for fingerprint, record in sorted(registered.items()):
        root = root.resolve()
        source = (root / record["source"]).resolve()
        if not source.is_relative_to(root) or not source.is_file():
            raise ValueError(f"missing/out-of-root SPU source for {fingerprint}")
        data = source.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        if (len(data) != record.get("size") or digest != str(record.get("sha256", "")).lower()
                or fnv1a64(data) != fingerprint):
            raise ValueError(f"SPU image identity mismatch for {fingerprint}")
        if (table_rows[fingerprint].get("image_sha256") != digest
                or body_rows[fingerprint].get("image_sha256") != digest):
            raise ValueError(f"SPU image hash does not match pointer reports for {fingerprint}")
        sections = parse_sections(data)
        table_targets = {int(row["target_address"]) for row in table_rows[fingerprint].get("candidates", [])
                         if row.get("table_section", "").startswith(TABLE_SECTIONS)
                         and row.get("target_in_executable_section") is True
                         and row.get("target_instruction_decoded") is True}
        verified = []
        for function in body_rows[fingerprint].get("functions", []):
            body = validate_body(function, sections, table_targets)
            if body is not None:
                verified.append(body)
        intervals = sorted((row["range"][0], row["range"][1]) for row in verified)
        if any(intervals[i - 1][1] > intervals[i][0] for i in range(1, len(intervals))):
            raise ValueError(f"verified SPU thunk bodies overlap in {fingerprint}")
        image_bytes = sum(row["bytes"] for row in verified)
        image_results.append({"fingerprint": fingerprint, "image_sha256": digest,
                              "verified_thunk_count": len(verified),
                              "verified_thunk_bytes": image_bytes,
                              "terminal_forms": {
                                  "direct_tail_branch": sum(row["terminal_form"] == "direct_tail_branch" for row in verified),
                                  "return_bi_r0": sum(row["terminal_form"] == "return_bi_r0" for row in verified)},
                              "bodies": verified})
        total_functions += len(verified)
        total_bytes += image_bytes
    return {"schema": "lbpk.spu-pointer-thunk-bodies.v1",
            "inputs": {"registry_sha256": registry_hash,
                       "pointer_tables_sha256": tables_hash,
                       "pointer_bodies_sha256": bodies_hash,
                       "validator_sha256": sha256_file(Path(__file__))},
            "summary": {"elf_images": len(image_results),
                        "verified_thunk_function_bodies": total_functions,
                        "verified_thunk_body_bytes": total_bytes,
                        "interpretation": "Supplementary exact-root thunk bodies; distinct from general SPU function coverage."},
            "images": image_results}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", type=Path, default=ROOT / "registry/spu.json")
    parser.add_argument("--pointer-tables", type=Path,
                        default=ROOT / "build/private/spu_function_pointer_tables.json")
    parser.add_argument("--pointer-bodies", type=Path,
                        default=ROOT / "build/private/spu_function_pointer_bodies.json")
    parser.add_argument("--output", type=Path,
                        default=ROOT / "build/private/spu_pointer_thunks_current.json")
    args = parser.parse_args()
    if not args.output.resolve().is_relative_to(ROOT / "build/private"):
        parser.error("report must be written under ROOT/build/private")
    try:
        report = build_report(args.registry.resolve(), args.pointer_tables.resolve(),
                              args.pointer_bodies.resolve())
    except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
        parser.error(str(exc))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"output": str(args.output), **report["summary"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
