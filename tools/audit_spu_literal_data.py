#!/usr/bin/env python3
"""Audit raw SPU LQR literal-read windows against saved Ghidra evidence.

This reports bytes that saved raw-job code reads through exact 128-bit LQR
loads. It is a data-reference observation only: it does not prove that the
same local-store bytes can never be executed or are semantically understood.
The report is private because it contains game-derived image identities and
local-store addresses.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "ps3recomp" / "tools"))
from inventory_spu import fnv1a64  # noqa: E402
from spu_disasm import SPUInstruction, disassemble_spu  # noqa: E402

SCHEMA = "lbpk.spu-literal-data-audit.v1"
LQR_OPCODE9 = 0x067
QUADWORD_BYTES = 16
LS_ADDRESS_MASK = 0x3FFFF
LS_QUADWORD_MASK = 0x3FFF0
DIRECT_BRANCHES = {"br", "brsl", "brz", "brnz", "brhz", "brhnz", "bra", "brasl"}
INDIRECT_BRANCHES = {"bi", "bisl", "biz", "binz", "bihz", "bihnz"}
LQR_TEXT_RE = re.compile(r"^r(\d+)\s*,\s*0x([0-9a-fA-F]+)$", re.IGNORECASE)


class AuditError(ValueError):
    """Raised when input identity or byte-level evidence does not reconcile."""


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def decode_lqr_target(raw_word: int, pc: int) -> int:
    """Decode LQR's signed word offset, then wrap and align the LS address."""
    if (raw_word >> 23) & 0x1FF != LQR_OPCODE9:
        raise AuditError(f"word at 0x{pc:04X} is not an LQR opcode")
    immediate = (raw_word >> 7) & 0xFFFF
    if immediate & 0x8000:
        immediate -= 0x10000
    relative = (pc + immediate * 4) & LS_ADDRESS_MASK
    return relative & LS_QUADWORD_MASK


def _parse_ranges(path: Path) -> list[tuple[int, int]]:
    ranges: list[tuple[int, int]] = []
    with path.open(newline="", encoding="utf-8") as stream:
        reader = csv.DictReader(stream, delimiter="\t")
        if not reader.fieldnames or not {"range_min", "range_max"}.issubset(reader.fieldnames):
            raise AuditError(f"saved Ghidra range TSV has an unexpected header: {path}")
        for row in reader:
            try:
                start = int(row["range_min"], 16)
                end = int(row["range_max"], 16) + 1
            except (TypeError, ValueError) as exc:
                raise AuditError(f"invalid function-body range row in {path}: {row}") from exc
            if start < 0 or end <= start or start % 4 or end % 4:
                raise AuditError(f"invalid or unaligned function-body range in {path}: {row}")
            ranges.append((start, end))
    return _merge_ranges(ranges)


def _merge_ranges(ranges: list[tuple[int, int]]) -> list[tuple[int, int]]:
    merged: list[tuple[int, int]] = []
    for start, end in sorted(ranges):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def _json_body_ranges(export: dict[str, Any]) -> list[tuple[int, int]]:
    result: list[tuple[int, int]] = []
    functions = export.get("functions")
    if not isinstance(functions, list):
        raise AuditError("saved Ghidra raw-job export lacks a functions array")
    for function in functions:
        if not isinstance(function, dict) or not isinstance(function.get("ranges"), list):
            raise AuditError("malformed saved Ghidra function range entry")
        for item in function["ranges"]:
            if not isinstance(item, list) or len(item) != 2:
                raise AuditError("malformed saved Ghidra function body interval")
            try:
                start = int(str(item[0]), 0)
                end = int(str(item[1]), 0) + 1
            except ValueError as exc:
                raise AuditError("malformed address in saved Ghidra function interval") from exc
            if start < 0 or end <= start or start % 4 or end % 4:
                raise AuditError("saved Ghidra function interval is invalid or unaligned")
            result.append((start, end))
    return _merge_ranges(result)


def _contains(ranges: list[tuple[int, int]], start: int, end: int) -> bool:
    return any(low <= start and end <= high for low, high in ranges)


def _overlap_bytes(ranges: list[tuple[int, int]], start: int, end: int) -> int:
    return sum(max(0, min(end, high) - max(start, low)) for low, high in ranges)


def _parse_instruction_row(row: object, data: bytes) -> tuple[int, bytes, str, str]:
    if not isinstance(row, dict):
        raise AuditError("saved Ghidra instruction entry is malformed")
    try:
        address = int(str(row["address"]), 0)
        raw_bytes = bytes.fromhex(str(row["bytes"]))
        text = str(row["text"]).strip()
    except (KeyError, TypeError, ValueError) as exc:
        raise AuditError("saved Ghidra instruction entry lacks address/bytes/text") from exc
    if address < 0 or address % 4 or len(raw_bytes) != 4 or address + 4 > len(data):
        raise AuditError(f"invalid saved Ghidra instruction location 0x{address:X}")
    if data[address:address + 4] != raw_bytes:
        raise AuditError(f"saved Ghidra bytes do not match raw image at 0x{address:04X}")
    parts = text.split(None, 1)
    if not parts:
        raise AuditError(f"empty Ghidra instruction text at 0x{address:04X}")
    return address, raw_bytes, parts[0].lower(), parts[1].strip() if len(parts) > 1 else ""


def _instruction_text_lqr_operands(operands: str, pc: int) -> tuple[int, int]:
    match = LQR_TEXT_RE.fullmatch(operands)
    if not match:
        raise AuditError(f"Ghidra LQR text is not in the expected register/target form at 0x{pc:04X}")
    register = int(match.group(1), 10)
    target = int(match.group(2), 16)
    if not 0 <= register < 128:
        raise AuditError(f"Ghidra LQR register is out of range at 0x{pc:04X}")
    return register, target


def _project_lqr_operands(instruction: SPUInstruction) -> tuple[int, int]:
    parts = [part.strip() for part in instruction.operands.split(",")]
    if len(parts) != 2 or not parts[0].startswith("$r"):
        raise AuditError(f"project decoder returned malformed LQR operands at 0x{instruction.addr:04X}")
    try:
        return int(parts[0][2:], 10), int(parts[1], 0)
    except ValueError as exc:
        raise AuditError(f"project decoder returned invalid LQR operands at 0x{instruction.addr:04X}") from exc


def direct_branch_target(instruction: SPUInstruction) -> int | None:
    """Resolve direct SPU branch instruction targets from the encoded word."""
    if instruction.mnemonic not in DIRECT_BRANCHES:
        return None
    immediate = (instruction.raw >> 7) & 0xFFFF
    if immediate & 0x8000:
        immediate -= 0x10000
    if instruction.mnemonic in {"bra", "brasl"}:
        return (immediate * 4) & LS_ADDRESS_MASK
    return (instruction.addr + immediate * 4) & LS_ADDRESS_MASK


def _literal_window(target: int) -> tuple[int, int]:
    return target, target + QUADWORD_BYTES


def analyze_image(record: dict[str, Any], source_path: Path, export_path: Path,
                  ranges_path: Path, expected_ranges_sha256: str) -> dict[str, Any]:
    """Validate one registry-identified raw job and report its LQR data windows."""
    data = source_path.read_bytes()
    source_sha = sha256(data)
    fingerprint = str(record.get("fingerprint", "")).upper()
    if not fingerprint or len(data) != record.get("size") or fnv1a64(data) != fingerprint:
        raise AuditError(f"raw SPU identity size/FNV mismatch for {fingerprint or source_path.name}")
    expected_source_sha = str(record.get("sha256", "")).lower()
    if expected_source_sha and source_sha != expected_source_sha:
        raise AuditError(f"raw SPU SHA-256 mismatch for {fingerprint}")

    export_bytes = export_path.read_bytes()
    export = json.loads(export_bytes)
    export_sha = sha256(export_bytes)
    if (export.get("schema") != "lbpk.ghidra-spu-structure.v1"
            or str(export.get("fingerprint", "")).upper() != fingerprint
            or str(export.get("source_sha256", "")).lower() != source_sha):
        raise AuditError(f"saved Ghidra export is stale or mismatched for {fingerprint}")
    rows = export.get("instructions")
    if not isinstance(rows, list):
        raise AuditError(f"saved Ghidra export lacks instructions for {fingerprint}")

    body_ranges = _parse_ranges(ranges_path)
    json_ranges = _json_body_ranges(export)
    if body_ranges != json_ranges:
        raise AuditError(f"saved Ghidra range TSV disagrees with export bodies for {fingerprint}")
    ranges_sha = sha256(ranges_path.read_bytes())
    if ranges_sha != expected_ranges_sha256:
        raise AuditError(f"saved Ghidra range TSV hash mismatch for {fingerprint}")

    by_pc: dict[int, tuple[int, bytes, str, str]] = {}
    project_by_pc = {instruction.addr: instruction for instruction in disassemble_spu(data, 0)}
    for row in rows:
        parsed = _parse_instruction_row(row, data)
        if parsed[0] in by_pc:
            raise AuditError(f"duplicate saved Ghidra instruction at 0x{parsed[0]:04X}")
        by_pc[parsed[0]] = parsed

    lqr_refs: dict[int, list[int]] = {}
    direct_targets: set[int] = set()
    indirect_sites = 0
    for pc, (_pc, raw_bytes, mnemonic, operands) in by_pc.items():
        decoded = project_by_pc.get(pc)
        if mnemonic == "lqr":
            if not _contains(body_ranges, pc, pc + 4):
                raise AuditError(f"LQR source is outside saved Ghidra function bodies at 0x{pc:04X}")
            if decoded is None or decoded.mnemonic != "lqr" or decoded.raw.to_bytes(4, "big") != raw_bytes:
                raise AuditError(f"project decoder does not agree on LQR source bytes at 0x{pc:04X}")
            raw_word = int.from_bytes(raw_bytes, "big")
            target = decode_lqr_target(raw_word, pc)
            text_register, text_target = _instruction_text_lqr_operands(operands, pc)
            project_register, project_target = _project_lqr_operands(decoded)
            encoded_register = raw_word & 0x7F
            if (text_register != encoded_register or project_register != encoded_register
                    or text_target != target or project_target != target):
                raise AuditError(f"LQR byte, project decode, and Ghidra text disagree at 0x{pc:04X}")
            lqr_refs.setdefault(target, []).append(pc)
        elif mnemonic in DIRECT_BRANCHES:
            if decoded is not None and decoded.mnemonic == mnemonic and decoded.raw.to_bytes(4, "big") == raw_bytes:
                target = direct_branch_target(decoded)
                if target is not None:
                    direct_targets.add(target)
        elif mnemonic in INDIRECT_BRANCHES and _contains(body_ranges, pc, pc + 4):
            indirect_sites += 1

    instruction_ranges = [(pc, pc + 4) for pc in by_pc]
    branch_targets = sorted(direct_targets)
    accepted_windows: list[tuple[int, int]] = []
    window_rows: list[dict[str, Any]] = []
    body_overlap_bytes = instruction_overlap_bytes = branch_overlap_bytes = 0
    all_window_bytes: set[int] = set()
    literal_read_bytes_outside_saved_code_evidence: set[int] = set()
    for target, sources in sorted(lqr_refs.items()):
        start, end = _literal_window(target)
        all_window_bytes.update(range(start, end))
        reasons: list[str] = []
        if target % QUADWORD_BYTES:
            reasons.append("unaligned_target")
        if end > len(data):
            reasons.append("target_window_outside_raw_blob")
        body_overlap = _overlap_bytes(body_ranges, start, end)
        instruction_overlap = _overlap_bytes(instruction_ranges, start, end)
        target_overlaps = [value for value in branch_targets if start <= value < end]
        branch_overlap = len(target_overlaps) * 4
        body_overlap_bytes += body_overlap
        instruction_overlap_bytes += instruction_overlap
        branch_overlap_bytes += branch_overlap
        if body_overlap:
            reasons.append("overlaps_saved_function_body")
        if instruction_overlap:
            reasons.append("overlaps_saved_ghidra_instruction")
        if target_overlaps:
            reasons.append("overlaps_resolved_direct_branch_target")
        if not reasons:
            accepted_windows.append((start, end))
            literal_read_bytes_outside_saved_code_evidence.update(range(start, end))
        window_rows.append({
            "address": f"0x{start:04X}",
            "end_exclusive": f"0x{end:04X}",
            "width_bytes": QUADWORD_BYTES,
            "read_instruction_count": len(sources),
            "read_instruction_addresses": [f"0x{pc:04X}" for pc in sorted(sources)],
            "saved_body_overlap_bytes": body_overlap,
            "saved_ghidra_instruction_overlap_bytes": instruction_overlap,
            "direct_branch_target_overlap_addresses": [f"0x{value:04X}" for value in target_overlaps],
            "direct_branch_target_overlap_bytes": branch_overlap,
            "counted_as_literal_read_bytes_outside_saved_code_evidence": not reasons,
            "rejection_reasons": reasons,
        })

    return {
        "fingerprint": fingerprint,
        "image_id": record.get("image_id"),
        "size_bytes": len(data),
        "source_sha256": source_sha,
        "ghidra_export_sha256": export_sha,
        "saved_ranges_sha256": ranges_sha,
        "ghidra_export_file": export_path.name,
        "saved_ranges_file": ranges_path.name,
        "saved_function_body_bytes": sum(end - start for start, end in body_ranges),
        "saved_ghidra_instruction_count": len(by_pc),
        "lqr_instruction_references": sum(map(len, lqr_refs.values())),
        "unique_literal_quadwords": len(lqr_refs),
        "literal_read_window_bytes": len(all_window_bytes),
        "accepted_literal_windows": len(accepted_windows),
        "saved_body_overlap_bytes": body_overlap_bytes,
        "saved_ghidra_instruction_overlap_bytes": instruction_overlap_bytes,
        "direct_branch_target_overlap_bytes": branch_overlap_bytes,
        "direct_branch_target_overlap_addresses": [
            f"0x{target:04X}" for target in branch_targets
            if any(literal_start <= target < literal_start + QUADWORD_BYTES
                   for literal_start in lqr_refs)
        ],
        "unresolved_indirect_branch_sites_in_saved_bodies": indirect_sites,
        "literal_data_read_bytes_outside_saved_code_evidence": len(
            literal_read_bytes_outside_saved_code_evidence),
        "literal_windows": window_rows,
        "interpretation": (
            "Each accepted window is an exact 16-byte local-store read target of one or more saved, "
            "body-owned LQR instructions. This is literal-data reference evidence only; it does not "
            "prove the bytes can never be executed or are semantically understood. Direct-branch "
            "overlaps are reported and excluded from the literal-read byte total. Unresolved indirect "
            "flow remains a limitation; no exclusive code-free/data classification is made."
        ),
    }


def build_report(root: Path, registry_path: Path, ghidra_directory: Path,
                 ranges_directory: Path, raw_unknown_audit_path: Path) -> dict[str, Any]:
    root = root.resolve()
    registry_path = registry_path.resolve()
    ghidra_directory = ghidra_directory.resolve()
    ranges_directory = ranges_directory.resolve()
    raw_unknown_audit_path = raw_unknown_audit_path.resolve()
    if not registry_path.is_relative_to(root):
        raise AuditError("SPU registry must be inside the repository root")
    registry_bytes = registry_path.read_bytes()
    registry_sha = sha256(registry_bytes)
    registry = json.loads(registry_bytes)
    unknown_bytes = raw_unknown_audit_path.read_bytes()
    unknown_audit = json.loads(unknown_bytes)
    if (unknown_audit.get("schema") != "lbpk.spu-raw-unknown-word-audit.v1"
            or unknown_audit.get("inputs", {}).get("registry_sha256") != registry_sha):
        raise AuditError("raw unknown-word audit is stale against the SPU registry")
    unknown_images = {str(row.get("fingerprint", "")).upper(): row
                      for row in unknown_audit.get("images", []) if isinstance(row, dict)}
    if not isinstance(registry.get("programs"), list):
        raise AuditError("SPU registry has no programs array")

    rows = []
    for record in registry["programs"]:
        if not isinstance(record, dict) or record.get("kind") != "raw_job":
            continue
        fingerprint = str(record.get("fingerprint", "")).upper()
        source_path = (root / str(record.get("source", ""))).resolve()
        export_path = ghidra_directory / f"{fingerprint}.json"
        ranges_path = ranges_directory / f"{fingerprint}.tsv"
        if (not source_path.is_relative_to(root) or not source_path.is_file()
                or not export_path.is_file() or not ranges_path.is_file()):
            raise AuditError(f"missing or out-of-root source/export/ranges for {fingerprint}")
        audit_row = unknown_images.get(fingerprint)
        if audit_row is None:
            raise AuditError(f"raw unknown-word audit lacks {fingerprint}")
        if (audit_row.get("sha256") != sha256(source_path.read_bytes())
                or audit_row.get("saved_ranges_sha256") != sha256(ranges_path.read_bytes())):
            raise AuditError(f"raw unknown-word audit hash pins are stale for {fingerprint}")
        rows.append(analyze_image(
            record, source_path, export_path, ranges_path,
            str(audit_row["saved_ranges_sha256"]),
        ))

    if not rows:
        raise AuditError("SPU registry contains no raw jobs")
    total = {
        "raw_job_images": len(rows),
        "raw_jobs_with_lqr_references": sum(row["lqr_instruction_references"] > 0 for row in rows),
        "lqr_instruction_references": sum(row["lqr_instruction_references"] for row in rows),
        "unique_literal_quadwords_per_image": sum(row["unique_literal_quadwords"] for row in rows),
        "literal_read_window_bytes_per_image": sum(row["literal_read_window_bytes"] for row in rows),
        "saved_body_overlap_bytes": sum(row["saved_body_overlap_bytes"] for row in rows),
        "saved_ghidra_instruction_overlap_bytes": sum(
            row["saved_ghidra_instruction_overlap_bytes"] for row in rows),
        "direct_branch_target_overlap_bytes": sum(
            row["direct_branch_target_overlap_bytes"] for row in rows),
        "unresolved_indirect_branch_sites_in_saved_bodies": sum(
            row["unresolved_indirect_branch_sites_in_saved_bodies"] for row in rows),
        "literal_data_read_bytes_outside_saved_code_evidence": sum(
            row["literal_data_read_bytes_outside_saved_code_evidence"] for row in rows),
    }
    return {
        "schema": SCHEMA,
        "inputs": {
            "registry_sha256": registry_sha,
            "raw_unknown_word_audit_sha256": sha256(unknown_bytes),
            "spu_disassembler_sha256": sha256((ROOT / "ps3recomp/tools/spu_disasm.py").read_bytes()),
            "audit_script_sha256": sha256(Path(__file__).read_bytes()),
            "ghidra_export_directory": ghidra_directory.relative_to(root).as_posix(),
            "saved_ranges_directory": ranges_directory.relative_to(root).as_posix(),
        },
        "summary": total,
        "images": sorted(rows, key=lambda row: row["fingerprint"]),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--registry", type=Path, default=ROOT / "registry/spu.json")
    parser.add_argument("--ghidra-directory", type=Path,
                        default=ROOT / "build/private/ghidra_spu_raw_analyzed_20261208")
    parser.add_argument("--ranges-directory", type=Path,
                        default=ROOT / "build/private/spu_ranges_regenerated_20261207b/ranges")
    parser.add_argument("--raw-unknown-audit", type=Path,
                        default=ROOT / "build/private/spu_raw_unknown_word_audit.json")
    parser.add_argument("--output", type=Path,
                        default=ROOT / "build/private/spu_literal_data_audit.json")
    args = parser.parse_args(argv)
    output = args.output.resolve()
    private = (args.root.resolve() / "build/private").resolve()
    if not output.is_relative_to(private):
        parser.error("game-derived report must be written under build/private")
    try:
        report = build_report(args.root, args.registry, args.ghidra_directory,
                              args.ranges_directory, args.raw_unknown_audit)
    except (AuditError, OSError, json.JSONDecodeError) as exc:
        parser.error(str(exc))
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(report["summary"], sort_keys=True))
    print(f"Private report: {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
