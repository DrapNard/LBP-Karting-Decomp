#!/usr/bin/env python3
"""Validate all-roots SPU ELF instructions that fall outside saved Ghidra bodies.

This keeps CFG-reached fragments separate from saved function bodies and does
not promote them to function boundaries. Every listed word is checked against
the hash-pinned ELF, an executable ELF section, saved Ghidra ranges, and the
project SPU decoder. The underlying Ghidra CFG report remains the reachability
source; this audit validates its identities and byte-level scope.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ps3recomp" / "tools"))
sys.path.insert(0, str(ROOT / "tools"))
from spu_disasm import disassemble_spu  # noqa: E402
from verify_spu_decode import parse_elf32_be_exec_sections  # noqa: E402

SCHEMA = "lbpk.spu-all-roots-unowned-instruction-audit.v1"


class AuditError(ValueError):
    pass


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_ranges(path: Path) -> list[tuple[int, int]]:
    rows = []
    with path.open(newline="", encoding="utf-8") as stream:
        reader = csv.DictReader(stream, delimiter="\t")
        if not reader.fieldnames or not {"entry_exec", "range_min", "range_max"}.issubset(reader.fieldnames):
            raise AuditError(f"unexpected Ghidra range TSV header: {path}")
        for row in reader:
            if row["entry_exec"] != "1":
                continue
            try:
                lo, hi = int(row["range_min"], 16), int(row["range_max"], 16) + 1
            except (TypeError, ValueError) as exc:
                raise AuditError(f"malformed Ghidra function range in {path}") from exc
            if lo < 0 or lo % 4 or hi <= lo or hi % 4:
                raise AuditError(f"invalid Ghidra function range in {path}")
            rows.append((lo, hi))
    merged = []
    for lo, hi in sorted(rows):
        if merged and lo < merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
        else:
            merged.append((lo, hi))
    return merged


def in_ranges(ranges: list[tuple[int, int]], address: int) -> bool:
    return any(lo <= address < hi for lo, hi in ranges)


def decode_at(sections: list[dict[str, Any]], address: int) -> bool:
    for section in sections:
        start = section["address"]
        end = start + section["size_bytes"]
        if start <= address and address + 4 <= end:
            offset = address - start
            decoded = disassemble_spu(section["data"][offset:offset + 4], address)
            return (len(decoded) == 1 and decoded[0].addr == address
                    and decoded[0].mnemonic != ".word")
    return False


def build_report(root: Path, cfg_path: Path, manifest_path: Path,
                 registry_path: Path, pointer_tables_path: Path,
                 bounded_tables_path: Path, bounded_cfg_path: Path,
                 code_initialized_path: Path, candidate_cfg_path: Path,
                 direct_flow_path: Path) -> dict[str, Any]:
    root = root.resolve()
    cfg_path, manifest_path, registry_path = map(Path.resolve,
                                                 (cfg_path, manifest_path, registry_path))
    cfg_bytes, manifest_bytes, registry_bytes = (cfg_path.read_bytes(), manifest_path.read_bytes(),
                                                  registry_path.read_bytes())
    cfg, manifest, registry = map(json.loads, (cfg_bytes, manifest_bytes, registry_bytes))
    candidate_bytes = candidate_cfg_path.read_bytes()
    candidate_cfg = json.loads(candidate_bytes)
    direct_bytes = direct_flow_path.read_bytes()
    direct_report = json.loads(direct_bytes)
    if cfg.get("schema") != "lbpk.spu-entry-cfg-coverage.v1":
        raise AuditError("unsupported all-roots SPU CFG report")
    settings, inputs = cfg.get("settings", {}), cfg.get("inputs", {})
    if (settings.get("all_function_roots") is not True
            or settings.get("all_raw_function_roots_overapproximation") is not False
            or settings.get("function_pointer_table_roots") is not True
            or settings.get("bounded_indirect_table_roots") is not True
            or settings.get("code_initialized_indirect_call_roots") is not True):
        raise AuditError("CFG roots do not match the verified all-roots ELF policy")
    expected_hashes = {
        "range_manifest_sha256": sha256(manifest_bytes),
        "registry_sha256": sha256(registry_bytes),
        "function_pointer_tables_report_sha256": sha256(pointer_tables_path.read_bytes()),
        "bounded_indirect_tables_report_sha256": sha256(bounded_tables_path.read_bytes()),
        "bounded_indirect_tables_source_cfg_sha256": sha256(bounded_cfg_path.read_bytes()),
        "code_initialized_indirect_calls_report_sha256": sha256(code_initialized_path.read_bytes()),
    }
    if any(inputs.get(key) != value for key, value in expected_hashes.items()):
        raise AuditError("all-roots CFG is stale against its ELF root provenance or range manifest")
    if manifest.get("registry_sha256") != expected_hashes["registry_sha256"]:
        raise AuditError("Ghidra range manifest is stale against the SPU registry")
    if (candidate_cfg.get("schema") != "lbpk.spu-candidate-body-cfg-closure.v1"
            or candidate_cfg.get("inputs", {}).get("all_roots_cfg_sha256") != sha256(cfg_bytes)
            or candidate_cfg.get("inputs", {}).get("registry_sha256") != expected_hashes["registry_sha256"]):
        raise AuditError("candidate CFG closure is stale or joined to a different all-roots traversal")
    if (direct_report.get("schema") != "lbpk.spu-direct-flow-target-bytes.v1"
            or direct_report.get("inputs", {}).get("all_roots_cfg_sha256") != sha256(cfg_bytes)
            or direct_report.get("inputs", {}).get("candidate_cfg_closure_sha256") != sha256(candidate_bytes)
            or direct_report.get("inputs", {}).get("range_manifest_sha256") != sha256(manifest_bytes)
            or direct_report.get("inputs", {}).get("registry_sha256") != expected_hashes["registry_sha256"]):
        raise AuditError("direct-flow byte report is stale or joined to different source evidence")

    registry_rows = {str(row.get("fingerprint", "")).upper(): row
                     for row in registry.get("programs", []) if row.get("kind") == "elf"}
    manifest_rows = {str(row.get("fingerprint", "")).upper(): row
                     for row in manifest.get("results", [])}
    cfg_rows = [row for row in cfg.get("images", []) if row.get("kind") == "elf"]
    cfg_by_fp = {str(row.get("fingerprint", "")).upper(): row for row in cfg_rows}
    direct_by_fp = {str(row.get("fingerprint", "")).upper(): row
                    for row in direct_report.get("images", [])}
    expected = set(registry_rows)
    if (len(registry_rows) != len([r for r in registry.get("programs", []) if r.get("kind") == "elf"])
            or set(manifest_rows) != set(str(r.get("fingerprint", "")).upper()
                                         for r in registry.get("programs", []))
            or set(cfg_by_fp) != expected or len(cfg_by_fp) != len(cfg_rows)
            or set(direct_by_fp) != expected):
        raise AuditError("all-roots CFG, range manifest, and ELF registry do not partition identically")

    candidate_ranges: dict[str, set[int]] = {}
    for section in ("candidates", "partial_subbodies", "branch_target_fragments",
                    "code_initialized_entry_fragments"):
        rows = candidate_cfg.get(section, [])
        if not isinstance(rows, list):
            raise AuditError(f"candidate CFG {section} rows are malformed")
        for candidate in rows:
            fingerprint = str(candidate.get("fingerprint", "")).upper()
            if fingerprint not in expected:
                raise AuditError("candidate CFG contains a non-ELF or unknown image")
            if section == "candidates" and candidate.get("cfg_closure", {}).get("closed") is not True:
                continue
            if candidate.get("image_sha256") != cfg_by_fp[fingerprint].get("source_sha256"):
                raise AuditError(f"candidate CFG image hash mismatch for {fingerprint}")
            ranges = candidate.get("ranges")
            size = candidate.get("bytes")
            if (not isinstance(ranges, list) or not ranges
                    or not isinstance(size, int) or size <= 0 or size % 4):
                raise AuditError(f"candidate CFG ranges are malformed for {fingerprint}")
            words = candidate_ranges.setdefault(fingerprint, set())
            own_words: set[int] = set()
            for interval in ranges:
                if (not isinstance(interval, list) or len(interval) != 2
                        or not all(isinstance(value, int) for value in interval)):
                    raise AuditError("candidate CFG interval is malformed")
                lo, hi = interval
                if lo < 0 or lo % 4 or hi <= lo or hi % 4:
                    raise AuditError("candidate CFG interval is unaligned or empty")
                own_words.update(range(lo, hi, 4))
            if len(own_words) * 4 != size:
                raise AuditError(f"candidate CFG range bytes disagree with candidate size for {fingerprint}")
            if words & own_words:
                raise AuditError(f"candidate CFG rows overlap for {fingerprint}")
            words.update(own_words)

    candidate_union_bytes = sum(len(words) * 4 for words in candidate_ranges.values())
    candidate_summary = candidate_cfg.get("summary", {})
    if (candidate_summary.get("supplementary_instruction_byte_union_with_code_initialized_entry_fragments")
            != candidate_union_bytes + candidate_summary.get("saved_ghidra_function_body_union_bytes", -1)):
        raise AuditError("candidate CFG ranges do not reconcile with the declared supplementary union")

    image_rows = []
    total = {
        "elf_images": len(expected), "reachable_unowned_instruction_count": 0,
        "reachable_unowned_instruction_bytes": 0, "direct_flow_target_count_in_unowned": 0,
        "unowned_instruction_words_byte_verified": 0,
        "unowned_instructions_overlapping_candidate_cfg_count": 0,
        "new_unowned_instructions_beyond_candidate_cfg_count": 0,
        "new_unowned_instruction_bytes_beyond_candidate_cfg": 0,
        "function_boundaries_promoted": 0,
    }
    for fingerprint in sorted(expected):
        record, cfg_row = registry_rows[fingerprint], cfg_by_fp[fingerprint]
        manifest_row = manifest_rows[fingerprint]
        details = manifest_row.get("metrics", {})
        image_path = (root / str(record.get("source", ""))).resolve()
        ranges_path = Path(str(manifest_row.get("ranges", ""))).resolve()
        if not image_path.is_relative_to(root) or not ranges_path.is_relative_to(root / "build/private"):
            raise AuditError(f"out-of-root SPU ELF/ranges path for {fingerprint}")
        if (not image_path.is_file() or not ranges_path.is_file()
                or cfg_row.get("source_sha256") != sha256(image_path.read_bytes())
                or details.get("source_sha256") != cfg_row.get("source_sha256")
                or details.get("range_sha256") != sha256(ranges_path.read_bytes())
                or cfg_row.get("ghidra_range_sha256") != details.get("range_sha256")
                or cfg_row.get("image_id") != record.get("image_id")):
            raise AuditError(f"stale ELF or Ghidra-range identity for {fingerprint}")
        data = image_path.read_bytes()
        ranges = read_ranges(ranges_path)
        candidate_words = candidate_ranges.get(fingerprint, set())
        if any(lo <= address < hi for address in candidate_words for lo, hi in ranges):
            raise AuditError(f"candidate CFG ranges overlap saved Ghidra bodies for {fingerprint}")
        sections = parse_elf32_be_exec_sections(data)
        addresses = cfg_row.get("reachable_unowned_instruction_addresses")
        if (not isinstance(addresses, list) or addresses != sorted(set(addresses))
                or cfg_row.get("reachable_unowned_instruction_count") != len(addresses)
                or cfg_row.get("reachable_bytes_outside_saved_function_bodies") != len(addresses) * 4
                or cfg_row.get("missing_instruction_count") != 0
                or cfg_row.get("local_decoder_unknown_reachable_instruction_count") != 0
                or cfg_row.get("instruction_cap_reached") is not False
                or cfg_row.get("out_of_scope_target_count") != 0):
            raise AuditError(f"invalid or incomplete all-roots CFG evidence for {fingerprint}")
        for address in addresses:
            if (not isinstance(address, int) or isinstance(address, bool) or address % 4
                    or address < 0 or in_ranges(ranges, address) or not decode_at(sections, address)):
                raise AuditError(f"all-roots unowned word fails range/ELF/decode checks at {fingerprint}:{address}")
        direct_targets = set()
        flow_targets = cfg_row.get("direct_flow_targets", {})
        for kind in ("call", "branch"):
            for target_class in ("exact_entry", "inside_body_nonentry", "outside_body"):
                targets = flow_targets.get(kind, {}).get(target_class, [])
                if not isinstance(targets, list):
                    raise AuditError(f"malformed CFG {kind} target list for {fingerprint}")
                direct_targets.update(targets)
        direct_overlap = len(set(addresses) & direct_targets)
        candidate_overlap = len(set(addresses) & candidate_words)
        new_unowned = len(addresses) - candidate_overlap
        direct_row = direct_by_fp[fingerprint]
        new_addresses = sorted(set(addresses) - candidate_words)
        if (direct_row.get("source_sha256") != cfg_row.get("source_sha256")
                or direct_row.get("saved_ghidra_range_sha256") != cfg_row.get("ghidra_range_sha256")
                or direct_row.get("reachable_unowned_instruction_count") != len(addresses)
                or direct_row.get("reachable_unowned_instruction_bytes") != len(addresses) * 4
                or direct_row.get("reachable_unowned_already_covered_by_candidate_cfg_ranges_bytes")
                   != candidate_overlap * 4
                or direct_row.get("reachable_unowned_new_supplemental_instruction_bytes") != new_unowned * 4
                or direct_row.get("new_reachable_unowned_instruction_addresses") != new_addresses):
            raise AuditError(f"direct-flow byte report disagrees with all-roots address union for {fingerprint}")
        row = {
            "fingerprint": fingerprint,
            "image_id": record.get("image_id"),
            "source_sha256": cfg_row["source_sha256"],
            "reachable_unowned_instruction_count": len(addresses),
            "reachable_unowned_instruction_bytes": len(addresses) * 4,
            "direct_flow_target_count_in_unowned": direct_overlap,
            "unowned_instruction_words_byte_verified": len(addresses),
            "unowned_instructions_overlapping_candidate_cfg_count": candidate_overlap,
            "new_unowned_instructions_beyond_candidate_cfg_count": new_unowned,
            "new_unowned_instruction_bytes_beyond_candidate_cfg": new_unowned * 4,
        }
        image_rows.append(row)
        for key in total:
            if key == "elf_images" or key == "function_boundaries_promoted":
                continue
            total[key] += row[key]

    declared = cfg.get("summary", {}).get("by_kind", {}).get("elf", {})
    direct_summary = direct_report.get("summary", {})
    if (declared.get("images") != total["elf_images"]
            or declared.get("reachable_unowned_instruction_count") != total["reachable_unowned_instruction_count"]
            or declared.get("reachable_bytes_outside_saved_function_bodies")
               != total["reachable_unowned_instruction_bytes"]
            or direct_summary.get("reachable_unowned_instruction_bytes")
               != total["reachable_unowned_instruction_bytes"]
            or direct_summary.get("reachable_unowned_new_supplemental_instruction_bytes")
               != total["new_unowned_instruction_bytes_beyond_candidate_cfg"]
            or direct_summary.get("outside_saved_body_direct_flow_target_instruction_count")
               != total["direct_flow_target_count_in_unowned"]):
        raise AuditError("all-roots ELF CFG aggregate does not reconcile with rows")
    candidate_union = candidate_summary[
        "supplementary_instruction_byte_union_with_code_initialized_entry_fragments"]
    total["candidate_cfg_instruction_union_bytes"] = candidate_union
    total["candidate_cfg_plus_all_roots_new_instruction_bytes"] = (
        candidate_union + total["new_unowned_instruction_bytes_beyond_candidate_cfg"])
    return {
        "schema": SCHEMA,
        "inputs": {
            "all_roots_cfg_sha256": sha256(cfg_bytes),
            "range_manifest_sha256": sha256(manifest_bytes),
            "registry_sha256": sha256(registry_bytes),
            "pointer_tables_sha256": expected_hashes["function_pointer_tables_report_sha256"],
            "bounded_tables_sha256": expected_hashes["bounded_indirect_tables_report_sha256"],
            "bounded_tables_cfg_sha256": expected_hashes["bounded_indirect_tables_source_cfg_sha256"],
            "code_initialized_calls_sha256": expected_hashes["code_initialized_indirect_calls_report_sha256"],
            "candidate_cfg_closure_sha256": sha256(candidate_bytes),
            "direct_flow_target_bytes_sha256": sha256(direct_bytes),
            "validator_sha256": sha256(Path(__file__).read_bytes()),
        },
        "summary": total,
        "images": image_rows,
        "interpretation": (
            "Unique all-roots CFG-reached instructions outside saved Ghidra ELF function bodies. "
            "Words match file-backed executable bytes and decode locally; CFG reachability is preserved "
            "as candidate instruction evidence only. No function boundary or semantic code/data claim is made."
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--cfg", type=Path, default=ROOT / "build/private/spu_all_saved_roots_codeinit_cfg_20261208.json")
    parser.add_argument("--range-manifest", type=Path, default=ROOT / "build/private/spu_ranges_regenerated_20261207b/manifest.json")
    parser.add_argument("--registry", type=Path, default=ROOT / "registry/spu.json")
    parser.add_argument("--pointer-tables", type=Path, default=ROOT / "build/private/spu_function_pointer_tables_regenerated_20261207b.json")
    parser.add_argument("--bounded-tables", type=Path, default=ROOT / "build/private/spu_bounded_indirect_tables_rebuilt_20261208.json")
    parser.add_argument("--bounded-cfg", type=Path, default=ROOT / "build/private/spu_all_saved_roots_pointer_cfg_rebuilt_20261208.json")
    parser.add_argument("--code-initialized-calls", type=Path, default=ROOT / "build/private/spu_code_initialized_indirect_calls_alias_scan_current.json")
    parser.add_argument("--candidate-cfg-closure", type=Path, default=ROOT / "build/private/spu_ranges_regenerated_20261207b/derived/candidate_cfg_closure_codeinit_fragments.json")
    parser.add_argument("--direct-flow-target-bytes", type=Path, default=ROOT / "build/private/spu_ranges_regenerated_20261207b/derived/direct_flow_target_bytes_codeinit_fragments.json")
    parser.add_argument("--output", type=Path, default=ROOT / "build/private/spu_all_roots_unowned_audit.json")
    args = parser.parse_args()
    output = args.output.resolve()
    if not output.is_relative_to(ROOT / "build/private"):
        parser.error("game-derived report must be written under build/private")
    try:
        report = build_report(ROOT, args.cfg, args.range_manifest, args.registry,
                              args.pointer_tables, args.bounded_tables, args.bounded_cfg,
                              args.code_initialized_calls, args.candidate_cfg_closure,
                              args.direct_flow_target_bytes)
    except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
        parser.error(str(exc))
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(report["summary"], sort_keys=True))
    print(f"Private report: {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
