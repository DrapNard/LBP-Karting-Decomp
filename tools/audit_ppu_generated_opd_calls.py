#!/usr/bin/env python3
"""Cross-check generated PPU direct calls against OPD and saved Ghidra ranges.

Generated mid-function wrappers and their textual references are not treated as
function-boundary evidence. A row is considered a verified call observation
only when an OPD-start wrapper emits a direct call, the corresponding PPC
instruction in the ELF is a linked relative/absolute branch to that target,
and the callsite is inside a saved Ghidra function body.

The generated sources are streamed line by line; reports contain counts and
hashes only and should be written under build/private.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from bisect import bisect_right
from collections import Counter
from pathlib import Path

DEF_RE = re.compile(rb"^\s*void\s+func_([0-9A-Fa-f]{8})\s*\(\s*ppu_context\s*\*\s*ctx\s*\)")
CALL_RE = re.compile(
    rb"ctx->lr\s*=\s*0x([0-9A-Fa-f]{1,16})\s*;\s*"
    rb"func_([0-9A-Fa-f]{8})\s*\(\s*ctx\s*\)\s*;\s*DRAIN_TRAMPOLINE\s*\(\s*ctx\s*\)"
)
TRAMP_RE = re.compile(rb"g_trampoline_fn\s*=\s*[^;]*?func_([0-9A-Fa-f]{8})")


def _addr(value) -> int:
    return int(str(value), 0)


def map_vaddr(segments: list[dict[str, int]], address: int) -> int | None:
    matches = [s for s in segments if s.get("flags", 1) & 1
               and s["vaddr"] <= address < s["vaddr"] + s["filesz"]]
    if len(matches) != 1:
        return None
    s = matches[0]
    return s["offset"] + address - s["vaddr"]


def decode_linked_branch_target(word: int, pc: int) -> int | None:
    """Return the target for PPC b/bl only; reject other instruction classes."""
    if word >> 26 != 18 or not (word & 1):
        return None
    displacement = word & 0x03FFFFFC
    if displacement & 0x02000000:
        displacement -= 0x04000000
    return displacement if (word & 2) else (pc + displacement)


def scan_sources(directory: Path, opd_starts: set[int], candidate_starts: set[int],
                 ghidra_ranges: list[tuple[int, int, int]], elf: bytes,
                 segments: list[dict[str, int]]) -> dict:
    """Stream generated files and validate calls using source PC from emitted LR."""
    files = sorted(directory.glob("ppu_recomp_*.cpp"))
    digest_all = hashlib.sha256()
    source_bytes = 0
    definitions = Counter()
    direct_opd_sites = Counter()
    validated_sites = Counter()
    validated_targets = Counter()
    exact_source_function_body = Counter()
    trampoline_refs_from_opd = Counter()
    invalid_direct_reasons = Counter()
    verified_generated_only_calls = []
    source_set = {start for start, _, _ in ghidra_ranges}
    sorted_ranges = sorted(ghidra_ranges)
    range_starts = [r[0] for r in sorted_ranges]

    def ranges_covering(address: int):
        index = bisect_right(range_starts, address) - 1
        while index >= 0 and sorted_ranges[index][1] > address:
            yield sorted_ranges[index]
            index -= 1

    for path in files:
        file_digest = hashlib.sha256()
        current = None
        with path.open("rb") as stream:
            for line in stream:
                file_digest.update(line)
                definition = DEF_RE.match(line)
                if definition:
                    address = int(definition.group(1), 16)
                    current = address if address in opd_starts else None
                    definitions[address] += 1
                    continue
                if current is not None:
                    trampoline_refs_from_opd.update(
                        int(m.group(1), 16) for m in TRAMP_RE.finditer(line))
                if current is not None:
                    for match in CALL_RE.finditer(line):
                        next_pc = int(match.group(1), 16)
                        target = int(match.group(2), 16)
                        pc = next_pc - 4
                        direct_opd_sites[(current, target)] += 1
                        if pc & 3:
                            invalid_direct_reasons["unaligned_callsite"] += 1
                            continue
                        # The site must be covered by at least one exact saved Ghidra body.
                        covering = list(ranges_covering(pc))
                        if not covering:
                            invalid_direct_reasons["callsite_outside_ghidra_body"] += 1
                            continue
                        offset = map_vaddr(segments, pc)
                        if offset is None or offset + 4 > len(elf):
                            invalid_direct_reasons["callsite_not_file_backed_executable"] += 1
                            continue
                        word = int.from_bytes(elf[offset:offset + 4], "big")
                        decoded_target = decode_linked_branch_target(word, pc)
                        if decoded_target is None:
                            invalid_direct_reasons["elf_instruction_not_linked_branch"] += 1
                            continue
                        if decoded_target != target:
                            invalid_direct_reasons["generated_target_disagrees_with_elf"] += 1
                            continue
                        validated_sites[(current, pc, target)] += 1
                        validated_targets[target] += 1
                        if any(start == current and start <= pc < end
                               for start, end, _ in covering):
                            exact_source_function_body[target] += 1
                        if target in candidate_starts:
                            verified_generated_only_calls.append({
                                "source_opd_start": f"0x{current:08X}",
                                "source_pc": f"0x{pc:08X}",
                                "target": f"0x{target:08X}",
                                "elf_instruction_word": f"0x{word:08X}",
                                "same_start_ghidra_body": any(
                                    start == current and start <= pc < end
                                    for start, end, _ in covering),
                                "covering_ghidra_body_starts": [
                                    f"0x{start:08X}" for start, _, start in covering],
                            })
                if current is not None and line.startswith(b"}"):
                    current = None
        file_digest_bytes = file_digest.digest()
        source_bytes += path.stat().st_size
        digest_all.update(path.name.encode("utf-8") + b"\0" + file_digest_bytes)

    # Distinguish references whose targets lie within a Ghidra body, without
    # mistaking them for boundaries. `inside` means body containment only.
    target_body_contains = Counter()
    for target, count in validated_targets.items():
        if next(ranges_covering(target), None) is not None:
            target_body_contains[target] = count

    return {
        "file_count": len(files),
        "source_bytes_scanned": source_bytes,
        "source_set_sha256": digest_all.hexdigest(),
        "unique_generated_definitions": len(definitions),
        "opd_starts_with_generated_definition": sum(
            definitions.get(start, 0) == 1 for start in opd_starts),
        "opd_direct_call_sites": sum(direct_opd_sites.values()),
        "opd_direct_call_site_pairs": len(direct_opd_sites),
        "machine_validated_opd_call_sites": sum(validated_sites.values()),
        "machine_validated_opd_call_site_pairs": len(validated_sites),
        "machine_validated_unique_targets": len(validated_targets),
        "machine_validated_targets_without_ghidra_start": sum(
            target not in source_set for target in validated_targets),
        "machine_validated_unique_targets_inside_a_ghidra_body": len(target_body_contains),
        "machine_validated_unique_targets_outside_ghidra_bodies": sum(
            next(ranges_covering(target), None) is None
            for target in validated_targets),
        "machine_validated_opd_call_sites_whose_target_is_generated_only": sum(
            count for target, count in validated_targets.items() if target in candidate_starts),
        "machine_validated_targets_generated_only": len(
            set(validated_targets) & candidate_starts),
        "machine_validated_targets_at_ghidra_body_start": sum(
            target in source_set for target in validated_targets),
        "machine_validated_opd_sites_inside_same_start_ghidra_body": sum(exact_source_function_body.values()),
        "opd_branch_trampoline_reference_occurrences": sum(trampoline_refs_from_opd.values()),
        "opd_branch_trampoline_unique_targets": len(trampoline_refs_from_opd),
        "opd_branch_trampoline_targets_generated_only": len(
            set(trampoline_refs_from_opd) & candidate_starts),
        "invalid_direct_call_reasons": dict(sorted(invalid_direct_reasons.items())),
        "verified_generated_only_calls": sorted(
            verified_generated_only_calls,
            key=lambda row: (int(row["target"], 16), int(row["source_pc"], 16))),
        "interpretation": (
            "Machine-validated calls establish a linked branch from an OPD-start generated wrapper "
            "to an address. The target may be a mid-function entry; this does not establish a new "
            "function boundary. Branch-trampoline references have no emitted source-PC annotation "
            "and are reported as textual references only."
        ),
    }


def build_report(inventory: dict, ghidra_rows: list[dict], opd_rows: list[dict],
                 directory: Path, elf: bytes, segments: list[dict[str, int]]) -> dict:
    ghidra_ranges = []
    for row in ghidra_rows:
        start = _addr(row.get("start", row.get("addr")))
        if row.get("end") is not None:
            end = _addr(row["end"])
        else:
            size = row.get("size_bytes", row.get("range_bytes"))
            if size is None:
                continue
            end = start + int(size)
        if end > start:
            ghidra_ranges.append((start, end, start))
    ghidra_starts = {start for start, _, _ in ghidra_ranges}
    generated_starts = {_addr(row["address"]) for row in inventory.get("ppu_functions", [])
                        if row.get("generated_definition") is True}
    candidates = generated_starts - ghidra_starts
    opd_starts = {_addr(row.get("start", row.get("address"))) for row in opd_rows}
    scan = scan_sources(directory, opd_starts, candidates, ghidra_ranges, elf, segments)
    return {
        "schema": "lbpk.ppu-generated-opd-call-crosscheck.v1",
        "coverage": {
            "generated_starts_without_ghidra_range": len(candidates),
            "opd_confirmed_starts": len(opd_starts),
            "exact_ghidra_ranges": len(ghidra_ranges),
        },
        "generated_source_scan": scan,
        "limits": [
            "A validated direct call target is a control-flow destination, not proof of a function boundary.",
            "Only linked PPC branch instructions whose source PC is recoverable from the emitted LR assignment are machine-validated.",
            "Branch trampolines lack a source-PC annotation and remain textual candidates.",
            "The saved Ghidra export contains function body start/end ranges but no instruction listing in this report path.",
        ],
    }


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(root / "tools"))
    from sweep_ghidra_unclassified import parse_load_segments

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", type=Path, default=root / "build/analysis/code_inventory.json")
    parser.add_argument("--ghidra-functions", type=Path, default=root / "build/analysis/lifter-map/ghidra_functions.json")
    parser.add_argument("--opd-functions", type=Path, default=root / "out/EBOOT.functions.json")
    parser.add_argument("--elf", type=Path, default=root / "game/USRDIR/EBOOT.elf")
    parser.add_argument("--generated-dir", type=Path, default=root / "generated/ppu")
    parser.add_argument("--output", type=Path, default=root / "build/private/ppu_generated_opd_call_crosscheck.json")
    args = parser.parse_args()
    output = args.output.resolve()
    if (root / "build/private").resolve() not in output.parents:
        parser.error("game-derived report must be written under build/private")
    inventory = json.loads(args.inventory.read_text())
    ghidra = json.loads(args.ghidra_functions.read_text())
    opd = json.loads(args.opd_functions.read_text())
    elf = args.elf.read_bytes()
    report = build_report(inventory, ghidra, opd, args.generated_dir, elf, parse_load_segments(elf))
    report["input_hashes"] = {
        "inventory_sha256": hashlib.sha256(args.inventory.read_bytes()).hexdigest(),
        "ghidra_functions_sha256": hashlib.sha256(args.ghidra_functions.read_bytes()).hexdigest(),
        "opd_functions_sha256": hashlib.sha256(args.opd_functions.read_bytes()).hexdigest(),
        "elf_sha256": hashlib.sha256(elf).hexdigest(),
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"output": str(output), **report["coverage"], **report["generated_source_scan"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
