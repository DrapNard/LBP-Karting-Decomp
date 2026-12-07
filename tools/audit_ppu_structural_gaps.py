#!/usr/bin/env python3
"""Measure gaps between saved PPU Ghidra ranges and generated definitions.

This is a reconciliation report, not a function discovery oracle. A generated
C++ definition or a textual reference does not prove a guest function boundary;
Capstone decoding one word at an address does not prove code semantics.
Game-derived output is restricted to build/private.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any

ADDR_RE = re.compile(rb"func_([0-9A-Fa-f]{8})")
DEF_RE = re.compile(rb"^\s*void\s+func_([0-9A-Fa-f]{8})\s*\(\s*ppu_context\s*\*\s*ctx\s*\)")
LABEL_RE = re.compile(rb"\bloc_([0-9A-Fa-f]{8})\s*:")


def as_addr(value: Any) -> int:
    return int(str(value), 0)


def map_vaddr(segments: list[dict[str, int]], address: int) -> int | None:
    """Map a guest address to file offset only in a file-backed executable PT_LOAD."""
    matches = [s for s in segments if s["flags"] & 1
               and s["vaddr"] <= address < s["vaddr"] + s["filesz"]]
    if len(matches) != 1:
        return None
    segment = matches[0]
    return segment["offset"] + address - segment["vaddr"]


def contains_inclusive(ranges: list[tuple[int, int]], address: int) -> bool:
    lo, hi = 0, len(ranges)
    while lo < hi:
        mid = (lo + hi) // 2
        if ranges[mid][0] <= address:
            lo = mid + 1
        else:
            hi = mid
    return lo > 0 and ranges[lo - 1][0] <= address <= ranges[lo - 1][1]


def scan_generated_sources(directory: Path, candidate_addresses: set[int]) -> dict:
    """Count definitions/references without loading the multi-GB sources in memory."""
    files = sorted(directory.glob("ppu_recomp_*.cpp"))
    definitions: Counter[int] = Counter()
    occurrences: Counter[int] = Counter()
    labels: Counter[int] = Counter()
    combined = hashlib.sha256()
    total_bytes = 0
    for path in files:
        digest = hashlib.sha256()
        with path.open("rb") as source:
            for line in source:
                digest.update(line)
                definition = DEF_RE.match(line)
                if definition:
                    address = int(definition.group(1), 16)
                    if address in candidate_addresses:
                        definitions[address] += 1
                for match in ADDR_RE.finditer(line):
                    address = int(match.group(1), 16)
                    if address in candidate_addresses:
                        occurrences[address] += 1
                for match in LABEL_RE.finditer(line):
                    address = int(match.group(1), 16)
                    if address in candidate_addresses:
                        labels[address] += 1
        file_digest = digest.digest()
        total_bytes += path.stat().st_size
        combined.update(path.name.encode("utf-8") + b"\0" + file_digest)
    return {
        "file_count": len(files),
        "source_bytes_scanned": total_bytes,
        "source_set_sha256": combined.hexdigest(),
        "definitions_by_address": definitions,
        "symbol_occurrences_by_address": occurrences,
        "labels_by_address": labels,
    }


def summarize(inventory: dict, ghidra: dict, elf: bytes, segments: list[dict[str, int]],
              generated_sources: Path, listing: dict | None = None) -> dict:
    rows = inventory.get("ppu_functions", [])
    if not isinstance(rows, list):
        raise ValueError("code inventory has no ppu_functions array")
    gh_rows = ghidra.get("functions", [])
    if not isinstance(gh_rows, list):
        raise ValueError("Ghidra export has no functions array")
    by_address: dict[int, dict] = {}
    for row in rows:
        address = as_addr(row["address"])
        if address in by_address:
            raise ValueError(f"duplicate PPU inventory start 0x{address:08X}")
        by_address[address] = row
    gh_addresses = {as_addr(row["addr"]) for row in gh_rows}
    missing = {address: row for address, row in by_address.items()
               if address not in gh_addresses}
    source_scan = scan_generated_sources(generated_sources, set(by_address))

    executable_map = Counter()
    decoded = zero = nonzero_undecoded = no_file_bytes = unaligned = 0
    decoder = None
    decoder_name = "unavailable"
    try:
        from capstone import Cs, CS_ARCH_PPC, CS_MODE_64, CS_MODE_BIG_ENDIAN
        decoder = Cs(CS_ARCH_PPC, CS_MODE_64 | CS_MODE_BIG_ENDIAN)
        decoder_name = f"Capstone {getattr(__import__('capstone'), '__version__', 'unknown')}"
    except ImportError:
        pass

    listing_index = None
    generated_start_checks: Counter[str] = Counter()
    generated_start_addresses: list[int] = []
    project_decoder = None
    try:
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ps3recomp/tools"))
        from ppu_disasm import decode as project_decoder
    except ImportError:
        pass
    if listing is not None:
        if (listing.get("mode") != "existing_project_read_only_no_analysis"
                or listing.get("elf_sha256") != hashlib.sha256(elf).hexdigest()):
            raise ValueError("Ghidra listing evidence does not match the PPU ELF")
        ranges_doc = listing.get("ranges", {})
        try:
            instruction_ranges = [(int(row["start"], 0), int(row["end"], 0))
                                  for row in ranges_doc["instructions"]]
            body_ranges = [(int(row["start"], 0), int(row["end"], 0))
                           for row in ranges_doc["function_bodies"]]
            unclassified_ranges = [(int(row["start"], 0), int(row["end"], 0))
                                   for row in ranges_doc["unclassified"]]
            if any(a > b for a, b in instruction_ranges + body_ranges):
                raise ValueError("empty or reversed Ghidra ranges")
            calls = {int(value, 0) for value in listing.get("direct_targets", {}).get("calls", [])}
            branches = {int(value, 0) for value in listing.get("direct_targets", {}).get("branches", [])}
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(f"malformed Ghidra listing evidence: {exc}") from exc
        if (instruction_ranges != sorted(instruction_ranges)
                or body_ranges != sorted(body_ranges)
                or unclassified_ranges != sorted(unclassified_ranges)
                or any(instruction_ranges[i - 1][1] >= instruction_ranges[i][0]
                       for i in range(1, len(instruction_ranges)))
                or any(body_ranges[i - 1][1] >= body_ranges[i][0]
                       for i in range(1, len(body_ranges)))
                or any(unclassified_ranges[i - 1][1] >= unclassified_ranges[i][0]
                       for i in range(1, len(unclassified_ranges)))):
            raise ValueError("Ghidra listing ranges are unsorted or overlapping")
        listing_index = (instruction_ranges, body_ranges, unclassified_ranges, calls, branches)
        listing_buckets: Counter[tuple[str, str, bool, bool]] = Counter()
    else:
        listing_buckets = Counter()

    for address in missing:
        if address % 4:
            unaligned += 1
        offset = map_vaddr(segments, address)
        if offset is None or offset + 4 > len(elf):
            no_file_bytes += 1
        else:
            executable_map["mapped"] += 1
            word = elf[offset:offset + 4]
            if word == bytes(4):
                zero += 1
                word_class = "zero"
            elif decoder is not None and next(decoder.disasm(word, address, count=1), None):
                decoded += 1
                word_class = "capstone_decodable"
            elif word != bytes(4):
                nonzero_undecoded += 1
                word_class = "nonzero_undecoded"
            else:
                word_class = "unavailable"
            if (listing_index is not None and project_decoder is not None
                    and source_scan["definitions_by_address"].get(address, 0) == 1):
                _instruction_ranges, _body_ranges, unclassified_ranges, _calls, _branches = listing_index
                if contains_inclusive(unclassified_ranges, address):
                    generated_start_checks["generated_definition_start_in_unclassified"] += 1
                    try:
                        local = project_decoder(int.from_bytes(word, "big"), address)
                        project_ok = local.mnemonic not in ("???", ".word")
                    except (ValueError, KeyError, IndexError):
                        project_ok = False
                    capstone_ok = word_class == "capstone_decodable"
                    generated_start_checks["project_decoder_recognized"] += int(project_ok)
                    generated_start_checks["capstone_recognized"] += int(capstone_ok)
                    generated_start_checks["both_decoders_recognized"] += int(project_ok and capstone_ok)
                    if project_ok and capstone_ok:
                        generated_start_addresses.append(address)
        if listing_index is not None:
            instruction_ranges, body_ranges, _unclassified_ranges, calls, branches = listing_index
            listing_buckets[("instruction" if contains_inclusive(instruction_ranges, address) else "not_instruction",
                             "inside_body" if contains_inclusive(body_ranges, address) else "outside_body",
                             address in calls, address in branches, word_class)] += 1

    definitions = source_scan["definitions_by_address"]
    occurrences = source_scan["symbol_occurrences_by_address"]
    labels = source_scan["labels_by_address"]
    generated_inventory_claims = sum(row.get("generated_definition") is True
                                     for row in rows)
    generated_cpp_definitions_exactly_once = sum(definitions.get(address, 0) == 1
                                                 for address in by_address)
    label_without_function_definition = sum(
        definitions.get(address, 0) == 0 and labels.get(address, 0) > 0
        for address in by_address)
    definitions_for_missing = sum(definitions.get(address, 0) > 0 for address in missing)
    referenced_missing = sum(occurrences.get(address, 0) > definitions.get(address, 0)
                             for address in missing)
    report = {
        "schema": "lbpk.ppu-structural-gap-audit.v1",
        "coverage": {
            "inventory_function_starts": len(rows),
            "ghidra_function_ranges": len(gh_rows),
            "exact_inventory_starts_in_ghidra": len(set(by_address) & gh_addresses),
            "inventory_starts_without_ghidra_range": len(missing),
            "generated_definition_claims_in_inventory": generated_inventory_claims,
            "inventory_starts_with_exactly_one_cpp_definition": generated_cpp_definitions_exactly_once,
            "inventory_starts_represented_only_by_cpp_label": label_without_function_definition,
            "inventory_starts_without_cpp_definition_or_label": (
                len(by_address) - generated_cpp_definitions_exactly_once - label_without_function_definition),
            "missing_starts_with_generated_cpp_definition": definitions_for_missing,
            "missing_starts_with_generated_cpp_symbol_references": referenced_missing,
            "missing_starts_with_missing_or_ambiguous_definition": len(missing) - definitions_for_missing,
            "missing_starts_without_text_reference": len(missing) - referenced_missing,
            "missing_starts_without_range_size": sum(
                not row.get("range_bytes") for row in missing.values()),
        },
        "missing_start_entry_word_checks": {
            "decoder": decoder_name,
            "executable_file_backed_mapped": executable_map["mapped"],
            "no_file_backed_executable_bytes": no_file_bytes,
            "unaligned_addresses": unaligned,
            "all_zero_words": zero,
            "capstone_decodable_nonzero_words": decoded,
            "nonzero_words_not_decoded": nonzero_undecoded,
            "scope": "one 4-byte entry word only; not a function-boundary or code/data proof",
        },
        "generated_source_scan": {
            "file_count": source_scan["file_count"],
            "source_bytes_scanned": source_scan["source_bytes_scanned"],
            "source_set_sha256": source_scan["source_set_sha256"],
            "reference_semantics": "textual func_ADDR occurrences beyond declarations; may include trampolines or tables, not a direct-call graph",
        },
        "limitations": [
            "A generated definition is evidence that the lifter emitted a symbol, not proof of an original guest function boundary.",
            "Textual references can be dispatch, trampoline, or data references and are not treated as call edges.",
            "A single decodable instruction word cannot classify a full range as code or establish its size.",
            "The report does not assign semantic names, types, ownership, or dead-code status.",
        ],
    }
    if listing is not None:
        report["ghidra_listing_crosscheck"] = {
            "listing_sha256": hashlib.sha256(json.dumps(listing, sort_keys=True,
                                                        separators=(",", ":")).encode()).hexdigest(),
            "elf_sha256": listing["elf_sha256"],
            "candidate_count": len(missing),
            "evidence_buckets": [
                {"instruction_membership": key[0], "function_body_membership": key[1],
                 "direct_call_target": key[2], "direct_branch_target": key[3],
                 "entry_word_class": key[4], "count": count}
                for key, count in sorted(listing_buckets.items())],
            "interpretation": "Crosses one-word Capstone checks with saved Ghidra listing membership; this remains function-start candidate evidence.",
        }
        count = generated_start_checks["both_decoders_recognized"]
        report["generated_start_unclassified_decode_crosscheck"] = {
            "generated_definition_starts_in_ghidra_unclassified_bytes": generated_start_checks[
                "generated_definition_start_in_unclassified"],
            "starts_recognized_by_project_ppu_decoder": generated_start_checks["project_decoder_recognized"],
            "starts_recognized_by_capstone": generated_start_checks["capstone_recognized"],
            "starts_recognized_by_both_decoders": count,
            "candidate_instruction_bytes": count * 4,
            "candidate_addresses": [f"0x{address:08X}" for address in generated_start_addresses],
            "scope": "one 4-byte word at each exact generated definition start inside Ghidra-unclassified ranges",
            "interpretation": "Byte-level code-entry candidates only; not function boundaries and not added to canonical Ghidra instruction coverage.",
        }
    return report


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(root / "tools"))
    from sweep_ghidra_unclassified import parse_load_segments

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ppu-inventory", type=Path,
                        default=root / "build/analysis/code_inventory.json")
    parser.add_argument("--ghidra-functions", type=Path,
                        default=root / "build/analysis/ghidra-ppu-export/function_inventory.json")
    parser.add_argument("--elf", type=Path, default=root / "game/USRDIR/EBOOT.elf")
    parser.add_argument("--generated-dir", type=Path, default=root / "generated/ppu")
    parser.add_argument("--ghidra-listing", type=Path,
                        help="optional exact instruction/body range export from the same saved Ghidra project")
    parser.add_argument("--rizin", help="optional Rizin executable for independent generated-entry byte checks")
    parser.add_argument("--output", type=Path,
                        default=root / "build/private/ppu_structural_gaps.json")
    args = parser.parse_args()
    output = args.output.resolve()
    private_root = (root / "build/private").resolve()
    if private_root not in output.parents:
        parser.error("game-derived structural gap reports must be under build/private")
    for name in ("ppu_inventory", "ghidra_functions", "elf"):
        path = getattr(args, name)
        if not path.is_file():
            parser.error(f"{name} input not found: {path}")
    inventory = json.loads(args.ppu_inventory.read_text(encoding="utf-8"))
    ghidra = json.loads(args.ghidra_functions.read_text(encoding="utf-8"))
    listing = json.loads(args.ghidra_listing.read_text(encoding="utf-8")) if args.ghidra_listing else None
    elf = args.elf.read_bytes()
    segments = parse_load_segments(elf)
    report = summarize(inventory, ghidra, elf, segments, args.generated_dir, listing)
    report["input_hashes"] = {
        "ppu_inventory_sha256": hashlib.sha256(args.ppu_inventory.read_bytes()).hexdigest(),
        "ghidra_functions_sha256": hashlib.sha256(args.ghidra_functions.read_bytes()).hexdigest(),
        "elf_sha256": hashlib.sha256(elf).hexdigest(),
    }
    if args.ghidra_listing:
        report["input_hashes"]["ghidra_listing_sha256"] = hashlib.sha256(
            args.ghidra_listing.read_bytes()).hexdigest()
        project_decoder_path = root / "ps3recomp/tools/ppu_disasm.py"
        if project_decoder_path.is_file():
            report["input_hashes"]["project_ppu_decoder_sha256"] = hashlib.sha256(
                project_decoder_path.read_bytes()).hexdigest()
    if args.rizin:
        candidate_report = report.get("generated_start_unclassified_decode_crosscheck", {})
        addresses = [int(value, 16) for value in candidate_report.get("candidate_addresses", [])]
        rizin_path = shutil.which(args.rizin)
        if rizin_path is None:
            parser.error(f"Rizin executable not found: {args.rizin}")
        if not addresses:
            candidate_report["rizin_crosscheck"] = {
                "version": "unavailable", "candidate_count": 0,
                "rows_decoded": 0, "elf_byte_matches": 0, "recognized_decodes": 0,
                "validated_bytes": 0, "interpretation": "No dual-decoder candidates were available."}
        else:
            commands = "e asm.arch=ppc\ne asm.bits=64\n" + "\n".join(
                f"pDj 4 @ 0x{address:X}" for address in addresses) + "\n"
            with tempfile.NamedTemporaryFile("w", encoding="ascii", suffix=".rz", delete=False) as script:
                script.write(commands)
                script_path = Path(script.name)
            try:
                proc = subprocess.run([rizin_path, "-q", "-N", "-i", str(script_path),
                                       str(args.elf.resolve())], capture_output=True, text=True,
                                      timeout=180, check=False)
            except (OSError, subprocess.TimeoutExpired) as exc:
                parser.error(f"Rizin crosscheck failed: {exc}")
            finally:
                script_path.unlink(missing_ok=True)
            if proc.returncode:
                parser.error(f"Rizin crosscheck failed ({proc.returncode}): {proc.stderr[-1500:]}")
            rows = proc.stdout.splitlines()
            if len(rows) != len(addresses):
                parser.error(f"Rizin returned {len(rows)} rows for {len(addresses)} candidate words")
            decoded = byte_matches = recognized = 0
            for address, line in zip(addresses, rows):
                try:
                    result = json.loads(line)
                except json.JSONDecodeError as exc:
                    parser.error(f"malformed Rizin JSON at 0x{address:08X}: {exc}")
                offset = map_vaddr(segments, address)
                if offset is None or offset + 4 > len(elf):
                    parser.error(f"Rizin candidate lacks executable ELF bytes at 0x{address:08X}")
                if not isinstance(result, list) or len(result) != 1 or result[0].get("size") != 4:
                    continue
                decoded += 1
                if result[0].get("bytes", "").lower() == elf[offset:offset + 4].hex():
                    byte_matches += 1
                opcode = str(result[0].get("opcode", "")).split(maxsplit=1)[0].lower()
                if result[0].get("type") != "invalid" and opcode not in {"", "invalid", ".word", ".byte"}:
                    recognized += 1
            version = subprocess.run([rizin_path, "-v"], capture_output=True, text=True,
                                     timeout=15, check=False).stdout.strip().splitlines()
            candidate_report["rizin_crosscheck"] = {
                "version": version[0] if version else "unknown",
                "executable_sha256": hashlib.sha256(Path(rizin_path).read_bytes()).hexdigest(),
                "candidate_count": len(addresses), "rows_decoded": decoded,
                "elf_byte_matches": byte_matches, "recognized_decodes": recognized,
                "validated_bytes": 4 * recognized if decoded == byte_matches == recognized else 0,
                "interpretation": "Independent four-byte decode and ELF byte check at generated starts; not function-boundary proof.",
            }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"output": str(output), **report["coverage"],
                      **report["missing_start_entry_word_checks"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
