#!/usr/bin/env python3
"""Audit SPU ELF constructor/destructor pointer tables as function-start evidence.

ELF .ctors/.dtors and init/fini arrays store function pointers. The report
validates image identity, executable-section membership, SPU instruction
decoding, and exact saved Ghidra start/body correlation. It never infers a
function body from the pointer itself.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ps3recomp/tools"))
from spu_disasm import disassemble_spu  # noqa: E402

SCHEMA = "lbpk.spu-function-pointer-tables.v1"
SHT_PROGBITS = 1
SHF_EXECINSTR = 0x4
EM_SPU = 23
TABLE_PREFIXES = (".ctors", ".dtors", ".init_array", ".fini_array", ".preinit_array")


class AuditError(ValueError):
    pass


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_sections(data: bytes) -> list[dict[str, Any]]:
    if len(data) < 52 or data[:6] != b"\x7fELF\x01\x02":
        raise AuditError("expected a complete ELF32 big-endian file")
    if struct.unpack_from(">H", data, 18)[0] != EM_SPU:
        raise AuditError("ELF machine is not EM_SPU")
    section_offset = struct.unpack_from(">I", data, 32)[0]
    section_header_size, section_count, string_index = struct.unpack_from(">HHH", data, 46)
    if section_header_size < 40 or string_index >= section_count:
        raise AuditError("ELF section-header metadata is invalid")
    if section_offset + section_header_size * section_count > len(data):
        raise AuditError("ELF section table extends beyond the file")

    def header(index: int) -> tuple[int, ...]:
        return struct.unpack_from(">IIIIIIIIII", data, section_offset + index * section_header_size)

    names_header = header(string_index)
    names_offset, names_size = names_header[4], names_header[5]
    if names_offset + names_size > len(data):
        raise AuditError("ELF section-name table extends beyond the file")
    names = data[names_offset:names_offset + names_size]
    sections = []
    for index in range(section_count):
        name_offset, kind, flags, address, file_offset, size, *_ = header(index)
        if name_offset >= len(names):
            name = f"<invalid-name-{name_offset}>"
        else:
            end = names.find(b"\0", name_offset)
            if end < 0:
                end = len(names)
            name = names[name_offset:end].decode("utf-8", errors="replace")
        if kind == SHT_PROGBITS and size:
            if file_offset + size > len(data):
                raise AuditError(f"section {name!r} extends beyond the file")
            contents = data[file_offset:file_offset + size]
        else:
            contents = b""
        sections.append({"name": name, "type": kind, "flags": flags,
                         "address": address, "file_offset": file_offset,
                         "size": size, "data": contents})
    return sections


def read_ghidra_ranges(path: Path) -> tuple[list[tuple[int, int]], set[int]]:
    import csv
    bodies, entries = [], set()
    with path.open(newline="", encoding="utf-8") as stream:
        rows = csv.DictReader(stream, delimiter="\t")
        required = {"entry", "entry_exec", "range_min", "range_max"}
        if not rows.fieldnames or not required.issubset(rows.fieldnames):
            raise AuditError(f"Ghidra range TSV lacks required columns: {path}")
        for row in rows:
            if row["entry_exec"] == "1":
                start, end = int(row["range_min"], 16), int(row["range_max"], 16) + 1
                if end <= start:
                    raise AuditError("Ghidra function range is empty or reversed")
                bodies.append((start, end))
                entries.add(int(row["entry"], 16))
    merged = []
    for start, end in sorted(bodies):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged, entries


def analyze_image(record: dict[str, Any], image_path: Path, range_path: Path) -> dict[str, Any]:
    data = image_path.read_bytes()
    actual_sha = sha256_bytes(data)
    if (len(data) != record.get("size") or actual_sha != str(record.get("sha256", "")).lower()):
        raise AuditError(f"SPU image size/SHA mismatch for {record.get('fingerprint')}")
    from inventory_spu import fnv1a64
    if fnv1a64(data) != str(record.get("fingerprint", "")).upper():
        raise AuditError(f"SPU image fingerprint mismatch for {record.get('fingerprint')}")

    sections = parse_sections(data)
    executable = [section for section in sections
                  if section["flags"] & SHF_EXECINSTR and section["data"]]
    if not executable:
        raise AuditError("SPU ELF has no file-backed executable sections")
    instruction_map = {}
    for section in executable:
        for instruction in disassemble_spu(section["data"], section["address"]):
            instruction_map[instruction.addr] = instruction
    bodies, entries = read_ghidra_ranges(range_path)
    candidates = []
    ignored_sentinels = 0
    malformed_slots = []
    for section in sections:
        if section["type"] != SHT_PROGBITS or not section["name"].startswith(TABLE_PREFIXES):
            continue
        if section["size"] % 4:
            malformed_slots.append({"section": section["name"],
                                    "trailing_bytes": section["size"] % 4})
        limit = section["size"] - section["size"] % 4
        for offset in range(0, limit, 4):
            target = int.from_bytes(section["data"][offset:offset + 4], "big")
            if target in (0, 0xFFFFFFFF):
                ignored_sentinels += 1
                continue
            instruction = instruction_map.get(target)
            in_exec = any(s["address"] <= target < s["address"] + s["size"] for s in executable)
            inside_body = any(start <= target < end for start, end in bodies)
            candidates.append({
                "table_section": section["name"],
                "table_slot_address": section["address"] + offset,
                "target_address": target,
                "target_aligned": target % 4 == 0,
                "target_in_executable_section": in_exec,
                "target_instruction_decoded": bool(instruction and instruction.mnemonic != ".word"),
                "target_mnemonic": instruction.mnemonic if instruction else None,
                "target_exact_ghidra_function_entry": target in entries,
                "target_inside_existing_ghidra_function_body": inside_body,
                "start_evidence": "ELF function-pointer table",
                "body_boundary_confirmed": False,
            })

    invalid = [row for row in candidates if not row["target_aligned"]
               or not row["target_in_executable_section"] or not row["target_instruction_decoded"]]
    return {
        "fingerprint": str(record["fingerprint"]).upper(),
        "image_sha256": actual_sha,
        "ghidra_range_sha256": sha256_file(range_path),
        "kind": "elf",
        "executable_section_bytes": sum(section["size"] for section in executable),
        "ghidra_function_entry_count": len(entries),
        "ghidra_function_body_union_bytes": sum(end - start for start, end in bodies),
        "function_pointer_table_entries": len(candidates),
        "ignored_null_or_sentinel_slots": ignored_sentinels,
        "malformed_table_slots": malformed_slots,
        "invalid_pointer_candidate_count": len(invalid),
        "valid_function_start_candidate_count": len(candidates) - len(invalid),
        "exact_existing_ghidra_entry_matches": sum(row["target_exact_ghidra_function_entry"] for row in candidates),
        "candidates_inside_existing_function_bodies": sum(row["target_inside_existing_ghidra_function_body"] for row in candidates),
        "candidates_outside_existing_function_bodies": sum(not row["target_inside_existing_ghidra_function_body"] for row in candidates),
        "candidates": candidates,
    }


def build_report(root: Path, registry_path: Path, range_manifest_path: Path) -> dict[str, Any]:
    from inventory_spu import fnv1a64
    root = root.resolve()
    registry_path, range_manifest_path = registry_path.resolve(), range_manifest_path.resolve()
    registry = json.loads(registry_path.read_text(encoding="utf-8"))
    manifest = json.loads(range_manifest_path.read_text(encoding="utf-8"))
    registry_hash = sha256_file(registry_path)
    if manifest.get("registry_sha256") != registry_hash:
        raise AuditError("Ghidra range manifest registry SHA-256 mismatch")
    records, exports = registry.get("programs"), manifest.get("results")
    if not isinstance(records, list) or not isinstance(exports, list):
        raise AuditError("registry or Ghidra range manifest is malformed")
    by_fp = {str(row.get("fingerprint", "")).upper(): row for row in exports}
    elf_records = [row for row in records if row.get("kind") == "elf"]
    if len(by_fp) != len(exports) or set(by_fp) != {
        str(row.get("fingerprint", "")).upper() for row in elf_records
    } and set(by_fp) != {str(row.get("fingerprint", "")).upper() for row in records}:
        raise AuditError("Ghidra range manifest does not match registered SPU images")
    images = []
    for record in elf_records:
        fp = str(record["fingerprint"]).upper()
        exported = by_fp[fp]
        if exported.get("status") != "ok":
            raise AuditError(f"missing Ghidra range export for {fp}")
        image_path = (root / record["source"]).resolve()
        range_path = Path(exported["ranges"]).resolve()
        if not image_path.is_relative_to(root) or not image_path.is_file() or not range_path.is_file():
            raise AuditError(f"missing or out-of-root source artifact for {fp}")
        images.append(analyze_image(record, image_path, range_path))

    totals = {key: sum(image[key] for image in images) for key in (
        "executable_section_bytes", "ghidra_function_entry_count", "ghidra_function_body_union_bytes",
        "function_pointer_table_entries", "ignored_null_or_sentinel_slots", "invalid_pointer_candidate_count",
        "valid_function_start_candidate_count", "exact_existing_ghidra_entry_matches",
        "candidates_inside_existing_function_bodies", "candidates_outside_existing_function_bodies")}
    return {
        "schema": SCHEMA,
        "inputs": {"registry_sha256": registry_hash,
                   "range_manifest_sha256": sha256_file(range_manifest_path)},
        "summary": totals,
        "interpretation_limits": [
            "A constructor/destructor table entry is strong evidence for an entry address, not its complete body extent.",
            "An instruction decode at a pointer is necessary validation, not semantic proof.",
            "Candidates are reported separately and are not merged into confirmed Ghidra function-body coverage.",
        ],
        "images": images,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--registry", type=Path, default=ROOT / "registry/spu.json")
    parser.add_argument("--range-manifest", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=ROOT / "build/private/spu_function_pointer_tables.json")
    args = parser.parse_args()
    output = args.output.resolve()
    if not output.is_relative_to((args.root.resolve() / "build/private")):
        parser.error("report must be written under ROOT/build/private")
    try:
        report = build_report(args.root, args.registry, args.range_manifest)
    except (OSError, KeyError, TypeError, json.JSONDecodeError, AuditError, ValueError) as exc:
        parser.error(str(exc))
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"output": str(output), **report["summary"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
