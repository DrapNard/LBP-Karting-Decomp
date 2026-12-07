#!/usr/bin/env python3
"""Join saved SPU identity, PPU caller, and runtime DMA/SPURS evidence.

No semantic labels are derived here. Exact ELF/byte matches are proofs of
identity or containment; absent matches do not rule out relocated code. PPU
callers and descriptor metadata are included only when present in the saved
Wwise evidence registry and checked against the cached Ghidra function map.
Runtime captures are matched by exact fingerprint *and* size.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "ps3recomp/tools"
sys.path.insert(0, str(TOOLS))
from elf_parser import ELFFile, PT_LOAD  # noqa: E402


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def fnv1a64(data: bytes) -> int:
    value = 1469598103934665603
    for byte in data:
        value = ((value ^ byte) * 1099511628211) & 0xFFFFFFFFFFFFFFFF
    return value


def exact_offsets(haystack: bytes, needle: bytes) -> list[int]:
    if not needle:
        return []
    offsets = []
    position = 0
    while True:
        position = haystack.find(needle, position)
        if position < 0:
            return offsets
        offsets.append(position)
        position += 1


def executable_segments(path: Path) -> list[dict]:
    elf = ELFFile(str(path))
    elf.load()
    if not elf.elf_header or elf.elf_header.e_machine != 23:
        raise ValueError(f"not an SPU ELF image: {path}")
    result = []
    for index, ph in enumerate(elf.program_headers):
        if ph.p_type != PT_LOAD or not (ph.p_flags & 1) or ph.p_filesz <= 0:
            continue
        begin = elf.elf_offset + ph.p_offset
        end = begin + ph.p_filesz
        if end > len(elf.raw_data):
            raise ValueError(f"PT_LOAD[{index}] runs past image: {path}")
        result.append({"index": index, "file_offset": begin, "vaddr": ph.p_vaddr,
                       "bytes": elf.raw_data[begin:end]})
    return result


def map_eboot_file_range(elf: ELFFile, file_offset: int, size: int,
                         function_rows: list[dict]) -> list[dict]:
    """Map a file slice to PT_LOAD metadata; do not infer code/data semantics."""
    result = []
    for index, ph in enumerate(elf.program_headers):
        if ph.p_type != PT_LOAD or ph.p_filesz <= 0:
            continue
        begin, end = ph.p_offset, ph.p_offset + ph.p_filesz
        if begin <= file_offset and file_offset + size <= end:
            vaddr = ph.p_vaddr + file_offset - begin
            v_end = vaddr + size
            covered = []
            for fn in function_rows:
                try:
                    fn_begin = int(fn["addr"], 0)
                    fn_end = fn_begin + int(fn.get("size_bytes", 0))
                except (KeyError, TypeError, ValueError):
                    continue
                if fn_begin < v_end and vaddr < fn_end:
                    covered.append({"address": fn["addr"], "size_bytes": fn.get("size_bytes"),
                                    "overlap_bytes": max(0, min(fn_end, v_end) - max(fn_begin, vaddr))})
            result.append({"segment_index": index, "file_offset": f"0x{file_offset:X}",
                           "guest_vaddr": f"0x{vaddr:X}", "range_end": f"0x{v_end:X}",
                           "segment_flags": f"0x{ph.p_flags:X}",
                           "PF_X_segment": bool(ph.p_flags & 1),
                           "cached_Ghidra_function_overlaps": covered})
    return result


def read_virtual_range(elf: ELFFile, ea: int, size: int) -> tuple[int, bytes] | None:
    """Map a guest virtual range to exactly one file-backed PT_LOAD slice."""
    matches = []
    for ph in elf.program_headers:
        if ph.p_type == PT_LOAD and ph.p_filesz and ph.p_vaddr <= ea and \
           ea + size <= ph.p_vaddr + ph.p_filesz:
            offset = elf.elf_offset + ph.p_offset + ea - ph.p_vaddr
            matches.append((offset, elf.raw_data[offset:offset + size]))
    return matches[0] if len(matches) == 1 else None


def direct_raw_to_executable_matches(raw_images: list[dict], elf_images: list[dict]) -> dict[str, list[dict]]:
    """Find exact full-image matches inside PF_X PT_LOAD bytes only."""
    result: dict[str, list[dict]] = {}
    for raw in raw_images:
        blob = raw["bytes"]
        matches = []
        for elf in elf_images:
            for segment in elf["segments"]:
                for offset in exact_offsets(segment["bytes"], blob):
                    matches.append({"elf_fingerprint": elf["record"]["fingerprint"],
                                    "segment_index": segment["index"],
                                    "segment_vaddr": f"0x{segment['vaddr']:X}",
                                    "match_vaddr": f"0x{segment['vaddr'] + offset:X}",
                                    "match_bytes": len(blob)})
        result[raw["record"]["fingerprint"]] = matches
    return result


def collect_profiles(paths: list[Path], image_sizes: dict[str, int], root: Path = ROOT) -> dict[str, dict]:
    """Aggregate cached schema 2 profiles by exact fingerprint and size."""
    result: dict[str, dict] = {}
    for path in sorted(paths):
        try:
            document = load_json(path)
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(document, dict) or not isinstance(document.get("workloads"), list):
            continue
        for workload in document["workloads"]:
            fp = str(workload.get("fingerprint", "")).upper()
            if fp not in image_sizes:
                continue
            size = int(workload.get("size", -1))
            item = result.setdefault(fp, {"matching_profiles": [], "contradictions": [],
                                          "dma_capture_samples": [], "capture_profiles": []})
            if size != image_sizes[fp]:
                try:
                    profile_name = str(path.resolve().relative_to(root.resolve()))
                except ValueError:
                    profile_name = path.name
                item["contradictions"].append({"profile": profile_name,
                                               "profile_size": size,
                                               "registry_size": image_sizes[fp]})
                continue
            dma = workload.get("dma", {})
            try:
                profile_name = str(path.resolve().relative_to(root.resolve()))
            except ValueError:
                profile_name = path.name
            profile_row = {
                "profile": profile_name,
                "kind": workload.get("kind"),
                "executions": workload.get("executions"),
                "dma_get_count": dma.get("get_count"),
                "dma_put_count": dma.get("put_count"),
                "dma_get_bytes": dma.get("get_bytes"),
                "dma_put_bytes": dma.get("put_bytes"),
            }
            item["matching_profiles"].append(profile_row)
            if workload.get("captures"):
                item["capture_profiles"].append(profile_name)
            for capture in workload.get("captures", []):
                if item["dma_capture_samples"]:
                    break
                regions = []
                for region in capture.get("dma_regions", [])[:16]:
                    regions.append({k: region.get(k) for k in ("direction", "ea", "lsa", "bytes")})
                item["dma_capture_samples"].append({
                    "profile": profile_name,
                    "context_ea": capture.get("context_ea"),
                    "taskset_ea": capture.get("taskset_ea"),
                    "task_id": capture.get("task_id"),
                    "context_bytes": capture.get("context_bytes"),
                    "captured_context_bytes": capture.get("context_captured_bytes"),
                    "dma_region_count": len(capture.get("dma_regions", [])),
                    "regions_truncated": len(capture.get("dma_regions", [])) > len(regions),
                    "dma_regions": regions,
                })
    return result


def parse_abi_trace(path: Path, image_guest_eas: dict[str, int]) -> dict[str, dict]:
    """Summarize saved before/after Wwise descriptor and DMA snapshots.

    The trace records snapshots and addresses but no DMA direction. We preserve
    that limitation and compare bytes only for same sequence/index/address/size.
    """
    if not path.is_file():
        return {}
    header_re = re.compile(
        r"^\[wwise-abi\] fp=([0-9A-Fa-f]{16}) seq=(\d+) phase=(BEFORE|AFTER) "
        r"job=([0-9A-Fa-f]+) size=(\d+) rc=(-?\d+) desc=([0-9A-Fa-f]*)$"
    )
    dma_re = re.compile(
        r"^\[wwise-abi\] fp=([0-9A-Fa-f]{16}) seq=(\d+) phase=(BEFORE|AFTER) "
        r"dma=(\d+) ea=([0-9A-Fa-f]+) raw_size=([0-9A-Fa-f]+) data=([0-9A-Fa-f]*)$"
    )
    traces: dict[str, dict[int, dict]] = {}
    for line in path.read_text(errors="replace").splitlines():
        match = header_re.match(line)
        if match:
            fp, seq, phase, job, size, rc, desc_hex = match.groups()
            fp = fp.upper()
            event = traces.setdefault(fp, {}).setdefault(int(seq), {"phases": {}})
            try:
                desc = bytes.fromhex(desc_hex)
            except ValueError:
                desc = b""
            guest_ea = image_guest_eas.get(fp)
            needle = guest_ea.to_bytes(4, "big") if guest_ea is not None else b""
            event["phases"][phase] = {
                "job_ea": int(job, 16), "descriptor_size": int(size), "return_code": int(rc),
                "descriptor_hex_length": len(desc),
                "descriptor_size_matches_declared": len(desc) == int(size),
                "descriptor_sha256": hashlib.sha256(desc).hexdigest(),
                "guest_ea_bytes_in_descriptor": [f"0x{x:X}" for x in exact_offsets(desc, needle)] if needle else [],
            }
            continue
        match = dma_re.match(line)
        if match:
            fp, seq, phase, index, ea, raw_size, data_hex = match.groups()
            fp = fp.upper()
            try:
                data = bytes.fromhex(data_hex)
            except ValueError:
                data = b""
            event = traces.setdefault(fp, {}).setdefault(int(seq), {"phases": {}})
            event.setdefault("dma", {}).setdefault(phase, {})[int(index)] = {
                "ea": int(ea, 16), "snapshot_size": int(raw_size, 16),
                "captured_bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
            }

    result = {}
    for fp, sequences in traces.items():
        ranges: dict[tuple[int, int], dict] = {}
        changed = comparable = 0
        jobs, descriptor_sizes, descriptor_size_mismatches, image_ea_offsets = set(), set(), 0, set()
        rc_values = set()
        for seq, event in sorted(sequences.items()):
            phases = event.get("phases", {})
            for phase in phases.values():
                jobs.add(phase["job_ea"])
                descriptor_sizes.add(phase["descriptor_size"])
                rc_values.add(phase["return_code"])
                if not phase["descriptor_size_matches_declared"]:
                    descriptor_size_mismatches += 1
                image_ea_offsets.update(phase["guest_ea_bytes_in_descriptor"])
            dma = event.get("dma", {})
            before, after = dma.get("BEFORE", {}), dma.get("AFTER", {})
            for phase_name, items in dma.items():
                for index, item in items.items():
                    key = (item["ea"], item["snapshot_size"])
                    agg = ranges.setdefault(key, {"ea": item["ea"], "snapshot_size": item["snapshot_size"],
                                                  "before_count": 0, "after_count": 0})
                    agg["before_count" if phase_name == "BEFORE" else "after_count"] += 1
            for index in set(before) & set(after):
                b, a = before[index], after[index]
                if (b["ea"], b["snapshot_size"], b["captured_bytes"]) != \
                   (a["ea"], a["snapshot_size"], a["captured_bytes"]):
                    continue
                comparable += 1
                if b["sha256"] != a["sha256"]:
                    changed += 1
        result[fp] = {
            "source": str(path.relative_to(ROOT)) if path.is_relative_to(ROOT) else path.name,
            "sequences": len(sequences),
            "job_eas": [f"0x{x:X}" for x in sorted(jobs)],
            "descriptor_sizes": sorted(descriptor_sizes),
            "descriptor_size_mismatches": descriptor_size_mismatches,
            "return_codes": sorted(rc_values),
            "guest_ea_offsets_in_descriptor": sorted(image_ea_offsets),
            "unique_dma_ea_size_ranges": len(ranges),
            "dma_ranges": [dict(v, ea=f"0x{v['ea']:X}") for _, v in sorted(ranges.items())],
            "before_after_comparable_snapshots": comparable,
            "same_range_snapshot_hashes_changed": changed,
            "dma_direction_recorded": False,
        }
    return result


def make_report(root: Path, *, profile_paths: list[Path] | None = None) -> dict:
    spu_doc = load_json(root / "registry/spu.json")
    patches = load_json(root / "registry/generated_patches.json")
    wwise = load_json(root / "registry/wwise_spu_jobs.json")
    miss_doc = load_json(root / "dumps/spu/miss_inventory.json")
    ppu_doc = load_json(root / "build/analysis/ghidra-ppu-export/function_inventory.json")
    eboot_path = root / "game/USRDIR/EBOOT.elf"
    eboot = eboot_path.read_bytes()
    eboot_elf = ELFFile(str(eboot_path))
    eboot_elf.load()

    patch_raw = {str(r["fingerprint"]).upper(): r for r in patches.get("spu_raw_jobs", [])}
    miss = {str(r["fingerprint"]).upper(): r for r in miss_doc.get("dumps", [])}
    ppu = {str(r["addr"]).upper(): r for r in ppu_doc.get("functions", [])}
    wwise_by_fp = {str(r["fingerprint"]).upper(): r for r in wwise.get("jobs", [])}
    guest_eas = {str(r["fingerprint"]).upper(): int(r["guest_address"], 0)
                 for r in wwise.get("jobs", []) if r.get("guest_address")}
    abi_trace = parse_abi_trace(root / "wwise-native-abi.log", guest_eas)
    records = sorted(spu_doc.get("programs", []), key=lambda r: (r["kind"], r["fingerprint"]))
    raw_guest_eas = {}
    for raw_fp, raw_record in patch_raw.items():
        raw_offset = raw_record.get("source_offset")
        if raw_offset is None:
            continue
        mapped = map_eboot_file_range(eboot_elf, int(raw_offset), int(raw_record["size"]), [])
        if mapped:
            raw_guest_eas[raw_fp] = int(mapped[0]["guest_vaddr"], 0)
    images: list[dict] = []
    raw_loaded: list[dict] = []
    elf_loaded: list[dict] = []
    image_sizes = {}

    for record in records:
        fp = str(record["fingerprint"]).upper()
        source = (root / record["source"]).resolve()
        try:
            source.relative_to(root.resolve())
        except ValueError as exc:
            raise ValueError(f"image {fp} source escapes repository root") from exc
        row = {"fingerprint": fp, "kind": record["kind"], "size": record["size"],
               "image_id": record.get("image_id"), "source": record["source"]}
        if not source.is_file():
            row.update({"identity_verified": False, "contradictions": ["registry source missing"]})
            images.append(row)
            continue
        data = source.read_bytes()
        image_sizes[fp] = len(data)
        sha_ok = hashlib.sha256(data).hexdigest() == str(record["sha256"]).lower()
        fnv_ok = fnv1a64(data) == int(fp, 16)
        size_ok = len(data) == int(record["size"])
        row["identity_verified"] = sha_ok and fnv_ok and size_ok
        row["sha256_verified"] = sha_ok
        row["fnv64_verified"] = fnv_ok
        row["size_verified"] = size_ok
        row["contradictions"] = [] if row["identity_verified"] else ["registry/source identity mismatch"]
        source_hits = exact_offsets(eboot, data)
        row["exact_EBOOT_containment"] = [f"0x{x:X}" for x in source_hits]
        row["EBOOT_PT_LOAD_mappings"] = [
            map_eboot_file_range(eboot_elf, hit, len(data), ppu_doc.get("functions", []))
            for hit in source_hits
        ]
        miss_row = miss.get(fp, {})
        if miss_row:
            row["saved_extraction_class"] = miss_row.get("kind")
            row["saved_extraction_offsets"] = miss_row.get("source_offsets", [])
            if miss_row.get("source_offsets") and [int(x) for x in miss_row["source_offsets"]] != source_hits:
                row["contradictions"].append("saved miss-inventory offsets disagree with EBOOT search")

        if record["kind"] == "raw_job":
            raw_record = patch_raw.get(fp, {})
            offset = raw_record.get("source_offset")
            if offset is not None:
                exact = eboot[int(offset):int(offset) + len(data)] == data
                row["pinned_EBOOT_source_offset"] = f"0x{int(offset):X}"
                row["pinned_EBOOT_slice_matches"] = exact
                if not exact:
                    row["contradictions"].append("patch-registry EBOOT source slice differs")
            code_end = raw_record.get("code_end") or record.get("code_end")
            row["reviewed_code_end"] = code_end
            if code_end:
                row["code_range_source"] = "generated_patches.json / registry/spu.json"
            raw_loaded.append({"record": record, "bytes": data, "row": row})
        else:
            try:
                segments = executable_segments(source)
                elf_loaded.append({"record": record, "bytes": data, "segments": segments})
                row["executable_segment_count"] = len(segments)
                row["elf_machine"] = 23
            except (OSError, ValueError) as exc:
                row["contradictions"].append(f"ELF parse failed: {exc}")

        saved_job = wwise_by_fp.get(fp)
        if saved_job:
            saved_guest_ea = int(saved_job["guest_address"], 0) if saved_job.get("guest_address") else None
            static_fields = []
            for raw_address in saved_job.get("descriptors", []):
                address = int(raw_address, 0)
                mapped = read_virtual_range(eboot_elf, address, 16)
                if mapped is None:
                    static_fields.append({"address": raw_address, "mapped": False})
                    continue
                offset, data16 = mapped
                guest_bytes = saved_guest_ea.to_bytes(4, "big") if saved_guest_ea is not None else b""
                static_fields.append({
                    "address": raw_address,
                    "mapped": True,
                    "EBOOT_file_offset": f"0x{offset:X}",
                    "first_16_bytes_sha256": hashlib.sha256(data16).hexdigest(),
                    "job_guest_EA_byte_offsets": [f"0x{x:X}" for x in exact_offsets(data16, guest_bytes)]
                    if guest_bytes else [],
                    "registered_raw_image_EA_hits": [
                        {"fingerprint": other_fp, "guest_EA": f"0x{other_ea:X}",
                         "byte_offsets": [f"0x{x:X}" for x in exact_offsets(
                             data16, other_ea.to_bytes(4, "big"))]}
                        for other_fp, other_ea in sorted(raw_guest_eas.items())
                        if exact_offsets(data16, other_ea.to_bytes(4, "big"))
                    ],
                })
            callers = []
            for address in saved_job.get("ppu_callers", []):
                ppu_row = ppu.get(str(address).upper())
                callers.append({"address": address,
                                "exact_Ghidra_function_entry": bool(ppu_row),
                                "caller_to_workload_link_verified_by_callgraph": False,
                                "function_name": ppu_row.get("name") if ppu_row else None,
                                "function_size_bytes": ppu_row.get("size_bytes") if ppu_row else None,
                                "calling_convention": ppu_row.get("calling_convention") if ppu_row else None})
            row["saved_job_metadata"] = {
                "name": saved_job.get("name"),
                "role_confidence": saved_job.get("role_confidence"),
                "abi_verified": saved_job.get("abi_verified"),
                "descriptors": saved_job.get("descriptors", []),
                "descriptor_addresses_are_verified_EBOOT_ranges": static_fields,
                "operation": saved_job.get("operation"),
                "ppu_callers": callers,
                "source": saved_job.get("source"),
                "source_file_available": (root / str(saved_job.get("source", ""))).is_file(),
            }
            row["saved_job_metadata"]["referenced_source_contains_PPU_caller_addresses"] = all(
                str(c["address"]).lower() in (root / str(saved_job.get("source", ""))).read_text(
                    errors="replace").lower()
                for c in callers
            ) if callers and (root / str(saved_job.get("source", ""))).is_file() else False
        else:
            row["saved_job_metadata"] = None
        row["saved_abi_trace"] = abi_trace.get(fp)
        images.append(row)

    exec_matches = direct_raw_to_executable_matches(raw_loaded, elf_loaded)
    for row in images:
        if row["kind"] == "raw_job":
            row["exact_full_image_matches_in_SPUElf_PF_X"] = exec_matches.get(row["fingerprint"], [])
            row["relocation_equivalence"] = {
                "status": "not_established",
                "reason": "no relocation map or reviewed normalization exists for raw jobs",
            }

    profile_paths = profile_paths if profile_paths is not None else sorted(
        list((root / "logs").glob("*.json")) + [root / "graphics-profile.json"]
    )
    profile_evidence = collect_profiles(profile_paths, image_sizes, root)
    # Collapse the many saved snapshots to stable ranges and sample provenance;
    # retain exact filenames for captures and contradictions only.
    for evidence in profile_evidence.values():
        observations = evidence.pop("matching_profiles")
        profile_files = sorted({row["profile"] for row in observations})
        aggregate = {
            "profile_count": len(observations),
            "unique_profile_files": len(profile_files),
            "profile_files_with_dma_captures": sorted(set(evidence.pop("capture_profiles"))),
            "kinds": sorted({str(row["kind"]) for row in observations if row.get("kind") is not None}),
        }
        for field in ("executions", "dma_get_count", "dma_put_count", "dma_get_bytes", "dma_put_bytes"):
            values = [int(row[field]) for row in observations if row.get(field) is not None]
            if values:
                aggregate[field] = {"min": min(values), "max": max(values),
                                    "unique_values": len(set(values))}
        if observations:
            aggregate["first_profile"] = profile_files[0]
            aggregate["last_profile"] = profile_files[-1]
        evidence["observations"] = aggregate
    for row in images:
        row["runtime_evidence"] = profile_evidence.get(row["fingerprint"], {
            "observations": {"profile_count": 0}, "contradictions": [], "dma_capture_samples": []})
        if row["saved_job_metadata"]:
            metadata = row["saved_job_metadata"]
            if any(not c["exact_Ghidra_function_entry"] for c in metadata["ppu_callers"]):
                row["contradictions"].append("saved PPU caller address is not an exact cached Ghidra entry")
    return {
        "schema": "lbpk.spu-evidence-correlation.v1",
        "sources": {
            "image_registry": "registry/spu.json",
            "raw_source_registry": "registry/generated_patches.json",
            "runtime_extraction_inventory": "dumps/spu/miss_inventory.json",
            "ppu_callers": "registry/wwise_spu_jobs.json cross-checked with cached Ghidra inventory",
            "runtime_dma_spurs": "schema-2 JSON profiles under logs/",
            "executable_segment_policy": "exact full raw image match only within ELF PT_LOAD with PF_X",
        },
        "limits": [
            "an exact byte hit establishes containment, not a workload's semantic purpose",
            "absence of exact raw bytes does not disprove relocated or transformed code",
            "DMA samples are runtime observations, not a complete ABI or descriptor schema",
            "same-range before/after differences do not identify which DMA direction wrote bytes",
            "PPU caller metadata exists only for explicitly recorded workloads",
            "Ghidra PPU call graphs contain no cross-architecture edge to an SPU fingerprint",
            "SPU executable segments and raw images can still contain embedded data",
        ],
        "summary": {
            "images": len(images),
            "identity_verified": sum(bool(r.get("identity_verified")) for r in images),
            "exact_EBOOT_containment": sum(bool(r.get("exact_EBOOT_containment")) for r in images),
            "raw_images": sum(r["kind"] == "raw_job" for r in images),
            "raw_exact_full_image_match_in_SPUElf_PF_X": sum(
                bool(r.get("exact_full_image_matches_in_SPUElf_PF_X")) for r in images),
            "images_with_runtime_profiles": sum(bool((r.get("runtime_evidence", {}).get("observations") or {}).get("profile_count")) for r in images),
            "images_with_dma_capture_samples": sum(bool(r.get("runtime_evidence", {}).get("dma_capture_samples")) for r in images),
            "images_with_saved_PPU_callers": sum(bool((r.get("saved_job_metadata") or {}).get("ppu_callers")) for r in images),
            "images_with_unverified_PPU_caller_linkage": sum(
                bool((r.get("saved_job_metadata") or {}).get("ppu_callers")) for r in images),
            "contradictions": sum(len(r.get("contradictions", [])) +
                                   len(r.get("runtime_evidence", {}).get("contradictions", [])) for r in images),
        },
        "images": images,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--output", type=Path, help="write report JSON (default: stdout)")
    args = parser.parse_args(argv)
    try:
        report = make_report(args.root.resolve())
    except (OSError, KeyError, ValueError, json.JSONDecodeError) as exc:
        print(json.dumps({"schema": "lbpk.spu-evidence-correlation.v1", "error": str(exc)}),
              file=sys.stderr)
        return 2
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    else:
        print(rendered, end="")
    return 0 if report["summary"]["identity_verified"] == report["summary"]["images"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
