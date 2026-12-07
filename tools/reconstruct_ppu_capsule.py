#!/usr/bin/env python3
"""Build a private, deterministic reconstruction capsule for one exact PPU entry.

Consumes saved exports only. It never starts Ghidra and never rewrites generated
sources. Output is restricted to build/private/ppu_capsules by default.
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
sys.path.insert(0, str(ROOT / "ps3recomp" / "tools"))
from check_evidence_ledger import decode_function, load_function, verify_ledger  # noqa: E402
from verify_ppu_engines import map_virtual_range, parse_elf64_load_segments  # noqa: E402
from ppu_disasm import disassemble_bytes  # noqa: E402


DEFAULT_ADDRESS = "0x00A5DF74"
CAPSULE_SCHEMA = "lbpk.ppu-reconstruction-capsule.v1"


def canonical_address(value: str | int) -> str:
    number = int(str(value), 0)
    if number < 0 or number > 0xFFFFFFFFFFFFFFFF:
        raise ValueError(f"address out of range: {value!r}")
    return f"0x{number:08X}"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def relpath(path: Path) -> str:
    try:
        return path.resolve().relative_to(ROOT).as_posix()
    except ValueError:
        return path.name


def load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def index_by_address(rows: list[dict], field: str) -> dict[int, dict]:
    result = {}
    for row in rows:
        try:
            result[int(str(row[field]), 0)] = row
        except (KeyError, TypeError, ValueError):
            continue
    return result


def extract_cpp_function(source: str, function_name: str) -> tuple[int, int, str] | None:
    """Return 1-based inclusive source span and its exact text, by brace balance."""
    signature = re.compile(r"(?m)^[ \t]*(?:extern\s+\"C\"\s+)?[^\n;{}]*\b" +
                           re.escape(function_name) + r"\s*\([^;{}]*\)\s*\{")
    match = signature.search(source)
    if not match:
        return None
    start = match.start()
    opening = source.find("{", match.start(), match.end())
    depth = 0
    state = "code"
    i = opening
    while i < len(source):
        c = source[i]
        n = source[i + 1] if i + 1 < len(source) else ""
        if state == "line_comment":
            if c == "\n": state = "code"
        elif state == "block_comment":
            if c == "*" and n == "/": state = "code"; i += 1
        elif state in {"string", "char"}:
            if c == "\\": i += 1
            elif (state == "string" and c == '"') or (state == "char" and c == "'"):
                state = "code"
        else:
            if c == "/" and n == "/": state = "line_comment"; i += 1
            elif c == "/" and n == "*": state = "block_comment"; i += 1
            elif c == '"': state = "string"
            elif c == "'": state = "char"
            elif c == "{": depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    end = i + 1
                    text = source[start:end]
                    return (source.count("\n", 0, start) + 1,
                            source.count("\n", 0, end) + (0 if end and source[end - 1] == "\n" else 1),
                            text)
        i += 1
    return None


def reconstruct_cfg(address: int, code: bytes) -> dict:
    """Derive conservative intraprocedural blocks from the byte-verified PPC stream."""
    instructions = disassemble_bytes(code, address)
    if len(instructions) * 4 != len(code):
        raise ValueError("local CFG decode did not cover the complete function byte range")
    by_address = {row.addr: row for row in instructions}
    end = address + len(code)
    branch_info: dict[int, dict] = {}
    leaders = {address}
    for row in instructions:
        raw = row.raw
        opcode = raw >> 26
        kind = None
        target = None
        conditional = False
        link = bool(raw & 1)
        if opcode == 18:
            kind = "direct_call" if link else "direct_branch"
            target_match = re.search(r"0x([0-9A-Fa-f]+)", row.operands)
            target = int(target_match.group(1), 16) if target_match else None
        elif opcode == 16:
            kind = "conditional_call" if link else "conditional_branch"
            conditional = bool((raw >> 21) & 0x14 != 0x14)
            target_match = re.search(r"0x([0-9A-Fa-f]+)(?!.*0x)", row.operands)
            target = int(target_match.group(1), 16) if target_match else None
            if not conditional and not link:
                kind = "direct_branch"
        elif opcode == 19:
            xo = (raw >> 1) & 0x3FF
            if xo in (16, 528):
                kind = "indirect_call" if link else "indirect_branch"
                conditional = bool(((raw >> 21) & 0x14) != 0x14)
                if conditional and not link:
                    kind = "conditional_indirect_branch"
        if kind:
            branch_info[row.addr] = {"address": f"0x{row.addr:08X}", "mnemonic": row.mnemonic,
                                     "kind": kind,
                                     "target": f"0x{target:08X}" if target is not None else None}
            if target is not None and address <= target < end and target in by_address:
                leaders.add(target)
            terminates = kind in {"direct_branch", "conditional_branch", "conditional_indirect_branch", "indirect_branch"}
            if terminates and conditional and row.addr + 4 < end:
                leaders.add(row.addr + 4)
            elif terminates and row.addr + 4 < end:
                leaders.add(row.addr + 4)

    leader_list = sorted(leaders)
    blocks = []
    for index, start in enumerate(leader_list):
        stop = leader_list[index + 1] if index + 1 < len(leader_list) else end
        rows = [row for row in instructions if start <= row.addr < stop]
        if not rows:
            continue
        last = rows[-1]
        branch = branch_info.get(last.addr)
        successors = []
        if branch:
            target = int(branch["target"], 16) if branch["target"] else None
            if branch["kind"] in {"conditional_branch", "conditional_indirect_branch"}:
                if target is not None and address <= target < end: successors.append(target)
                if last.addr + 4 < end: successors.append(last.addr + 4)
            elif branch["kind"] == "direct_branch" and target is not None and address <= target < end:
                successors.append(target)
            elif branch["kind"] in {"direct_call", "conditional_call", "indirect_call"} and last.addr + 4 < end:
                successors.append(last.addr + 4)
        elif last.addr + 4 < end:
            successors.append(last.addr + 4)
        blocks.append({"start": f"0x{start:08X}", "end_exclusive": f"0x{stop:08X}",
                       "instruction_count": len(rows),
                       "successors": [f"0x{x:08X}" for x in sorted(set(successors))]})
    return {"status": "derived_from_byte_verified_ppc", "ghidra_cfg_exported": False,
            "instruction_count": len(instructions), "basic_block_count": len(blocks),
            "branches": [branch_info[x] for x in sorted(branch_info)], "blocks": blocks,
            "limits": ["Control flow is derived locally from decoded bytes; Ghidra did not export a CFG.",
                       "Indirect branch targets and call return behavior are not resolved."]}


def capsule_for(address_value: str | int, *, elf_path: Path, manifest: dict, inventory: dict,
                signatures_doc: dict, names_doc: dict, registry_doc: dict,
                code_inventory: dict, ledger: dict, input_hashes: dict[str, str],
                decomp: dict | None = None, ast_report: dict | None = None,
                root: Path = ROOT) -> dict:
    address = int(canonical_address(address_value), 16)
    address_text = canonical_address(address)
    functions = index_by_address(inventory.get("functions", []), "addr")
    ghidra_fn = functions.get(address)
    if not ghidra_fn:
        raise ValueError(f"Ghidra inventory has no exact function entry at {address_text}")
    size = int(ghidra_fn.get("size_bytes", 0))
    if size <= 0 or size % 4:
        raise ValueError("Ghidra entry has an invalid PPC function size")
    elf = elf_path.read_bytes()
    function_addr, code = load_function(elf, {"address": address_text, "size_bytes": size})
    if function_addr != address:
        raise ValueError("ELF function address does not match request")
    segments = parse_elf64_load_segments(elf)
    file_offset = map_virtual_range(segments, address, size)
    if file_offset is None:
        raise ValueError("function bytes are not file-backed in ELF")
    elf_hash = sha256(elf)
    if manifest.get("elf_sha256") != elf_hash:
        raise ValueError("saved Ghidra manifest does not match the selected ELF bytes")

    ledger_target = ledger.get("target", {})
    if int(str(ledger_target.get("address", "0")), 0) != address:
        raise ValueError("byte ledger target does not match requested function")
    verified = verify_ledger(ledger, elf_path)
    if not verified.get("passed") or verified.get("source_elf_sha256") != elf_hash:
        raise ValueError("byte evidence ledger failed verification against this ELF")
    claims = []
    for claim in ledger.get("claims", []):
        evidence = claim.get("evidence", [])
        claims.append({"id": claim["id"], "verdict": claim["verdict"],
                       "classification": "analyst_claim; byte anchors verified",
                       "statement": claim["statement"],
                       "evidence_kinds": sorted({row.get("kind", "unknown") for row in evidence}),
                       "evidence_count": len(evidence)})

    sig_by_addr = index_by_address(signatures_doc.get("function_signatures", []), "addr")
    signature_record = sig_by_addr.get(address, {})
    name = names_doc.get(address_text, {})
    registry = index_by_address(registry_doc.get("symbols", []), "address").get(address, {})
    code_functions = index_by_address(code_inventory.get("ppu_functions", []), "address")
    code_target = code_functions.get(address)
    # Current code inventory schemas keep the PPU rows in `ppu_functions`;
    # accept the older `functions` array only when it is demonstrably address keyed.
    if code_target is None:
        code_target = index_by_address(code_inventory.get("functions", []), "address").get(address)
    if code_target is None:
        code_target = next((row for row in code_inventory.get("ppu_functions", [])
                            if str(row.get("address", "")).lower() == address_text.lower()), None)

    source_info = {"status": "not_found_in_code_inventory"}
    if code_target and code_target.get("generated_source"):
        source_path = (root / code_target["generated_source"]).resolve()
        if source_path.is_file():
            text = source_path.read_text(encoding="utf-8", errors="replace")
            function_name = f"func_{address:08X}"
            span = extract_cpp_function(text, function_name)
            source_info = {"status": "available" if span else "definition_not_found",
                           "file": relpath(source_path), "file_sha256": sha256_file(source_path),
                           "file_bytes": source_path.stat().st_size, "function_name": function_name}
            if span:
                line_start, line_end, body = span
                source_info.update({"line_start": line_start, "line_end": line_end,
                                    "function_bytes": len(body.encode("utf-8")),
                                    "function_sha256": sha256(body.encode("utf-8"))})
        else:
            source_info = {"status": "missing", "file": code_target["generated_source"]}

    decomp_info = {"status": "not_provided"}
    if decomp:
        provenance = decomp.get("provenance", {})
        rows = [row for row in decomp.get("functions", [])
                if str(row.get("requested_address", "")).lower() == address_text.lower()]
        if (provenance.get("source_sha256") != elf_hash or len(rows) != 1 or
                provenance.get("mode") != "existing_project_read_only_no_analysis"):
            raise ValueError("selected decomp provenance/source address does not match capsule inputs")
        row = rows[0]
        decomp_info = {"status": row.get("status"), "provenance_mode": provenance.get("mode"),
                       "ghidra_version": provenance.get("ghidra_version"),
                       "name": row.get("name"), "signature": row.get("signature"),
                       "signature_source": row.get("signature_source"),
                       "database_signature": row.get("database_signature"),
                       "database_signature_source": row.get("database_signature_source"),
                       "abi_verified": False,
                       "c_sha256": sha256(row.get("c", "").encode("utf-8")),
                       "c_pseudocode_private": row.get("c", "")}

    ast_info = {"status": "not_available"}
    if ast_report:
        if ast_report.get("status") != "ok":
            raise ValueError("AST report status is not ok")
        function_name = f"func_{address:08X}"
        records = [row for row in ast_report.get("libtooling", {}).get("functions", [])
                   if row.get("name") == function_name]
        if source_info.get("status") == "available":
            expected_source = (root / source_info["file"]).resolve()
            actual_source = Path(ast_report.get("source", "")).resolve()
            if actual_source != expected_source or ast_report.get("source_bytes") != source_info.get("file_bytes"):
                raise ValueError("AST report does not match the generated source file pinned by this capsule")
        if len(records) > 1:
            raise ValueError("AST report has duplicate exact function names")
        ast_info = {"status": "available" if records else "function_not_found",
                    "tool": ast_report.get("tool"),
                    "source_bytes": ast_report.get("source_bytes"),
                    "function": records[0] if records else None,
                    "call_graph_edges": [edge for edge in ast_report.get("libtooling", {}).get("call_graph", [])
                                         if edge.get("caller") == function_name or edge.get("callee") == function_name]}

    pinned_inputs = dict(input_hashes)
    if source_info.get("status") == "available":
        pinned_inputs["generated_source"] = source_info["file_sha256"]
    return {
        "schema": CAPSULE_SCHEMA,
        "privacy": "local_private_do_not_publish_game_code_or_claims",
        "target": {"address": address_text, "size_bytes": size,
                   "elf_file_offset": file_offset, "bytes_sha256": sha256(code),
                   "elf_sha256": elf_hash,
                   "instruction_count": len(decode_function(address, code))},
        "provenance": {"inputs": dict(sorted(pinned_inputs.items())),
                       "ghidra_language": inventory.get("language"),
                       "ghidra_version": manifest.get("ghidra_version"),
                       "ghidra_fingerprint_algorithm": inventory.get("fingerprint_algorithm")},
        "identity": {"registry_name": registry.get("name"),
                     "registry_category": registry.get("category"),
                     "registry_confidence": registry.get("confidence", "unspecified"),
                     "registry_evidence": registry.get("evidence", ""),
                     "registry_abi_verified": registry.get("abi_verified") is True,
                     "ghidra_name": ghidra_fn.get("name"),
                     "mapped_name": name.get("label"),
                     "mapped_name_source": name.get("src"),
                     "ghidra_structural_fingerprint": ghidra_fn.get("structural_fingerprint")},
        "ghidra": {"entry": ghidra_fn.get("addr"), "size_bytes": size,
                   "instruction_count": ghidra_fn.get("instruction_count"),
                   "calling_convention": ghidra_fn.get("calling_convention"),
                   "symbol_source": ghidra_fn.get("source"),
                   "callers": sorted(ghidra_fn.get("callers", [])),
                   "callees": sorted(ghidra_fn.get("callees", [])),
                   "direct_call_count": ghidra_fn.get("direct_call_count"),
                   "signature_database": signature_record,
                   "signature_database_verified": bool(signature_record.get("abi_verified")),
                   "decompilation": decomp_info},
        "cfg": reconstruct_cfg(address, code),
        "generated_lift": source_info,
        "ast": ast_info,
        "byte_ledger": {"ledger_id": ledger.get("ledger_id"),
                         "ledger_sha256": input_hashes.get("byte_ledger"),
                         "verification": verified, "claims": claims,
                         "claim_semantics": {
                             "machine_predicate_scope": [
                                 "whole ELF SHA-256 matches the ledger source",
                                 "target address and size map to file-backed ELF bytes",
                                 "target function byte SHA-256 and complete PPC instruction decode match",
                                 "each recorded instruction/callee byte anchor matches its address, bytes, decode, and size",
                             ],
                             "analyst_residuals": [
                                 "claim statements and verdict labels are supplied by the ledger author",
                                 "the verifier does not decide whether a statement correctly explains instruction semantics",
                                 "decompiler text and symbol annotations are context, not machine proof",
                             ],
                         }},
        "limits": ["Ghidra's saved inventory did not export a CFG; cfg.blocks are locally derived from ELF bytes.",
                   "Ghidra inferred signatures and registry names remain candidates unless explicitly verified.",
                   "Callgraph omits unresolved indirect calls and callbacks.",
                   "This capsule is a local audit artifact and must not be copied into public registries."],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--address", required=True,
                        help="exact PPU function entry (for example 0x00A5DF74)")
    parser.add_argument("--elf", type=Path, default=ROOT / "game/USRDIR/EBOOT.elf")
    parser.add_argument("--inventory", type=Path, default=ROOT / "build/analysis/ghidra-ppu-export/function_inventory.json")
    parser.add_argument("--ghidra-manifest", type=Path, default=ROOT / "build/analysis/ghidra-ppu-export/analysis_manifest.json")
    parser.add_argument("--signatures", type=Path, default=ROOT / "build/analysis/ghidra-ppu-export/symbol_provenance.json")
    parser.add_argument("--names", type=Path, default=ROOT / "build/analysis/lifter-map/names.json")
    parser.add_argument("--registry", type=Path, default=ROOT / "registry/ppu_symbols.consolidated.json")
    parser.add_argument("--code-inventory", type=Path, default=ROOT / "build/analysis/code_inventory.json")
    parser.add_argument("--ledger", type=Path, default=ROOT / "build/private/ppu_claim_evidence_a5df74.json")
    parser.add_argument("--decomp-export", type=Path)
    parser.add_argument("--ast-report", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    target = canonical_address(args.address)
    output = args.output or ROOT / "build/private/ppu_capsules" / f"{target}.json"
    output = output.resolve()
    private_root = (ROOT / "build/private/ppu_capsules").resolve()
    if output != private_root and private_root not in output.parents:
        parser.error("capsule output must remain under build/private/ppu_capsules")
    try:
        input_paths = {"elf": args.elf, "ghidra_manifest": args.ghidra_manifest,
                       "ghidra_inventory": args.inventory,
                       "ghidra_signatures": args.signatures, "lifter_names": args.names,
                       "semantic_registry": args.registry, "code_inventory": args.code_inventory,
                       "byte_ledger": args.ledger}
        inputs = {key: path.resolve() for key, path in input_paths.items()}
        for path in inputs.values():
            if not path.is_file():
                raise FileNotFoundError(f"required capsule input is missing: {relpath(path)}")
        decomp_path = args.decomp_export
        if decomp_path is None:
            candidate = private_root / f"decomp_{target}.json"
            if candidate.is_file(): decomp_path = candidate
        ast_path = args.ast_report
        hashes = {key: sha256_file(path) for key, path in inputs.items()}
        decomp = load_json(decomp_path) if decomp_path else None
        ast_report = load_json(ast_path) if ast_path else None
        if decomp_path: hashes["selected_decomp"] = sha256_file(decomp_path)
        if ast_path: hashes["lifted_ast_report"] = sha256_file(ast_path)
        capsule = capsule_for(target, elf_path=inputs["elf"],
                              manifest=load_json(inputs["ghidra_manifest"]),
                              inventory=load_json(inputs["ghidra_inventory"]),
                              signatures_doc=load_json(inputs["ghidra_signatures"]),
                              names_doc=load_json(inputs["lifter_names"]),
                              registry_doc=load_json(inputs["semantic_registry"]),
                              code_inventory=load_json(inputs["code_inventory"]),
                              ledger=load_json(inputs["byte_ledger"]), input_hashes=hashes,
                              decomp=decomp, ast_report=ast_report, root=ROOT)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(capsule, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
                          encoding="utf-8")
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
        print(json.dumps({"status": "error", "error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 1
    print(json.dumps({"status": "ok", "output": relpath(output),
                      "address": target, "bytes_sha256": capsule["target"]["bytes_sha256"],
                      "claims": len(capsule["byte_ledger"]["claims"]),
                      "basic_blocks": capsule["cfg"]["basic_block_count"],
                      "decompilation": capsule["ghidra"]["decompilation"]["status"],
                      "lift": capsule["generated_lift"]["status"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
