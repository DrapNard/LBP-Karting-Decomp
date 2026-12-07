#!/usr/bin/env python3
"""Validate byte-anchored claims without treating pseudocode as proof.

The ledger records an analyst's classification; this checker verifies that
instruction evidence still matches the named ELF. It does not derive program
semantics from decompiler text. See tests/test_check_evidence_ledger.py.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

try:
    from capstone import CS_ARCH_PPC, CS_MODE_64, CS_MODE_BIG_ENDIAN, Cs
    from capstone.ppc import PPC_OP_IMM, PPC_OP_MEM, PPC_OP_REG
except ImportError as exc:  # pragma: no cover - environment dependent
    raise SystemExit("check_evidence_ledger requires Python Capstone") from exc

# Reuse the repository's ELF mapping implementation; do not duplicate the
# function-range and segment logic from verify_ppu_engines.py.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_ppu_engines import map_virtual_range, parse_elf64_load_segments  # noqa: E402


SCHEMA = "lbpk.claim-evidence.v1"
VERDICTS = {"confirmed", "contradicted", "unresolved"}


class LedgerError(ValueError):
    pass


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_address(value: Any) -> int:
    if isinstance(value, int):
        return value
    return int(str(value), 16)


def load_function(elf: bytes, function: dict[str, Any]) -> tuple[int, bytes]:
    address = parse_address(function.get("address"))
    size = function.get("size_bytes")
    if not isinstance(size, int) or size <= 0 or size % 4:
        raise LedgerError("function size_bytes must be a positive multiple of four")
    offset = map_virtual_range(parse_elf64_load_segments(elf), address, size)
    if offset is None:
        raise LedgerError(f"function range 0x{address:X}+0x{size:X} is not file-backed in ELF")
    return address, elf[offset : offset + size]


def decode_function(address: int, code: bytes) -> list[Any]:
    decoder = Cs(CS_ARCH_PPC, CS_MODE_64 | CS_MODE_BIG_ENDIAN)
    decoder.detail = True
    rows = list(decoder.disasm(code, address))
    covered = sum(len(row.bytes) for row in rows)
    if covered != len(code) or any(row.size != 4 for row in rows):
        raise LedgerError(f"function does not decode as a complete PPC instruction stream ({covered}/{len(code)} bytes)")
    return rows


def instruction_at(rows: dict[int, Any], value: Any) -> Any:
    pc = parse_address(value)
    if pc not in rows:
        raise LedgerError(f"semantic predicate references no instruction at 0x{pc:X}")
    return rows[pc]


def reg_operand(insn: Any, index: int) -> str | None:
    if index >= len(insn.operands) or insn.operands[index].type != PPC_OP_REG:
        return None
    return insn.reg_name(insn.operands[index].reg)


def imm_operand(insn: Any, index: int) -> int | None:
    if index >= len(insn.operands) or insn.operands[index].type != PPC_OP_IMM:
        return None
    return int(insn.operands[index].imm)


def mem_operand(insn: Any, index: int) -> tuple[str | None, int] | None:
    if index >= len(insn.operands) or insn.operands[index].type != PPC_OP_MEM:
        return None
    mem = insn.operands[index].mem
    return insn.reg_name(mem.base), int(mem.disp)


def hex_addr(value: Any) -> str:
    return f"0x{parse_address(value):X}"


def render_predicate(rule: dict[str, Any]) -> str:
    """Canonical claim text generated only for implemented machine predicates."""
    kind = rule.get("type")
    if kind == "ppc_load_add_store_increment":
        base, offset = rule["base_reg"], int(rule["displacement"])
        source, result, amount = rule["loaded_reg"], rule["result_reg"], int(rule["increment"])
        return (f"Memory [{base}+0x{offset:X}] is loaded into {source}, then {result} receives "
                f"{source} + {amount} and is stored back to [{base}+0x{offset:X}].")
    if kind == "ppc_call_guarded_field_stores":
        offsets = ", ".join(str(int(x["displacement"])) for x in rule["stores"])
        return (f"When {hex_addr(rule['call_target'])} is called with {rule['arg_reg']}="
                f"0x{int(rule['call_argument']):X}, a zero {rule['return_reg']} branches to "
                f"{hex_addr(rule['null_target'])}; the nonzero path stores through {rule['return_reg']} "
                f"at offsets [{offsets}].")
    if kind == "ppc_alias_store_offsets":
        offsets = ", ".join(str(int(x)) for x in rule["claimed_offsets"])
        return (f"After {rule['alias_reg']} is copied from {rule['source_reg']}, stores through "
                f"{rule['alias_reg']} use exactly offsets [{offsets}] through function return.")
    raise LedgerError(f"unsupported semantic predicate: {kind!r}")


def evaluate_predicate(rule: dict[str, Any], address: int, code: bytes,
                       instructions: list[Any]) -> str:
    """Return a deterministic verdict for a deliberately narrow PPC pattern."""
    by_address = {row.address: row for row in instructions}
    kind = rule.get("type")
    if kind == "ppc_load_add_store_increment":
        load = instruction_at(by_address, rule["load_pc"])
        add = instruction_at(by_address, rule["add_pc"])
        store = instruction_at(by_address, rule["store_pc"])
        offset, delta = int(rule["displacement"]), int(rule["increment"])
        base, loaded, result = rule["base_reg"], rule["loaded_reg"], rule["result_reg"]
        matches = (
            load.mnemonic == "lwz" and reg_operand(load, 0) == loaded
            and mem_operand(load, 1) == (base, offset)
            and add.mnemonic == "addic" and reg_operand(add, 0) == result
            and reg_operand(add, 1) == loaded and imm_operand(add, 2) == delta
            and store.mnemonic == "stw" and reg_operand(store, 0) == result
            and mem_operand(store, 1) == (base, offset)
            and load.address < add.address < store.address
        )
        return "confirmed" if matches else "contradicted"

    if kind == "ppc_call_guarded_field_stores":
        setup = instruction_at(by_address, rule["setup_pc"])
        call = instruction_at(by_address, rule["call_pc"])
        compare = instruction_at(by_address, rule["compare_pc"])
        branch = instruction_at(by_address, rule["branch_pc"])
        arg_reg, ret_reg = rule["arg_reg"], rule["return_reg"]
        null_target = parse_address(rule["null_target"])
        matches = (
            setup.mnemonic == "li" and reg_operand(setup, 0) == arg_reg
            and imm_operand(setup, 1) == int(rule["call_argument"])
            and call.mnemonic == "bl" and imm_operand(call, 0) == parse_address(rule["call_target"])
            and setup.address < call.address < compare.address < branch.address
            and compare.mnemonic == "cmpwi" and reg_operand(compare, 0) == ret_reg
            and imm_operand(compare, 1) == 0
            and branch.mnemonic == "beq" and imm_operand(branch, 0) == null_target
        )
        stores = rule["stores"]
        if not isinstance(stores, list) or not stores:
            raise LedgerError("guarded-store predicate requires a nonempty stores list")
        for expected in stores:
            insn = instruction_at(by_address, expected["pc"])
            if not (insn.mnemonic == "stw" and reg_operand(insn, 0) == expected["value_reg"]
                    and mem_operand(insn, 1) == (ret_reg, int(expected["displacement"]))
                    and branch.address < insn.address < null_target):
                matches = False
        if any(parse_address(row["pc"]) >= null_target for row in stores):
            matches = False
        return "confirmed" if matches else "contradicted"

    if kind == "ppc_alias_store_offsets":
        alias = instruction_at(by_address, rule["alias_pc"])
        alias_reg, source_reg = rule["alias_reg"], rule["source_reg"]
        matches_alias = (alias.mnemonic == "ori" and reg_operand(alias, 0) == alias_reg
                         and reg_operand(alias, 1) == source_reg and imm_operand(alias, 2) == 0)
        actual_offsets = []
        for insn in instructions:
            if insn.address <= alias.address:
                continue
            if not insn.mnemonic.startswith("st") or len(insn.operands) < 2:
                continue
            memory = mem_operand(insn, 1)
            if memory and memory[0] == alias_reg:
                actual_offsets.append(memory[1])
        claimed = [int(x) for x in rule["claimed_offsets"]]
        matches = matches_alias and actual_offsets == claimed
        return "confirmed" if matches else "contradicted"

    raise LedgerError(f"unsupported semantic predicate: {kind!r}")


def verify_evidence(row: dict[str, Any], address: int, code: bytes,
                    instructions: list[Any], by_address: dict[int, Any],
                    elf: bytes, segments: list[dict[str, int]]) -> None:
    kind = row.get("kind")
    if kind == "decoded_instruction":
        pc = parse_address(row.get("address"))
        insn = by_address.get(pc)
        if insn is None:
            raise LedgerError(f"instruction evidence points outside decoded function: 0x{pc:X}")
        if row.get("bytes_sha256") != sha256(bytes(insn.bytes)):
            raise LedgerError(f"instruction byte hash mismatch at 0x{pc:X}")
        if row.get("mnemonic") != insn.mnemonic or row.get("operands", "") != insn.op_str:
            raise LedgerError(f"decoded instruction mismatch at 0x{pc:X}: {insn.mnemonic} {insn.op_str}")
        if row.get("instruction_size") != insn.size:
            raise LedgerError(f"instruction size mismatch at 0x{pc:X}")
        return

    if kind == "complete_function_decode":
        if row.get("function_sha256") != sha256(code):
            raise LedgerError("complete-function evidence hash does not match ELF bytes")
        if row.get("instruction_count") != len(instructions):
            raise LedgerError("complete-function evidence instruction count mismatch")
        if parse_address(row.get("address")) != address or row.get("size_bytes") != len(code):
            raise LedgerError("complete-function evidence range does not match target function")
        return

    if kind == "callee_binary":
        callee_address = parse_address(row.get("address"))
        callee_size = row.get("size_bytes")
        if not isinstance(callee_size, int) or callee_size <= 0 or callee_size % 4:
            raise LedgerError("callee_binary evidence requires a positive size_bytes multiple of four")
        offset = map_virtual_range(segments, callee_address, callee_size)
        if offset is None:
            raise LedgerError(f"callee range 0x{callee_address:X}+0x{callee_size:X} is not file-backed")
        callee_code = elf[offset : offset + callee_size]
        if row.get("bytes_sha256") != sha256(callee_code):
            raise LedgerError(f"callee byte hash mismatch at 0x{callee_address:X}")
        callee_instructions = decode_function(callee_address, callee_code)
        if row.get("instruction_count") != len(callee_instructions):
            raise LedgerError(f"callee instruction count mismatch at 0x{callee_address:X}")
        return

    # Textual decompiler output, symbol names, model output and analyst notes
    # are context. They can support an unresolved entry but never a verdict.
    if kind in {"decompiler_text", "model_text", "symbol_annotation", "analyst_note", "callee_not_reviewed"}:
        if not isinstance(row.get("detail"), str) or not row["detail"].strip():
            raise LedgerError(f"{kind} evidence requires a non-empty detail")
        return
    raise LedgerError(f"unsupported evidence kind: {kind!r}")


def verify_ledger(ledger: dict[str, Any], elf_path: Path) -> dict[str, Any]:
    if ledger.get("schema") != SCHEMA:
        raise LedgerError(f"ledger schema must be {SCHEMA}")
    elf = elf_path.read_bytes()
    expected_elf_hash = ledger.get("source", {}).get("elf_sha256")
    actual_elf_hash = sha256(elf)
    if expected_elf_hash != actual_elf_hash:
        raise LedgerError("source ELF SHA-256 does not match ledger")

    function = ledger.get("target")
    if not isinstance(function, dict):
        raise LedgerError("ledger requires target function metadata")
    address, code = load_function(elf, function)
    segments = parse_elf64_load_segments(elf)
    if function.get("bytes_sha256") != sha256(code):
        raise LedgerError("target function bytes SHA-256 does not match ledger")
    instructions = decode_function(address, code)
    by_address = {row.address: row for row in instructions}

    claims = ledger.get("claims")
    if not isinstance(claims, list) or not claims:
        raise LedgerError("ledger requires a non-empty claims array")
    ids: set[str] = set()
    counts = {verdict: 0 for verdict in VERDICTS}
    for claim in claims:
        if not isinstance(claim, dict):
            raise LedgerError("each claim must be an object")
        claim_id, verdict = claim.get("id"), claim.get("verdict")
        if not isinstance(claim_id, str) or not claim_id or claim_id in ids:
            raise LedgerError(f"claim id missing or duplicated: {claim_id!r}")
        ids.add(claim_id)
        if verdict not in VERDICTS:
            raise LedgerError(f"claim {claim_id}: invalid verdict {verdict!r}")
        if not isinstance(claim.get("statement"), str) or not claim["statement"].strip():
            raise LedgerError(f"claim {claim_id}: statement is required")
        evidence = claim.get("evidence", [])
        if not isinstance(evidence, list):
            raise LedgerError(f"claim {claim_id}: evidence must be an array")
        for item in evidence:
            if not isinstance(item, dict):
                raise LedgerError(f"claim {claim_id}: evidence entries must be objects")
            verify_evidence(item, address, code, instructions, by_address, elf, segments)
        rule = claim.get("machine_rule")
        if verdict in {"confirmed", "contradicted"}:
            if not isinstance(rule, dict):
                raise LedgerError(f"claim {claim_id}: definitive verdict requires a supported machine_rule")
            canonical_statement = render_predicate(rule)
            if claim["statement"] != canonical_statement:
                raise LedgerError(f"claim {claim_id}: statement does not match canonical machine_rule wording")
            machine_verdict = evaluate_predicate(rule, address, code, instructions)
            if verdict != machine_verdict:
                raise LedgerError(
                    f"claim {claim_id}: authored verdict {verdict} conflicts with machine verdict {machine_verdict}"
                )
        elif rule is not None:
            raise LedgerError(f"claim {claim_id}: supported machine_rule is decidable; do not mark unresolved")
        elif not claim.get("unresolved_reason"):
            raise LedgerError(f"claim {claim_id}: unresolved verdict requires unresolved_reason")
        counts[verdict] += 1

    return {
        "schema": SCHEMA,
        "ledger": str(ledger.get("ledger_id", "unnamed")),
        "source_elf_sha256": actual_elf_hash,
        "target": f"0x{address:08X}",
        "target_size_bytes": len(code),
        "target_instruction_count": len(instructions),
        "claims": counts,
        "passed": True,
        "meaning": "evidence anchors match; verdicts remain analyst classifications, not automatic semantic proofs",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ledger", required=True, type=Path)
    parser.add_argument("--elf", required=True, type=Path)
    args = parser.parse_args()
    try:
        result = verify_ledger(json.loads(args.ledger.read_text(encoding="utf-8")), args.elf)
    except (OSError, json.JSONDecodeError, LedgerError, KeyError, TypeError, ValueError) as exc:
        print(json.dumps({"passed": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
