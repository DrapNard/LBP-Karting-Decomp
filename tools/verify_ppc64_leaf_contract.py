#!/usr/bin/env python3
"""Cross-check a synthetic PPC64 big-endian basic block with independent tools.

This verifies decode boundaries with Capstone and pypcode, side-effect/control
metadata with pypcode and angr/VEX, and user-supplied concrete register
contracts by executing the bytes in angr. It does not infer a C/C++ signature
or prove equivalence beyond explicit assertions and test vectors.

Example input is deliberately supplied as command-line bytes, so this tool
does not depend on or publish any game binary or extracted function data.
"""
from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import sys
from typing import Any

SCHEMA = "ppc64.synthetic-leaf-contract.v1"
PYP_CODE = "PowerPC:BE:64:64-32addr"
ANGR_ARCH = "ppc64"


def parse_int(value: Any) -> int:
    if isinstance(value, bool):
        raise ValueError("boolean is not an integer register value")
    if isinstance(value, int):
        return value
    text = str(value).strip().replace("_", "")
    return int(text, 0)


def parse_code_hex(text: str) -> bytes:
    try:
        raw = bytes.fromhex(text)
    except ValueError as exc:
        raise ValueError(f"invalid --bytes-hex value: {exc}") from exc
    if not raw:
        raise ValueError("instruction byte sequence is empty")
    if len(raw) % 4:
        raise ValueError("PPC64 instruction bytes must be a multiple of 4")
    return raw


def _load_engines():
    try:
        import angr
        import capstone
        import pypcode
        from capstone import CS_ARCH_PPC, CS_MODE_64, CS_MODE_BIG_ENDIAN
    except ImportError as exc:
        raise RuntimeError(
            "verification requires angr, Capstone, and pypcode in the active Python environment"
        ) from exc
    return angr, capstone, pypcode, CS_ARCH_PPC, CS_MODE_64, CS_MODE_BIG_ENDIAN


def verify(code: bytes, address: int, contract: dict[str, Any] | None = None) -> dict[str, Any]:
    """Verify instruction coverage and optional finite register contract."""
    if address < 0 or address > 0xFFFFFFFFFFFFFFFF or address % 4:
        raise ValueError("address must be an aligned unsigned 64-bit value")
    if address + len(code) > 0x10000000000000000:
        raise ValueError("code range overflows the 64-bit address space")
    angr, capstone, pypcode, arch_ppc, mode64, mode_be = _load_engines()

    cap = capstone.Cs(arch_ppc, mode64 | mode_be)
    cap.detail = True
    cap_ins = list(cap.disasm(code, address))
    cap_coverage = sum(ins.size for ins in cap_ins)
    if cap_coverage != len(code) or any(ins.size != 4 for ins in cap_ins):
        raise ValueError(f"Capstone coverage is incomplete: decoded {cap_coverage}/{len(code)} bytes")

    language = pypcode.ArchLanguage.from_id(PYP_CODE)
    pcode_context = pypcode.Context(language)
    pcode_ins = pcode_context.disassemble(code, base_address=address).instructions
    pcode_coverage = sum(ins.length for ins in pcode_ins)
    if pcode_coverage != len(code) or any(ins.length != 4 for ins in pcode_ins):
        raise ValueError(f"pypcode coverage is incomplete: decoded {pcode_coverage}/{len(code)} bytes")
    cap_boundaries = [(ins.address, ins.size) for ins in cap_ins]
    pcode_boundaries = [(ins.addr.offset, ins.length) for ins in pcode_ins]
    if cap_boundaries != pcode_boundaries:
        raise ValueError("Capstone and pypcode instruction address/length boundaries disagree")

    translation = pcode_context.translate(code, base_address=address)
    pcode_counts = Counter(str(op.opcode).split(".")[-1] for op in translation.ops)
    pcode_effects = {
        "loads": pcode_counts["LOAD"], "stores": pcode_counts["STORE"],
        "calls": pcode_counts["CALL"] + pcode_counts["CALLIND"],
        "branches": pcode_counts["BRANCH"] + pcode_counts["BRANCHIND"],
        "conditional_branches": pcode_counts["CBRANCH"],
        "returns": pcode_counts["RETURN"],
        "opcode_counts": dict(sorted(pcode_counts.items())),
    }

    project = angr.load_shellcode(code, arch=ANGR_ARCH, load_address=address)
    block = project.factory.block(address, size=len(code), opt_level=0)
    if block.bytes != code or block.size != len(code):
        raise ValueError("angr block bytes or extent differ from the input sequence")
    vex_counts = Counter(type(statement).__name__ for statement in block.vex.statements)
    vex_stores = vex_counts["Store"] + vex_counts["StoreG"]
    vex_loads = sum(type(expression).__name__ in ("Load", "LoadG")
                    for expression in block.vex.expressions)
    vex_jumpkind = block.vex.jumpkind
    vex_calls = int(vex_jumpkind == "Ijk_Call")
    effects = {
        "pypcode": pcode_effects,
        "angr_vex": {
            "instruction_count": block.vex.instructions,
            "jumpkind": vex_jumpkind,
            "loads_or_guarded_loads": vex_loads,
            "stores_or_guarded_stores": vex_stores,
            "calls": vex_calls,
            "dirty_or_helper_statements": vex_counts["Dirty"],
            "statement_counts": dict(sorted(vex_counts.items())),
        },
    }
    assertions = (contract or {}).get("assertions", {})
    if assertions.get("no_memory", False):
        if pcode_effects["loads"] or pcode_effects["stores"] or vex_loads or vex_stores:
            raise ValueError("contract assertion failed: memory operations were decoded")
    if assertions.get("no_calls", False):
        if pcode_effects["calls"] or vex_calls:
            raise ValueError("contract assertion failed: call/dirty effects were decoded")
    if assertions.get("no_branches", False):
        if (pcode_effects["branches"] or pcode_effects["conditional_branches"]
                or vex_jumpkind not in ("Ijk_Ret", "Ijk_Boring")):
            raise ValueError("contract assertion failed: control-flow branch was decoded")

    case_results = []
    cases = (contract or {}).get("cases", [])
    if cases and (pcode_effects["loads"] or pcode_effects["stores"] or vex_loads or vex_stores):
        raise ValueError("concrete register cases currently require a block with no memory effects")
    for index, case in enumerate(cases):
        state = project.factory.blank_state(addr=address, add_options={
            angr.options.ZERO_FILL_UNCONSTRAINED_REGISTERS,
            angr.options.ZERO_FILL_UNCONSTRAINED_MEMORY,
        })
        state.regs.lr = parse_int(case.get("registers", {}).get("lr", address + len(code)))
        for register, value in case.get("registers", {}).items():
            try:
                setattr(state.regs, register.lower(), parse_int(value))
            except (AttributeError, TypeError, ValueError) as exc:
                raise ValueError(f"case {index}: cannot initialize register {register!r}: {exc}") from exc
        successors = project.factory.successors(
            state, addr=address, num_inst=block.vex.instructions
        ).flat_successors
        if len(successors) != 1:
            raise ValueError(
                f"case {index}: expected one straight-line successor, angr produced {len(successors)}"
            )
        successor = successors[0]
        jumpkind = successor.history.jumpkind
        expected_jumpkind = case.get("expected_jumpkind")
        if expected_jumpkind is not None and jumpkind != expected_jumpkind:
            raise ValueError(
                f"case {index}: expected jumpkind {expected_jumpkind}, got {jumpkind}"
            )
        actual = {}
        for register, expected in case.get("expected_registers", {}).items():
            try:
                expression = getattr(successor.regs, register.lower())
                observed = successor.solver.eval(expression)
            except (AttributeError, TypeError) as exc:
                raise ValueError(f"case {index}: unknown output register {register!r}") from exc
            expected_int = parse_int(expected)
            if observed != expected_int:
                raise ValueError(
                    f"case {index}: {register} expected 0x{expected_int:X}, got 0x{observed:X}"
                )
            actual[register.lower()] = f"0x{observed:X}"
        case_results.append({
            "case_index": index, "jumpkind": jumpkind,
            "expected_registers_matched": actual,
            "input_registers": {k.lower(): f"0x{parse_int(v):X}"
                                for k, v in case.get("registers", {}).items()},
        })

    return {
        "schema": SCHEMA,
        "input": {"base_address": f"0x{address:X}", "size_bytes": len(code),
                  "bytes_sha256": __import__("hashlib").sha256(code).hexdigest()},
        "engines": {"capstone": capstone.__version__, "pypcode": pypcode.__version__,
                    "angr": angr.__version__, "pypcode_language": PYP_CODE,
                    "angr_arch": project.arch.name, "angr_endianness": project.arch.memory_endness},
        "coverage": {
            "capstone_instruction_count": len(cap_ins),
            "pypcode_instruction_count": len(pcode_ins),
            "angr_instruction_count": block.vex.instructions,
            "capstone_decoded_bytes": cap_coverage,
            "pypcode_decoded_bytes": pcode_coverage,
            "all_bytes_covered": cap_coverage == len(code) == pcode_coverage,
            "instruction_boundaries_match": True,
            "instructions": [{
                "address": f"0x{c.address:X}", "size_bytes": c.size,
                "bytes_hex": c.bytes.hex(), "capstone": f"{c.mnemonic} {c.op_str}".strip(),
                "pypcode": p.mnem,
            } for c, p in zip(cap_ins, pcode_ins)],
        },
        "effects": effects,
        "assertions": assertions,
        "contract_case_count": len(case_results),
        "contract_cases": case_results,
        "limits": [
            "Concrete cases validate only the supplied register vectors.",
            "No source-level signature, parameter type, or semantic role is inferred.",
            "Only one straight-line basic block is executed; multi-successor blocks are rejected for contract cases.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bytes-hex", required=True, help="synthetic PPC64 BE instruction bytes as hex")
    parser.add_argument("--address", type=lambda text: int(text, 0), default=0x10000)
    parser.add_argument("--contract", type=Path, help="JSON assertions and concrete register cases")
    parser.add_argument("--output", type=Path, help="write JSON report; stdout by default")
    args = parser.parse_args()
    try:
        code = parse_code_hex(args.bytes_hex)
        contract = json.loads(args.contract.read_text(encoding="utf-8")) if args.contract else None
        report = verify(code, args.address, contract)
    except (OSError, json.JSONDecodeError, RuntimeError, ValueError) as exc:
        parser.exit(2, f"verify_ppc64_leaf_contract: {exc}\n")
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
