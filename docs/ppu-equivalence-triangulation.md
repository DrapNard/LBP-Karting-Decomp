# PPU candidate equivalence: local tool check and smoke protocol

- **Date:** 2026-12-07
- **Base revision:** `f8c6799e0ddd32dd621fe1f73f37a8e6fee7e2f0`
- **Scope:** Check whether the installed independent tools can help validate candidate PPU function equivalence. This is separate from capsule reconstruction and makes no naming or role claims.

## What is available locally

- Capstone 5.0.7 decodes PPC64 big-endian.
- Rizin 0.8.2 has a PPC decoder and emits RzIL/ESIL for the tested instructions.
- QEMU user-mode `qemu-ppc64` is installed and executes a static PPC64 ELF.
- Ghidra 12.1.4 headless analysis can load PPC64 ELF and a temporary Java script can retrieve each `Instruction.getPcode()` sequence.
- System Python has no `pypcode` or `angr`; both are available in `/tmp/lbpk-angr-pypcode-venv` (Python 3.12.16, pypcode 4.1.0, angr 10.0.8, Capstone 5.0.7). The committed `tools/verify_ppc64_leaf_contract.py` uses them to cross-check instruction boundaries/effects and run finite register contracts. Its tests pass with that venv. The verifier checks a single basic block against concrete vectors; it does not perform relational equivalence between arbitrary candidate functions.
- The saved Ghidra `function_inventory.json` records function sizes, instruction counts, calls, strings, and structural fingerprints. It does **not** include per-instruction bytes or p-code. Exporting p-code needs a separate Ghidra script.

This gives independent decoding, semantic-effect cross-checks, concrete contract tests, and Ghidra p-code export. It does **not** provide a general proof for arbitrary LBPK candidates: the existing angr verifier checks concrete input vectors rather than two candidate functions relationally; QEMU also checks only the inputs actually run. Calls, global state, TOC data, exceptions, and complete guest state must be modeled before claiming equivalence.

## Reproducible synthetic fixture

The pair below intentionally differs only by an architectural no-op (`ori r0,r0,0`) before the same `addi` and return. The harness compares return values for three inputs under PPC64 emulation. This validates the setup and decoder plumbing, not an arbitrary optimization pass.

Save as `fixture.s`:

```asm
.text
.globl _start
_start:
    li 3, 0
    bl f_original
    mr 30, 3
    li 3, 0
    bl f_candidate
    cmpd 30, 3
    bne fail

    li 3, 1
    bl f_original
    mr 30, 3
    li 3, 1
    bl f_candidate
    cmpd 30, 3
    bne fail

    li 3, -1
    bl f_original
    mr 30, 3
    li 3, -1
    bl f_candidate
    cmpd 30, 3
    bne fail

    li 3, 0
    b done
fail:
    li 3, 1
done:
    li 0, 1
    sc

.globl f_original
.type f_original,@function
f_original:
    addi 3, 3, 1
    blr
.size f_original,.-f_original

.globl f_candidate
.type f_candidate,@function
f_candidate:
    ori 0, 0, 0
    addi 3, 3, 1
    blr
.size f_candidate,.-f_candidate
```

Build and run it without a target sysroot:

```sh
clang --target=powerpc64-unknown-linux-gnu -nostdlib -fuse-ld=lld \
  -Wl,-static -Wl,--no-dynamic-linker -no-pie -Wl,-e,_start \
  fixture.s -o fixture.elf
qemu-ppc64 ./fixture.elf
echo $?
```

Expected exit status: `0`. A nonzero status indicates the return values differed for a tested input. This is a finite test, not a proof over all machine states.

The already-committed Capstone/pypcode/angr leaf verifier can be smoke-tested with its synthetic contract tests:

```sh
/tmp/lbpk-angr-pypcode-venv/bin/python -m unittest tests/test_verify_ppc64_leaf_contract.py
```

For `addi r3,r3,1; blr`, the local run reported full 8-byte coverage and matching Capstone/pypcode instruction boundaries; angr/VEX agreed on two instructions, no memory access, and `Ijk_Ret`. The supplied concrete assertions returned `r3=1` for `r3=0` and `r3=0` for `r3=0xffffffffffffffff`. It emitted a warning that Unicorn acceleration is unavailable; the VEX path completed successfully.

Check independent decode of the function instruction streams:

```sh
rz-asm -a ppc -b 64 -e -o 0x10000 -d '38630001 4e800020'
rz-asm -a ppc -b 64 -e -o 0x10008 -d '60000000 38630001 4e800020'
```

Expected Rizin mnemonics:

```text
addi r3, r3, 1
blr
nop
addi r3, r3, 1
blr
```

Capstone equivalent check:

```sh
python3 - <<'PY'
from capstone import Cs, CS_ARCH_PPC, CS_MODE_64, CS_MODE_BIG_ENDIAN
cs = Cs(CS_ARCH_PPC, CS_MODE_64 | CS_MODE_BIG_ENDIAN)
for addr, code in ((0x10000, '38630001 4e800020'),
                   (0x10008, '60000000 38630001 4e800020')):
    print([(hex(i.address), i.mnemonic, i.op_str)
           for i in cs.disasm(bytes.fromhex(code), addr)])
PY
```

Expected Capstone mnemonic/address sequences match Rizin. The test run produced Ghidra p-code for the same instructions: the first function contains `INT_ADD r3, r3, 1` then `RETURN LR`; the candidate adds `INT_OR r0, r0, 0` before the same add and return. The Ghidra Java API used was `Instruction.getPcode()` from an `analyzeHeadless` post-script; the default saved JSON inventory does not include that detail.

To reproduce the Ghidra side after building `fixture.elf`, save this as `PcodeDump.java` in a temporary script directory:

```java
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.pcode.PcodeOp;

public class PcodeDump extends GhidraScript {
    public void run() throws Exception {
        for (String arg : getScriptArgs()) {
            Address addr = toAddr(Long.parseUnsignedLong(arg, 16));
            println("FUNCTION " + arg);
            disassemble(addr);
            Instruction ins = getInstructionAt(addr);
            for (int n = 0; ins != null && n < 8; n++, ins = ins.getNext()) {
                println(ins.getAddress() + " " + ins);
                for (PcodeOp op : ins.getPcode()) println("  " + op);
                if (ins.getMnemonicString().equalsIgnoreCase("blr")) break;
            }
        }
    }
}
```

Then run (the project directory must exist):

```sh
mkdir -p tmp-ghidra/project
orig=$(llvm-nm -n fixture.elf | awk '$3 == "f_original" {print $1}')
cand=$(llvm-nm -n fixture.elf | awk '$3 == "f_candidate" {print $1}')
"$GHIDRA_INSTALL_DIR/support/analyzeHeadless" tmp-ghidra/project PpuSmoke \
  -import fixture.elf -processor PowerPC:BE:64:64-32addr \
  -postScript PcodeDump.java "$orig" "$cand" \
  -scriptPath tmp-ghidra -noanalysis
```

The headless run used Ghidra's bundled JDK 21 despite the host `java` being JDK 8. The temporary project/script/output can be removed after inspection.

## Candidate evaluation protocol

For each real candidate pair, first require the same target ISA, endianness, ABI assumptions, and verified function boundaries. Then:

1. Extract and retain exact bytes, relocation/TOC references, and the caller/callee context for both functions.
2. Decode both byte ranges with Capstone and a second decoder. Any boundary or instruction disagreement stops the comparison for manual review.
3. Export per-instruction Ghidra p-code with a temporary headless script. Compare control-flow edges, register/memory effects, helper calls, and return behavior; treat a structural fingerprint match as a similarity signal only.
4. If a standalone PPC64 execution harness can reproduce required state and dependencies, compare outputs and observable memory for a documented input corpus under `qemu-ppc64`. Record uncovered inputs and side effects.
5. Promote a candidate only after a proof-capable checker or exhaustive bounded/model-based validation covers the relevant state. The default environment lacks Z3 and Alive2; `pypcode` and `angr` were exercised only in a temporary venv on synthetic code. The steps above are triage and differential evidence—not a general proof of equivalence.

No project source, registry, Ghidra project, or generated game file was modified by this assessment.
