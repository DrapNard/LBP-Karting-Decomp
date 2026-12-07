# LBPK code analysis and bounded benchmarks

## Reuse the saved Ghidra analysis

```sh
python3 tools/analyze_game_code.py \
  --elf game/USRDIR/EBOOT.elf \
  --output-dir build/analysis
```

The command checks the saved analysis against the ELF hash and reuses it. Pass
`--refresh-ghidra` only when intentionally refreshing the saved project. The
combined compact report is `build/analysis/code_inventory.json`; lifter inputs,
direct call graph, signature candidates, replacement candidates, and summary
are emitted separately under `build/analysis/lifter-map/`.

`functions.json` preserves the existing whole-title lift segmentation.
`ghidra_functions.json` carries Ghidra's exact function ranges for bounded
analysis. The Ghidra map missed generated definitions, so it must not replace
the whole-title segmentation. Replacement exclusion requires a registry entry
with verified ABI and semantic equivalence evidence. An absent call-graph edge
never proves a function is dead.

## Bounded PPU and SPU benchmarks

Before a benchmark run, pin the exact inputs and inspect the bounded sample
without generating or compiling code:

```sh
python3 tools/prepare_benchmark_corpus.py --kind ppu \
  --elf game/USRDIR/EBOOT.elf --functions out/EBOOT.functions.json \
  --percentiles 25 50 90 99 \
  --output build/private/benchmark_corpus_ppu.json
python3 tools/prepare_benchmark_corpus.py --kind spu \
  --percentiles 0 25 50 90 100 \
  --output build/private/benchmark_corpus_spu.json
python3 tools/test_prepare_benchmark_corpus.py
```

The preflight is deterministic for unchanged inputs and records their SHA-256,
the selected guest ranges or generated SPU source hashes, and source volume.
It does not lift, compile, or execute workloads. The private output is not a
performance result; use the bounded benchmark commands below for measurements.

```sh
python3 tools/benchmark_lifter_matrix.py \
  --elf game/USRDIR/EBOOT.elf \
  --functions out/EBOOT.functions.json \
  --output-dir build/analysis/lifter_matrix

# Add a real function containing many VMX vperm instructions, and compile the
# SSSE3 path explicitly on x86-64. Select an optional --extra-address from
# the local inventory; guest addresses are intentionally not embedded here.
python3 tools/benchmark_lifter_matrix.py \
  --elf game/USRDIR/EBOOT.elf \
  --functions out/EBOOT.functions.json \
  --report-dir build/analysis/vperm \
  --compiler-flag=-mssse3

python3 tools/benchmark_spu_sample.py \
  --output build/analysis/spu_compile_matrix.json
```

The PPU matrix selects real function ranges by size quantile and compares
lifter levels with GCC and Clang at O0/O2. The SPU matrix selects raw jobs and
multi-image code by size quantile and measures compile/code metrics. SPU runtime
is deliberately omitted because these jobs need their original SPURS, DMA, and
Local Store contract; standalone timing would not be representative.

The PPU runtime number is one safe context-only function, not an average across
the selected functions or a gameplay measurement. The sample supports
source/code-size and compile comparisons; it does not establish whole-game
frame-rate impact.

## Execution and rendering boundaries

The runtime already runs guest PPU threads on host threads and dispatches SPURS
tasks asynchronously. Each guest thread/task retains its ordered instruction
stream and synchronization contract. RSX commands are decoded by the CPU and
draw work is recorded/submitted through Vulkan for GPU execution. Do not make
individual guest instructions concurrent; barriers, DMA, signals, and command
ordering define observable guest behavior.

## Unknown-function navigation candidates

Use the saved Ghidra export to group unnamed functions by matching instruction
shape and resolved direct-call neighborhoods. This runs locally over the cached
JSON and does not launch Ghidra:

```sh
python3 tools/group_unknown_functions.py \
  --ghidra-functions build/analysis/ghidra-ppu-export/function_inventory.json \
  --symbols build/analysis/ghidra-ppu-export/symbol_provenance.json \
  --registry registry/ppu_symbols.consolidated.json \
  --output build/analysis/unknown-function-clusters.json
python3 tools/test_group_unknown_functions.py
```

Every output cluster has low candidate confidence. Ghidra fingerprints hash
mnemonic/operand/flow shape and are similarity hints, not proofs; direct graph
edges omit unresolved indirect calls and callbacks. The groups support manual
navigation in Ghidra, but do not assign semantic roles, rename symbols, remove
functions, or authorize native replacements.

## Callgraph community candidates

To compare NetworkX Louvain and igraph Leiden on the saved direct-call graph,
install the optional graph packages in an isolated environment and consume the
cached Ghidra JSON (no Ghidra run is started):

```sh
python3 -m venv /tmp/lbpk-graph-venv
/tmp/lbpk-graph-venv/bin/python -m pip install networkx igraph leidenalg
/tmp/lbpk-graph-venv/bin/python tools/cluster_callgraph.py \
  --ghidra-functions build/analysis/ghidra-ppu-export/function_inventory.json \
  --annotations registry/ppu_symbols.consolidated.json \
  --output build/analysis/callgraph-communities.json \
  --members-output build/analysis/callgraph-membership.tsv \
  --seed 42 --resolution 1.0 --leiden-iterations 2
python3 tools/test_cluster_callgraph.py
```

The report pins hashes of the function inventory and saved Ghidra manifest,
tool versions, seed and algorithm parameters. Community IDs are normalized by
the smallest guest address. The optional membership TSV and report are private
analysis products derived from LBPK and should stay in ignored build output.
Only resolved direct calls are used; direction is discarded for clustering,
and indirect calls/callbacks can be absent. Registry alignment is summarized
as a candidate statistic. Communities never prove modules or semantics and
never authorize renaming, deletion, or replacement.

Schema 2 also reports `claim_coverage`: counts of Ghidra-produced inventory
fields, registry rows matched to the saved graph, classified/named functions,
and the registry's literal confidence values (`observed`, `inferred`, etc.).
It deliberately reports independent machine verification as unavailable because
the current registry has no structured verification record. A confidence label,
free-text evidence, or source string is counted but never treated as proof.

## ELF executable-segment byte partition

To separate loader `PF_X` bytes from ELF section declarations and saved Ghidra
instruction/body ranges, run:

```sh
python3 tools/audit_ppu_section_coverage.py
```

The private report partitions `PT_LOAD PF_X` bytes outside Ghidra executable
memory by `SHF_EXECINSTR`, allocated non-executable sections, and bytes outside
allocated sections. Section flags are reported as metadata categories; the
audit does not infer that every byte in a non-executable section is semantic
data, nor that every byte in an executable section is an instruction.

Optional dependencies are NetworkX (BSD-3-Clause), python-igraph
(GPL-2.0-or-later), and leidenalg (GPL-3.0-or-later). Install only the backend
you need in an isolated environment; the analysis script itself has no runtime
dependency when imported for its graph projection and synthetic tests.

## Independent PPU function-boundary candidates

The repository's `find_functions.py` detector can be compared with the saved
Ghidra Listing without treating heuristic ranges as confirmed functions:

```sh
python3 ps3recomp/tools/find_functions.py game/USRDIR/EBOOT.elf \
  --json --call-graph >/tmp/lbpk-find-functions.json
python3 tools/audit_ppu_detector_candidates.py \
  --detector /tmp/lbpk-find-functions.json
python3 -m unittest tests.test_audit_ppu_detector_candidates -v
```

The address-free result is written under `build/private/`. It compares starts,
instruction coverage, existing function bodies, OPD entries, generated
definitions, and direct references. Even a complete prologue/epilogue shape
remains a candidate until its boundary has independent evidence; the audit
does not add functions to the inventory.

## Cell-only VMX decode gaps

The saved Ghidra language, Capstone, pypcode, and LLVM may stop at Cell-only
VMX instructions such as `lvlx`. The local PPU decoder recognizes these
opcodes, so this audit follows statically reachable control flow from exact
Ghidra function entries whose body ends immediately before a Cell VMX memory
instruction:

```sh
python3 tools/audit_ppu_cell_vmx_reachability.py
python3 -m unittest tests.test_audit_ppu_cell_vmx_reachability -v
python3 tools/summarize_structural_coverage.py
```

Its private report records CFG walks and distinct reachable bytes. These
remain candidates, are excluded from confirmed structural byte coverage, and
do not establish new function boundaries. The Cell instruction family and
semantics are specified in the [IBM Cell Vector/SIMD Programming Environments
Manual](https://arcb.csc.ncsu.edu/~mueller/cluster/ps3/SDK3.0/docs/arch/vector_simd_pem_v_2.07c_26Oct2006_cell.pdf#page=123).

For a reproducible Ghidra decode probe, then (when warranted) one isolated
full analysis with the overlay, use:

```sh
# Set PPU_START and PPU_END to a locally selected address range first.
python3 tools/ghidra/build_cell_vmx_sleigh.py
python3 tools/ghidra/probe_cell_vmx.py --start "$PPU_START" --end "$PPU_END"
python3 tools/ghidra/reanalyze_cell_vmx.py \
  --output-dir build/private/ghidra-cell-vmx-full
```

The probe/full-analysis wrappers temporarily replace Ghidra's compiled PPC64
language file and restore it byte-for-byte, recording both hashes. Keep their
outputs in `build/private/`; the custom constructors intentionally use
decode-only `unimpl` p-code and must not be used to claim vector semantic
equivalence.

## Generated PPU starts missing from the saved Ghidra ranges

Reconcile the current generated inventory against the same saved Ghidra
function export and Listing ranges without launching a new Ghidra analysis:

```sh
python3 tools/audit_ppu_structural_gaps.py \
  --ppu-inventory build/private/ghidra-cell-vmx-full-20261207/code_inventory.json \
  --ghidra-functions build/private/ghidra-cell-vmx-full-20261207/ghidra-ppu-export/function_inventory.json \
  --ghidra-listing build/private/ghidra-cell-vmx-full-20261207/ghidra_listing_coverage.json \
  --elf game/USRDIR/EBOOT.elf \
  --rizin rizin \
  --generated-dir generated/ppu \
  --output build/private/ppu_structural_gaps_current.json
python3 tools/summarize_structural_coverage.py \
  --inventory build/private/ghidra-cell-vmx-full-20261207/code_inventory.json \
  --ghidra build/private/ghidra-cell-vmx-full-20261207/ghidra-ppu-export/function_inventory.json \
  --mapping build/private/ghidra-cell-vmx-full-20261207/mapping_metric_audit.json \
  --ghidra-listing build/private/ghidra-cell-vmx-full-20261207/ghidra_listing_coverage.json \
  --ppu-structural-gaps build/private/ppu_structural_gaps_current.json \
  --output build/analysis/module_coverage_summary_current.json
```

The audit checks just the first 4-byte word at each generated start absent
from Ghidra's saved function ranges. It cross-references exact Listing
instruction/body membership and direct call/branch targets, and pins the ELF,
inventory, function export, and Listing file hashes. These are navigation
candidates only: a decodable word, target, or C++ symbol does not prove a
function boundary. Candidate buckets must not be added to confirmed structural
coverage until a body boundary is independently established.

Generated starts inside Ghidra-unclassified ranges are additionally checked
against the project PPC decoder and Capstone. With `--rizin`, the same words
are checked by Rizin and their four bytes are compared directly with the ELF.
This verifies entry-word code evidence only; it does not extend saved function
bodies or establish complete function extents.

For deeper supplementary evidence, `tools/audit_ppu_generated_unclassified_cfg.py`
traces direct CFG paths from these verified generated roots, stopping at known
Ghidra instructions/data, indirect exits, or range boundaries. Re-run it only
when the hash-pinned ELF, Ghidra listing, inventory, generated sources, or
decoder changes:

```sh
python3 tools/audit_ppu_generated_unclassified_cfg.py \
  --elf game/USRDIR/EBOOT.elf \
  --inventory build/private/ghidra-cell-vmx-full-20261207/code_inventory.json \
  --ghidra-functions build/private/ghidra-cell-vmx-full-20261207/ghidra-ppu-export/function_inventory.json \
  --ghidra-listing build/private/ghidra-cell-vmx-full-20261207/ghidra_listing_coverage.json \
  --gap-report build/private/ppu_structural_gaps_current.json \
  --generated-dir generated/ppu --rizin rizin \
  --output build/private/ppu_generated_unclassified_cfg.json
```

Join it with `--ppu-generated-unclassified-cfg` in
`tools/summarize_structural_coverage.py`. For the current snapshot, 198,892
bytes of direct-reachable CFG were verified by the project decoder, Capstone,
Rizin, and original ELF bytes. Combined with saved Ghidra instruction bytes,
this is 17,330,056 / 17,575,992 (98.600728%) of Ghidra executable blocks;
208,519 Ghidra-unclassified bytes remain. The 11,228 entry-word bytes are
already included in this CFG total. This is supplementary instruction evidence,
not confirmed function-body coverage or semantic decompilation. The percentage
does not include the separate 2,084,972 executable PT_LOAD bytes outside saved
Ghidra executable memory.

For the current hash-pinned LBPK snapshot, 2,807 of 4,100 generated starts in
Ghidra-unclassified ranges passed all three decoders and the Rizin-to-ELF byte
comparison. That adds 11,228 disjoint code-entry bytes as supplementary
instruction evidence: 17,142,392 / 17,575,992 bytes (97.532998%), with 396,183
Ghidra-unclassified bytes still unaccounted for. The canonical Ghidra
instruction and function-body totals remain unchanged.

## SPU all-function CFG coverage

The SPU CFG audit can start at every saved executable Ghidra function entry
for ELF images. This broadens reachability evidence without creating functions
or extending saved bodies. Raw jobs default to their registry entry because
their code/data boundary is unknown; `--all-raw-function-roots` enables an
explicitly marked over-approximate traversal from every saved function entry.
ELF targets are scoped by mapped executable
memory blocks; comparing their Local Store virtual addresses to the ELF file
size is invalid. The report retains exact scope-failure addresses and the
comparison tool requires matching registry, range-manifest, and image hashes:

```sh
python3 tools/audit_spu_entry_cfg.py \
  --range-manifest /path/to/ghidra-spu-ranges/manifest.json \
  --ghidra-dir /path/to/Ghidra-with-GhidraSPU \
  --java-home /path/to/jdk-21 \
  --workers 6 --all-function-roots \
  --all-raw-function-roots \
  --output build/private/spu_all_function_roots_coverage.json
python3 tools/compare_spu_cfg_runs.py \
  --baseline build/private/spu_all_function_roots_coverage_before.json \
  --candidate build/private/spu_all_function_roots_coverage.json \
  --body-decode build/private/spu_body_decode_correlation.json \
  --output build/private/spu_cfg_run_comparison.json
```

For the saved LBPK SPU image set, correcting the ELF scope check raised
all-function-root reachable bytes from 570,888 to 762,968 (a 192,080-byte
increase) and removed 515 false out-of-scope targets. The corrected traversal
reaches 97.06% of the existing Ghidra function-body union. It still found no
reachable instructions outside those bodies, so no additional function bytes
were promoted. The private report records all 301 unresolved/indirect ELF flow
sites with address, flow kind, and Ghidra instruction text for further target
analysis. This metric is reachability evidence, not semantic coverage.

ELF constructor/destructor pointer tables provide another independently
checkable set of candidate roots. The audit verifies the registry fingerprint,
image SHA, executable-section membership, alignment, local SPU decode, and the
saved Ghidra range hash. `--function-pointer-tables-report` adds those roots to
the entry-rooted traversal; the accompanying body-recovery tool asks Ghidra to
create functions only in temporary projects and reports body ranges separately.
Neither tool widens the canonical saved function ranges:

```sh
python3 tools/audit_spu_function_pointer_tables.py \
  --range-manifest /path/to/ghidra-spu-ranges/manifest.json
python3 tools/audit_spu_entry_cfg.py \
  --range-manifest /path/to/ghidra-spu-ranges/manifest.json \
  --ghidra-dir /path/to/Ghidra-with-GhidraSPU \
  --java-home /path/to/jdk-21 --workers 6 \
  --all-function-roots --all-raw-function-roots \
  --function-pointer-tables-report build/private/spu_function_pointer_tables.json \
  --output build/private/spu_all_saved_roots_pointer_cfg.json
python3 tools/audit_spu_function_pointer_bodies.py \
  --range-manifest /path/to/ghidra-spu-ranges/manifest.json \
  --pointer-tables-report build/private/spu_function_pointer_tables.json \
  --ghidra-dir /path/to/Ghidra-with-GhidraSPU \
  --java-home /path/to/jdk-21 \
  --output build/private/spu_function_pointer_bodies.json
python3 tools/audit_spu_constructor_tail_bodies.py \
  --range-manifest /path/to/ghidra-spu-ranges/manifest.json \
  --pointer-tables-report build/private/spu_function_pointer_tables.json \
  --pointer-bodies-report build/private/spu_function_pointer_bodies.json \
  --ghidra-dir /path/to/Ghidra-with-GhidraSPU \
  --java-home /path/to/jdk-21 \
  --output build/private/spu_constructor_tail_bodies.json
python3 tools/audit_spu_pointer_thunks.py \
  --registry registry/spu.json \
  --pointer-tables build/private/spu_function_pointer_tables.json \
  --pointer-bodies build/private/spu_function_pointer_bodies.json \
  --output build/private/spu_pointer_thunks_current.json
```

The final pass reopens the hash-verified ELF images and independently decodes
the recovered ranges. It counts only table-rooted, single-block bodies whose
prefix is straight-line and whose terminal instruction is either `bi $r0` or
a direct `br` to another decoded executable address. Larger or disconnected
bodies remain supplementary candidates. The central JSON can include this
separate count via `--spu-pointer-thunks build/private/spu_pointer_thunks_current.json`;
these bytes stay separate from the canonical saved Ghidra body union.

In the current hash-verified inventory, the tables contain 160 aligned,
executable, locally decoded targets across the 25 ELF images. The expanded
entry-plus-table-root CFG reaches a further 21,612 bytes outside saved Ghidra
bodies (5,403 instructions). These are not yet canonical function bytes. The
body-recovery report also flags when Ghidra's proposed body begins before its
table entry, since such a boundary must not be accepted just because
`createFunction` returned a function.

In isolated body recovery, Ghidra produced exact-entry functions for all 160
table roots. Of these, 69 proposed bodies begin at the pointer address, locally
decode completely, have no overlap with saved ranges, and end with unconditional
`br`/`bi`; their 892 bytes are recorded as candidate bodies passing explicit
checks. The other 91 bodies include bytes before the table address and are
excluded. The 47 table-rooted unconditional tail branches lead to 35 distinct
addresses outside saved bodies. Isolated recovery found 26 target bodies
passing the same start, byte-decode, terminal-branch, and non-overlap checks,
covering 8,400 bytes. Across both supplementary reports, the candidate body
union is 9,292 bytes with zero cross-report overlap. These remain supplemental
boundary candidates, not canonical functions. The combined raw-job all-entry
traversal reached no bytes outside saved bodies; because raw code/data
boundaries remain unproven, this does not certify the whole blob.

The central private status is reproducible with:

```sh
python3 tools/summarize_structural_coverage.py \
  --inventory build/private/ghidra-cell-vmx-full-20261207/code_inventory.json \
  --ghidra build/private/ghidra-cell-vmx-full-20261207/ghidra-ppu-export/function_inventory.json \
  --mapping build/private/ghidra-cell-vmx-full-20261207/mapping_metric_audit.json \
  --ghidra-listing build/private/ghidra-cell-vmx-full-20261207/ghidra_listing_coverage.json \
  --ppu-triage build/private/ghidra-cell-vmx-full-20261207/ppu_generated_start_triage.json \
  --ppu-orphan-flows build/private/ghidra-cell-vmx-full-20261207/ppu_orphan_flow_sources.json \
  --ppu-cell-vmx-reachability build/private/ghidra-cell-vmx-full-20261207/ppu_cell_vmx_reachability.json \
  --spu-cfg-reachability build/private/spu_all_saved_roots_pointer_cfg.json \
  --spu-function-pointer-tables build/private/spu_function_pointer_tables.json \
  --spu-function-pointer-bodies build/private/spu_function_pointer_bodies.json \
  --spu-constructor-tail-bodies build/private/spu_constructor_tail_bodies.json \
  --output build/analysis/module_coverage_summary_current.json
```
