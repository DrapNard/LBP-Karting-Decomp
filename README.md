# LBP Karting Decomp

Research project for understanding and running the PlayStation 3 version of
**LittleBigPlanet Karting** through static recompilation. This is an
unofficial community project and is not affiliated with Sony or the game's
developers.

The repository combines the PS3 recompilation runtime with LBPK-specific
analysis, patching, and native-backend work. The goal is a readable,
reproducible decompilation/recompilation pipeline. The work is ongoing: code
generation, symbol recovery, workload boundaries, and game compatibility are
not complete. Structural coverage percentages below do not mean that the game
has been fully decompiled or that a complete playable build is available.

## Structural coverage

<!-- structural-coverage:start -->
### Structural coverage snapshot

These are separate evidence populations, **not a single decompilation or gameplay-completeness percentage**.
This aggregate snapshot is generated locally from the selected hash-pinned analysis report; GitHub Actions verifies it against the versioned numeric snapshot. CI does not need or analyze the game ELF.

| Population | Current evidence | Scope and meaning |
|---|---:|---|
| PPU instruction evidence | 98.68% | 17,343,468 bytes / 17,575,992 saved Ghidra executable-block bytes; adds 13,412 reachable instruction bytes and separately validates 1,352 table-data bytes from 13 bounded switches |
| PPU evidence / executable ELF bytes | 88.21% | Same instruction-evidence bytes / 19,660,964 file-backed ELF `PT_LOAD PF_X` bytes; 193,755 Ghidra-block bytes remain unclassified after CFG and switch-table evidence |
| PPU generated definitions | 99.9966% | 58,870 / 58,872 inventory entries emitted; this is not function-boundary confirmation |
| PPU generated starts matched by Ghidra | 66.77% | 39,310 / 58,870 exact start matches; 19,560 lack a Ghidra boundary, of which 61 have separate boundary proof and 19,499 remain unconfirmed |
| PPU supplementary function boundaries | 43 validated | 0.22% of generated starts without a Ghidra boundary; 15,688 body bytes already overlap verified instruction evidence; no canonical boundary promotion |
| HLE import-stub boundaries missing from Ghidra | 18 validated | Exact ELF import tuples and 14-word PPC64 stubs; 1,008 body bytes already in instruction/CFG evidence; no new bytes or canonical boundary promotion |
| SPU ELF function-body union | 65.32% | 786,088 / 1,203,384 executable-section bytes across 25 images, using saved Ghidra body ranges |
| SPU ELF union with supplementary reachable instructions | 68.41% | 823,280 / 1,203,384 bytes; adds 17,900 verified reachable instruction bytes after CFG candidates, including 636 from 4 exact `ila`/branch fragments; 0 function boundaries promoted |
| SPU raw-job body union | 87.23% | 98,372 / 112,768 blob bytes across 15 jobs; code/data boundaries are unknown |
| SPU ELF all-roots unowned CFG evidence | 25,588 bytes observed | 6,397 reachable candidate instructions beyond saved bodies across 25 images; 19,292 bytes overlap the existing candidate CFG union, so 6,296 bytes are new; combined candidate CFG union 811,676 bytes; may include decoded data, no function boundaries promoted |
| SPU raw-job literal-read evidence | 1,984 bytes | Exact LQR read windows from 170 instructions across 15 images; separate evidence, not code coverage or proof of exclusive data |
| HLE import stubs in generated inventory | 100.00% | 459 / 459; separate from game-owned PPU coverage |
| HLE import stubs with exact Ghidra starts | 96.08% | 441 / 459 exact entry starts |
| HLE import starts with exact address evidence | 100.00% | 441 Ghidra starts + 18 exact ELF import-table addresses outside Ghidra; no body-coverage claim |

Decoder agreement and byte coverage do not establish semantic understanding. Supplementary PPU boundaries and SPU instruction evidence remain separate from canonical Ghidra function ranges; the PPU bodies overlap verified instruction bytes, and SPU raw-job scans may include data. The versioned snapshot is refreshed from a local report with `python3 tools/update_readme_coverage.py --summary build/analysis/module_coverage_summary_with_ila_indirect_20261208_hle_stubs.json`.
<!-- structural-coverage:end -->

The snapshot contains aggregate counts only. It omits the ELF hash, guest
addresses, symbols, fingerprints, generated code, and asset metadata. To
refresh it locally from the private analysis output, run:

```sh
python3 tools/update_readme_coverage.py \
  --summary build/analysis/module_coverage_summary_with_rodata_cluster_all_20261208.json
```

The game ELF and saved Ghidra artifacts are not included in this repository;
the analysis itself cannot be rerun in GitHub CI. CI verifies that this README
matches the reviewed, versioned aggregate snapshot.

## Decompilation & Recompilation State

<!-- decomp-state:start -->
Global snapshot from `docs/decompilation_metrics.json` (`58,872` PPU functions total, `525` RTTI classes, `495` recovered source units, `9` CMake/Ninja C++20 static libraries):

| Metric | Percentage | Count / Scope |
|---|---:|---|
| **Global Classified State** | **100.00%** | `58,872 / 58,872` PPU functions classified & scaffolded (`44.22%` / `26,033` named) |
| **Ghidra Decompilation Coverage** | **60.75%** | `35,762 / 58,872` decompiled function bodies injected (`32,707+` typed C++20 declarations) |
| **Recomp % (Active Strict C++20)** | **5.53%** | `3,258 / 58,872` functions compiling & linking directly under `-std=c++20 -Wall -Wextra -Werror` (`1,412` static `AutoObj_*` structs synthesized) |
| **Fully Decomp (Human Readable) %** | **0.02%** | `12 / 58,872` functions active in C++20, semantically renamed/documented via `qwen3:4b-instruct`, and verified bit-exact on 76 differential test vectors |
<!-- decomp-state:end -->

## Repository contents

- `ps3recomp/` is a Git submodule containing the upstream PS3 recompilation
  toolkit and runtime.
- `tools/` contains LBPK analysis, validation, patch-persistence, and coverage
  tooling.
- `registry/` contains generic optimizer metadata and the public/private
  registry policy. Game-derived maps remain local.
- `docs/` contains public project methodology and policy documents. Detailed
  game-specific investigations and prototype notes are kept out of the public
  tree.

## Local analysis

Clone the repository with its submodule:

```sh
git clone --recurse-submodules https://github.com/DrapNard/LBP-Karting-Decomp.git
cd LBP-Karting-Decomp
```

Use a legally obtained game dump locally. The ELF, assets, generated PPU/SPU
translations, runtime dumps, and detailed game-derived reports are intentionally
excluded from public source control. Place the ELF at
`game/USRDIR/EBOOT.elf` (the local `game/` directory is ignored), then follow
the command sequence and saved-analysis requirements in
[`tools/CODE_ANALYSIS.md`](tools/CODE_ANALYSIS.md).

The runtime submodule and the LBPK integration may need different build
configurations. Use the build instructions in the checked-out submodule and the
project-specific launch scripts only after reviewing their local inputs.

## Validation

From a clean checkout with the required development tools:

```sh
python3 -m unittest discover -s tests -q
python3 tools/update_readme_coverage.py --check
python3 tools/check_publication.py
```

The publication check reads the Git index and checks the submodule state. A
failure means the staged tree is not ready to publish; do not bypass it by
adding local game data or generated output.

## Contributing and security

See [`CONTRIBUTING.md`](CONTRIBUTING.md) for patches, tests, and data-handling
rules, and [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) for community expectations.
Report security issues privately as described in [`SECURITY.md`](SECURITY.md).

## License and game data

Original LBPKRecomp project code is intended to be licensed under MIT; the
`ps3recomp` submodule retains its own upstream license. The MIT license does
not grant rights to the game, its executable, assets, or other proprietary
materials. See [`docs/LICENSING.md`](docs/LICENSING.md) for scope and
third-party notices.
