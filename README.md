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
The report is sanitized from the local, hash-pinned analysis; GitHub CI checks that this section matches the versioned numeric snapshot. CI does not need or analyze the game ELF.

| Population | Current evidence | Scope and meaning |
|---|---:|---|
| PPU instruction evidence | 98.60% | 17,330,056 bytes / 17,575,992 saved Ghidra executable-block bytes; includes supplementary multi-decoder CFG paths |
| PPU evidence / executable ELF bytes | 88.14% | Same evidence bytes / 19,660,964 file-backed ELF `PT_LOAD PF_X` bytes; 208,519 Ghidra-block bytes remain unclassified after CFG tracing |
| PPU generated definitions | 99.9966% | 58,870 / 58,872 inventory entries emitted; this is not function-boundary confirmation |
| SPU ELF function-body union | 65.32% | 786,088 / 1,203,384 executable-section bytes across 25 images, using saved Ghidra body ranges |
| SPU raw-job body union | 87.23% | 98,372 / 112,768 blob bytes across 15 jobs; code/data boundaries are unknown |
| HLE import stubs in generated inventory | 100.00% | 459 / 459; separate from game-owned PPU coverage |
| HLE import stubs with exact Ghidra starts | 96.08% | 441 / 459 exact entry starts |

Decoder agreement and byte coverage do not establish semantic understanding. PPU CFG candidates do not promote new function boundaries; SPU raw-job scans may include data. The versioned snapshot is refreshed from a local report with `python3 tools/update_readme_coverage.py --summary build/analysis/module_coverage_summary_current.json`.
<!-- structural-coverage:end -->

The snapshot contains aggregate counts only. It omits the ELF hash, guest
addresses, symbols, fingerprints, generated code, and asset metadata. To
refresh it locally from the private analysis output, run:

```sh
python3 tools/update_readme_coverage.py \
  --summary build/analysis/module_coverage_summary_current.json
```

The game ELF and saved Ghidra artifacts are not included in this repository;
the analysis itself cannot be rerun in GitHub CI. CI verifies that this README
matches the reviewed, versioned aggregate snapshot.

## Repository contents

- `ps3recomp/` is a Git submodule containing the upstream PS3 recompilation
  toolkit and runtime.
- `tools/` contains LBPK analysis, validation, patch-persistence, and coverage
  tooling.
- `registry/` contains generic optimizer metadata and the public/private
  registry policy. Game-derived maps remain local.
- `docs/` contains analysis methodology, contribution rules, and project
  conventions. Detailed game-specific investigations remain local.
- [`docs/native-media-prototype.md`](docs/native-media-prototype.md) preserves
  the earlier standalone native-media prototype notes.

## Local analysis

Clone the repository with its submodule:

```sh
git clone --recurse-submodules <repository-url>
cd LBPKRecomp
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
rules. Report security issues privately as described in [`SECURITY.md`](SECURITY.md).

## License and game data

Original LBPKRecomp project code is intended to be licensed under MIT; the
`ps3recomp` submodule retains its own upstream license. The MIT license does
not grant rights to the game, its executable, assets, or other proprietary
materials. See [`docs/LICENSING.md`](docs/LICENSING.md) for scope and
third-party notices.
