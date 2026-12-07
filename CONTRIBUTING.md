# Contributing

Thanks for helping make LBPKRecomp more understandable, reproducible, and
accurate. This is reverse-engineering research; assume a result is a candidate
until its source identity, boundary evidence, and validation are recorded.

## Before opening a change

1. Read [`tools/CODE_ANALYSIS.md`](tools/CODE_ANALYSIS.md) and
   [`docs/LICENSING.md`](docs/LICENSING.md).
2. Keep the patch focused and describe which files and guest-code populations
   it affects.
3. Do not commit proprietary game files, assets, raw SPU captures, generated
   PPU/SPU translations, local Ghidra databases, detailed game-derived reports,
   or private registries. The tracked publication policy is authoritative;
   run `python3 tools/check_publication.py` before proposing a public patch.
4. Do not use `git add -A` in a worktree containing local game data or
   experiments. Stage each intended file explicitly and inspect
   `git diff --cached --stat` and `git diff --cached --check`.

## Evidence and claims

- Pin inputs by hash in machine-readable reports. A report from another ELF,
  inventory, or Ghidra export is not interchangeable.
- Keep generated-function counts, confirmed function boundaries, decoded
  instruction bytes, candidate CFG reachability, and semantic understanding as
  separate metrics.
- Never infer that code is dead because it was not observed at runtime.
- Do not promote detector output, a matching first word, or an indirect-call
  guess to a confirmed function boundary without independent evidence.
- Prefer deterministic scripts and compact JSON reports over manual edits to
  generated code.
- Preserve existing runtime synchronization and fallback behavior unless a
  change demonstrates exact guest-visible equivalence.

## Tests and reports

For Python tooling changes, run the focused unittest module and the full suite:

```sh
python3 -m unittest tests.test_<changed_tool> -v
python3 -m unittest discover -s tests -q
```

For a structural coverage report, also run the matching hash validators and
`python3 tools/update_readme_coverage.py --summary <summary.json>`. Review the
aggregate snapshot and the rendered README diff before committing it. Builds
and gameplay measurements must state their exact configuration and scope.

## Pull requests

Include the goal, evidence, changes, exact test commands/results, and any
remaining uncertainty. Never attach a retail ELF, asset archive, proprietary
runtime dump, or unredacted game-derived address/fingerprint report to an issue
or pull request.
