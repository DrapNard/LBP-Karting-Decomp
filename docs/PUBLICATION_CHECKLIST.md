# Public release checklist

Use this before creating or updating a public GitHub repository. Work from a
fresh clone or a dedicated clean worktree; the active development tree is not a
publication staging area.

## Required checks

1. Confirm the selected commit contains only intended files:

   ```sh
   git status --short
   git diff --cached --stat
   git diff --cached --check
   ```

2. Review every staged file for game-derived data, source dumps, binaries,
   media, credentials, local configuration, temporary files, and generated
   PPU/SPU code. Do not rely on `.gitignore` alone: tracked private files remain
   publishable.
3. Check `registry/publication_policy.json`. It marks LBPK-specific registries,
   detailed runtime investigations, and game-derived benchmarks as private.
   Do not add them to a public commit simply because they are text or already
   tracked locally.
4. Ensure the `ps3recomp` submodule is clean and its checked-out commit exactly
   matches the staged gitlink. Preserve its upstream license and notices.
5. Run:

   ```sh
   python3 tools/check_publication.py
   python3 tools/update_readme_coverage.py --check
   ```

   The checker reads the Git index. Fix every finding; do not weaken the
   policy to make a sensitive file pass.
6. If coverage changes, regenerate the aggregate-only snapshot from a local
   hash-pinned report and stage only `README.md` and `docs/coverage_metrics.json`
   along with the intended tooling changes:

   ```sh
   python3 tools/update_readme_coverage.py \
     --summary build/analysis/module_coverage_summary_current.json
   python3 tools/update_readme_coverage.py --check
   ```

   Inspect the JSON and README diff. The public snapshot must not include source
   hashes, game addresses, symbols, fingerprints, paths, or raw evidence.
7. Verify the root MIT license applies only to original project work, and that
   third-party notices and the submodule's own license remain intact.
8. Review the final tree from a clean clone before tagging or announcing a
   release. Never upload the development worktree wholesale.

## Current preparation caveat

The repository policy identifies LBPK-specific registries and detailed
game-derived reports as private, while several such paths are currently
tracked. The working tree and the `ps3recomp` submodule also contain local
modifications. The current index checker reports private tracked files and a
dirty submodule. Until a clean, history-sanitized publication tree passes the
checker, the repository is not ready for public upload.
