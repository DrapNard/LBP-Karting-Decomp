# Licensing and third-party material

## Project code

The root [`LICENSE`](../LICENSE) applies to original LBPKRecomp source code and
documentation contributed to this repository, except where a file or
subdirectory carries a separate notice. The notice uses a contributor-group
copyright line because ownership remains with the individual contributors.
Before publishing a release, review the staged tree and correct attribution if
the repository's contributors request a different copyright notice.

## `ps3recomp` submodule

`ps3recomp/` is a Git submodule pinned to an upstream revision. It has its own
MIT license and copyright notice from Ned Heller / sp00nznet. The root MIT
notice does not replace that notice. When changing the submodule pointer,
publish only a clean upstream commit that is represented by the root gitlink;
do not publish uncommitted submodule work or backup files.

## Game material and generated output

The following are not covered by the root MIT grant and must not be included in
public releases unless the rights holder separately authorizes distribution:

- the retail ELF, PRX, SPU binaries, and other executable game content;
- textures, audio, video, fonts, and other game assets;
- generated PPU/SPU translations, guest symbol maps, workload fingerprints,
  private reconstruction evidence, and game-specific registries identified in
  `registry/publication_policy.json`;
- runtime dumps or reports that expose proprietary game data.

They are expected to remain local and ignored. `tools/check_publication.py`
checks the root Git index against the repository publication policy and checks
that the submodule checkout is clean and matches its gitlink. The submodule's
file contents are governed by its own upstream repository and license; they are
not copied into the parent repository's Git tree.
It is a safeguard, not a legal review or a guarantee that every file is free of
third-party or proprietary material.

## Other dependencies

Third-party libraries and tools retain their own licenses and notices. Keep
their attribution files with the relevant component and consult that
component's license before redistributing binaries or copied source.

Nothing in this repository grants a license to LittleBigPlanet Karting,
PlayStation, Sony, or any other third-party intellectual property.
