#!/usr/bin/env python3
"""Check the exact Git index before publishing LBPKRecomp.

This composes ps3recomp's content rules with a strict policy for LBPK's
game-derived registries. It reads blob IDs from the index (not the working
copy), so staged root content is what gets checked. Submodules are separate
repositories: their gitlinks and clean worktrees are checked, while their
content remains governed by their own repositories.
"""
from __future__ import annotations

import argparse
import fnmatch
import importlib.util
import json
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

POLICY_PATH = "registry/publication_policy.json"


@dataclass(frozen=True)
class IndexEntry:
    mode: str
    oid: str
    stage: int
    path: str
    data: bytes | None


def git(repo: Path, *args: str, input_data: bytes | None = None) -> bytes:
    result = subprocess.run(
        ["git", "-C", str(repo), *args], input=input_data,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    if result.returncode:
        message = result.stderr.decode("utf-8", "replace").strip()
        raise RuntimeError(f"git {' '.join(args)} failed in {repo}: {message}")
    return result.stdout


def index_entries(repo: Path) -> tuple[list[IndexEntry], list[str]]:
    """Read stage-0 blobs and gitlinks from the index in one cat-file batch."""
    raw = git(repo, "ls-files", "--stage", "-z")
    parsed: list[tuple[str, str, int, str]] = []
    findings: list[str] = []
    for record in raw.split(b"\0"):
        if not record:
            continue
        metadata, raw_path = record.split(b"\t", 1)
        mode_b, oid_b, stage_b = metadata.split(b" ", 2)
        mode, oid, stage = mode_b.decode(), oid_b.decode(), int(stage_b)
        path = raw_path.decode("utf-8", "surrogateescape")
        if stage != 0:
            findings.append(f"{path}: unresolved index conflict at stage {stage}")
            continue
        parsed.append((mode, oid, stage, path))

    blobs = sorted({oid for mode, oid, _, _ in parsed if mode != "160000"})
    blob_data: dict[str, bytes] = {}
    if blobs:
        output = git(repo, "cat-file", "--batch", input_data=("\n".join(blobs) + "\n").encode())
        pos = 0
        for expected_oid in blobs:
            end = output.find(b"\n", pos)
            if end < 0:
                raise RuntimeError("truncated git cat-file --batch response")
            header = output[pos:end].split()
            if len(header) != 3 or header[0].decode() != expected_oid or header[1] != b"blob":
                raise RuntimeError(f"unexpected cat-file response for {expected_oid}")
            size = int(header[2])
            pos = end + 1
            data = output[pos:pos + size]
            if len(data) != size or output[pos + size:pos + size + 1] != b"\n":
                raise RuntimeError(f"truncated blob {expected_oid}")
            blob_data[expected_oid] = data
            pos += size + 1

    entries = [
        IndexEntry(mode, oid, stage, path, None if mode == "160000" else blob_data[oid])
        for mode, oid, stage, path in parsed
    ]
    return entries, findings


def load_public_tree_guard(repo_root: Path):
    path = repo_root / "ps3recomp" / "tools" / "check_public_tree.py"
    if not path.is_file():
        raise RuntimeError(f"required public-tree checker missing: {path}")
    spec = importlib.util.spec_from_file_location("lbpk_public_tree_guard", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load public-tree checker: {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def validate_registry_policy(doc: object) -> tuple[dict[str, str], dict[str, str], list[dict[str, str]], set[str]]:
    expected_keys = {"schema", "registries", "private_paths", "private_json_schemas"}
    if not isinstance(doc, dict) or set(doc) != expected_keys or doc.get("schema") != 1:
        raise ValueError("publication policy must have schema=1, registries, private_paths and private_json_schemas")
    registries = doc["registries"]
    if not isinstance(registries, dict) or set(registries) != {"public", "private"}:
        raise ValueError("publication policy registries must contain exactly public and private maps")
    public, private = registries["public"], registries["private"]
    if not isinstance(public, dict) or not isinstance(private, dict):
        raise ValueError("public and private registry classifications must be objects")
    for group_name, group in (("public", public), ("private", private)):
        for path, rationale in group.items():
            if not isinstance(path, str) or not path.startswith("registry/"):
                raise ValueError(f"{group_name} classification path must be under registry/: {path!r}")
            if not isinstance(rationale, str) or not rationale.strip():
                raise ValueError(f"{group_name} classification needs a rationale: {path}")
    overlap = set(public) & set(private)
    if overlap:
        raise ValueError(f"registry paths classified both public and private: {sorted(overlap)}")
    if POLICY_PATH not in public:
        raise ValueError(f"{POLICY_PATH} must classify itself as public")
    path_rules = doc["private_paths"]
    if not isinstance(path_rules, list):
        raise ValueError("private_paths must be an array of {glob, rationale} objects")
    normalized_rules = []
    for rule in path_rules:
        if not isinstance(rule, dict) or set(rule) != {"glob", "rationale"}:
            raise ValueError("each private_paths item must contain exactly glob and rationale")
        pattern, rationale = rule["glob"], rule["rationale"]
        if not isinstance(pattern, str) or not pattern or pattern.startswith("/") or ".." in pattern.split("/"):
            raise ValueError(f"invalid private artifact glob: {pattern!r}")
        if pattern.startswith("registry/"):
            raise ValueError("registry privacy must use the exact registries map, not artifact globs")
        if not isinstance(rationale, str) or not rationale.strip():
            raise ValueError(f"private artifact glob needs a rationale: {pattern}")
        normalized_rules.append({"glob": pattern, "rationale": rationale})
    schemas = doc["private_json_schemas"]
    if not isinstance(schemas, list) or any(not isinstance(x, str) or not x.strip() for x in schemas):
        raise ValueError("private_json_schemas must be an array of nonempty schema identifiers")
    if len(set(schemas)) != len(schemas):
        raise ValueError("private_json_schemas must not contain duplicates")
    return public, private, normalized_rules, set(schemas)


def scan_registry_policy(entries: list[IndexEntry], policy_bytes: bytes | None) -> list[str]:
    paths = {entry.path for entry in entries if entry.data is not None}
    if policy_bytes is None:
        return [f"{POLICY_PATH}: publication policy is absent from the Git index"]
    try:
        public, private, _, _ = validate_registry_policy(json.loads(policy_bytes.decode("utf-8")))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        return [f"{POLICY_PATH}: invalid policy: {exc}"]

    findings: list[str] = []
    registry_paths = {path for path in paths if path.startswith("registry/")}
    for path in sorted(registry_paths):
        if path in private:
            findings.append(f"{path}: private/game-derived registry; keep out of the public tree")
        elif path not in public:
            findings.append(f"{path}: registry has no explicit public/private classification")
    for path in sorted(set(public) - registry_paths):
        findings.append(f"{path}: classified registry is missing from the Git index")
    return findings


def scan_private_artifacts(entries: list[IndexEntry], policy_bytes: bytes | None) -> list[str]:
    """Block game-specific evidence bundles and generated outputs by path or schema."""
    if policy_bytes is None:
        return []  # scan_registry_policy emits the missing-policy finding.
    try:
        _public, _private, path_rules, private_schemas = validate_registry_policy(
            json.loads(policy_bytes.decode("utf-8"))
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
        return []  # scan_registry_policy reports the malformed policy.
    findings: list[str] = []
    for entry in entries:
        if entry.data is None:
            continue
        for rule in path_rules:
            if fnmatch.fnmatchcase(entry.path, rule["glob"]):
                findings.append(
                    f"{entry.path}: private generated/game-derived artifact ({rule['glob']}): {rule['rationale']}"
                )
                break
        if Path(entry.path).suffix.lower() != ".json":
            continue
        try:
            doc = json.loads(entry.data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            continue
        schema = doc.get("schema") if isinstance(doc, dict) else None
        if schema in private_schemas:
            findings.append(f"{entry.path}: private game-derived JSON schema {schema}")
    return findings


def scan_content(entries: list[IndexEntry], guard) -> list[str]:
    policy = guard.Policy()
    findings: list[str] = []
    for entry in entries:
        if entry.data is None or policy.excluded(entry.path):
            continue
        data = entry.data
        suffix = Path(entry.path).suffix.lower()
        if suffix in policy.suffixes:
            findings.append(f"{entry.path}: forbidden file type {suffix}")
        if len(data) > policy.max_bytes:
            findings.append(f"{entry.path}: larger than {policy.max_bytes} bytes")
        if b"\0" in data:
            findings.append(f"{entry.path}: binary content")
            continue
        try:
            data.decode("utf-8")
        except UnicodeDecodeError:
            findings.append(f"{entry.path}: not UTF-8 text")
        for name, pattern in policy.patterns:
            if pattern.search(data):
                findings.append(f"{entry.path}: {name}")
    return findings


def scan_repo(repo: Path, guard, *, expected_gitlink: str | None = None,
              check_registry_policy: bool = False) -> list[str]:
    findings: list[str] = []
    try:
        head = git(repo, "rev-parse", "HEAD").decode().strip()
        if expected_gitlink and head != expected_gitlink:
            findings.append(f"{repo}: checked-out submodule {head} differs from staged gitlink {expected_gitlink}")
        dirty = git(repo, "status", "--porcelain", "--untracked-files=all").decode("utf-8", "replace").strip()
        if expected_gitlink and dirty:
            findings.append(f"{repo}: submodule has local changes not represented by its gitlink")
        entries, index_findings = index_entries(repo)
        findings.extend(index_findings)
    except RuntimeError as exc:
        return [str(exc)]

    label = "." if expected_gitlink is None else str(repo.name)
    # A parent Git tree contains only a gitlink for each submodule, not the
    # submodule's files. Verify its pinned commit and clean checkout below;
    # content policy for that separate repository belongs to its own gate.
    if expected_gitlink is None:
        findings.extend(f"{label}/{f}" if not f.startswith(str(repo)) else f
                        for f in scan_content(entries, guard))
    if check_registry_policy:
        policy = next((e.data for e in entries if e.path == POLICY_PATH), None)
        findings.extend(scan_registry_policy(entries, policy))
        findings.extend(scan_private_artifacts(entries, policy))

    for entry in entries:
        if entry.mode != "160000":
            continue
        child = repo / entry.path
        if not child.is_dir():
            findings.append(f"{entry.path}: submodule is not initialized")
            continue
        findings.extend(scan_repo(child, guard, expected_gitlink=entry.oid))
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args(argv)
    root = args.root.resolve()
    try:
        guard = load_public_tree_guard(Path(__file__).resolve().parents[1])
        findings = scan_repo(root, guard, check_registry_policy=True)
    except RuntimeError as exc:
        print(f"publication check could not run: {exc}", file=sys.stderr)
        return 2
    for finding in findings:
        print(finding)
    print(f"{len(findings)} finding(s)" if findings else "publication check passed")
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
