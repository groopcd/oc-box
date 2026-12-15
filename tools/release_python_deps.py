#!/usr/bin/env python3
"""List or verify the Python dependencies installed into the audited release build env."""

import argparse
import re
import tomllib
from pathlib import Path

_REQ_PATTERN = re.compile(
    r"^(?P<name>[A-Za-z0-9][A-Za-z0-9_.-]*)"
    r"(?:\[[A-Za-z0-9_.-]+(?:,[A-Za-z0-9_.-]+)*\])?"
    r"(?P<specs>(?:(?:~=|==|!=|<=|>=|<|>)[A-Za-z0-9_.+!*]+"
    r"(?:,(?:~=|==|!=|<=|>=|<|>)[A-Za-z0-9_.+!*]+)*)?)$"
)
_SPEC_PATTERN = re.compile(r"^(~=|==|!=|<=|>=|<|>)([0-9]+(?:\.[0-9]+)*)$")
_PIN_PATTERN = re.compile(
    r"^(?P<name>[A-Za-z0-9][A-Za-z0-9_.-]*)==(?P<version>[A-Za-z0-9_.+!]+)$"
)
_HASH_PATTERN = re.compile(r"^--hash=sha256:[0-9a-f]{64}$")


def _normalize(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def _version_tuple(version):
    head = re.match(r"^([0-9]+(?:\.[0-9]+)*)", version)
    if not head:
        raise SystemExit(f"Unsupported locked version format: {version}")
    return tuple(int(part) for part in head.group(1).split("."))


def _compare_versions(left, right):
    size = max(len(left), len(right))
    padded_left = left + (0,) * (size - len(left))
    padded_right = right + (0,) * (size - len(right))
    return (padded_left > padded_right) - (padded_left < padded_right)


def _satisfies(locked_version, specs):
    if not specs:
        return True
    actual = _version_tuple(locked_version)
    for clause in specs.split(","):
        match = _SPEC_PATTERN.fullmatch(clause)
        if not match:
            raise SystemExit(f"Unsupported version specifier in manifest: {clause}")
        op, raw_target = match.groups()
        target = _version_tuple(raw_target)
        cmp = _compare_versions(actual, target)
        if op == ">=" and cmp < 0:
            return False
        if op == "<=" and cmp > 0:
            return False
        if op == ">" and cmp <= 0:
            return False
        if op == "<" and cmp >= 0:
            return False
        if op == "==" and cmp != 0:
            return False
        if op == "!=" and cmp == 0:
            return False
        if op == "~=":
            if len(target) < 2 or cmp < 0:
                return False
            upper = target[:-2] + (target[-2] + 1,)
            if _compare_versions(actual, upper) >= 0:
                return False
    return True


def parse_lockfile(path):
    if path.is_symlink() or not path.is_file():
        raise SystemExit("Release dependency lockfile must be a regular file")
    raw_lines = path.read_text(encoding="utf-8").splitlines()
    logical = []
    buffer = ""
    for line in raw_lines:
        stripped = line.strip()
        if not buffer and (not stripped or stripped.startswith("#")):
            continue
        if stripped.endswith("\\"):
            buffer += stripped[:-1].rstrip() + " "
        else:
            buffer += stripped
            logical.append(buffer.strip())
            buffer = ""
    if buffer:
        raise SystemExit("Malformed trailing line continuation in lockfile")
    locked = {}
    for entry in logical:
        tokens = entry.split()
        if len(tokens) < 2:
            raise SystemExit("Lockfile entry missing pin or SHA-256 hash")
        pin = _PIN_PATTERN.fullmatch(tokens[0])
        if not pin:
            raise SystemExit("Lockfile contains non-pinned or disallowed entry")
        hashes = tokens[1:]
        if not all(_HASH_PATTERN.fullmatch(token) for token in hashes):
            raise SystemExit("Lockfile entry contains invalid or non-sha256 hash token")
        key = _normalize(pin.group("name"))
        if key in locked:
            raise SystemExit(f"Duplicate package in lockfile: {key}")
        locked[key] = pin.group("version")
    if not locked:
        raise SystemExit("Release dependency lockfile is empty")
    return locked


def requirements(project):
    extras = project["project"].get("optional-dependencies", {})
    raw = (
        "pip",
        "build",
        "twine",
        "Pillow>=13,<14",
        *project["build-system"]["requires"],
        *project["project"].get("dependencies", ()),
        *extras["vault"],
        *extras.get("tui", ()),
    )
    return tuple(dict.fromkeys(raw))


def verify_lock(dependencies, lock_path):
    locked = parse_lockfile(lock_path)
    for dependency in dependencies:
        match = _REQ_PATTERN.fullmatch(dependency)
        if not match:
            raise SystemExit("Invalid index-only release dependency")
        key = _normalize(match.group("name"))
        if key not in locked:
            raise SystemExit(f"Release dependency missing from lockfile: {key}")
        if not _satisfies(locked[key], match.group("specs")):
            raise SystemExit(
                f"Locked version {key}=={locked[key]} does not satisfy {dependency}"
            )
    return locked


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "manifest", nargs="?", type=Path, default=Path("pyproject.toml")
    )
    parser.add_argument(
        "--verify-lock",
        type=Path,
        default=None,
        help="Verify that a hash-pinned lockfile covers every manifest requirement.",
    )
    args = parser.parse_args()
    with args.manifest.open("rb") as manifest:
        dependencies = requirements(tomllib.load(manifest))
    validated = []
    for dependency in dependencies:
        # Accept the index package/specifier subset used by this project, never
        # direct URLs, local paths, requirements-file options, or shell input.
        if not isinstance(dependency, str) or not _REQ_PATTERN.fullmatch(dependency):
            raise SystemExit("Invalid index-only release dependency")
        validated.append(dependency)
    if args.verify_lock is not None:
        verify_lock(validated, args.verify_lock)
        return
    for dependency in validated:
        print(dependency)


if __name__ == "__main__":
    main()
