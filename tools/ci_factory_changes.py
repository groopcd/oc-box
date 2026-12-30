#!/usr/bin/env python3
"""Say whether a working branch's changes can affect the Factory smokes.

ci.yml runs this on pushes to feature/** and fix/** only. It compares the whole
branch with the nearest commit that devel or master has, where those smokes have
run, so a push that cancels an earlier run cannot drop that run's changes. Only
paths known not to matter are passed over: anything else, and any doubt, runs
the smokes.
"""

import fnmatch
import os
import subprocess

BASES = ("origin/devel", "origin/master")
# fnmatch patterns, where "*" also matches "/". The first list wins.
MATTERS = (
    "src/*",
    ".github/workflows/ci.yml",
    "tools/run_smokes.py",
    "tools/ci_factory_changes.py",
    "tests/test_factory_*.py",  # the smokes import some of them
)
PASSED_OVER = (
    "*.md",
    "LICENSE",
    "docs/*",
    "website/*",
    "completions/*",
    ".opencode/*",
    ".github/*",
    "tools/*",
    "tests/test_*.py",
    "tests/*.mjs",
)


def matters(path):
    if any(fnmatch.fnmatchcase(path, pattern) for pattern in MATTERS):
        return True
    return not any(fnmatch.fnmatchcase(path, pattern) for pattern in PASSED_OVER)


def _git(*arguments):
    return subprocess.run(
        ["git", *arguments], capture_output=True, text=True, check=True, timeout=60
    ).stdout


def _nearest_base():
    found = []
    for ref in BASES:
        try:
            base = _git("merge-base", ref, "HEAD").strip()
        except subprocess.CalledProcessError:
            continue
        found.append((int(_git("rev-list", "--count", f"{base}..HEAD")), base))
    return min(found)[1] if found else None


def decide():
    """``(run, why)`` for the checked-out branch."""
    base = _nearest_base()
    if base is None:
        return True, "nothing shared with devel or master"
    listed = _git("diff", "--name-only", "--no-renames", "-z", base, "HEAD")
    paths = [path for path in listed.split("\0") if path]
    if not paths:
        return True, "no change to judge"
    for path in paths:
        if matters(path):
            return True, f"changed: {path!r}"
    return False, f"none of the {len(paths)} changed files can affect them"


def main():
    try:
        run, why = decide()
    except Exception as error:  # whatever went wrong, run them
        run, why = True, f"could not compare ({type(error).__name__})"
    print(f"Factory smokes: {'run' if run else 'skip'}, {why}")
    if output := os.environ.get("GITHUB_OUTPUT"):
        with open(output, "a", encoding="utf-8") as handle:
            handle.write(f"run={'true' if run else 'false'}\n")


if __name__ == "__main__":
    main()
