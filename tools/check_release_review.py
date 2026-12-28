#!/usr/bin/env python3
"""Block a release unless the skill and documentation were reviewed against it.

The record names the Git objects a review covered. Any later change to the
shipped code or the documentation makes it stale. Record a review only after
reading the changes since the last release against the guide and the documents.
"""

import argparse
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
RECORD = "tools/release-review.json"
COVERED = (
    "src",
    "docs",
    ".opencode/skills",
    "README.md",
    "CONTRIBUTING.md",
    "website/src",
    "SECURITY.md",
    "install.py",
    "install.sh",
)


def _git(root, *arguments):
    return subprocess.run(
        ["git", "-C", str(root), *arguments],
        capture_output=True,
        text=True,
        check=False,
    )


def _covered(root):
    found = {}
    for path in COVERED:
        result = _git(root, "rev-parse", "--verify", "--quiet", f"HEAD:{path}")
        if result.returncode == 0:
            found[path] = result.stdout.strip()
    return found


def problems(root):
    """Why this commit may not be released; empty when the review is current."""
    # The committed record counts, never one only present in the working tree.
    result = _git(root, "show", f"HEAD:{RECORD}")
    if result.returncode != 0:
        return ["No skill and documentation review is recorded for this code."]
    try:
        record = json.loads(result.stdout)
        commit, covered = record["commit"], dict(record["covered"])
    except (ValueError, TypeError, KeyError):
        return ["The recorded skill and documentation review cannot be read."]
    current = _covered(root)
    if covered == current and current:
        return []
    found = [
        "The skill and documentation review is out of date: code or documents "
        "changed after it."
    ]
    changed = _git(root, "diff", "--name-only", str(commit), "HEAD", "--", *COVERED)
    if changed.returncode == 0:
        names = changed.stdout.split()
        found += [f"  {name}" for name in names[:20]]
        if len(names) > 20:
            found.append(f"  and {len(names) - 20} more")
    return found


def record(root):
    status = _git(root, "status", "--porcelain", "--", *COVERED)
    head = _git(root, "rev-parse", "HEAD")
    if status.returncode != 0 or head.returncode != 0:
        raise SystemExit("Not a readable Git checkout.")
    if status.stdout.strip():
        raise SystemExit("Commit the code and documents before recording a review.")
    text = json.dumps(
        {"commit": head.stdout.strip(), "covered": _covered(root)}, indent=2
    )
    (Path(root) / RECORD).write_text(text + "\n", encoding="utf-8")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument(
        "--record",
        action="store_true",
        help="record that the skill and documents were reviewed at HEAD",
    )
    parser.add_argument("--root", type=Path, default=ROOT, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.record:
        record(args.root)
        print(f"Review recorded in {RECORD}; commit it.")
        return 0
    found = problems(args.root)
    if not found:
        print("The skill and documentation review is current.")
        return 0
    print("\n".join(found), file=sys.stderr)
    print(
        "Review the changes since the last release against "
        "src/oc_box/agent_skill.md, docs/ and README.md, commit any fixes, then "
        "run: python3 tools/check_release_review.py --record",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
