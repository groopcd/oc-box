#!/usr/bin/env python3
"""Stdlib-only parallel and shardable unittest runner with LPT scheduling.

Discovers every test module matching ``unittest discover -s <dir> -p <pattern>``,
schedules heavy TUI modules first (longest-processing-time-first) across
isolated child subprocesses (each with its own private ``TMPDIR``), and enforces
strict completion accounting so no test module can be silently skipped or
crashed without failing the run.
"""

import argparse
import ast
from concurrent.futures import ThreadPoolExecutor, as_completed
import fnmatch
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

_SUMMARY_RE = re.compile(r"^Ran (\d+) tests? in ([0-9.]+)s$", re.MULTILINE)
_OK_RE = re.compile(r"^OK(?:\s|\Z)", re.MULTILINE)
_SKIPPED_RE = re.compile(r"skipped=(\d+)")
_FAIL_LINE_RE = re.compile(
    r"^(FAIL|ERROR): (test_[A-Za-z0-9_]+) \(([A-Za-z0-9_.]+)\)", re.MULTILINE
)


def _count_test_methods(path):
    """Best-effort static count of test_* methods for deterministic LPT sorting."""
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"))
    except (OSError, SyntaxError, UnicodeDecodeError):
        return 1
    count = 0
    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            for member in node.body:
                if isinstance(
                    member, (ast.FunctionDef, ast.AsyncFunctionDef)
                ) and member.name.startswith("test_"):
                    count += 1
    return max(count, 1)


def discover_modules(start_dir, pattern="test_*.py"):
    """Discover test module names matching unittest's package traversal rules."""
    root = Path(start_dir).resolve()
    if not root.is_dir():
        raise ValueError(f"Test directory does not exist: {root}")
    found = []

    def walk(directory, prefix):
        for entry in sorted(directory.iterdir(), key=lambda p: p.name):
            name = entry.name
            if name.startswith(".") or name == "__pycache__":
                continue
            if entry.is_file():
                if name.endswith(".py") and fnmatch.fnmatch(name, pattern):
                    mod = name[:-3]
                    if mod.isidentifier():
                        full = f"{prefix}.{mod}" if prefix else mod
                        found.append((full, entry))
            elif entry.is_dir() and (entry / "__init__.py").is_file():
                if name.isidentifier():
                    sub_prefix = f"{prefix}.{name}" if prefix else name
                    walk(entry, sub_prefix)

    walk(root, "")
    return found


def order_and_shard(modules, shard_index=1, shard_total=1):
    """Order modules heavy-first (LPT) and partition cleanly across shards."""
    if shard_total < 1 or not (1 <= shard_index <= shard_total):
        raise ValueError(
            f"Invalid shard {shard_index}/{shard_total}; require 1 <= index <= total."
        )
    # TUI Pilot modules account for ~70% of suite CPU time; schedule them first
    # (largest method count first), then all remaining modules largest-first.
    ranked = sorted(
        modules,
        key=lambda item: (
            0 if item[0].split(".")[-1].startswith("test_tui_") else 1,
            -_count_test_methods(item[1]),
            item[0],
        ),
    )
    selected = [
        item for idx, item in enumerate(ranked) if idx % shard_total == shard_index - 1
    ]
    return [name for name, _ in selected]


def _parse_shard(spec):
    match = re.fullmatch(r"(\d+)/(\d+)", spec.strip())
    if not match:
        raise argparse.ArgumentTypeError(
            f"Invalid --shard {spec!r}; expected K/M (e.g. 1/2)."
        )
    index, total = int(match.group(1)), int(match.group(2))
    if total < 1 or not (1 <= index <= total):
        raise argparse.ArgumentTypeError(
            f"Invalid --shard {spec!r}; require 1 <= K <= M."
        )
    return index, total


def _parse_workers(spec):
    raw = spec.strip().lower()
    if raw == "auto":
        cpus = os.cpu_count() or 2
        return max(1, min(cpus, 8))
    try:
        value = int(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"Invalid --workers {spec!r}; expected positive integer or 'auto'."
        ) from exc
    if value < 1:
        raise argparse.ArgumentTypeError("--workers must be >= 1.")
    return value


def _child_env(base_env, start_dir, repo_root, tmp_dir):
    env = dict(base_env)
    entries = []
    for candidate in (str(start_dir), str(repo_root)):
        if candidate not in entries:
            entries.append(candidate)
    existing = env.get("PYTHONPATH", "")
    if existing:
        for item in existing.split(os.pathsep):
            if item and item not in entries:
                entries.append(item)
    env["PYTHONPATH"] = os.pathsep.join(entries)
    env["TMPDIR"] = str(tmp_dir)
    env["TEMP"] = str(tmp_dir)
    env["TMP"] = str(tmp_dir)
    return env


def run_module(module_name, *, python, start_dir, repo_root, base_env):
    """Execute one unittest module in an isolated child process and return metrics."""
    started = time.monotonic()
    # Keep per-module TMPDIR flat and ultra-short (e.g. /tmp/tXXXXXXXX = 14 B)
    # so tests that bind AF_UNIX sockets under TMPDIR stay well under Linux's
    # 108-byte sun_path limit.
    with tempfile.TemporaryDirectory(prefix="t") as mod_tmp:
        env = _child_env(base_env, start_dir, repo_root, mod_tmp)
        proc = subprocess.run(
            [python, "-B", "-m", "unittest", module_name],
            cwd=str(repo_root),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
    elapsed = time.monotonic() - started
    stdout = proc.stdout or ""
    stderr = proc.stderr or ""
    combined = stdout + stderr
    matches = list(_SUMMARY_RE.finditer(stderr))
    ran = int(matches[-1].group(1)) if matches else None
    skipped = 0
    verdict_ok = False
    if matches:
        tail = stderr[matches[-1].end() :]
        verdict_ok = _OK_RE.search(tail) is not None
        skip_match = _SKIPPED_RE.search(tail)
        if skip_match:
            skipped = int(skip_match.group(1))
    ok = (
        proc.returncode == 0
        and ran is not None
        and (ran > 0 or skipped > 0)
        and verdict_ok
    )
    return {
        "module": module_name,
        "ok": ok,
        "returncode": proc.returncode,
        "ran": ran,
        "skipped": skipped,
        "elapsed": elapsed,
        "stderr": stderr,
        "output": combined,
    }


def _emit_github_annotations(failures, limit=20):
    """Emit safe GitHub workflow error annotations (identifiers only, no tracebacks)."""
    emitted = 0
    for result in failures:
        found_for_mod = False
        for match in _FAIL_LINE_RE.finditer(result["stderr"]):
            if emitted >= limit:
                return
            kind, test_name, suite = match.groups()
            label = suite if suite.endswith("." + test_name) else f"{suite}.{test_name}"
            print(f"::error title=Python regression::{kind}: {label}")
            emitted += 1
            found_for_mod = True
        if not found_for_mod and emitted < limit:
            print(
                f"::error title=Python regression::MODULE_FAILURE: "
                f"{result['module']} (exit={result['returncode']})"
            )
            emitted += 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "-s",
        "--start-dir",
        default="tests",
        help="Directory to start discovery (default: tests)",
    )
    parser.add_argument(
        "-p",
        "--pattern",
        default="test_*.py",
        help="Pattern to match test files (default: test_*.py)",
    )
    parser.add_argument(
        "--workers",
        type=_parse_workers,
        default=_parse_workers("auto"),
        help="Parallel worker count or 'auto' (default: auto)",
    )
    parser.add_argument(
        "--shard",
        type=_parse_shard,
        default=(1, 1),
        help="Deterministic shard selector K/M (default: 1/1)",
    )
    parser.add_argument(
        "--github-annotations",
        action="store_true",
        help="Emit safe ::error annotations (identifiers only) on failure",
    )
    args = parser.parse_args(argv)

    start_dir = Path(args.start_dir).resolve()
    repo_root = Path.cwd().resolve()
    shard_index, shard_total = args.shard

    discovered = discover_modules(start_dir, args.pattern)
    if not discovered:
        print(
            f"No test modules matching {args.pattern!r} found under {start_dir}.",
            file=sys.stderr,
        )
        return 1
    modules = order_and_shard(discovered, shard_index, shard_total)
    if not modules:
        print(
            f"Shard {shard_index}/{shard_total} selected 0 modules "
            f"(out of {len(discovered)} discovered).",
            file=sys.stderr,
        )
        return 1

    workers = min(args.workers, len(modules))
    print(
        f"Running {len(modules)}/{len(discovered)} test modules "
        f"(shard {shard_index}/{shard_total}, workers={workers}, "
        f"python={sys.version.split()[0]})...",
        flush=True,
    )

    wall_start = time.monotonic()
    base_env = dict(os.environ)
    results = []
    failures = []
    total_tests = 0
    total_skipped = 0

    with ThreadPoolExecutor(max_workers=workers) as pool:
        future_map = {
            pool.submit(
                run_module,
                mod,
                python=sys.executable,
                start_dir=start_dir,
                repo_root=repo_root,
                base_env=base_env,
            ): mod
            for mod in modules
        }
        done = 0
        for future in as_completed(future_map):
            done += 1
            res = future.result()
            results.append(res)
            if res["ran"] is not None:
                total_tests += res["ran"]
            total_skipped += res["skipped"]
            status = "PASS" if res["ok"] else "FAIL"
            ran_label = "?" if res["ran"] is None else str(res["ran"])
            skip_suffix = f", skipped={res['skipped']}" if res["skipped"] else ""
            print(
                f"[{done:3d}/{len(modules)}] {status} {res['module']} "
                f"({ran_label} tests{skip_suffix}, {res['elapsed']:.1f}s)",
                flush=True,
            )
            if not res["ok"]:
                failures.append(res)

    wall = time.monotonic() - wall_start
    if failures:
        failures.sort(key=lambda r: r["module"])
        print("\n================ FAILURES ================", file=sys.stderr)
        for res in failures:
            print(
                f"\n--- {res['module']} (exit={res['returncode']}, "
                f"elapsed={res['elapsed']:.1f}s) ---",
                file=sys.stderr,
            )
            print(res["output"].rstrip(), file=sys.stderr)
        if args.github_annotations:
            _emit_github_annotations(failures)
        print(
            f"\nFAILED: {len(failures)}/{len(modules)} modules failed "
            f"({total_tests} tests executed, skipped={total_skipped}) "
            f"in {wall:.1f}s (workers={workers}, shard {shard_index}/{shard_total}).",
            file=sys.stderr,
        )
        return 1

    print(
        f"\nRan {total_tests} tests across {len(modules)} modules "
        f"(skipped={total_skipped}) in {wall:.1f}s "
        f"(workers={workers}, shard {shard_index}/{shard_total}).\n\nOK",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
