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
import shutil
import signal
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

# Relative duration weights (in seconds on 4-vCPU CI runners) for the slowest
# modules so greedy LPT bin-packing balances both TUI Pilot and heavy non-TUI
# modules evenly across shards. Unlisted modules fall back to AST estimation.
_KNOWN_MODULE_WEIGHTS = {
    "test_tui_selection": 100.0,
    "test_web_studio_guest_prepared_profile": 98.0,
    "test_tui_orch_sizes": 96.0,
    "test_updater": 93.0,
    "test_tui_settings": 92.0,
    "test_tui_orch": 92.0,
    "test_tui_app_controls": 84.0,
    "test_tui_orch_results": 82.0,
    "test_tui_factory": 82.0,
    "test_tui_app": 75.0,
    "test_tui_orch_changes": 73.0,
    "test_tui_factory_starts": 88.0,
    "test_tui_orch_reading": 90.0,
    "test_packaging": 71.0,
    "test_tui_loading": 70.0,
    "test_tui_card_layout": 68.0,
    "test_tui_delete_notifications": 68.0,
    "test_tui_factory_findings": 67.0,
    "test_tui_logs_view": 66.0,
    "test_tui_pressure_fix": 62.0,
    "test_tui_backup_workflow": 60.0,
    "test_tui_factory_status": 60.0,
    "test_web_accounts": 57.0,
    "test_tui_display_performance": 56.0,
    "test_studio_deferred_merge_inputs": 55.0,
    "test_web_manager_native_pair": 50.0,
    "test_tui_management": 48.0,
    "test_tui_host_backup_switches": 46.0,
    "test_release_artifacts": 38.0,
    "test_exit_job_cancel": 34.0,
    "test_tui_backup_integration": 32.0,
    "test_run_tests": 31.0,
    "test_web_studio_guest_terminal_oci_load": 30.0,
    "test_vault": 30.0,
    "test_tui_live_limit_ui": 29.0,
    "test_tui_operation_io": 28.0,
    "test_backups": 28.0,
    "test_tui_global_interactions": 27.0,
    "test_studio_installed_foreground": 23.0,
    "test_quit_fast_sync": 23.0,
    "test_install_removal": 23.0,
    "test_tui_management_cards": 22.0,
    "test_tui_standalone_dashboard": 21.0,
    "test_global_vault": 21.0,
    "test_workspace_service": 17.0,
    "test_channel_bootstrap": 16.0,
    "test_history_source_lease": 15.0,
    "test_tui_log_feedback": 13.0,
    "test_studio_archive_restore_driver": 13.0,
    "test_web_studio_guest_owner": 12.0,
    "test_web_enrollment_commit": 12.0,
    "test_release_channels": 12.0,
    "test_attachments": 10.0,
    "test_live_history_sync": 10.0,
    "test_tui_pressure": 8.0,
}


def _estimate_module_weight(module_name, path):
    """Estimate relative module runtime for deterministic LPT bin-packing."""
    leaf = module_name.split(".")[-1]
    known = _KNOWN_MODULE_WEIGHTS.get(leaf)
    if known is not None:
        return known
    try:
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source)
    except (OSError, SyntaxError, UnicodeDecodeError):
        return 1.0
    sync_count = 0
    async_count = 0
    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            for member in node.body:
                if isinstance(member, ast.AsyncFunctionDef) and member.name.startswith(
                    "test_"
                ):
                    async_count += 1
                elif isinstance(member, ast.FunctionDef) and member.name.startswith(
                    "test_"
                ):
                    sync_count += 1
    if async_count > 0 and ".run_test(" in source:
        return max(async_count * 4.5 + sync_count * 0.3, 2.0)
    return max(async_count * 1.0 + sync_count * 0.3, 0.5)


def discover_modules(start_dir, pattern="test_*.py"):
    """Discover test module names matching unittest's package traversal rules."""
    root = Path(start_dir).resolve()
    if not root.is_dir():
        raise ValueError(f"Test directory does not exist: {root}")
    patterns = (pattern,) if isinstance(pattern, str) else tuple(pattern)
    if not patterns:
        patterns = ("test_*.py",)
    found = []

    def walk(directory, prefix):
        for entry in sorted(directory.iterdir(), key=lambda p: p.name):
            name = entry.name
            if name.startswith(".") or name == "__pycache__":
                continue
            if entry.is_file():
                if name.endswith(".py") and any(
                    fnmatch.fnmatch(name, pat) for pat in patterns
                ):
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
    """Order modules heavy-first (LPT) and bin-pack cleanly across shards."""
    if shard_total < 1 or not (1 <= shard_index <= shard_total):
        raise ValueError(
            f"Invalid shard {shard_index}/{shard_total}; require 1 <= index <= total."
        )
    weighted = sorted(
        ((_estimate_module_weight(name, path), name) for name, path in modules),
        key=lambda item: (-item[0], item[1]),
    )
    if shard_total == 1:
        return [name for _, name in weighted]
    bins = [[] for _ in range(shard_total)]
    loads = [0.0] * shard_total
    for weight, name in weighted:
        target = min(
            range(shard_total),
            key=lambda idx: (loads[idx], len(bins[idx]), idx),
        )
        bins[target].append(name)
        loads[target] += weight
    return bins[shard_index - 1]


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


def _short_tmp_parent():
    """Prefer /tmp when caller TMPDIR would risk exceeding AF_UNIX sun_path."""
    if os.name == "posix" and len(os.fsencode(tempfile.gettempdir())) > 12:
        if os.path.isdir("/tmp") and os.access("/tmp", os.W_OK | os.X_OK):
            return "/tmp"
    return None


def _make_writable_on_error(func, target, _exc):
    """Best-effort chmod for read-only test artifacts without following symlinks."""
    try:
        st = os.lstat(target)
    except OSError:
        return
    if os.path.islink(target):
        return
    mode = 0o700 if os.path.isdir(target) else 0o600
    try:
        os.chmod(target, (st.st_mode & 0o777) | mode)
        parent = os.path.dirname(target)
        if parent and not os.path.islink(parent):
            pst = os.lstat(parent)
            os.chmod(parent, (pst.st_mode & 0o777) | 0o700)
        func(target)
    except OSError:
        return


def _cleanup_tempdir(path, *, attempts=6, base_delay=0.03):
    """Remove a per-module temp dir, tolerating brief post-exit child unlink races."""
    if os.path.islink(path):
        return
    for attempt in range(attempts):
        try:
            shutil.rmtree(path, onerror=_make_writable_on_error)
            return
        except FileNotFoundError:
            return
        except OSError:
            if attempt + 1 < attempts:
                time.sleep(base_delay * (attempt + 1))
    shutil.rmtree(path, ignore_errors=True)


def run_module(module_name, *, python, start_dir, repo_root, base_env, timeout=300):
    """Execute one unittest module in an isolated child process and return metrics."""
    started = time.monotonic()
    # Keep per-module TMPDIR flat and ultra-short (e.g. /tmp/tXXXXXXXX = 14 B)
    # so tests that bind AF_UNIX sockets under TMPDIR stay well under Linux's
    # 108-byte sun_path limit.
    mod_tmp = tempfile.mkdtemp(prefix="t", dir=_short_tmp_parent())
    timed_out = False
    try:
        env = _child_env(base_env, start_dir, repo_root, mod_tmp)
        proc = subprocess.Popen(
            [python, "-B", "-m", "unittest", module_name],
            cwd=str(repo_root),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            start_new_session=True,
        )
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
            returncode = proc.returncode
        except subprocess.TimeoutExpired:
            timed_out = True
            returncode = 124
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                proc.kill()
            try:
                stdout, stderr = proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                stdout, stderr = "", ""
            stderr += f"\nTIMEOUT: module {module_name} exceeded {timeout}s limit.\n"
    finally:
        _cleanup_tempdir(mod_tmp)
    elapsed = time.monotonic() - started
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
        not timed_out
        and returncode == 0
        and ran is not None
        and (ran > 0 or skipped > 0)
        and verdict_ok
    )
    return {
        "module": module_name,
        "ok": ok,
        "returncode": returncode,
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
        action="append",
        default=None,
        help="Pattern(s) to match test files (repeatable; default: test_*.py)",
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
        "--module-timeout",
        type=float,
        default=300.0,
        help="Per-module subprocess timeout in seconds (default: 300)",
    )
    parser.add_argument(
        "--github-annotations",
        action="store_true",
        help="Emit safe ::error annotations (identifiers only) on failure",
    )
    args = parser.parse_args(argv)
    if args.module_timeout <= 0:
        parser.error("--module-timeout must be > 0.")

    start_dir = Path(args.start_dir).resolve()
    repo_root = Path.cwd().resolve()
    shard_index, shard_total = args.shard

    patterns = tuple(args.pattern) if args.pattern else ("test_*.py",)
    discovered = discover_modules(start_dir, patterns)
    if not discovered:
        print(
            f"No test modules matching {patterns!r} found under {start_dir}.",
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
                timeout=args.module_timeout,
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
    if len(results) != len(modules):
        print(
            f"\nFAILED: incomplete module accounting ({len(results)}/{len(modules)}).",
            file=sys.stderr,
        )
        return 1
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
