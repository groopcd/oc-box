#!/usr/bin/env python3
"""Stdlib-only parallel native smoke command runner with strict accounting.

Reads shell-quoted command lines from stdin (or ``--file``), expands explicit
``$VAR`` / ``${VAR}`` environment references safely without invoking a shell,
executes each command in an isolated subprocess with its own ultra-short
``TMPDIR``, and fails closed if any command exits non-zero or if no commands
were provided.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time

_ENV_VAR_RE = re.compile(r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))")
_SAFE_FLAG_VALUE_FLAGS = frozenset({"--producer-close", "--hook-state", "--release"})
_SAFE_BOOL_FLAGS = frozenset({"--foreground", "--inline", "--v2-only"})
# npm answers like this while a release's packages are still being published, so
# the same install usually succeeds a little later. No other failure is repeated.
_NPM_NOT_PUBLISHED = re.compile(
    r"npm (?:error|ERR!) (?:code ETARGET\b"
    r"|404 Not Found - GET https://registry\.npmjs\.org/)"
)
_NPM_RETRY_DELAYS = (60, 120)


def _parse_workers(spec):
    raw = spec.strip().lower()
    if raw == "auto":
        cpus = os.cpu_count() or 2
        return max(1, min(cpus, 4))
    try:
        value = int(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"Invalid --workers {spec!r}; expected positive integer or 'auto'."
        ) from exc
    if value < 1:
        raise argparse.ArgumentTypeError("--workers must be >= 1.")
    return value


def _expand_token(token, env):
    """Expand explicit $VAR / ${VAR} tokens against env, failing closed if unset."""

    def replace(match):
        name = match.group(1) or match.group(2)
        value = env.get(name, "")
        if not value:
            raise ValueError(
                f"Unset or empty environment variable referenced in smoke command: {name}"
            )
        return value

    return _ENV_VAR_RE.sub(replace, token)


def parse_commands(text, env=None):
    """Parse newline-delimited commands into argv lists with strict env expansion."""
    resolved_env = os.environ if env is None else env
    commands = []
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        try:
            tokens = shlex.split(stripped, posix=True)
        except ValueError as exc:
            raise ValueError(f"Line {lineno}: invalid command quoting: {exc}") from exc
        if not tokens:
            continue
        expanded = [_expand_token(tok, resolved_env) for tok in tokens]
        commands.append(expanded)
    return commands


def label_for_command(argv):
    """Build a short, secret-free label identifying a smoke script and safe flags."""
    script = None
    extras = []
    idx = 0
    while idx < len(argv):
        tok = argv[idx]
        if script is None and (
            tok.endswith(".py") or tok.endswith(".mjs") or tok.endswith(".js")
        ):
            script = Path(tok).name
        elif tok in _SAFE_BOOL_FLAGS:
            extras.append(tok)
        elif tok in _SAFE_FLAG_VALUE_FLAGS and idx + 1 < len(argv):
            val = argv[idx + 1]
            if re.fullmatch(r"[A-Za-z0-9._-]+", val):
                extras.append(f"{tok} {val}")
            idx += 1
        idx += 1
    base = script or Path(argv[0]).name
    base = re.sub(r"[^A-Za-z0-9._-]", "_", base) or "command"
    if extras:
        return f"{base} {' '.join(extras)}"
    return base


def _short_tmp_parent():
    """Prefer /tmp when caller TMPDIR would risk exceeding AF_UNIX sun_path."""
    if os.name == "posix" and len(os.fsencode(tempfile.gettempdir())) > 12:
        if os.path.isdir("/tmp") and os.access("/tmp", os.W_OK | os.X_OK):
            return "/tmp"
    return None


def _make_writable_on_error(func, target, _exc):
    """Best-effort chmod for read-only smoke artifacts without following symlinks."""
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
    """Remove a per-command temp dir, tolerating brief post-exit child unlink races."""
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


def _run_once(argv, *, cwd, base_env):
    """Run one smoke command in an isolated subprocess with its own short TMPDIR."""
    cmd_tmp = tempfile.mkdtemp(prefix="s", dir=_short_tmp_parent())
    try:
        env = dict(base_env)
        env["TMPDIR"] = cmd_tmp
        env["TEMP"] = cmd_tmp
        env["TMP"] = cmd_tmp
        try:
            proc = subprocess.run(
                argv,
                cwd=str(cwd),
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            returncode = proc.returncode
            output = (proc.stdout or "") + (proc.stderr or "")
        except OSError as exc:
            returncode = 127
            output = f"Failed to execute {argv[0]!r}: {exc}\n"
    finally:
        _cleanup_tempdir(cmd_tmp)
    return returncode, output


def run_command(index, argv, *, cwd, base_env):
    """Run one smoke command, again if npm did not have a version yet."""
    label = label_for_command(argv)
    started = time.monotonic()
    notes = ""
    attempts = len(_NPM_RETRY_DELAYS) + 1
    for attempt, delay in enumerate((*_NPM_RETRY_DELAYS, None), start=1):
        returncode, output = _run_once(argv, cwd=cwd, base_env=base_env)
        if returncode == 0 or delay is None or not _NPM_NOT_PUBLISHED.search(output):
            break
        note = (
            f"run_smokes: npm did not have a version yet; running {label} again "
            f"in {delay}s (attempt {attempt + 1} of {attempts}).\n"
        )
        print(note, end="", flush=True)
        notes += note
        time.sleep(delay)
    output = notes + output
    elapsed = time.monotonic() - started
    return {
        "index": index,
        "label": label,
        "ok": returncode == 0,
        "returncode": returncode,
        "elapsed": elapsed,
        "output": output,
    }


def _emit_github_annotations(failures, limit=20):
    """Emit safe GitHub workflow error annotations (labels & exit codes only)."""
    for result in failures[:limit]:
        print(
            f"::error title=Native integration failed::"
            f"{result['label']} (exit={result['returncode']})"
        )


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--file",
        default=None,
        help="Read newline-delimited commands from file instead of stdin",
    )
    parser.add_argument(
        "--workers",
        type=_parse_workers,
        default=_parse_workers("auto"),
        help="Parallel worker count or 'auto' (default: auto, capped at 4)",
    )
    parser.add_argument(
        "--github-annotations",
        action="store_true",
        help="Emit grouped logs and safe ::error annotations on failure",
    )
    args = parser.parse_args(argv)

    if args.file is not None:
        raw_text = Path(args.file).read_text(encoding="utf-8")
    else:
        raw_text = sys.stdin.read()

    base_env = dict(os.environ)
    try:
        commands = parse_commands(raw_text, env=base_env)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if not commands:
        print("ERROR: No smoke commands provided.", file=sys.stderr)
        return 1

    workers = min(args.workers, len(commands))
    cwd = Path.cwd().resolve()
    print(
        f"Running {len(commands)} native smoke command(s) "
        f"(workers={workers}, python={sys.version.split()[0]})...",
        flush=True,
    )

    wall_start = time.monotonic()
    failures = []
    completed = 0

    with ThreadPoolExecutor(max_workers=workers) as pool:
        future_map = {
            pool.submit(run_command, idx, cmd, cwd=cwd, base_env=base_env): idx
            for idx, cmd in enumerate(commands, start=1)
        }
        for future in as_completed(future_map):
            completed += 1
            res = future.result()
            status = "PASS" if res["ok"] else "FAIL"
            header = (
                f"[{completed:2d}/{len(commands)}] {status} "
                f"{res['label']} ({res['elapsed']:.1f}s)"
            )
            if res["ok"]:
                if args.github_annotations and res["output"].strip():
                    print(f"::group::{header}", flush=True)
                    print(res["output"].rstrip(), flush=True)
                    print("::endgroup::", flush=True)
                else:
                    print(header, flush=True)
            else:
                print(header, flush=True)
                failures.append(res)

    wall = time.monotonic() - wall_start
    if completed != len(commands):
        print(
            f"\nFAILED: incomplete smoke accounting ({completed}/{len(commands)}).",
            file=sys.stderr,
        )
        return 1
    if failures:
        failures.sort(key=lambda r: r["index"])
        print("\n================ SMOKE FAILURES ================", file=sys.stderr)
        for res in failures:
            print(
                f"\n--- {res['label']} (exit={res['returncode']}, "
                f"elapsed={res['elapsed']:.1f}s) ---",
                file=sys.stderr,
            )
            print(res["output"].rstrip(), file=sys.stderr)
        if args.github_annotations:
            _emit_github_annotations(failures)
        print(
            f"\nFAILED: {len(failures)}/{len(commands)} native smoke command(s) "
            f"failed in {wall:.1f}s (workers={workers}).",
            file=sys.stderr,
        )
        return 1

    print(
        f"\nPASS: all {len(commands)} native smoke command(s) succeeded "
        f"in {wall:.1f}s (workers={workers}).",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
