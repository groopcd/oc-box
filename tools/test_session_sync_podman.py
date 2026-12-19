#!/usr/bin/env python3
"""Fresh-only HOST history/readiness acceptance against an immutable checkout.

Run this file OUTSIDE --source with python3 -I -B. The runner is independently
hashed; all application and donor helpers come from the clean, full-history
--source/--expect-commit pair. No retained-fixture resume, automatic cleanup, real
credentials, normal host service, paid inference, or interactive UI acceptance.
Offline tests of this runner do NOT constitute rootless Podman acceptance.
The exact native profiles are 2.2.6 (default) and 2.3.0.
Three final ordinary owning starts check archived-root exclusion, creation when
all roots are archived, and selection after explicit unarchive; no new inference.
"""

import argparse
import ast
import contextlib
import hashlib
import importlib
import io
import json
import os
import re
import resource
import select
import secrets
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

FORMAT = "oc-box-session-sync-host-v1"
MARKER = "history-purpose.json"
REPORT = "history-result.json"
DONORS = (
    "tools/test_global_vault_podman.py",
    "tools/test_v2_podman.py",
    "tools/test_interactive_podman.py",
    "tools/native_host_profile.py",
)
# Discovery stays stdlib-only; main checks these against the audited donor.
NATIVE_VERSIONS = ("2.2.6", "2.3.0")
RECOVERY_STAGE = {"2.2.6": "cancelled", "2.3.0": "held_running"}
CHECKS = frozenset(
    (
        "private_store",
        "native_version",
        "not_ready_refusal",
        "ready_attach",
        "paginated_inventory",
        "scoped_graph",
        "independent_archives",
        "parent_replacement",
        "deleted_source_retention",
        "idempotent_retry",
        "host_child_refusal",
        "host_child_recovery",
        "idle_pty_readiness",
        "foreground_wait_pending",
        "foreground_recovery",
        "background_running_idle",
        "background_job_wait",
        "background_notice_wakeup",
        "background_final_quiet",
        "held_lease_shutdown",
        "running_shell_filtered",
        "incomplete_export_refusal",
        "pending_fixed_reason",
        "pending_aggregate_reason",
        "pending_session_order",
        "pending_earlier_progress",
        "pending_later_progress",
        "pending_archive_preservation",
        "pending_exit",
        "sync_recovery",
        "archived_roots_inventory",
        "archived_roots_retention",
        "all_archived_no_resume",
        "archived_next_start_new_root",
        "archived_restart_retention",
        "unarchived_root_eligible",
        "unarchived_next_start_resume",
        "unarchived_history_retention",
        "resume_no_inference",
        "owner_cleanup",
        "unchanged_identity",
        "host_clean",
    )
)
EGG_INFO = frozenset(
    (
        b"PKG-INFO",
        b"SOURCES.txt",
        b"dependency_links.txt",
        b"entry_points.txt",
        b"requires.txt",
        b"top_level.txt",
    )
)
CATEGORIES = frozenset(
    (
        "host-only",
        "invalid-options",
        "unsafe-path",
        "placement",
        "fresh-parent-required",
        "clean-source-required",
        "source-changed",
        "source-shadowing",
        "runner-placement",
        "native-changed",
        "native-version",
        "fixture-purpose",
        "fixture-only",
        "report-schema",
        "missing-checks",
        "oracle",
        "worker-timeout",
        "worker-failed",
        "gate-timeout",
        "provider-contract",
        "provider-shutdown",
        "unexpected-success",
        "launcher-exit",
        "unexpected-unlock",
        "io-error",
        "subprocess-error",
        "interrupted",
        "operation-failed",
        "fixture-refusal",
        "store-info-shape",
    )
)
SCOPE = (
    "Scripted native API/CLI, real rootless launcher/history/readiness and "
    "ordinary owning-start archived-root resume policy. "
    "Not interactive UI, real-provider, network-containment, vault or backup acceptance."
)
LAUNCH_STAGES = (
    "graph",
    "readiness",
    "background",
    "shell",
    "recovery-sync",
    "archive_roots",
    "archived_restart",
    "unarchived_restart",
)
EXPECTED_EXITS = (0, 0, 0, 1, 0, 0, 0, 0)
RECOVERY_FORMAT = "oc-box-history-recovery-host-v2"
RECOVERY_CHECKS = {
    "snapshot": frozenset(
        (
            "eligible_live_timeout",
            "old_owner_closed",
            "verified_stop_before_restart",
            "same_id_single_restart",
            "single_private_reader",
            "source_destination_fences",
            "checked_archives_exact",
            "missing_notice_not_invented",
            "durable_job_retained",
            "reader_no_execution",
            "reader_no_prepare",
            "nonzero_warning_stopped",
        )
    ),
    "stop-cancel": frozenset(
        (
            "stop_after_real_timeout",
            "stop_intent_before_admission",
            "explicit_stop_success",
            "restart_and_reader_suppressed",
            "no_start_after_stop_return",
            "final_identity_archives_retained",
        )
    ),
}
STAGES = frozenset(
    (
        "preparation",
        "private-store",
        "native-version",
        "graph",
        "readiness",
        "background",
        "shell",
        "recovery-sync",
        "archive_roots",
        "archived_restart",
        "unarchived_restart",
        "complete",
    )
)


class Refusal(Exception):
    """Only a fixed category, never native errors, arguments or private values."""


def require(value, category="oracle"):
    if not value:
        raise Refusal(category)


def host_guard():
    # Deliberately stdlib-only: no source imports or probes before this guard.
    require(
        os.geteuid() != 0
        and os.environ.get("OC_BOX_CONTAINER") != "1"
        and not Path("/.dockerenv").exists()
        and not Path("/run/.containerenv").exists(),
        "host-only",
    )


def safe_path(path):
    path = Path(path).expanduser().absolute()
    require(
        ".." not in path.parts and not any(c in str(path) for c in "\0\r\n"),
        "unsafe-path",
    )
    for ancestor in (*reversed(path.parents), path):
        try:
            mode = ancestor.lstat().st_mode
        except FileNotFoundError:
            continue
        require(not stat.S_ISLNK(mode), "unsafe-path")
        if ancestor != path:
            require(stat.S_ISDIR(mode), "unsafe-path")
    return path


def fresh_parent(path):
    parent = safe_path(path)
    require(parent.is_dir(), "placement")
    for ancestor in (parent, *parent.parents):
        require(
            not ancestor.name.startswith(
                ("oc-box-gv-host-", "oc-box-live-v2-", "oc-box-live-backup-")
            )
            and not any(
                (ancestor / name).exists() or (ancestor / name).is_symlink()
                for name in (
                    "fixture.json",
                    "fixture-ids.json",
                    "interactive.json",
                    "edges.json",
                    MARKER,
                )
            ),
            "fresh-parent-required",
        )
    return parent


def file_hash(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def git(source, *arguments):
    executable = shutil.which("git")
    require(
        executable is not None and Path(executable).is_absolute(),
        "clean-source-required",
    )
    return subprocess.run(
        [executable, "-C", str(source), *arguments],
        env={
            "PATH": os.defpath,
            "LANG": "C.UTF-8",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_OPTIONAL_LOCKS": "0",
        },
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=True,
        timeout=15,
    ).stdout


def source_snapshot(source, expected):
    source = safe_path(source)
    require(
        source.is_dir()
        and isinstance(expected, str)
        and re.fullmatch(r"[0-9a-f]{40}", expected),
        "clean-source-required",
    )
    require(
        git(source, "rev-parse", "--show-toplevel").decode().strip() == str(source)
        and git(source, "rev-parse", "HEAD").decode().strip() == expected
        and git(source, "rev-parse", "--is-shallow-repository").strip() == b"false"
        and not git(source, "status", "--porcelain", "--untracked-files=all"),
        "clean-source-required",
    )
    raw_count = git(source, "rev-list", "--count", "HEAD").strip()
    require(re.fullmatch(rb"[1-9][0-9]*", raw_count), "clean-source-required")
    try:
        count = int(raw_count)
    except ValueError:
        raise Refusal("clean-source-required") from None
    require(count > 29, "clean-source-required")
    ignored = git(
        source,
        "ls-files",
        "--others",
        "--ignored",
        "--exclude-standard",
        "-z",
        "--",
        "src",
        "tools",
    ).split(b"\0")
    # Status omits ignored files. Bytecode caches are never read (see
    # isolate_bytecode) and editable-build metadata is data, not code; the import
    # guard additionally requires every loaded module under the source to be a
    # hashed tracked file.
    require(
        all(
            (item.endswith(b".pyc") and b"/__pycache__/" in b"/" + item)
            or (
                item.startswith(b"src/oc_box.egg-info/")
                and item.rsplit(b"/", 1)[-1] in EGG_INFO
            )
            for item in ignored
            if item
        ),
        "clean-source-required",
    )
    records = git(
        source, "ls-files", "--stage", "-z", "--", "src/oc_box", *DONORS
    ).split(b"\0")
    hashes = {}
    version_source = None
    for record in filter(None, records):
        header, name = record.split(b"\t", 1)
        mode, blob, stage = header.split()
        relative = name.decode()
        require(
            mode in (b"100644", b"100755") and stage == b"0", "clean-source-required"
        )
        path = safe_path(source / relative)
        content = path.read_bytes()
        require(
            hashlib.sha1(b"blob " + str(len(content)).encode() + b"\0" + content)
            .hexdigest()
            .encode()
            == blob,
            "source-changed",
        )
        hashes[relative] = hashlib.sha256(content).hexdigest()
        if relative == "src/oc_box/version_info.py":
            version_source = content
    require(
        set(DONORS) <= hashes.keys()
        and "src/oc_box/oc_box.py" in hashes
        and version_source is not None,
        "clean-source-required",
    )
    # Parse only the already Git-verified bytes, never execute a source import or
    # reread an unhashed version file. Unknown/dynamic declarations fail closed.
    try:
        tree = ast.parse(version_source)
    except (SyntaxError, ValueError):
        raise Refusal("clean-source-required") from None
    legacy = {"1.6", "1.7"}
    channel_series = {"1.8": "stable", "1.9": "devel", "2.0": "stable", "2.1": "devel"}
    names = {"VERSION_SERIES", "VERSION_BASE_COMMIT_COUNT"}
    channel_name = "RELEASE_CHANNEL"
    declarations = {
        node.targets[0].id: node.value.value
        for node in tree.body
        if isinstance(node, ast.Assign)
        and len(node.targets) == 1
        and isinstance(node.targets[0], ast.Name)
        and node.targets[0].id in names | {channel_name}
        and isinstance(node.value, ast.Constant)
    }
    series = declarations.get("VERSION_SERIES")
    require(
        isinstance(series, str) and series in legacy | channel_series.keys(),
        "clean-source-required",
    )
    if series in channel_series:
        names.add(channel_name)
        require(
            declarations.get(channel_name) == channel_series[series],
            "clean-source-required",
        )
    baseline = declarations.get("VERSION_BASE_COMMIT_COUNT")
    major_minor = tuple(map(int, series.split(".")))
    require(
        names <= declarations.keys()
        and all(
            sum(
                isinstance(node, ast.Name)
                and isinstance(node.ctx, ast.Store)
                and node.id == name
                for node in ast.walk(tree)
            )
            == 1
            for name in names
        )
        and type(baseline) is int
        and baseline >= 29
        and (major_minor >= (2, 0) or baseline == 29)
        and count >= baseline,
        "clean-source-required",
    )
    suffix = ".dev0" if channel_series.get(series) == "devel" else ""
    return {
        "commit": expected,
        "commit_count": count,
        "version": f"{series}.{count - baseline}{suffix}+g{expected[:7]}",
        "dirty": False,
        "sha256": hashes,
    }


def import_guard(source, tracked=None):
    """Never reuse a runtime/helper imported from another checkout or install."""
    for name, module in tuple(sys.modules.items()):
        filename = getattr(module, "__file__", None)
        if name in ("oc_box", "tools") or name.startswith(("oc_box.", "tools.")):
            locations = (
                [filename] if filename else list(getattr(module, "__path__", ()))
            )
            require(
                locations
                and all(
                    Path(item).resolve().is_relative_to(source) for item in locations
                ),
                "source-shadowing",
            )
        if tracked is not None and filename:
            resolved = Path(filename).resolve()
            if resolved.is_relative_to(source):
                require(
                    resolved.relative_to(source).as_posix() in tracked,
                    "source-shadowing",
                )


def isolate_bytecode():
    """Ignore every on-disk bytecode cache: recompile hashed sources only.

    A stale __pycache__ entry with matching mtime/size would otherwise execute
    instead of the hashed .py file, with __file__ still naming that source.
    """
    sys.dont_write_bytecode = True
    sys.pycache_prefix = "/nonexistent-oc-box-bytecode-" + secrets.token_hex(16)


def load_source(source, expected):
    identity = source_snapshot(source, expected)
    source = safe_path(source)
    require(not Path(__file__).resolve().is_relative_to(source), "runner-placement")
    import_guard(source)
    isolate_bytecode()
    sys.path[:0] = [str(source / "src"), str(source)]
    fixture = importlib.import_module("tools.test_global_vault_podman")
    interactive = importlib.import_module("tools.test_interactive_podman")
    import_guard(source, identity["sha256"])
    require(
        fixture.APP.resolve() == source
        and fixture.box.PACKAGE.resolve() == source / "src/oc_box",
        "source-shadowing",
    )
    require(source_snapshot(source, expected) == identity, "source-changed")
    return SimpleNamespace(
        fixture=fixture,
        interactive=interactive,
        box=fixture.box,
        service=fixture.workspace_service,
        source=source,
        identity=identity,
    )


def category(error):
    # Donor FixtureError messages are fixed public categories too.
    if isinstance(error, Refusal) or type(error).__name__ == "FixtureError":
        return str(error) if str(error) in CATEGORIES else "fixture-refusal"
    if isinstance(error, OSError):
        return "io-error"
    if isinstance(error, subprocess.SubprocessError):
        return "subprocess-error"
    return (
        "interrupted"
        if isinstance(error, (KeyboardInterrupt, SystemExit))
        else "operation-failed"
    )


FRAME = re.compile(
    r"[A-Za-z0-9_.-]{1,80}\.py:(?:<[a-z]{1,12}>|[A-Za-z_][A-Za-z0-9_]{0,63}):[0-9]{1,6}"
)
TYPE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")


def trace(error):
    """Code locations only: exception class names and file:function:line frames.

    Never messages, arguments, locals or paths, so private native output cannot
    appear. Follows the explicit cause/context chain (bounded) so a failure that
    crossed a worker or a wrapper still identifies its original location.
    """
    entries, seen = [], set()
    while error is not None and id(error) not in seen and len(entries) < 4:
        seen.add(id(error))
        frames = [
            f"{Path(frame.filename).name}:{frame.name}:{frame.lineno}"
            for frame in traceback.extract_tb(error.__traceback__)
        ][-6:]
        name = type(error).__name__
        entries.append(
            {
                "type": name if TYPE.fullmatch(name) else "other",
                "frames": [item for item in frames if FRAME.fullmatch(item)],
            }
        )
        error = error.__cause__ or error.__context__
    return entries


def absolute_native_path(path):
    return (
        isinstance(path, str)
        and Path(path).is_absolute()
        and str(Path(path)) == path
        and ".." not in Path(path).parts
        and not any(char in path for char in "\0\r\n")
    )


def result(
    checks,
    identity,
    runner,
    native,
    primary=None,
    secondary=(),
    exits=(),
    *,
    stage="preparation",
    failure_trace=(),
):
    require(stage in STAGES, "report-schema")
    require(
        isinstance(failure_trace, (list, tuple))
        and len(failure_trace) <= 4
        and all(
            isinstance(entry, dict)
            and set(entry) == {"type", "frames"}
            and isinstance(entry["type"], str)
            and TYPE.fullmatch(entry["type"])
            and isinstance(entry["frames"], list)
            and len(entry["frames"]) <= 6
            and all(
                isinstance(item, str) and FRAME.fullmatch(item)
                for item in entry["frames"]
            )
            for entry in failure_trace
        ),
        "report-schema",
    )
    require(
        isinstance(identity, dict)
        and set(identity) == {"commit", "commit_count", "version", "dirty", "sha256"},
        "report-schema",
    )
    require(
        isinstance(identity["commit"], str)
        and re.fullmatch(r"[0-9a-f]{40}", identity["commit"]),
        "report-schema",
    )
    require(
        type(identity["commit_count"]) is int
        and identity["commit_count"] > 29
        and identity["dirty"] is False,
        "report-schema",
    )
    require(
        identity["version"]
        in (
            f"{series}.{identity['commit_count'] - 29}{suffix}+g{identity['commit'][:7]}"
            for series, suffix in (
                ("1.6", ""),
                ("1.7", ""),
                ("1.8", ""),
                ("1.9", ".dev0"),
            )
        )
        or (
            isinstance(identity["version"], str)
            and bool(
                re.fullmatch(
                    r"(?:2\.0\.(?:0|[1-9]\d*)|2\.1\.(?:0|[1-9]\d*)\.dev0)\+g"
                    + re.escape(identity["commit"][:7]),
                    identity["version"],
                )
            )
        ),
        "report-schema",
    )
    require(
        isinstance(identity["sha256"], dict)
        and identity["sha256"]
        and all(
            isinstance(name, str)
            and not Path(name).is_absolute()
            and ".." not in Path(name).parts
            and isinstance(digest, str)
            and re.fullmatch(r"[0-9a-f]{64}", digest)
            for name, digest in identity["sha256"].items()
        ),
        "report-schema",
    )
    require(
        isinstance(runner, str) and re.fullmatch(r"[0-9a-f]{64}", runner),
        "report-schema",
    )
    require(
        isinstance(native, dict)
        and set(native) in ({"version", "sha256"}, {"version", "path", "sha256"})
        and native["version"] in NATIVE_VERSIONS
        and (
            absolute_native_path(native["path"])
            and "tools/native_host_profile.py" in identity["sha256"]
            if "path" in native
            else native["version"] == "2.2.6"  # Legacy reports only.
        )
        and isinstance(native["sha256"], str)
        and re.fullmatch(r"[0-9a-f]{64}", native["sha256"]),
        "report-schema",
    )
    require(
        set(checks) <= CHECKS and all(type(value) is bool for value in checks.values()),
        "report-schema",
    )
    require(primary is None or primary in CATEGORIES, "report-schema")
    require(all(item in CATEGORIES for item in secondary), "report-schema")
    require(
        len(exits) <= len(LAUNCH_STAGES)
        and all(type(code) is int and -255 <= code <= 255 for code in exits),
        "report-schema",
    )
    if primary is None and (
        set(checks) != CHECKS
        or not all(checks.values())
        or tuple(exits) != EXPECTED_EXITS
        or stage != "complete"
    ):
        primary = "missing-checks"
    return {
        "format": FORMAT,
        "stage": stage,
        "status": "PASS" if primary is None and not secondary else "FAIL",
        "source_identity": identity,
        "runner_sha256": runner,
        "native": native,
        "checks": checks,
        "launcher_exit_codes": list(exits),
        "launcher_stages": list(LAUNCH_STAGES[: len(exits)]),
        "expected_launcher_exit_codes": list(EXPECTED_EXITS),
        "primary_category": primary,
        "secondary_categories": list(secondary),
        "failure_trace": list(failure_trace),
        "scope": SCOPE,
        "not_covered": [
            "transient completed-job row (not required or claimed)",
            "malformed/inconsistent API inventories (offline tests only)",
        ],
        "observers": [
            "scripted run_tui",
            "forwarding Owner.publish/wait_clients",
            "release gate after actual sync refusal",
            "transparent actual readiness API pair counts",
        ],
    }


class Worker:
    """Bounded explicit-connection work; exceptions never escape into reports."""

    def __init__(self, callback):
        self.done = threading.Event()
        self.error = None
        self.value = None

        def run():
            try:
                self.value = callback()
            except BaseException as error:  # noqa: BLE001 -- Private errors remain in memory.
                self.error = error
            finally:
                self.done.set()

        self.thread = threading.Thread(target=run, daemon=True)
        self.thread.start()

    def join(self, timeout=20):
        self.thread.join(timeout)
        require(not self.thread.is_alive(), "worker-timeout")
        if self.error is not None:
            raise Refusal("worker-failed") from self.error
        return self.value


def expect_refusal(callback, exception):
    try:
        callback()
    except exception as error:
        return error
    raise Refusal("unexpected-success")


def expect_context_refusal(manager, exception):
    def enter():
        with manager:
            pass

    return expect_refusal(enter, exception)


def preserved(before, after, *, private=True):
    """Host-child refusal may update private JSON, but never its success digest."""
    require(before["host"] == after["host"] and before["synced"] == after["synced"])
    if private:
        require(before["private"] == after["private"])


def finish_actions(actions, secondary):
    """Try every gate/join, preserving an in-flight primary exception."""
    primary = sys.exc_info()[1]
    first = None
    for action in actions:
        try:
            action()
        except BaseException as error:  # noqa: BLE001 -- Preserve primary even on interruption.
            if primary is None and first is None:
                first = error
            else:
                secondary.append(category(error))
    if first is not None:
        raise first


class Provider:
    """A bounded synthetic stream hold, not a replacement OpenCode transport."""

    def __init__(self):
        self.entered, self.release = threading.Event(), threading.Event()
        self.woken, self.wake_release = threading.Event(), threading.Event()
        self.background = None
        self.background_requests = 0
        self.requests = self.errors = 0
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                # Production's optional Lemonade discovery must not touch an
                # actual host model service. Route it to this bounded empty
                # synthetic catalog via its supported nonsecret setting.
                accepted = self.path in (
                    "/api/v1/models",
                    "/api/v1/models/",
                    "/api/v1/health",
                    "/api/v1/version",
                )
                content = b'{"data":[],"models":[]}'
                self.send_response(200 if accepted else 404)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(content)))
                self.end_headers()
                self.wfile.write(content)

            def do_POST(self):
                try:
                    self.connection.settimeout(15)
                    size = int(self.headers.get("Content-Length", "0"))
                    require(
                        self.path == "/v1/chat/completions" and 0 < size < 2_000_000,
                        "provider-contract",
                    )
                    body = json.loads(self.rfile.read(size))
                    require(
                        body.get("stream") is True
                        and body.get("model") == "gpt-history",
                        "provider-contract",
                    )
                    outer.requests += 1
                    delta, finish = outer.reply(body)
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.end_headers()
                    self.wfile.flush()
                    for part, end in ((delta, None), ({}, finish)):
                        payload = {
                            "id": "chatcmpl-history",
                            "object": "chat.completion.chunk",
                            "model": "gpt-history",
                            "choices": [
                                {"index": 0, "delta": part, "finish_reason": end}
                            ],
                            "usage": {
                                "prompt_tokens": 1,
                                "completion_tokens": 1,
                                "total_tokens": 2,
                            },
                        }
                        self.wfile.write(
                            ("data: " + json.dumps(payload) + "\n\n").encode()
                        )
                    self.wfile.write(b"data: [DONE]\n\n")
                    self.wfile.flush()
                except BaseException:  # noqa: BLE001 -- Never log native provider payloads.
                    outer.errors += 1

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.release.set()
        self.wake_release.set()
        closer = Worker(self.server.shutdown)
        try:
            closer.join(3)
        finally:
            self.server.server_close()
            self.thread.join(3)
        require(not self.thread.is_alive(), "provider-shutdown")

    def reply(self, body):
        if self.background is None:
            require(self.requests == 1, "provider-contract")
            self.entered.set()
            require(self.release.wait(90), "gate-timeout")
            return {"content": "SYNTHETIC_HISTORY_FOREGROUND_DONE"}, "stop"
        self.background_requests += 1
        phase = self.background_requests
        require(phase <= 3, "provider-contract")
        messages = body.get("messages", [])
        if phase == 1:
            functions = {
                item["function"]["name"]: item["function"]
                for item in body.get("tools", [])
            }
            require("shell" in functions, "provider-contract")
            schema = functions["shell"]["parameters"].get("properties", {})
            require(
                schema.get("background", {}).get("type") == "boolean",
                "provider-contract",
            )
            require(
                schema.get("command", {}).get("type") == "string"
                and schema.get("workdir", {}).get("type") == "string",
                "provider-contract",
            )
            return {
                "tool_calls": [
                    {
                        "index": 0,
                        "id": "call_history_background",
                        "type": "function",
                        "function": {
                            "name": "shell",
                            "arguments": json.dumps(self.background),
                        },
                    }
                ]
            }, "tool_calls"
        require(
            any(item.get("role") == "tool" for item in messages), "provider-contract"
        )
        if phase == 2:
            return {"content": "FOREGROUND_IDLE_MARKER"}, "stop"
        text = json.dumps([item for item in messages if item.get("role") == "user"])
        require(
            'state=\\"completed\\"' in text and "SYNTHETIC_HISTORY_BG_DONE" in text,
            "provider-contract",
        )
        self.woken.set()
        # BEFORE headers: native foreground execution is held after the notice
        # has removed the background job. Never require a transient completed row.
        require(self.wake_release.wait(90), "gate-timeout")
        return {"content": "REAL_WAKE_ACK_MARKER"}, "stop"

    def config(self):
        return {
            "$schema": "https://opencode.ai/config.json",
            "snapshots": False,
            "formatter": False,
            "update": "disable",
            "default_agent": "build",
            "policies": [
                {"action": "provider.use", "resource": "*", "effect": "deny"},
                {"action": "provider.use", "resource": "fixture", "effect": "allow"},
            ],
            "providers": {
                "fixture": {
                    "package": "aisdk:@ai-sdk/openai-compatible",
                    "settings": {
                        "baseURL": f"http://host.containers.internal:{self.server.server_port}/v1",
                        "apiKey": "synthetic-not-a-credential",
                    },
                    "models": {
                        "gpt-history": {
                            "name": "Synthetic history fixture",
                            "limit": {"context": 32000, "output": 2000},
                        }
                    },
                }
            },
            "model": "fixture/gpt-history",
        }


class PairObserver:
    """Forward real CLI requests unchanged; retain only boolean pair counts."""

    def __init__(self, original, session):
        self.original, self.session = original, session
        self.thread = None
        self.phase = "background"
        self.condition = threading.Condition()
        self.counts = {"foreground": 0, "background": 0, "wake": 0, "quiet": 0}
        self.active = None

    def __call__(self, box, data, connection, method, target, value=None, **options):
        response = self.original(
            box, data, connection, method, target, value, **options
        )
        if threading.get_ident() == self.thread and method == "GET":
            with self.condition:
                if target == "/api/session/active":
                    active = (
                        response.get("data") if isinstance(response, dict) else None
                    )
                    self.active = (
                        active == {},
                        isinstance(active, dict) and self.session in active,
                    )
                elif target == "/api/experimental/job" and self.active is not None:
                    jobs = response.get("data") if isinstance(response, dict) else None
                    idle, running = self.active
                    if self.phase == "foreground" and running:
                        self.counts["foreground"] += 1
                    if (
                        self.phase == "background"
                        and idle
                        and isinstance(jobs, list)
                        and any(
                            item.get("sessionID") == self.session
                            and item.get("kind") == "shell"
                            and item.get("status") == "running"
                            for item in jobs
                        )
                    ):
                        self.counts["background"] += 1
                    if self.phase == "wake" and running and jobs == []:
                        self.counts["wake"] += 1
                    if self.phase == "quiet" and idle and jobs == []:
                        self.counts["quiet"] += 1
                    self.active = None
                    self.condition.notify_all()
        return response

    def wait(self, phase, count, worker, *, timeout=60):
        deadline = time.monotonic() + timeout
        with self.condition:
            while self.counts[phase] < count:
                require(
                    not worker.done.is_set() and time.monotonic() < deadline,
                    "worker-timeout",
                )
                self.condition.wait(min(0.1, max(0, deadline - time.monotonic())))
        require(not worker.done.is_set(), "oracle")


class Harness:
    def __init__(self, loaded, root, binary, runner, *, native_version="2.2.6"):
        require(native_version in NATIVE_VERSIONS, "invalid-options")
        self.loaded, self.f = loaded, loaded.fixture
        self.box, self.service = loaded.box, loaded.service
        self.root, self.binary, self.runner = root, safe_path(binary), runner
        self.native = {
            "version": native_version,
            "path": str(self.binary),
            "sha256": file_hash(self.binary),
        }
        self.checks, self.exits, self.secondary = {}, [], []
        self.stage = "preparation"
        self.progress = lambda _name: None
        self.provider = None
        self.path = self.data = self.connection = None

    def check(self, name):
        require(name in CHECKS, "report-schema")
        if name not in self.checks:
            self.progress(name)
        self.checks[name] = True

    def same_identity(self):
        require(
            source_snapshot(self.loaded.source, self.loaded.identity["commit"])
            == self.loaded.identity,
            "source-changed",
        )
        import_guard(self.loaded.source, self.loaded.identity["sha256"])
        require(file_hash(__file__) == self.runner, "source-changed")
        require(
            str(self.binary) == self.native["path"]
            and file_hash(safe_path(self.binary)) == self.native["sha256"],
            "native-changed",
        )

    def purpose(self):
        return {
            "format": FORMAT,
            "source_identity": self.loaded.identity,
            "runner_sha256": self.runner,
            "native": self.native,
            "projects": ["source-a"],
        }

    def validate(self, *, initial=False):
        self.same_identity()
        self.f.validate_fixture(self.root, allow_unrecorded=True)
        require(
            self.f.private_json(self.root, MARKER) == self.purpose(), "fixture-purpose"
        )
        records = self.f.workspace_records(self.root)
        require(set(records) <= {"source-a"}, "fixture-only")
        require(
            all("credentials" not in data for _, data in records.values()),
            "fixture-only",
        )
        require(
            all(
                data.get("opencode_version") == self.native["version"]
                for _, data in records.values()
            ),
            "native-version",
        )
        self.validate_native_config(initial=initial)
        self.f.require_runtime_boot(
            self.root, allow_uninitialized=initial and not records
        )
        self.f.validate_store(self.root, allow_unrecorded=True)
        return records

    def validate_native_config(self, *, initial=False):
        require(
            self.f.private_json(self.root, "config/opencode/opencode.json")
            == self.provider.config(),
            "fixture-purpose",
        )
        require(
            self.f.private_json(self.root, "config/oc-box/config.json")
            == {
                "default_distro": self.distro,
                "pass_env": [self.f.PASS_ENV],
                "auto_update": False,
            },
            "fixture-purpose",
        )
        require(not self.f.vault.vault_path().exists(), "fixture-only")
        if initial:
            for name in ("executables.json", "native-profile.json"):
                require(not os.path.lexists(self.root / name), "fixture-only")
        else:
            require(
                self.f.private_json(self.root, "native-profile.json") == self.native
                and self.f.private_json(self.root, "executables.json")
                == {"2": str(self.binary)},
                "native-changed",
            )
            wrapper = self.f.safe_path(self.root, "bin/opencode")
            require(
                wrapper.read_text() == self.native_selector_source()
                and os.access(wrapper, os.X_OK),
                "native-changed",
            )

    def native_selector_source(self):
        return self.f.native_wrapper_source()

    def prepare_native(self, **options):
        self.f.prepare_native_cli(
            self.root, self.binary, native_version=self.native["version"], **options
        )
        self.validate_native_config()

    def bind(self, command):
        self.f.record_ids(self.root)
        self.path, self.data = self.f.workspace(self.root, "source-a")
        self.validate()
        self.f.verify_owned_resources(self.root, self.data)
        self.connection = self.service.live_connection()
        require(self.connection is not None, "oracle")
        return self.f.selected_session(command, self.path)

    def container_python(self, code, payload=None, *, timeout=60):
        command = self.service.client_command(
            self.box, self.data, self.connection, ["python3", "-c", code]
        )
        return self.box.run(
            command,
            input=json.dumps(payload),
            capture=True,
            private=True,
            timeout=timeout,
        ).stdout

    def batch(self, operations):
        # Reuse the production authenticated HTTP bridge inside the actual
        # container. Payload/transcripts/control credentials travel via stdin,
        # never harness argv, project files, or a fake process boundary.
        script = (
            "import json,sys\nnamespace={'__name__':'fixture_bridge'}\nexec("
            + repr((self.box.PACKAGE / "opencode_v2_io.py").read_text())
            + ",namespace)\nsettings=json.load(sys.stdin)\nrequest=namespace['endpoint_request'](settings['endpoint'])\nprint(json.dumps([request(*operation) for operation in settings['operations']]))\n"
        )
        output = self.container_python(
            script,
            {
                "endpoint": {key: self.connection[key] for key in ("url", "password")},
                "operations": operations,
            },
            timeout=180,
        )
        return json.loads(output)

    def request(self, method, route, value=None):
        return self.batch([[method, route, value]])[0]

    def host(self, method, route, value=None):
        if value is not None:
            # Only synthetic seed input uses a private native HTTP lease, as in
            # the donor's seed_native_history. Avoid putting transcript JSON in
            # CLI --data argv. Production sync/import/export transport is never
            # changed, and no normal host service registration is consulted.
            previous = Path.cwd()
            try:
                os.chdir(self.path.parent / "controller")
                with (
                    patch.dict(
                        os.environ, self.f.native_env(self.root, "2"), clear=True
                    ),
                    self.f.bridge.server(str(self.binary)) as request,
                ):
                    return request(method, route, value)
            finally:
                os.chdir(previous)
        # Native host reads/deletes use the production standalone CLI selector.
        args = self.box.host_command(self.data, "api", method.lower(), route)
        output = self.box.run(
            args,
            stdin=subprocess.DEVNULL,
            env=self.box.private_host_env(self.path, self.data),
            cwd=self.path.parent / "controller",
            capture=True,
            private=True,
            timeout=60,
        ).stdout
        return json.loads(output) if output.strip() else None

    def seed_value(self, ident, directory, *, parent=None, archived=False):
        info = {
            "id": ident,
            "projectID": "global",
            "title": ident,
            "cost": 0,
            "tokens": {
                "input": 0,
                "output": 0,
                "reasoning": 0,
                "cache": {"read": 0, "write": 0},
            },
            "time": {"created": 1, "updated": 2},
            "location": {"directory": str(directory)},
            "metadata": {"fixture": "history-host", "opaque": {"id": ident}},
            "permissions": [{"action": "*", "resource": "*", "effect": "allow"}],
        }
        if parent:
            info["parentID"] = parent
        if archived:
            info["time"]["archived"] = 1
        return {
            "info": info,
            "messages": [
                {
                    "id": "msg_" + ident.split("_", 1)[-1],
                    "type": "user",
                    "text": "SYNTHETIC_" + ident,
                    "metadata": {"id": ident},
                    "time": {"created": 1},
                }
            ],
            "location": {"directory": str(directory)},
        }

    def seed(self, ident, *, directory=None, parent=None, archived=False, host=False):
        value = self.seed_value(
            ident,
            directory or self.box.container_project(self.data),
            parent=parent,
            archived=archived,
        )
        request = self.host if host else self.request
        request("POST", "/api/experimental/session/import", value)
        return ident

    def export(self, ident, *, host=False):
        return (self.host if host else self.request)(
            "GET", "/api/experimental/session/" + ident + "/export"
        )["data"]

    def archive_id(self, ident, prefix="ses"):
        return self.box.archive_id(self.data["id"] + "-v2", ident, prefix)

    def archive_path(self, ident):
        return self.path.parent / "history" / (self.archive_id(ident) + ".json")

    def snapshot(self, ident):
        return {
            "private": self.archive_path(ident).read_bytes(),
            "host": self.export(self.archive_id(ident), host=True),
            "synced": self.box.session_state(self.path)["synced"][ident],
        }

    def verify_archive(self, ident):
        source = self.export(ident)
        expected = json.loads(json.dumps(source["messages"]))
        for message in expected:
            message["id"] = self.archive_id(message["id"], "msg")
        relationships = {}
        if "parentID" in source["info"]:
            relationships["parentID"] = self.archive_id(source["info"]["parentID"])
        if "fork" in source["info"]:
            fork = source["info"]["fork"]
            relationships["fork"] = {
                "sessionID": self.archive_id(fork["sessionID"]),
                "boundary": {
                    "type": fork["boundary"]["type"],
                    "messageID": self.archive_id(fork["boundary"]["messageID"], "msg"),
                },
            }
        if relationships:
            relationships = {"version": 1, **relationships}
        private = self.box.read_json(self.archive_path(ident))
        for value in (private, self.export(self.archive_id(ident), host=True)):
            require(
                value["messages"] == expected
                and value["info"]["id"] == self.archive_id(ident)
            )
            require(
                not any(
                    key in value["info"]
                    for key in ("parentID", "fork", "permissions", "revert")
                )
            )
            metadata = value["info"].get("metadata", {})
            require(metadata.get("oc-box.archive", {}) == relationships)
            require(
                all(
                    metadata.get(key) == item
                    for key, item in source["info"].get("metadata", {}).items()
                )
            )
            # The launcher-created session has no title; production labels it
            # "Session" (see archive_session), so mirror that default.
            require(
                value["info"]["title"]
                == "[oc-box source-a] " + source["info"].get("title", "Session")
            )
            require(
                value["info"]["time"].get("archived")
                == source["info"]["time"].get("archived")
            )
        self.box.verify_host_archive(self.path, self.data, private)

    def sync(self):
        # Always called on the owning thread: CONNECTION must remain installed.
        require(self.service.live_connection() == self.connection, "oracle")
        self.box.sync_sessions(self.path, self.data)

    def stopped(self):
        self.validate()
        self.f.verify_owned_resources(self.root, self.data, stopped=True)
        require(not self.service.socket_path(self.box, self.data).exists())
        require(self.service.live_connection() is None)
        if hasattr(self, "owner"):
            require(self.owner.child.poll() is not None)
            require(
                not self.owner.thread.is_alive() and self.owner.listener.fileno() == -1
            )
        with self.box.workspace_lock(self.path):
            pass
        self.f.assert_host_clean()
        require(not self.f.vault.vault_path().exists())

    def launch(self, callback, *, expected=0, observe_sync=None):
        self.stage = callback.__name__
        require(self.stage in STAGES, "report-schema")
        self.validate()
        self.connection = None
        original_publish = self.service.Owner.publish
        original_wait = self.service.Owner.wait_clients
        self.wait_entered = threading.Event()

        def publish(owner, ident):
            self.owner = owner
            path, data = self.f.workspace(self.root, "source-a")
            error = expect_context_refusal(
                self.service.attach(self.box, path, data),
                self.box.BoxError,
            )
            require("not ready" in str(error).lower())
            self.check("not_ready_refusal")
            return original_publish(owner, ident)

        def wait(owner):
            self.wait_entered.set()
            return original_wait(owner)

        def client(command):
            ident = self.bind(command)
            with self.service.attach(self.box, self.path, self.data) as attached:
                require(attached["session"] == ident)
                self.service.api(self.box, self.data, attached, "GET", "/api/info")
            self.check("ready_attach")
            return callback(ident)

        with contextlib.ExitStack() as stack:
            stack.enter_context(self.f.no_vault_probe())
            stack.enter_context(patch.object(self.service.Owner, "publish", publish))
            stack.enter_context(patch.object(self.service.Owner, "wait_clients", wait))
            stack.enter_context(patch.object(self.box, "run_tui", client))
            if observe_sync is not None:
                stack.enter_context(
                    patch.object(self.box, "sync_sessions", observe_sync)
                )
            output, errors = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
                args = ["start", "--project", str(self.root / "source-a"), "--no-vault"]
                # This one stage still checks the exact aggregate pending line.
                if expected and hasattr(self.box, "lifecycle_output"):
                    args.append("--lifecycle-diagnostics")
                code = self.box.main(args)
            if expected:
                require(
                    [
                        line
                        for line in errors.getvalue().splitlines()
                        if line.startswith("oc-box: history sync pending:")
                    ]
                    == ["oc-box: history sync pending: " + self.pending_message()]
                )
                require(
                    "Session history synced to your normal host"
                    not in output.getvalue()
                )
        self.exits.append(code)
        require(code == expected, "launcher-exit")
        self.stopped()

    def refuse_linked_children(self):
        error = expect_refusal(self.sync, self.box.BoxError)
        require("linked child sessions" in str(error))

    def graph(self, selected):
        project = self.box.container_project(self.data)
        self.container_python(
            "import json,pathlib,sys\np=json.load(sys.stdin);pathlib.Path(p['project'],'nested').mkdir();pathlib.Path(p['foreign']).mkdir(parents=True,exist_ok=True)\n",
            {"project": project, "foreign": str(self.root / "source-b")},
        )
        a = self.seed("ses_history_a")
        b = self.seed("ses_history_b")
        c = self.seed("ses_history_c", parent=a)
        d = self.seed("ses_history_d", parent=c)
        archived = self.seed("ses_history_archived", archived=True)
        archived_child = self.seed(
            "ses_history_archived_child", parent=archived, archived=True
        )
        fork = self.request("POST", "/api/session/" + a + "/fork", {})["data"]["id"]
        self.request(
            "POST",
            "/api/session/" + a + "/revert/stage",
            {"messageID": "msg_history_a", "files": False},
        )
        excluded = {
            self.seed("ses_history_nested", directory=str(Path(project) / "nested")),
            self.seed("ses_history_foreign", directory=self.root / "source-b"),
        }
        graph = {selected, a, b, c, d, fork, archived, archived_child}
        padding = ["ses_history_padding_" + str(index).zfill(3) for index in range(101)]
        self.batch(
            [
                [
                    "POST",
                    "/api/experimental/session/import",
                    self.seed_value(ident, project),
                ]
                for ident in padding
            ]
        )
        from urllib.parse import quote

        page = self.request(
            "GET",
            "/api/session?directory="
            + quote(project, safe="")
            + "&order=asc&limit=100",
        )
        require(
            len(page["data"]) == 100 and isinstance(page["cursor"].get("next"), str)
        )
        require(
            {item["id"] for item in self.box.list_container_sessions(self.data)}
            == graph | set(padding)
        )
        self.batch([["DELETE", "/api/session/" + ident, None] for ident in padding])
        self.check("paginated_inventory")
        self.request(
            "PATCH",
            "/api/session/" + d,
            {"title": "Newest child is not the selected root"},
        )
        require(
            {item["id"] for item in self.box.list_container_sessions(self.data)}
            == graph
        )
        parent = self.export(a)
        require(set(parent) == {"info", "messages"} and len(parent["messages"]) == 1)
        require("permissions" in parent["info"] and "revert" in parent["info"])
        require(self.export(archived)["info"]["time"].get("archived") == 1)
        self.sync()
        state = self.box.session_state(self.path)
        require(
            set(state["sessions"]) == graph
            and state["last"] in graph - {c, d, archived, archived_child}
        )
        require(not excluded & set(state["host_sessions"]))
        require(
            {item.stem for item in (self.path.parent / "history").glob("*.json")}
            == {self.archive_id(ident) for ident in graph}
        )
        require(
            {item["id"] for item in self.host("GET", "/api/session?limit=100")["data"]}
            == {self.archive_id(ident) for ident in graph}
        )
        for ident in graph:
            self.verify_archive(ident)
        require(
            self.export(c)["info"]["parentID"] == a
            and self.export(d)["info"]["parentID"] == c
        )
        self.check("scoped_graph")
        self.check("independent_archives")
        children = {ident: self.snapshot(ident) for ident in (c, d)}
        self.request(
            "PATCH", "/api/session/" + a, {"title": "Parent-only source update"}
        )
        self.sync()
        self.verify_archive(a)
        for ident, before in children.items():
            preserved(before, self.snapshot(ident))
        self.check("parent_replacement")
        retained = {ident: self.snapshot(ident) for ident in (a, c, d)}
        self.request("DELETE", "/api/session/" + a)
        self.request(
            "PATCH", "/api/session/" + b, {"title": "Independent root advances"}
        )
        e = self.seed("ses_history_e")
        graph = graph - {a, c, d} | {e}
        self.sync()
        state = self.box.session_state(self.path)
        require(
            set(state["sessions"]) == graph
            and {a, c, d} <= set(state["missing"])
            and state["last"] in graph - {archived, archived_child}
        )
        for ident, before in retained.items():
            preserved(before, self.snapshot(ident))
        self.check("deleted_source_retention")
        before_state = self.box.session_file(self.path).read_bytes()
        before_host = {ident: self.snapshot(ident) for ident in graph}
        self.sync()
        require(self.box.session_file(self.path).read_bytes() == before_state)
        for ident, before in before_host.items():
            preserved(before, self.snapshot(ident))
        self.check("idempotent_retry")
        child = self.seed(
            "ses_history_host_child",
            directory=self.path.parent / "controller",
            parent=self.archive_id(b),
            host=True,
        )
        protected = self.export(child, host=True)
        before = self.snapshot(b)
        self.request(
            "PATCH",
            "/api/session/" + b,
            {"title": "Source advances beneath protected host child"},
        )
        self.refuse_linked_children()
        preserved(before, self.snapshot(b), private=False)
        require(self.export(child, host=True) == protected)
        require(
            self.host(
                "GET", "/api/session?parentID=" + self.archive_id(b) + "&limit=1"
            )["data"]
        )
        self.check("host_child_refusal")
        self.host("DELETE", "/api/session/" + child)
        self.sync()
        self.verify_archive(b)
        self.check("host_child_recovery")
        self.shell_id = self.seed("ses_history_shell")
        self.sync()
        self.resume_sources = graph | {self.shell_id}
        self.resume_missing = {a, c, d}
        return 0

    def readiness(self, selected):
        from oc_box import session_terminal

        terminal = session_terminal.choose_terminal(
            self.request, selected, self.box.container_project(self.data)
        )
        require(terminal["status"] == "running")
        self.service.wait_history(self.box, self.data, self.connection, timeout=15)
        self.check("idle_pty_readiness")
        child = self.seed("ses_history_foreground", parent=selected)
        self.resume_sources.add(child)
        worker = Worker(lambda: self.native_run(child, "SYNTHETIC_HISTORY_FOREGROUND"))
        observer = PairObserver(self.service.api, child)
        observer.phase = "foreground"
        waiter = None
        try:
            require(self.provider.entered.wait(30), "gate-timeout")
            require(
                child
                in self.service.api(
                    self.box, self.data, self.connection, "GET", "/api/session/active"
                )["data"]
            )

            def wait():
                observer.thread = threading.get_ident()
                return self.service.wait_history(
                    self.box, self.data, self.connection, timeout=90, interval=0.1
                )

            # One real waiter must remain pending across several ACTUAL pairs
            # showing the child foreground-active, never merely hit a short
            # deadline. Only then is the provider response released.
            with patch.object(self.service, "api", observer):
                waiter = Worker(wait)
                observer.wait("foreground", 4, waiter)
                self.check("foreground_wait_pending")
                self.provider.release.set()
                waiter.join(60)
        finally:
            finish_actions(
                (
                    self.provider.release.set,
                    lambda: require(worker.join(30) == 0),
                    lambda: waiter.join(20) if waiter else None,
                ),
                self.secondary,
            )
        require("SYNTHETIC_HISTORY_FOREGROUND_DONE" in json.dumps(self.export(child)))
        require(
            self.provider.requests == 1 and self.provider.errors == 0,
            "provider-contract",
        )
        self.check("foreground_recovery")
        self.sync()
        before = self.box.session_file(self.path).read_bytes()
        entered = threading.Event()

        def attached():
            with self.service.attach(self.box, self.path, self.data):
                entered.set()
                require(self.wait_entered.wait(15), "gate-timeout")
                info = self.f.verify_owned_resources(self.root, self.data)
                require(info["State"]["Running"] is True)
                require(
                    self.owner.clients >= 1
                    and not self.owner.closing
                    and self.owner.child.poll() is None
                )
                expect_context_refusal(
                    self.box.workspace_lock(self.path),
                    self.box.BoxError,
                )
                require(self.box.session_file(self.path).read_bytes() == before)
                self.check("held_lease_shutdown")

        self.lease = Worker(attached)
        require(entered.wait(10), "gate-timeout")
        return 0

    def native_run(self, ident, prompt):
        code = "import json,subprocess,sys\ns=json.load(sys.stdin)\na=[s['binary'],'run','--server',s['url'],'--session',s['session'],'--model','fixture/gpt-history','--agent','build']\np=subprocess.run(a,input=s['prompt'],text=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=120)\nprint(json.dumps({'exit':p.returncode}))\n"
        return json.loads(
            self.container_python(
                code,
                {
                    "binary": self.box.CONTAINER_OPENCODE,
                    "url": self.connection["url"],
                    "session": ident,
                    "prompt": prompt,
                },
                timeout=150,
            )
        )["exit"]

    def until(self, predicate, *, timeout=30):
        deadline = time.monotonic() + timeout
        while not predicate():
            require(self.provider.errors == 0, "provider-contract")
            require(time.monotonic() < deadline, "gate-timeout")
            time.sleep(0.05)

    def background(self, selected):
        ident = self.seed("ses_history_background", parent=selected)
        self.resume_sources.add(ident)
        gate = ShellGate(self, marker="SYNTHETIC_HISTORY_BG_DONE")
        self.provider.background = {
            "command": gate.command(),
            "workdir": self.box.container_project(self.data),
            "background": True,
        }
        client = Worker(lambda: self.native_run(ident, "SYNTHETIC_HISTORY_BACKGROUND"))
        waiter = None
        observer = PairObserver(self.service.api, ident)

        def inventory():
            active = self.service.api(
                self.box, self.data, self.connection, "GET", "/api/session/active"
            )["data"]
            jobs = self.service.api(
                self.box, self.data, self.connection, "GET", "/api/experimental/job"
            )["data"]
            return active, jobs

        try:

            def running_idle():
                active, jobs = inventory()
                return (
                    active == {}
                    and len(jobs) == 1
                    and jobs[0].get("sessionID") == ident
                    and jobs[0].get("kind") == "shell"
                    and jobs[0].get("status") == "running"
                )

            self.until(running_idle)
            # Native run remains attached while background jobs exist, even
            # though its foreground drain is idle. Join only after the wakeup.
            _, jobs = inventory()
            shell_id, job_id = jobs[0]["shellID"], jobs[0]["id"]
            require("FOREGROUND_IDLE_MARKER" in json.dumps(self.export(ident)))
            self.check("background_running_idle")

            def wait():
                observer.thread = threading.get_ident()
                # ONE real waiter spans native job completion and foreground wake.
                return self.service.wait_history(
                    self.box, self.data, self.connection, timeout=90, interval=0.1
                )

            with patch.object(self.service, "api", observer):
                waiter = Worker(wait)
                observer.wait("background", 4, waiter)
                self.check("background_job_wait")
                gate.release()
                require(self.provider.woken.wait(30), "gate-timeout")

                def woke():
                    active, jobs = inventory()
                    return ident in active and jobs == []

                self.until(woke)
                with observer.condition:
                    observer.phase = "wake"
                observer.wait("wake", 4, waiter)
                messages = self.request(
                    "GET", "/api/session/" + ident + "/message?order=asc&limit=100"
                )["data"]
                notices = [
                    message
                    for message in messages
                    if message.get("type") == "synthetic"
                    and message.get("metadata", {}).get("source") == "shell"
                ]
                require(len(notices) == 1)
                metadata = notices[0]["metadata"]
                require(
                    metadata.get("state") == "completed"
                    and metadata.get("exit") == 0
                    and metadata.get("shellID") == shell_id
                    and metadata.get("jobID") == job_id
                )
                require("SYNTHETIC_HISTORY_BG_DONE" in notices[0].get("text", ""))
                self.check("background_notice_wakeup")
                with observer.condition:
                    observer.phase = "quiet"
                self.provider.wake_release.set()
                waiter.join(30)
                require(client.join(20) == 0)
                require(observer.counts["quiet"] >= 2)
                require(inventory() == ({}, []))
                self.check("background_final_quiet")
            require(
                self.provider.background_requests == 3 and self.provider.errors == 0,
                "provider-contract",
            )
            exported = self.export(ident)
            require(
                notices[0] in exported["messages"]
                and "REAL_WAKE_ACK_MARKER" in json.dumps(exported)
            )
            self.sync()
            self.verify_archive(ident)
            return 0
        finally:
            finish_actions(
                (
                    gate.release,
                    self.provider.wake_release.set,
                    lambda: client.join(20),
                    lambda: waiter.join(20) if waiter else None,
                ),
                self.secondary,
            )

    def shell(self, _selected):
        require(
            self.box.export_container_session(self.data, "ses_history_background")[
                "info"
            ]["id"]
            == "ses_history_background"
        )
        self.gate = ShellGate(self)
        self.shell_before = self.snapshot(self.shell_id)
        self.shell_worker = Worker(
            lambda: self.request(
                "POST",
                "/api/session/" + self.shell_id + "/shell",
                {"id": "msg_history_shell_running", "command": self.gate.command()},
            )
        )
        deadline = time.monotonic() + 20
        while True:
            messages = self.request(
                "GET", "/api/session/" + self.shell_id + "/message?order=asc&limit=100"
            )["data"]
            if any(
                message.get("type") == "shell" and message.get("status") == "running"
                for message in messages
            ):
                break
            require(
                not self.shell_worker.done.is_set() and time.monotonic() < deadline,
                "gate-timeout",
            )
            self.shell_worker.done.wait(0.05)
        require(
            self.shell_id
            not in self.service.api(
                self.box, self.data, self.connection, "GET", "/api/session/active"
            )["data"]
        )
        require(
            not any(
                message.get("type") == "shell"
                for message in self.export(self.shell_id)["messages"]
            )
        )
        self.check("running_shell_filtered")
        self.refuse_incomplete_export()
        state = self.box.session_state(self.path)
        self.pending_earlier = state["sessions"][0]
        require(
            state["sessions"].index(self.pending_earlier)
            < state["sessions"].index(self.shell_id)
        )
        self.pending_earlier_checkpoint = state["synced"][self.pending_earlier]
        require(
            self.pending_earlier_checkpoint
            == file_hash(self.archive_path(self.pending_earlier))
        )
        self.request(
            "PATCH",
            "/api/session/" + self.pending_earlier,
            {"title": "SYNTHETIC_PROGRESS_BEFORE_PENDING"},
        )
        self.pending_later = "ses_history_after_pending"
        require(
            all(
                self.pending_later not in state.get(key, {})
                for key in ("sessions", "synced", "host_sessions")
            )
            and not self.archive_path(self.pending_later).exists()
        )
        self.seed(self.pending_later)
        self.resume_sources.add(self.pending_later)
        # Do not sync here: the owner's real failing exit pass must both update
        # the earlier archive and discover/import the new later session.
        return 0

    def refuse_incomplete_export(self):
        error = expect_refusal(
            lambda: self.box.export_container_session(self.data, self.shell_id),
            self.box.HistoryPending,
        )
        require(str(error) == self.box.opencode_v2_io.UNSETTLED)
        preserved(self.shell_before, self.snapshot(self.shell_id))
        self.check("incomplete_export_refusal")
        self.check("pending_fixed_reason")

    def pending_message(self):
        return (
            "1 session(s) not settled yet: "
            + self.box.opencode_v2_io.UNSETTLED
            + " Their last archives are retained and other sessions were synchronized."
        )

    def verify_pending_progress(self, attempted):
        state = self.box.session_state(self.path)
        require(
            state["sessions"].index(self.pending_earlier)
            < state["sessions"].index(self.shell_id)
            < state["sessions"].index(self.pending_later)
        )
        require(
            attempted.index(self.pending_earlier)
            < attempted.index(self.shell_id)
            < attempted.index(self.pending_later)
        )
        self.check("pending_session_order")
        for ident, name in (
            (self.pending_earlier, "pending_earlier_progress"),
            (self.pending_later, "pending_later_progress"),
        ):
            checkpoint = state.get("synced", {}).get(ident)
            require(checkpoint is not None)
            if ident == self.pending_earlier:
                require(checkpoint != self.pending_earlier_checkpoint)
            require(checkpoint == file_hash(self.archive_path(ident)))
            require(state.get("host_sessions", {}).get(ident) == self.archive_id(ident))
            self.verify_archive(ident)
            self.check(name)
        preserved(self.shell_before, self.snapshot(self.shell_id))
        self.check("pending_archive_preservation")

    def pending_observer(self, original):
        def observe(path, data):
            attempted, failed, real_export = [], [], self.box.export_container_session

            def export(data_, ident):
                attempted.append(ident)
                try:
                    return real_export(data_, ident)
                except BaseException as error:
                    failed.append(
                        (
                            ident,
                            isinstance(error, self.box.HistoryPending)
                            and str(error) == self.box.opencode_v2_io.UNSETTLED,
                        )
                    )
                    raise

            try:
                with patch.object(self.box, "export_container_session", export):
                    return original(path, data)
            except self.box.BoxError as error:
                require(failed == [(self.shell_id, True)])
                require(str(error) == self.pending_message())
                self.check("pending_aggregate_reason")
                # Never manufacture or replace a failure. Release only AFTER
                # production rejects the actual incomplete export; preserve its
                # exception identity while allowing native completion to persist.
                self.verify_pending_progress(attempted)
                self.gate.release()
                self.shell_worker.join(25)
                completed = self.export(self.shell_id)
                require(
                    any(
                        message.get("type") == "shell"
                        and message.get("status") == "exited"
                        and message.get("exit") == 0
                        and "SYNTHETIC_HISTORY_SHELL_DONE"
                        in message.get("output", {}).get("output", "")
                        for message in completed["messages"]
                    )
                )
                self.check("pending_exit")
                raise

        return observe

    def resume_inventory(self, expected, *, selected=None):
        """Use the production complete inventory, bound to known synthetic IDs.

        An omitted archived root, foreign/nested directory, malformed record or
        duplicate is an oracle refusal, never evidence that a new root is needed.
        The launcher itself (not this helper) selects/creates every session.
        """
        values = self.box.list_container_sessions(self.data)
        require(isinstance(values, list) and 0 < len(values) <= 32)
        project = self.box.container_project(self.data)
        for item in values:
            require(
                isinstance(item, dict)
                and self.box.valid_session_id(item.get("id"))
                and isinstance(item.get("location"), dict)
                and item["location"].get("directory") == project
                and isinstance(item.get("time"), dict)
                and type(item["time"].get("updated")) in (int, float)
                and 0 <= item["time"]["updated"] < float("inf")
                and (
                    item.get("parentID") is None
                    or self.box.valid_session_id(item["parentID"])
                )
                and (
                    item["time"].get("archived") is None
                    or (
                        type(item["time"]["archived"]) in (int, float)
                        and 0 <= item["time"]["archived"] < float("inf")
                    )
                )
            )
        by_id = {item["id"]: item for item in values}
        require(len(by_id) == len(values) and set(by_id) == expected)
        if selected is not None:
            require(
                selected in by_id
                and by_id[selected].get("parentID") is None
                and by_id[selected]["time"].get("archived") is None
            )
        return by_id

    def verify_resume_retention(self, expected):
        values = self.resume_inventory(expected)
        state = self.box.session_state(self.path)
        require(
            set(state["sessions"]) == expected
            and set(state["missing"]) == self.resume_missing
        )
        retained = expected | self.resume_missing
        require(
            set(state["synced"]) == retained
            and set(state["host_sessions"]) == retained
            and {item.stem for item in (self.path.parent / "history").glob("*.json")}
            == {self.archive_id(ident) for ident in retained}
            and {
                item["id"]
                for item in self.host("GET", "/api/session?limit=100")["data"]
            }
            == {self.archive_id(ident) for ident in retained}
        )
        for ident in sorted(retained):
            require(
                state["host_sessions"][ident] == self.archive_id(ident)
                and state["synced"][ident] == file_hash(self.archive_path(ident))
            )
        for ident in sorted(expected):
            source = self.export(ident)
            require(source == self.resume_exports[ident])
            require(
                values[ident].get("parentID") == source["info"].get("parentID")
                and values[ident]["time"].get("archived")
                == source["info"]["time"].get("archived")
            )
            self.verify_archive(ident)
        for ident, before in self.resume_deleted.items():
            preserved(before, self.snapshot(ident))

    def resume_quiet(self):
        require(
            (self.provider.requests, self.provider.errors) == self.resume_requests,
            "provider-contract",
        )

    def archive_roots(self, selected):
        # These stages follow shell recovery so archiving cannot change any of
        # the pre-existing readiness, pending-export or session-order probes.
        values = self.resume_inventory(self.resume_sources, selected=selected)
        self.resume_roots = {
            ident for ident, item in values.items() if item.get("parentID") is None
        }
        self.resume_target = "ses_history_archived"
        require(
            selected in self.resume_roots
            and self.resume_target in self.resume_roots
            and "ses_history_archived_child" not in self.resume_roots
        )
        before = {ident: self.export(ident) for ident in sorted(self.resume_sources)}
        self.resume_deleted = {
            ident: self.snapshot(ident) for ident in sorted(self.resume_missing)
        }
        require(
            self.batch(
                [
                    ["PATCH", "/api/session/" + ident, {"archived": True}]
                    for ident in sorted(self.resume_roots)
                ]
            )
            == [None] * len(self.resume_roots)
        )
        values = self.resume_inventory(self.resume_sources)
        self.resume_exports = {}
        for ident, original in before.items():
            source = self.export(ident)
            if ident in self.resume_roots:
                require(
                    values[ident]["time"].get("archived") is not None
                    and source["info"]["time"].get("created")
                    == original["info"]["time"].get("created")
                )
                normalized = json.loads(json.dumps(source))
                normalized["info"]["time"] = original["info"]["time"]
                require(normalized == original)
            else:
                require(source == original)
            self.resume_exports[ident] = source
        self.check("archived_roots_inventory")
        self.sync()
        self.verify_resume_retention(self.resume_sources)
        self.check("archived_roots_retention")
        require(self.box.session_state(self.path)["last"] is None)
        self.check("all_archived_no_resume")
        self.resume_archives = {
            ident: self.snapshot(ident) for ident in sorted(self.resume_sources)
        }
        self.resume_quiet()
        return 0

    def archived_restart(self, selected):
        # Selection is observed from the NEXT production owning start, with no
        # --new, import, resume selector or patched selection/creation function.
        require(selected not in self.resume_sources | self.resume_missing)
        expected = self.resume_sources | {selected}
        values = self.resume_inventory(expected, selected=selected)
        require(
            all(
                values[ident]["time"].get("archived") is not None
                for ident in self.resume_roots
            )
        )
        self.resume_exports[selected] = self.export(selected)
        self.sync()
        require(self.box.session_state(self.path)["last"] == selected)
        self.verify_resume_retention(expected)
        self.check("archived_next_start_new_root")
        for ident, before in self.resume_archives.items():
            preserved(before, self.snapshot(ident))
        self.check("archived_restart_retention")
        self.resume_sources = expected
        self.resume_new = selected

        # Native title updates advance updated metadata. Require a strictly
        # newest eligible root before exit; ties cannot certify next-start policy.
        original = self.resume_exports[self.resume_target]

        def unarchive_latest():
            require(
                self.request(
                    "PATCH",
                    "/api/session/" + self.resume_target,
                    {"archived": False, "title": "SYNTHETIC_UNARCHIVED_RESUME_ROOT"},
                )
                is None
            )
            current = self.resume_inventory(expected, selected=self.resume_target)
            return current[self.resume_target]["time"]["updated"] > max(
                item["time"]["updated"]
                for ident, item in current.items()
                if ident != self.resume_target
                and item.get("parentID") is None
                and item["time"].get("archived") is None
            )

        self.until(unarchive_latest, timeout=5)
        source = self.export(self.resume_target)
        require(
            source["info"]["time"].get("archived") is None
            and source["info"]["time"].get("created")
            == original["info"]["time"].get("created")
        )
        normalized = json.loads(json.dumps(source))
        normalized["info"]["time"] = original["info"]["time"]
        normalized["info"]["title"] = original["info"]["title"]
        require(normalized == original)
        self.resume_exports[self.resume_target] = source
        self.sync()
        self.verify_resume_retention(expected)
        require(self.box.session_state(self.path)["last"] == self.resume_target)
        self.check("unarchived_root_eligible")
        self.resume_archives = {
            ident: self.snapshot(ident) for ident in sorted(expected)
        }
        self.resume_quiet()
        return 0

    def unarchived_restart(self, selected):
        require(selected == self.resume_target and selected != self.resume_new)
        self.resume_inventory(self.resume_sources, selected=selected)
        self.sync()
        require(self.box.session_state(self.path)["last"] == self.resume_target)
        self.verify_resume_retention(self.resume_sources)
        self.check("unarchived_next_start_resume")
        for ident, before in self.resume_archives.items():
            preserved(before, self.snapshot(ident))
        self.check("unarchived_history_retention")
        self.resume_quiet()
        return 0

    def run(self):
        self.stage = "private-store"
        self.validate(initial=True)
        self.check("private_store")
        self.stage = "native-version"
        self.prepare_native()
        self.check("native_version")
        self.launch(self.graph)
        self.launch(self.readiness)
        self.lease.join(5)
        self.launch(self.background)
        original = self.box.sync_sessions
        try:
            self.launch(
                self.shell, expected=1, observe_sync=self.pending_observer(original)
            )
        finally:
            finish_actions(
                (
                    lambda: self.gate.release() if hasattr(self, "gate") else None,
                    lambda: (
                        self.shell_worker.join(25)
                        if hasattr(self, "shell_worker")
                        else None
                    ),
                ),
                self.secondary,
            )
        self.stage = "recovery-sync"
        self.validate()
        code = self.box.main(["sync", "--workspace", self.data["id"]])
        self.exits.append(code)
        require(code == 0, "launcher-exit")
        self.stopped()
        private = self.box.read_json(self.archive_path(self.shell_id))
        self.box.verify_host_archive(self.path, self.data, private)
        require(
            any(
                message.get("type") == "shell"
                and message.get("status") == "exited"
                and message.get("exit") == 0
                for message in private["messages"]
            )
        )
        require(
            self.box.session_state(self.path)["synced"][self.shell_id]
            == file_hash(self.archive_path(self.shell_id))
        )
        self.check("sync_recovery")
        # Cover startup, callbacks, final automatic sync and shutdown for ALL
        # three ordinary starts, not just the callback bodies.
        self.resume_requests = (self.provider.requests, self.provider.errors)
        self.launch(self.archive_roots)
        self.launch(self.archived_restart)
        self.launch(self.unarchived_restart)
        self.resume_quiet()
        self.check("resume_no_inference")
        self.check("owner_cleanup")
        self.same_identity()
        self.check("unchanged_identity")
        self.check("host_clean")
        self.stage = "complete"


def recovery_result(
    case,
    checks,
    identity,
    runner,
    native,
    primary=None,
    secondary=(),
    exits=(),
    *,
    stage="preparation",
    failure_trace=(),
    observations=None,
):
    """Separate evidence: never add recovery claims to the retained 42-check report."""
    require(case in RECOVERY_CHECKS, "report-schema")
    require(
        set(checks) <= RECOVERY_CHECKS[case]
        and all(type(v) is bool for v in checks.values()),
        "report-schema",
    )
    require(len(exits) <= 2, "report-schema")
    require(primary is None or primary in CATEGORIES, "report-schema")
    # Reuse the strict identity/native/category/trace validator, not its claims.
    validated = result(
        {},
        identity,
        runner,
        native,
        primary or "missing-checks",
        secondary,
        exits,
        failure_trace=failure_trace,
    )
    recovery_stage = RECOVERY_STAGE[native["version"]]
    require(
        stage
        in (
            "preparation",
            "private-store",
            "native-version",
            "primer",
            recovery_stage,
            "complete",
        ),
        "report-schema",
    )
    legacy = recovery_stage == "cancelled"
    pair_key = "cancelled_pairs" if legacy else "running_pairs"
    observations = {} if observations is None else observations
    require(
        isinstance(observations, dict)
        and set(observations)
        <= {
            "cancelled_pairs",
            "restarts",
            "reader_leases",
            "prepare_calls",
            "auth_calls",
            "provider_requests",
            "shell_starts",
            "explicit_stop_exit_code",
            "recovery_calls",
            "snapshot_completed",
        }
        | (set() if legacy else {"running_pairs", "native_client_exit"})
        and all(
            value is None or type(value) is int and -255 <= value < 10000
            for value in observations.values()
        ),
        "report-schema",
    )
    expected = {
        "restarts": int(case == "snapshot"),
        "reader_leases": int(case == "snapshot"),
        "prepare_calls": 0,
        "auth_calls": 0,
        "provider_requests": 2,
        "shell_starts": 1,
        "explicit_stop_exit_code": 0 if case == "stop-cancel" else None,
        "recovery_calls": 1,
        "snapshot_completed": int(case == "snapshot"),
    }
    if not legacy:
        expected.update(cancelled_pairs=0, native_client_exit=1)
    if primary is None and (
        set(checks) != RECOVERY_CHECKS[case]
        or not all(checks.values())
        or tuple(exits) != (0, 1)
        or stage != "complete"
        or type(observations.get(pair_key)) is not int
        or observations[pair_key] < 2
        or any(
            key not in observations or observations[key] != value
            for key, value in expected.items()
        )
    ):
        primary = "missing-checks"
    return {
        **{
            key: validated[key]
            for key in (
                "source_identity",
                "runner_sha256",
                "native",
                "secondary_categories",
                "failure_trace",
            )
        },
        "format": RECOVERY_FORMAT,
        "case": case,
        "stage": stage,
        "status": "PASS" if primary is None and not secondary else "FAIL",
        "checks": checks,
        "launcher_exit_codes": list(exits),
        "launcher_stages": ["primer", recovery_stage][: len(exits)],
        "expected_launcher_exit_codes": [0, 1],
        "primary_category": primary,
        "observations": observations,
        "scope": (
            f"Fresh synthetic external-host persisted-history recovery; exact native "
            f"{native['version']} profile. Not interactive UI, inference, security or "
            "general lifecycle acceptance."
        ),
        "observers": [
            "forwarding engine results",
            "forwarding recovery call and completion result",
            "real owner shutdown and timeout counts",
            "scripted nonzero TUI result; separate native run client",
            "actual private reader Popen",
            "pre-selector production environment",
            "read-only owned-volume metadata",
        ],
    }


def recovery_fence():
    return {
        "OPENCODE_FLAGS": "-schedules",
        **dict.fromkeys(
            (
                "OPENCODE_CONFIG_PROJECT_DISABLE",
                "OPENCODE_DISABLE_PROJECT_CONFIG",
                "OPENCODE_DISABLE_CLAUDE_CODE",
                "OPENCODE_DISABLE_AUTOUPDATE",
                "OPENCODE_DISABLE_MODELS_FETCH",
                "OPENCODE_FILEWATCHER_DISABLE",
            ),
            "1",
        ),
        "OPENCODE_CONFIG_CONTENT": {
            "$schema": "https://opencode.ai/config.json",
            "snapshots": False,
            "formatter": False,
            "update": "disable",
            "warming": False,
            "policies": [
                {"action": action, "resource": "*", "effect": "deny"}
                for action in ("plugin.use", "provider.use", "tool.use")
            ],
        },
    }


def fenced(env):
    try:
        return all(
            (json.loads(env[name]) if name == "OPENCODE_CONFIG_CONTENT" else env[name])
            == value
            for name, value in recovery_fence().items()
        ) and not any(
            name.endswith(("_API_KEY", "_TOKEN")) or name == "OPENCODE_AUTH_CONTENT"
            for name in env
        )
    except (KeyError, TypeError, ValueError):
        return False


# These helper processes use only stdlib and hashed candidate modules. Neither
# creates a service. Admission is held in an INDEPENDENT process, not a thread
# sharing the launcher's global os.environ or lifecycle lock.
CONTROL_HELPER = """import hashlib,json,os,pathlib,select,sys
line=sys.stdin.readline(131073);assert len(line)<=131072 and line.endswith('\\n')
s=json.loads(line); root=pathlib.Path(s['source'])
sys.dont_write_bytecode=True; sys.pycache_prefix='/nonexistent-oc-box-control-bytecode-'+os.urandom(16).hex()
for name,digest in s['sha256'].items():
 assert hashlib.sha256((root/name).read_bytes()).hexdigest()==digest
def guard():
 for name,module in tuple(sys.modules.items()):
  filename=getattr(module,'__file__',None)
  protected=name=='oc_box' or name=='tools' or name.startswith(('oc_box.','tools.'))
  if protected: assert filename and pathlib.Path(filename).resolve().is_relative_to(root)
  if filename and pathlib.Path(filename).resolve().is_relative_to(root):
   assert pathlib.Path(filename).resolve().relative_to(root).as_posix() in s['sha256']
guard()
sys.path[:0]=[str(root/'src'),str(root)]
from oc_box import workspace_control,oc_box
guard()
if s['action']=='admission':
 with workspace_control.admission(pathlib.Path(s['path']),timeout=5):
  print('ready',flush=True)
  assert select.select([sys.stdin],[],[],75)[0]
  assert sys.stdin.readline()=='release\\n'
else:
 assert s['action']=='stop'
 print('ready',flush=True)
 assert select.select([sys.stdin],[],[],75)[0]
 assert sys.stdin.readline()=='stop\\n'
 raise SystemExit(oc_box.main(['stop','--workspace',s['workspace']]))
"""

METADATA_HELPER = """import contextlib,json,pathlib,sqlite3,sys
p=pathlib.Path(sys.argv[1]); assert p.is_file() and not p.is_symlink()
args=sys.argv[2:]
current=args[:1]==['--native-2.3.0']
if current: args=args[1:]
with contextlib.closing(sqlite3.connect(p.as_uri()+'?mode=ro',uri=True,timeout=1)) as db:
 db.execute('PRAGMA query_only=ON'); db.execute('BEGIN')
 assert db.execute("SELECT type FROM sqlite_master WHERE name='schedule'").fetchall()==[('table',)]
 columns={r[1]:r for r in db.execute("PRAGMA table_info('schedule')")}
 assert all(k in columns and columns[k][2].upper()=='TEXT' for k in ('id','session_id','status','last_message_id')) and columns['id'][5]
 assert db.execute('SELECT 1 FROM schedule LIMIT 1').fetchone() is None
 if current:
  assert set(columns)==set(('id session_id name action check when tz status next_due_at '
                           'ends_at remaining_runs run_count checks failures last_fired_at '
                           'last_message_id last_outcome retry_at state time_created time_updated').split())
  assert not db.execute("SELECT 1 FROM sqlite_master WHERE name='automation'").fetchone()
  assert not db.execute("SELECT 1 FROM kv WHERE key LIKE 'job.background/%' LIMIT 1").fetchone()
  assert db.execute("SELECT type FROM sqlite_master WHERE name='job'").fetchall()==[('table',)]
  assert {r[1] for r in db.execute("PRAGMA table_xinfo('job')")}==set((
   'notification_id id session_id child_session_id kind title status output error '
   'recovery time_created time_updated').split())
 cursor=db.execute('SELECT * FROM job ORDER BY id LIMIT 3')
 jobs=cursor.fetchall()
 assert len(jobs)<=1
 if current: jobs=[dict(zip((c[0] for c in cursor.description), row)) for row in jobs]
value={'jobs':jobs}
assert len(args)<=1
if args:
 p=pathlib.Path(args[0]); assert p.is_file() and p.stat().st_size<=16
 value['starts']=p.read_text()
out=json.dumps(value); assert len(out)<262144; print(out)
"""

SOURCE_FENCE_HELPER = """import json,pathlib,sys
s=json.load(sys.stdin); ns={'__name__':'fixture_observer'};exec(s['bridge'],ns)
info=ns['endpoint_request'](s['connection'])('GET','/api/info');pid=info['pid']
assert type(pid) is int and pid>0
p=pathlib.Path('/proc')/str(pid)
raw=(p/'environ').read_bytes();assert len(raw)<131072
env=dict(v.decode().split('=',1) for v in raw.split(b'\\0') if v)
print(json.dumps(all((json.loads(env[k]) if k=='OPENCODE_CONFIG_CONTENT' else env[k])==v for k,v in s['fence'].items()) and env.get('XDG_DATA_HOME')==s['home']+'/.local/share' and env.get('OPENCODE_DB')=='oc-box-v2.db' and not any(k.endswith(('_API_KEY','_TOKEN')) or k=='OPENCODE_AUTH_CONTENT' for k in env)))
"""


class FileGate:
    """Finite regular-file gate: release never waits for a now-cancelled reader."""

    def __init__(self, harness):
        self.harness = harness
        self.relative = ".local/share/oc-box-history-" + secrets.token_hex(16)
        self.path = harness.data["home"] + "/" + self.relative
        harness.container_python(
            "import json,pathlib,sys\np=pathlib.Path(json.load(sys.stdin));p.mkdir(mode=0o700)\n",
            self.path,
        )

    def command(self, *, hold_seconds=90):
        code = (
            "import pathlib,sys,time\np=pathlib.Path(sys.argv[1])\n"
            "with (p/'starts').open('ab') as f:f.write(b'x')\n"
            f"deadline=time.monotonic()+{hold_seconds!r}\n"
            "while not (p/'release').exists() and time.monotonic()<deadline:time.sleep(.02)\n"
            "assert (p/'release').exists()\nprint('SYNTHETIC_HISTORY_BG_DONE')\n"
        )
        return shlex.join(["python3", "-c", code, self.path])

    def release(self):
        self.harness.container_python(
            "import json,pathlib,sys\n(pathlib.Path(json.load(sys.stdin))/'release').touch(mode=0o600)\n",
            self.path,
        )


class RecoveryHarness(Harness):
    """Opt-in case using normal owning launches; no recovery implementation mocks."""

    def __init__(self, loaded, root, binary, runner, case, *, native_version="2.2.6"):
        super().__init__(loaded, root, binary, runner, native_version=native_version)
        require(case in RECOVERY_CHECKS, "invalid-options")
        self.case = case
        self.closed = threading.Event()
        self.transitions, self.readers = [], []
        self.stop_proofs = []
        self.starts = []
        self.reader_attempts = 0
        self.stop_observed = False
        self.prepares = self.auth = self.host_fences = self.cancelled_pairs = 0
        self.running_pairs = 0
        self.native_client_exit = None
        self.source_fence = self.guards = False
        self.holder = self.stopper = self.stop_worker = self.client = None
        self.returned_at = None
        self.timeout, self.elapsed, self.owner_closed = None, 0, False
        self.shell_starts = None
        self.idle_pair = False
        self.recovery_thread = None
        self.recovery_results = []
        self.recovery_calls = 0

    def check(self, name):
        require(name in RECOVERY_CHECKS[self.case], "report-schema")
        self.checks[name] = True
        self.progress(name)

    def purpose(self):
        return {**super().purpose(), "format": RECOVERY_FORMAT, "case": self.case}

    def native_selector_source(self):
        return self.f.native_wrapper_source(history_recovery=True)

    @property
    def recovery_stage(self):
        return RECOVERY_STAGE[self.native["version"]]

    @property
    def retained_status(self):
        return "cancelled" if self.recovery_stage == "cancelled" else "running"

    def recovering(self):
        # A deadline also scopes the launcher's OUTER final cleanup. Observe the
        # real recovery call explicitly instead of inferring phase from a budget.
        return self.recovery_thread == threading.get_ident()

    def observe_recovery(self, *args, **options):
        require(self.recovery_thread is None)
        self.recovery_calls += 1
        self.recovery_thread = threading.get_ident()
        try:
            value = self.raw_recovery(*args, **options)
            self.recovery_results.append(value if type(value) is bool else None)
            return value
        finally:
            self.recovery_thread = None

    def metadata(self, *, source=True):
        profile = ["--native-2.3.0"] if self.recovery_stage == "held_running" else []
        if source:
            database = self.volume / ".local/share/opencode/oc-box-v2.db"
            args = [
                "podman",
                "unshare",
                "python3",
                "-I",
                "-S",
                "-c",
                METADATA_HELPER,
                str(database),
                *profile,
                str(self.volume / self.gate.relative / "starts"),
            ]
        else:
            args = [
                sys.executable,
                "-I",
                "-S",
                "-c",
                METADATA_HELPER,
                str(self.host_database),
                *profile,
            ]
        value = self.raw_run(
            args,
            env=self.box.maintenance_host_env(),
            capture=True,
            private=True,
            timeout=15,
        ).stdout
        require(len(value) < 262144)
        return json.loads(value)

    def observe_run(self, command, *args, **options):
        recovery = self.recovering()
        host = recovery and str(command[0]) in (
            "opencode",
            str(self.root / "bin/opencode"),
        )
        if host:
            require(fenced(options.get("env", {})))  # BEFORE the selector.
            self.host_fences += 1
        if self.closed.is_set():
            self.auth += int("auth" in command)
        if self.closed.is_set() and command[:2] == ["podman", "start"]:
            self.starts.append(time.monotonic())
        response = self.raw_run(command, *args, **options)
        if recovery and command[0] == "podman":
            action = command[1:]
            if action[:1] in (["stop"], ["start"]):
                self.transitions.append(
                    (
                        action[0],
                        action[-1] == self.container_id,
                        response.returncode == 0,
                    )
                )
            elif action[:2] == ["container", "inspect"]:
                values = json.loads(response.stdout)
                require(len(values) == 1)
                info = values[0]
                self.transitions.append(
                    (
                        "inspect",
                        info.get("Id") == self.container_id,
                        info.get("State", {}).get("Running"),
                    )
                )
                if info.get("State", {}).get("Running") is False:
                    self.stop_proofs.append(self.stopped_state(info))
        if (
            recovery
            and not self.source_fence
            and self.box.history_reader.current() is not None
        ):
            probe = [
                "podman",
                "exec",
                "-i",
                self.container_id,
                "python3",
                "-I",
                "-S",
                "-c",
                SOURCE_FENCE_HELPER,
            ]
            result = self.raw_run(
                probe,
                env=self.box.maintenance_host_env(),
                input=json.dumps(
                    {
                        "home": self.data["home"],
                        "fence": recovery_fence(),
                        "bridge": (self.box.PACKAGE / "opencode_v2_io.py").read_text(),
                        "connection": self.box.history_reader.current().connection,
                    }
                ),
                capture=True,
                private=True,
                timeout=15,
            )
            require(json.loads(result.stdout) is True)
            self.source_fence = True
        return response

    def observe_popen(self, command, *args, spawn=None, **options):
        reader = False
        if self.closed.is_set():
            source = (self.box.PACKAGE / "history_reader.py").read_bytes()
            module = getattr(self.box, "history_reader", None)
            bootstrap = getattr(module, "_STDIN_BOOTSTRAP", None)
            if bootstrap is not None and command[-4:-2] == [bootstrap, "lease"]:
                require(
                    command[-2:] == [self.data["home"], self.box.CONTAINER_OPENCODE]
                )
                require(
                    getattr(command, "stdin_prefix", None)
                    == module._encode_bootstrap_script(source)
                )
                reader = True
            else:
                # Older audited source still placed the Reader in argv.
                reader = source.decode() in command and "lease" in command
        if reader:
            require(
                self.metadata()["jobs"] == self.job_rows
                and self.metadata(source=False)["jobs"] == []
            )
            self.guards = True
            require(
                command[:3] == ["podman", "exec", "-i"]
                and self.container_id in command
                and "/usr/bin/env" in command
                and "-i" in command
                and options.get("stdin") == subprocess.PIPE
                and options.get("stdout") == subprocess.PIPE
            )
        if reader:
            self.reader_attempts += 1
        launch = self.raw_popen if spawn is None else spawn
        child = launch(command, *args, **options)
        if reader:
            self.readers.append(child)
        return child

    def observe_api(self, box, data, connection, method, route, value=None, **options):
        response = self.raw_api(box, data, connection, method, route, value, **options)
        if (
            self.stage == self.recovery_stage
            and self.returned_at is not None
            and not self.closed.is_set()
            and method == "GET"
        ):
            if route == "/api/session/active":
                self.idle_pair = response.get("data") == {}
            elif route == "/api/experimental/job":
                jobs = response.get("data")
                if (
                    self.idle_pair
                    and isinstance(jobs, list)
                    and len(jobs) == 1
                    and self.same_job(jobs[0], self.retained_status)
                ):
                    if self.retained_status == "cancelled":
                        self.cancelled_pairs += 1
                    else:
                        self.running_pairs += 1
                self.idle_pair = False
        return response

    def observe_shutdown(self, owner):
        returned_at = self.returned_at
        elapsed = time.monotonic() - returned_at if returned_at is not None else 0
        result = self.raw_shutdown(owner)
        if self.stage == self.recovery_stage and returned_at is not None:
            self.timeout = getattr(owner, "_history_timeout", None)
            self.elapsed = elapsed  # Do not count owner shutdown or the client join.
            self.owner_closed = (
                owner.child.returncode == 0
                and not owner.thread.is_alive()
                and owner.listener.fileno() == -1
                and owner.clients == 0
                and self.service.live_connection() is None
                and not self.service.socket_path(self.box, self.data).exists()
            )
            require(self.owner_closed)
            if self.recovery_stage == "held_running":
                # The actual native run client remains attached to the held job.
                # Let natural owner closure disconnect it before allowing either
                # stop/admission path. Never release or kill the synthetic job here.
                require(self.client is not None)
                code = self.client.join(10)
                self.native_client_exit = code if type(code) is int else None
                require(self.native_client_exit == 1, "launcher-exit")
            self.closed.set()
        return result

    def launch_case(self, callback, expected):
        self.stage = callback.__name__
        self.validate()
        self.connection = None
        self.raw_run, self.raw_popen = self.box.run, subprocess.Popen
        self.raw_api, self.raw_shutdown = self.service.api, self.service.Owner.shutdown
        self.raw_recovery = self.box.history_recovery.recover
        wait_history = self.service.wait_history
        publish = self.service.Owner.publish
        unchanged = self.box.workspace_control.unchanged
        owner_thread = threading.get_ident()

        def stop_intent(path, baseline):
            value = unchanged(path, baseline)
            if (
                self.closed.is_set()
                and threading.get_ident() == owner_thread
                and value is False
            ):
                self.stop_observed = True
            return value

        def published(owner, ident):
            value = publish(owner, ident)
            self.owner = owner
            return value

        def client(command):
            ident = self.bind(command)
            with self.service.attach(self.box, self.path, self.data) as attached:
                require(attached["session"] == ident)
                self.service.api(self.box, self.data, attached, "GET", "/api/info")
            value = callback(ident)
            self.returned_at = time.monotonic()
            return value

        def count(original, field):
            def forward(*args, **kwargs):
                if self.closed.is_set():
                    setattr(self, field, getattr(self, field) + 1)
                return original(*args, **kwargs)

            return forward

        def wait_full_budget(*args, **options):
            # The launcher only opts the unwrapped waiter into fast-fail. Keep
            # this historical fixture on the real default 30-second wait.
            require(not options.get("after_exit_cancel", False))
            return wait_history(*args, **options)

        class ObservedPopen(self.raw_popen):
            # Preserve the process type while observing real launches. The owner
            # checks for a native Popen before exposing its live history worker.
            def __init__(process, command, *args, **options):
                initialize = super().__init__

                def spawn(*args, **options):
                    initialize(*args, **options)
                    return process

                self.observe_popen(command, *args, spawn=spawn, **options)

        with contextlib.ExitStack() as stack:
            stack.enter_context(self.f.no_vault_probe())
            for target, name, replacement in (
                (self.box, "run_tui", client),
                (self.box, "run", self.observe_run),
                (subprocess, "Popen", ObservedPopen),
                (self.service, "api", self.observe_api),
                (self.service, "wait_history", wait_full_budget),
                (self.box.history_recovery, "recover", self.observe_recovery),
                (self.service.Owner, "publish", published),
                (self.box.workspace_control, "unchanged", stop_intent),
                (
                    self.service.Owner,
                    "shutdown",
                    lambda owner: self.observe_shutdown(owner),
                ),
                (
                    self.box,
                    "prepare_runtime",
                    count(self.box.prepare_runtime, "prepares"),
                ),
                (
                    self.box,
                    "config_archive",
                    count(self.box.config_archive, "prepares"),
                ),
                (
                    self.box,
                    "launch_credentials",
                    count(self.box.launch_credentials, "auth"),
                ),
            ):
                stack.enter_context(patch.object(target, name, replacement))
            output, errors = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
                code = self.box.main(
                    ["start", "--project", str(self.root / "source-a"), "--no-vault"]
                )
            self.exits.append(code)
            require(code == expected, "launcher-exit")
            self.output, self.warning = output.getvalue(), errors.getvalue()
        self.stopped()

    def primer(self, selected):
        self.seed("ses_history_recovery_baseline")
        self.sync()
        self.baseline_ids = {selected, "ses_history_recovery_baseline"}
        return 0

    def control_process(self, action):
        self.same_identity()
        child = self.raw_popen(
            [sys.executable, "-I", "-B", "-c", CONTROL_HELPER],
            env=self.control_env,
            cwd=self.root,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        try:
            child.stdin.write(
                (
                    json.dumps(
                        {
                            "source": str(self.loaded.source),
                            "sha256": self.loaded.identity["sha256"],
                            "path": str(self.path),
                            "workspace": self.data["id"],
                            "action": action,
                        }
                    )
                    + "\n"
                ).encode()
            )
            child.stdin.flush()
        except BaseException:
            with contextlib.suppress(OSError):
                child.stdin.close()
            finish_actions((lambda: self.reap(child),), self.secondary)
            raise
        return child

    def release_admission(self):
        if (
            self.holder is not None
            and self.holder.stdin is not None
            and not self.holder.stdin.closed
        ):
            with contextlib.suppress(BrokenPipeError):
                self.holder.stdin.write(b"release\n")
                self.holder.stdin.flush()
            self.holder.stdin.close()

    @staticmethod
    def reap(child):
        if child is None:
            return
        try:
            child.wait(timeout=5)
        except subprocess.TimeoutExpired:
            child.terminate()
            try:
                child.wait(timeout=3)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=3)
            raise Refusal("worker-timeout") from None
        finally:
            for stream in (child.stdin, child.stdout):
                if stream is not None:
                    stream.close()

    def stop_after_close(self):
        require(self.closed.wait(90), "gate-timeout")
        self.reproduction()
        self.check("stop_after_real_timeout")
        require(self.stopper is not None, "gate-timeout")
        try:
            self.stopper.stdin.write(b"stop\n")
            self.stopper.stdin.flush()
            self.stopper.stdin.close()
            self.until(
                lambda: (
                    not self.box.workspace_control.unchanged(self.path, self.stop_token)
                ),
                timeout=3,
            )
            require(self.holder.poll() is None and self.stopper.poll() is None)
            self.check("stop_intent_before_admission")
        finally:
            self.release_admission()
        require(self.stopper.wait(timeout=60) == 0, "launcher-exit")
        self.stop_returned = time.monotonic()
        self.check("explicit_stop_success")

    def cancelled(self, selected):
        require(self.recovery_stage == "cancelled")
        return self.retained_job(selected, reload_cancel=True)

    def held_running(self, selected):
        """2.3 drains jobs on reload: hold real work through the ordinary timeout."""
        require(self.recovery_stage == "held_running")
        return self.retained_job(selected, reload_cancel=False)

    def same_job(self, item, status):
        return (
            isinstance(item, dict)
            and item.get("id") == self.job["id"]
            and item.get("sessionID") == self.job["sessionID"]
            and item.get("kind") == "shell"
            and item.get("status") == status
        )

    def retained_job(self, selected, *, reload_cancel):
        self.control_env = dict(os.environ)
        require(set(self.box.session_state(self.path)["sessions"]) == self.baseline_ids)
        info = self.f.verify_owned_resources(self.root, self.data)
        require(
            info["Id"] == self.container_id and self.owner._history_source is not None
        )
        self.stop_token = self.owner._history_source.stop_token
        self.gate = FileGate(self)
        self.provider.background = {
            "command": (
                self.gate.command()
                if reload_cancel
                else self.gate.command(hold_seconds=180)
            ),
            "background": True,
            "workdir": self.box.container_project(self.data),
        }
        self.client = Worker(
            lambda: self.native_run(selected, "SYNTHETIC_HISTORY_RECOVERY")
        )

        def inventory():
            return (
                self.request("GET", "/api/session/active")["data"],
                self.request("GET", "/api/experimental/job")["data"],
            )

        def running():
            active, jobs = inventory()
            return (
                active == {}
                and len(jobs) == 1
                and jobs[0].get("sessionID") == selected
                and jobs[0].get("kind") == "shell"
                and jobs[0].get("status") == "running"
            )

        self.until(running)
        self.job = inventory()[1][0]
        require(
            isinstance(self.job.get("id"), str)
            and bool(self.job["id"])
            and self.job.get("sessionID") == selected
            and self.same_job(self.job, "running")
        )
        require("FOREGROUND_IDLE_MARKER" in json.dumps(self.export(selected)))
        metadata = self.metadata()
        self.job_rows = metadata["jobs"]
        require(len(self.job_rows) == 1 and metadata["starts"] == "x")
        if reload_cancel:
            require(self.request("POST", "/api/location/reload") is None)
            self.gate.release()
        else:
            row = self.job_rows[0]
            require(
                row["id"] == self.job.get("shellID", self.job["id"])
                and row["session_id"] == selected
                and row["kind"] == "shell"
                and row["status"] == "running"
            )

        def retained_idle():
            active, jobs = inventory()
            return (
                active == {}
                and len(jobs) == 1
                and self.same_job(jobs[0], self.retained_status)
            )

        self.until(retained_idle)
        self.saved = {ident: self.export(ident) for ident in self.baseline_ids}
        require(
            not any(
                m.get("metadata", {}).get("jobID") == self.job["id"]
                for value in self.saved.values()
                for m in value["messages"]
            )
        )
        require(
            self.provider.requests == 2 and self.provider.errors == 0,
            "provider-contract",
        )
        require(
            self.metadata()["jobs"] == self.job_rows
            and self.metadata(source=False)["jobs"] == []
        )
        if self.case == "stop-cancel":
            # Validate/import the independent stop process BEFORE the production
            # timeout starts. Only its actual CLI invocation is gated on owner
            # closure, avoiding a cold-import race with five-second admission.
            self.stopper = self.control_process("stop")
            require(select.select([self.stopper.stdout], [], [], 10)[0], "gate-timeout")
            require(self.stopper.stdout.readline() == b"ready\n")
            self.holder = self.control_process("admission")
            require(select.select([self.holder.stdout], [], [], 10)[0], "gate-timeout")
            require(self.holder.stdout.readline() == b"ready\n")
            self.stop_worker = Worker(self.stop_after_close)
        self.returned_at = None
        # This is the scripted TUI boundary, not the native run client above.
        # Deliberately exercise preservation of a nonzero client result even on
        # runtimes that now return zero for a zero client after verified recovery.
        return 1

    def reproduction(self):
        legacy = self.recovery_stage == "cancelled"
        require(
            isinstance(self.timeout, self.box.HistoryWaitTimeout)
            and self.timeout.recovery_eligible is True
            and (
                self.cancelled_pairs >= 2
                if legacy
                else self.running_pairs >= 2 and self.cancelled_pairs == 0
            )
            and not getattr(self.timeout, "interrupted_foreground", False)
            and self.elapsed >= 29
            and self.owner_closed
        )
        require(
            self.timeout.diagnostic.endswith(
                "foreground=0, jobs-running=0, jobs-completed=0, jobs-error=0, jobs-cancelled=1."
                if legacy
                else "foreground=0, jobs-running=1, jobs-completed=0, jobs-error=0, jobs-cancelled=0."
            )
        )

    def verify_interruption_warning(self):
        output = self.output.splitlines()
        ordinary = "Session history synced to your normal host OpenCode database"
        interrupted = "Available history synced. Interrupted work may be incomplete."
        persisted = (
            "Checked persisted history snapshots were synchronized after stopping the workspace. "
            "Execution was interrupted; completion notices or final results may be missing. "
        )
        saved_warning = any(
            line.removeprefix("oc-box: ")
            in (
                persisted + "Background work is not declared complete.",
                persisted + "The original history-wait failure remains nonzero.",
            )
            for line in self.warning.splitlines()
        )
        require(
            not any(line.startswith("History synced.") for line in output)
            and ordinary + "." not in output
            and (output.count(interrupted) == 1 or saved_warning)
        )

    def verify_recovery_transitions(self):
        require(
            self.transitions
            == [
                ("inspect", True, True),
                ("stop", True, True),
                ("inspect", True, False),
                ("start", True, True),
                ("inspect", True, True),
                ("stop", True, True),
                ("inspect", True, False),
            ]
        )
        require(self.stop_proofs == [True, True])

    @staticmethod
    def stopped_state(info):
        state = info.get("State", {})
        return (
            state.get("Running") is False
            and state.get("Paused", False) is False
            and state.get("Restarting", False) is False
            and type(state.get("Pid")) is int
            and state["Pid"] == 0
            and state.get("ConmonPid", 0) == 0
            and state.get("Status") in ("exited", "stopped")
        )

    def verify_saved(self):
        state = self.box.session_state(self.path)
        require(set(state["sessions"]) == self.baseline_ids and not state["missing"])
        for ident, source in self.saved.items():
            expected = self.box.archive_session(source, self.data)
            private = self.box.read_json(self.archive_path(ident))
            require(
                private == expected
                and state["synced"][ident] == file_hash(self.archive_path(ident))
            )
            require(state["host_sessions"][ident] == self.archive_id(ident))
            actual = self.export(self.archive_id(ident), host=True)
            require(actual["messages"] == expected["messages"])
            self.box.verify_host_archive(self.path, self.data, private)
            require(
                not any(
                    m.get("metadata", {}).get("jobID") == self.job["id"]
                    for m in actual["messages"]
                )
            )

    def run(self):
        require(
            {
                "src/oc_box/history_recovery.py",
                "src/oc_box/history_reader.py",
                "src/oc_box/workspace_control.py",
            }
            <= self.loaded.identity["sha256"].keys(),
            "clean-source-required",
        )
        self.stage = "private-store"
        self.validate(initial=True)
        self.stage = "native-version"
        self.prepare_native(history_recovery=True)
        self.launch_case(self.primer, 0)
        # Native's supported path-only query does not construct a service or DB.
        # Pin its actual selector result, not an assumed native channel filename.
        selected_db = self.box.run(
            self.box.host_command(self.data, "debug", "paths", "db"),
            env=self.box.private_host_env(self.path, self.data),
            cwd=self.path.parent / "controller",
            stdin=subprocess.DEVNULL,
            capture=True,
            private=True,
            timeout=15,
        ).stdout.removesuffix("\n")
        self.host_database = safe_path(selected_db)
        require(
            self.host_database.is_file()
            and self.host_database.parent
            in (
                self.root / "host-data-2/opencode",
                self.root / "host-home/.local/share/opencode",
            ),
            "fixture-only",
        )
        self.container_id = self.f.verify_owned_resources(
            self.root, self.data, stopped=True
        )["Id"]
        self.volume = (
            self.root
            / "data/containers/storage/volumes"
            / self.data["home_volume"]
            / "_data"
        )
        self.baseline = {ident: self.snapshot(ident) for ident in self.baseline_ids}
        self.baseline_state = self.box.session_file(self.path).read_bytes()
        self.returned_at = None
        try:
            self.launch_case(getattr(self, self.recovery_stage), 1)
        finally:
            finish_actions(
                (
                    self.release_admission,
                    lambda: self.reap(self.holder),
                    lambda: self.stop_worker.join(100) if self.stop_worker else None,
                    lambda: self.reap(self.stopper),
                    lambda: self.client.join(25) if self.client else None,
                ),
                self.secondary,
            )
        self.reproduction()
        self.same_identity()
        final = self.f.verify_owned_resources(self.root, self.data, stopped=True)
        require(final["Id"] == self.container_id and self.stopped_state(final))
        require(
            self.metadata()["jobs"] == self.job_rows
            and self.metadata()["starts"] == "x"
        )
        require(
            self.provider.requests == 2 and self.provider.errors == 0,
            "provider-contract",
        )
        require(self.prepares == self.auth == 0)
        self.shell_starts = 1
        if self.case == "snapshot":
            self.check("eligible_live_timeout")
            self.check("old_owner_closed")
            require(self.recovery_results == [True], "operation-failed")
            self.verify_recovery_transitions()
            self.check("verified_stop_before_restart")
            self.check("same_id_single_restart")
            require(
                len(self.readers) == self.reader_attempts == 1
                and self.readers[0].poll() == 0
            )
            self.check("single_private_reader")
            require(self.guards and self.source_fence and self.host_fences > 0)
            self.check("source_destination_fences")
            self.verify_saved()
            self.check("checked_archives_exact")
            self.check("missing_notice_not_invented")
            self.check("durable_job_retained")
            self.check("reader_no_execution")
            self.check("reader_no_prepare")
            self.verify_interruption_warning()
            self.check("nonzero_warning_stopped")
        else:
            require(
                not self.transitions
                and not self.starts
                and not self.readers
                and self.reader_attempts == 0
                and self.stop_observed
                and self.stopper.returncode == 0
                and self.recovery_results == [False]
            )
            self.check("restart_and_reader_suppressed")
            require(time.monotonic() >= self.stop_returned)
            self.check("no_start_after_stop_return")
            require(
                self.box.session_file(self.path).read_bytes() == self.baseline_state
            )
            for ident, before in self.baseline.items():
                preserved(before, self.snapshot(ident))
            self.check("final_identity_archives_retained")
        self.stage = "complete"

    def observations(self):
        observations = {
            "cancelled_pairs": self.cancelled_pairs,
            "restarts": len(self.starts),
            "reader_leases": self.reader_attempts,
            "prepare_calls": self.prepares,
            "auth_calls": self.auth,
            "provider_requests": self.provider.requests if self.provider else None,
            "shell_starts": self.shell_starts,
            "explicit_stop_exit_code": self.stopper.returncode
            if self.stopper
            else None,
            "recovery_calls": self.recovery_calls,
            "snapshot_completed": int(self.recovery_results[0])
            if len(self.recovery_results) == 1
            and type(self.recovery_results[0]) is bool
            else None,
        }
        if self.recovery_stage == "held_running":
            observations.update(
                running_pairs=self.running_pairs,
                native_client_exit=self.native_client_exit,
            )
        return observations


class ShellGate:
    def __init__(self, harness, *, marker="SYNTHETIC_HISTORY_SHELL_DONE"):
        self.harness = harness
        self.path = "/tmp/oc-box-history-" + secrets.token_hex(16)
        self.released = False
        self.marker = marker
        harness.container_python(
            "import json,os,sys\np=json.load(sys.stdin);os.mkfifo(p,0o600)\n", self.path
        )

    def command(self):
        code = (
            "import os,select,sys;f=os.open(sys.argv[1],os.O_RDWR|os.O_NONBLOCK);ready=select.select([f],[],[],120)[0];assert ready;assert os.read(f,1)==b'x';os.close(f);print("
            + repr(self.marker)
            + ")"
        )
        return shlex.join(["python3", "-c", code, self.path])

    def release(self):
        if not self.released:
            self.harness.container_python(
                "import errno,json,os,sys,time\np=json.load(sys.stdin)\nfor _ in range(200):\n try:f=os.open(p,os.O_WRONLY|os.O_NONBLOCK)\n except OSError as e:\n  if e.errno!=errno.ENXIO:raise\n  time.sleep(0.05);continue\n os.write(f,b'x');os.close(f);break\nelse:raise SystemExit(1)\n",
                self.path,
            )
            self.released = True


class ArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "session-history fixture: category=invalid-options\n")


def parser():
    value = ArgumentParser(description=__doc__)
    value.add_argument("--source", type=Path, required=True)
    value.add_argument("--expect-commit", required=True)
    value.add_argument("--work-dir", type=Path, required=True)
    value.add_argument("--temp-dir", type=Path)
    value.add_argument("--opencode-v2", type=Path, required=True)
    value.add_argument(
        "--native-version",
        choices=NATIVE_VERSIONS,
        default="2.2.6",
        help="exact OpenCode executable release (default: 2.2.6)",
    )
    value.add_argument("--distro", default="tumbleweed")
    value.add_argument(
        "--history-recovery-case",
        choices=tuple(RECOVERY_CHECKS),
        help="opt-in fresh recovery gate, separate from the unchanged default 42-check run",
    )
    return value


def build_harness(
    loaded, root, binary, digest, recovery_case=None, *, native_version="2.2.6"
):
    if recovery_case is None:
        return Harness(loaded, root, binary, digest, native_version=native_version)
    return RecoveryHarness(
        loaded, root, binary, digest, recovery_case, native_version=native_version
    )


def main(argv=None):
    args = parser().parse_args(argv)
    root = loaded = harness = provider = None
    primary, secondary, failure = None, [], []
    old_umask = os.umask(0o077)
    output = os.fdopen(os.dup(1), "w", buffering=1)
    try:
        host_guard()
        require(sys.flags.isolated and sys.dont_write_bytecode, "invalid-options")
        runner_digest = file_hash(__file__)
        parent = fresh_parent(args.work_dir)
        temporary = fresh_parent(args.temp_dir) if args.temp_dir is not None else None
        source = safe_path(args.source)
        require(
            not any(
                item is not None and item.is_relative_to(source)
                for item in (parent, temporary)
            ),
            "placement",
        )
        loaded = load_source(args.source, args.expect_commit)
        require(file_hash(__file__) == runner_digest, "source-changed")
        f = loaded.fixture
        f.host_guard()
        require(
            getattr(f, "NATIVE_VERSIONS", None) == NATIVE_VERSIONS, "source-changed"
        )
        require(args.distro in loaded.box.DISTROS, "invalid-options")
        binary = loaded.interactive.native_binary(args.opencode_v2)
        require(not binary.is_relative_to(loaded.source), "placement")
        native_podman = shutil.which(
            "podman", path=loaded.box.maintenance_host_env().get("PATH", os.defpath)
        )
        require(native_podman is not None, "fixture-only")
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        root = Path(
            tempfile.mkdtemp(
                prefix=f.PREFIX
                + ("history-recovery-" if args.history_recovery_case else "history-"),
                dir=parent,
            )
        )
        root.chmod(0o700)
        print("Retained history root: " + str(root), file=output)
        harness = build_harness(
            loaded,
            root,
            binary,
            runner_digest,
            args.history_recovery_case,
            native_version=args.native_version,
        )
        harness.distro = args.distro
        harness.progress = lambda name: print(
            "session-history fixture: " + name, file=output, flush=True
        )
        with f.private_output():
            f.prepare_root(root, args.distro)
            f.prepare_podman_cli(root, Path(native_podman).resolve(strict=True))
            f.write_json_new(root / MARKER, harness.purpose())
            provider = Provider()
            harness.provider = provider
            f.write_json_new(root / "config/opencode/opencode.json", provider.config())
            environment = f.isolated_env(root)
            environment["LEMONADE_BASE_URL"] = (
                f"http://host.containers.internal:{provider.server.server_port}/api/v1"
            )
            with (
                patch.dict(os.environ, environment, clear=True),
                f.temporary_location(root, temporary),
            ):
                harness.run()
    except BaseException as error:  # noqa: BLE001 -- Only fixed public categories escape.
        primary = category(error)
        failure = trace(error)
    finally:
        if provider is not None:
            try:
                provider.close()
            except BaseException as error:  # noqa: BLE001 -- Keep shutdown failures secondary.
                secondary.append(category(error))
        if harness is not None:
            try:
                secondary.extend(harness.secondary)
                report_function = (
                    (
                        lambda *values, **options: recovery_result(
                            harness.case,
                            *values,
                            **options,
                            observations=harness.observations(),
                        )
                    )
                    if args.history_recovery_case
                    else result
                )
                report = report_function(
                    harness.checks,
                    loaded.identity,
                    harness.runner,
                    harness.native,
                    primary,
                    secondary,
                    harness.exits,
                    stage=harness.stage,
                    failure_trace=failure,
                )
                loaded.fixture.write_json_new(root / REPORT, report)
                primary = report["primary_category"]
            except BaseException as error:  # noqa: BLE001 -- Reporting cannot reveal private errors.
                secondary.append(category(error))
        os.umask(old_umask)
    passed = primary is None and not secondary
    print(
        "session-history fixture: "
        + ("PASS" if passed else "FAIL category=" + (primary or secondary[0])),
        file=output,
    )
    for entry in failure:
        print(
            "session-history fixture: trace "
            + entry["type"]
            + " "
            + " ".join(entry["frames"]),
            file=output,
        )
    if root is not None:
        print("Report: " + str(root / REPORT), file=output)
    output.close()
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
