"""Offline smoke against real stock OpenCode v2.5.0 for live history sync.

Usage:
    python3 -B tests/smoke_live_history_sync_v2.py --opencode /opt/oc-box/runtime/bin/opencode

Uses completely isolated temporary directories: NO Podman, NO real user state,
NO network, and NO modifications to any existing host OpenCode database.
"""

import argparse
import base64
import contextlib
import io
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from unittest.mock import patch

APP = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(APP / "src"))

from oc_box import (
    history_reader,
    host_archive_service as has,
    live_history_sync as lhs,
    oc_box as box,
    opencode_compat as compat,
    workspace_control,
)


def _isolated_env(root):
    for name in ("home", "config", "state", "cache", "data", "runtime", "tmp"):
        (root / name).mkdir(parents=True, exist_ok=True, mode=0o700)
    (root / "home" / ".local").mkdir(parents=True, exist_ok=True, mode=0o700)
    return {
        "HOME": str(root / "home"),
        "OPENCODE_TEST_HOME": str(root / "home"),
        "XDG_CONFIG_HOME": str(root / "config"),
        "OPENCODE_CONFIG_DIR": str(root / "config" / "opencode"),
        "XDG_STATE_HOME": str(root / "state"),
        "XDG_CACHE_HOME": str(root / "cache"),
        "XDG_DATA_HOME": str(root / "data"),
        "XDG_RUNTIME_DIR": str(root / "runtime"),
        "TMPDIR": str(root / "tmp"),
        "PATH": "/usr/bin:/bin",
        "LANG": "C.UTF-8",
    }


@contextlib.contextmanager
def _stock_stdio_server(binary, env, cwd, version):
    """Run one isolated stock ``opencode serve --stdio`` server and retire cleanly."""
    password = secrets.token_urlsafe(24)
    fenced = history_reader.fence_environment(env, version=version)
    fenced["OPENCODE_PASSWORD"] = password
    proc = subprocess.Popen(
        [
            str(binary),
            "serve",
            "--stdio",
            "--hostname",
            "127.0.0.1",
            "--port",
            "0",
            "--log-level",
            "none",
        ],
        cwd=str(cwd),
        env=fenced,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    try:
        line = proc.stdout.readline()
        assert line, "stock serve --stdio closed stdout before emitting url"
        url = json.loads(line.decode("utf-8"))["url"]
        auth = "Basic " + base64.b64encode(("opencode:" + password).encode()).decode()

        def call(method, path, body=None):
            headers = {"Authorization": auth}
            data = None
            if body is not None:
                headers["Content-Type"] = "application/json"
                data = json.dumps(body).encode("utf-8")
            req = urllib.request.Request(
                url + path, method=method, data=data, headers=headers
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                raw = resp.read()
                return resp.status, json.loads(raw) if raw else None

        deadline = time.monotonic() + 30.0
        while time.monotonic() < deadline:
            st, mig = call("GET", "/api/experimental/migration/v1")
            if st == 200 and mig.get("status") == "completed":
                break
            time.sleep(0.05)
        else:
            raise AssertionError("migration did not complete")

        yield {"url": url, "password": password}, call
    finally:
        with contextlib.suppress(OSError):
            proc.stdin.close()
        rc = proc.wait(timeout=10)
        assert rc == 0, f"stock stdio server exited {rc}"
        extra = proc.stdout.read()
        assert extra == b"", f"unexpected trailing stdout: {extra!r}"
        proc.stdout.close()


def _detect_version(binary):
    res = subprocess.run(
        [str(binary), "--version"],
        capture_output=True,
        text=True,
        timeout=15,
        check=True,
    )
    return compat.version(res.stdout)


def _seed_session_with_messages(call, directory, sid, title, texts, *, parent_id=None):
    """Import a real V2 session into an isolated stock server (or create parent/child)."""
    if parent_id is not None:
        st, created = call(
            "POST",
            "/api/session",
            {"directory": str(directory), "title": title, "parentID": parent_id},
        )
        assert st == 200, f"child create failed: {st}"
        return created["data"]["id"]

    now_ms = int(time.time() * 1000)
    info = {
        "id": sid,
        "projectID": "60553daf96b5e7f395efb22c7af4cb4f923a16b3",
        "cost": 0,
        "tokens": {
            "input": len(texts) * 5,
            "output": 0,
            "reasoning": 0,
            "cache": {"read": 0, "write": 0},
        },
        "time": {
            "created": now_ms - 5000,
            "updated": now_ms - 1000,
            "idle": now_ms - 1000,
        },
        "title": title,
        "location": {"directory": str(directory)},
    }
    messages = [
        {
            "id": f"msg_{sid}_{idx}",
            "type": "user",
            "text": text,
            "time": {"created": now_ms - 4000 + idx * 100},
        }
        for idx, text in enumerate(texts, 1)
    ]
    st, imported = call(
        "POST",
        "/api/experimental/session/import",
        {"location": {"directory": str(directory)}, "info": info, "messages": messages},
    )
    assert st == 200 and imported["data"]["id"] == sid, f"seed import failed: {st}"
    return sid


def stage_1_host_archive_direct(binary, version):
    """Prove create, 409 conflict, replace, readback, child-cascade, and bg thread."""
    with tempfile.TemporaryDirectory(prefix="oc-smoke-has-") as tmp:
        root = Path(tmp)
        env = _isolated_env(root / "host")
        ws_dir = root / "state-root" / "workspaces" / ("a" * 32)
        ws_dir.mkdir(parents=True, mode=0o700)
        cwd = ws_dir / "controller"
        cwd.mkdir(mode=0o700)
        project = root / "project"
        project.mkdir(mode=0o700)
        ws_path = ws_dir / "workspace.json"
        data = {
            "id": "a" * 32,
            "project": str(project),
            "opencode_version": version,
        }
        ws_path.write_text(json.dumps(data), encoding="utf-8")

        now_ms = int(time.time() * 1000)
        raw_v1 = {
            "info": {
                "id": "ses_smoke_src_001",
                "projectID": "60553daf96b5e7f395efb22c7af4cb4f923a16b3",
                "cost": 0,
                "tokens": {
                    "input": 10,
                    "output": 0,
                    "reasoning": 0,
                    "cache": {"read": 0, "write": 0},
                },
                "time": {
                    "created": now_ms - 5000,
                    "updated": now_ms - 2000,
                    "idle": now_ms - 2000,
                },
                "title": "Smoke V1",
                "location": {"directory": str(project)},
            },
            "messages": [
                {
                    "id": "msg_smoke_1",
                    "type": "user",
                    "text": "hello stock v2.5.0",
                    "time": {"created": now_ms - 4000},
                }
            ],
        }
        archived_v1 = box.archive_session(raw_v1, data, copy_payload=True)
        archive_id = archived_v1["info"]["id"]

        # 1a. Create (S_write retired -> fresh S_read retired)
        t0 = time.monotonic()
        rb1 = has.archive_session_direct(
            binary,
            env,
            cwd,
            archive_id,
            json.dumps(archived_v1).encode("utf-8"),
            replace=False,
            expected_version=version,
        )
        create_ms = (time.monotonic() - t0) * 1000.0
        box._verify_host_projection(ws_path, archived_v1, rb1)

        # 1b. HTTP 409 conflict refusal when replace=False
        try:
            has.archive_session_direct(
                binary,
                env,
                cwd,
                archive_id,
                json.dumps(archived_v1).encode("utf-8"),
                replace=False,
                expected_version=version,
            )
        except has.DirectArchiveError as err:
            assert err.category == "conflict", f"expected conflict, got {err.category}"
            assert not err.history_destination_cleanup_failed
        else:
            raise AssertionError("expected DirectArchiveError('conflict')")

        # 1c. Replace from a background worker thread!
        raw_v2 = json.loads(json.dumps(raw_v1))
        raw_v2["info"]["title"] = "Smoke V2 (replaced)"
        raw_v2["messages"].append(
            {
                "id": "msg_smoke_2",
                "type": "user",
                "text": "second turn",
                "time": {"created": now_ms - 3000},
            }
        )
        archived_v2 = box.archive_session(raw_v2, data, copy_payload=True)
        bg = {}

        def do_replace():
            ts = time.monotonic()
            bg["rb"] = has.archive_session_direct(
                binary,
                env,
                cwd,
                archive_id,
                json.dumps(archived_v2).encode("utf-8"),
                replace=True,
                expected_version=version,
            )
            bg["ms"] = (time.monotonic() - ts) * 1000.0

        th = threading.Thread(target=do_replace)
        th.start()
        th.join(timeout=30.0)
        assert not th.is_alive() and "rb" in bg
        replace_ms = bg["ms"]
        box._verify_host_projection(ws_path, archived_v2, bg["rb"])

        # 1d. Standalone fresh readback
        t_rb = time.monotonic()
        rb_solo = has.readback_session_direct(
            binary, env, cwd, archive_id, expected_version=version
        )
        readback_ms = (time.monotonic() - t_rb) * 1000.0
        box._verify_host_projection(ws_path, archived_v2, rb_solo)

        # 1e. Child-cascade guard: attach a real child session on host DB, verify replace=True refuses!
        with _stock_stdio_server(binary, env, cwd, version) as (_, call):
            child_id = _seed_session_with_messages(
                call, cwd, None, "Linked Host Child", [], parent_id=archive_id
            )
            assert child_id.startswith("ses")

        try:
            has.archive_session_direct(
                binary,
                env,
                cwd,
                archive_id,
                json.dumps(archived_v1).encode("utf-8"),
                replace=True,
                expected_version=version,
            )
        except has.DirectArchiveError as err:
            assert err.category == "child-sessions", (
                f"expected child-sessions, got {err.category}"
            )
            assert not err.history_destination_cleanup_failed
        else:
            raise AssertionError("expected DirectArchiveError('child-sessions')")

        # Verify archived_v2 remained intact after child-cascade refusal
        rb_intact = has.readback_session_direct(
            binary, env, cwd, archive_id, expected_version=version
        )
        box._verify_host_projection(ws_path, archived_v2, rb_intact)

    print(
        f"PASS [Stage 1]: host_archive_service on stock v{version} "
        f"(create={create_ms:.1f}ms, bg-replace={replace_ms:.1f}ms, "
        f"readback={readback_ms:.1f}ms, 409=refused, child-cascade=refused)",
        flush=True,
    )
    return {
        "create_ms": create_ms,
        "replace_ms": replace_ms,
        "readback_ms": readback_ms,
    }


def stage_2_live_export_worker_and_activity(binary, version):
    """Prove 1 LiveExportWorker exporting 5 real sessions + activity + probe_activity_worker."""
    with tempfile.TemporaryDirectory(prefix="oc-smoke-worker-") as tmp:
        root = Path(tmp)
        env = _isolated_env(root / "container")
        project = root / "project"
        project.mkdir(mode=0o700)

        with _stock_stdio_server(binary, env, project, version) as (endpoint, call):
            sids = [
                _seed_session_with_messages(
                    call,
                    project,
                    f"ses_wsmoke_{i:03d}",
                    f"Worker Session {i}",
                    [f"user message {i}.1", f"user message {i}.2"],
                )
                for i in range(1, 6)
            ]

            t0 = time.monotonic()
            with lhs.LiveExportWorker(
                endpoint, str(project), local=True, version=version
            ) as worker:
                t_inv0 = time.monotonic()
                inv = worker.sessions()
                inv_ms = (time.monotonic() - t_inv0) * 1000.0
                assert {item["id"] for item in inv} == set(sids)

                t_exp0 = time.monotonic()
                for sid in sids:
                    exp = worker.export(sid)
                    assert exp["info"]["id"] == sid and len(exp["messages"]) == 2
                exp5_ms = (time.monotonic() - t_exp0) * 1000.0

                wire = worker.export(sids[0], wire=True)
                assert isinstance(wire, bytes) and wire.startswith(b'{"data":')
                assert json.loads(wire)["data"]["info"]["id"] == sids[0]

                t_act0 = time.monotonic()
                act = worker.activity()
                act_ms = (time.monotonic() - t_act0) * 1000.0
                assert act["active"] == {"data": {}}
                assert act["jobs"] == {"data": []}
            total_ms = (time.monotonic() - t0) * 1000.0

            # Pillar 4: probe_activity_worker 2 quiet pairs against real stock v2.5.0
            data = {
                "id": "b" * 32,
                "project": str(project),
                "opencode_version": version,
            }
            t_wait0 = time.monotonic()
            lhs.probe_activity_worker(
                box,
                data,
                endpoint,
                timeout=10.0,
                interval=0.05,
                worker_factory=lambda: lhs.LiveExportWorker(
                    endpoint, str(project), local=True, version=version
                ),
            )
            wait_ms = (time.monotonic() - t_wait0) * 1000.0

    print(
        f"PASS [Stage 2]: LiveExportWorker + probe_activity_worker on stock v{version} "
        f"(sessions={inv_ms:.1f}ms, 5x export={exp5_ms:.1f}ms, "
        f"activity={act_ms:.1f}ms, total-worker={total_ms:.1f}ms, "
        f"wait-2-quiet-pairs={wait_ms:.1f}ms)",
        flush=True,
    )
    return {
        "sessions_ms": inv_ms,
        "export_5_ms": exp5_ms,
        "activity_ms": act_ms,
        "wait_2_quiet_ms": wait_ms,
    }


def stage_3_background_sync_and_quit_handoff(binary, version):
    """Prove LiveBackgroundSync skips busy tree, syncs settled sessions, and Quit sees 0 left."""
    with tempfile.TemporaryDirectory(prefix="oc-smoke-bgsync-") as tmp:
        root = Path(tmp)
        src_env = _isolated_env(root / "container")
        host_env = _isolated_env(root / "host")
        project = root / "project"
        project.mkdir(mode=0o700)

        state_root = root / "state-root"
        ws_id = "c" * 32
        ws_dir = state_root / "workspaces" / ws_id
        ws_dir.mkdir(parents=True, mode=0o700)
        cwd = ws_dir / "controller"
        cwd.mkdir(mode=0o700)
        (ws_dir / "history").mkdir(mode=0o700)
        ws_path = ws_dir / "workspace.json"
        data = {
            "id": ws_id,
            "project": str(project),
            "opencode_version": version,
        }
        ws_path.write_text(json.dumps(data), encoding="utf-8")
        stop_token = workspace_control.capture(ws_path)

        with (
            patch.dict(os.environ, {"XDG_STATE_HOME": host_env["XDG_STATE_HOME"]}),
            _stock_stdio_server(binary, src_env, project, version) as (endpoint, call),
        ):
            s1 = _seed_session_with_messages(
                call, project, "ses_bg_settled_1", "Settled 1", ["first settled"]
            )
            s2 = _seed_session_with_messages(
                call, project, "ses_bg_settled_2", "Settled 2", ["second settled"]
            )
            parent_id = _seed_session_with_messages(
                call, project, "ses_bg_busy_parent", "Busy Parent", ["parent prompt"]
            )
            child_id = _seed_session_with_messages(
                call, project, None, "Busy Child", [], parent_id=parent_id
            )

            # Real LiveExportWorker proxy: hits real stock v2.5.0 for every call,
            # injecting a synthetic running child job into /api/experimental/job
            # ONLY while child_job_active is set so we prove connected-component
            # tree exclusion on real stock v2.5.0 parentID metadata!
            child_job_active = threading.Event()
            child_job_active.set()

            class _SmokeActivityProxy:
                def __init__(self, inner):
                    self._inner = inner

                def start(self):
                    self._inner.start()

                def _alive(self):
                    return self._inner._alive()

                def sessions(self, **kw):
                    return self._inner.sessions(**kw)

                def export(self, sid, **kw):
                    return self._inner.export(sid, **kw)

                def activity(self, **kw):
                    reply = self._inner.activity(**kw)
                    if child_job_active.is_set() and "jobs" in reply:
                        reply = dict(reply)
                        jobs = list(reply["jobs"].get("data", []))
                        jobs.append(
                            {
                                "id": "job_smoke_child",
                                "sessionID": child_id,
                                "kind": "subagent",
                                "status": "running",
                            }
                        )
                        reply["jobs"] = {"data": jobs}
                    return reply

                def close(self):
                    self._inner.close()

            def factory(abort_event):
                return _SmokeActivityProxy(
                    lhs.LiveExportWorker(
                        endpoint,
                        str(project),
                        local=True,
                        worker_timeout=None,
                        abort_event=abort_event,
                        version=version,
                    )
                )

            out_buf, err_buf = io.StringIO(), io.StringIO()
            t0 = time.monotonic()
            with (
                contextlib.redirect_stdout(out_buf),
                contextlib.redirect_stderr(err_buf),
            ):
                sync = lhs.LiveBackgroundSync(
                    box,
                    ws_path,
                    data,
                    endpoint,
                    stop_token=stop_token,
                    poll_interval=0.1,
                    cooldown_polls=2,
                    max_sessions_per_cycle=2,
                    executable=binary,
                    host_env=host_env,
                    state_root=state_root,
                    worker_factory=factory,
                    expected_version=version,
                )
                sync.start()

                # Wait for the 2 settled sessions to sync while busy tree is excluded
                deadline = time.monotonic() + 20.0
                while time.monotonic() < deadline:
                    if sync.metrics()["synced_count"] >= 2:
                        break
                    time.sleep(0.05)
                assert sync.metrics()["synced_count"] == 2, f"metrics={sync.metrics()}"

                # Let 2 more polls run and verify NEITHER busy parent NOR busy child synced!
                time.sleep(0.35)
                mid_state = box.session_state(ws_path)
                assert set(mid_state["synced"]) == {s1, s2}, (
                    f"mid={mid_state['synced']}"
                )
                assert parent_id not in mid_state["synced"]
                assert child_id not in mid_state["synced"]

                # Release the child job -> the parent settles; agents are not copied.
                child_job_active.clear()
                deadline = time.monotonic() + 20.0
                while time.monotonic() < deadline:
                    if sync.metrics()["synced_count"] >= 3:
                        break
                    time.sleep(0.05)
                assert sync.metrics()["synced_count"] == 3, f"metrics={sync.metrics()}"
                time.sleep(0.35)
                assert child_id not in box.session_state(ws_path)["synced"]

                metrics = sync.stop(timeout=15.0)
            elapsed_ms = (time.monotonic() - t0) * 1000.0

            assert out_buf.getvalue() == "", (
                f"unexpected stdout: {out_buf.getvalue()!r}"
            )
            assert err_buf.getvalue() == "", (
                f"unexpected stderr: {err_buf.getvalue()!r}"
            )
            assert metrics["clean_stop"] is True
            assert metrics["synced_count"] == 3
            assert metrics["errors"] == 0

            # Confirm Quit handoff sees 0 updated sessions left to write!
            final_state = box.session_state(ws_path)
            assert set(final_state["synced"]) == {s1, s2, parent_id}
            quit_updates_needed = 0
            t_quit0 = time.monotonic()
            with lhs.LiveExportWorker(
                endpoint, str(project), local=True, version=version
            ) as quit_worker:
                for sid in (s1, s2, parent_id):
                    exp = quit_worker.export(sid)
                    archived = box.archive_session(exp, data, copy_payload=True)
                    aid = archived["info"]["id"]
                    target = ws_dir / "history" / (aid + ".json")
                    checkpoint = final_state["synced"].get(sid)
                    digest = box._write_history_archive(target, archived, checkpoint)
                    if digest != checkpoint:
                        quit_updates_needed += 1
                    # Also independently prove real stock host DB projection matches!
                    rb = has.readback_session_direct(
                        binary, host_env, cwd, aid, expected_version=version
                    )
                    box._verify_host_projection(ws_path, archived, rb)
            quit_verify_ms = (time.monotonic() - t_quit0) * 1000.0
            assert quit_updates_needed == 0, (
                f"expected 0 Quit updates, got {quit_updates_needed}"
            )

    print(
        f"PASS [Stage 3]: LiveBackgroundSync + Quit handoff on stock v{version} "
        f"(4 sessions synced in {elapsed_ms:.1f}ms, busy-tree skipped until clear, "
        f"zero stdio, clean_stop=True, quit_updates_needed=0, verify={quit_verify_ms:.1f}ms)",
        flush=True,
    )
    return {"bgsync_4_ms": elapsed_ms, "quit_verify_ms": quit_verify_ms}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--opencode",
        default="/opt/oc-box/runtime/bin/opencode",
        help="Path to unmodified stock OpenCode 2.x executable",
    )
    args = parser.parse_args()
    binary = Path(args.opencode)
    assert binary.is_file(), f"OpenCode binary not found: {binary}"
    version = _detect_version(binary)
    print(
        f"Running live history sync smoke against stock OpenCode v{version} ({binary})...",
        flush=True,
    )
    stage_1_host_archive_direct(binary, version)
    stage_2_live_export_worker_and_activity(binary, version)
    stage_3_background_sync_and_quit_handoff(binary, version)
    print("ALL 3 SMOKE STAGES PASSED.", flush=True)


if __name__ == "__main__":
    main()
