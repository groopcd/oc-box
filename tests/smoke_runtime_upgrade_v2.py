#!/usr/bin/env python3
"""Exercise cold and upgrade owning preparation with real npm, without Podman."""

import argparse
import base64
import contextlib
from functools import partial
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import re
import secrets
import select
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
from threading import Thread
import time
from unittest.mock import patch
from urllib.parse import quote

from oc_box import (
    history_reader,
    host_archive_service,
    live_history_sync,
    oc_box as box,
    opencode_v2_io as bridge,
    sync_config,
)

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import check_security_scan as security  # noqa: E402


OLD = "2.3.0"
COLD_REGRESSION = "2.2.6"
REGRESSION = "2.4.0"
INCIDENT_SOURCE = "2.3.2"
ENV_KEY = "OC_BOX_UPGRADE_FIXTURE_API_KEY"
PLUGIN_PACKAGE = "oc-box-upgrade-smoke-plugin"
PLUGIN_ID = "oc-box.upgrade-smoke-plugin"


def npm(*args, **kwargs):
    return subprocess.run(
        ["npm", *args], check=True, timeout=180, stdin=subprocess.DEVNULL, **kwargs
    )


def verify_plugin_installation(config, project, binary, env):
    lock = sync_config.sdk_lock_packages(config / "package-lock.json", REGRESSION)
    assert lock is not None
    tar_versions = set()
    for location, item in lock.items():
        if "tar" in sync_config.sdk_lock_names(location, item):
            installed = json.loads((config / location / "package.json").read_text())
            assert (
                installed["name"] == "tar" and installed["version"] == item["version"]
            )
            tar_versions.add(installed["version"])
    assert tar_versions and all(version.startswith("8.") for version in tar_versions)
    subprocess.run(
        [
            "node",
            "--input-type=module",
            "-e",
            """
import assert from "node:assert/strict";
import { Plugin } from "@opencode/plugin";
import { Plugin as EffectPlugin, Tool } from "@opencode/plugin/effect";
import { Host } from "@opencode/plugin/host";
import { ensurePluginRuntime } from "@opencode/plugin/runtime";
const fixture = { id: "oc-box.sdk-import-probe", async setup() {} };
assert.equal(Plugin.define(fixture).id, fixture.id);
assert.equal(EffectPlugin.define(fixture).id, fixture.id);
assert.ok(Tool);
assert.equal(typeof Host.resolve, "function");
assert.equal(typeof ensurePluginRuntime, "function");
""",
        ],
        cwd=config,
        env=env,
        stdin=subprocess.DEVNULL,
        check=True,
        timeout=15,
    )
    metadata = {
        "name": PLUGIN_PACKAGE,
        "version": "1.0.0",
        "type": "module",
        "exports": "./index.js",
    }
    entrypoint = (
        'import { Plugin } from "@opencode/plugin";\n'
        "export default Plugin.define({\n"
        f"  id: {json.dumps(PLUGIN_ID)},\n"
        "  async setup() {},\n"
        "});\n"
    )
    # Build the archive without priming npm's cache: native installation must
    # actually fetch it. The fixture never becomes an audited SDK dependency.
    payload = io.BytesIO()
    with tarfile.open(fileobj=payload, mode="w:gz") as package:
        for name, content in (
            ("package/package.json", json.dumps(metadata)),
            ("package/index.js", entrypoint),
        ):
            body = content.encode()
            member = tarfile.TarInfo(name)
            member.size = len(body)
            package.addfile(member, io.BytesIO(body))
    archive = payload.getvalue()
    integrity = "sha512-" + base64.b64encode(hashlib.sha512(archive).digest()).decode()
    archive_path = f"/{PLUGIN_PACKAGE}/-/{PLUGIN_PACKAGE}-1.0.0.tgz"
    fetched = set()

    class Registry(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            if self.path == f"/{PLUGIN_PACKAGE}":
                release = {
                    **metadata,
                    "dist": {
                        "tarball": registry_url + archive_path,
                        "integrity": integrity,
                    },
                }
                body = json.dumps(
                    {
                        "name": PLUGIN_PACKAGE,
                        "dist-tags": {"latest": "1.0.0"},
                        "versions": {"1.0.0": release},
                    }
                ).encode()
                content_type = "application/json"
            elif self.path == archive_path:
                body = archive
                content_type = "application/octet-stream"
                fetched.add(self.path)
            else:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    with ThreadingHTTPServer(("127.0.0.1", 0), Registry) as server:
        registry_url = f"http://127.0.0.1:{server.server_port}"
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            local = {
                **env,
                "npm_config_registry": registry_url,
                "NO_PROXY": "127.0.0.1",
                "no_proxy": "127.0.0.1",
            }
            subprocess.run(
                [binary, "plugin", "add", f"{PLUGIN_PACKAGE}@1.0.0"],
                cwd=project,
                env=local,
                stdin=subprocess.DEVNULL,
                check=True,
                timeout=30,
            )
            assert archive_path in fetched, (
                "native plugin installation did not fetch the fixture archive"
            )
            cwd = Path.cwd()
            try:
                os.chdir(project)
                with (
                    patch.dict(os.environ, local, clear=True),
                    bridge.server(str(binary)) as request,
                ):
                    query = "?directory=" + quote(str(project), safe="")
                    deadline = time.monotonic() + 15
                    request("GET", "/api/model/default" + query, deadline=deadline)
                    while time.monotonic() < deadline:
                        catalog = request(
                            "GET", "/api/plugin" + query, deadline=deadline
                        )["data"]
                        if any(
                            item.get("id") == PLUGIN_ID
                            and item["state"]["status"] == "active"
                            for item in catalog
                        ):
                            break
                        time.sleep(0.1)
                    else:
                        raise AssertionError("registry plugin did not become active")
            finally:
                os.chdir(cwd)
        finally:
            server.shutdown()
            worker.join(timeout=3)
    print(
        "PASS: public SDK imports with tar "
        + ", ".join(sorted(tar_versions))
        + "; native registry plugin active.",
        flush=True,
    )


def _canary_db_inventory(db_path):
    """Read-only SQLite object inventory for upstream schema-drift diagnostics."""
    tables, views, triggers = set(), set(), set()
    uri = db_path.resolve().as_uri() + "?mode=ro"
    with contextlib.closing(sqlite3.connect(uri, uri=True, timeout=5.0)) as con:
        con.execute("PRAGMA trusted_schema=OFF")
        con.execute("PRAGMA query_only=ON")
        for kind, name in con.execute(
            "SELECT type, name FROM main.sqlite_master "
            "WHERE type IN ('table', 'view', 'trigger') "
            "AND substr(name, 1, 7) != 'sqlite_'"
        ):
            if kind == "table":
                tables.add(name)
            elif kind == "view":
                views.add(name)
            elif kind == "trigger":
                triggers.add(name)
    return tables, views, triggers


def verify_latest_canary(binary, version, project, home, parent, env):
    """Verify @latest against db_session_hashes, history_reader 2.x, and direct archive."""
    db_path = home / ".local/share/opencode/oc-box-v2.db"
    assert db_path.is_file(), f"CANARY DRIFT: missing @latest DB at {db_path}"
    known_tables = (
        history_reader._AUDITED_2X_TABLES
        | history_reader._FTS_TABLE_NAMES
        | history_reader._LEGACY_TABLES
        | {history_reader._LEGACY_DRIZZLE_TABLE}
    )
    core_tables = frozenset(("session_v2", "session_message", "session_part"))

    # 1. live_history_sync.LiveExportWorker db_session_hashes() against a live @latest server.
    canary_sid = "ses_canary_hash_" + secrets.token_hex(6)
    canary_msg_id = "msg_canary_hash_" + secrets.token_hex(6)
    now_ms = int(time.time() * 1000)
    cwd = Path.cwd()
    try:
        os.chdir(project)
        with (
            patch.dict(os.environ, env, clear=True),
            bridge.server(str(binary)) as request,
        ):
            request(
                "POST",
                "/api/experimental/session/import",
                {
                    "location": {"directory": str(project)},
                    "info": {
                        "id": canary_sid,
                        "projectID": "60553daf96b5e7f395efb22c7af4cb4f923a16b3",
                        "cost": 0,
                        "tokens": {
                            "input": 5,
                            "output": 0,
                            "reasoning": 0,
                            "cache": {"read": 0, "write": 0},
                        },
                        "time": {
                            "created": now_ms - 5000,
                            "updated": now_ms - 2000,
                            "idle": now_ms - 2000,
                        },
                        "title": "Synthetic @latest hash canary",
                        "location": {"directory": str(project)},
                    },
                    "messages": [
                        {
                            "id": canary_msg_id,
                            "type": "user",
                            "text": f"hash check {version}",
                            "time": {"created": now_ms - 4000},
                        }
                    ],
                },
            )
            with live_history_sync.LiveExportWorker(
                request.endpoint,
                str(project),
                local=True,
                db_path=str(db_path),
            ) as worker:
                hashes_result = worker.db_session_hashes()
    finally:
        os.chdir(cwd)
    if hashes_result.get("available") is not True:
        tables, views, triggers = _canary_db_inventory(db_path)
        missing_core = sorted(core_tables - tables)
        unexpected = sorted(tables - known_tables)
        reason = hashes_result.get("reason")
        message = (
            f"CANARY DRIFT [live_history_sync.db_session_hashes]: version={version} "
            f"reason={reason} missing_core={missing_core} unexpected_tables={unexpected} "
            f"actual_tables={sorted(tables)} views={sorted(views)} triggers={sorted(triggers)}"
        )
        print(message, file=sys.stderr, flush=True)
        raise AssertionError(message)
    assert (
        isinstance(hashes_result.get("hashes"), dict)
        and canary_sid in hashes_result["hashes"]
    ), (
        f"CANARY DRIFT [live_history_sync.db_session_hashes]: version={version} "
        f"missing hash for {canary_sid} (hashes={sorted(hashes_result.get('hashes', {}))}, "
        f"ineligible={hashes_result.get('ineligible')})"
    )

    # 2. history_reader 2.x capability schema check on the @latest DB.
    profile = history_reader.snapshot_profile(version)
    if profile not in history_reader.SNAPSHOT_24_PLUS:
        message = (
            f"CANARY DRIFT [history_reader.snapshot_profile]: version={version} "
            f"profile={profile!r}"
        )
        print(message, file=sys.stderr, flush=True)
        raise AssertionError(message)
    try:
        uri = db_path.resolve().as_uri() + "?mode=ro"
        with contextlib.closing(sqlite3.connect(uri, uri=True, timeout=5.0)) as con:
            con.execute("PRAGMA trusted_schema=OFF")
            con.execute("PRAGMA query_only=ON")
            history_reader._check_2x_capability_tables(con)
        history_reader._check_database(db_path, version=version, capability_2x=True)
    except history_reader.Refusal as err:
        tables, views, triggers = _canary_db_inventory(db_path)
        unexpected = sorted(tables - known_tables)
        message = (
            f"CANARY DRIFT [history_reader]: version={version} category={err.category} "
            f"unexpected_tables={unexpected} actual_tables={sorted(tables)} "
            f"views={sorted(views)} triggers={sorted(triggers)}"
        )
        print(message, file=sys.stderr, flush=True)
        raise AssertionError(message) from None

    # 3. host_archive_service.archive_session_direct synthetic session round-trip.
    with tempfile.TemporaryDirectory(prefix="canary-archive-", dir=parent) as tmp:
        aroot = Path(tmp)
        host_home = aroot / "home"
        host_config = aroot / "config"
        host_data = aroot / "data"
        host_state = aroot / "state"
        host_cache = aroot / "cache"
        ws_dir = aroot / "state-root/workspaces" / ("c" * 32)
        controller = ws_dir / "controller"
        ws_project = aroot / "project"
        for folder in (
            host_home,
            host_config,
            host_data,
            host_state,
            host_cache,
            controller,
            ws_project,
        ):
            folder.mkdir(parents=True, mode=0o700)
        ws_data = {
            "id": "c" * 32,
            "project": str(ws_project),
            "opencode_version": version,
        }
        ws_path = ws_dir / "workspace.json"
        ws_path.write_text(json.dumps(ws_data), encoding="utf-8")
        host_env = {
            "HOME": str(host_home),
            "PATH": f"{Path(binary).parent}:{os.environ['PATH']}",
            "LANG": "C.UTF-8",
            "XDG_CONFIG_HOME": str(host_config),
            "XDG_DATA_HOME": str(host_data),
            "XDG_STATE_HOME": str(host_state),
            "XDG_CACHE_HOME": str(host_cache),
            "OPENCODE_DISABLE_MODELS_FETCH": "1",
            "OPENCODE_DISABLE_AUTOUPDATE": "1",
        }
        now_ms = int(time.time() * 1000)
        raw = {
            "info": {
                "id": "ses_canary_src_001",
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
                "title": "Synthetic @latest canary session",
                "location": {"directory": str(ws_project)},
            },
            "messages": [
                {
                    "id": "msg_canary_1",
                    "type": "user",
                    "text": f"hello upstream {version}",
                    "time": {"created": now_ms - 4000},
                }
            ],
        }
        archived = box.archive_session(raw, ws_data, copy_payload=True)
        archive_id = archived["info"]["id"]
        try:
            readback = host_archive_service.archive_session_direct(
                str(Path(binary).resolve()),
                host_env,
                controller,
                archive_id,
                json.dumps(archived).encode("utf-8"),
                replace=False,
                expected_version=version,
                fence_version=version,
            )
            box._verify_host_projection(ws_path, archived, readback)
        except host_archive_service.DirectArchiveError as err:
            message = (
                f"CANARY DRIFT [host_archive_service]: version={version} "
                f"operation={err.operation} category={err.category}"
            )
            print(message, file=sys.stderr, flush=True)
            raise AssertionError(message) from None

    print(
        f"PASS: @latest ({version}) canary verified "
        f"(db_session_hashes={len(hashes_result['hashes'])}, "
        "history_reader 2.x schema, host_archive_service round-trip).",
        flush=True,
    )


def smoke(version, parent, network, *, initial=OLD, canary=False):
    with tempfile.TemporaryDirectory(prefix="native-upgrade-", dir=parent) as directory:
        root = Path(directory)
        prefix = root / "runtime"
        binary = prefix / "bin/opencode"
        project = root / "project"
        home = root / "workspace-home"
        for folder in (project, home, root / "controller"):
            folder.mkdir()
        data = {
            "id": "native-upgrade-fixture",
            "project": str(project),
            "home": str(home),
            "opencode_version": initial,
            "credentials": {"mode": "env", "env": [], "vault": []},
        }
        registry = root / "workspace.json"
        config = home / ".config/opencode"
        lockfile = config / "package-lock.json"
        installs = []
        audited = {}

        def execute_inside(workspace, args):
            env = {
                **box.container_env(workspace),
                "PATH": os.environ["PATH"],
                "OPENCODE_DISABLE_MODELS_FETCH": "1",
                **network,
            }
            args = [
                str(prefix) if item == "/opt/oc-box/runtime" else item for item in args
            ]
            # An install's npm carries a marker: ["env", MARKER, "npm", ...].
            program = (
                args[2:] if args[:2] == ["env", sync_config.INSTALL_MARKER] else args
            )
            # An npm call in any other shape would skip the audit unnoticed.
            assert "npm" not in args or program[0] == "npm", args
            if program[0] == "npm" and "--package-lock-only" not in program:
                kind = "cli" if "--global" in program else "sdk"
                installs.append(kind)
                if kind == "sdk":
                    flags = ("--prefix", str(config), "--no-fund")
                    # Check the generated, public SDK-only graph before
                    # installing it. A registry/audit failure is not a pass.
                    if program[1] == "install":
                        npm(
                            "install",
                            *flags,
                            "--package-lock-only",
                            "--ignore-scripts",
                            "--no-audit",
                            env=env,
                            cwd=project,
                        )
                    security.gate_npm_audit(
                        partial(
                            npm,
                            "audit",
                            *flags,
                            "--omit=dev",
                            "--audit-level=info",
                            env=env,
                            cwd=project,
                        ),
                        lockfile,
                    )
                    audited[workspace["opencode_version"]] = json.loads(
                        lockfile.read_text()
                    )["packages"]
            return box.ContainerCommand(["env", "--chdir", str(project), *args], env)

        def verify_audited_lock(release):
            assert audited[release]
            assert json.loads(lockfile.read_text())["packages"] == audited[release]
            sdk = config / "node_modules/@opencode/plugin/package.json"
            assert json.loads(sdk.read_text())["version"] == release
            # The set-aside SDK of the previous release is gone once this one is.
            assert not list(config.glob(sync_config.PREVIOUS_SDK + "*"))

        def verify_lease():
            command = execute_inside(
                data, [sys.executable, "-B", bridge.__file__, "lease", str(binary)]
            )
            with subprocess.Popen(
                command,
                env=command.environment,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
            ) as child:
                try:
                    assert select.select([child.stdout], [], [], 30)[0]
                    request = bridge.endpoint_request(
                        json.loads(child.stdout.readline())
                    )
                    catalog = request("GET", "/api/plugin")["data"]
                    assert any(
                        item.get("id") == "oc-box.build-permissions"
                        and item["state"]["status"] == "active"
                        for item in catalog
                    )
                    probe = request(
                        "POST",
                        "/api/session",
                        {
                            "title": "Synthetic environment check",
                            "location": {"directory": str(project)},
                        },
                    )["data"]["id"]
                    marker = project / ".synthetic-env"
                    marker.unlink(missing_ok=True)
                    request(
                        "POST",
                        f"/api/session/{probe}/shell",
                        {
                            "command": f'test "${ENV_KEY}" = synthetic && touch .synthetic-env',
                        },
                    )
                    assert marker.is_file(), (
                        "native shell did not inherit the owner environment"
                    )
                    assert json.loads((config / "service.json").read_text()) == {
                        "disabled": True
                    }, "unexpected shared-service config"
                    child.stdin.close()
                    assert child.wait(timeout=15) == 0
                finally:
                    if child.poll() is None:
                        child.stdin.close()
                        try:
                            child.wait(timeout=15)
                        except subprocess.TimeoutExpired:
                            child.kill()
                            child.wait(timeout=5)

        def native_session(method, route, payload=None):
            cwd = Path.cwd()
            try:
                os.chdir(project)
                env = {
                    **box.container_env(data),
                    "PATH": os.environ["PATH"],
                    "OPENCODE_DISABLE_MODELS_FETCH": "1",
                }
                with (
                    patch.dict(os.environ, env, clear=True),
                    bridge.server(str(binary)) as request,
                ):
                    return request(method, route, payload)["data"]
            finally:
                os.chdir(cwd)

        with (
            patch.dict(
                os.environ,
                {
                    "PATH": f"{binary.parent}:{os.environ['PATH']}",
                    ENV_KEY: "synthetic",
                },
            ),
            patch.object(box, "CONTAINER_OPENCODE", str(binary)),
            patch.object(box, "exec_command", side_effect=execute_inside),
        ):
            print(f"Preparing OpenCode {initial} for target {version}.", flush=True)
            box.prepare_runtime(registry, data, initial)
            verify_audited_lock(initial)
            if version == initial:
                box.prepare_runtime(registry, data, version)
                assert installs == ["cli", "sdk"], installs
                verify_audited_lock(version)
                verify_lease()
                print(f"PASS: {version} cold SDK install and warm reuse.", flush=True)
                return
            verify_lease()
            title = "Synthetic pre-upgrade session"
            session = native_session(
                "POST",
                "/api/session",
                {"title": title, "location": {"directory": str(project)}},
            )["id"]
            data["opencode_version"] = version
            box.prepare_runtime(registry, data, version)
            verify_audited_lock(version)
            assert native_session("GET", f"/api/session/{session}")["title"] == title
            assert installs == ["cli", "sdk", "cli", "sdk"], installs
            box.prepare_runtime(registry, data, version)
            assert installs == ["cli", "sdk", "cli", "sdk"], installs
            verify_audited_lock(version)
            verify_lease()
            if initial == INCIDENT_SOURCE and version == REGRESSION:
                command = execute_inside(data, [str(binary)])
                verify_plugin_installation(config, project, binary, command.environment)
                verify_audited_lock(version)
            if canary:
                canary_env = {
                    **box.container_env(data),
                    "PATH": os.environ["PATH"],
                    "OPENCODE_DISABLE_MODELS_FETCH": "1",
                }
                verify_latest_canary(binary, version, project, home, root, canary_env)
            print(
                f"PASS: {initial} -> {version}, retained session, Build plugin, "
                "audited SDK and warm cache.",
                flush=True,
            )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--cold-only", action="store_true")
    mode.add_argument("--incident-only", action="store_true")
    args = parser.parse_args()
    network = {
        key: value
        for key, value in os.environ.items()
        if key.lower() in ("http_proxy", "https_proxy", "no_proxy")
    }
    with tempfile.TemporaryDirectory(prefix="oc-box-native-npm-") as directory:
        root = Path(directory)
        home = root / "host-home"
        home.mkdir()
        with patch.dict(
            os.environ,
            {"HOME": str(home), "PATH": os.environ["PATH"], **network},
            clear=True,
        ):
            subprocess.run(["node", "--version"], check=True, timeout=15)
            npm("--version")
            if args.incident_only:
                smoke(REGRESSION, root, network, initial=INCIDENT_SOURCE)
                raise SystemExit(0)
            smoke(COLD_REGRESSION, root, network, initial=COLD_REGRESSION)
            if args.cold_only:
                raise SystemExit(0)
            smoke(REGRESSION, root, network, initial=INCIDENT_SOURCE)
            releases = json.loads(
                npm(
                    "view",
                    "@opencode/cli@2",
                    "version",
                    "--json",
                    text=True,
                    stdout=subprocess.PIPE,
                ).stdout
            )
            latest = releases[-1] if isinstance(releases, list) else releases
            if not isinstance(latest, str) or not re.fullmatch(r"2\.\d+\.\d+", latest):
                raise ValueError("npm did not resolve a stable OpenCode 2.x release.")
            smoke(latest, root, network, canary=True)
