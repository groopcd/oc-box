#!/usr/bin/env python3
"""Exercise cold and upgrade owning preparation with real npm, without Podman."""

import argparse
import base64
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import re
import select
import subprocess
import sys
import tarfile
import tempfile
from threading import Thread
import time
from unittest.mock import patch
from urllib.parse import quote

from oc_box import oc_box as box, opencode_v2_io as bridge, sync_config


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


def smoke(version, parent, network, *, initial=OLD):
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
            if args[0] == "npm" and "--package-lock-only" not in args:
                kind = "cli" if "--global" in args else "sdk"
                installs.append(kind)
                if kind == "sdk":
                    flags = ("--prefix", str(config), "--no-fund")
                    # Check the generated, public SDK-only graph before
                    # installing it. A registry/audit failure is not a pass.
                    if args[1] == "install":
                        npm(
                            "install",
                            *flags,
                            "--package-lock-only",
                            "--ignore-scripts",
                            "--no-audit",
                            env=env,
                            cwd=project,
                        )
                    npm(
                        "audit",
                        *flags,
                        "--omit=dev",
                        "--audit-level=info",
                        env=env,
                        cwd=project,
                    )
                    audited[workspace["opencode_version"]] = json.loads(
                        lockfile.read_text()
                    )["packages"]
            return box.ContainerCommand(["env", "--chdir", str(project), *args], env)

        def verify_audited_lock(release):
            assert audited[release]
            assert json.loads(lockfile.read_text())["packages"] == audited[release]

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
                    assert not (config / "service.json").exists(), (
                        "unexpected shared-service config"
                    )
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
            for target in dict.fromkeys((REGRESSION, latest)):
                smoke(target, root, network)
