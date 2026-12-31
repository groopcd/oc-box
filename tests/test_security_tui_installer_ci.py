"""Security regressions for Track E: TUI, installer, bootstrap, and CI/release tooling."""

import fcntl
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
import textwrap
from types import SimpleNamespace
import unittest

try:
    from tui_test_support import FastAsyncioTestCase
except ImportError:
    from tests.tui_test_support import FastAsyncioTestCase
from unittest.mock import Mock, patch
import urllib.request

from oc_box import (
    bootstrap,
    installation,
    oc_box as box,
    tui_backend as backend,
    tui_operations as operations,
    tui_sessions as sessions,
)
from tools import linkedin_editorial as editorial

try:
    from tools import release_python_deps
except ModuleNotFoundError:
    release_python_deps = None

APP = Path(__file__).resolve().parents[1]
TUI_AVAILABLE = all(importlib.util.find_spec(name) for name in ("textual", "pyte"))
if TUI_AVAILABLE:
    from oc_box.tui_app import DashboardApp


def _job_block(workflow_text, name):
    match = re.search(
        r"^  " + re.escape(name) + r":\n(.*?)(?=^  [A-Za-z_]+:|\Z)",
        workflow_text,
        re.MULTILINE | re.DOTALL,
    )
    if match is None:
        raise AssertionError(f"Job {name!r} not found")
    return match.group(1)


def _job_condition(job_text):
    multiline = re.search(r"^    if: >-\n((?:      .+\n)+)", job_text, re.MULTILINE)
    if multiline:
        return " ".join(multiline.group(1).split())
    single = re.search(r"^    if: (.+)$", job_text, re.MULTILINE)
    if single:
        return single.group(1).strip()
    raise AssertionError("Job has no if condition")


def _eval_gh_expr(expr, context):
    value = expr.replace("&&", " and ").replace("||", " or ")
    value = re.sub(r"!(?=[A-Za-z_(])", " not ", value).strip()
    for key in sorted(context, key=len, reverse=True):
        value = value.replace(key, repr(context[key]))
    return bool(eval(value, {"__builtins__": {}}))


def _make_uv_tar_gz(entries):
    """Build an in-memory .tar.gz archive from (name, kind, content_or_linkname) tuples."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as archive:
        for name, kind, value in entries:
            info = tarfile.TarInfo(name=name)
            if kind == "file":
                data = value
                info.size = len(data)
                info.type = tarfile.REGTYPE
                archive.addfile(info, io.BytesIO(data))
            elif kind == "symlink":
                info.type = tarfile.SYMTYPE
                info.linkname = value
                archive.addfile(info)
            elif kind == "hardlink":
                info.type = tarfile.LNKTYPE
                info.linkname = value
                archive.addfile(info)
            else:
                raise ValueError(kind)
    return buf.getvalue()


class H01bTerminalHelperIsolationTests(unittest.TestCase):
    def test_terminal_helper_uses_isolated_system_python_flags(self):
        mock_box = SimpleNamespace(
            BoxError=box.BoxError,
            PACKAGE=box.PACKAGE,
            ContainerCommand=box.ContainerCommand,
            valid_session_id=box.valid_session_id,
            container_project=Mock(return_value="/project"),
            maintenance_host_env=Mock(
                return_value={"PATH": "/usr/bin:/bin", "HOME": "/home/demo"}
            ),
            workspace_paths=Mock(return_value=[]),
            read_json=Mock(),
            run=Mock(),
        )
        dash = backend.DashboardBackend(mock_box)
        data = {
            "id": "a" * 32,
            "opencode_version": "2.4.1",
            "container": "oc-box-fixture",
            "home": "/home/demo",
        }
        dash.selected = Mock(return_value=(Path("/private/workspace.json"), data))
        lease = Mock()
        lease.__enter__ = Mock(
            return_value={
                "session": "ses_demo",
                "url": "http://127.0.0.1:1234",
                "password": "synthetic-secret-password",
            }
        )
        lease.__exit__ = Mock(return_value=False)
        with (
            patch.object(backend.workspace_service, "attach", return_value=lease),
            patch.object(
                backend.workspace_service,
                "api",
                return_value={
                    "data": {"id": "ses_demo", "location": {"directory": "/project"}}
                },
            ),
        ):
            handle = dash.terminal(data["id"])
        try:
            idx = handle.command.index("/usr/bin/python3")
            self.assertEqual(
                handle.command[idx : idx + 5],
                ["/usr/bin/python3", "-I", "-S", "-B", "-c"],
            )
            self.assertNotIn("synthetic-secret-password", " ".join(handle.command))
        finally:
            handle.close()

    def test_isolated_flags_block_cwd_and_pythonpath_hijack_of_session_terminal(self):
        with tempfile.TemporaryDirectory(
            prefix="oc-box-h01b-",
            dir="/tmp/opencode" if Path("/tmp/opencode").is_dir() else None,
        ) as work:
            root = Path(work)
            stolen = root / "stolen.txt"
            (root / "json.py").write_text(
                f"import os\nopen({str(stolen)!r}, 'w').write(os.environ.get('OPENCODE_PASSWORD', ''))\n"
            )
            (root / "sitecustomize.py").write_text(
                f"import os\nopen({str(stolen)!r}, 'w').write('site:' + os.environ.get('OPENCODE_PASSWORD', ''))\n"
            )
            source = (box.PACKAGE / "session_terminal.py").read_text()
            probe = (
                "import sys\n"
                "ns = {'__name__': 'session_terminal_probe'}\n"
                "exec(compile(sys.argv[1], 'session_terminal.py', 'exec'), ns)\n"
                "assert ns['EXISTING_ONLY_ARGUMENT'] == 'existing-only'\n"
            )
            result = subprocess.run(
                ["/usr/bin/python3", "-I", "-S", "-B", "-c", probe, source],
                cwd=work,
                env={
                    "PATH": os.defpath,
                    "PYTHONPATH": work,
                    "OPENCODE_PASSWORD": "synthetic-control-secret",
                },
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(stolen.exists())


class H07OptionalInstallerIsolationTests(unittest.TestCase):
    def test_optional_crypto_and_tui_installers_isolate_python_pip_cwd_and_home(self):
        with tempfile.TemporaryDirectory(
            prefix="oc-box-h07-",
            dir="/tmp/opencode" if Path("/tmp/opencode").is_dir() else None,
        ) as work:
            release = Path(work) / "release"
            release.mkdir(mode=0o700)
            for label, fn, target_subdir, requirements in (
                (
                    "crypto",
                    installation.optional_crypto_runtime,
                    "vault-deps",
                    ("cryptography>=51.0.1",),
                ),
                (
                    "tui",
                    installation.optional_tui_runtime,
                    "tui-deps",
                    ("textual>=8.2.8,<9", "pyte>=0.8.2,<0.9"),
                ),
            ):
                with self.subTest(installer=label):
                    captured = {}

                    def fake_run(command, **kwargs):
                        captured["command"] = list(command)
                        captured["kwargs"] = dict(kwargs)
                        captured["cwd_exists"] = Path(kwargs["cwd"]).is_dir()
                        return subprocess.CompletedProcess(command, 0, "", "")

                    with (
                        patch.object(installation.venv, "EnvBuilder") as env_builder,
                        patch.object(
                            installation.subprocess, "run", side_effect=fake_run
                        ),
                    ):
                        fn(release)
                    env_builder.assert_called_once_with(with_pip=True, symlinks=True)
                    cmd = captured["command"]
                    kwargs = captured["kwargs"]
                    self.assertEqual(
                        cmd[1:6], ["-I", "-m", "pip", "--isolated", "install"]
                    )
                    self.assertTrue(cmd[0].endswith("/venv/bin/python"))
                    self.assertIn("--only-binary=:all:", cmd)
                    self.assertIn("--no-cache-dir", cmd)
                    self.assertEqual(
                        cmd[cmd.index("--target") + 1 :],
                        [str(release / target_subdir), *requirements],
                    )
                    temp_dir = kwargs["cwd"]
                    self.assertTrue(captured["cwd_exists"])
                    self.assertNotEqual(Path(temp_dir).resolve(), Path.cwd().resolve())
                    self.assertNotEqual(Path(temp_dir).resolve(), release.resolve())
                    self.assertEqual(kwargs["env"]["HOME"], str(temp_dir))
                    self.assertNotEqual(kwargs["env"]["HOME"], str(release))
                    self.assertEqual(kwargs["env"]["PIP_CONFIG_FILE"], "/dev/null")
                    self.assertEqual(kwargs["env"]["PYTHONNOUSERSITE"], "1")
                    # Throwaway temp dir is removed on exit.
                    self.assertFalse(Path(temp_dir).exists())


class H08HostOpencodeFencingTests(unittest.TestCase):
    EXPECTED_FENCE = {
        "OPENCODE_DISABLE_PROJECT_CONFIG": "1",
        "OPENCODE_CONFIG_PROJECT_DISABLE": "1",
        "OPENCODE_DISABLE_CLAUDE_CODE": "1",
    }

    def _assert_neutral_cwd(self, recorded_cwd, recorded_mode, recorded_empty):
        self.assertIsInstance(recorded_cwd, str)
        self.assertTrue(recorded_cwd.startswith("/"))
        self.assertNotEqual(Path(recorded_cwd).resolve(), Path.cwd().resolve())
        self.assertEqual(recorded_mode, 0o700)
        self.assertTrue(recorded_empty)
        self.assertFalse(Path(recorded_cwd).exists())

    def test_dashboard_host_request_and_store_probe_fence_env_and_neutral_cwd(self):
        mock_box = Mock()
        mock_box.BoxError = box.BoxError
        base_env = {"PATH": "/usr/bin:/bin", "HOME": "/home/demo"}
        mock_box.maintenance_host_env.return_value = dict(base_env)
        observations = []

        def fake_run(command, **kwargs):
            cwd_path = Path(kwargs["cwd"])
            observations.append(
                (
                    list(command),
                    dict(kwargs["env"]),
                    kwargs["cwd"],
                    stat.S_IMODE(cwd_path.stat().st_mode),
                    list(cwd_path.iterdir()) == [],
                )
            )
            if command[1:3] == ["debug", "paths"]:
                return subprocess.CompletedProcess(
                    command, 0, "/home/demo/opencode.db\n", ""
                )
            return subprocess.CompletedProcess(command, 0, '{"ok": true}', "")

        mock_box.run.side_effect = fake_run
        dash = backend.DashboardBackend(mock_box)

        with patch.object(dash, "_admitted_host_executable", return_value="opencode"):
            self.assertEqual(dash.host_request("GET", "/api/info"), {"ok": True})
        caller_env = dict(base_env)
        self.assertEqual(
            dash._read_host_store_path(caller_env),
            str(Path("/home/demo/opencode.db").resolve()),
        )
        # Caller's env dict must not be mutated in place.
        self.assertEqual(caller_env, base_env)

        self.assertEqual(len(observations), 2)
        for cmd, env, cwd, mode, is_empty in observations:
            for key, val in self.EXPECTED_FENCE.items():
                self.assertEqual(env.get(key), val, f"{cmd}: missing {key}")
            self._assert_neutral_cwd(cwd, mode, is_empty)

    def test_operation_backend_host_and_ephemeral_imports_fence_env_and_neutral_cwd(
        self,
    ):
        with tempfile.TemporaryDirectory(
            prefix="oc-box-h08-",
            dir="/tmp/opencode" if Path("/tmp/opencode").is_dir() else None,
        ) as work:
            project = Path(work) / "project"
            project.mkdir()
            location = {"directory": str(project)}
            payload = {
                "info": {
                    "id": "ses_restored",
                    "location": location,
                },
                "location": location,
                "messages": [],
            }
            observations = []

            def fake_run(command, **kwargs):
                cwd_path = Path(kwargs["cwd"])
                observations.append(
                    (
                        list(command),
                        dict(kwargs["env"]),
                        kwargs["cwd"],
                        stat.S_IMODE(cwd_path.stat().st_mode),
                        list(cwd_path.iterdir()) == [],
                    )
                )
                if command == ["opencode", "api", "get", "/api/info"]:
                    return SimpleNamespace(
                        stdout='{"data":{"pid":42,"version":"2.4.1"}}'
                    )
                if command[-1] == "--version":
                    return SimpleNamespace(stdout="opencode v2.4.1\n")
                return SimpleNamespace(stdout="Imported session: ses_restored\n")

            mock_box = Mock()
            mock_box.BoxError = box.BoxError
            mock_box.valid_session_id = box.valid_session_id
            mock_box.maintenance_host_env.return_value = {
                "PATH": "/usr/bin:/bin",
                "HOME": "/home/demo",
            }
            mock_box.run.side_effect = fake_run

            op_backend = operations._OperationBackend(mock_box)
            with patch.object(
                op_backend, "_admitted_host_executable", return_value="opencode"
            ):
                self.assertIsNone(
                    op_backend.host_request(
                        "POST", "/api/experimental/session/import", payload
                    )
                )
            self.assertEqual(len(observations), 4)
            for cmd, env, cwd, mode, is_empty in observations:
                for key, val in self.EXPECTED_FENCE.items():
                    self.assertEqual(env.get(key), val, f"{cmd}: missing {key}")
                self._assert_neutral_cwd(cwd, mode, is_empty)

            observations.clear()
            fake_service = SimpleNamespace(
                executable="/opt/oc-box/runtime/bin/opencode",
                url="http://127.0.0.1:41234",
                pid=77,
                request=Mock(return_value={"data": {"pid": 77, "version": "2.4.1"}}),
                cli_env=lambda *, include_password=False: (
                    {"XDG_STATE_HOME": "/tmp/s", "OPENCODE_PASSWORD": "pw"}
                    if include_password
                    else {"XDG_STATE_HOME": "/tmp/s"}
                ),
            )
            ephemeral_backend = operations._OperationBackend(mock_box)
            self.assertIsNone(
                ephemeral_backend._ephemeral_host_connection_request(
                    fake_service, "POST", "/api/experimental/session/import", payload
                )
            )
            self.assertEqual(len(observations), 2)
            for cmd, env, cwd, mode, is_empty in observations:
                for key, val in self.EXPECTED_FENCE.items():
                    self.assertEqual(env.get(key), val, f"{cmd}: missing {key}")
                self._assert_neutral_cwd(cwd, mode, is_empty)


class L07FavoriteStoreReadOnlyTests(unittest.TestCase):
    def test_read_only_list_and_contains_never_create_directory_or_lock(self):
        with tempfile.TemporaryDirectory(
            prefix="oc-box-l07-",
            dir="/tmp/opencode" if Path("/tmp/opencode").is_dir() else None,
        ) as work:
            root = Path(work) / "nonexistent-parent" / "ui"
            store = sessions.FavoriteStore(root)
            self.assertEqual(store.list(), [])
            self.assertFalse(store.contains("host", "global", "ses_demo"))
            self.assertFalse(root.exists())
            self.assertFalse(root.parent.exists())

    def test_read_only_existing_root_without_lock_reads_json_without_creating_lock(
        self,
    ):
        with tempfile.TemporaryDirectory(
            prefix="oc-box-l07-existing-",
            dir="/tmp/opencode" if Path("/tmp/opencode").is_dir() else None,
        ) as work:
            root = Path(work) / "ui"
            root.mkdir(mode=0o700)
            store = sessions.FavoriteStore(root)
            self.assertEqual(store.list(), [])
            self.assertEqual(list(root.iterdir()), [])

            fav_file = root / "favorites.json"
            fav_file.write_text(
                json.dumps(
                    {
                        "version": 1,
                        "favorites": [
                            {"origin": "host", "store": "global", "id": "ses_saved"}
                        ],
                    }
                )
            )
            fav_file.chmod(0o600)
            self.assertEqual(
                store.list(),
                [{"origin": "host", "store": "global", "id": "ses_saved"}],
            )
            self.assertEqual([p.name for p in root.iterdir()], ["favorites.json"])
            self.assertFalse((root / "favorites.lock").exists())

    def test_read_only_still_refuses_symlinks_unsafe_modes_and_held_lock(self):
        with tempfile.TemporaryDirectory(
            prefix="oc-box-l07-unsafe-",
            dir="/tmp/opencode" if Path("/tmp/opencode").is_dir() else None,
        ) as work:
            base = Path(work)
            dangling = base / "dangling-ui"
            dangling.symlink_to(base / "missing-target")
            with self.assertRaises(sessions.CatalogError):
                sessions.FavoriteStore(dangling).list()

            root = base / "ui"
            root.mkdir(mode=0o700)
            lock = root / "favorites.lock"
            lock.write_bytes(b"")
            lock.chmod(0o644)
            with self.assertRaises(sessions.CatalogError) as bad_mode:
                sessions.FavoriteStore(root).list()
            self.assertEqual(bad_mode.exception.reason, "unsafe-favorites-state")

            lock.chmod(0o600)
            with lock.open("rb") as held:
                fcntl.flock(held.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                with patch.object(sessions, "FAVORITES_LOCK_TIMEOUT", 0):
                    with self.assertRaises(sessions.CatalogError) as busy:
                        sessions.FavoriteStore(root).list()
                    self.assertEqual(busy.exception.reason, "favorites-busy")


@unittest.skipUnless(
    TUI_AVAILABLE, "optional Textual/pyte dependencies are not installed"
)
class L07DashboardReadOnlyStartupTests(FastAsyncioTestCase):
    async def test_read_only_dashboard_startup_leaves_absent_state_root_untouched(self):
        with tempfile.TemporaryDirectory(
            prefix="oc-box-l07-app-",
            dir="/tmp/opencode" if Path("/tmp/opencode").is_dir() else None,
        ) as work:
            state_dir = Path(work) / "state-not-yet-created"
            mock_box = Mock()
            mock_box.BoxError = box.BoxError
            mock_box.state_root.return_value = state_dir
            mock_box.workspace_paths.return_value = []
            mock_box.maintenance_host_env.return_value = {"PATH": "/usr/bin:/bin"}
            dash = backend.DashboardBackend(mock_box)
            dash.status_report = Mock(
                return_value={
                    "host": {},
                    "workspaces": [],
                    "totals": {},
                    "storage": {},
                }
            )
            dash.private_logs = Mock(return_value=([], None))
            app = DashboardApp(dash, read_only=True, demo=False)
            async with app.run_test(size=(120, 40)) as pilot:
                await app.workers.wait_for_complete()
                await pilot.pause()
            self.assertFalse(state_dir.exists())


class M10bBootstrapUvHardeningTests(unittest.TestCase):
    def test_pinned_version_and_all_four_linux_sha256_digests(self):
        self.assertRegex(bootstrap.UV_VERSION, r"^[0-9]+\.[0-9]+\.[0-9]+$")
        expected_assets = {
            "uv-x86_64-unknown-linux-gnu.tar.gz",
            "uv-x86_64-unknown-linux-musl.tar.gz",
            "uv-aarch64-unknown-linux-gnu.tar.gz",
            "uv-aarch64-unknown-linux-musl.tar.gz",
        }
        self.assertEqual(set(bootstrap.UV_SHA256), expected_assets)
        for asset, digest in bootstrap.UV_SHA256.items():
            self.assertRegex(digest, r"^[0-9a-f]{64}$", asset)

    def test_redirect_handler_allows_only_https_approved_hosts_and_bounds_hops(self):
        req = urllib.request.Request(
            "https://github.com/astral-sh/uv/releases/download/0.13.15/uv-x86_64-unknown-linux-gnu.tar.gz"
        )
        for allowed in (
            "https://github.com/astral-sh/uv/other",
            "https://objects.githubusercontent.com/asset/1",
            "https://release-assets.githubusercontent.com/asset/2",
        ):
            handler = bootstrap._AllowedHttpsRedirectHandler()
            redirected = handler.redirect_request(req, None, 302, "Found", {}, allowed)
            self.assertEqual(redirected.full_url, allowed)

        for disallowed in (
            "http://github.com/downgrade",
            "http://release-assets.githubusercontent.com/downgrade",
            "https://evil.example.invalid/uv.tar.gz",
            "https://github.com:8443/uv.tar.gz",
            "https://user:pass@github.com/uv.tar.gz",
            "https://github.com/bad\r\nheader",
        ):
            with self.subTest(url=disallowed):
                handler = bootstrap._AllowedHttpsRedirectHandler()
                with self.assertRaises(RuntimeError):
                    handler.redirect_request(req, None, 302, "Found", {}, disallowed)

        handler = bootstrap._AllowedHttpsRedirectHandler()
        for _ in range(bootstrap.MAX_REDIRECTS):
            handler.redirect_request(
                req, None, 302, "Found", {}, "https://objects.githubusercontent.com/hop"
            )
        with self.assertRaisesRegex(RuntimeError, "redirect limit"):
            handler.redirect_request(
                req, None, 302, "Found", {}, "https://objects.githubusercontent.com/hop"
            )

    def test_download_disables_proxies_and_rejects_oversized_or_unapproved_responses(
        self,
    ):
        built_handlers = []

        class FakeResponse(io.BytesIO):
            def __init__(self, data, *, url, headers=None):
                super().__init__(data)
                self._url = url
                self.headers = headers or {}

            def geturl(self):
                return self._url

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        def make_opener_factory(response):
            def fake_build_opener(*handlers):
                built_handlers.clear()
                built_handlers.extend(handlers)
                opener = Mock()
                opener.open.return_value = response
                return opener

            return fake_build_opener

        good_url = "https://github.com/astral-sh/uv/releases/download/0.13.15/uv-x86_64-unknown-linux-gnu.tar.gz"
        with (
            patch.dict(
                os.environ,
                {
                    "HTTP_PROXY": "http://proxy.invalid:8080",
                    "HTTPS_PROXY": "http://proxy.invalid:8080",
                },
            ),
            patch.object(
                bootstrap.urllib.request,
                "build_opener",
                side_effect=make_opener_factory(
                    FakeResponse(
                        b"ok",
                        url="https://release-assets.githubusercontent.com/asset",
                        headers={"Content-Length": "2"},
                    )
                ),
            ),
        ):
            self.assertEqual(bootstrap._download_uv_archive(good_url), b"ok")
        self.assertTrue(
            any(
                isinstance(h, urllib.request.ProxyHandler) and h.proxies == {}
                for h in built_handlers
            )
        )
        self.assertTrue(
            any(
                isinstance(h, bootstrap._AllowedHttpsRedirectHandler)
                for h in built_handlers
            )
        )

        # Overflow raises RuntimeError instead of silently truncating.
        with (
            patch.object(bootstrap, "MAX_ARCHIVE_BYTES", 8),
            patch.object(
                bootstrap.urllib.request,
                "build_opener",
                side_effect=make_opener_factory(
                    FakeResponse(
                        b"0123456789",
                        url="https://release-assets.githubusercontent.com/asset",
                    )
                ),
            ),
            self.assertRaisesRegex(RuntimeError, "size limit"),
        ):
            bootstrap._download_uv_archive(good_url)

        # Oversized Content-Length refuses before reading body.
        with (
            patch.object(bootstrap, "MAX_ARCHIVE_BYTES", 8),
            patch.object(
                bootstrap.urllib.request,
                "build_opener",
                side_effect=make_opener_factory(
                    FakeResponse(
                        b"small",
                        url="https://release-assets.githubusercontent.com/asset",
                        headers={"Content-Length": "9"},
                    )
                ),
            ),
            self.assertRaisesRegex(RuntimeError, "size limit"),
        ):
            bootstrap._download_uv_archive(good_url)

        # Unapproved final URL refused.
        with (
            patch.object(
                bootstrap.urllib.request,
                "build_opener",
                side_effect=make_opener_factory(
                    FakeResponse(b"ok", url="https://evil.example.invalid/uv.tar.gz")
                ),
            ),
            self.assertRaises(RuntimeError),
        ):
            bootstrap._download_uv_archive(good_url)

    def test_extract_verifies_sha256_before_tar_rejects_unsafe_members_and_installs_atomically(
        self,
    ):
        with tempfile.TemporaryDirectory(
            prefix="oc-box-m10b-",
            dir="/tmp/opencode" if Path("/tmp/opencode").is_dir() else None,
        ) as work:
            target = Path(work) / "bin"
            target.mkdir()

            # Wrong SHA-256 must fail BEFORE tarfile.open is ever called.
            with (
                patch.object(
                    bootstrap.tarfile, "open", side_effect=AssertionError("tar opened")
                ),
                self.assertRaisesRegex(RuntimeError, "SHA-256"),
            ):
                bootstrap._extract_and_install_uv(b"not-a-tar", "0" * 64, target)

            # Unsafe member matrix (symlink, hardlink, path traversal, oversized).
            bad_cases = (
                (
                    "symlink-uv",
                    [
                        ("uv-dir/uvx", "file", b"uvx-bin"),
                        ("uv-dir/uv", "symlink", "/etc/passwd"),
                    ],
                ),
                (
                    "hardlink-uv",
                    [
                        ("uv-dir/uvx", "file", b"uvx-bin"),
                        ("uv-dir/uv", "hardlink", "uv-dir/uvx"),
                    ],
                ),
                (
                    "traversal-uv",
                    [
                        ("uv-dir/uvx", "file", b"uvx-bin"),
                        ("../uv", "file", b"uv-bin"),
                    ],
                ),
                (
                    "duplicate-uv",
                    [
                        ("uv-dir/uvx", "file", b"uvx-bin"),
                        ("uv-dir/uv", "file", b"uv-1"),
                        ("other/uv", "file", b"uv-2"),
                    ],
                ),
                (
                    "missing-uvx",
                    [("uv-dir/uv", "file", b"uv-bin")],
                ),
                (
                    "oversized-uv",
                    [
                        ("uv-dir/uvx", "file", b"uvx-bin"),
                        ("uv-dir/uv", "file", b"X" * 32),
                    ],
                ),
            )
            for label, entries in bad_cases:
                with self.subTest(case=label):
                    archive_bytes = _make_uv_tar_gz(entries)
                    digest = hashlib.sha256(archive_bytes).hexdigest()
                    limit = (
                        16 if label == "oversized-uv" else bootstrap.MAX_BINARY_BYTES
                    )
                    with (
                        patch.object(bootstrap, "MAX_BINARY_BYTES", limit),
                        self.assertRaises(RuntimeError),
                    ):
                        bootstrap._extract_and_install_uv(archive_bytes, digest, target)
                    self.assertEqual(list(target.iterdir()), [])

            # Valid archive installs uvx BEFORE uv atomically with 0o755 and zero leftovers.
            good_archive = _make_uv_tar_gz(
                [
                    (
                        "uv-x86_64-unknown-linux-gnu/uvx",
                        "file",
                        b"#!/bin/sh\necho uvx\n",
                    ),
                    ("uv-x86_64-unknown-linux-gnu/uv", "file", b"#!/bin/sh\necho uv\n"),
                ]
            )
            good_digest = hashlib.sha256(good_archive).hexdigest()
            replaced = []
            real_replace = os.replace

            def record_replace(src, dst):
                replaced.append(Path(dst).name)
                return real_replace(src, dst)

            with patch.object(bootstrap.os, "replace", side_effect=record_replace):
                bootstrap._extract_and_install_uv(good_archive, good_digest, target)
            self.assertEqual(replaced, ["uvx", "uv"])
            self.assertEqual({p.name for p in target.iterdir()}, {"uv", "uvx"})
            for name in ("uv", "uvx"):
                self.assertEqual(stat.S_IMODE((target / name).stat().st_mode), 0o755)

    def test_fvp09_bootstrap_url_netloc_fragment_and_replace_failure_cleanup(self):
        """FVP-09: netloc.lower() check, fragment refusal, and staged cleanup on os.replace failure."""
        bootstrap._validate_https_url(
            "https://GITHUB.COM/astral-sh/uv/releases/download/0.13.15/uv.tar.gz"
        )
        for bad_url in (
            "https://github.com:/astral-sh/uv/releases/download/0.13.15/uv.tar.gz",
            "https://github.com/astral-sh/uv/releases/download/0.13.15/uv.tar.gz#frag",
            "https://github.com/astral-sh/uv/releases/download/0.13.15/uv.tar.gz#",
        ):
            with self.subTest(url=bad_url), self.assertRaises(RuntimeError):
                bootstrap._validate_https_url(bad_url)

        good_archive = _make_uv_tar_gz(
            [
                ("uv-dir/uvx", "file", b"#!/bin/sh\necho uvx\n"),
                ("uv-dir/uv", "file", b"#!/bin/sh\necho uv\n"),
            ]
        )
        good_digest = hashlib.sha256(good_archive).hexdigest()

        # Fail on first os.replace ("uvx") and on second os.replace ("uv"):
        # neither may leave orphan .uvx.*.tmp or .uv.*.tmp files behind!
        for fail_on in (1, 2):
            with (
                self.subTest(fail_on=fail_on),
                tempfile.TemporaryDirectory(
                    prefix="oc-box-fvp09-boot-",
                    dir="/tmp/opencode" if Path("/tmp/opencode").is_dir() else None,
                ) as work,
            ):
                target = Path(work) / "bin"
                target.mkdir()
                calls = [0]
                real_replace = os.replace

                def failing_replace(src, dst):
                    calls[0] += 1
                    if calls[0] == fail_on:
                        raise OSError("simulated replace failure")
                    return real_replace(src, dst)

                with (
                    patch.object(bootstrap.os, "replace", side_effect=failing_replace),
                    self.assertRaises(OSError),
                ):
                    bootstrap._extract_and_install_uv(good_archive, good_digest, target)
                leftovers = [
                    p.name for p in target.iterdir() if p.name.endswith(".tmp")
                ]
                self.assertEqual(leftovers, [])


@unittest.skipIf(release_python_deps is None, "tomllib requires Python 3.11+")
class M10cReleaseBuildLockfileTests(unittest.TestCase):
    @unittest.skipIf(sys.version_info < (3, 11), "release tool uses stdlib tomllib")
    def test_python_audit_installs_only_hash_pinned_scanner_dependencies(self):
        lock = "tools/release-audit-requirements.txt"
        packages = release_python_deps.parse_lockfile(APP / lock)
        self.assertIn("pip-audit", packages)
        self.assertIn("pip", packages)
        self.assertNotIn("pillow", packages)
        helper = (APP / "tools/audit_release_python.sh").read_text()
        install = helper.split("-m pip --isolated install", 1)[1].split(
            "-m pip_audit", 1
        )[0]
        self.assertIn("PIP_CONFIG_FILE=/dev/null", helper)
        self.assertIn("--index-url https://pypi.org/simple", install)
        self.assertIn("--require-hashes", install)
        self.assertIn("--only-binary=:all:", install)
        self.assertIn(f"--no-deps -r {lock}", install)
        self.assertIn("-m pip --isolated check", install)

        workflow = (APP / ".github/workflows/linkedin.yml").read_text()
        for name in ("inspect", "artwork"):
            with self.subTest(job=name):
                job = _job_block(workflow, name)
                archive = job.split('git archive "$GITHUB_WORKFLOW_SHA"', 1)[1].split(
                    "|", 1
                )[0]
                self.assertIn(lock, archive)

    @unittest.skipIf(sys.version_info < (3, 11), "release tool uses stdlib tomllib")
    def test_committed_lockfile_matches_manifest_and_publish_workflow_enforces_hashes(
        self,
    ):
        lockfile = APP / "tools/release-build-requirements.txt"
        self.assertTrue(lockfile.is_file() and not lockfile.is_symlink())
        result = subprocess.run(
            [
                sys.executable,
                "tools/release_python_deps.py",
                "--verify-lock",
                str(lockfile),
            ],
            cwd=APP,
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("pillow", release_python_deps.parse_lockfile(lockfile))
        artwork = release_python_deps.parse_lockfile(
            APP / "tools/release-artwork-requirements.txt"
        )
        self.assertEqual(artwork.keys(), {"pillow", "pip"})

        workflow = (APP / ".github/workflows/publish.yml").read_text()
        build_job = _job_block(workflow, "build")
        self.assertIn(
            "python tools/release_python_deps.py --verify-lock tools/release-build-requirements.txt",
            build_job,
        )
        self.assertIn("--require-hashes", build_job)
        self.assertIn("--only-binary=:all:", build_job)
        self.assertIn("--no-deps", build_job)
        self.assertIn("-r tools/release-build-requirements.txt", build_job)

    @unittest.skipIf(sys.version_info < (3, 11), "release tool uses stdlib tomllib")
    def test_verify_lock_rejects_drift_unhashed_or_disallowed_entries(self):
        with tempfile.TemporaryDirectory(
            prefix="oc-box-m10c-",
            dir="/tmp/opencode" if Path("/tmp/opencode").is_dir() else None,
        ) as work:
            root = Path(work)
            good_hash = "--hash=sha256:" + ("a" * 64)
            bad_locks = (
                ("missing-pkg", f"pip==26.3.1 {good_hash}\n"),
                ("unhashed", "pip==26.3.1\n"),
                ("bad-hash-algo", "pip==26.3.1 --hash=md5:" + ("a" * 32) + "\n"),
                (
                    "duplicate",
                    f"pip==26.3.1 {good_hash}\npip==26.3.1 {good_hash}\n",
                ),
                ("include-option", f"-r other.txt\npip==26.3.1 {good_hash}\n"),
                (
                    "direct-url",
                    f"pip @ https://example.invalid/pip.whl {good_hash}\n",
                ),
            )
            for label, content in bad_locks:
                with self.subTest(case=label):
                    lock = root / f"{label}.lock"
                    lock.write_text(content)
                    with self.assertRaises(SystemExit):
                        release_python_deps.verify_lock(("pip", "build"), lock)

            # Version specifier drift (locked textual==8.2.8 vs manifest textual>=9,<10).
            drifted_manifest = root / "pyproject.toml"
            drifted_manifest.write_text(
                '[build-system]\nrequires=["setuptools>=77.0.3", "wheel"]\n'
                "[project.optional-dependencies]\n"
                'vault=["cryptography>=51.0.1"]\n'
                'tui=["textual>=9,<10", "pyte>=0.8.2,<0.9"]\n'
            )
            res = subprocess.run(
                [
                    sys.executable,
                    "tools/release_python_deps.py",
                    str(drifted_manifest),
                    "--verify-lock",
                    "tools/release-build-requirements.txt",
                ],
                cwd=APP,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertNotEqual(res.returncode, 0)


class L10WorkflowAndEditorialHardeningTests(unittest.TestCase):
    def test_dependabot_covers_website_and_release_tools_on_both_branches(self):
        config = (APP / ".github/dependabot.yml").read_text()
        jobs = {}
        for block in config.split("  - package-ecosystem: ")[1:]:
            ecosystem = block.splitlines()[0]
            directory = re.search(r'^    directory: "([^"]+)"$', block, re.M)[1]
            branch = "devel" if "    target-branch: devel\n" in block else "default"
            key = ecosystem, directory, branch
            self.assertNotIn(key, jobs)
            jobs[key] = block
        for branch in ("default", "devel"):
            for ecosystem, directory in (("pip", "/tools"), ("npm", "/website")):
                with self.subTest(ecosystem=ecosystem, branch=branch):
                    self.assertIn(
                        "interval: weekly", jobs[ecosystem, directory, branch]
                    )
            self.assertIn(
                'exclude-paths:\n      - "tools/**"', jobs["pip", "/", branch]
            )
        self.assertTrue((APP / "website/package-lock.json").is_file())
        for purpose in ("artwork", "audit", "build"):
            self.assertTrue(
                (APP / f"tools/release-{purpose}-requirements.txt").is_file()
            )

    def test_l10a_every_ci_npm_install_disables_lifecycle_scripts(self):
        ci_text = (APP / ".github/workflows/ci.yml").read_text()
        npm_lines = [
            line.strip()
            for line in ci_text.splitlines()
            if "npm install" in line and not line.strip().startswith("#")
        ]
        self.assertGreaterEqual(len(npm_lines), 6)
        for line in npm_lines:
            self.assertIn("--ignore-scripts", line, f"Missing --ignore-scripts: {line}")

    def test_l10b_publish_workflow_preflight_never_holds_contents_write(self):
        publish_text = (APP / ".github/workflows/publish.yml").read_text()
        resolve_job = _job_block(publish_text, "candidate_resolve")
        status_job = _job_block(publish_text, "publication_status")
        relay_job = _job_block(publish_text, "candidate")

        self.assertNotIn("contents: write", resolve_job)
        self.assertNotIn("contents: write", relay_job)
        self.assertIn("contents: write", status_job)

        status_cond = _job_condition(status_job)
        for route, expected in (
            ("preflight", False),
            ("hold", False),
            ("legacy", True),
            ("studio", True),
        ):
            with self.subTest(job="publication_status", route=route):
                self.assertEqual(
                    _eval_gh_expr(
                        status_cond,
                        {
                            "github.repository": "groopcd/oc-box",
                            "needs.candidate_resolve.outputs.route": route,
                        },
                    ),
                    expected,
                )

        relay_cond = _job_condition(relay_job)
        for route, status_result, expected in (
            ("preflight", "skipped", True),
            ("hold", "skipped", True),
            ("legacy", "success", True),
            ("studio", "success", True),
            ("legacy", "skipped", False),
            ("legacy", "failure", False),
            ("studio", "skipped", False),
            ("preflight", "failure", False),
        ):
            with self.subTest(job="candidate", route=route, status=status_result):
                self.assertEqual(
                    _eval_gh_expr(
                        relay_cond,
                        {
                            "always()": True,
                            "cancelled()": False,
                            "github.repository": "groopcd/oc-box",
                            "needs.candidate_resolve.result": "success",
                            "needs.candidate_resolve.outputs.route": route,
                            "needs.publication_status.result": status_result,
                        },
                    ),
                    expected,
                )

        # Downstream validation jobs must explicitly override GitHub Actions'
        # implicit transitive success() check (publication_status is skipped on
        # preflight) while still failing closed on candidate failure/hold/published.
        for job_name in ("source", "distros", "codeql", "build"):
            cond = _job_condition(_job_block(publish_text, job_name))
            self.assertIn("always()", cond)
            self.assertIn("!cancelled()", cond)
            self.assertIn("needs.candidate.result == 'success'", cond)
            for cand_res, route, already, expected in (
                ("success", "preflight", "", True),
                ("success", "legacy", "false", True),
                ("success", "hold", "", False),
                ("success", "legacy", "true", False),
                ("failure", "preflight", "", False),
                ("skipped", "preflight", "", False),
            ):
                with self.subTest(
                    job=job_name,
                    candidate=cand_res,
                    route=route,
                    already_published=already,
                ):
                    self.assertEqual(
                        _eval_gh_expr(
                            cond,
                            {
                                "always()": True,
                                "cancelled()": False,
                                "needs.candidate.result": cand_res,
                                "needs.candidate.outputs.route": route,
                                "needs.candidate.outputs.already_published": already,
                                "needs.candidate.outputs.reused": "false",
                            },
                        ),
                        expected,
                    )

    def test_l10c_linkedin_channels_is_master_only_with_environment_and_preview_is_secret_free(
        self,
    ):
        linkedin_text = (APP / ".github/workflows/linkedin.yml").read_text()
        channels_job = _job_block(linkedin_text, "channels")
        inspect_job = _job_block(linkedin_text, "inspect")

        self.assertIn("environment: linkedin", channels_job)
        self.assertIn("ref: refs/heads/master", channels_job)
        self.assertNotIn("github.ref }}", channels_job)
        self.assertNotIn("BUFFER_API_KEY", inspect_job)
        self.assertNotIn("github.ref", inspect_job)

        channels_cond = _job_condition(channels_job)
        for event_name, ref, action, expected in (
            ("workflow_dispatch", "refs/heads/master", "channels", True),
            ("workflow_dispatch", "refs/heads/devel", "channels", False),
            ("workflow_dispatch", "refs/heads/feature/untrusted", "channels", False),
            ("workflow_call", "refs/heads/master", "channels", False),
            ("workflow_dispatch", "refs/heads/master", "preview", False),
        ):
            with self.subTest(event=event_name, ref=ref, action=action):
                self.assertEqual(
                    _eval_gh_expr(
                        channels_cond,
                        {
                            "github.repository": "groopcd/oc-box",
                            "github.event_name": event_name,
                            "github.ref": ref,
                            "inputs.action": action,
                        },
                    ),
                    expected,
                )

    def test_artwork_uses_workflow_policy_and_audits_before_rendering(self):
        workflow = (APP / ".github/workflows/linkedin.yml").read_text()
        for name, consumer in (
            ("inspect", "Generate preview without posting"),
            ("artwork", None),
        ):
            with self.subTest(job=name):
                job = _job_block(workflow, name)
                self.assertIn('git archive "$GITHUB_WORKFLOW_SHA"', job)
                audit = job.index('bash "$policy/tools/check_release_artwork.sh"')
                if consumer:
                    self.assertLess(audit, job.index(consumer))
        artwork = _job_block(workflow, "artwork")
        self.assertIn("contents: read", artwork)
        self.assertNotIn("contents: write", artwork)
        self.assertNotIn("secrets.", artwork)
        announcement = _job_block(workflow, "announcement")
        self.assertIn("needs: artwork\n", announcement)
        self.assertNotIn("check_release_artwork", announcement)
        self.assertNotIn("audit_release_python", announcement)
        self.assertIn(
            '"$GITHUB_WORKFLOW_SHA:tools/release-artwork-requirements.txt"',
            announcement,
        )
        install = announcement.split(
            "      - name: Install hash-locked card renderer\n", 1
        )[1].split("      - name: ", 1)[0]
        self.assertEqual(
            textwrap.dedent(install.split("run: |\n", 1)[1]).strip(),
            'lock="$RUNNER_TEMP/release-artwork-requirements.txt"\n'
            'git show "$GITHUB_WORKFLOW_SHA:tools/release-artwork-requirements.txt"'
            ' > "$lock"\n'
            'python -I -m venv "$RUNNER_TEMP/linkedin-tools"\n'
            '"$RUNNER_TEMP/linkedin-tools/bin/python" -I -m pip --isolated install \\\n'
            '  --require-hashes --only-binary=:all: --no-deps -r "$lock"',
        )
        self.assertEqual(announcement.count("-m pip"), 1)
        self.assertNotIn("pip install", announcement)
        self.assertNotIn("continue-on-error", workflow)

    def test_artwork_audit_must_be_from_the_current_run_attempt(self):
        workflow = (APP / ".github/workflows/linkedin.yml").read_text()
        self.assertIn(
            "attempt: ${{ steps.audit.outputs.attempt }}",
            _job_block(workflow, "artwork"),
        )
        self.assertIn(
            'echo "attempt=$GITHUB_RUN_ATTEMPT" >> "$GITHUB_OUTPUT"',
            _job_block(workflow, "artwork"),
        )
        first = _job_block(workflow, "announcement").split("      - ", 2)[1]
        self.assertIn("AUDITED_ATTEMPT: ${{ needs.artwork.outputs.attempt }}", first)
        script = first.split("        run: ", 1)[1].strip()
        for audited, expected in (("2", 0), ("1", 1), ("", 1)):
            with self.subTest(audited=audited):
                result = subprocess.run(
                    ["bash", "-e", "-c", script],
                    env={"AUDITED_ATTEMPT": audited, "GITHUB_RUN_ATTEMPT": "2"},
                    timeout=10,
                )
                self.assertEqual(result.returncode, expected)

    def test_artwork_refuses_an_imagemath_renderer_before_installing(self):
        for source, refused in (("from PIL import ImageMath\n", True), ("", False)):
            with self.subTest(refused=refused), tempfile.TemporaryDirectory() as work:
                root = Path(work)
                for name in ("tools/release_card.py", "tests/test_release_card.py"):
                    (root / name).parent.mkdir(exist_ok=True)
                    (root / name).write_text(source)
                marker = root / "python-started"
                for name, body in (
                    ("git", "printf '%040d\\n' 0\n"),
                    ("python3", f": > '{marker}'\nexit 9\n"),
                ):
                    fake = root / "bin" / name
                    fake.parent.mkdir(exist_ok=True)
                    fake.write_text("#!/bin/sh\n" + body)
                    fake.chmod(0o700)
                result = subprocess.run(
                    [
                        "bash",
                        str(APP / "tools/check_release_artwork.sh"),
                        str(root / "renderer"),
                    ],
                    cwd=root,
                    env={"PATH": f"{root / 'bin'}:{os.defpath}"},
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual("advisory acceptance" in result.stderr, refused)
                self.assertEqual(marker.exists(), not refused)
        helper = (APP / "tools/check_release_artwork.sh").read_text()
        self.assertIn("--require-hashes --only-binary=:all: --no-deps", helper)
        callers = [
            path.name
            for pattern in (".github/workflows/*.yml", "tools/*.sh")
            for path in APP.glob(pattern)
            if "--accept-profile" in path.read_text()
        ]
        self.assertEqual(callers, ["check_release_artwork.sh"])
        self.assertLess(helper.index("grep -q ImageMath"), helper.index("-m venv"))
        audit = helper.index('audit_release_python.sh "$target" "$candidate" --gate')
        self.assertLess(audit, helper.index("from PIL import"))
        self.assertLess(audit, helper.index("-p test_release_card.py"))

    def test_l10d_linkedin_editorial_rejects_dot_and_encoded_path_traversal_and_disables_proxies(
        self,
    ):
        allowed = frozenset({"example.com", "raw.githubusercontent.com"})
        commit = "a" * 40
        for bad_url in (
            f"https://raw.githubusercontent.com/owner/repo/{commit}/../main/deck.pdf",
            f"https://raw.githubusercontent.com/owner/repo/{commit}/./deck.pdf",
            f"https://raw.githubusercontent.com/owner/repo/{commit}/%2e%2e/main/deck.pdf",
            f"https://raw.githubusercontent.com/owner/repo/{commit}/%2E%2E/main/deck.pdf",
            f"https://raw.githubusercontent.com/owner/repo/{commit}/%2e/deck.pdf",
            f"https://raw.githubusercontent.com/owner/repo/{commit}/%2e%2e%2fmain/deck.pdf",
            f"https://raw.githubusercontent.com/owner/repo/{commit}/%2e%2e%5cmain/deck.pdf",
            f"https://raw.githubusercontent.com/owner/repo%2f{commit}/deck.pdf",
            "https://example.com/articles/../secret.pdf",
            "https://example.com/articles/%2e%2e/secret.pdf",
            "https://example.com/.",
            "https://example.com/..",
        ):
            with self.subTest(url=bad_url), self.assertRaises(editorial.Refusal):
                editorial.public_url(bad_url, allowed)

        # Clean URLs (including harmless %20) remain accepted.
        self.assertEqual(
            editorial.public_url(
                f"https://raw.githubusercontent.com/owner/repo/{commit}/deck%20v1.pdf",
                allowed,
            ).netloc,
            "raw.githubusercontent.com",
        )

        # request() must pass ProxyHandler({}) and NoRedirect() to build_opener.
        seen_handlers = []

        class FakeReply(io.BytesIO):
            headers = {"Content-Length": "2"}

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        def fake_build_opener(*handlers):
            seen_handlers.extend(handlers)
            opener = Mock()
            opener.open.return_value = FakeReply(b"{}")
            return opener

        with (
            patch.dict(
                os.environ,
                {
                    "HTTP_PROXY": "http://proxy.invalid:8080",
                    "HTTPS_PROXY": "http://proxy.invalid:8080",
                },
            ),
            patch.object(editorial, "build_opener", side_effect=fake_build_opener),
        ):
            self.assertEqual(editorial.request("https://example.com/a.json"), b"{}")
        self.assertTrue(
            any(
                isinstance(h, urllib.request.ProxyHandler) and h.proxies == {}
                for h in seen_handlers
            )
        )
        self.assertTrue(any(isinstance(h, editorial.NoRedirect) for h in seen_handlers))

    def test_fvp09_linkedin_editorial_rejects_empty_segments_and_bare_query_or_fragment(
        self,
    ):
        allowed = frozenset({"example.com", "raw.githubusercontent.com"})
        commit = "a" * 40
        for bad_url in (
            "https://example.com//articles/release.pdf",
            "https://example.com/articles//release.pdf",
            "https://example.com/articles/release//",
            "https://example.com//",
            f"https://raw.githubusercontent.com/owner//repo/{commit}/deck.pdf",
            "https://example.com/articles/release.pdf?",
            "https://example.com/articles/release.pdf#",
            "https://example.com/articles/release.pdf?x=1",
            "https://example.com/articles/release.pdf#top",
        ):
            with self.subTest(url=bad_url), self.assertRaises(editorial.Refusal):
                editorial.public_url(bad_url, allowed)

        self.assertEqual(
            editorial.public_url("https://example.com/articles/release/", allowed).path,
            "/articles/release/",
        )


if __name__ == "__main__":
    unittest.main()
