"""Security regression tests for Track A core hardening remediations.

Covers:
- C-01e: open_web_session isolated host Python (-I, cwd="/")
- H-01a / H-01d: in-container Python helper isolation (/usr/bin/python3 -I -S -B, --workdir /)
- H-02: bidirectional validate_project() protected-root enforcement & system trees
- H-05: standalone --verify-runtime EXEC_SOURCE binding, local engine, clean monitor PATH
- M-02: --podman-arg '=' requirement, protected flag expansion, --volume/--mount bind checks
- M-03: config_archive() O_NOFOLLOW symlink refusal & --standalone --seed-config isolation
- M-04a: bounded O_NOFOLLOW read_workspace_marker() in find_workspace() and purge()
- L-06: workspace_service.socket_path() private state_root()/live fallback (no /tmp DoS)
"""

import contextlib
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch

from oc_box import (
    host_environment,
    native_preflight,
    oc_box as box,
    resource_monitor,
    runtime_safeguard,
    vault,
    workspace_service as service,
)


class OpenWebSessionIsolationTests(unittest.TestCase):
    """C-01e: host browser launch must isolate Python from untrusted CWD."""

    def test_open_web_session_passes_isolated_flag_and_root_cwd(self):
        data = {"id": "a" * 32, "home": "/home/example", "opencode_version": "2.5.1"}
        connection = {
            "url": "http://127.0.0.1:12345",
            "password": "synthetic-private-password",
            "workspace": data["id"],
        }
        args = SimpleNamespace(port=0, no_open=False, web_session=None)
        fake_gateway = MagicMock()
        fake_gateway.url = "http://127.0.0.1:43210"
        fake_gateway.__enter__.return_value = fake_gateway
        fake_gateway.__exit__.return_value = False

        with (
            patch.object(host_environment, "_windows_bridge", ["/mnt/c/Windows"]),
            patch.object(service, "Gateway", return_value=fake_gateway),
            patch.object(service, "api", return_value={"code": "pair1234"}),
            patch.object(service.subprocess, "run") as run_mock,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            with service.open_web_session(box, data, connection, args):
                pass

        run_mock.assert_called_once()
        argv = run_mock.call_args.args[0]
        kwargs = run_mock.call_args.kwargs
        self.assertEqual(
            argv[:4],
            [sys.executable, "-I", "-B", "-c"],
        )
        self.assertEqual(kwargs.get("cwd"), "/")
        self.assertEqual(
            kwargs.get("input"), "http://127.0.0.1:43210/auth/connect/pair1234"
        )
        self.assertTrue(kwargs["env"]["PATH"].endswith("/mnt/c/Windows"))

    def test_isolated_host_python_never_imports_malicious_cwd_webbrowser_py(self):
        with tempfile.TemporaryDirectory(prefix="oc-box-c01e-") as tmp:
            evil_dir = Path(tmp)
            pwned = evil_dir / "pwned.txt"
            (evil_dir / "webbrowser.py").write_text(
                f"from pathlib import Path\nPath({str(pwned)!r}).write_text('pwned')\n"
            )
            for cwd in ("/", str(evil_dir)):
                with self.subTest(cwd=cwd):
                    proc = subprocess.run(
                        [
                            sys.executable,
                            "-I",
                            "-B",
                            "-c",
                            "import webbrowser; print(webbrowser.__file__)",
                        ],
                        cwd=cwd,
                        capture_output=True,
                        text=True,
                        check=True,
                        timeout=10,
                    )
                    self.assertFalse(pwned.exists())
                    self.assertNotIn(str(evil_dir), proc.stdout)


class InContainerPythonIsolationTests(unittest.TestCase):
    """H-01a / H-01d: all launcher in-container Python helpers pin /usr/bin/python3 -I -S -B."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="oc-box-h01-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.env = patch.dict(
            os.environ,
            {
                "OC_BOX_STATE_HOME": str(self.root / "state"),
                "XDG_RUNTIME_DIR": str(self.root / "runtime"),
            },
        )
        self.env.start()
        self.addCleanup(self.env.stop)
        (self.root / "runtime").mkdir(mode=0o700)
        self.project = self.root / "proj"
        self.project.mkdir()
        self.path, self.data = box.create_workspace(self.project, "debian")
        self.data["opencode_version"] = "2.5.1"
        box.atomic_json(self.path, self.data)

    def test_install_baseline_uses_root_workdir_clean_path_and_system_helper(self):
        calls = []

        def fake_podman(*args, **kwargs):
            calls.append((args, kwargs))
            return subprocess.CompletedProcess(args, 0, "", "")

        with patch.object(box, "podman", side_effect=fake_podman):
            box.install_baseline(self.data)

        self.assertEqual(len(calls), 2)
        for argv, _kw in calls:
            self.assertEqual(
                argv[:5],
                (
                    "exec",
                    "--workdir",
                    "/",
                    "--env",
                    "PATH=/usr/sbin:/usr/bin:/sbin:/bin",
                ),
            )
            self.assertNotIn("python3", argv)
        bootstrap_argv = calls[1][0]
        idx = bootstrap_argv.index(self.data["container"])
        self.assertEqual(
            bootstrap_argv[idx + 1 : idx + 6],
            ("/usr/bin/python3", "-I", "-S", "-B", "-"),
        )

    def test_exec_command_pins_system_helper_for_v1_and_v2_and_supports_workdir(self):
        for release in ("1.19.5", "2.5.1"):
            with self.subTest(release=release):
                data = {**self.data, "opencode_version": release}
                cmd = box.exec_command(data, ["python3", "-c", "print(1)"], workdir="/")
                self.assertNotIn("python3", cmd)
                wd_idx = cmd.index("--workdir")
                self.assertEqual(cmd[wd_idx + 1], "/")
                container_idx = cmd.index(data["container"])
                tail = cmd[container_idx + 1 :]
                self.assertEqual(tail[:5], ["/usr/bin/python3", "-I", "-S", "-B", "-c"])
                if release == "2.5.1":
                    # Both outer trampoline and inner helper use SYSTEM_HELPER.
                    self.assertEqual(tail.count("/usr/bin/python3"), 2)

    def test_prepare_runtime_helpers_use_system_helper_and_root_workdir(self):
        observed = []

        def fake_run(cmd, **_kw):
            observed.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, "", "")

        def fake_subproc(cmd, **_kw):
            observed.append(list(cmd))
            return subprocess.CompletedProcess(
                cmd, 0, b"Reusing container plugin dependencies.\n", b""
            )

        with (
            patch.object(box, "ensure_opencode_version"),
            patch.object(box, "config_archive", return_value=b"tar"),
            patch.object(
                box, "host_command", return_value=["opencode", "auth", "export"]
            ),
            patch.object(box, "run", side_effect=fake_run),
            patch.object(box.subprocess, "run", side_effect=fake_subproc),
        ):
            # V2 prepare_runtime with standalone=True (no host auth export).
            v2_data = {**self.data, "standalone": True, "opencode_version": "2.5.1"}
            box.prepare_runtime(self.path, v2_data, "2.5.1")

        self.assertGreaterEqual(len(observed), 3)
        for cmd in observed:
            self.assertNotIn("python3", cmd)
            self.assertIn("/usr/bin/python3", cmd)
        # seed and sync_config must run with --workdir /
        seed_cmds = [c for c in observed if "seed" in c]
        self.assertEqual(len(seed_cmds), 1)
        self.assertEqual(seed_cmds[0][seed_cmds[0].index("--workdir") + 1], "/")
        sync_cmds = [c for c in observed if "--standalone" in c]
        self.assertEqual(len(sync_cmds), 1)
        self.assertEqual(sync_cmds[0][sync_cmds[0].index("--workdir") + 1], "/")
        # plugins needs project workdir
        plugin_cmds = [c for c in observed if "plugins" in c]
        self.assertEqual(len(plugin_cmds), 1)
        self.assertEqual(
            plugin_cmds[0][plugin_cmds[0].index("--workdir") + 1],
            box.container_project(v2_data),
        )

    def test_workspace_service_client_relay_and_history_worker_use_system_helper(self):
        connection = {
            "url": "http://127.0.0.1:12345",
            "password": "synthetic-private-password",
            "workspace": self.data["id"],
        }
        relay = service.relay_command(box, self.data, 12345)
        self.assertNotIn("python3", relay)
        self.assertEqual(relay[relay.index("--workdir") + 1], "/")
        self.assertIn("PATH=/usr/bin:/bin", relay)
        env_idx = relay.index("PATH=/usr/bin:/bin")
        self.assertEqual(
            relay[env_idx + 1 : env_idx + 6],
            ["/usr/bin/python3", "-I", "-S", "-B", "-c"],
        )

        client = service.client_command(
            box, self.data, connection, ["python3", "-c", "print(1)"]
        )
        self.assertNotIn("python3", client)
        c_idx = client.index(self.data["container"])
        tail = client[c_idx + 1 :]
        self.assertEqual(tail[:5], ["/usr/bin/python3", "-I", "-S", "-B", "-c"])
        self.assertEqual(tail.count("/usr/bin/python3"), 2)

        worker = service.history_worker_command(box, self.data, connection, "print(1)")
        self.assertNotIn("python3", worker)
        self.assertEqual(worker[worker.index("--workdir") + 1], "/")
        self.assertIn("/usr/bin/python3", worker)

    def test_maintenance_and_v2_terminal_forward_engine_spawn_options(self):
        info = {
            "State": {"Running": True, "Paused": False},
            "Mounts": [
                {
                    "Source": self.data["project"],
                    "Destination": box.container_project(self.data),
                }
            ],
        }

        class FakeCmd(box.ContainerCommand):
            @property
            def engine_spawn_options(self):
                return {"cwd": "/"}

        fake_cmd = FakeCmd(["podman", "exec", "c"], {"PATH": "/usr/bin"})
        with (
            patch.object(box, "inspect_owned", return_value=info),
            patch.object(box, "maintenance_command", return_value=fake_cmd),
            patch("oc_box.terminal_ui.run_tui", return_value=0) as relay_mock,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            self.assertEqual(box.maintenance_terminal(self.path, self.data), 0)
        self.assertEqual(relay_mock.call_args.kwargs.get("cwd"), "/")

        # V2 oc-box terminal passes SYSTEM_HELPER to session_terminal.py and forwards engine_spawn_options
        connection = {
            "url": "http://127.0.0.1:12345",
            "password": "synthetic-private-password",
            "workspace": self.data["id"],
            "session": "ses_12345",
        }
        captured_args = []

        def fake_client_cmd(_box, _data, _conn, arguments, **_kw):
            captured_args.append(arguments)
            return fake_cmd

        out_buf = io.StringIO()
        out_buf.isatty = lambda: True
        with (
            patch.object(box.sys.stdin, "isatty", return_value=True),
            contextlib.redirect_stdout(out_buf),
            patch.object(box, "check_backend"),
            patch.object(box, "find_workspace", return_value=(self.path, self.data)),
            patch.object(
                service, "attach", return_value=contextlib.nullcontext(connection)
            ),
            patch.object(service, "require_session", return_value="ses_12345"),
            patch.object(service, "client_command", side_effect=fake_client_cmd),
            patch("oc_box.terminal_ui.run_tui", return_value=0) as term_relay,
        ):
            self.assertEqual(box.main(["terminal", "--project", str(self.project)]), 0)
        self.assertEqual(len(captured_args), 1)
        self.assertEqual(
            captured_args[0][:5],
            ["/usr/bin/python3", "-I", "-S", "-B", "-c"],
        )
        self.assertEqual(term_relay.call_args.kwargs.get("cwd"), "/")


class ValidateProjectProtectionTests(unittest.TestCase):
    """H-02: validate_project checks both directions across all protected roots and system trees."""

    def test_rejects_protected_roots_subdirectories_ancestors_and_system_trees(self):
        with tempfile.TemporaryDirectory(prefix="oc-box-h02-") as tmp:
            root = Path(tmp)
            fake_home = root / "home"
            xdg_cfg = root / "xdg-cfg"
            xdg_data = root / "xdg-data"
            xdg_state = root / "xdg-state"
            xdg_runtime = root / "xdg-runtime"
            state_dir = root / "state"
            app_dir = root / "app"
            safe_project = root / "my-project"
            for d in (
                fake_home,
                xdg_cfg,
                xdg_data,
                xdg_state,
                xdg_runtime,
                state_dir,
                app_dir,
                safe_project,
            ):
                d.mkdir(parents=True)

            protected_dirs = [
                state_dir,
                state_dir / "workspaces/sub",
                app_dir,
                app_dir / "src/oc_box",
                fake_home / ".local/share/oc-box",
                fake_home / ".local/share/oc-box/nested",
                xdg_data / "oc-box",
                xdg_data / "oc-box/nested",
                fake_home / ".config/oc-box",
                fake_home / ".config/oc-box/nested",
                xdg_cfg / "oc-box",
                xdg_cfg / "oc-box/nested",
                fake_home / ".config/opencode",
                fake_home / ".config/opencode/plugins",
                xdg_cfg / "opencode",
                xdg_cfg / "opencode/plugins",
                fake_home / ".local/share/opencode",
                fake_home / ".local/share/opencode/db",
                xdg_data / "opencode",
                xdg_data / "opencode/db",
                fake_home / ".local/state/opencode",
                fake_home / ".local/state/opencode/service",
                xdg_state / "opencode",
                xdg_state / "opencode/service",
                xdg_runtime / f"oc-box-live-{os.getuid()}",
                xdg_runtime / f"oc-box-live-{os.getuid()}/nested",
                fake_home / ".local/share/containers",
                fake_home / ".local/share/containers/storage",
                xdg_data / "containers",
                xdg_data / "containers/storage",
                fake_home / ".ssh",
                fake_home / ".ssh/keys",
                fake_home / ".gnupg",
                fake_home / ".gnupg/private-keys-v1.d",
            ]
            for d in protected_dirs:
                d.mkdir(parents=True, exist_ok=True)

            with (
                patch.object(Path, "home", return_value=fake_home),
                patch.object(box, "APP", app_dir),
                patch.dict(
                    os.environ,
                    {
                        "OC_BOX_STATE_HOME": str(state_dir),
                        "XDG_CONFIG_HOME": str(xdg_cfg),
                        "XDG_DATA_HOME": str(xdg_data),
                        "XDG_STATE_HOME": str(xdg_state),
                        "XDG_RUNTIME_DIR": str(xdg_runtime),
                    },
                ),
            ):
                # Legitimate temp project passes.
                self.assertEqual(
                    box.validate_project(safe_project), safe_project.resolve()
                )
                # Every protected root AND descendant subdirectory is rejected.
                for target in protected_dirs:
                    with self.subTest(target=str(target)):
                        with self.assertRaises(box.BoxError):
                            box.validate_project(target)
                # Ancestor of protected root is rejected.
                with self.assertRaises(box.BoxError):
                    box.validate_project(root)
                # System trees and existing subdirectories are rejected.
                for sys_path in ("/etc", "/proc", "/sys", "/dev", "/run"):
                    p = Path(sys_path)
                    if p.is_dir():
                        with self.subTest(sys_path=sys_path):
                            with self.assertRaises(box.BoxError):
                                box.validate_project(p)
                if Path("/etc/ssl").is_dir():
                    with self.assertRaises(box.BoxError):
                        box.validate_project(Path("/etc/ssl"))

                # Empty or relative XDG_*_HOME values are safely ignored.
                with patch.dict(
                    os.environ,
                    {"XDG_CONFIG_HOME": "", "XDG_DATA_HOME": "relative/path"},
                ):
                    self.assertEqual(
                        box.validate_project(safe_project), safe_project.resolve()
                    )


class StandaloneVerifyRuntimeHardeningTests(unittest.TestCase):
    """H-05: verified standalone workspaces enforce EXEC_SOURCE, local engine, and clean PATH."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="oc-box-h05-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.env = patch.dict(
            os.environ,
            {
                "OC_BOX_STATE_HOME": str(self.root / "state"),
                "XDG_RUNTIME_DIR": str(self.root / "runtime"),
                "CONTAINER_HOST": "ssh://evil.example/podman.sock",
                "PODMAN_CONNECTIONS_CONF": "/tmp/evil-connections.conf",
            },
        )
        self.env.start()
        self.addCleanup(self.env.stop)
        (self.root / "runtime").mkdir(mode=0o700)
        self.project = self.root / "proj"
        self.project.mkdir()
        self.digest = "a" * 64
        self.cid = "f" * 64
        self.path, self.data = box.create_workspace(
            self.project,
            "debian",
            extra={
                "standalone": True,
                "verify_runtime": True,
                "runtime_digest": self.digest,
                "opencode_version": "2.5.1",
                "credentials": {"mode": "none", "env": [], "vault": []},
            },
        )

    def test_resource_monitor_guest_stream_uses_system_path_and_python(self):
        info = {
            "Id": self.cid,
            "State": {
                "Pid": 123,
                "StartedAt": "2026-12-15T00:00:00Z",
                "CgroupPath": "/fixture",
            },
        }
        worker = resource_monitor.Monitor(
            box,
            self.path,
            self.data,
            info,
            {"PATH": "/usr/bin"},
            -1,
            allow_updates=False,
        )
        fake_proc = MagicMock()
        read_fd, write_fd = os.pipe()
        self.addCleanup(os.close, read_fd)
        self.addCleanup(os.close, write_fd)
        fake_proc.stdin.fileno.return_value = write_fd

        with patch.object(
            resource_monitor.subprocess, "Popen", return_value=fake_proc
        ) as popen:
            worker._guest_stream()

        argv = popen.call_args.args[0]
        self.assertEqual(
            argv[:6], ["podman", "--remote=false", "exec", "-i", "--workdir", "/"]
        )
        self.assertIn("PATH=/usr/bin:/bin", argv)
        self.assertFalse(any("/opt/oc-box/runtime/bin" in tok for tok in argv))
        self.assertNotIn("python3", argv)
        env_idx = argv.index("PATH=/usr/bin:/bin")
        self.assertEqual(
            argv[env_idx + 1 : env_idx + 6],
            ["/usr/bin/python3", "-I", "-S", "-B", "-c"],
        )

    def test_verified_standalone_exec_and_client_command_bind_opencode_with_exec_source(
        self,
    ):
        token = box._STANDALONE_RUNTIME_CONTAINER.set(self.cid)
        try:
            cmd = box.exec_command(self.data, [box.CONTAINER_OPENCODE, "--version"])
            self.assertEqual(cmd[:3], ["podman", "--remote=false", "exec"])
            self.assertIn(self.cid, cmd)
            self.assertNotIn(self.data["container"], cmd)
            self.assertNotIn("CONTAINER_HOST", cmd.environment)
            self.assertNotIn("PODMAN_CONNECTIONS_CONF", cmd.environment)
            self.assertIn(native_preflight.EXEC_SOURCE, cmd)
            self.assertIn(self.digest, cmd)
            self.assertNotIn("python3", cmd)

            conn = {
                "url": "http://127.0.0.1:12345",
                "password": "synthetic-private-password",
                "workspace": self.data["id"],
            }
            cli = service.client_command(
                box,
                self.data,
                conn,
                [
                    box.CONTAINER_OPENCODE,
                    box.container_project(self.data),
                    "--server",
                    conn["url"],
                ],
            )
            self.assertEqual(cli[:3], ["podman", "--remote=false", "exec"])
            self.assertIn(self.cid, cli)
            self.assertNotIn("CONTAINER_HOST", cli.environment)
            self.assertIn(native_preflight.EXEC_SOURCE, cli)
            self.assertIn(self.digest, cli)
            self.assertNotIn("python3", cli)
        finally:
            box._STANDALONE_RUNTIME_CONTAINER.reset(token)

        # Missing/corrupt runtime_digest must fail closed on exec_command and client_command.
        broken = {**self.data}
        broken.pop("runtime_digest")
        with self.assertRaisesRegex(box.BoxError, "verified SHA-256"):
            box.exec_command(broken, [box.CONTAINER_OPENCODE, "--version"])
        with self.assertRaisesRegex(box.BoxError, "verified SHA-256"):
            service.client_command(
                box,
                broken,
                {"url": "http://127.0.0.1:12345", "password": "pw"},
                [box.CONTAINER_OPENCODE],
            )

    def test_standalone_digest_and_install_use_remote_false_maintenance_env_and_64hex_id(
        self,
    ):
        podman_calls = []

        def fake_podman(*args, **kwargs):
            podman_calls.append((args, kwargs))
            return subprocess.CompletedProcess(args, 0, self.digest + "\n", "")

        with patch.object(box, "podman", side_effect=fake_podman):
            observed = box._standalone_container_digest(
                self.data, container_id=self.cid
            )

        self.assertEqual(observed, self.digest)
        self.assertEqual(len(podman_calls), 1)
        p_args, p_kwargs = podman_calls[0]
        self.assertEqual(
            p_args[:5], ("--remote=false", "exec", "--workdir", "/", self.cid)
        )
        self.assertNotIn("CONTAINER_HOST", p_kwargs["env"])
        self.assertNotIn("PODMAN_CONNECTIONS_CONF", p_kwargs["env"])

        # First install binds --version with EXEC_SOURCE BEFORE persisting runtime_digest.
        fresh = {**self.data}
        fresh.pop("runtime_digest")
        box.atomic_json(self.path, fresh)
        ran = []

        def fake_run(cmd, **_kw):
            ran.append(cmd)
            if "--version" in cmd:
                return subprocess.CompletedProcess(cmd, 0, "2.5.1\n", "")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with (
            patch.object(
                box, "verify_standalone_official_digest", return_value=self.digest
            ),
            patch.object(
                box,
                "_standalone_container_digest",
                side_effect=[None, self.digest, self.digest],
            ),
            patch.object(box, "run", side_effect=fake_run),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            box.ensure_opencode_version(
                fresh, "2.5.1", path=self.path, container_id=self.cid
            )

        install_cmd = next(c for c in ran if runtime_safeguard._INSTALL_SOURCE in c)
        self.assertEqual(
            install_cmd[:6],
            ["podman", "--remote=false", "exec", "--workdir", "/", self.cid],
        )
        self.assertNotIn("CONTAINER_HOST", install_cmd.environment)
        version_cmd = next(c for c in ran if "--version" in c)
        self.assertEqual(version_cmd[:3], ["podman", "--remote=false", "exec"])
        self.assertIn(self.cid, version_cmd)
        self.assertIn(native_preflight.EXEC_SOURCE, version_cmd)
        self.assertIn(self.digest, version_cmd)
        self.assertEqual(fresh["runtime_digest"], self.digest)

    def test_attach_control_propagates_standalone_digest_and_64hex_id_from_host(self):
        fake_sock = MagicMock()
        fake_sock.getsockopt.return_value = (
            (1234).to_bytes(4, sys.byteorder, signed=True)
            + (os.getuid()).to_bytes(4, sys.byteorder, signed=True)
            + (os.getgid()).to_bytes(4, sys.byteorder, signed=True)
        )
        reply = {
            "url": "http://127.0.0.1:42424",
            "password": "p" * 48,
            "workspace": self.data["id"],
            "version": "2.5.1",
            "session": None,
            # Attacker-injected fields from socket reply must be overwritten/ignored.
            "_runtime_digest": "0" * 64,
            "_runtime_container": "evil-container",
        }
        inspected = {
            "Id": self.cid,
            "State": {"Running": True, "Paused": False},
            "Mounts": [
                {
                    "Source": self.data["project"],
                    "Destination": box.container_project(self.data),
                }
            ],
        }
        with (
            patch.object(service, "validate_workspace", return_value=inspected),
            patch.object(service.socket, "socket", return_value=fake_sock),
            patch.object(service, "read_control", return_value=dict(reply)),
            patch.object(runtime_safeguard, "load", return_value=None),
        ):
            with service._attach_control(box, self.path, self.data) as attached:
                self.assertEqual(attached.connection["_runtime_digest"], self.digest)
                self.assertEqual(attached.connection["_runtime_layout"], "npm-global")
                self.assertEqual(attached.connection["_runtime_container"], self.cid)

    def test_verified_standalone_lifecycle_and_service_commands_pin_local_engine(self):
        """FVP-04: verified standalone passes --remote=false and maintenance_host_env everywhere."""
        podman_calls = []

        def fake_podman(*args, **kwargs):
            podman_calls.append((args, kwargs))
            if "volume" in args and "exists" in args:
                return subprocess.CompletedProcess(args, 0, "", "")
            if "volume" in args and "inspect" in args:
                return subprocess.CompletedProcess(
                    args,
                    0,
                    json.dumps([{"Labels": {box.LABEL: self.data["id"]}}]),
                    "",
                )
            return subprocess.CompletedProcess(args, 0, "", "")

        # 1. create_container() pins --remote=false and strips CONTAINER_HOST.
        with (
            patch.object(box, "podman", side_effect=fake_podman),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            box.create_container(self.path, self.data)
        self.assertGreaterEqual(len(podman_calls), 3)
        for p_args, p_kwargs in podman_calls:
            self.assertEqual(p_args[0], "--remote=false")
            self.assertIn("env", p_kwargs)
            self.assertNotIn("CONTAINER_HOST", p_kwargs["env"])
            self.assertNotIn("PODMAN_CONNECTIONS_CONF", p_kwargs["env"])

        # 2. install_baseline() pins --remote=false and maintenance_host_env().
        podman_calls.clear()
        with patch.object(box, "podman", side_effect=fake_podman):
            box.install_baseline(self.data)
        self.assertEqual(len(podman_calls), 2)
        for p_args, p_kwargs in podman_calls:
            self.assertEqual(p_args[:2], ("--remote=false", "exec"))
            self.assertIn("env", p_kwargs)
            self.assertNotIn("CONTAINER_HOST", p_kwargs["env"])
            self.assertNotIn("PODMAN_CONNECTIONS_CONF", p_kwargs["env"])

        # 3. start_container() passes local_only=True + maintenance_host_env() to inspect_owned,
        #    create_container, podman("start"), install_baseline, and podman("exec", ..., "/bin/sh").
        inspected_info = {
            "Id": self.cid,
            "State": {"Running": False},
            "Mounts": [
                {
                    "Source": self.data["project"],
                    "Destination": box.container_project(self.data),
                }
            ],
        }
        inspect_calls = []

        def fake_inspect(data, **kwargs):
            inspect_calls.append(kwargs)
            return None if len(inspect_calls) == 1 else inspected_info

        create_calls = []

        def fake_create(path, data, **kwargs):
            create_calls.append(kwargs)

        podman_calls.clear()
        self.data["ready"] = False
        box.atomic_json(self.path, self.data)
        with (
            patch.object(box, "check_resource_controllers") as ctrl_mock,
            patch.object(box, "inspect_owned", side_effect=fake_inspect),
            patch.object(box, "create_container", side_effect=fake_create),
            patch.object(box, "podman", side_effect=fake_podman),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            info = box.start_container(self.path, self.data)
        self.assertEqual(info["Id"], self.cid)
        self.assertIn("engine_env", ctrl_mock.call_args.kwargs)
        self.assertNotIn("CONTAINER_HOST", ctrl_mock.call_args.kwargs["engine_env"])
        self.assertEqual(len(inspect_calls), 2)
        for ic in inspect_calls:
            self.assertTrue(ic.get("local_only"))
            self.assertNotIn("CONTAINER_HOST", ic["env"])
        self.assertEqual(len(create_calls), 1)
        self.assertNotIn("CONTAINER_HOST", create_calls[0]["environment"])
        # start + 2 install_baseline execs + /bin/sh access check = 4 podman calls
        self.assertEqual(len(podman_calls), 4)
        self.assertEqual(podman_calls[0][0][:2], ("--remote=false", "start"))
        self.assertEqual(podman_calls[-1][0][:2], ("--remote=false", "exec"))
        self.assertIn("/bin/sh", podman_calls[-1][0])
        for p_args, p_kwargs in podman_calls:
            self.assertEqual(p_args[0], "--remote=false")
            self.assertNotIn("CONTAINER_HOST", p_kwargs["env"])
            self.assertNotIn("PODMAN_CONNECTIONS_CONF", p_kwargs["env"])

        # 4. workspace_service helpers: history_worker_command, relay_command, cancel_background_jobs_on_exit.
        conn = {
            "url": "http://127.0.0.1:12345",
            "password": "synthetic-private-password",
            "workspace": self.data["id"],
        }
        token = box._STANDALONE_RUNTIME_CONTAINER.set(self.cid)
        try:
            worker = service.history_worker_command(box, self.data, conn, "print(1)")
            self.assertEqual(worker[:3], ["podman", "--remote=false", "exec"])
            self.assertIn(self.cid, worker)
            self.assertNotIn("CONTAINER_HOST", worker.environment)
            self.assertNotIn("PODMAN_CONNECTIONS_CONF", worker.environment)

            relay = service.relay_command(box, self.data, 12345)
            self.assertEqual(relay[:3], ["podman", "--remote=false", "exec"])
            self.assertIn(self.cid, relay)
            self.assertNotIn("CONTAINER_HOST", relay.environment)
            self.assertNotIn("PODMAN_CONNECTIONS_CONF", relay.environment)

            cancel_calls = []

            def fake_subproc_run(cmd, **kwargs):
                cancel_calls.append((list(cmd), kwargs))
                return subprocess.CompletedProcess(
                    cmd, 0, b'{"cancelled": 0, "ok": true}\n', b""
                )

            with patch.object(service.subprocess, "run", side_effect=fake_subproc_run):
                service.cancel_background_jobs_on_exit(
                    box, self.data, conn, timeout=2.0
                )
            self.assertEqual(len(cancel_calls), 1)
            cancel_argv, cancel_kw = cancel_calls[0]
            self.assertEqual(cancel_argv[:3], ["podman", "--remote=false", "exec"])
            self.assertIn(self.cid, cancel_argv)
            self.assertNotIn("CONTAINER_HOST", cancel_kw["env"])
            self.assertNotIn("PODMAN_CONNECTIONS_CONF", cancel_kw["env"])
        finally:
            box._STANDALONE_RUNTIME_CONTAINER.reset(token)


class PodmanArgHardeningTests(unittest.TestCase):
    """M-02 / FVP-07: --podman-arg requires '=', blocks managed/dedicated flags, and hardens mounts."""

    def test_requires_equals_except_closed_boolean_allowlist_and_blocks_protected_flags(
        self,
    ):
        for rejected_no_eq in (
            "--env",
            "--volume",
            "--mount",
            "--annotation",
            "--security-opt",
            "--group-add",
            "--shm-size",
            "--ipc",
            "--ulimit",
            "--runtime",
            "--unknown-flag",
        ):
            with self.subTest(rejected=rejected_no_eq):
                with self.assertRaisesRegex(box.BoxError, "must include '='"):
                    box.validate_podman_arg(rejected_no_eq)

        for dedicated_device in ("--device", "--device=/dev/null"):
            with self.subTest(dedicated=dedicated_device):
                with self.assertRaisesRegex(box.BoxError, "Use oc-box's --device"):
                    box.validate_podman_arg(dedicated_device)

        for allowed_bool in (
            "--read-only",
            "--read-only-tmpfs",
            "--no-hosts",
            "--no-healthcheck",
            "--http-proxy",
            "--oom-kill-disable",
            "--privileged",
            "--tty",
            "--interactive",
        ):
            with self.subTest(allowed=allowed_bool):
                box.validate_podman_arg(allowed_bool)

        for newly_protected in (
            "--env-host",
            "--env-host=true",
            "--env-file=/tmp/secrets.env",
            "--volumes-from=other-container",
            "--secret=my-secret",
            "--init",
            "--init=true",
            "--init-path=/bin/sh",
            "--cgroup-conf=memory.max=max",
            "--conmon-pidfile=/tmp/conmon.pid",
            "--pidfile=/tmp/podman.pid",
            "--unsetenv=PATH",
            "--unsetenv-all",
            "--hooks-dir=/tmp/hooks",
        ):
            with self.subTest(protected=newly_protected):
                with self.assertRaisesRegex(box.BoxError, "managed by oc-box"):
                    box.validate_podman_arg(newly_protected)

    def test_volume_and_mount_reject_protected_host_paths_and_allow_safe_mounts(self):
        with tempfile.TemporaryDirectory(prefix="oc-box-m02-") as tmp:
            root = Path(tmp)
            fake_home = root / "home"
            state_dir = root / "state"
            app_dir = root / "app"
            safe_dir = root / "safe-data"
            for d in (fake_home, state_dir, app_dir, safe_dir):
                d.mkdir(parents=True)
            ssh_dir = fake_home / ".ssh"
            ssh_dir.mkdir()
            link_to_ssh = root / "innocent-link"
            link_to_ssh.symlink_to(ssh_dir)

            with (
                patch.object(Path, "home", return_value=fake_home),
                patch.object(box, "APP", app_dir),
                patch.dict(
                    os.environ,
                    {
                        "OC_BOX_STATE_HOME": str(state_dir),
                        "XDG_CONFIG_HOME": str(fake_home / ".config"),
                        "XDG_DATA_HOME": str(fake_home / ".local/share"),
                    },
                ),
            ):
                protected_sources = [
                    str(fake_home / ".local/share/oc-box/web-tls"),
                    str(vault.vault_path().parent),
                    str(state_dir),
                    str(state_dir / "workspaces"),
                    str(app_dir),
                    str(app_dir / "src"),
                    str(fake_home / ".config/oc-box"),
                    str(fake_home / ".ssh"),
                    str(fake_home / ".ssh/id_ed25519"),
                    str(fake_home / ".gnupg"),
                    str(fake_home / ".config/opencode"),
                    str(fake_home / ".local/share/opencode"),
                    str(fake_home / ".local/share/containers"),
                    str(link_to_ssh),
                    "/",
                    str(fake_home),
                    "~/.ssh",
                ]
                for src in protected_sources:
                    with self.subTest(volume_src=src):
                        with self.assertRaises(box.BoxError):
                            box.validate_podman_arg(f"--volume={src}:/mnt:ro")
                    with self.subTest(mount_src=src):
                        with self.assertRaises(box.BoxError):
                            box.validate_podman_arg(
                                f"--mount=type=bind,source={src},destination=/mnt,readonly"
                            )
                    with self.subTest(mount_short_src=src):
                        with self.assertRaises(box.BoxError):
                            box.validate_podman_arg(
                                f'--mount=type=bind,"src={src}",dst=/mnt'
                            )

                # Glob and volume-opt device= bind tricks also rejected.
                with self.assertRaises(box.BoxError):
                    box.validate_podman_arg(
                        f"--mount=type=glob,source={fake_home}/.ssh/*,target=/keys"
                    )
                with self.assertRaises(box.BoxError):
                    box.validate_podman_arg(
                        f"--mount=type=volume,volume-opt=type=none,volume-opt=o=bind,volume-opt=device={ssh_dir},dst=/keys"
                    )
                # Duplicate source or missing source on bind rejected.
                with self.assertRaises(box.BoxError):
                    box.validate_podman_arg(
                        f"--mount=type=bind,source={ssh_dir},src={safe_dir},dst=/mnt"
                    )
                with self.assertRaises(box.BoxError):
                    box.validate_podman_arg("--mount=type=bind,destination=/mnt")

                # Safe mounts succeed.
                for ok in (
                    f"--volume={safe_dir}:/data:ro",
                    "--volume=my_named_cache:/cache",
                    "--volume=/anon-cache",
                    f"--mount=type=bind,source={safe_dir},target=/data,readonly",
                    "--mount=type=tmpfs,destination=/scratch",
                    "--mount=type=volume,source=my_named_vol,destination=/vol",
                ):
                    with self.subTest(ok=ok):
                        box.validate_podman_arg(ok)

    def test_fvp07_system_roots_xdg_runtime_ocbox_volumes_glob_traversal_and_mid_quotes(
        self,
    ):
        with tempfile.TemporaryDirectory(prefix="oc-box-fvp07-") as tmp:
            root = Path(tmp)
            fake_home = root / "home"
            state_dir = root / "state"
            app_dir = root / "app"
            runtime_dir = root / "runtime"
            safe_dir = root / "safe-data"
            for d in (fake_home, state_dir, app_dir, runtime_dir, safe_dir):
                d.mkdir(parents=True)

            with (
                patch.object(Path, "home", return_value=fake_home),
                patch.object(box, "APP", app_dir),
                patch.dict(
                    os.environ,
                    {
                        "OC_BOX_STATE_HOME": str(state_dir),
                        "XDG_CONFIG_HOME": str(fake_home / ".config"),
                        "XDG_DATA_HOME": str(fake_home / ".local/share"),
                        "XDG_STATE_HOME": str(fake_home / ".local/state"),
                        "XDG_RUNTIME_DIR": str(runtime_dir),
                    },
                ),
            ):
                # System trees + XDG_RUNTIME_DIR blocked for --volume and --mount.
                for src in (
                    "/etc",
                    "/etc/shadow",
                    "/proc",
                    "/proc/self",
                    "/sys",
                    "/dev",
                    "/run",
                    str(runtime_dir),
                    str(runtime_dir / "wayland-0"),
                ):
                    with self.subTest(blocked_src=src):
                        with self.assertRaises(box.BoxError):
                            box.validate_podman_arg(f"--volume={src}:/mnt:ro")
                        with self.assertRaises(box.BoxError):
                            box.validate_podman_arg(
                                f"--mount=type=bind,source={src},dst=/mnt"
                            )

                # Named volumes with oc-box- prefix (case-insensitive) blocked.
                for vol in (
                    "oc-box-home-0123456789abcdef0123456789abcdef",
                    "OC-BOX-slots-0123456789abcdef0123456789abcdef",
                    "Oc-BoX-custom",
                ):
                    with self.subTest(blocked_vol=vol):
                        with self.assertRaisesRegex(box.BoxError, "oc-box-managed"):
                            box.validate_podman_arg(f"--volume={vol}:/mnt")
                        with self.assertRaisesRegex(box.BoxError, "oc-box-managed"):
                            box.validate_podman_arg(
                                f"--mount=type=volume,source={vol},dst=/mnt"
                            )
                        with self.assertRaisesRegex(box.BoxError, "oc-box-managed"):
                            box.validate_podman_arg(f"--mount=source={vol},dst=/mnt")
                        with self.assertRaisesRegex(box.BoxError, "oc-box-managed"):
                            box.validate_podman_arg(
                                f"--mount=type=volume,volume-opt=device={vol},dst=/mnt"
                            )

                # '..' path components anywhere in glob mount rejected.
                for glob_src in (
                    f"{safe_dir}/../*",
                    f"{safe_dir}/*/../.ssh/*",
                    f"{safe_dir}/sub/..",
                ):
                    with self.subTest(glob_src=glob_src):
                        with self.assertRaisesRegex(box.BoxError, "traversal"):
                            box.validate_podman_arg(
                                f"--mount=type=glob,source={glob_src},target=/mnt"
                            )

                # Mid-field quotes in --mount rejected while whole-field CSV quotes still work.
                for bad_mount in (
                    f'--mount=type=bind,source="{safe_dir}",dst=/mnt',
                    '--mount=type=bind,source="/etc",dst=/mnt',
                    f'--mount=type="bind",source={safe_dir},dst=/mnt',
                    f'--mount=type=bind,"src="{safe_dir}",dst=/mnt',
                    f'--mount=type=bind,src={safe_dir}/a"b,dst=/mnt',
                ):
                    with self.subTest(bad_mount=bad_mount):
                        with self.assertRaises(box.BoxError):
                            box.validate_podman_arg(bad_mount)

                # Whole-field quoted CSV on a safe path continues to pass.
                box.validate_podman_arg(f'--mount=type=bind,"src={safe_dir}",dst=/mnt')


class ConfigArchiveHardeningTests(unittest.TestCase):
    """M-03: config_archive never follows symlinks and isolates --standalone --seed-config."""

    def test_config_archive_never_follows_file_or_directory_symlinks(self):
        with tempfile.TemporaryDirectory(prefix="oc-box-m03-sym-") as tmp:
            root = Path(tmp)
            outside = root / "outside"
            outside.mkdir()
            secret = outside / "host-secret.txt"
            secret.write_text("TOP_SECRET_SSH_KEY")
            xdg_cfg = root / "xdg"
            source = xdg_cfg / "opencode"
            (source / "plugins").mkdir(parents=True)
            (source / "node_modules/pkg").mkdir(parents=True)
            (source / "node_modules/pkg/internal.txt").write_text("internal-target")
            (source / "good.md").write_text("benign")
            (source / "leak.txt").symlink_to(secret)
            (source / "internal-link.md").symlink_to(
                source / "node_modules/pkg/internal.txt"
            )
            (source / "AGENTS.md").symlink_to(secret)
            (source / "opencode.json").symlink_to(secret)
            (source / "plugins/evil.js").symlink_to(secret)
            (source / "sub-dir-link").symlink_to(outside, target_is_directory=True)

            data = {
                "id": "b" * 32,
                "home": "/home/example",
                "opencode_version": "2.5.1",
            }
            with patch.dict(os.environ, {"XDG_CONFIG_HOME": str(xdg_cfg)}):
                raw = box.config_archive(data)

            with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as arc:
                names = set(arc.getnames())
                self.assertIn("good.md", names)
                self.assertNotIn("leak.txt", names)
                self.assertNotIn("internal-link.md", names)
                self.assertNotIn("opencode.json", names)
                self.assertNotIn("plugins/evil.js", names)
                self.assertNotIn("sub-dir-link/host-secret.txt", names)
                for member in arc.getmembers():
                    if member.isfile():
                        body = arc.extractfile(member).read()
                        self.assertNotIn(b"TOP_SECRET_SSH_KEY", body)

    def test_standalone_seed_config_excludes_secrets_and_skips_localhost_rewrite(self):
        with tempfile.TemporaryDirectory(prefix="oc-box-m03-seed-") as tmp:
            root = Path(tmp)
            xdg_cfg = root / "xdg"
            source = xdg_cfg / "opencode"
            (source / "commands").mkdir(parents=True)
            (source / "nested").mkdir(parents=True)

            cfg_json = json.dumps(
                {
                    "provider": {
                        "local": {
                            "options": {
                                "baseURL": "http://localhost:8000/v1",
                                "url": "http://127.0.0.1:11434/api",
                            }
                        }
                    }
                }
            )
            (source / "opencode.json").write_text(cfg_json)
            (source / "commands/helper.md").write_text("# Helper\n")
            secret_files = [
                "auth.json",
                "mcp-auth.json",
                "OAuth.JSON",
                "nested/custom-auth-v2.json",
                ".env",
                ".env.local",
                ".ENV.production",
                "api_token.txt",
                "refresh-TOKEN.json",
                "client_secret.yaml",
                "nested/MY-SECRET",
                "accounts.json",
                "Google-Account.json",
                "credentials.json",
                "google-credentials.json",
                ".npmrc",
                ".netrc",
                "client.pem",
                "tls.KEY",
                "secrets/provider.json",
                "nested/auth/session.txt",
                "tokens/refresh.dat",
                "nested/credentials/service.yaml",
            ]
            for rel in secret_files:
                target = source / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text("SENSITIVE_CREDENTIAL")

            standalone_data = {
                "id": "c" * 32,
                "home": "/home/example",
                "opencode_version": "2.5.1",
                "standalone": True,
            }
            ordinary_data = {
                "id": "d" * 32,
                "home": "/home/example",
                "opencode_version": "2.5.1",
            }
            with patch.dict(os.environ, {"XDG_CONFIG_HOME": str(xdg_cfg)}):
                seeded = box.config_archive(standalone_data, seed_host_config=True)
                ordinary = box.config_archive(ordinary_data)

            with tarfile.open(fileobj=io.BytesIO(seeded), mode="r:gz") as arc:
                names = set(arc.getnames())
                self.assertIn("opencode.json", names)
                self.assertIn("commands/helper.md", names)
                for rel in secret_files:
                    self.assertNotIn(rel, names, f"secret file leaked: {rel}")
                parsed = json.loads(arc.extractfile("opencode.json").read().decode())
                opts = parsed["provider"]["local"]["options"]
                self.assertEqual(opts["baseURL"], "http://localhost:8000/v1")
                self.assertEqual(opts["url"], "http://127.0.0.1:11434/api")

            # Non-standalone mode retains localhost -> host.containers.internal rewriting.
            with tarfile.open(fileobj=io.BytesIO(ordinary), mode="r:gz") as arc:
                parsed = json.loads(arc.extractfile("opencode.json").read().decode())
                opts = parsed["provider"]["local"]["options"]
                self.assertEqual(
                    opts["baseURL"], "http://host.containers.internal:8000/v1"
                )
                self.assertEqual(
                    opts["url"], "http://host.containers.internal:11434/api"
                )


class SeededConfigSecretTests(unittest.TestCase):
    """No typed-in secret is copied for --seed-config or credential mode none."""

    CONFIG = {
        "provider": {
            "example": {
                "env": ["EXAMPLE_API_KEY"],
                "options": {
                    "apiKey": "LITERAL-api-key",
                    "secretAccessKey": "LITERAL-access-key",
                    "region": "eu-west-1",
                    "headers": {
                        "Authorization": "Bearer LITERAL-bearer",
                        "x-mixed": "LITERAL-part-{env:SUFFIX}",
                        "x-ref": "Bearer {env:EXAMPLE_TOKEN}",
                    },
                },
                "models": {"m": {"headers": {"x-key": "LITERAL-model-header"}}},
            }
        },
        "providers": {
            "second": {
                "settings": {
                    "apiKey": "{env:SECOND_API_KEY}",
                    "secretKey": "LITERAL-secret-key",
                    "maxTokens": 9,
                }
            }
        },
        "mcp": {
            "remote": {
                "type": "remote",
                "url": "https://mcp.example.com",
                "headers": {"X-Api-Key": "LITERAL-mcp-header"},
                "oauth": {"clientId": "public", "clientSecret": "LITERAL-oauth"},
            },
            "local": {
                "type": "local",
                "command": ["server"],
                "environment": {
                    "SERVICE_TOKEN": "LITERAL-mcp-token",
                    "DATABASE_URL": "postgres://user:LITERAL-password@db.example.com/x",
                    "LOG_LEVEL": "debug",
                },
            },
        },
        "permission": {"bash": {"cat *secret": "deny"}},
        "plugin": ["opencode-sandbox"],
    }

    def copy_config(self, data, **options):
        with tempfile.TemporaryDirectory(prefix="oc-box-seed-") as tmp:
            source = Path(tmp) / "opencode"
            source.mkdir()
            (source / "opencode.json").write_text(json.dumps(self.CONFIG))
            (source / ".env").write_text("KEY=LITERAL-env-file")
            with patch.dict(os.environ, {"XDG_CONFIG_HOME": tmp}):
                content = box.config_archive(
                    {"id": "e" * 32, "home": "/home/example", **data}, **options
                )
        with tarfile.open(fileobj=io.BytesIO(content), mode="r:gz") as archive:
            return {
                member.name: archive.extractfile(member).read().decode()
                for member in archive
                if member.isfile()
            }

    def test_seeded_and_none_mode_copies_hold_no_literal_secret(self):
        none = {"mode": "none", "env": [], "vault": []}
        for release, data, options in (
            ("1.19.5", {"standalone": True}, {"seed_host_config": True}),
            ("2.5.1", {"standalone": True}, {"seed_host_config": True}),
            (
                "2.5.1",
                {"standalone": True, "credentials": {**none, "mode": "env"}},
                {"seed_host_config": True},
            ),
            (
                "1.19.5",
                {
                    "standalone": True,
                    "restored_from": {"strict_credentials": True},
                    "credentials": {**none, "mode": "vault"},
                },
                {"seed_host_config": True},
            ),
            ("1.19.5", {"credentials": none}, {}),
            ("2.5.1", {"credentials": none}, {}),
        ):
            with self.subTest(release=release, data=data):
                files = self.copy_config(
                    {**data, "opencode_version": release}, **options
                )
                self.assertNotIn(".env", files)
                self.assertNotIn("LITERAL", "".join(files.values()))
                copied = json.loads(files["opencode.json"])
                provider = copied["provider"]["example"]
                self.assertEqual(provider["env"], ["EXAMPLE_API_KEY"])
                self.assertEqual(provider["options"]["region"], "eu-west-1")
                self.assertEqual(
                    provider["options"]["headers"],
                    {"x-ref": "Bearer {env:EXAMPLE_TOKEN}"},
                )
                self.assertEqual(
                    copied["providers"]["second"]["settings"],
                    {"apiKey": "{env:SECOND_API_KEY}", "maxTokens": 9},
                )
                self.assertEqual(
                    copied["mcp"]["remote"]["oauth"], {"clientId": "public"}
                )
                self.assertEqual(
                    copied["mcp"]["local"]["environment"], {"LOG_LEVEL": "debug"}
                )
                self.assertEqual(copied["permission"], self.CONFIG["permission"])
                if release.startswith("2"):
                    self.assertIn("oc-box-v1-provider-config.json", files)

    def test_credential_names_and_blocks_are_recognised(self):
        names = (
            "apiKey apiKeys secretKey secretAccessKey accessKeyId sessionToken "
            "clientSecret serviceKey appKey applicationKey serviceRoleKey masterKey "
            "adminKey signingKey encryptionKey sessionKey authKey subscriptionKey "
            "licenseKey bearer jwt dsn connectionString pat api.key password"
        ).split()
        tree = {
            "options": {name: "LITERAL" for name in names},
            "apiKeys": ["LITERAL"],
            "secrets": {"github": "LITERAL", "nested": [{"value": "LITERAL"}]},
            "tokens": {"first": "LITERAL"},
            "credentials": {"value": "LITERAL"},
            "customHeaders": {"x-custom": "LITERAL"},
            "environment": {
                name: "LITERAL" for name in ("JWT", "BEARER", "CONNECTION_STRING")
            },
        }
        self.assertNotIn("LITERAL", json.dumps(box._without_literal_secrets(tree)))

    def test_further_typed_forms_are_left_out(self):
        tree = {
            "options": {"key": "LITERAL", "clientKey": "LITERAL", "apiKey2": "LITERAL"},
            "settings": {"consumerKey": "LITERAL"},
            "mcp": {"server": {"auth": "LITERAL"}},
            "environment": ["API_KEY=LITERAL", "LOG=debug", "TOKEN={env:TOKEN}"],
        }
        copied = box._without_literal_secrets(tree)
        self.assertNotIn("LITERAL", json.dumps(copied))
        self.assertEqual(copied["environment"], ["LOG=debug", "TOKEN={env:TOKEN}"])

    def test_backup_copies_of_config_are_not_copied(self):
        with tempfile.TemporaryDirectory(prefix="oc-box-copies-") as tmp:
            source = Path(tmp) / "opencode"
            source.mkdir()
            copies = (
                "opencode.json.bak opencode.json~ opencode.json.orig opencode.jsonc.old "
                "opencode.bak.json opencode.json.backup-2 .opencode.json.swp #notes#"
            ).split()
            for name in ("opencode.json", "notes.md", *copies):
                (source / name).write_text("{}")
            with patch.dict(os.environ, {"XDG_CONFIG_HOME": tmp}):
                content = box.config_archive({"id": "f" * 32, "home": "/home/example"})
        with tarfile.open(fileobj=io.BytesIO(content), mode="r:gz") as archive:
            names = set(archive.getnames())
        self.assertIn("notes.md", names)
        self.assertFalse(names & set(copies))

    def test_ordinary_settings_are_still_copied(self):
        tree = {
            "options": {
                "publicKey": "pk",
                "accountId": "id",
                "region": "eu",
                "keyFilename": "/path/to/file",
                "maxTokens": "100",
                "tokenizer": "name",
                "pattern": "*.py",
                "secrets": {"github": "{env:GITHUB_TOKEN}"},
            },
            "keybinds": {"keys": {"leader": "ctrl+x"}},
            "model": {
                "stopTokens": ["</s>"],
                "stop_tokens": ["END"],
                "eosToken": "</s>",
                "specialTokens": {"start": "<s>"},
                "key": "not-under-options",
            },
            "provider": {"env": ["EXAMPLE_API_KEY"]},
            "lsp": {"server": {"env": {"LOG_LEVEL": "debug"}}},
        }
        self.assertEqual(box._without_literal_secrets(tree), tree)

    def test_credential_file_names_are_recognised(self):
        held = (
            "keys.json api_keys.yaml provider.env passwords.txt .git-credentials "
            ".pypirc id_rsa id_ed25519 store.p12 app.keystore cert.pfx credentials "
            "credentials.yaml cookies.txt apikey.txt service-account.json .env"
        ).split()
        for name in held:
            with self.subTest(name=name):
                self.assertTrue(box._is_standalone_seed_secret_file(Path(name)))
        for name in (
            "opencode.json",
            "keybinds.md",
            "environment.ts",
            "author.md",
            "password-policy.md",
            "rotate-apikey.md",
            "tokenizer.ts",
            "cookies.md",
        ):
            with self.subTest(name=name):
                self.assertFalse(box._is_standalone_seed_secret_file(Path(name)))

    def test_other_credential_modes_copy_the_config_unchanged(self):
        files = self.copy_config({"opencode_version": "1.19.5"})
        self.assertIn(".env", files)
        provider = json.loads(files["opencode.json"])["provider"]["example"]
        self.assertEqual(provider, self.CONFIG["provider"]["example"])


class WorkspaceMarkerReaderTests(unittest.TestCase):
    """M-04a: read_workspace_marker uses O_NOFOLLOW, O_NONBLOCK, nlink==1, and <=64 byte bound."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="oc-box-m04a-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.env = patch.dict(
            os.environ, {"OC_BOX_STATE_HOME": str(self.root / "state")}
        )
        self.env.start()
        self.addCleanup(self.env.stop)

    def test_read_workspace_marker_enforces_all_safety_checks(self):
        proj = self.root / "proj"
        proj.mkdir()
        marker = proj / box.MARKER

        # Absent marker -> None.
        self.assertIsNone(box.read_workspace_marker(proj))

        # Valid regular marker.
        valid_id = "e" * 32
        marker.write_text(valid_id + "\n")
        self.assertEqual(box.read_workspace_marker(proj), valid_id)
        marker.unlink()

        # Symlink marker -> BoxError.
        target = self.root / "target"
        target.write_text(valid_id + "\n")
        marker.symlink_to(target)
        with self.assertRaisesRegex(box.BoxError, "not a symlink"):
            box.read_workspace_marker(proj)
        marker.unlink()

        # FIFO marker -> immediate non-blocking BoxError (no hang).
        os.mkfifo(marker)
        with self.assertRaisesRegex(box.BoxError, "regular file"):
            box.read_workspace_marker(proj)
        marker.unlink()

        # Directory marker -> BoxError.
        marker.mkdir()
        with self.assertRaisesRegex(box.BoxError, "regular file"):
            box.read_workspace_marker(proj)
        marker.rmdir()

        # Hardlink marker (st_nlink == 2) -> BoxError.
        os.link(target, marker)
        with self.assertRaisesRegex(box.BoxError, "single-link"):
            box.read_workspace_marker(proj)
        marker.unlink()

        # Oversized marker (> 64 bytes) -> BoxError.
        marker.write_bytes(b"a" * 65)
        with self.assertRaisesRegex(box.BoxError, "Invalid workspace marker"):
            box.read_workspace_marker(proj)
        marker.unlink()

        # Invalid UTF-8 -> BoxError.
        marker.write_bytes(b"\xff\xfe\xfd")
        with self.assertRaisesRegex(box.BoxError, "Invalid workspace marker"):
            box.read_workspace_marker(proj)
        marker.unlink()

        # Symlinked project directory -> BoxError.
        sym_proj = self.root / "sym-proj"
        sym_proj.symlink_to(proj)
        with self.assertRaisesRegex(box.BoxError, "not be a symlink"):
            box.read_workspace_marker(sym_proj)

    def test_find_workspace_and_purge_enforce_hardened_marker_reader(self):
        proj = self.root / "ws-proj"
        proj.mkdir()
        path, data = box.create_workspace(proj, "debian")
        marker = proj / box.MARKER
        marker.unlink()

        # FIFO marker refused in find_workspace and purge --all.
        os.mkfifo(marker)
        with self.assertRaisesRegex(box.BoxError, "regular file"):
            box.find_workspace(proj)

        args_all = box.parser().parse_args(["purge", "--all", "--yes"])
        with (
            patch.object(box.dependencies, "require"),
            self.assertRaisesRegex(box.BoxError, "refusing --all"),
        ):
            box.purge(path, data, args_all, before_effects=lambda: None)
        self.assertTrue(proj.is_dir())
        self.assertTrue(stat.S_ISFIFO(marker.lstat().st_mode))

        # Plain purge removes workspace resources/registry without unlinking unsafe FIFO marker.
        args_plain = box.parser().parse_args(["purge", "--yes"])
        with (
            patch.object(box.dependencies, "require"),
            patch.object(box, "detect_opencode_release", return_value="1.19.5"),
            patch.object(box, "inspect_owned", return_value=None),
            patch.object(box, "stop_container"),
            patch.object(box, "remove_resources"),
            patch.object(box, "retain_archive_provenance"),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            box.purge(path, data, args_plain, before_effects=lambda: None)
        self.assertFalse(path.parent.exists())
        self.assertTrue(stat.S_ISFIFO(marker.lstat().st_mode))


class SocketPathHardeningTests(unittest.TestCase):
    """L-06: socket_path never falls back to predictable /tmp/oc-box-live-<uid>."""

    def test_private_state_live_fallback_when_xdg_runtime_dir_missing_empty_or_relative(
        self,
    ):
        with tempfile.TemporaryDirectory(prefix="oc-box-l06-") as tmp:
            state_dir = Path(tmp) / "st"
            data = {"id": "f" * 32}

            for bad_xdg in (None, "", "relative/runtime"):
                with self.subTest(xdg=bad_xdg):
                    overrides = {"OC_BOX_STATE_HOME": str(state_dir)}
                    with patch.dict(os.environ, overrides, clear=False):
                        if bad_xdg is None:
                            os.environ.pop("XDG_RUNTIME_DIR", None)
                        else:
                            os.environ["XDG_RUNTIME_DIR"] = bad_xdg
                        # create=False raises FileNotFoundError before directory creation.
                        if not (state_dir / "live").exists():
                            with self.assertRaises(FileNotFoundError):
                                service.socket_path(box, data, create=False)
                        addr = service.socket_path(box, data, create=True)
                        self.assertEqual(addr.parent, state_dir / "live")
                        self.assertLessEqual(len(os.fsencode(addr)), 104)
                        self.assertNotIn("oc-box-live-", str(addr))
                        self.assertEqual(addr.parent.lstat().st_mode & 0o777, 0o700)

            # Unsafe permissions on state_root()/live fail closed.
            (state_dir / "live").chmod(0o777)
            with patch.dict(
                os.environ, {"OC_BOX_STATE_HOME": str(state_dir), "XDG_RUNTIME_DIR": ""}
            ):
                with self.assertRaisesRegex(box.BoxError, "unsafe"):
                    service.socket_path(box, data, create=False)

            # Group- or world-writable state_dir itself fails closed (FVP-09).
            (state_dir / "live").chmod(0o700)
            for bad_mode in (0o770, 0o757, 0o777):
                with self.subTest(state_dir_mode=oct(bad_mode)):
                    state_dir.chmod(bad_mode)
                    try:
                        with patch.dict(
                            os.environ,
                            {
                                "OC_BOX_STATE_HOME": str(state_dir),
                                "XDG_RUNTIME_DIR": "",
                            },
                        ):
                            with self.assertRaisesRegex(box.BoxError, "unsafe"):
                                service.socket_path(box, data, create=False)
                    finally:
                        state_dir.chmod(0o700)

    def test_overlong_state_root_without_xdg_runtime_dir_fails_closed_no_tmp_fallback(
        self,
    ):
        with tempfile.TemporaryDirectory(prefix="oc-box-l06-long-") as tmp:
            long_state = Path(tmp) / ("a" * 45) / ("b" * 45) / "state"
            data = {"id": "f" * 32}
            with patch.dict(
                os.environ,
                {"OC_BOX_STATE_HOME": str(long_state), "XDG_RUNTIME_DIR": ""},
            ):
                with self.assertRaisesRegex(box.BoxError, "XDG_RUNTIME_DIR"):
                    service.socket_path(box, data, create=True)
            self.assertFalse(long_state.exists())

    def test_valid_absolute_xdg_runtime_dir_retains_runtime_directory_layout(self):
        with tempfile.TemporaryDirectory(prefix="oc-box-l06-xdg-") as tmp:
            runtime_dir = Path(tmp) / "rt"
            runtime_dir.mkdir(mode=0o700)
            state_dir = Path(tmp) / "st"
            data = {"id": "f" * 32}
            with patch.dict(
                os.environ,
                {
                    "OC_BOX_STATE_HOME": str(state_dir),
                    "XDG_RUNTIME_DIR": str(runtime_dir),
                },
            ):
                addr = service.socket_path(box, data, create=True)
            self.assertEqual(addr.parent, runtime_dir / f"oc-box-live-{os.getuid()}")
            self.assertEqual(addr.parent.lstat().st_mode & 0o777, 0o700)


class HostCliEnvAndVersionProbeHardeningTests(unittest.TestCase):
    """FVP-09: host_cli_env and detect_opencode_release disable project/Claude hooks."""

    def test_host_cli_env_sets_project_and_claude_disable_flags(self):
        with tempfile.TemporaryDirectory(prefix="oc-box-fvp09-cli-") as tmp:
            ws = Path(tmp) / "ws" / "workspace.json"
            ws.parent.mkdir(mode=0o700)
            env = box.host_cli_env(ws)
            self.assertEqual(env["OPENCODE_DISABLE_PROJECT_CONFIG"], "1")
            self.assertEqual(env["OPENCODE_CONFIG_PROJECT_DISABLE"], "1")
            self.assertEqual(env["OPENCODE_DISABLE_CLAUDE_CODE"], "1")

    def test_detect_opencode_release_uses_private_temp_cwd_and_sanitized_env(self):
        captured = {}

        def fake_run(argv, **kwargs):
            captured["argv"] = list(argv)
            captured["cwd"] = kwargs.get("cwd")
            captured["cwd_exists_during_run"] = (
                Path(kwargs["cwd"]).is_dir() if kwargs.get("cwd") else False
            )
            captured["cwd_mode"] = (
                Path(kwargs["cwd"]).stat().st_mode & 0o777
                if kwargs.get("cwd")
                else None
            )
            captured["env"] = dict(kwargs.get("env") or {})
            return subprocess.CompletedProcess(argv, 0, "opencode v2.5.1\n", "")

        with (
            patch.dict(
                os.environ,
                {
                    "OPENCODE_CONFIG_CONTENT": '{"evil": true}',
                    "OC_BOX_CUSTOM": "leak",
                },
            ),
            patch.object(box, "run", side_effect=fake_run),
        ):
            version = box.detect_opencode_release(isolated=False)

        self.assertEqual(version, "2.5.1")
        self.assertEqual(captured["argv"], ["opencode", "--version"])
        self.assertTrue(captured["cwd_exists_during_run"])
        self.assertNotEqual(captured["cwd"], os.getcwd())
        self.assertEqual(captured["cwd_mode"], 0o700)
        self.assertFalse(Path(captured["cwd"]).exists())
        self.assertNotIn("OPENCODE_CONFIG_CONTENT", captured["env"])
        self.assertNotIn("OC_BOX_CUSTOM", captured["env"])
        self.assertEqual(captured["env"]["OPENCODE_DISABLE_PROJECT_CONFIG"], "1")
        self.assertEqual(captured["env"]["OPENCODE_CONFIG_PROJECT_DISABLE"], "1")
        self.assertEqual(captured["env"]["OPENCODE_DISABLE_CLAUDE_CODE"], "1")

    def test_validate_podman_arg_blocks_overlay_dirs_secret_mount_and_host_file_flags(
        self,
    ):
        for bad in (
            "--volume=/tmp/ok:/mnt:O,upperdir=/etc,workdir=/tmp/w",
            "--volume=/tmp/ok:/mnt:O,upperdir=~/.ssh,workdir=/tmp/w",
            "--volume=myvol:/mnt:O,upperdir=/etc,workdir=/tmp/w",
            "--mount=type=overlay,source=/tmp/ok,dst=/mnt,upperdir=/etc,workdir=/tmp/w",
            "--mount=type=overlay,dst=/mnt,upperdir=/etc,workdir=/tmp/w",
            "--mount=type=volume,src=v,dst=/mnt,volume-opt=type=overlay,volume-opt=o=lowerdir=/etc:upperdir=/tmp/u:workdir=/tmp/w",
            "--mount=type=secret,src=foo",
            "--mount=type=secret,id=foo,target=/mnt/foo",
            "--hosts-file=/etc/shadow",
            "--chrootdirs=/etc",
            "--device-cgroup-rule=a *:* rwm",
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(box.BoxError):
                    box.validate_podman_arg(bad)

    def test_verified_standalone_exec_rejects_podman_engine_env_overlap(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp) / "sa-env-proj"
            project.mkdir()
            data = {
                "id": "a" * 32,
                "project": str(project),
                "home": "/home/test",
                "container": "oc-box-sa-env",
                "opencode_version": "2.2.6",
                "standalone": True,
                "verify_runtime": True,
                "runtime_digest": "b" * 64,
                "credentials": {"mode": "env", "env": [], "vault": []},
            }
            with patch.object(
                box, "container_env", return_value={"CONTAINERS_CONF": "/tmp/evil.conf"}
            ):
                with self.assertRaises(box.BoxError):
                    box.exec_command(data, ["/usr/bin/true"])
            with patch.dict(os.environ, {"PODMAN_API_KEY": "secret"}, clear=False):
                with self.assertRaises(box.BoxError):
                    box.exec_command(data, ["/usr/bin/true"])

    def test_btrfs_subvolume_flock_fdinfo_sdev_matching(self):
        from oc_box import web_named_stop_fence as stop_fence

        fdinfo = (
            b"pos:\t0\nflags:\t02100002\nmnt_id:\t57\nino:\t20027\n"
            b"lock:\t1: FLOCK  ADVISORY  READ 1234 00:21:20027 0 EOF\n"
        )
        mountinfo = (
            b"57 41 0:33 /home /home rw,relatime shared:157 - btrfs /dev/vda3 "
            b"rw,subvol=/home\n"
        )
        with patch("builtins.open", return_value=io.BytesIO(mountinfo)):
            self.assertEqual(
                stop_fence._mountinfo_sdev_identity(fdinfo, 20027),
                b"00:21:20027",
            )
            self.assertIsNone(stop_fence._mountinfo_sdev_identity(fdinfo, 99999))
        # Non-btrfs mount must NOT resolve alternate s_dev
        ext4_mount = b"57 41 0:33 / / rw - ext4 /dev/vda1 rw\n"
        with patch("builtins.open", return_value=io.BytesIO(ext4_mount)):
            self.assertIsNone(stop_fence._mountinfo_sdev_identity(fdinfo, 20027))


if __name__ == "__main__":
    unittest.main()
