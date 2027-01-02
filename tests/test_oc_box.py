import argparse
import errno
import contextlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import signal
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from unittest.mock import patch
from oc_box import oc_box as box

APP = Path(__file__).resolve().parents[1]


class DurableStateTests(unittest.TestCase):
    """A crash must not leave a workspace's record or checkpoint empty."""

    def test_the_registry_and_sync_checkpoints_reach_the_disk(self):
        with tempfile.TemporaryDirectory() as temporary:
            for name, expected in (
                ("workspace.json", 2),
                ("sessions-v2.json", 2),
                ("sessions.json", 2),
                ("resource-pressure.json", 0),
            ):
                path = Path(temporary) / name
                with (
                    self.subTest(name=name),
                    patch.object(box.os, "fsync", wraps=os.fsync) as fsync,
                ):
                    box.atomic_json(path, {"saved": True})
                    # The file before the rename, and its folder after it.
                    self.assertEqual(fsync.call_count, expected)
                    self.assertEqual(box.read_json(path), {"saved": True})

    def test_a_folder_that_cannot_be_synced_does_not_fail_a_state_write(self):
        real = os.fsync

        def files_only(descriptor):
            if stat.S_ISDIR(os.fstat(descriptor).st_mode):
                raise OSError(errno.EINVAL, "Invalid argument")
            real(descriptor)

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "real").mkdir()
            (root / "linked").symlink_to(root / "real")
            box.atomic_json(root / "linked" / "workspace.json", {"saved": 1})
            self.assertEqual(
                box.read_json(root / "real" / "workspace.json"), {"saved": 1}
            )
            with patch.object(box.os, "fsync", side_effect=files_only):
                box.atomic_json(root / "real" / "workspace.json", {"saved": 2})
                self.assertEqual(
                    box.read_json(root / "real" / "workspace.json"), {"saved": 2}
                )
                # A caller that asks for durability still needs all of it.
                with self.assertRaises(OSError):
                    box.atomic_json(
                        root / "real" / "workspace.json", {}, durable=True
                    )


class WorkspaceTests(unittest.TestCase):
    def setUp(self):
        prerequisites = patch.object(box.dependencies, "require")
        prerequisites.start()
        self.addCleanup(prerequisites.stop)
        release = patch.object(box, "detect_opencode_release", return_value="1.19.5")
        release.start()
        self.addCleanup(release.stop)
        self.tmp = tempfile.TemporaryDirectory(prefix="oc-box-test-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.project = self.root / "project with spaces"
        self.project.mkdir()
        self.env = patch.dict(
            os.environ,
            {
                "OC_BOX_STATE_HOME": str(self.root / "state"),
                "XDG_CONFIG_HOME": str(self.root / "config"),
            },
        )
        self.env.start()
        self.addCleanup(self.env.stop)
        self.path, self.data = box.create_workspace(self.project, "tumbleweed")

    def test_default_and_aliases(self):
        release = self.root / "os-release"
        release.write_text('ID="opensuse-tumbleweed"\n')
        self.assertEqual(box.host_default(release), "tumbleweed")
        self.assertEqual(box.distro_name("opensuse"), "tumbleweed")
        with self.assertRaises(box.BoxError):
            box.distro_name("ubuntu; touch /host")

    def test_list_shows_latest_recorded_container_session_without_podman(self):
        cases = (
            (None, "none"),
            ({"sessions": [], "last": None}, "none"),
            (
                {
                    "sessions": ["ses_old", "ses_latest"],
                    "last": "ses_latest",
                    "host_sessions": {"ses_latest": "ses_host_archive"},
                },
                "ses_latest",
            ),
        )
        for saved, expected in cases:
            with self.subTest(saved=saved):
                box.session_file(self.path).unlink(missing_ok=True)
                if saved is not None:
                    box.atomic_json(box.session_file(self.path), saved)
                output = io.StringIO()
                with patch("sys.stdout", output), patch.object(box, "podman") as podman:
                    self.assertEqual(box.main(["list"]), 0)
                self.assertIn(self.data["id"], output.getvalue())
                self.assertIn(str(self.project), output.getvalue())
                lines = output.getvalue().splitlines()
                self.assertEqual(
                    re.split(r" {2,}", lines[0].strip()),
                    ["WORKSPACE ID", "DISTRO", "PROJECT", "STATUS", "SESSION ID"],
                )
                self.assertEqual(
                    re.split(r" {2,}", lines[1].strip()),
                    [
                        self.data["id"],
                        "tumbleweed",
                        str(self.project),
                        "present",
                        expected,
                    ],
                )
                self.assertNotIn("ses_host_archive", output.getvalue())
                podman.assert_not_called()

    def test_a_failed_creation_leaves_no_marker_behind(self):
        fresh = self.root / "new project"
        fresh.mkdir()
        real = os.fsync

        def full_disk(descriptor):
            if os.readlink(f"/proc/self/fd/{descriptor}").endswith(box.MARKER):
                raise OSError(errno.ENOSPC, "No space left on device")
            real(descriptor)

        with (
            patch.object(box.os, "fsync", side_effect=full_disk),
            self.assertRaises(OSError),
        ):
            box.create_workspace(fresh, "ubuntu")
        self.assertFalse((fresh / box.MARKER).exists())
        self.assertEqual(box.registered_projects(fresh), [])
        box.create_workspace(fresh, "ubuntu")

    def test_a_failed_creation_keeps_a_marker_it_did_not_write(self):
        fresh = self.root / "new project"
        fresh.mkdir()
        (fresh / box.MARKER).write_text("somebody else's\n")
        with self.assertRaises(FileExistsError):
            box.create_workspace(fresh, "ubuntu")
        self.assertEqual((fresh / box.MARKER).read_text(), "somebody else's\n")

    def damaged_workspace(self):
        """A second workspace whose record a crash left empty."""
        other = self.root / "damaged project"
        other.mkdir()
        path, data = box.create_workspace(other, "ubuntu")
        path.write_text("")
        return other, path, data["id"]

    def test_a_damaged_record_does_not_stop_list(self):
        _, path, ident = self.damaged_workspace()
        output, errors = io.StringIO(), io.StringIO()
        with (
            patch("sys.stdout", output),
            patch("sys.stderr", errors),
            patch.object(box, "podman"),
        ):
            self.assertEqual(box.main(["list"]), 0)
        self.assertIn(self.data["id"], output.getvalue())
        self.assertRegex(output.getvalue(), ident + r".*damaged record")
        self.assertIn(str(path), errors.getvalue())

    def test_a_damaged_record_does_not_stop_status_for_the_others(self):
        _, path, _ = self.damaged_workspace()
        errors = io.StringIO()
        with (
            patch("sys.stdout", io.StringIO()),
            patch("sys.stderr", errors),
            patch.object(box, "check_backend"),
            patch("oc_box.status_report.collect_reports") as collect,
            patch("oc_box.status_report.print_report"),
        ):
            self.assertEqual(box.main(["status"]), 0)
        self.assertEqual(
            [data["id"] for _, data in collect.call_args.args[0]], [self.data["id"]]
        )
        self.assertIn(str(path), errors.getvalue())

    def test_a_damaged_record_does_not_stop_a_new_workspace(self):
        _, path, _ = self.damaged_workspace()
        fresh = self.root / "new project"
        fresh.mkdir()
        errors = io.StringIO()
        with patch("sys.stderr", errors):
            self.assertEqual(box.find_workspace(fresh), (None, None))
        self.assertIn(str(path), errors.getvalue())

    def test_the_damaged_workspace_itself_is_still_refused(self):
        other, path, _ = self.damaged_workspace()
        with self.assertRaisesRegex(box.BoxError, "Cannot read") as raised:
            box.find_workspace(other)
        self.assertIn("record is damaged", str(raised.exception))
        self.assertEqual(path.read_text(), "")

    def test_a_killed_command_says_so(self):
        with self.assertRaisesRegex(box.BoxError, r"exit 137: the process was killed"):
            box.run(["sh", "-c", "exit 137"])
        with self.assertRaisesRegex(box.BoxError, r"failed \(exit 1\)$"):
            box.run(["sh", "-c", "exit 1"])

    def test_list_aligns_columns_for_different_path_lengths_and_missing_directories(
        self,
    ):
        other = self.root / "a much longer project directory"
        other.mkdir()
        other_path, other_data = box.create_workspace(other, "ubuntu")
        (other / box.MARKER).unlink()
        other.rmdir()
        box.atomic_json(
            box.session_file(other_path),
            {"last": "ses_latest", "sessions": ["ses_latest"]},
        )
        output = io.StringIO()
        with patch("sys.stdout", output), patch.object(box, "podman") as podman:
            self.assertEqual(box.main(["list"]), 0)
        lines = output.getvalue().splitlines()
        positions = [
            lines[0].index(header)
            for header in ("WORKSPACE ID", "DISTRO", "PROJECT", "STATUS", "SESSION ID")
        ]
        expected = {
            self.data["id"]: ("tumbleweed", str(self.project), "present", "none"),
            other_data["id"]: ("ubuntu", str(other), "missing directory", "ses_latest"),
        }
        self.assertEqual(len(lines), 3)
        for line in lines[1:]:
            ident = line[: positions[1]].strip()
            values = [ident, *expected[ident]]
            for position, value in zip(positions, values):
                self.assertEqual(line[position : position + len(value)], value)
            self.assertEqual(line, line.rstrip())
        podman.assert_not_called()

    def test_empty_list_still_shows_headers(self):
        output = io.StringIO()
        with (
            patch("sys.stdout", output),
            patch.object(box, "workspace_paths", return_value=[]),
            patch.object(box, "podman") as podman,
        ):
            self.assertEqual(box.main(["list"]), 0)
        self.assertEqual(
            re.split(r" {2,}", output.getvalue().strip()),
            ["WORKSPACE ID", "DISTRO", "PROJECT", "STATUS", "SESSION ID"],
        )
        podman.assert_not_called()

    def controller_fixture(self, controllers):
        root = self.root / "cgroup"
        service = (
            root / "user.slice/user-1000.slice/user@1000.service/cgroup.controllers"
        )
        service.parent.mkdir(parents=True)
        service.write_text(controllers + "\n")
        return root

    def test_suse_missing_delegation_fails_before_container_start(self):
        root = self.controller_fixture("pids")
        checker = box.check_resource_controllers
        with (
            patch.object(
                box,
                "check_resource_controllers",
                side_effect=lambda data: checker(data, cgroup_root=root, uid=1000),
            ),
            patch.object(box, "inspect_owned") as inspect,
        ):
            with self.assertRaisesRegex(
                box.BoxError, "missing delegated cgroup controllers"
            ):
                box.start_container(self.path, self.data)
        inspect.assert_not_called()

    def test_kernel_support_does_not_substitute_for_user_delegation(self):
        root = self.controller_fixture("pids")
        (root / "cgroup.controllers").write_text("cpu memory pids\n")
        with self.assertRaisesRegex(
            box.BoxError, "missing delegated cgroup controllers: cpu, memory"
        ) as raised:
            box.check_resource_controllers(self.data, cgroup_root=root, uid=1000)
        self.assertIn("90-oc-box-delegate.conf", str(raised.exception))
        self.assertIn("no reset/purge", str(raised.exception))

    def test_delegated_controllers_allow_existing_limits(self):
        root = self.controller_fixture("cpuset cpu io memory pids")
        box.check_resource_controllers(self.data, cgroup_root=root, uid=1000)

    def test_non_systemd_layout_uses_podman_effective_controllers(self):
        result = subprocess.CompletedProcess([], 0, '["cpu", "memory", "pids"]', "")
        with patch.object(box, "podman", return_value=result) as podman:
            box.check_resource_controllers(
                self.data, cgroup_root=self.root / "missing", uid=1000
            )
        self.assertIn("{{json .Host.CgroupControllers}}", podman.call_args.args)

    def test_copied_and_replaced_directory_identity(self):
        other = self.root / "other"
        other.mkdir()
        (other / box.MARKER).write_text(self.data["id"])
        with self.assertRaisesRegex(box.BoxError, "another directory"):
            box.find_workspace(other)
        self.project.rename(self.root / "old")
        self.project.mkdir()
        with self.assertRaisesRegex(box.BoxError, "Refusing to create a duplicate"):
            box.find_workspace(self.project)
        (self.project / box.MARKER).write_text(self.data["id"])
        with self.assertRaisesRegex(box.BoxError, "replaced"):
            box.find_workspace(self.project)

    def test_config_preserves_mcp_lsp_formatter_and_plugins(self):
        config = Path(os.environ["XDG_CONFIG_HOME"]) / "opencode"
        config.mkdir(parents=True)
        original = {
            "mcp": {
                "search": {
                    "type": "local",
                    "command": ["/usr/bin/uvx", "duckduckgo-mcp-server"],
                }
            },
            "lsp": {"custom": {"command": ["server"], "extensions": [".py"]}},
            "formatter": {
                "custom": {"command": ["format", "$FILE"], "extensions": [".py"]}
            },
            "plugin": ["opencode-sandbox", "some-auth-plugin"],
            "provider": {
                "local": {"options": {"baseURL": "http://localhost:13305/api/v1"}}
            },
        }
        (config / "opencode.jsonc").write_text(json.dumps(original))
        (config / "plugins").mkdir()
        (config / "plugins/my-plugin.ts").write_text("export default async () => ({})")
        with tarfile.open(
            fileobj=io.BytesIO(box.config_archive(self.data)), mode="r:gz"
        ) as archive:
            copied = json.load(archive.extractfile("opencode.jsonc"))
            self.assertIn("plugins/my-plugin.ts", archive.getnames())
        for key in ("mcp", "lsp", "formatter", "plugin"):
            if key == "mcp":
                self.assertEqual(
                    copied[key]["search"]["command"], original[key]["search"]["command"]
                )
                self.assertEqual(copied[key]["search"]["timeout"], 120000)
            else:
                self.assertEqual(copied[key], original[key])
        self.assertEqual(
            copied["provider"]["local"]["options"]["baseURL"],
            "http://host.containers.internal:13305/api/v1",
        )
        self.assertTrue(copied["lsp"])
        self.assertEqual(json.loads((config / "opencode.jsonc").read_text()), original)

    def test_container_env_passes_mcp_credentials_not_host_sockets(self):
        with patch.dict(
            os.environ,
            {
                "BRAVE_API_KEY": "test-key",
                "OPENCODE_AUTH_CONTENT": '{"secret":"host-auth"}',
                "SSH_AUTH_SOCK": "/host/ssh",
                "DOCKER_HOST": "unix:///host/docker",
                "HTTP_PROXY": "http://localhost:3128",
            },
        ):
            env = box.container_env(self.data)
        self.assertEqual(env["BRAVE_API_KEY"], "test-key")
        self.assertEqual(env["OPENCODE_DISABLE_SANDBOX"], "1")
        self.assertEqual(
            json.loads(env["OPENCODE_CONFIG_CONTENT"]), box.container_build_config()
        )
        for key in (
            "SSH_AUTH_SOCK",
            "DOCKER_HOST",
            "HTTP_PROXY",
            "OPENCODE_AUTH_CONTENT",
        ):
            self.assertNotIn(key, env)

    def test_an_empty_or_relative_config_home_never_reads_the_project(self):
        home = self.root / "home"
        chosen = home / ".config"
        (chosen / "oc-box").mkdir(parents=True)
        (chosen / "oc-box/config.json").write_text('{"pass_env":["CHOSEN"]}')
        (chosen / "opencode").mkdir()
        (chosen / "opencode/opencode.json").write_text('{"model":"chosen/model"}')
        # The same names a container can create in its project folder.
        for base in (self.project, self.project / "relative"):
            (base / "oc-box").mkdir(parents=True)
            (base / "oc-box/config.json").write_text('{"pass_env":["PLANTED"]}')
            (base / "opencode").mkdir()
            (base / "opencode/opencode.json").write_text('{"model":"planted/model"}')
        data = {**self.data, "credentials": {"mode": "env", "env": [], "vault": []}}
        previous = os.getcwd()
        self.addCleanup(os.chdir, previous)
        os.chdir(self.project)
        for setting in ("", ".", "relative"):
            with (
                self.subTest(setting=setting),
                patch.dict(
                    os.environ,
                    {
                        "HOME": str(home),
                        "XDG_CONFIG_HOME": setting,
                        "CHOSEN": "chosen-value",
                        "PLANTED": "host-value",
                    },
                ),
            ):
                env = box.container_env(data)
                self.assertEqual(env.get("CHOSEN"), "chosen-value")
                self.assertNotIn("PLANTED", env)
                with tarfile.open(
                    fileobj=io.BytesIO(box.config_archive(data)), mode="r:gz"
                ) as archive:
                    copied = json.load(archive.extractfile("opencode.json"))
                self.assertEqual(copied["model"], "chosen/model")

    def test_container_binds_only_project_and_private_named_home(self):
        calls = []

        def fake(*args, **kwargs):
            calls.append(args)
            if args[:2] == ("volume", "exists"):
                return subprocess.CompletedProcess([], 1, "", "")
            if args[:2] == ("volume", "inspect"):
                return subprocess.CompletedProcess(
                    [], 0, json.dumps([{"Labels": {box.LABEL: self.data["id"]}}]), ""
                )
            return subprocess.CompletedProcess([], 0, "", "")

        with patch.object(box, "podman", side_effect=fake):
            box.create_container(self.path, self.data)
        command = next(call for call in calls if call[0] == "create")
        volumes = [
            command[i + 1] for i, item in enumerate(command) if item == "--volume"
        ]
        self.assertEqual(len(volumes), 2)
        self.assertIn(
            f"{self.project}:{self.project}:rw,z,rprivate,nosuid,nodev", volumes
        )
        self.assertIn(f"{self.data['home_volume']}:{self.data['home']}:rw", volumes)
        self.assertNotIn("--privileged", command)
        self.assertNotIn(f"{Path.home()}:{Path.home()}:rw", volumes)

    def test_local_addresses_are_rewritten_with_or_without_user_information(self):
        for value, expected in (
            ("http://127.0.0.1:1", "http://host.containers.internal:1"),
            ("http://u:p@127.0.0.1:1", "http://u:p@host.containers.internal:1"),
            ("https://u@localhost/x", "https://u@host.containers.internal/x"),
            ("http://u:p%40q@[::1]:1/", "http://u:p%40q@host.containers.internal:1/"),
            ("http://u:p@q@localhost", "http://u:p@q@host.containers.internal"),
            ("socks5h://u:p@localhost:1", "socks5h://u:p@host.containers.internal:1"),
            ("socks://localhost:1", "socks://host.containers.internal:1"),
            ("HTTP://LOCALHOST:1", "HTTP://host.containers.internal:1"),
        ):
            with self.subTest(value=value):
                self.assertEqual(box.rewrite_localhost(value), expected)
        for value in (
            "http://localhost@example.com",
            "http://u@localhost.example.com",
            "http://example.com/?next=a@localhost",
            "localhost,127.0.0.1",
        ):
            with self.subTest(value=value):
                self.assertEqual(box.rewrite_localhost(value), value)

    def test_a_proxy_without_a_scheme_is_mapped_too(self):
        settings = Path(os.environ["XDG_CONFIG_HOME"]) / "oc-box/config.json"
        settings.parent.mkdir(parents=True)
        settings.write_text('{"pass_env":["HTTPS_PROXY","NO_PROXY","OTHER"]}')
        with patch.dict(
            os.environ,
            {
                "HTTPS_PROXY": "u:p@localhost:3128",
                "NO_PROXY": "localhost",
                "OTHER": "localhost:1",
            },
        ):
            env = box.container_env(self.data)
        self.assertEqual(env["HTTPS_PROXY"], "u:p@host.containers.internal:3128")
        self.assertEqual((env["NO_PROXY"], env["OTHER"]), ("localhost", "localhost:1"))

    def test_new_containers_do_not_inherit_host_proxies(self):
        for extra in ({}, {"restored_from": "a" * 12}):
            args = box.container_create_args({**self.data, **extra}, self.project)
            self.assertEqual(args.count("--http-proxy=false"), 1)
        # Podman takes the last value, so an explicit argument still opts in.
        args = box.container_create_args(
            {**self.data, "podman_args": ["--http-proxy"]}, self.project
        )
        self.assertLess(args.index("--http-proxy=false"), args.index("--http-proxy"))

    def test_only_listed_proxies_reach_the_container_and_its_setup(self):
        settings = Path(os.environ["XDG_CONFIG_HOME"]) / "oc-box/config.json"
        settings.parent.mkdir(parents=True)
        proxy = "http://user:synthetic@127.0.0.1:3128"
        mapped = "http://user:synthetic@host.containers.internal:3128"
        host = {"HTTPS_PROXY": proxy, "http_proxy": proxy, "NO_PROXY": "example.com"}
        for listed in ([], ["HTTPS_PROXY", "http_proxy"]):
            settings.write_text(json.dumps({"pass_env": listed}))
            with (
                self.subTest(listed=listed),
                patch.dict(os.environ, host),
                patch.object(box, "podman") as podman,
            ):
                env = box.container_env(self.data)
                box.install_baseline(self.data)
                expected = {name: mapped for name in listed}
                self.assertEqual(
                    {key: env[key] for key in box._PROXY_NAMES & env.keys()},
                    expected,
                )
                self.assertEqual(len(podman.call_args_list), 2)
                for call in podman.call_args_list:
                    self.assertNotIn("synthetic", " ".join(call.args))
                    names = [
                        call.args[index + 1]
                        for index, part in enumerate(call.args)
                        if part == "--env" and "=" not in call.args[index + 1]
                    ]
                    self.assertEqual(sorted(names), sorted(listed))
                    for name, value in expected.items():
                        self.assertEqual(call.kwargs["env"][name], value)

    def test_session_data_from_the_container_is_captured_up_to_a_limit(self):
        # A container can answer with output that never ends.
        flood = [
            sys.executable,
            "-c",
            "import sys\nwhile True: sys.stdout.buffer.write(b'x' * 65536)",
        ]
        v2 = {**self.data, "opencode_version": "2.5.1"}
        routes = {
            "v2 export": lambda: box.run_v2_history(v2, "export", session="ses_one"),
            "v2 listing": lambda: box.list_container_sessions(v2),
            "v1 export": lambda: box.export_container_session(self.data, "ses_one"),
            "v1 listing": lambda: box.list_container_sessions(self.data),
        }
        for name, route in routes.items():
            with (
                self.subTest(route=name),
                patch.object(box, "exec_command", return_value=flood),
                patch.object(
                    box.opencode_v2_io,
                    "history_worker_payload_limit",
                    return_value=1024 * 1024,
                ),
            ):
                with self.assertRaisesRegex(
                    box.BoxError, "exceeds oc-box's size limit"
                ) as raised:
                    route()
                # A sync skips one oversized session, never an oversized listing.
                self.assertEqual(
                    getattr(raised.exception, "history_session_oversized", False),
                    name.endswith("export"),
                )

    def test_limited_capture_keeps_ordinary_results_and_timeouts(self):
        program = (
            "import sys; sys.stdout.write(sys.stdin.read() + 'out');"
            " sys.stderr.write('err'); sys.exit(3)"
        )
        result = box.run(
            [sys.executable, "-c", program],
            input="in-",
            capture=True,
            check=False,
            timeout=30,
            output_limit=6,
        )
        self.assertEqual(
            (result.returncode, result.stdout, result.stderr), (3, "in-out", "err")
        )
        with self.assertRaises(box.BoxError) as raised:
            box.run(
                [sys.executable, "-c", "import time; time.sleep(30)"],
                capture=True,
                timeout=0.2,
                output_limit=6,
            )
        self.assertIsInstance(raised.exception.__cause__, subprocess.TimeoutExpired)

    def test_unreadable_project_is_reported_before_opencode_starts(self):
        self.data["ready"] = True
        info = {
            "State": {"Running": True},
            "Mounts": [
                {"Source": self.data["project"], "Destination": self.data["project"]}
            ],
        }
        denied = subprocess.CompletedProcess([], 1, "", "Permission denied")
        with (
            patch.object(box, "check_resource_controllers"),
            patch.object(box, "inspect_owned", return_value=info),
            patch.object(box, "podman", return_value=denied),
        ):
            with self.assertRaisesRegex(box.BoxError, "chcon -R -t container_file_t"):
                box.start_container(self.path, self.data)

    def test_plugin_dependency_preparation_runs_only_on_cold_sync(self):
        for reused in (False, True):
            with (
                self.subTest(reused=reused),
                patch.dict(
                    os.environ, {"XDG_DATA_HOME": str(self.root / "empty-data")}
                ),
            ):
                message = (
                    b"Reusing container plugin dependencies.\n"
                    if reused
                    else b"Plugin dependencies will be resolved by OpenCode if needed.\n"
                )
                result = subprocess.CompletedProcess([], 0, message, b"")
                with (
                    patch.object(box, "ensure_opencode_version"),
                    patch.object(box, "config_archive", return_value=b"archive"),
                    patch.object(box.subprocess, "run", return_value=result),
                    patch.object(box, "run") as run,
                ):
                    box.prepare_runtime(self.path, self.data, "1.19.5")
                if reused:
                    run.assert_not_called()
                else:
                    self.assertEqual(
                        run.call_args.args[0][-4:],
                        [box.CONTAINER_OPENCODE, "debug", "agent", "build"],
                    )
                    self.assertEqual(run.call_args.kwargs["timeout"], 180)

    def test_exec_runs_native_opencode_in_container(self):
        command = box.exec_command(
            self.data, ["opencode", self.data["project"], "--session", "ses_test"]
        )
        self.assertEqual(command[:3], ["podman", "exec", "-i"])
        self.assertEqual(
            command[-5:],
            [
                self.data["container"],
                "opencode",
                self.data["project"],
                "--session",
                "ses_test",
            ],
        )

    def test_forwarded_credentials_never_appear_in_process_arguments(self):
        with patch.dict(
            os.environ, {"PERSONAL_GITHUB_TOKEN": "synthetic-credential-for-argv-test"}
        ):
            command = box.exec_command(self.data, ["opencode", "--version"])
        self.assertIn("PERSONAL_GITHUB_TOKEN", command)
        self.assertNotIn("synthetic-credential-for-argv-test", " ".join(command))
        self.assertEqual(
            command.environment["PERSONAL_GITHUB_TOKEN"],
            "synthetic-credential-for-argv-test",
        )
        self.assertIn("HOME=" + self.data["home"], command)
        self.assertEqual(
            command.environment["LEMONADE_BASE_URL"],
            "http://host.containers.internal:13305/api/v1",
        )
        completed = subprocess.CompletedProcess([], 0, "", "")
        with patch.object(box.subprocess, "run", return_value=completed) as execute:
            box.run(command)
        self.assertEqual(
            execute.call_args.kwargs["env"]["PERSONAL_GITHUB_TOKEN"],
            "synthetic-credential-for-argv-test",
        )

    def test_container_settings_do_not_change_host_podman_storage_environment(self):
        host = {
            "HOME": "/host/home",
            "XDG_DATA_HOME": "/host/podman-data",
            "XDG_CONFIG_HOME": "/host/config",
        }
        with patch.dict(os.environ, host):
            command = box.exec_command(self.data, ["opencode", "--version"])
        for key, value in host.items():
            self.assertEqual(command.environment[key], value)
        self.assertIn("XDG_DATA_HOME=" + self.data["home"] + "/.local/share", command)

    def test_tui_receives_forwarded_environment_without_secret_arguments(self):
        with patch.dict(
            os.environ, {"PERSONAL_GITHUB_TOKEN": "synthetic-relay-credential"}
        ):
            command = box.exec_command(self.data, ["opencode"])
        with patch("oc_box.terminal_ui.run_tui", return_value=0) as relay:
            self.assertEqual(box.run_tui(command), 0)
        self.assertEqual(
            relay.call_args.kwargs["env"]["PERSONAL_GITHUB_TOKEN"],
            "synthetic-relay-credential",
        )
        self.assertNotIn(
            "synthetic-relay-credential", " ".join(relay.call_args.args[0])
        )

    def test_sync_replaces_only_namespaced_archive_and_keeps_source_id(self):
        source = {"info": {"id": "ses_source", "title": "Work"}, "messages": []}
        old = box.archive_id(self.data["id"], "ses_source", "ses")
        state = {
            "last": "ses_source",
            "sessions": ["ses_source"],
            "host_sessions": {"ses_source": old},
            "synced": {"ses_source": "previous"},
        }
        calls = []

        def fake(command, **kwargs):
            calls.append(command)
            exporting = "/usr/bin/python3" in command and "ses_source" in command
            output = json.dumps(source) if exporting else ""
            if "export" in command and old in command:  # The host's own copy.
                output = json.dumps({"info": {"id": old}, "messages": []})
            if "db" in command:  # It has no child conversations.
                output = "[]"
            return subprocess.CompletedProcess(command, 0, output, "")

        with (
            patch.object(box, "refresh_sessions", return_value=state),
            patch.object(box, "run", side_effect=fake),
        ):
            box.sync_sessions(self.path, self.data)
        deletion = next(command for command in calls if "delete" in command)
        self.assertEqual(deletion[-1], old)
        self.assertNotEqual(deletion[-1], "ses_source")
        self.assertEqual(box.session_state(self.path)["last"], "ses_source")

    def test_exact_host_opencode_is_reused_without_installing(self):
        current = subprocess.CompletedProcess([], 0, "1.19.5\n", "")
        with patch.object(box, "run", return_value=current) as run:
            box.ensure_opencode_version(self.data, "1.19.5")
        self.assertEqual(run.call_count, 1)
        self.assertEqual(
            run.call_args.args[0][-2:], [box.CONTAINER_OPENCODE, "--version"]
        )

    def test_opencode_install_uses_exact_host_version_in_both_directions(self):
        for existing, expected in (("1.19.4", "1.19.5"), ("1.19.6", "1.19.5")):
            with self.subTest(existing=existing, expected=expected):
                results = [
                    subprocess.CompletedProcess([], 0, existing, ""),
                    subprocess.CompletedProcess([], 0, "", ""),
                    subprocess.CompletedProcess([], 0, expected, ""),
                ]
                with patch.object(box, "run", side_effect=results) as run:
                    box.ensure_opencode_version(self.data, expected)
                install = run.call_args_list[1].args[0]
                self.assertEqual(install[-1], "opencode-ai@" + expected)
                self.assertIn("--prefix", install)
                self.assertEqual(
                    run.call_args_list[2].args[0][-2:],
                    [box.CONTAINER_OPENCODE, "--version"],
                )

    def test_incorrect_install_version_prevents_launch(self):
        results = [
            subprocess.CompletedProcess([], 0, "1.19.4", ""),
            subprocess.CompletedProcess([], 0, "", ""),
            subprocess.CompletedProcess([], 0, "1.19.6", ""),
        ]
        with (
            patch.object(box, "run", side_effect=results),
            patch.object(box, "config_archive") as config,
        ):
            with self.assertRaisesRegex(
                box.BoxError, "Refusing to launch a different version"
            ):
                box.prepare_runtime(self.path, self.data, "1.19.5")
        config.assert_not_called()

    def test_missing_opencode_is_installed_at_the_exact_host_version(self):
        results = [
            subprocess.CompletedProcess([], 127, "", "missing"),
            subprocess.CompletedProcess([], 0, "", ""),
            subprocess.CompletedProcess([], 0, "1.19.5", ""),
        ]
        with patch.object(box, "run", side_effect=results) as run:
            box.ensure_opencode_version(self.data, "1.19.5")
        self.assertEqual(run.call_args_list[1].args[0][-1], "opencode-ai@1.19.5")

    def test_host_sync_profile_keeps_default_data_location(self):
        env = box.host_cli_env(self.path)
        self.assertEqual(
            env["XDG_DATA_HOME"],
            os.environ.get("XDG_DATA_HOME", str(Path.home() / ".local/share")),
        )
        self.assertEqual(env["OPENCODE_PURE"], "1")
        self.assertEqual(env["OPENCODE_DISABLE_PROJECT_CONFIG"], "1")
        self.assertNotIn("agent", json.loads(env["OPENCODE_CONFIG_CONTENT"]))

    def test_scoped_config_enables_native_lsp_formatter_when_unspecified(self):
        config = Path(os.environ["XDG_CONFIG_HOME"]) / "opencode"
        config.mkdir(parents=True)
        (config / "opencode.json").write_text('{"mcp": {}, "shell": "/host/zsh"}')
        with tarfile.open(
            fileobj=io.BytesIO(box.config_archive(self.data)), mode="r:gz"
        ) as archive:
            copied = json.load(archive.extractfile("oc-box-profile.json"))
        self.assertIs(copied["lsp"], True)
        self.assertIs(copied["formatter"], True)
        self.assertEqual(copied["shell"], "/bin/bash")
        self.assertEqual(copied["agent"]["build"]["permission"], "allow")
        self.assertNotIn("permission", copied)

    def test_endpoint_rewrite_leaves_oauth_callbacks_and_shell_commands_intact(self):
        original = {
            "url": "http://localhost:9000/mcp",
            "oauth": {"redirectUri": "http://127.0.0.1:19876/callback"},
            "command": ["curl", "http://localhost:3000"],
        }
        changed = box.rewrite_config(original)
        self.assertEqual(changed["url"], "http://host.containers.internal:9000/mcp")
        self.assertEqual(changed["oauth"], original["oauth"])
        self.assertEqual(changed["command"], original["command"])

    def test_namespace_preserves_message_order_and_relationships(self):
        export = {
            "info": {"id": "ses_source", "title": "Work", "permission": ["ignored"]},
            "messages": [
                {
                    "info": {
                        "id": "msg_001",
                        "sessionID": "ses_source",
                        "role": "user",
                    },
                    "parts": [
                        {
                            "id": "prt_001",
                            "sessionID": "ses_source",
                            "messageID": "msg_001",
                            "type": "text",
                            "text": "ses_source",
                        }
                    ],
                },
                {
                    "info": {
                        "id": "msg_002",
                        "sessionID": "ses_source",
                        "parentID": "msg_001",
                        "role": "assistant",
                    },
                    "parts": [],
                },
            ],
        }
        archived = box.archive_session(export, self.data)
        self.assertNotEqual(archived["info"]["id"], "ses_source")
        self.assertNotIn("permission", archived["info"])
        self.assertLess(
            archived["messages"][0]["info"]["id"], archived["messages"][1]["info"]["id"]
        )
        self.assertEqual(
            archived["messages"][1]["info"]["parentID"],
            archived["messages"][0]["info"]["id"],
        )
        self.assertEqual(archived["messages"][0]["parts"][0]["text"], "ses_source")

    def test_reset_retains_home_but_purge_removes_it(self):
        calls = []

        def fake(*args, **kwargs):
            calls.append(args)
            if "--filter" in args:
                self.assertIn(f"label={box.LABEL}={self.data['id']}", args)
                return subprocess.CompletedProcess([], 0, "owned\n", "")
            if "inspect" in args:
                return subprocess.CompletedProcess(
                    [], 0, json.dumps([{"Labels": {box.LABEL: self.data["id"]}}]), ""
                )
            return subprocess.CompletedProcess([], 0, "", "")

        with patch.object(box, "podman", side_effect=fake):
            box.remove_resources(self.data, keep_home=True)
            self.assertFalse(any(call[:2] == ("volume", "rm") for call in calls))
            box.remove_resources(self.data)
        self.assertTrue(any(call[:2] == ("volume", "rm") for call in calls))
        self.assertFalse(any("prune" in call for call in calls))

    def test_sync_failure_keeps_container_data_and_stops(self):
        args = argparse.Namespace(
            command="start", new=False, model=None, import_session=None
        )
        with (
            patch.object(
                box,
                "run",
                return_value=subprocess.CompletedProcess([], 0, "1.19.5\n", ""),
            ),
            patch.object(box, "start_container"),
            patch.object(box, "prepare_runtime"),
            patch.object(
                box, "refresh_sessions", return_value={"last": "ses_existing"}
            ),
            patch.object(box, "sync_sessions", side_effect=box.BoxError("offline")),
            patch.object(box, "stop_container") as stop,
            patch.object(box, "run_tui", return_value=0) as tui,
        ):
            self.assertEqual(box.launch(self.path, self.data, args), 1)
        self.assertEqual(tui.call_args.args[0][-2:], ["--session", "ses_existing"])
        self.assertIn(box.CONTAINER_OPENCODE, tui.call_args.args[0])
        stop.assert_called_once()
        self.assertTrue(self.path.exists())

    def test_purge_default_keeps_project_files(self):
        source = self.project / "code.py"
        source.write_text("work")
        args = argparse.Namespace(yes=True, delete_sessions=False, all=False)
        with (
            patch.object(box, "inspect_owned", return_value=None),
            # Neither container nor private volume is left to read.
            patch.object(box, "podman", return_value=self.completed(1)),
            patch.object(box, "stop_container"),
            patch.object(box, "remove_resources"),
        ):
            box.purge(self.path, self.data, args)
        self.assertEqual(source.read_text(), "work")
        self.assertFalse((self.project / box.MARKER).exists())

    def completed(self, code):
        return subprocess.CompletedProcess([], code, "", "")

    def record(self, **fields):
        self.data.update(fields)
        box.atomic_json(self.path, self.data)

    def purge_without_container(self, volume, **options):
        args = argparse.Namespace(yes=True, all=False, delete_sessions=False)
        for name, value in options.items():
            setattr(args, name, value)
        output = io.StringIO()
        with (
            patch.object(box, "inspect_owned", return_value=None),
            patch.object(box, "podman", return_value=self.completed(volume)) as podman,
            patch.object(box, "stop_container") as stop,
            patch.object(box, "remove_resources") as remove,
            patch.object(box.history_sync_engine, "delete_host_copies"),
            contextlib.redirect_stdout(output),
        ):
            try:
                box.purge(self.path, self.data, args)
            finally:
                self.stop, self.remove, self.podman = stop, remove, podman
        return output.getvalue()

    def test_purge_refuses_when_sync_could_still_read_a_missing_containers_volume(
        self,
    ):
        self.record(ready=True)
        with self.assertRaisesRegex(
            box.BoxError, "nothing was deleted.*oc-box sync --workspace"
        ):
            self.purge_without_container(volume=0)
        self.assertEqual(
            self.podman.call_args.args, ("volume", "exists", self.data["home_volume"])
        )
        self.remove.assert_not_called()
        self.stop.assert_not_called()
        self.assertTrue(self.path.exists())
        self.assertTrue((self.project / box.MARKER).exists())

    def test_purge_stops_when_it_cannot_tell_whether_the_volume_exists(self):
        self.record(ready=True)
        with self.assertRaisesRegex(box.BoxError, "private home volume"):
            self.purge_without_container(volume=125)
        self.remove.assert_not_called()
        self.assertTrue(self.path.exists())

    def test_purge_without_a_container_says_no_sync_ran_when_none_could(self):
        cases = {
            "no private volume": lambda: 1,
            "never set up, folder deleted": lambda: shutil.rmtree(self.project) or 0,
        }
        for name, prepare in cases.items():
            with self.subTest(name=name):
                volume = prepare()
                output = self.purge_without_container(volume=volume)
                self.remove.assert_called_once()
                self.assertIn("There was no final history sync", output)
                self.assertNotIn("history retained", output)
                self.project.mkdir(exist_ok=True)
                self.path, self.data = box.create_workspace(self.project, "tumbleweed")

    def test_purge_removes_a_workspace_whose_first_setup_never_made_a_container(
        self,
    ):
        self.assertNotIn("ready", self.data)
        self.purge_without_container(volume=0)
        self.remove.assert_called_once()

    def test_purge_keeps_restored_or_recorded_conversations_without_a_container(
        self,
    ):
        # A portable restore is not ready yet, but its volume is already filled.
        cases = {
            "restored": lambda: self.record(ready=False),
            "recorded": lambda: box.atomic_json(
                box.session_file(self.path), {"sessions": ["ses_one"], "last": None}
            ),
        }
        for name, prepare in cases.items():
            with self.subTest(name=name):
                self.data.pop("ready", None)
                self.record()
                prepare()
                with self.assertRaisesRegex(box.BoxError, "nothing was deleted"):
                    self.purge_without_container(volume=0)
                self.remove.assert_not_called()

    def block_the_final_sync(self):
        """Each way a used workspace can end up unable to sync before purge."""
        marker = self.project / box.MARKER

        def replaced():
            self.project.rename(self.root / "old")
            self.project.mkdir()
            shutil.copy(self.root / "old" / box.MARKER, marker)

        return {
            "marker removed": (marker.unlink, "oc-box repair --workspace"),
            "marker hardlinked": (
                lambda: os.link(marker, self.root / "copy"),
                "oc-box repair --workspace",
            ),
            "folder replaced": (replaced, "oc-box repair --workspace"),
            "folder moved": (
                lambda: self.project.rename(self.root / "moved"),
                "missing or has moved",
            ),
            "another workspace's marker": (
                lambda: marker.write_text("f" * 32 + "\n"),
                "belongs to another workspace",
            ),
        }

    def fresh_workspace(self):
        for name in ("old", "moved", "copy", "state", "project with spaces"):
            target = self.root / name
            if target.is_dir():
                shutil.rmtree(target)
            else:
                target.unlink(missing_ok=True)
        self.project.mkdir()
        self.path, self.data = box.create_workspace(self.project, "tumbleweed")
        self.record(ready=True)

    def test_purge_refuses_whenever_it_cannot_sync_and_says_what_to_do(self):
        for name in self.block_the_final_sync():
            with self.subTest(name=name):
                self.fresh_workspace()
                prepare, advice = self.block_the_final_sync()[name]
                prepare()
                with self.assertRaises(box.BoxError) as refused:
                    self.purge_without_container(volume=0)
                message = str(refused.exception)
                self.assertIn("nothing was deleted", message)
                self.assertIn(advice, message)
                self.assertIn("--discard-unsynced", message)
                self.remove.assert_not_called()
                self.assertTrue(self.path.exists())

    def test_purge_discards_unsynced_conversations_only_when_asked(self):
        for name in self.block_the_final_sync():
            with self.subTest(name=name):
                self.fresh_workspace()
                self.block_the_final_sync()[name][0]()
                output = self.purge_without_container(volume=0, discard_unsynced=True)
                self.remove.assert_called_once()
                self.assertIn("There was no final history sync", output)

    def purge_with_container(self, sync, *, left=(), **options):
        args = argparse.Namespace(
            yes=True, all=False, delete_sessions=False, discard_unsynced=False
        )
        for name, value in options.items():
            setattr(args, name, value)
        output, errors = io.StringIO(), io.StringIO()
        with (
            patch.object(
                box, "inspect_owned", return_value={"State": {"Running": True}}
            ),
            patch.object(box, "sync_sessions", side_effect=sync) as synced,
            patch.object(
                box,
                "_uncopied_conversations",
                **(
                    {"side_effect": left}
                    if isinstance(left, BaseException)
                    else {"return_value": list(left)}
                ),
            ),
            patch.object(box, "podman", return_value=self.completed(0)),
            patch.object(box, "stop_container"),
            patch.object(box, "remove_resources") as remove,
            contextlib.redirect_stdout(output),
            contextlib.redirect_stderr(errors),
        ):
            try:
                box.purge(self.path, self.data, args)
            finally:
                self.remove, self.synced = remove, synced
                self.output = output.getvalue() + errors.getvalue()
        return self.output

    def test_purge_says_how_to_finish_an_interrupted_container_setup(self):
        # Ctrl+C during the package installation leaves no OpenCode to ask.
        self.record(ready=False)
        with self.assertRaisesRegex(
            box.BoxError,
            "setup did not finish.*oc-box sync --workspace.*--discard-unsynced",
        ):
            self.purge_with_container(box.BoxError("podman failed (exit 1)"))
        self.synced.assert_not_called()
        self.remove.assert_not_called()

    def test_purge_keeps_a_moved_project_even_with_its_container_present(self):
        self.record(ready=True)
        self.project.rename(self.root / "moved")
        with self.assertRaisesRegex(box.BoxError, "missing or has moved"):
            self.purge_with_container(None)
        self.synced.assert_not_called()
        self.remove.assert_not_called()

    def test_purge_after_a_failed_sync_needs_the_explicit_option(self):
        self.record(ready=True)
        failure = box.BoxError("1 session(s) not settled yet.")
        with self.assertRaisesRegex(box.BoxError, "not settled"):
            self.purge_with_container(failure)
        self.assertIn("--discard-unsynced", self.output)
        self.remove.assert_not_called()
        output = self.purge_with_container(failure, discard_unsynced=True)
        self.synced.assert_called_once()
        self.remove.assert_called_once()
        self.assertIn("not settled", output)
        self.assertIn("There was no final history sync", output)

    def test_purge_discard_option_still_syncs_when_it_can(self):
        self.record(ready=True)
        output = self.purge_with_container(None, discard_unsynced=True)
        self.synced.assert_called_once()
        self.assertIn("OpenCode history retained", output)

    def test_purge_discard_option_never_swallows_an_interrupt(self):
        self.record(ready=True)
        with self.assertRaises(KeyboardInterrupt):
            self.purge_with_container(KeyboardInterrupt(), discard_unsynced=True)
        self.remove.assert_not_called()

    def test_purge_discard_option_removes_without_a_usable_host_opencode(self):
        for failure in (box.BoxError("no host OpenCode"), None):
            with self.subTest(failure=failure):
                self.fresh_workspace()
                # Either no host OpenCode at all, or another major version.
                with patch.object(
                    box,
                    "detect_opencode_release",
                    side_effect=failure,
                    return_value="2.7.0",
                ):
                    with self.assertRaisesRegex(box.BoxError, "--discard-unsynced"):
                        self.purge_with_container(None)
                    self.remove.assert_not_called()
                    self.purge_with_container(None, discard_unsynced=True)
                self.synced.assert_not_called()
                self.remove.assert_called_once()

    def test_plain_purge_accepts_discard_unsynced(self):
        with (
            patch.object(box, "purge") as purge,
            patch.object(box, "check_backend"),
            patch.object(box.os, "geteuid", return_value=1000),
        ):
            self.assertEqual(
                box.main(
                    ["purge", "--project", str(self.project), "--discard-unsynced"]
                ),
                0,
            )
        self.assertTrue(purge.call_args.args[2].discard_unsynced)

    def test_discard_unsynced_applies_only_to_plain_purge(self):
        for arguments in (
            ["sync", "--discard-unsynced"],
            ["reset", "--discard-unsynced"],
            ["purge", "--delete-sessions", "--discard-unsynced"],
            ["purge", "--all", "--discard-unsynced"],
            ["purge", "--cleanup", "--discard-unsynced"],
            ["purge", "--workspace", "a" * 32, "--discard-guarded", "--discard-unsynced"],
        ):
            with self.subTest(arguments=arguments):
                errors = io.StringIO()
                with (
                    patch.object(box, "purge") as purge,
                    patch.object(box, "podman") as podman,
                    patch.object(box.os, "geteuid", return_value=1000),
                    contextlib.redirect_stderr(errors),
                    contextlib.redirect_stdout(io.StringIO()),
                ):
                    try:
                        code = box.main(["--project", str(self.project), *arguments])
                        message = errors.getvalue()
                    except (box.BoxError, SystemExit) as exc:
                        code, message = 2, str(exc) + errors.getvalue()
                self.assertNotEqual(code, 0)
                self.assertRegex(message, "--discard-unsynced|no other options|apply only")
                purge.assert_not_called()
                podman.assert_not_called()

    def test_purge_of_an_unfinished_restore_says_nothing_was_synced(self):
        # It can never be started, so the volume holds only what the backup does.
        self.record(ready=False, restore_incomplete=True)
        output = self.purge_without_container(volume=0)
        self.remove.assert_called_once()
        self.assertNotIn("history retained", output)
        self.assertIn("keep the backup", output)

    def test_recreated_slot_workspace_with_conversations_is_not_taken_for_unused(
        self,
    ):
        self.record(
            ready=False, slot_volume="oc-box-slots-" + self.data["id"]
        )
        box.atomic_json(
            box.session_file(self.path), {"sessions": ["ses_one"], "last": None}
        )
        with self.assertRaisesRegex(box.BoxError, "nothing was deleted"):
            self.purge_without_container(volume=0)
        self.remove.assert_not_called()

    def test_purge_keeps_conversations_that_sync_does_not_cover(self):
        self.record(ready=True)
        left = ["ses_elsewhere", "ses_other"]
        with self.assertRaises(box.BoxError) as refused:
            self.purge_with_container(None, left=left)
        message = str(refused.exception)
        for expected in ("2 conversation", *left, "nothing was deleted", "--discard-unsynced"):
            self.assertIn(expected.lower(), message.lower())
        self.synced.assert_called_once()
        self.remove.assert_not_called()
        output = self.purge_with_container(None, left=left, discard_unsynced=True)
        self.remove.assert_called_once()
        self.assertIn("ses_elsewhere", output)
        self.assertNotIn("history retained", output)
        self.assertNotIn("no final history sync", output)

    def test_export_advice_matches_when_each_major_opens_a_terminal(self):
        for version, command, when in (
            ("1.19.5", "'opencode export ID", "with the workspace closed"),
            ("2.7.0", "'opencode session export ID", "with the workspace open"),
        ):
            with self.subTest(version=version):
                self.data["opencode_version"] = version
                self.record(ready=True)
                with (
                    patch.object(box, "detect_opencode_release", return_value=version),
                    self.assertRaises(box.BoxError) as refused,
                ):
                    self.purge_with_container(None, left=["ses_elsewhere"])
                self.assertIn(command, str(refused.exception))
                self.assertIn(when, str(refused.exception))

    def test_purge_keeps_everything_when_it_cannot_check_what_sync_covered(self):
        self.record(ready=True)
        failure = box.BoxError("unreadable")
        with self.assertRaisesRegex(box.BoxError, "Nothing was deleted"):
            self.purge_with_container(None, left=failure)
        self.remove.assert_not_called()
        output = self.purge_with_container(None, left=failure, discard_unsynced=True)
        self.remove.assert_called_once()
        self.assertIn("could not be checked", output)
        self.assertNotIn("history retained", output)

    def conversations(self, major, rows):
        """A container database: (id, parent, message type or None)."""
        home = self.root / f"home-{major}"
        name = "oc-box-v2.db" if major == 2 else "opencode.db"
        database = home / ".local/share/opencode" / name
        database.parent.mkdir(parents=True)
        sessions, messages = (
            ("session_v2", "session_message") if major == 2 else ("session", "message")
        )
        with contextlib.closing(sqlite3.connect(database)) as db, db:
            db.execute(f"CREATE TABLE {sessions} (id TEXT, parent_id TEXT)")
            db.execute(f"CREATE TABLE {messages} (session_id TEXT, type TEXT)")
            for ident, parent, kind in rows:
                db.execute(f"INSERT INTO {sessions} VALUES (?, ?)", (ident, parent))
                if kind:
                    db.execute(f"INSERT INTO {messages} VALUES (?, ?)", (ident, kind))
        self.data.update(home=str(home), opencode_version=f"{major}.9.0")

    def uncopied(self):
        with patch.object(
            box,
            "exec_command",
            side_effect=lambda data, command: [sys.executable, *command[1:]],
        ):
            return box._uncopied_conversations(self.path, self.data)

    def test_the_command_for_uncovered_conversations_keeps_the_factory_choice(self):
        self.record(ready=True)
        with self.assertRaisesRegex(
            box.BoxError, "--discard-unsynced --discard-factory-results"
        ):
            self.purge_with_container(
                None, left=["ses_left"], discard_factory_results=True
            )

    def test_uncovered_conversations_are_main_ones_with_something_in_them(self):
        for major in (1, 2):
            with self.subTest(major=major):
                self.conversations(
                    major,
                    [
                        ("ses_copied", None, "user"),
                        ("ses_elsewhere", None, "user"),
                        ("ses_shell", None, "shell"),
                        ("ses_agent", "ses_copied", "user"),
                        ("ses_empty", None, None),
                        ("ses_only_settings", None, "model-switched"),
                    ],
                )
                box.atomic_json(
                    box.session_file(self.path),
                    {"sessions": ["ses_copied"], "last": None},
                )
                expected = ["ses_elsewhere", "ses_shell"]
                if major == 1:
                    # 1.x has no bookkeeping messages: any message counts.
                    expected = ["ses_elsewhere", "ses_only_settings", "ses_shell"]
                self.assertEqual(self.uncopied(), expected)

    def test_uncovered_conversations_cannot_be_checked_without_a_database(self):
        self.data.update(home=str(self.root / "nowhere"), opencode_version="2.9.0")
        with self.assertRaisesRegex(box.BoxError, "Could not check"):
            self.uncopied()

    def other_database(self, major, rows):
        """The database the workspace used with the other OpenCode major."""
        name = "opencode.db" if major == 2 else "oc-box-v2.db"
        database = Path(self.data["home"]) / ".local/share/opencode" / name
        sessions, messages = (
            ("session", "message") if major == 2 else ("session_v2", "session_message")
        )
        with contextlib.closing(sqlite3.connect(database)) as db, db:
            db.execute(f"CREATE TABLE {sessions} (id TEXT, parent_id TEXT)")
            db.execute(f"CREATE TABLE {messages} (session_id TEXT, type TEXT)")
            for ident in rows:
                db.execute(f"INSERT INTO {sessions} VALUES (?, NULL)", (ident,))
                db.execute(f"INSERT INTO {messages} VALUES (?, 'user')", (ident,))

    def test_conversations_only_in_the_other_majors_database_are_found(self):
        for major in (1, 2):
            with self.subTest(major=major):
                # ses_shared was carried over; ses_synced was copied and removed.
                self.conversations(major, [("ses_shared", None, "user")])
                self.other_database(major, ["ses_shared", "ses_synced", "ses_only"])
                box.atomic_json(
                    box.session_file(self.path),
                    {
                        "sessions": ["ses_shared"],
                        "synced": {"ses_synced": "digest"},
                        "last": None,
                    },
                )
                self.assertEqual(self.uncopied(), ["ses_only"])

    def test_an_empty_other_database_is_ignored_and_a_broken_one_is_not(self):
        self.conversations(2, [])
        other = Path(self.data["home"]) / ".local/share/opencode/opencode.db"
        sqlite3.connect(other).close()
        self.assertEqual(self.uncopied(), [])
        other.write_bytes(b"not a database" * 100)
        with self.assertRaisesRegex(box.BoxError, "Could not check"):
            self.uncopied()

    def test_purge_of_sessions_does_not_need_the_container(self):
        self.record(ready=True)
        output = self.purge_without_container(volume=0, delete_sessions=True)
        self.remove.assert_called_once()
        self.assertNotIn("final history sync", output)


class HalfStartedContainerTests(unittest.TestCase):
    """Ctrl+C while podman starts or removes a container must not wedge it."""

    data = {"id": "a" * 32, "container": "oc-box-" + "a" * 32}

    def setUp(self):
        # A test run started in the background inherits an ignored SIGINT.
        previous = signal.signal(signal.SIGINT, signal.default_int_handler)
        self.addCleanup(signal.signal, signal.SIGINT, previous)

    def podman_calls(self, action, *args, **kwargs):
        calls = []

        def podman(*argv, **options):
            calls.append((argv, box._UNINTERRUPTIBLE.get()))
            return subprocess.CompletedProcess([], 0, "", "")

        with patch.object(box, "podman", side_effect=podman):
            action(*args, **kwargs)
        return calls

    def info(self, status, running=False):
        return {"State": {"Status": status, "Running": running}}

    def test_stop_also_stops_a_container_whose_start_was_cut_off(self):
        for status, stopped in (("initialized", True), ("exited", False)):
            with (
                self.subTest(status=status),
                patch.object(box, "inspect_owned", return_value=self.info(status)),
            ):
                calls = self.podman_calls(box.stop_container, dict(self.data))
                self.assertEqual([c[0][0] for c in calls], ["stop"] * stopped)

    def test_a_cut_off_start_is_cleared_before_starting_again(self):
        name = self.data["container"]
        calls = self.podman_calls(
            box._start_existing_container, self.data, self.info("initialized")
        )
        self.assertEqual(
            calls,
            [(("stop", "--time", "10", name), False), (("start", name), True)],
        )
        calls = self.podman_calls(
            box._start_existing_container, self.data, self.info("exited"), "other"
        )
        self.assertEqual(calls, [(("start", "other"), True)])

    def test_containers_are_removed_without_interruption(self):
        labels = json.dumps([{"Config": {"Labels": {box.LABEL: self.data["id"]}}}])
        calls = []

        def podman(*argv, **options):
            calls.append((argv[:2], box._UNINTERRUPTIBLE.get()))
            return subprocess.CompletedProcess([], 0, labels, "")

        with (
            patch.object(box, "podman", side_effect=podman),
            patch.object(
                box,
                "resource_ids",
                side_effect=lambda kind, ident: ["x"] if kind == "container" else [],
            ),
        ):
            box.remove_resources(dict(self.data))
        self.assertIn((("container", "rm"), True), calls)

    def test_an_interrupted_removal_says_how_to_finish_it(self):
        def podman(*argv, **options):
            if argv[:2] == ("container", "inspect"):
                return subprocess.CompletedProcess([], 125, "", "container not known")
            out = listed if argv[0] == "ps" else ""
            return subprocess.CompletedProcess([], 0, out, "")

        with patch.object(box, "podman", side_effect=podman):
            listed = "removing\n"
            with self.assertRaises(box.BoxError) as refused:
                box.inspect_owned(self.data)
            for expected in (
                f"podman rm --force {self.data['container']}",
                f"oc-box sync --workspace {self.data['id']}",
            ):
                self.assertIn(expected, str(refused.exception))
            with self.assertRaisesRegex(box.BoxError, "Cannot inspect container"):
                box.inspect_owned(self.data, private=True)
            listed = "exited\n"
            with self.assertRaisesRegex(box.BoxError, "Cannot inspect container"):
                box.inspect_owned(self.data)

    def test_a_hangup_while_the_step_ends_is_held_and_delivered(self):
        seen, fired = [], []
        previous = signal.signal(signal.SIGHUP, lambda n, frame: seen.append(n))
        self.addCleanup(signal.signal, signal.SIGHUP, previous)

        class Timer(box.threading.Timer):
            def cancel(self):
                if not fired:
                    fired.append(True)
                    signal.raise_signal(signal.SIGHUP)
                super().cancel()

        with (
            patch.object(box.threading, "Timer", Timer),
            patch.object(box.os, "write"),
            self.assertRaises(KeyboardInterrupt),
        ):
            with box._finish_despite_interrupt():
                signal.raise_signal(signal.SIGINT)
        self.assertEqual(seen, [signal.SIGHUP])

    def test_a_guarded_workspace_is_never_told_to_remove_by_hand(self):
        def podman(*argv, **options):
            if argv[:2] == ("container", "inspect"):
                return subprocess.CompletedProcess([], 125, "", "container not known")
            out = "removing\n" if argv[0] == "ps" else ""
            return subprocess.CompletedProcess([], 0, out, "")

        receipt = box.runtime_safeguard.entrypoint_migration.RECEIPT
        with (
            tempfile.TemporaryDirectory() as state,
            patch.dict(os.environ, {"OC_BOX_STATE_HOME": state}),
            patch.object(box, "podman", side_effect=podman),
        ):
            folder = box.state_root() / "workspaces" / self.data["id"]
            folder.mkdir(parents=True)
            for case, data in (
                ("converted", {**self.data, receipt: {}}),
                ("guard record", self.data),
            ):
                with self.subTest(case):
                    if case == "guard record":
                        (folder / "native-runtime-guard.json").write_text("{}")
                    with self.assertRaisesRegex(
                        box.BoxError, "Cannot inspect container"
                    ) as refused:
                        box.inspect_owned(data)
                    self.assertNotIn("podman rm", str(refused.exception))

    def test_signals_wait_for_the_step_to_finish(self):
        for number in (signal.SIGINT, signal.SIGHUP):
            seen, done = [], []
            previous = signal.signal(number, lambda n, frame: seen.append(n))
            try:
                with box._finish_despite_interrupt():
                    signal.raise_signal(number)
                    self.assertEqual(seen, [])
                    done.append(True)
                self.assertEqual((seen, done), ([number], [True]))
            finally:
                signal.signal(number, previous)
        with self.assertRaises(KeyboardInterrupt):
            with box._finish_despite_interrupt():
                signal.raise_signal(signal.SIGINT)
        self.assertIs(signal.getsignal(signal.SIGINT), signal.default_int_handler)

    def test_a_step_that_never_finishes_can_still_be_interrupted(self):
        started = time.monotonic()
        with self.assertRaises(KeyboardInterrupt):
            with box._finish_despite_interrupt(limit=0.2):
                signal.raise_signal(signal.SIGINT)
                time.sleep(20)
        self.assertLess(time.monotonic() - started, 10)

    @contextlib.contextmanager
    def stderr_at(self, descriptor):
        saved = os.dup(2)
        try:
            os.dup2(descriptor, 2)
            yield
        finally:
            os.dup2(saved, 2)
            os.close(saved)
            os.close(descriptor)

    def test_a_held_interrupt_is_announced_once(self):
        read, write = os.pipe()
        self.addCleanup(os.close, read)
        done = []
        with self.stderr_at(write), self.assertRaises(KeyboardInterrupt):
            with box._finish_despite_interrupt():
                signal.raise_signal(signal.SIGINT)
                signal.raise_signal(signal.SIGINT)
                done.append(True)
        self.assertEqual(done, [True])
        self.assertRegex(os.read(read, 4096), rb"\A\noc-box: [^\n]*Podman[^\n]*\n\Z")

    def test_a_closed_terminal_does_not_break_the_held_step(self):
        master, slave = os.openpty()
        os.close(master)
        done = []
        with self.stderr_at(slave), self.assertRaises(KeyboardInterrupt):
            with box._finish_despite_interrupt():
                signal.raise_signal(signal.SIGINT)
                done.append(True)
        self.assertEqual(done, [True])

    def test_an_interrupt_after_a_hangup_is_also_delivered_at_the_limit(self):
        previous = signal.signal(signal.SIGHUP, lambda *_: None)
        self.addCleanup(signal.signal, signal.SIGHUP, previous)
        started = time.monotonic()
        with self.assertRaises(KeyboardInterrupt):
            with box._finish_despite_interrupt(limit=0.2):
                signal.raise_signal(signal.SIGHUP)
                signal.raise_signal(signal.SIGINT)
                time.sleep(20)
        self.assertLess(time.monotonic() - started, 10)

    def test_the_step_runs_where_the_terminal_cannot_signal_it(self):
        command = [sys.executable, "-c", "import os; print(os.getsid(0))"]
        with box._finish_despite_interrupt():
            shielded = int(box.run(command, capture=True).stdout)
        self.assertNotEqual(shielded, os.getsid(0))
        self.assertEqual(int(box.run(command, capture=True).stdout), os.getsid(0))


if __name__ == "__main__":
    unittest.main()
