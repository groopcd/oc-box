import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from oc_box import history_reader
from oc_box import activity_log, oc_box as box, tui_backend as backend


class HostSamplerTests(unittest.TestCase):
    def test_cpu_deltas_guest_accounting_memory_and_counter_reset(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "stat").write_text("cpu 10 0 0 90 0 0 0 0 10 0\n")
            (root / "meminfo").write_text(
                "MemTotal: 100 kB\nMemAvailable: 40 kB\nSwapTotal: 20 kB\nSwapFree: 15 kB\n"
            )
            sampler = backend.HostSampler(root)
            self.assertIsNone(sampler.sample()["cpu_percent"])
            (root / "stat").write_text("cpu 20 0 0 100 0 0 0 0 20 0\n")
            sample = sampler.sample()
            self.assertEqual(sample["cpu_percent"], 50)
            self.assertEqual(sample["memory_bytes"], 60 * 1024)
            self.assertEqual(sample["swap_bytes"], 5 * 1024)
            (root / "stat").write_text("cpu 1 0 0 1\n")
            self.assertIsNone(sampler.sample()["cpu_percent"])

    def test_missing_and_invalid_counters_are_unknown_not_zero(self):
        with tempfile.TemporaryDirectory() as temporary:
            sampler = backend.HostSampler(Path(temporary))
            sample = sampler.sample()
            self.assertIsNone(sample["cpu_percent"])
            self.assertIsNone(sample["memory_bytes"])
            self.assertIsNone(sample["swap_bytes"])

    def test_literal_metadata_sanitization(self):
        self.assertEqual(backend.plain("a\x1b[31m\nb"), "a [31m b")


class DashboardBackendTests(unittest.TestCase):
    def setUp(self):
        self.box = SimpleNamespace(
            BoxError=box.BoxError,
            maintenance_host_env=Mock(
                return_value={"PATH": "/bin", "HOME": "/home/demo"}
            ),
            workspace_paths=Mock(return_value=[]),
            read_json=Mock(),
            run=Mock(),
        )
        self.backend = backend.DashboardBackend(self.box)
        executable = patch.object(
            self.backend, "_admitted_host_executable", return_value="opencode"
        )
        executable.start()
        self.addCleanup(executable.stop)

    def test_construction_and_empty_inventory_never_discover_or_start_services(self):
        self.assertEqual(self.backend.inventory(), [])
        self.box.run.assert_not_called()

    def test_activity_logs_refuse_symlink_state_while_external_selection_is_unchanged(
        self,
    ):
        from oc_box import tui_logs

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            state = root / "state"
            linked = root / "linked-state"
            linked.symlink_to(state, target_is_directory=True)
            self.box.state_root = Mock(return_value=state)
            with patch.dict(
                os.environ,
                {
                    "OC_BOX_STATE_HOME": str(state),
                    "XDG_CONFIG_HOME": str(root / "config"),
                },
            ):
                self.assertTrue(activity_log.record_event("tui.started"))
                [entry] = self.backend.logs()
                self.assertEqual(entry.message, "tui.started")
                path, entries = self.backend.private_logs()
                self.assertEqual(path, state / "log" / "activity.jsonl")
                self.assertEqual(entries, [entry])

            data = {"id": "a" * 32}
            external_entry = tui_logs.LogEntry("", "podman", "info", "synthetic output")
            with (
                patch.dict(os.environ, {"OC_BOX_STATE_HOME": str(linked)}),
                patch.object(
                    self.backend,
                    "selected",
                    return_value=(state / "workspace.json", data),
                ) as select,
                patch.object(
                    tui_logs, "podman_entries", return_value=[external_entry]
                ) as podman,
            ):
                self.assertEqual(self.backend.logs(), [])
                select.assert_not_called()
                podman.assert_not_called()
                self.assertEqual(self.backend.logs(data["id"]), [external_entry])
                select.assert_called_once_with(data["id"])
                podman.assert_called_once_with(self.backend._queries, data)
            self.box.state_root.assert_not_called()

    def test_missing_or_mismatched_podman_target_does_not_discard_private_logs(self):
        from oc_box import tui_logs

        private = tui_logs.LogEntry("", "oc-box", "info", "synthetic activity")
        with (
            patch.object(tui_logs, "activity_entries", return_value=[private]),
            patch.object(tui_logs, "podman_entries") as podman,
            patch.object(self.backend, "selected") as selected,
        ):
            selected.side_effect = backend.DashboardError("synthetic private refusal")
            self.assertEqual(
                self.backend.logs("a" * 32), [private, tui_logs.PODMAN_UNAVAILABLE]
            )
            selected.side_effect = None
            selected.return_value = (
                Path("/synthetic/workspace.json"),
                {"id": "b" * 32},
            )
            self.assertEqual(
                self.backend.logs("a" * 32), [private, tui_logs.PODMAN_UNAVAILABLE]
            )
            podman.assert_not_called()

    def test_real_json_wrapper_failure_is_isolated_from_valid_registrations(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            bad, good = root / "bad.json", root / "good.json"
            bad.write_text("{invalid PRIVATE_VALUE")
            data = {
                "id": "a" * 32,
                "project": "/project",
                "distro": "debian",
                "container": "oc-box-fixture",
                "home_volume": "home-fixture",
                "image": "debian:stable",
                "home": "/home/demo",
            }
            good.write_text(json.dumps(data))
            self.box.workspace_paths.return_value = [bad, root / "removed.json", good]
            self.box.read_json = box.read_json
            self.assertEqual(self.backend.inventory(), [(good, data)])
            self.assertEqual(self.backend.inventory_skipped, 2)
            self.assertEqual(bad.read_text(), "{invalid PRIVATE_VALUE")
            self.box.run.assert_not_called()

    def test_explicit_host_api_has_clean_env_and_204_semantics(self):
        self.box.run.return_value = subprocess.CompletedProcess([], 0, "", "")
        self.assertIsNone(
            self.backend.host_request(
                "PATCH", "/api/session/ses_demo", {"archived": True}
            )
        )
        call = self.box.run.call_args
        self.assertEqual(call.args[0][:3], ["opencode", "api", "patch"])
        self.assertEqual(
            call.kwargs["env"],
            {
                "PATH": "/bin",
                "HOME": "/home/demo",
                "OPENCODE_DISABLE_AUTOUPDATE": "1",
                "OPENCODE_DISABLE_PROJECT_CONFIG": "1",
                "OPENCODE_CONFIG_PROJECT_DISABLE": "1",
                "OPENCODE_DISABLE_CLAUDE_CODE": "1",
            },
        )
        self.assertTrue(call.kwargs["cwd"])
        self.assertNotEqual(call.kwargs["cwd"], os.getcwd())
        self.assertTrue(call.kwargs["private"])

    def test_private_host_errors_are_not_presented(self):
        self.box.run.side_effect = box.BoxError("PRIVATE_TOKEN=never-display-this")
        with self.assertRaises(backend.DashboardError) as caught:
            self.backend.host_request("GET", "/api/info")
        self.assertNotIn("never-display", str(caught.exception))

    def test_explicit_host_api_does_not_start_an_affected_release(self):
        dashboard = backend.DashboardBackend(self.box)
        with (
            patch.object(backend.shutil, "which", return_value="/bin/opencode"),
            patch.object(
                backend.runtime_safeguard, "read_version", return_value="2.2.5"
            ),
            self.assertRaisesRegex(backend.DashboardError, "at least stable 2.2.6"),
        ):
            dashboard.host_request("GET", "/api/info")
        self.box.run.assert_not_called()

    def test_host_connection_pins_process_and_refuses_after_disconnect(self):
        info = {"version": "2.2.6", "pid": 42}
        self.box.run.side_effect = lambda command, **kwargs: (
            subprocess.CompletedProcess(
                [],
                0,
                "/home/demo/.local/share/opencode/opencode.db\n"
                if command[1:3] == ["debug", "paths"]
                else json.dumps(info),
                "",
            )
        )
        connection = self.backend.session_connection()
        self.assertEqual(connection.origin, "host")
        self.assertEqual(
            connection.ownership("host", connection.store, ("ses_demo",)),
            "process-local",
        )
        info["pid"] = 43
        self.assertIsNone(connection.ownership("host", connection.store, ("ses_demo",)))
        connection.close()
        connection.close()
        with self.assertRaises(backend.DashboardError):
            connection.request("GET", "/api/info")

    def test_workspace_browsing_holds_and_releases_only_explicit_client_lease(self):
        data = {"id": "a" * 32, "opencode_version": "2.2.6"}
        lease = Mock()
        lease.__enter__ = Mock(return_value={"password": "never-persist-this"})
        lease.__exit__ = Mock(return_value=False)
        self.backend.selected = Mock(
            return_value=(Path("/private/workspace.json"), data)
        )
        with (
            patch.object(backend.workspace_service, "attach", return_value=lease),
            patch.object(
                backend.workspace_service,
                "api",
                return_value={"version": "2.2.6", "pid": 42},
            ),
        ):
            connection = self.backend.session_connection(data["id"])
            lease.__exit__.assert_not_called()
            self.assertNotIn("never-persist", repr(connection))
            connection.close()
            connection.close()
        lease.__exit__.assert_called_once()

    def test_foreign_terminal_session_refuses_and_releases_lease(self):
        data = {"id": "a" * 32, "opencode_version": "2.2.6"}
        lease = Mock()
        lease.__enter__ = Mock(return_value={"session": "ses_demo"})
        lease.__exit__ = Mock(return_value=False)
        self.box.valid_session_id = box.valid_session_id
        self.box.container_project = Mock(return_value="/project")
        self.backend.selected = Mock(
            return_value=(Path("/private/workspace.json"), data)
        )
        with (
            patch.object(backend.workspace_service, "attach", return_value=lease),
            patch.object(
                backend.workspace_service,
                "api",
                return_value={
                    "data": {"id": "ses_foreign", "location": {"directory": "/other"}}
                },
            ),
            patch.object(backend.workspace_service, "client_command") as client,
        ):
            with self.assertRaises(backend.DashboardError):
                self.backend.terminal(data["id"], "ses_foreign")
            client.assert_not_called()
        lease.__exit__.assert_called_once()

    def test_disconnect_does_not_block_ui_or_release_lease_during_an_inflight_query(
        self,
    ):
        data = {"id": "a" * 32, "opencode_version": "2.2.6"}
        lease = Mock()
        lease.__enter__ = Mock(return_value={})
        lease.__exit__ = Mock(return_value=False)
        self.backend.selected = Mock(
            return_value=(Path("/private/workspace.json"), data)
        )
        entered, finish, closed = (
            threading.Event(),
            threading.Event(),
            threading.Event(),
        )

        def request(*args, **kwargs):
            if args[4] == "/held":
                entered.set()
                finish.wait(5)
                return {"data": []}
            return {"version": "2.2.6", "pid": 42}

        with (
            patch.object(backend.workspace_service, "attach", return_value=lease),
            patch.object(backend.workspace_service, "api", side_effect=request),
        ):
            connection = self.backend.session_connection(data["id"])
            worker = threading.Thread(target=lambda: connection.request("GET", "/held"))
            closer = threading.Thread(target=lambda: (connection.close(), closed.set()))
            worker.start()
            try:
                self.assertTrue(entered.wait(2))
                closer.start()
                self.assertTrue(closed.wait(2))
                lease.__exit__.assert_not_called()
            finally:
                finish.set()
                worker.join(5)
                if closer.ident is not None:
                    closer.join(5)
            self.assertFalse(worker.is_alive())
            lease.__exit__.assert_called_once()

    def test_archive_project_mapping_requires_private_saved_provenance(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            root.chmod(0o700)
            history = root / "history"
            history.mkdir(mode=0o700)
            workspace = "a" * 32
            data = {"id": workspace, "project": "/project"}
            archive = (
                "ses_"
                + hashlib.sha256((workspace + "-v2").encode()).hexdigest()[:12]
                + "_demo"
            )
            state = root / "sessions-v2.json"
            state.write_text(json.dumps({"host_sessions": {"ses_demo": archive}}))
            state.chmod(0o600)
            saved = history / (archive + ".json")
            saved.write_text(
                json.dumps(
                    {
                        "info": {"id": archive, "location": {"directory": "/project"}},
                        "messages": [{"text": "PRIVATE_TRANSCRIPT"}],
                    }
                )
            )
            saved.chmod(0o600)
            self.backend.inventory = Mock(
                return_value=[(root / "workspace.json", data)]
            )
            self.box.valid_session_id = box.valid_session_id
            relationships = self.backend.associations("host-fixture")
            self.assertEqual(len(relationships), 1)
            self.assertEqual(relationships[0]["archive"]["id"], archive)
            self.assertEqual(
                relationships[0]["native_directory"], str(root / "controller")
            )
            self.assertNotIn("PRIVATE_TRANSCRIPT", repr(relationships))
            saved.chmod(0o644)
            self.assertEqual(self.backend.associations("host-fixture"), [])

    def test_terminal_uses_existing_native_helper_with_remote_tty_and_private_control_env(
        self,
    ):
        data = {
            "id": "a" * 32,
            "opencode_version": "2.2.6",
            "container": "oc-box-fixture",
            "home": "/home/demo",
        }
        lease = Mock()
        lease.__enter__ = Mock()
        lease.__exit__ = Mock(return_value=False)
        self.box.valid_session_id = box.valid_session_id
        self.box.container_project = Mock(return_value="/project")
        self.box.PACKAGE = box.PACKAGE
        self.box.ContainerCommand = box.ContainerCommand
        self.backend.selected = Mock(
            return_value=(Path("/private/workspace.json"), data)
        )
        source = (box.PACKAGE / "session_terminal.py").read_text()
        for owner_session, session in (("ses_demo", None), (None, "ses_selected")):
            lease.__enter__.return_value = {
                "session": owner_session,
                "url": "http://127.0.0.1:1234",
                "password": "synthetic-private-control",
            }
            target = session or owner_session
            tail = [
                "/usr/bin/python3",
                "-I",
                "-S",
                "-B",
                "-c",
                source,
                "http://127.0.0.1:1234",
                target,
                "/project",
            ]
            if session:
                tail.append(backend.session_terminal.EXISTING_ONLY_ARGUMENT)
            lease.__exit__.reset_mock()
            with (
                self.subTest(session=session),
                patch.object(backend.workspace_service, "attach", return_value=lease),
                patch.object(
                    backend.workspace_service,
                    "api",
                    return_value={
                        "data": {"id": target, "location": {"directory": "/project"}}
                    },
                ) as api,
            ):
                if session is None:
                    handle = self.backend.terminal(data["id"])
                else:
                    handle = self.backend.terminal(
                        data["id"], session, existing_only=True
                    )
                self.assertEqual(
                    api.call_args.args[-2:], ("GET", "/api/session/" + target)
                )
                self.assertEqual(handle.command[:4], ["podman", "exec", "-i", "-t"])
                self.assertEqual(handle.command[-len(tail) :], tail)
                self.assertNotIn("synthetic-private-control", " ".join(handle.command))
                self.assertNotIn("synthetic-private-control", repr(handle))
                self.assertEqual(
                    handle.environment["OPENCODE_PASSWORD"], "synthetic-private-control"
                )
                self.assertEqual(handle.session_id, target)
                self.assertIs(handle.existing_only, session is not None)
                handle.close()
                lease.__exit__.assert_called_once()

    def test_terminal_distinguishes_unset_owner_session_from_invalid_id(self):
        self.box.valid_session_id = box.valid_session_id
        data = {"id": "a" * 32, "opencode_version": "2.6.4"}
        self.backend.selected = Mock(
            return_value=(Path("/private/workspace.json"), data)
        )
        for session, reason in (
            (None, "owner-session-unselected"),
            ("bad id", "invalid-session"),
        ):
            lease = Mock()
            lease.__enter__ = Mock(return_value={"session": session})
            lease.__exit__ = Mock(return_value=False)
            with (
                self.subTest(session=session),
                patch.object(backend.workspace_service, "attach", return_value=lease),
                patch.object(backend.workspace_service, "api") as api,
                patch.object(backend.workspace_service, "client_command") as client,
                self.assertRaises(backend.TerminalAttachmentError) as caught,
            ):
                self.backend.terminal(data["id"])
            self.assertEqual(caught.exception.reason, reason)
            api.assert_not_called()
            client.assert_not_called()
            lease.__exit__.assert_called_once()

    def test_existing_only_requires_exact_session_and_literal_mode_before_attach(self):
        self.box.valid_session_id = box.valid_session_id
        self.backend.selected = Mock()
        for session, mode, reason in (
            (None, True, "invalid-session"),
            ("", True, "invalid-session"),
            ("ses_../other", True, "invalid-session"),
            ("ses_" + "x" * 200, True, "invalid-session"),
            ("ses_demo", 1, "invalid-mode"),
            ("ses_demo", "existing-only", "invalid-mode"),
        ):
            with (
                self.subTest(session=session, mode=mode),
                self.assertRaises(backend.TerminalAttachmentError) as caught,
            ):
                self.backend.terminal("a" * 32, session, existing_only=mode)
            self.assertEqual(caught.exception.reason, reason)
        self.backend.selected.assert_not_called()

    def test_terminal_refusals_are_fixed_categories_not_private_exception_text(self):
        cases = (
            (
                "Workspace is not running; start it before attaching a client.",
                "workspace-not-running",
            ),
            (
                "Workspace identity changed; refusing live session access.",
                "workspace-identity",
            ),
            (
                "Container workspace mount does not match the host registry.",
                "workspace-mount",
            ),
            (
                "Live service does not match this workspace/version/session.",
                "owner-mismatch",
            ),
            (
                "No ready live OpenCode 2.x workspace service. Start oc-box or 'oc-box web' first; no credentials were refreshed.",
                "owner-unavailable",
            ),
            ("PRIVATE_OUTPUT token=synthetic-private", "workspace-validation"),
        )
        data = {"id": "a" * 32, "opencode_version": "2.2.6"}
        self.backend.selected = Mock(
            return_value=(Path("/private/workspace.json"), data)
        )
        for message, reason in cases:
            with self.subTest(reason=reason):
                lease = Mock()
                lease.__enter__ = Mock(side_effect=box.BoxError(message))
                lease.__exit__ = Mock()
                with patch.object(
                    backend.workspace_service, "attach", return_value=lease
                ):
                    with self.assertRaises(backend.TerminalAttachmentError) as caught:
                        self.backend.terminal(data["id"])
                self.assertEqual(caught.exception.reason, reason)
                self.assertNotIn("PRIVATE_OUTPUT", str(caught.exception))
                self.assertNotIn("synthetic-private", str(caught.exception))
                lease.__exit__.assert_not_called()

    def test_terminal_session_api_failure_releases_lease_and_hides_private_output(self):
        data = {"id": "a" * 32, "opencode_version": "2.2.6"}
        lease = Mock()
        lease.__enter__ = Mock(return_value={"session": "ses_demo"})
        lease.__exit__ = Mock(return_value=False)
        self.box.valid_session_id = box.valid_session_id
        self.backend.selected = Mock(
            return_value=(Path("/private/workspace.json"), data)
        )
        with (
            patch.object(backend.workspace_service, "attach", return_value=lease),
            patch.object(
                backend.workspace_service,
                "api",
                side_effect=box.BoxError("PRIVATE_OUTPUT"),
            ),
        ):
            with self.assertRaises(backend.TerminalAttachmentError) as caught:
                self.backend.terminal(data["id"])
        self.assertEqual(caught.exception.reason, "session-unavailable")
        self.assertNotIn("PRIVATE_OUTPUT", str(caught.exception))
        lease.__exit__.assert_called_once()

    def test_editable_self_workspace_refuses_before_inspection_but_isolated_app_validates(
        self,
    ):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            project = root / "checkout"
            project.mkdir()
            application = root / "isolated-application"
            application.mkdir()
            with patch.dict(os.environ, {"OC_BOX_STATE_HOME": str(root / "state")}):
                path, data = box.create_workspace(project, "debian")
                data["opencode_version"] = "2.2.6"
                box.atomic_json(path, data)
                dashboard = backend.DashboardBackend(box)
                before = path.read_bytes()
                with (
                    patch.object(box, "APP", project),
                    patch.object(box, "podman") as podman,
                ):
                    with self.assertRaises(backend.TerminalAttachmentError) as caught:
                        dashboard.terminal(data["id"])
                    self.assertEqual(caught.exception.reason, "trusted-path-exposure")
                    self.assertNotIn(str(project), str(caught.exception))
                    podman.assert_not_called()
                info = {
                    "Config": {"Labels": {box.LABEL: data["id"]}},
                    "State": {"Running": True},
                    "Mounts": [{"Source": str(project), "Destination": str(project)}],
                }
                with (
                    patch.object(box, "APP", application),
                    patch.object(
                        box,
                        "podman",
                        return_value=subprocess.CompletedProcess(
                            [], 0, json.dumps([info]), ""
                        ),
                    ) as podman,
                ):
                    backend.workspace_service.validate_workspace(
                        dashboard._queries, path, data
                    )
                    self.assertTrue(podman.call_args.kwargs["private"])
                    self.assertEqual(podman.call_args.kwargs["timeout"], 20)
                self.assertEqual(path.read_bytes(), before)
                self.assertEqual((project / box.MARKER).read_text().strip(), data["id"])

    def test_cross_thread_terminal_and_session_leases_reset_contextvars_cleanly(self):
        import contextlib

        data = {
            "id": "a" * 32,
            "project": "/projects/example",
            "opencode_version": "2.5.1",
        }
        dashboard = backend.DashboardBackend(box)
        ws = backend.workspace_service
        expected_vars = ("synthetic-stream", (data["id"], "ctr", {"DEV": "1"}))
        main_tid = threading.get_ident()

        released = []
        observed_vars = []
        concurrent_barrier = [None]
        deferred_entered = threading.Event()
        deferred_release = threading.Event()

        @contextlib.contextmanager
        def fake_attach(_box, _path, _data):
            stream_token = ws._ATTACH_STREAM.set("synthetic-stream")
            device_token = ws._DEVICE_LEASE.set((data["id"], "ctr", {"DEV": "1"}))
            try:
                yield {
                    "url": "http://127.0.0.1:43210",
                    "session": "ses_demo",
                    "version": "2.5.1",
                }
            finally:
                try:
                    ws._DEVICE_LEASE.reset(device_token)
                finally:
                    ws._ATTACH_STREAM.reset(stream_token)
                released.append(threading.get_ident())

        def fake_api(_box, _data, _conn, method, target, value=None, **kwargs):
            if target == "/api/concurrent" and concurrent_barrier[0] is not None:
                # Force genuine simultaneous execution inside _LeaseHolder.run().
                concurrent_barrier[0].wait(timeout=5)
            if target == "/api/deferred":
                deferred_entered.set()
                self.assertTrue(deferred_release.wait(timeout=5))
            observed_vars.append((ws._ATTACH_STREAM.get(), ws._DEVICE_LEASE.get()))
            if target in ("/api/info", "/api/concurrent", "/api/deferred"):
                return {"data": {"pid": 1234, "version": "2.5.1"}}
            return {
                "data": {
                    "id": "ses_demo",
                    "location": {"directory": "/projects/example"},
                }
            }

        def fake_client_command(_box, _data, _conn, arguments, **kwargs):
            observed_vars.append((ws._ATTACH_STREAM.get(), ws._DEVICE_LEASE.get()))
            return box.ContainerCommand(["podman", "exec", "-it"], {"TERM": "xterm"})

        with (
            patch.object(dashboard, "selected", return_value=(Path("/reg"), data)),
            patch.object(ws, "attach", side_effect=fake_attach),
            patch.object(ws, "api", side_effect=fake_api),
            patch.object(ws, "client_command", side_effect=fake_client_command),
            patch.object(box, "container_project", return_value="/projects/example"),
        ):
            # 1. Terminal lease: entered on worker thread, closed on main thread.
            result = {}
            worker_errors = []
            worker_ambient = {}

            def open_in_worker():
                try:
                    result["handle"] = dashboard.terminal(data["id"])
                    worker_ambient["terminal"] = (
                        ws._ATTACH_STREAM.get(),
                        ws._DEVICE_LEASE.get(),
                    )
                except BaseException as exc:
                    worker_errors.append(exc)

            worker = threading.Thread(target=open_in_worker)
            worker.start()
            worker.join(timeout=5)
            self.assertFalse(worker.is_alive())
            self.assertEqual(worker_errors, [])
            self.assertNotEqual(worker.ident, main_tid)
            self.assertEqual(worker_ambient["terminal"], (None, None))
            self.assertEqual(observed_vars, [expected_vars, expected_vars])
            # Closing on the main thread (different Context) must succeed cleanly.
            result["handle"].close()
            result["handle"].close()  # idempotent
            self.assertEqual(released, [main_tid])
            self.assertEqual(
                (ws._ATTACH_STREAM.get(), ws._DEVICE_LEASE.get()), (None, None)
            )

            # 2. Session connection lease: entered on worker thread, genuinely overlapping
            #    concurrent requests inside _LeaseHolder.run(), closed on main thread.
            observed_vars.clear()
            released.clear()
            conn_holder = {}

            def open_sessions_in_worker():
                try:
                    conn_holder["conn"] = dashboard.session_connection(data["id"])
                    worker_ambient["sessions"] = (
                        ws._ATTACH_STREAM.get(),
                        ws._DEVICE_LEASE.get(),
                    )
                except BaseException as exc:
                    worker_errors.append(exc)

            worker2 = threading.Thread(target=open_sessions_in_worker)
            worker2.start()
            worker2.join(timeout=5)
            self.assertFalse(worker2.is_alive())
            self.assertEqual(worker_errors, [])
            self.assertEqual(worker_ambient["sessions"], (None, None))

            concurrent_barrier[0] = threading.Barrier(2)
            req_errors = []
            req_ambient = []

            def concurrent_req():
                try:
                    conn_holder["conn"].request("GET", "/api/concurrent")
                    req_ambient.append(
                        (ws._ATTACH_STREAM.get(), ws._DEVICE_LEASE.get())
                    )
                except BaseException as exc:
                    req_errors.append(exc)

            t1 = threading.Thread(target=concurrent_req)
            t2 = threading.Thread(target=concurrent_req)
            t1.start()
            t2.start()
            t1.join(timeout=5)
            t2.join(timeout=5)
            self.assertFalse(t1.is_alive())
            self.assertFalse(t2.is_alive())
            self.assertEqual(req_errors, [])
            self.assertEqual(req_ambient, [(None, None), (None, None)])
            # 1 initial /api/info probe + 2 concurrent /api/concurrent requests.
            self.assertEqual(observed_vars, [expected_vars] * 3)
            conn_holder["conn"].close()
            conn_holder["conn"].close()  # idempotent
            self.assertEqual(released, [main_tid])
            self.assertEqual(
                (ws._ATTACH_STREAM.get(), ws._DEVICE_LEASE.get()), (None, None)
            )

            # 3. Deferred cross-thread release: entered on worker A, in-flight request
            #    paused on worker B (while worker A is still alive so pthread IDs stay distinct),
            #    close() called on main thread -> worker B releases.
            observed_vars.clear()
            released.clear()
            conn_holder.clear()
            concurrent_barrier[0] = None
            worker_a_opened = threading.Event()
            worker_a_finish = threading.Event()

            def open_sessions_held():
                try:
                    conn_holder["conn"] = dashboard.session_connection(data["id"])
                    worker_a_opened.set()
                    worker_a_finish.wait(timeout=5)
                except BaseException as exc:
                    worker_errors.append(exc)
                    worker_a_opened.set()

            worker_a = threading.Thread(target=open_sessions_held)
            worker_a.start()
            self.assertTrue(worker_a_opened.wait(timeout=5))
            self.assertEqual(worker_errors, [])

            deferred_errors = []

            def inflight_req():
                try:
                    conn_holder["conn"].request("GET", "/api/deferred")
                except BaseException as exc:
                    deferred_errors.append(exc)

            worker_b = threading.Thread(target=inflight_req)
            worker_b.start()
            self.assertTrue(deferred_entered.wait(timeout=5))
            conn_holder["conn"].close()
            self.assertEqual(released, [])  # still held while worker_b is in-flight
            deferred_release.set()
            worker_b.join(timeout=5)
            worker_a_finish.set()
            worker_a.join(timeout=5)
            self.assertFalse(worker_a.is_alive())
            self.assertFalse(worker_b.is_alive())
            self.assertEqual(deferred_errors, [])
            self.assertEqual(released, [worker_b.ident])
            self.assertNotIn(worker_b.ident, (worker_a.ident, main_tid))

        # 4. _LeaseHolder lifecycle guards: failed enter, post-close run, double enter,
        #    and genuine __exit__ exception propagation.
        @contextlib.contextmanager
        def failing_enter():
            raise RuntimeError("enter failed")
            yield  # pragma: no cover

        bad_enter = backend._LeaseHolder(failing_enter())
        with self.assertRaisesRegex(RuntimeError, "enter failed"):
            bad_enter.enter()
        bad_enter.close()  # no-op when enter never succeeded
        with self.assertRaisesRegex(RuntimeError, "not active"):
            bad_enter.run(lambda: None)

        @contextlib.contextmanager
        def failing_exit():
            try:
                yield "ok"
            finally:
                raise RuntimeError("real cleanup failure")

        holder = backend._LeaseHolder(failing_exit())
        self.assertEqual(holder.enter(), "ok")
        with self.assertRaisesRegex(RuntimeError, "cannot be re-entered"):
            holder.enter()
        with self.assertRaisesRegex(RuntimeError, "real cleanup failure"):
            holder.close()
        holder.close()  # second close after failed exit is a safe no-op
        with self.assertRaisesRegex(RuntimeError, "not active"):
            holder.run(lambda: None)


class EphemeralHostServiceTests(unittest.TestCase):
    def test_production_box_run_accepts_package_and_flat_main_and_rejects_mocks(self):
        self.assertTrue(backend._is_production_box_run(box))
        self.assertFalse(backend._is_production_box_run(SimpleNamespace(run=Mock())))
        self.assertFalse(
            backend._is_production_box_run(SimpleNamespace(run=lambda *a: None))
        )
        # Simulate GitHub flat install where oc_box.py runs as __main__.
        original_module = box.run.__module__
        try:
            box.run.__module__ = "__main__"
            self.assertTrue(backend._is_production_box_run(box))
        finally:
            box.run.__module__ = original_module

    def test_host_service_present_detection_and_fail_safe_guards(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_home = root / "state"
            # 1. Missing opencode state dir -> False (no host service running).
            self.assertFalse(
                backend._host_service_present(
                    {"HOME": str(root), "XDG_STATE_HOME": str(state_home)}
                )
            )
            # 2. Empty or unrelated files -> False.
            oc_dir = state_home / "opencode"
            oc_dir.mkdir(parents=True, mode=0o700)
            (oc_dir / "other.json").write_text("{}", encoding="utf-8")
            self.assertFalse(
                backend._host_service_present(
                    {"HOME": str(root), "XDG_STATE_HOME": str(state_home)}
                )
            )
            # 3. service.json -> True.
            svc = oc_dir / "service.json"
            svc.write_text("{}", encoding="utf-8")
            self.assertTrue(
                backend._host_service_present(
                    {"HOME": str(root), "XDG_STATE_HOME": str(state_home)}
                )
            )
            svc.unlink()
            # 4. Named service-<name>.json -> True.
            named = oc_dir / "service-work.json"
            named.write_text("{}", encoding="utf-8")
            self.assertTrue(
                backend._host_service_present(
                    {"HOME": str(root), "XDG_STATE_HOME": str(state_home)}
                )
            )
            named.unlink()
            # 5. Symlinked leaf opencode state dir -> fail-safe True.
            link_state = root / "link_state"
            link_state.mkdir(mode=0o700)
            (link_state / "opencode").symlink_to(oc_dir)
            self.assertTrue(
                backend._host_service_present(
                    {"HOME": str(root), "XDG_STATE_HOME": str(link_state)}
                )
            )
            # 6. Intermediate ancestor symlink AND dangling ancestor symlink -> fail-safe True!
            anc_home = root / "anc_home"
            (anc_home / ".local").mkdir(parents=True, mode=0o700)
            (anc_home / ".local" / "state").symlink_to(state_home)
            self.assertTrue(backend._host_service_present({"HOME": str(anc_home)}))

            dangling_home = root / "dangling_home"
            (dangling_home / ".local").mkdir(parents=True, mode=0o700)
            (dangling_home / ".local" / "state").symlink_to(root / "does-not-exist")
            self.assertTrue(backend._host_service_present({"HOME": str(dangling_home)}))

            # 7. Writable by a shared group or by everyone -> fail-safe True.
            for mode, own_group in ((0o770, False), (0o707, True)):
                os.chmod(oc_dir, mode)
                with patch.object(
                    history_reader, "_group_is_own", return_value=own_group
                ):
                    self.assertTrue(
                        backend._host_service_present(
                            {"HOME": str(root), "XDG_STATE_HOME": str(state_home)}
                        )
                    )
            os.chmod(oc_dir, 0o700)

            # 8. Relative / traversal / NUL / missing XDG_STATE_HOME or HOME -> fail-safe True
            #    (never falls back to HOME when XDG_STATE_HOME is set relative!).
            for bad_env in (
                {},
                None,
                {"HOME": "relative"},
                {"HOME": str(root), "XDG_STATE_HOME": "relative/state"},
                {"HOME": str(root), "XDG_STATE_HOME": f"{state_home}/../state"},
                {"HOME": str(root), "XDG_STATE_HOME": f"{state_home}\0bad"},
                {"HOME": f"{root}//state"},
            ):
                with self.subTest(bad_env=bad_env):
                    self.assertTrue(backend._host_service_present(bad_env))

            # 9. Relative XDG_DATA_HOME refuses ephemeral host service (prevents DB split-brain).
            dash = backend.DashboardBackend(box)
            self.assertIsNone(
                dash._open_ephemeral_host_service(
                    {
                        "HOME": str(root),
                        "XDG_STATE_HOME": str(state_home),
                        "XDG_DATA_HOME": "relative/data",
                        "PATH": "/usr/bin:/bin",
                    }
                )
            )

    def test_ephemeral_service_validates_requests_atexit_and_cleans_up_on_startup_failure(
        self,
    ):
        from http.server import BaseHTTPRequestHandler, HTTPServer

        # 1. Startup failure (immediate non-zero exit) closes & removes temp dir cleanly.
        with tempfile.TemporaryDirectory() as tmp:
            bad_env = {"HOME": tmp, "PATH": "/usr/bin:/bin"}
            svc = backend._EphemeralHostService("/bin/false", bad_env)
            with self.assertRaises(backend.DashboardError):
                with svc:
                    pass  # pragma: no cover
            self.assertTrue(svc._closed)
            self.assertIsNone(svc._tmp_dir)
            self.assertEqual(repr(svc), "<_EphemeralHostService>")

        # 2. Per-instance atexit hooks do not unregister other live instances.
        registered = []
        unregistered = []
        svc_a = backend._EphemeralHostService("/bin/true", {"HOME": "/tmp"})
        svc_b = backend._EphemeralHostService("/bin/true", {"HOME": "/tmp"})
        ref_a = backend.weakref.ref(svc_a)
        ref_b = backend.weakref.ref(svc_b)

        def hook_a():
            backend._cleanup_weak_service(ref_a)

        def hook_b():
            backend._cleanup_weak_service(ref_b)

        svc_a._atexit_hook = hook_a
        svc_b._atexit_hook = hook_b
        self.assertIsNot(hook_a, hook_b)
        with patch.object(
            backend.atexit, "unregister", side_effect=unregistered.append
        ):
            svc_a.close()
            self.assertEqual(unregistered, [hook_a])
            svc_b.close()
            self.assertEqual(unregistered, [hook_a, hook_b])
        del registered

        # 3. HTTP client rejects bad methods/targets, redirects, cookies, compressed bodies,
        #    non-2xx, and unauth/mismatched PID in _verify_ready.
        response_cfg = {
            "status": 200,
            "headers": {},
            "body": b'{"ok":true}',
            "require_auth": False,
        }

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                return

            def do_GET(self):
                if response_cfg["require_auth"] and "Authorization" not in self.headers:
                    self.send_response(401)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self.send_response(response_cfg["status"])
                for k, v in response_cfg["headers"].items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(response_cfg["body"])))
                self.end_headers()
                self.wfile.write(response_cfg["body"])

        srv = HTTPServer(("127.0.0.1", 0), Handler)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            svc = backend._EphemeralHostService("/bin/true", {"HOME": "/tmp"})
            svc._process = SimpleNamespace(poll=lambda: None, stdin=None, stdout=None)
            svc.pid = 4242
            svc.port = srv.server_port
            svc._password = "SECRET_NEVER_LEAK"
            svc._cli_env = {"XDG_STATE_HOME": "/tmp/iso"}
            self.assertNotIn("SECRET_NEVER_LEAK", repr(svc))
            self.assertEqual(svc.request("GET", "/api/info"), {"ok": True})
            self.assertEqual(
                svc.cli_env(include_password=True)["OPENCODE_PASSWORD"],
                "SECRET_NEVER_LEAK",
            )

            for bad_method, bad_target in (
                ("TRACE", "/api/info"),
                ("GET", "http://127.0.0.1/api/info"),
                ("GET", "//evil/api/info"),
                ("GET", "/api/info\\evil"),
                ("GET", "/api/info#frag"),
                ("GET", "/api/info\r\nX-Evil: 1"),
                ("GET", "/api/info bad"),
                ("GET", "/api/caf\u00e9"),
            ):
                with self.assertRaises(backend.DashboardError):
                    svc.request(bad_method, bad_target)

            for bad_headers in (
                {"Location": "http://127.0.0.1/other"},
                {"Set-Cookie": "sid=1"},
                {"Content-Encoding": "gzip"},
            ):
                response_cfg["headers"] = bad_headers
                with self.assertRaises(backend.DashboardError):
                    svc.request("GET", "/api/info")

            response_cfg["headers"] = {}
            response_cfg["status"] = 500
            with self.assertRaises(backend.DashboardError):
                svc.request("GET", "/api/info")

            response_cfg["status"] = 204
            response_cfg["body"] = b""
            self.assertIsNone(svc.request("GET", "/api/info"))

            # _verify_ready rejects unauthenticated 200 (must be 401) and PID mismatch!
            response_cfg["status"] = 200
            response_cfg["body"] = b'{"pid":4242,"version":"2.5.1"}'
            response_cfg["require_auth"] = False
            with self.assertRaises(backend.DashboardError):
                svc._verify_ready(backend.time.monotonic() + 5.0)

            response_cfg["require_auth"] = True
            response_cfg["body"] = b'{"pid":9999,"version":"2.5.1"}'
            with self.assertRaises(backend.DashboardError):
                svc._verify_ready(backend.time.monotonic() + 5.0)

            # Dead child -> cli_env refuses handing out credentials.
            svc._process = SimpleNamespace(poll=lambda: 1, stdin=None, stdout=None)
            with self.assertRaises(backend.DashboardError):
                svc.cli_env(include_password=True)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_session_connection_uses_reaped_ephemeral_server_against_real_v2_without_service_json(
        self,
    ):
        opencode_bin = Path("/opt/oc-box/runtime/bin/opencode")
        if not (opencode_bin.is_file() and os.access(opencode_bin, os.X_OK)):
            self.skipTest("Local stock OpenCode 2.x binary not available")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            data_home = home / ".local" / "share"
            state_home = home / ".local" / "state"
            config_home = home / ".local" / "config"
            cache_home = home / ".local" / "cache"
            for d in (home, data_home, state_home, config_home, cache_home):
                d.mkdir(parents=True, mode=0o700, exist_ok=True)
            bin_dir = root / "bin"
            bin_dir.mkdir(mode=0o700)
            (bin_dir / "opencode").symlink_to(opencode_bin)
            host_env = {
                "PATH": f"{bin_dir}:/usr/bin:/bin",
                "HOME": str(home),
                "XDG_DATA_HOME": str(data_home),
                "XDG_STATE_HOME": str(state_home),
                "XDG_CONFIG_HOME": str(config_home),
                "XDG_CACHE_HOME": str(cache_home),
            }
            dash = backend.DashboardBackend(box)
            with patch.object(box, "maintenance_host_env", return_value=dict(host_env)):
                conn = dash.session_connection()
                try:
                    self.assertEqual(conn.origin, "host")
                    self.assertTrue(conn.store.startswith(str(data_home)))
                    info = conn.request("GET", "/api/info")
                    info_data = info.get("data", info)
                    pid = info_data["pid"]
                    self.assertIsInstance(pid, int)
                    self.assertGreater(pid, 0)
                    self.assertEqual(
                        conn.ownership("host", conn.store, ()), "process-local"
                    )
                    # Listing sessions works via ephemeral serve --stdio.
                    sessions = conn.request("GET", "/api/session?limit=5")
                    self.assertIsInstance(sessions, dict)
                    # Real host XDG_STATE_HOME MUST NOT contain service*.json!
                    oc_state = state_home / "opencode"
                    found = list(oc_state.glob("service*")) if oc_state.exists() else []
                    self.assertEqual(found, [])
                finally:
                    conn.close()

                # Ephemeral process MUST be positively reaped after close()!
                with self.assertRaises(ProcessLookupError):
                    os.kill(pid, 0)
                oc_state = state_home / "opencode"
                self.assertEqual(
                    list(oc_state.glob("service*")) if oc_state.exists() else [], []
                )

                # Once a real host service.json IS present, _open_ephemeral_host_service
                # returns None so existing host OpenCode services are reused safely.
                oc_state.mkdir(parents=True, mode=0o700, exist_ok=True)
                (oc_state / "service.json").write_text("{}", encoding="utf-8")
                self.assertIsNone(dash._open_ephemeral_host_service(host_env))

    def test_dashboard_backend_collect_computes_live_container_cpu_across_polls(self):
        with tempfile.TemporaryDirectory(prefix="oc-tui-cpu-") as tmp:
            root = Path(tmp)
            project = root / "proj"
            project.mkdir()
            with patch.dict(os.environ, {"OC_BOX_STATE_HOME": str(root / "state")}):
                path, data = box.create_workspace(project, "tumbleweed")
                cid = "d" * 64
                info = {
                    "Id": cid,
                    "Config": {"Labels": {box.LABEL: data["id"]}},
                    "State": {
                        "Running": True,
                        "Status": "running",
                        "StartedAt": "2026-12-15T16:11:45Z",
                        "ExitCode": 0,
                        "OOMKilled": False,
                    },
                    "HostConfig": {
                        "Memory": 24 * 1024**3,
                        "NanoCpus": 8_000_000_000,
                        "PidsLimit": 4096,
                    },
                    "Driver": "overlay",
                    "Created": "2026-12-15T16:11:40Z",
                    "RestartCount": 0,
                }
                samples = iter(
                    [
                        {
                            "ContainerID": cid,
                            "CPU": 106.4,
                            "CPUNano": 14_000_000_000_000,
                            "SystemNano": 1_797_360_000_000_000_000,
                            "MemUsage": 4 * 1024**3,
                            "MemLimit": 24 * 1024**3,
                            "MemPerc": 16.7,
                            "PIDs": 180,
                            "BlockInput": 0,
                            "BlockOutput": 0,
                        },
                        {
                            "ContainerID": cid,
                            "CPU": 106.7,
                            "CPUNano": 14_008_000_000_000,
                            "SystemNano": 1_797_360_002_000_000_000,
                            "MemUsage": 4 * 1024**3,
                            "MemLimit": 24 * 1024**3,
                            "MemPerc": 16.7,
                            "PIDs": 184,
                            "BlockInput": 0,
                            "BlockOutput": 0,
                        },
                    ]
                )

                def fake_podman(*args, **kwargs):
                    if args[:2] == ("container", "inspect"):
                        return subprocess.CompletedProcess(
                            args, 0, json.dumps([info]), ""
                        )
                    if args[:2] == ("volume", "inspect"):
                        return subprocess.CompletedProcess(
                            args,
                            0,
                            json.dumps(
                                [
                                    {
                                        "Labels": {box.LABEL: data["id"]},
                                        "Mountpoint": str(root / "home"),
                                    }
                                ]
                            ),
                            "",
                        )
                    if args[:1] == ("stats",):
                        return subprocess.CompletedProcess(
                            args, 0, json.dumps(next(samples)) + "\n", ""
                        )
                    raise AssertionError(f"Unexpected podman call: {args}")

                dash = backend.DashboardBackend(box)
                with (
                    patch.object(box, "podman", side_effect=fake_podman),
                    patch.object(
                        backend.status_report.resource_monitor,
                        "read_status",
                        return_value=None,
                    ),
                ):
                    r1 = dash.collect(scan_storage=False)
                    r2 = dash.collect(scan_storage=False)
                self.assertAlmostEqual(
                    r1["workspaces"][0]["metrics"]["cpu_percent"], 106.4
                )
                self.assertAlmostEqual(
                    r2["workspaces"][0]["metrics"]["cpu_percent"], 400.0
                )


if __name__ == "__main__":
    unittest.main()
