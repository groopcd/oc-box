import contextlib
from datetime import datetime, timezone
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from oc_box import oc_box as box, status_report as status

APP = Path(__file__).resolve().parents[1]


class StatusTests(unittest.TestCase):
    def setUp(self):
        prerequisites = patch.object(
            status.dependencies, "probe", return_value=(True, "available")
        )
        prerequisites.start()
        self.addCleanup(prerequisites.stop)
        self.tmp = tempfile.TemporaryDirectory(prefix="oc-box-status-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.env = patch.dict(
            os.environ, {"OC_BOX_STATE_HOME": str(self.root / "registry")}
        )
        self.env.start()
        self.addCleanup(self.env.stop)
        self.project = self.root / "project with spaces"
        self.project.mkdir()
        self.path, self.data = box.create_workspace(self.project, "tumbleweed")
        box.atomic_json(
            box.session_file(self.path),
            {
                "last": "ses_latest",
                "sessions": ["ses_latest"],
                "host_sessions": {"ses_latest": "ses_host_archive"},
            },
        )
        self.now = datetime(2026, 11, 5, 12, 0, tzinfo=timezone.utc)
        self.info = {
            "Id": "c" * 64,
            "Config": {"Labels": {box.LABEL: self.data["id"]}},
            "State": {
                "Running": True,
                "Status": "running",
                "StartedAt": "2026-11-05T11:00:00Z",
                "ExitCode": 0,
                "OOMKilled": False,
            },
            "HostConfig": {
                "Memory": 8 * 1024**3,
                "NanoCpus": 4_000_000_000,
                "PidsLimit": 2048,
            },
            "SizeRw": 12 * 1024**2,
            "SizeRootFs": 512 * 1024**2,
            "Driver": "overlay",
            "Created": "2026-11-04T11:00:00Z",
            "RestartCount": 1,
        }
        self.volume = {
            "Labels": {box.LABEL: self.data["id"]},
            "Mountpoint": str(self.root / "private-home"),
        }
        self.spec = {
            "name": self.data["container"],
            "labels": {box.LABEL: self.data["id"]},
            "resource_limits": {
                "cpu": {"quota": 400_000, "period": 100_000},
                "memory": {"limit": 8 * 1024**3},
                "pids": {"limit": 2048},
            },
        }
        self.calls = []

    def podman(self, *args, **kwargs):
        self.calls.append(args)
        if args[:2] == ("container", "inspect"):
            return subprocess.CompletedProcess(args, 0, json.dumps([self.info]), "")
        if args == (
            "generate",
            "spec",
            "--compact",
            "--name=false",
            "--",
            self.info["Id"],
        ):
            return subprocess.CompletedProcess(args, 0, json.dumps(self.spec), "")
        if args[:2] == ("volume", "inspect"):
            return subprocess.CompletedProcess(args, 0, json.dumps([self.volume]), "")
        if args[0] == "stats":
            return subprocess.CompletedProcess(
                args,
                0,
                json.dumps(
                    {
                        "ContainerID": self.info["Id"],
                        "CPU": 23.5,
                        "MemUsage": 300 * 1024**2,
                        "MemLimit": 8 * 1024**3,
                        "MemPerc": 3.66,
                        "PIDs": 8,
                        "BlockInput": 1024,
                        "BlockOutput": 2048,
                    }
                )
                + "\n",
                "",
            )
        self.fail(f"Unexpected command (must never start/exec): {args}")

    def collect(self):
        with patch.object(status, "directory_bytes", return_value=(4096, None)):
            return status.collect_reports(
                [(self.path, self.data)],
                podman=self.podman,
                session_state=box.session_state,
            )

    def test_running_metrics_limits_storage_and_sessions(self):
        report = self.collect()
        item = report["workspaces"][0]
        self.assertEqual(item["state"], "running")
        self.assertEqual(item["metrics"]["cpu_percent"], 23.5)
        self.assertEqual(item["metrics"]["memory_bytes"], 300 * 1024**2)
        self.assertEqual(item["metrics"]["pids"], 8)
        self.assertEqual(item["limits"]["cpu_cores"], 4)
        self.assertEqual(item["storage"]["writable_layer_bytes"], 12 * 1024**2)
        self.assertEqual(item["storage"]["private_home_bytes"], 4096)
        self.assertEqual(item["storage"]["project_bytes"], 4096)
        self.assertEqual(item["session_id"], "ses_latest")
        self.assertEqual(item["host_archive_id"], "ses_host_archive")
        self.assertFalse(any("start" in call or "exec" in call for call in self.calls))
        command = next(call for call in self.calls if call[0] == "stats")
        self.assertIn("--no-stream", command)
        self.assertEqual(command[-1], self.info["Id"])

    def test_dashboard_fast_sample_avoids_size_walks_and_preserves_saved_limits(self):
        self.info["HostConfig"]["NanoCpus"] = 2_000_000_000
        self.info["Config"]["Env"] = ["PRIVATE_VALUE=never-display-this"]
        self.info["Mounts"] = [
            {
                "Type": "bind",
                "Source": str(self.project),
                "Destination": "/project",
                "RW": True,
                "Secret": "never-display-this",
            }
        ]
        with patch.object(
            status, "directory_bytes", side_effect=AssertionError("slow scan")
        ):
            report = status.collect_reports(
                [(self.path, self.data)],
                podman=self.podman,
                session_state=box.session_state,
                scan_storage=False,
            )
        item = report["workspaces"][0]
        self.assertEqual(item["limits"]["cpu_cores"], 2)
        self.assertEqual(item["effective_limits"]["cpu_cores"], 2)
        self.assertEqual(item["configured_limits"]["cpu_cores"], "4")
        self.assertIsNone(item["storage"]["project_bytes"])
        self.assertEqual(item["mounts"][0]["destination"], "/project")
        self.assertNotIn("never-display-this", json.dumps(report))
        self.assertFalse(any("--size" in call for call in self.calls))

    def test_missing_effective_fields_do_not_masquerade_as_observed_saved_values(self):
        self.info["HostConfig"] = {}
        item = self.collect()["workspaces"][0]
        self.assertEqual(item["configured_limits"]["cpu_cores"], "4")
        self.assertEqual(
            item["effective_limits"],
            {"cpu_cores": None, "memory_bytes": None, "pids": None},
        )

    def test_stopped_container_has_storage_but_no_live_sample(self):
        self.info["State"].update(
            Running=False, Status="exited", ExitCode=137, OOMKilled=True
        )
        report = self.collect()
        item = report["workspaces"][0]
        self.assertEqual(item["state"], "exited")
        self.assertIsNone(item["metrics"])
        self.assertIsNone(item["uptime_seconds"])
        self.assertEqual(item["exit_code"], 137)
        self.assertTrue(item["oom_killed"])
        self.assertEqual(item["storage"]["private_home_bytes"], 4096)
        self.assertFalse(any(call[0] == "stats" for call in self.calls))

    def stop(self, status="exited"):
        self.info["State"].update(Running=False, Status=status)

    def test_stopped_container_reports_the_limits_of_its_next_start(self):
        # Inspect keeps the last run's limits after `update` on a stopped one.
        self.spec["resource_limits"] = {
            "cpu": {"quota": 200_000, "period": 100_000},
            "memory": {"limit": 3 * 1024**3},
            "pids": {"limit": 512},
        }
        expected = {"cpu_cores": 2, "memory_bytes": 3 * 1024**3, "pids": 512}
        for state in ("created", "configured", "exited", "stopped"):
            with self.subTest(state):
                self.stop(state)
                report = self.collect()
                item = report["workspaces"][0]
                self.assertEqual(item["limits"], expected)
                self.assertEqual(item["effective_limits"], expected)
                # The saved record is reported separately and left as it is.
                self.assertEqual(item["configured_limits"]["cpu_cores"], "4")
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    status.print_report(report)
                self.assertIn("Limits: 2.0 CPUs | 512 processes", out.getvalue())
                self.assertIn("/ 3.0 GiB", out.getvalue())
        self.assertFalse(
            any({"start", "stop", "update", "exec"} & set(c) for c in self.calls)
        )

    def test_stopped_container_reports_unlimited_values(self):
        self.stop()
        self.spec["resource_limits"] = {"pids": {"limit": -1}}
        report = self.collect()
        item = report["workspaces"][0]
        self.assertEqual(
            item["effective_limits"], {"cpu_cores": 0, "memory_bytes": 0, "pids": 0}
        )
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            status.print_report(report)
        self.assertIn("Limits: unlimited CPUs | unlimited processes", out.getvalue())
        self.assertIn("/ unlimited", out.getvalue())

    def test_unreadable_stopped_limits_are_not_taken_from_inspect(self):
        self.stop()
        self.info["HostConfig"]["NanoCpus"] = 2_000_000_000
        real = self.podman

        def failing(*args, **kwargs):
            if args[0] == "generate":
                return subprocess.CompletedProcess(args, 125, "", "unknown command")
            return real(*args, **kwargs)

        def timing_out(*args, **kwargs):
            if args[0] == "generate":
                raise box.BoxError("Podman timed out.")
            return real(*args, **kwargs)

        other = {**self.spec, "labels": {box.LABEL: "someone-else"}}
        bare = {k: v for k, v in self.spec.items() if k != "resource_limits"}
        for name, podman, spec in (
            ("command", failing, self.spec),
            ("timeout", timing_out, self.spec),
            ("owner", real, other),
            ("no resources", real, bare),
        ):
            with self.subTest(name):
                self.spec = spec
                item = status.collect_reports(
                    [(self.path, self.data)],
                    podman=podman,
                    session_state=box.session_state,
                    scan_storage=False,
                )["workspaces"][0]
                self.assertEqual(item["state"], "exited")
                self.assertEqual(
                    item["effective_limits"],
                    {"cpu_cores": None, "memory_bytes": None, "pids": None},
                )
                self.assertEqual(item["limits"]["cpu_cores"], "4")
                self.assertIn("saved ones", " ".join(item["notes"]))

    def stopped_memory(self):
        """Return (effective memory, spec reads) for one more refresh."""
        self.calls.clear()
        item = self.collect()["workspaces"][0]
        reads = sum(call[0] == "generate" for call in self.calls)
        return item["effective_limits"]["memory_bytes"], reads

    def test_repeated_refreshes_reuse_the_stopped_limits(self):
        self.stop()
        self.assertEqual(self.stopped_memory(), (8 * 1024**3, 1))
        for _ in range(3):
            self.assertEqual(self.stopped_memory(), (8 * 1024**3, 0))

    def test_stopped_limits_are_read_again_after_a_local_change(self):
        self.stop()
        folder = self.path.parent
        intent = folder / "intent"

        def reset_to_the_saved_value():
            # Writes and removes its intent but leaves workspace.json alone.
            intent.touch()
            intent.unlink()

        changes = {
            "saved record": lambda: box.atomic_json(self.path, self.data),
            "resource intent": reset_to_the_saved_value,
            "start and stop": lambda: self.info["State"].update(
                FinishedAt="2026-11-05T11:30:00Z"
            ),
            "new container": lambda: self.info.update(Id="d" * 64),
        }
        for size, (name, change) in enumerate(changes.items(), 1):
            with self.subTest(name):
                # An old folder time keeps the next write visibly newer.
                os.utime(folder, ns=(size, size))
                self.collect()
                self.assertEqual(self.stopped_memory()[1], 0)
                self.spec["resource_limits"]["memory"]["limit"] = size * 1024**3
                change()
                self.assertEqual(self.stopped_memory(), (size * 1024**3, 1))

    def test_outside_update_appears_within_thirty_seconds(self):
        self.stop()
        with patch.object(status.time, "monotonic", return_value=1000.0) as clock:
            self.assertEqual(self.stopped_memory(), (8 * 1024**3, 1))
            # `podman update` changes neither inspect nor the workspace folder.
            self.spec["resource_limits"]["memory"]["limit"] = 2 * 1024**3
            clock.return_value = 1010.0
            self.assertEqual(self.stopped_memory(), (8 * 1024**3, 0))
            clock.return_value = 1030.0
            self.assertEqual(self.stopped_memory(), (2 * 1024**3, 1))

    def test_failed_stopped_read_is_retried_at_once(self):
        self.stop()
        spec, self.spec = self.spec, {}
        self.assertEqual(self.stopped_memory(), (None, 1))
        self.spec = spec
        self.assertEqual(self.stopped_memory(), (8 * 1024**3, 1))
        self.assertEqual(self.stopped_memory(), (8 * 1024**3, 0))

    def test_stopped_limits_accept_a_selection_by_full_container_id(self):
        # The web manager and Studio pin the container ID in place of its name.
        self.stop()
        owner = self.data["id"]
        real = self.data["container"]
        cases = (
            (self.info["Id"], real, owner, 8 * 1024**3),
            (self.info["Id"], real, "someone-else", None),
            (real, "another-name", owner, None),
            ("d" * 64, real + "-other", owner, None),
        )
        for step, (selector, name, label, memory) in enumerate(cases, 1):
            with self.subTest(selector=selector, name=name, label=label):
                os.utime(self.path.parent, ns=(step, step))  # no reuse across cases
                self.data["container"] = selector
                self.spec.update(name=name, labels={box.LABEL: label})
                self.assertEqual(self.stopped_memory()[0], memory)

    def test_running_and_paused_limits_still_come_from_inspect(self):
        self.spec["resource_limits"]["memory"]["limit"] = 3 * 1024**3
        for paused in (False, True):
            self.info["State"].update(Paused=paused)
            item = self.collect()["workspaces"][0]
            self.assertEqual(item["effective_limits"]["memory_bytes"], 8 * 1024**3)
        self.assertFalse(any(call[0] == "generate" for call in self.calls))

    def test_owner_mismatch_does_not_measure_unrelated_volume(self):
        self.info["Config"]["Labels"][box.LABEL] = "someone-else"
        self.volume["Labels"][box.LABEL] = "someone-else"
        with patch.object(status, "directory_bytes", return_value=(4096, None)) as scan:
            report = status.collect_reports(
                [(self.path, self.data)],
                podman=self.podman,
                session_state=box.session_state,
            )
        item = report["workspaces"][0]
        self.assertEqual(item["state"], "unavailable")
        self.assertIsNone(item["storage"]["private_home_bytes"])
        self.assertIsNone(item["storage"]["writable_layer_bytes"])
        self.assertEqual(scan.call_count, 1)  # registered project only
        self.assertIn("ownership label mismatch", " ".join(item["notes"]))

    def test_unavailable_stats_are_not_reported_as_zero(self):
        real = self.podman

        def fake(*args, **kwargs):
            if args[0] == "stats":
                raise RuntimeError("stats unavailable")
            return real(*args, **kwargs)

        with patch.object(status, "directory_bytes", return_value=(4096, None)):
            report = status.collect_reports(
                [(self.path, self.data)], podman=fake, session_state=box.session_state
            )
        self.assertIsNone(report["workspaces"][0]["metrics"])
        self.assertIn(
            "Live metrics unavailable", " ".join(report["workspaces"][0]["notes"])
        )

    def test_layer_size_failure_does_not_hide_container_state_or_other_metrics(self):
        real = self.podman
        self.info.pop("SizeRw")
        self.info.pop("SizeRootFs")

        def fake(*args, **kwargs):
            if "--size" in args:
                return subprocess.CompletedProcess(args, 125, "", "cannot measure size")
            return real(*args, **kwargs)

        with patch.object(status, "directory_bytes", return_value=(4096, None)):
            report = status.collect_reports(
                [(self.path, self.data)], podman=fake, session_state=box.session_state
            )
        item = report["workspaces"][0]
        self.assertEqual(item["state"], "running")
        self.assertEqual(item["metrics"]["cpu_percent"], 23.5)
        self.assertIsNone(item["storage"]["writable_layer_bytes"])
        self.assertIn("size unavailable", " ".join(item["notes"]))

    def test_missing_resources_and_project_are_reported_without_starting(self):
        (self.project / box.MARKER).unlink()
        self.project.rmdir()

        def missing(*args, **kwargs):
            self.assertIn(args[1], ("inspect", "exists"))
            return subprocess.CompletedProcess(
                args, 1 if args[1] == "exists" else 125, "", "missing"
            )

        report = status.collect_reports(
            [(self.path, self.data)], podman=missing, session_state=box.session_state
        )
        item = report["workspaces"][0]
        self.assertEqual(item["state"], "missing")
        self.assertEqual(item["project_status"], "missing directory")
        self.assertEqual(item["storage"]["private_home_state"], "missing")

    def test_project_identity_change_is_not_scanned(self):
        self.data["project_identity"] = [0, 0]
        self.info["State"].update(Running=False, Status="exited")
        with patch.object(status, "directory_bytes", return_value=(4096, None)) as scan:
            report = status.collect_reports(
                [(self.path, self.data)],
                podman=self.podman,
                session_state=box.session_state,
            )
        self.assertEqual(report["workspaces"][0]["project_status"], "identity changed")
        self.assertTrue(all(call.kwargs.get("private") for call in scan.call_args_list))

    def test_missing_marker_and_duplicates_include_specific_recovery_notes(self):
        (self.project / box.MARKER).unlink()
        with patch.object(status, "directory_bytes", return_value=(4096, None)):
            missing = status.collect_reports(
                [(self.path, self.data)],
                podman=self.podman,
                session_state=box.session_state,
            )["workspaces"][0]
        self.assertEqual(missing["project_status"], "marker missing")
        self.assertIn(
            "repair --workspace " + self.data["id"], " ".join(missing["notes"])
        )
        other_path, other = box.create_workspace(self.project, "ubuntu")
        with patch.object(status, "directory_bytes", return_value=(4096, None)):
            reports = status.collect_reports(
                [(self.path, self.data), (other_path, other)],
                podman=self.podman,
                session_state=box.session_state,
            )["workspaces"]
        self.assertEqual(reports[0]["project_status"], "marker mismatch")
        self.assertEqual(reports[0]["project_marker_workspace"], other["id"])
        self.assertEqual(reports[0]["related_workspace_ids"], [other["id"]])
        self.assertIsNone(reports[0]["storage"]["project_bytes"])
        self.assertIn(
            "Do not use --all or --delete-sessions", " ".join(reports[0]["notes"])
        )
        self.assertEqual(reports[1]["project_status"], "present")
        self.assertIn(self.data["id"], reports[1]["related_workspace_ids"])

    def test_invalid_marker_types_do_not_crash_or_authorize_a_project_scan(self):
        marker = self.project / box.MARKER
        for kind in ("invalid id", "binary", "symlink", "directory"):
            with self.subTest(kind=kind):
                marker.unlink(missing_ok=True)
                if kind == "invalid id":
                    marker.write_text("not-a-workspace")
                elif kind == "binary":
                    marker.write_bytes(b"\xff\xfe")
                elif kind == "symlink":
                    marker.symlink_to(self.root / "nonexistent")
                else:
                    marker.mkdir()
                self.assertEqual(
                    status.project_condition(self.data), ("invalid marker", None)
                )
                if marker.is_dir() and not marker.is_symlink():
                    marker.rmdir()

    def test_text_report_distinguishes_storage_and_limits(self):
        report = self.collect()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            status.print_report(report)
        text = out.getvalue()
        for field in (
            "CPU",
            "RAM / LIMIT",
            "WRITABLE OS",
            "PRIVATE HOME",
            "PROJECT",
            "23.5%",
            "300.0 MiB",
            "8.0 GiB",
            "ses_latest",
            "Block I/O",
            "Storage driver: overlay",
        ):
            self.assertIn(field, text)

    def test_status_alias_and_selectors_are_read_only(self):
        for arguments in (
            ["--status"],
            ["status"],
            ["--status", "--workspace", self.data["id"]],
            ["--status", "--project", str(self.project)],
        ):
            with (
                self.subTest(arguments=arguments),
                patch.object(box, "check_backend"),
                patch.object(box, "podman", side_effect=self.podman),
                patch.object(status, "directory_bytes", return_value=(4096, None)),
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
                patch.object(box, "create_workspace") as create,
                patch.object(box, "launch") as launch,
            ):
                self.assertEqual(box.main(arguments), 0)
                create.assert_not_called()
                launch.assert_not_called()

    def test_json_report_is_clean_numeric_output(self):
        out = io.StringIO()
        with (
            patch.object(box, "check_backend"),
            patch.object(box, "podman", side_effect=self.podman),
            patch.object(status, "directory_bytes", return_value=(4096, None)),
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(box.main(["--status", "--json"]), 0)
        report = json.loads(out.getvalue())
        self.assertEqual(
            report["workspaces"][0]["metrics"]["memory_bytes"], 300 * 1024**2
        )

    def test_status_table_uses_the_same_report_for_command_and_alias(self):
        for arguments in (["status", "--table"], ["--status", "--table"]):
            with (
                self.subTest(arguments=arguments),
                patch.object(box, "check_backend"),
                patch.object(box, "podman", side_effect=self.podman),
                patch.object(status, "directory_bytes", return_value=(4096, None)),
                patch.object(box, "launch") as launch,
                contextlib.redirect_stdout(io.StringIO()) as out,
                contextlib.redirect_stderr(io.StringIO()),
            ):
                self.assertEqual(box.main(arguments), 0)
                launch.assert_not_called()
                text = out.getvalue()
                self.assertIn("FIELD", text)
                self.assertIn(self.data["id"], text)
                self.assertRegex(text, r"metrics\.memory_bytes\s+314572800")
                self.assertNotIn('"workspaces"', text)

    def test_stopped_status_table_is_ascii_pipe_safe_and_omits_saved_option_values(
        self,
    ):
        self.info["State"].update(Running=False, Status="exited")
        self.data["image"] = "synthetic-café"
        self.data["podman_args"] = [
            "--env=SYNTHETIC_KEY=do-not-display",
            "malformed-secret",
        ]
        box.atomic_json(self.path, self.data)
        buffer = io.BytesIO()
        with (
            io.TextIOWrapper(buffer, encoding="ascii", errors="strict") as stdout,
            patch.object(box, "check_backend"),
            patch.object(box, "podman", side_effect=self.podman),
            patch.object(status, "directory_bytes", return_value=(4096, None)),
            contextlib.redirect_stdout(stdout),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(box.main(["status", "--table"]), 0)
            stdout.flush()
            text = buffer.getvalue().decode("ascii")
        self.assertIn(r"synthetic-caf\xe9", text)
        self.assertRegex(text, r"metrics\s+-")
        self.assertIn("--env=[value omitted]", text)
        self.assertIn("[option omitted]", text)
        self.assertNotIn("do-not-display", text)
        self.assertNotIn("malformed-secret", text)
        self.assertEqual(
            box.read_json(self.path)["podman_args"], self.data["podman_args"]
        )

    def test_default_reports_all_workspaces_and_explicit_selector_limits_scope(self):
        project = self.root / "second"
        project.mkdir()
        other_path, _ = box.create_workspace(project, "ubuntu")
        expected = (
            (["--status"], {self.path, other_path}),
            (["--status", "--workspace", self.data["id"]], {self.path}),
            (["--status", "--project", str(self.project)], {self.path}),
        )
        for arguments, paths in expected:
            with (
                self.subTest(arguments=arguments),
                patch.object(box, "check_backend"),
                patch.object(
                    status,
                    "collect_reports",
                    return_value={"sampled_at": "fixture", "workspaces": []},
                ) as collect,
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                self.assertEqual(box.main(arguments), 0)
            self.assertEqual({path for path, _ in collect.call_args.args[0]}, paths)

    def test_empty_status_needs_no_podman_and_creates_no_registry(self):
        with (
            patch.dict(
                os.environ, {"OC_BOX_STATE_HOME": str(self.root / "never-created")}
            ),
            patch.object(box, "check_backend") as backend,
            contextlib.redirect_stdout(io.StringIO()) as out,
            contextlib.redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(box.main(["--status"]), 0)
        backend.assert_not_called()
        self.assertFalse((self.root / "never-created").exists())
        self.assertIn("No oc-box workspaces", out.getvalue())

    def test_status_rejects_mutating_options_before_backend(self):
        for arguments in (
            ["purge", "--status"],
            ["--status", "--new"],
            ["--status", "--distro", "ubuntu"],
            ["--status", "--all"],
            ["list", "--json"],
            ["list", "--table"],
            ["--table"],
            ["start", "--table"],
        ):
            with (
                self.subTest(arguments=arguments),
                patch.object(box, "check_backend") as backend,
            ):
                with self.assertRaises(box.BoxError):
                    box.main(arguments)
                backend.assert_not_called()

    def test_directory_scan_uses_no_shell_or_symlink_dereference(self):
        result = subprocess.CompletedProcess([], 0, "8192\tpath with spaces\n", "")
        with patch.object(status.subprocess, "run", return_value=result) as run:
            self.assertEqual(
                status.directory_bytes(self.project, private=True), (8192, None)
            )
        command = run.call_args.args[0]
        self.assertEqual(command[:3], ["podman", "unshare", "du"])
        self.assertIn("--one-file-system", command)
        self.assertNotIn("-L", command)
        self.assertEqual(command[-1], str(self.project))
        self.assertEqual(run.call_args.kwargs["timeout"], 15)

    def test_directory_scan_timeout_reports_unavailable_not_partial(self):
        with patch.object(
            status.subprocess, "run", side_effect=subprocess.TimeoutExpired([], 15)
        ):
            size, error = status.directory_bytes(self.project)
        self.assertIsNone(size)
        self.assertIn("15s", error)

    def test_uptime_and_size_helpers(self):
        self.assertEqual(
            status.uptime("2026-11-05T11:00:00.123456789Z", self.now), 3599
        )
        for fractional in ("1", "12", "1234", "12345", "123456", "1234567"):
            self.assertEqual(
                status.uptime("2026-11-05T11:00:00." + fractional + "Z", self.now), 3599
            )
        self.assertIsNone(status.uptime("0001-01-01T00:00:00Z", self.now))
        self.assertIsNone(status.uptime("invalid", self.now))
        self.assertEqual(status.memory_limit("8g"), 8 * 1024**3)
        self.assertEqual(status.memory_limit("512MiB"), 512 * 1024**2)
        self.assertEqual(status.byte_size(0), "0 B")
        self.assertEqual(status.byte_size(None), "n/a")
        self.assertEqual(status.duration(90060), "1d 1h")

    def test_container_cpu_sampler_computes_live_interval_delta_and_falls_back_cleanly(
        self,
    ):
        sampler = status.ContainerCpuSampler(max_entries=2)
        cid = self.info["Id"]
        started1 = "2026-11-05T11:00:00Z"
        started2 = "2026-11-05T12:30:00Z"

        def fresh_pressure(used_mcpu, *, container=cid, started=started1, age=0.5):
            return {
                "version": 1,
                "container": container,
                "started_at": started,
                "observed_at": status.time.time() - age,
                "resources": {"cpu": {"used": used_mcpu, "limit": 8000}},
            }

        # Sequence of Podman ContainerStats samples where --no-stream's lifetime-average
        # CPU stays pinned near ~106.x% while actual interval CPUNano burns 4 cores,
        # gets a rapid <250ms poll (baseline preserved!), goes idle, hits an NTP
        # backward step, hits a >60s stale gap, and restarts.
        stats_seq = iter(
            [
                # Poll 1: cold baseline (no pressure -> falls back to sample["CPU"])
                {
                    "ContainerID": cid,
                    "CPU": 106.4,
                    "CPUNano": 10_000_000_000,
                    "SystemNano": 1_000_000_000_000,
                },
                # Poll 2: rapid +10ms poll (< 250ms) -> rejected, baseline preserved!
                {
                    "ContainerID": cid,
                    "CPU": 106.5,
                    "CPUNano": 10_040_000_000,
                    "SystemNano": 1_000_010_000_000,
                },
                # Poll 3: +8 CPU-seconds over +2 wall-seconds from Poll 1 baseline = 400.0%
                {
                    "ContainerID": cid,
                    "CPU": 106.7,
                    "CPUNano": 18_000_000_000,
                    "SystemNano": 1_002_000_000_000,
                },
                # Poll 4: truly idle (+0 CPU-seconds over +2 wall-seconds) = 0.0%
                {
                    "ContainerID": cid,
                    "CPU": 106.5,
                    "CPUNano": 18_000_000_000,
                    "SystemNano": 1_004_000_000_000,
                },
                # Poll 5: NTP wall-clock step backward -> reject negative delta, use fresh pressure
                {
                    "ContainerID": cid,
                    "CPU": 106.5,
                    "CPUNano": 20_000_000_000,
                    "SystemNano": 1_003_000_000_000,
                },
                # Poll 6: +2 CPU-seconds over +1 wall-second from updated Poll 5 baseline = 200.0%
                {
                    "ContainerID": cid,
                    "CPU": 106.6,
                    "CPUNano": 22_000_000_000,
                    "SystemNano": 1_004_000_000_000,
                },
                # Poll 7: >60s gap (tab switch / forward clock jump) -> reject stale delta, use fresh pressure
                {
                    "ContainerID": cid,
                    "CPU": 106.6,
                    "CPUNano": 42_000_000_000,
                    "SystemNano": 1_124_000_000_000,
                },
                # Poll 8: container restarted (new StartedAt, reset CPUNano) -> fresh pressure
                {
                    "ContainerID": cid,
                    "CPU": 12.0,
                    "CPUNano": 500_000_000,
                    "SystemNano": 1_126_000_000_000,
                },
                # Poll 9: one-shot collect_reports without cpu_sampler -> fresh pressure
                {
                    "ContainerID": cid,
                    "CPU": 106.4,
                    "CPUNano": 50_000_000_000,
                    "SystemNano": 1_130_000_000_000,
                },
            ]
        )
        pressures = iter(
            [
                None,
                fresh_pressure(4100),
                None,
                None,
                fresh_pressure(6588),
                None,
                fresh_pressure(5120),
                fresh_pressure(3250, started=started2),
                fresh_pressure(6588, started=started2),
            ]
        )

        def dyn_podman(*args, **kwargs):
            if args[:2] == ("container", "inspect"):
                return subprocess.CompletedProcess(args, 0, json.dumps([self.info]), "")
            if args[:2] == ("volume", "inspect"):
                return subprocess.CompletedProcess(
                    args, 0, json.dumps([self.volume]), ""
                )
            if args[0] == "stats":
                row = {
                    "MemUsage": 300 * 1024**2,
                    "MemLimit": 8 * 1024**3,
                    "MemPerc": 3.66,
                    "PIDs": 8,
                    "BlockInput": 1024,
                    "BlockOutput": 2048,
                    **next(stats_seq),
                }
                return subprocess.CompletedProcess(args, 0, json.dumps(row) + "\n", "")
            self.fail(f"Unexpected podman call: {args}")

        expected_metric_keys = {
            "cpu_percent",
            "memory_bytes",
            "memory_limit_bytes",
            "memory_percent",
            "pids",
            "block_read_bytes",
            "block_write_bytes",
        }

        def run_poll(*, use_sampler=True):
            with (
                patch.object(status, "directory_bytes", return_value=(4096, None)),
                patch.object(
                    status.resource_monitor, "read_status", return_value=next(pressures)
                ),
            ):
                rep = status.collect_reports(
                    [(self.path, self.data)],
                    podman=dyn_podman,
                    session_state=box.session_state,
                    cpu_sampler=sampler if use_sampler else None,
                )
            metrics = rep["workspaces"][0]["metrics"]
            self.assertEqual(set(metrics), expected_metric_keys)
            return metrics["cpu_percent"]

        self.info["State"]["StartedAt"] = started1
        self.assertAlmostEqual(run_poll(), 106.4)
        self.assertAlmostEqual(run_poll(), 410.0)
        self.assertAlmostEqual(run_poll(), 400.0)
        self.assertAlmostEqual(run_poll(), 0.0)
        self.assertAlmostEqual(run_poll(), 658.8)
        self.assertAlmostEqual(run_poll(), 200.0)
        self.assertAlmostEqual(run_poll(), 512.0)

        # Container restarted -> new StartedAt must drop old generation key cleanly.
        self.info["State"]["StartedAt"] = started2
        self.assertAlmostEqual(run_poll(), 325.0)
        self.assertEqual(list(sampler._previous), [(cid, started2)])

        # One-shot collect_reports (e.g., oc-box status) with fresh pressure uses live CPU.
        self.assertAlmostEqual(run_poll(use_sampler=False), 658.8)

        # Stale, wrong-container, wrong-started-at, or malformed pressure is rejected.
        self.assertAlmostEqual(
            sampler.observe(
                cid,
                started2,
                {"CPU": 15.5, "CPUNano": True, "SystemNano": 1234},
                pressure=fresh_pressure(7000, started=started2, age=30.0),
            ),
            15.5,
        )
        self.assertAlmostEqual(
            sampler.observe(
                cid,
                started2,
                {"CPU": 16.5, "CPUNano": 1.5, "SystemNano": 0},
                pressure=fresh_pressure(7000, container="f" * 64, started=started2),
            ),
            16.5,
        )
        self.assertAlmostEqual(
            sampler.observe(
                cid,
                started2,
                {"CPU": 17.5, "CPUNano": -1, "SystemNano": (1 << 64)},
                pressure=fresh_pressure(7000, started=started1),
            ),
            17.5,
        )
        # Negative cpu_delta resets cleanly without returning negative CPU%.
        self.assertAlmostEqual(
            sampler.observe(
                cid,
                started2,
                {"CPU": 18.5, "CPUNano": 100, "SystemNano": 1_127_000_000_000},
            ),
            18.5,
        )
        self.assertIsNone(sampler.observe(cid, started2, None))
        sampler.observe(
            "a" * 64, started2, {"CPU": 1.0, "CPUNano": 1, "SystemNano": 10}
        )
        sampler.observe(
            "b" * 64, started2, {"CPU": 1.0, "CPUNano": 1, "SystemNano": 10}
        )
        self.assertLessEqual(len(sampler._previous), 2)


if __name__ == "__main__":
    unittest.main()
