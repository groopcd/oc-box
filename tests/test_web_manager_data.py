import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from oc_box import activity_log
from oc_box import web_manager_data as manager


WORKSPACE = "a" * 32
OTHER = "b" * 32
CONTAINER = "c" * 64
PIN = manager.WorkspaceScope(WORKSPACE, CONTAINER)
NOW = "2026-03-19T13:02:54.001002+00:00"
PRIVATE = "/private/never-send-this"


def snapshot():
    return {
        "sampled_at": NOW,
        "host": {"path": PRIVATE},
        "workspaces": [
            {
                "workspace_id": WORKSPACE,
                "container_id": CONTAINER,
                "state": "running",
                "project_status": "present",
                "health": "healthy",
                "restore_incomplete": False,
                "uptime_seconds": 0,
                "oom_killed": False,
                "restarts": 0,
                "metrics": {
                    "cpu_percent": 128.25,
                    "memory_bytes": 0,
                    "memory_limit_bytes": 1024,
                    "memory_percent": 0.0,
                    "pids": 0,
                    "block_read_bytes": 12,
                    "raw_counter": PRIVATE,
                },
                "effective_limits": {"cpu_cores": 1.5, "pids": 0, "source": PRIVATE},
                "configured_limits": {"cpu_cores": 55, "memory_bytes": 222},
                "limits": {"memory_bytes": 333},
                "storage": {
                    "writable_layer_bytes": 0,
                    "rootfs_bytes": 8192,
                    "private_home_state": "present",
                    "project_bytes": 0,
                    "project_filesystem": {"total_bytes": 9876543, "path": PRIVATE},
                    "home_filesystem": {"total_bytes": 1234567, "path": PRIVATE},
                },
                "project": PRIVATE,
                "container_project": PRIVATE,
                "distro": PRIVATE,
                "container_name": PRIVATE,
                "image": PRIVATE,
                "storage_driver": PRIVATE,
                "devices": [PRIVATE],
                "podman_args": ["--env", PRIVATE],
                "mounts": [{"source": PRIVATE, "destination": PRIVATE}],
                "created_at": PRIVATE,
                "started_at": PRIVATE,
                "notes": [PRIVATE],
                "related_workspace_ids": [OTHER],
                "project_marker_workspace": OTHER,
                "session_id": PRIVATE,
                "recorded_sessions": 42,
                "host_archive_id": PRIVATE,
            }
        ],
    }


class ManagerSnapshotTests(unittest.TestCase):
    def test_exact_status_and_storage_shapes_omit_all_private_fields(self):
        source = snapshot()
        status = manager.project_status(source, PIN, live_scope=PIN)
        storage = manager.project_storage(source, PIN, live_scope=PIN)
        self.assertEqual(
            status,
            {
                "sampled_at": NOW,
                "state": "running",
                "project_status": "present",
                "health": "healthy",
                "restore_incomplete": False,
                "uptime_seconds": 0,
                "exit_code": None,
                "oom_killed": False,
                "restarts": 0,
                "metrics": {
                    "cpu_percent": 128.25,
                    "memory_bytes": 0,
                    "memory_limit_bytes": 1024,
                    "memory_percent": 0.0,
                    "pids": 0,
                    "block_read_bytes": 12,
                    "block_write_bytes": None,
                },
                "effective_limits": {"cpu_cores": 1.5, "memory_bytes": None, "pids": 0},
            },
        )
        self.assertEqual(
            storage,
            {
                "sampled_at": NOW,
                "project_status": "present",
                "private_home_state": "present",
                "writable_layer_bytes": 0,
                "rootfs_bytes": 8192,
                "private_home_bytes": None,
                "project_bytes": 0,
            },
        )
        encoded = json.dumps([status, storage], allow_nan=False)
        for value in (PRIVATE, WORKSPACE, OTHER, CONTAINER, "9876543", "1234567"):
            self.assertNotIn(value, encoded)
        self.assertEqual(source, snapshot())

    def test_canonical_scope_and_exact_full_live_pin(self):
        for workspace, container in (
            (None, CONTAINER),
            (WORKSPACE.upper(), CONTAINER),
            (WORKSPACE + "\n", CONTAINER),
            (WORKSPACE[:-1], CONTAINER),
            (WORKSPACE, CONTAINER[:12]),
            (WORKSPACE, CONTAINER.upper()),
            (WORKSPACE, CONTAINER + "\n"),
            (WORKSPACE, PRIVATE),
        ):
            with self.subTest(workspace=workspace, container=container):
                with self.assertRaises(manager.ManagerDataError) as error:
                    manager.WorkspaceScope(workspace, container)
                self.assertNotIn(PRIVATE, str(error.exception))
        manager.require_current(PIN, manager.WorkspaceScope(WORKSPACE, CONTAINER))
        for live in (
            None,
            {"workspace_id": WORKSPACE, "container_id": CONTAINER},
            manager.WorkspaceScope(OTHER, CONTAINER),
            manager.WorkspaceScope(WORKSPACE, CONTAINER[:-1] + "d"),
        ):
            with self.subTest(live=live):
                with self.assertRaises(manager.ManagerDataError):
                    manager.require_current(PIN, live)
                for project in (manager.project_status, manager.project_storage):
                    with self.assertRaises(manager.ManagerDataError):
                        project(snapshot(), PIN, live_scope=live)

    def test_only_one_exact_row_can_be_projected(self):
        row = snapshot()["workspaces"][0]
        foreign = dict(row, workspace_id=OTHER)
        replacement = dict(row, container_id=CONTAINER[:-1] + "d")
        for rows in (
            None,
            [],
            {},
            (row,),
            [None],
            [foreign],
            [replacement],
            [dict(row, container_id=CONTAINER[:12])],
            [dict(row, container_id=None)],
            [row, foreign],
            [foreign, row],
            [row, row],
        ):
            with self.subTest(rows=rows), self.assertRaises(manager.ManagerDataError):
                manager.project_status({"workspaces": rows}, PIN, live_scope=PIN)
            with self.assertRaises(manager.ManagerDataError):
                manager.project_storage({"workspaces": rows}, PIN, live_scope=PIN)

    def test_numeric_type_and_range_checks_preserve_unknown_versus_zero(self):
        data = snapshot()
        row = data["workspaces"][0]
        row.update(
            restore_incomplete=0,
            oom_killed="false",
            uptime_seconds=0.0,
            exit_code=256,
            restarts=True,
            health=[PRIVATE],
        )
        row["metrics"].update(
            cpu_percent=float("nan"),
            memory_bytes=10**1000,
            memory_limit_bytes=float("inf"),
            memory_percent=100.01,
            pids=-1,
            block_read_bytes=False,
            block_write_bytes=2**53 - 1,
        )
        row["effective_limits"].update(cpu_cores=0.0, memory_bytes=4096.0, pids="0")
        row["storage"].update(
            rootfs_bytes=2**53, private_home_bytes="-1", project_bytes=-1
        )
        status = manager.project_status(data, PIN, live_scope=PIN)
        storage = manager.project_storage(data, PIN, live_scope=PIN)
        for name in (
            "restore_incomplete",
            "oom_killed",
            "uptime_seconds",
            "exit_code",
            "restarts",
            "health",
        ):
            self.assertIsNone(status[name], name)
        self.assertEqual(
            status["metrics"],
            dict.fromkeys(status["metrics"], None) | {"block_write_bytes": 2**53 - 1},
        )
        self.assertEqual(
            status["effective_limits"],
            {"cpu_cores": 0.0, "memory_bytes": None, "pids": None},
        )
        self.assertEqual(storage["writable_layer_bytes"], 0)
        for name in ("rootfs_bytes", "private_home_bytes", "project_bytes"):
            self.assertIsNone(storage[name], name)

    def test_unknown_categories_and_unverified_footprints_fail_closed(self):
        data = snapshot()
        data["sampled_at"] = "2026-02-30T00:00:00.999999+00:00"
        row = data["workspaces"][0]
        row.update(state=PRIVATE, project_status="marker mismatch", health="unknown")
        row["storage"].update(private_home_state=[PRIVATE], private_home_bytes=333)
        status = manager.project_status(data, PIN, live_scope=PIN)
        storage = manager.project_storage(data, PIN, live_scope=PIN)
        self.assertIsNone(status["state"])
        self.assertIsNone(status["health"])
        self.assertIsNone(status["sampled_at"])
        self.assertIsNone(status["uptime_seconds"])
        self.assertTrue(all(value is None for value in status["metrics"].values()))
        self.assertEqual(storage["project_status"], "marker mismatch")
        self.assertIsNone(storage["project_bytes"])
        self.assertIsNone(storage["private_home_state"])
        self.assertIsNone(storage["private_home_bytes"])
        data["sampled_at"] = PRIVATE
        row.update(
            state="exited", exit_code=0, project_status=PRIVATE, effective_limits=[]
        )
        status = manager.project_status(data, PIN, live_scope=PIN)
        self.assertEqual(status["state"], "exited")
        self.assertEqual(status["exit_code"], 0)
        self.assertIsNone(status["sampled_at"])
        self.assertIsNone(status["project_status"])
        self.assertTrue(
            all(value is None for value in status["effective_limits"].values())
        )


class ManagerLogTests(unittest.TestCase):
    def logs(self, source="activity", **kwargs):
        return manager.read_logs(PIN, live_scope=PIN, source=source, **kwargs)

    def test_file_backed_snapshots_only_include_current_workspace_and_chosen_ring(self):
        with (
            tempfile.TemporaryDirectory() as temporary,
            patch.dict(
                os.environ,
                {
                    "OC_BOX_STATE_HOME": str(Path(temporary) / "state"),
                    "XDG_CONFIG_HOME": str(Path(temporary) / "config"),
                },
            ),
        ):
            root = Path(os.environ["OC_BOX_STATE_HOME"])
            self.assertEqual(self.logs()["state"], "empty-or-unavailable")
            self.assertFalse(root.exists())
            for record in (
                ("command.started", {"command": "start", "workspace": WORKSPACE}),
                ("command.started", {"command": "list", "workspace": OTHER}),
                ("command.started", {"command": "doctor"}),
                ("lifecycle.notice", {"stage": "client", "workspace": WORKSPACE}),
                ("command.failed", {"command": "sync", "workspace": WORKSPACE}),
                (
                    "preparation.started",
                    {
                        "command": "start",
                        "stage": "baseline-tools",
                        "workspace": WORKSPACE,
                    },
                ),
                (
                    "preparation.started",
                    {
                        "command": "web",
                        "stage": "plugin-dependencies",
                        "workspace": OTHER,
                    },
                ),
            ):
                self.assertTrue(activity_log.record_event(record[0], **record[1]))
            # Malformed raw text in a private legacy journal is not display data.
            with (root / "log" / "activity.jsonl").open("a") as output:
                output.write(
                    json.dumps(
                        {
                            "workspace": WORKSPACE,
                            "event": "lifecycle.notice",
                            "message": PRIVATE,
                        }
                    )
                    + "\n"
                )
            activity = self.logs(level="warn")
            preparation = self.logs("preparation")
            self.assertEqual(activity["source"], "activity")
            self.assertEqual(activity["level"], "warn")
            self.assertFalse(activity["truncated"])
            self.assertEqual(activity["state"], "available")
            self.assertEqual(
                [(entry["message"], entry["level"]) for entry in activity["entries"]],
                [
                    ("lifecycle.notice stage=client", "warn"),
                    ("command.failed command=sync", "error"),
                ],
            )
            self.assertEqual(len(preparation["entries"]), 1)
            self.assertEqual(
                preparation["entries"][0]["message"],
                "preparation.started command=start stage=baseline-tools",
            )
            self.assertEqual(preparation["entries"][0]["level"], "debug")
            self.assertEqual(self.logs("preparation", level="info")["entries"], [])
            encoded = json.dumps([activity, preparation])
            for private in (WORKSPACE, OTHER, PRIVATE, str(root)):
                self.assertNotIn(private, encoded)

    def test_unsafe_source_never_falls_back_and_invalid_inputs_do_not_read(self):
        with patch.object(activity_log, "read_events", return_value=[]) as read:
            for source in ("journald", "host", "raw", PRIVATE, None, {}):
                with (
                    self.subTest(source=source),
                    self.assertRaises(manager.ManagerDataError),
                ):
                    self.logs(source)
            for level in ("TRACE", "", PRIVATE, None, []):
                with (
                    self.subTest(level=level),
                    self.assertRaises(manager.ManagerDataError),
                ):
                    self.logs(level=level)
            with self.assertRaises(manager.ManagerDataError):
                manager.read_logs(
                    PIN,
                    live_scope=manager.WorkspaceScope(OTHER, CONTAINER),
                    source="activity",
                )
            read.assert_not_called()
            self.assertEqual(
                self.logs("preparation"),
                {
                    "source": "preparation",
                    "level": "debug",
                    "state": "empty-or-unavailable",
                    "truncated": False,
                    "entries": [],
                },
            )
            read.assert_called_once_with(
                None,
                workspace=WORKSPACE,
                level="debug",
                limit=manager.LOG_LIMIT + 1,
                strict_snapshot=True,
                preparation_only=True,
            )

    def test_inconsistent_reader_results_refuse_instead_of_releasing_partial_data(self):
        current = activity_log.make_record("command.started", workspace=WORKSPACE)
        prep = activity_log.make_record(
            "preparation.started",
            workspace=WORKSPACE,
            command="start",
            stage="baseline-tools",
        )
        for bad in (
            None,
            dict(current, workspace=OTHER),
            {name: value for name, value in current.items() if name != "workspace"},
            prep,
            dict(current, event=PRIVATE),
            dict(current, stage=[]),
            dict(current, message=PRIVATE),
            dict(current, timestamp=PRIVATE),
            dict(current, metrics={"sessions": 2**53}),
        ):
            with (
                self.subTest(bad=bad),
                patch.object(activity_log, "read_events", return_value=[current, bad]),
                self.assertRaises(manager.ManagerDataError) as error,
            ):
                self.logs()
            self.assertNotIn(PRIVATE, str(error.exception))
        with patch.object(activity_log, "read_events", return_value=[current]):
            with self.assertRaises(manager.ManagerDataError):
                self.logs("preparation")
            with self.assertRaises(manager.ManagerDataError):
                self.logs(level="error")

    def test_bounded_latest_entries_keep_order_and_report_an_extra_match(self):
        record = activity_log.make_record("history.pass", workspace=WORKSPACE)
        records = [dict(record, duration_ms=i) for i in range(manager.LOG_LIMIT + 1)]
        with patch.object(activity_log, "read_events", return_value=records):
            logs = self.logs()
        self.assertTrue(logs["truncated"])
        self.assertEqual(len(logs["entries"]), manager.LOG_LIMIT)
        self.assertEqual(
            logs["entries"][0],
            {
                "message": "history.pass duration_ms=1",
                "level": "debug",
                "timestamp": record["timestamp"],
            },
        )
        self.assertEqual(
            logs["entries"][-1]["message"],
            f"history.pass duration_ms={manager.LOG_LIMIT}",
        )
        self.assertEqual(records[0]["workspace"], WORKSPACE)
        with patch.object(activity_log, "read_events", return_value=records + [record]):
            with self.assertRaises(manager.ManagerDataError):
                self.logs()
