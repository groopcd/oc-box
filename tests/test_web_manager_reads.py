from dataclasses import replace
import os
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

from oc_box import web_manager_data as data
from oc_box import web_manager_reads as reads
from oc_box import tui_storage


class ManagerReadTests(unittest.TestCase):
    def setUp(self):
        self.scope = data.WorkspaceScope("a" * 32, "c" * 64)
        self.report = {
            "sampled_at": "2026-01-01T10:00:00+00:00",
            "workspaces": [
                {
                    "workspace_id": self.scope.workspace_id,
                    "container_id": self.scope.container_id,
                    "state": "running",
                    "project_status": "present",
                    "project": "private-path-fixture",
                    "storage": {"rootfs_bytes": 17},
                    "metrics": {"cpu_percent": 12},
                }
            ],
        }

    def test_query_admits_only_the_fixed_filters(self):
        for args in (
            (reads.ReadKind.STATUS, "activity", "info"),
            (reads.ReadKind.LOGS, "/host/path", "info"),
            (reads.ReadKind.LOGS, "activity", "any"),
            ("status",),
        ):
            with self.subTest(args=args), self.assertRaises(data.ManagerDataError):
                reads.ReadQuery(*args)

    def test_report_collector_uses_only_original_registration_and_full_container(self):
        row = tui_storage.StorageRecord(
            self.scope.workspace_id,
            "/synthetic/project",
            "fedora",
            "oc-box-" + self.scope.workspace_id,
            "synthetic-volume",
            "synthetic-image",
            "2.4.1",
            Path("/synthetic/state"),
            Path("/synthetic/state/workspace.json"),
        )
        original = tui_storage.WorkspaceActionRecord(
            row,
            "original",
            (1, 2),
            ((3, 4),),
            "present",
            {
                "id": row.workspace_id,
                "container": row.container,
                "project": row.project,
                "home_volume": row.home_volume,
            },
        )
        box = Mock()
        box.maintenance_host_env.return_value = {"PATH": "/usr/bin:/bin"}
        collector = reads.WorkspaceReportCollector(box, self.scope, original)

        def collect(workspaces, *, podman, session_state, scan_storage):
            self.assertEqual(
                workspaces,
                [
                    (
                        row.record_path,
                        {
                            "id": row.workspace_id,
                            "container": self.scope.container_id,
                            "project": row.project,
                            "home_volume": row.home_volume,
                        },
                    )
                ],
            )
            self.assertEqual(session_state(row.record_path), {})
            self.assertFalse(scan_storage)
            podman("container", "inspect", self.scope.container_id, timeout=1)
            return self.report

        with (
            patch.dict(os.environ, {"OC_BOX_CONTAINER": "0"}),
            patch.object(
                tui_storage, "read_workspace_action", return_value=original
            ) as record,
            patch.object(
                reads.status_report, "collect_reports", side_effect=collect
            ) as collect_report,
        ):
            self.assertIs(collector(self.scope, scan_storage=False), self.report)
            self.assertEqual(record.call_count, 2)
            record.assert_called_with(box, self.scope.workspace_id)
            box.podman.assert_called_once_with(
                "container",
                "inspect",
                self.scope.container_id,
                timeout=1,
                env={"PATH": "/usr/bin:/bin"},
                private=True,
            )
            # Same visible workspace name but changed on-disk registration.
            record.side_effect = (original, replace(original, fingerprint="changed"))
            with self.assertRaises(data.ManagerDataError):
                collector(self.scope, scan_storage=False)
            self.assertEqual(collect_report.call_count, 2)
            record.side_effect = None
            record.reset_mock()
            with (
                patch.dict(os.environ, {"OC_BOX_CONTAINER": "1"}),
                self.assertRaises(data.ManagerDataError),
            ):
                collector(self.scope, scan_storage=False)
            record.assert_not_called()

    def test_read_panels_js_activity_log_vocabulary_matches_python(self):
        import re
        from oc_box import activity_log as al

        js = (
            Path(__file__).resolve().parent.parent
            / "src"
            / "oc_box"
            / "web_manager_read_panels.mjs"
        ).read_text(encoding="utf-8")

        def js_words(name):
            m = re.search(
                rf"const {name} = words\(`([^`]+)`\)|const {name} = words\(\"([^\"]+)\"\)",
                js,
            )
            self.assertIsNotNone(m, f"Missing JS words set {name}")
            return set((m.group(1) or m.group(2)).strip().split())

        def js_cat(key):
            m = re.search(rf"{key}: words\((?:`([^`]+)`|\"([^\"]+)\")\)", js)
            self.assertIsNotNone(m, f"Missing JS category {key}")
            return set((m.group(1) or m.group(2)).strip().split())

        self.assertEqual(js_words("activityEvents"), al.EVENTS - al.PREPARATION_EVENTS)
        self.assertEqual(js_words("preparationEvents"), al.PREPARATION_EVENTS)
        self.assertEqual(js_words("preparationCommands"), set(al.PREPARATION_COMMANDS))
        self.assertEqual(js_words("preparationStages"), set(al.PREPARATION_TASKS))
        self.assertEqual(js_words("stages"), al.STAGES - set(al.PREPARATION_TASKS))
        self.assertEqual(js_cat("command"), al.COMMANDS)
        self.assertEqual(js_cat("outcome"), al.OUTCOMES)
        self.assertEqual(js_cat("reason"), al.REASONS)
        self.assertEqual(js_cat("step"), al.FACTORY_STEPS)
        # Every other cause is an errno or signal name, which the page matches.
        system = re.compile(r"(?:E|SIG)[A-Z0-9]{1,20}")
        self.assertEqual(
            {cause for cause in al.FACTORY_CAUSES if not system.fullmatch(cause)},
            js_words("causeWords"),
        )
        self.assertEqual(js_words("logMetrics"), al.METRICS)

    def test_owner_cpu_sampler_persists_per_owner_and_isolates_owners(self):
        import gc

        class _Owner:
            pass

        o1, o2 = _Owner(), _Owner()
        s1 = reads._owner_cpu_sampler(o1)
        self.assertIs(s1, reads._owner_cpu_sampler(o1))
        self.assertIsNot(s1, reads._owner_cpu_sampler(o2))

        # GC of an owner releases its entry from the WeakKeyDictionary.
        del o1
        gc.collect()
        self.assertNotIn(s1, list(reads._OWNER_CPU_SAMPLERS.values()))

        # Non-weakrefable owner falls back cleanly without raising.
        self.assertIsNotNone(reads._owner_cpu_sampler(object()))
