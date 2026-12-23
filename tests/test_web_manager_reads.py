from dataclasses import replace
import os
from pathlib import Path
from threading import Event, Thread
from time import monotonic
import unittest
from unittest.mock import Mock, patch

from oc_box import web_manager_access as access
from oc_box import web_manager_data as data
from oc_box import web_manager_reads as reads
from oc_box import tui_storage
from oc_box.web_studio_guest import GuestGrant


class ManagerReadTests(unittest.TestCase):
    def setUp(self):
        self.scope = access.ManagerScope(
            "a" * 32,
            "b" * 32,
            "c" * 64,
            "http://127.0.0.1:8123",
            "http://127.0.0.2:8124",
        )
        self.browser = GuestGrant(monotonic() + 60)
        self.owner = access.ManagerAccess(
            self.scope,
            observe_owner=lambda: self.scope,
            observe_browser=lambda browser: browser,
        )
        self.grant = self.owner.approve(
            self.browser,
            frozenset(
                (
                    access.Capability.STATUS,
                    access.Capability.STORAGE,
                    access.Capability.LOGS,
                )
            ),
        )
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
        self.collect = Mock(return_value=self.report)
        self.reader = reads.ManagerReads(self.owner, collect=self.collect)
        self.expected = data.WorkspaceScope(
            self.scope.workspace_id, self.scope.container_id
        )

    def read(self, query, *, origin=None, grant=None, browser=None):
        return self.reader.read(
            self.grant if grant is None else grant,
            origin=self.scope.manager_origin if origin is None else origin,
            browser=self.browser if browser is None else browser,
            query=query,
        )

    def test_scoped_projection_and_no_scan_on_passive_read(self):
        status = self.read(reads.ReadQuery(reads.ReadKind.STATUS))
        storage = self.read(reads.ReadQuery(reads.ReadKind.STORAGE))
        self.assertEqual(status["metrics"]["cpu_percent"], 12)
        self.assertEqual(storage["rootfs_bytes"], 17)
        self.assertNotIn("private-path-fixture", repr((status, storage)))
        self.assertEqual(len(self.collect.call_args_list), 2)
        self.collect.assert_called_with(self.expected, scan_storage=False)

    def test_measurement_needs_its_own_grant(self):
        query = reads.ReadQuery(reads.ReadKind.MEASURE)
        with self.assertRaises(access.ManagerAccessError):
            self.read(query)
        self.collect.assert_not_called()
        browser = GuestGrant(monotonic() + 60)
        grant = self.owner.approve(
            browser, frozenset({access.Capability.STORAGE_MEASURE})
        )
        self.read(query, grant=grant, browser=browser)
        self.collect.assert_called_once_with(self.expected, scan_storage=True)

    def test_no_access_from_native_origin_and_no_arbitrary_query(self):
        with self.assertRaises(access.ManagerAccessError):
            self.read(
                reads.ReadQuery(reads.ReadKind.STATUS), origin=self.scope.native_origin
            )
        for args in (
            (reads.ReadKind.STATUS, "activity", "info"),
            (reads.ReadKind.LOGS, "/host/path", "info"),
            (reads.ReadKind.LOGS, "activity", "any"),
            ("status",),
        ):
            with self.subTest(args=args), self.assertRaises(data.ManagerDataError):
                reads.ReadQuery(*args)
        self.collect.assert_not_called()

    def test_isolated_http_contract_has_no_alternate_target_or_native_origin(self):
        fixed = [
            ("Host", "127.0.0.2:8124"),
            ("Sec-Fetch-Site", "same-origin"),
            ("Sec-Fetch-Dest", "empty"),
            ("Sec-Fetch-Mode", "same-origin"),
            ("Accept", "application/json"),
        ]
        base = {
            "actual_origin": self.scope.manager_origin,
            "method": "GET",
            "target": "/auth/oc-box-manager/status",
            "headers": fixed,
            "body": b"",
        }

        def parse(**changes):
            return reads.parse_read(self.scope, **{**base, **changes})

        self.assertEqual(parse(), reads.ReadQuery(reads.ReadKind.STATUS))
        logs = "/auth/oc-box-manager/logs?source=preparation&level=warn"
        self.assertEqual(
            parse(target=logs),
            reads.ReadQuery(reads.ReadKind.LOGS, "preparation", "warn"),
        )
        measure = "/auth/oc-box-manager/measure"
        self.assertEqual(
            parse(
                method="POST",
                target=measure,
                headers=[*fixed, ("Origin", self.scope.manager_origin)],
            ),
            reads.ReadQuery(reads.ReadKind.MEASURE),
        )
        for changes in (
            {"target": "/auth/oc-box-manager/status?workspace=another"},
            {"target": "/auth/oc-box-manager/%73tatus"},
            {"target": logs + "&source=activity"},
            {"target": measure},
            {"target": measure, "method": "POST"},
            {"method": "OPTIONS"},
            {"actual_origin": self.scope.native_origin},
            {"headers": [*fixed, ("Origin", self.scope.native_origin)]},
            {"headers": [*fixed, ("Host", "127.0.0.2:8124")]},
            {"headers": [*fixed, ("Cookie", "synthetic=secret")]},
            {"headers": [*fixed, ("Referer", self.scope.native_origin + "/")]},
            {"headers": [*fixed, ("X-Forwarded-Host", "127.0.0.2:8124")]},
            {"body": b"{}"},
        ):
            with (
                self.subTest(changes=changes),
                self.assertRaises(data.ManagerDataError),
            ):
                parse(**changes)

    def test_logs_uses_the_bound_scope_and_only_fixed_filters(self):
        query = reads.ReadQuery(reads.ReadKind.LOGS, "preparation", "warn")
        with patch.object(data, "read_logs", return_value={"entries": []}) as reader:
            self.assertEqual(self.read(query), {"entries": []})
        reader.assert_called_once_with(
            self.expected, live_scope=self.expected, source="preparation", level="warn"
        )
        self.collect.assert_not_called()

    def test_recheck_revocation_and_fixed_error_after_collector(self):
        query = reads.ReadQuery(reads.ReadKind.STATUS)
        self.collect.side_effect = OSError("private-error-fixture")
        with self.assertRaises(data.ManagerDataError) as refusal:
            self.read(query)
        self.assertNotIn("private-error-fixture", str(refusal.exception))

        def changed(*_args, **_kwargs):
            self.owner.revoke(self.grant)
            return self.report

        self.collect.side_effect = changed
        with self.assertRaises(access.ManagerAccessError):
            self.read(query)

    def test_one_snapshot_at_a_time(self):
        query = reads.ReadQuery(reads.ReadKind.STATUS)
        started, release = Event(), Event()
        outcomes = []

        def collect(*_args, **_kwargs):
            started.set()
            if not release.wait(5):
                raise TimeoutError
            return self.report

        def run():
            try:
                outcomes.append(self.read(query)["state"])
            except Exception:
                outcomes.append("failure")

        self.collect.side_effect = collect
        worker = Thread(target=run)
        worker.start()
        try:
            self.assertTrue(started.wait(5))
            with self.assertRaises(reads.ManagerReadBusy):
                self.read(query)
        finally:
            release.set()
            worker.join(5)
        self.assertFalse(worker.is_alive())
        self.assertEqual(outcomes, ["running"])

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
        collector = reads.WorkspaceReportCollector(box, self.expected, original)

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
            self.assertIs(collector(self.expected, scan_storage=False), self.report)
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
                collector(self.expected, scan_storage=False)
            self.assertEqual(collect_report.call_count, 2)
            record.side_effect = None
            record.reset_mock()
            with (
                patch.dict(os.environ, {"OC_BOX_CONTAINER": "1"}),
                self.assertRaises(data.ManagerDataError),
            ):
                collector(self.expected, scan_storage=False)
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
        from oc_box.web_studio_guest_resident_producer import HeldResidentOwner

        class _Owner:
            pass

        o1, o2 = _Owner(), _Owner()
        s1 = reads._owner_cpu_sampler(o1)
        self.assertIs(s1, reads._owner_cpu_sampler(o1))
        self.assertIsNot(s1, reads._owner_cpu_sampler(o2))

        # Real slotted HeldResidentOwner (no __weakref__) MUST persist via _producer!
        producer = _Owner()
        held = HeldResidentOwner(
            ready=object(),
            run=object(),
            custody=object(),
            _producer=producer,
        )
        s_held = reads._owner_cpu_sampler(held)
        self.assertIs(s_held, reads._owner_cpu_sampler(held))
        self.assertIsNot(s_held, s1)

        # GC of producer releases entry from WeakKeyDictionary automatically.
        del held, producer
        gc.collect()
        self.assertNotIn(s_held, list(reads._OWNER_CPU_SAMPLERS.values()))

        # Non-weakrefable owner falls back cleanly without raising.
        self.assertIsNotNone(reads._owner_cpu_sampler(object()))
