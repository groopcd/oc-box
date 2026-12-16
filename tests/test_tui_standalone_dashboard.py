"""Targeted synthetic tests for standalone dashboard polish (Sessions scope & backup cards)."""

import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest

try:
    from tui_test_support import FastAsyncioTestCase
except ImportError:
    from tests.tui_test_support import FastAsyncioTestCase
from unittest.mock import Mock, patch

from oc_box import backups, tui_operation_io as channel, tui_operations, tui_storage

AVAILABLE = all(importlib.util.find_spec(name) for name in ("textual", "pyte"))
if AVAILABLE:
    from oc_box.tui import DemoBackend
    from oc_box.tui_app import DashboardApp
    from oc_box.tui_backup_workflow import BackupWorkflow, MetadataReview
    from oc_box.tui_settings import DEFAULT_SETTINGS
    from textual.widgets import Button, Select, Static

WS_STANDALONE = "1" * 32
WS_STANDALONE_2 = "2" * 32
WS_ORDINARY = "a" * 32


def _workspace_report(
    workspace_id,
    project,
    *,
    standalone=False,
    opencode_version="2.5.1",
    state="running",
):
    gib = 1024**3
    return {
        "workspace_id": workspace_id,
        "project": project,
        "container_project": project,
        "distro": "debian",
        "standalone": standalone,
        "opencode_version": opencode_version,
        "state": state,
        "project_status": "present",
        "container_id": "b" * 64,
        "container_name": f"oc-box-{workspace_id[:8]}",
        "image": "debian:stable",
        "session_id": None,
        "recorded_sessions": 0,
        "limits": {"cpu_cores": 4, "memory_bytes": 8 * gib, "pids": 2048},
        "configured_limits": {
            "cpu_cores": "4",
            "memory_bytes": 8 * gib,
            "pids": 2048,
        },
        "effective_limits": {
            "cpu_cores": 4,
            "memory_bytes": 8 * gib,
            "pids": 2048,
        },
        "metrics": {"cpu_percent": 5, "memory_bytes": gib, "pids": 12},
        "storage": {
            "project_bytes": None,
            "private_home_bytes": None,
            "writable_layer_bytes": None,
        },
        "mounts": [],
        "notes": [],
    }


class _SyntheticBackend:
    box = None

    def __init__(self, workspaces):
        self._workspaces = list(workspaces)
        self.connection_calls = []

    def collect(self, *, scan_storage=False):
        gib = 1024**3
        return {
            "sampled_at": "2026-12-13T00:00:00Z",
            "host": {
                "cpu_percent": 10,
                "memory_bytes": 4 * gib,
                "memory_total_bytes": 16 * gib,
                "swap_bytes": 0,
                "swap_total_bytes": 2 * gib,
            },
            "workspaces": [dict(item) for item in self._workspaces],
        }

    def session_connection(self, workspace=None):
        self.connection_calls.append(workspace)
        raise AssertionError("unexpected automatic session connection")


def _sample_manifest(*, standalone=None, opencode_version="2.5.1", kind="full"):
    config = {
        "distro": "debian",
        "secret_extra": "PRIVATE_NOT_PROJECTED",
    }
    if standalone is not None:
        config["standalone"] = standalone
    if opencode_version is not None:
        config["opencode_version"] = opencode_version
    return {
        "kind": kind,
        "created_at": "2026-12-13T00:00:00Z",
        "architecture": "x86_64",
        "source_workspace_id": WS_STANDALONE,
        "project": "/synthetic/project",
        "container_project": "/synthetic/project",
        "configuration": config,
        "sessions": {"sessions": ["ses_1"]},
        "components": {"project.age": {}, "home.age": {}, "registry.age": {}},
        "private_unknown": "DO_NOT_LEAK",
    }


class StandaloneBackupMetadataTests(unittest.TestCase):
    def test_dashboard_summary_projects_standalone_and_canonical_opencode_version(self):
        standalone = backups.dashboard_summary(
            _sample_manifest(standalone=True, opencode_version="2.5.1")
        )
        self.assertTrue(standalone["standalone"])
        self.assertEqual(standalone["opencode_version"], "2.5.1")
        self.assertNotIn("secret_extra", standalone)
        self.assertNotIn("private_unknown", standalone)
        self.assertEqual(channel.metadata(standalone), standalone)

        ordinary = backups.dashboard_summary(
            _sample_manifest(standalone=None, opencode_version="2.4.1")
        )
        self.assertIs(ordinary["standalone"], False)
        self.assertEqual(ordinary["opencode_version"], "2.4.1")
        self.assertEqual(channel.metadata(ordinary), ordinary)

        for raw_version in (None, "2.5.0-beta.1", "v2.5.1", "3.0.0", "bad\nvalue", 251):
            with self.subTest(opencode_version=raw_version):
                summary = backups.dashboard_summary(
                    _sample_manifest(standalone=False, opencode_version=raw_version)
                )
                self.assertIs(summary["standalone"], False)
                self.assertNotIn("opencode_version", summary)
                self.assertEqual(channel.metadata(summary), summary)

        host_only = backups.dashboard_summary(
            {"kind": "host", "components": {"host.age": {}}}
        )
        self.assertNotIn("standalone", host_only)
        self.assertNotIn("opencode_version", host_only)
        self.assertEqual(channel.metadata(host_only), host_only)

    def test_operation_io_metadata_strictly_validates_standalone_and_opencode_version(
        self,
    ):
        base = {
            "format": "workspace",
            "kind": "full",
            "standalone": True,
            "opencode_version": "2.5.1",
        }
        self.assertEqual(channel.metadata(base), base)
        for version in ("1.0.0", "1.19.5", "2.0.0", "2.5.1"):
            with self.subTest(version=version):
                payload = {**base, "opencode_version": version}
                self.assertEqual(channel.metadata(payload), payload)

        for invalid in (
            {"standalone": 1},
            {"standalone": 0},
            {"standalone": "true"},
            {"standalone": None},
            {"opencode_version": ""},
            {"opencode_version": "v2.5.1"},
            {"opencode_version": "opencode 2.5.1"},
            {"opencode_version": "2.5.1-beta.1"},
            {"opencode_version": "2.5.1+build"},
            {"opencode_version": "0.9.0"},
            {"opencode_version": "3.0.0"},
            {"opencode_version": "2.01.0"},
            {"opencode_version": "2.5"},
            {"opencode_version": "2.5.1\n"},
            {"opencode_version": "2.\u0665.1"},
            {"opencode_version": "2.1234567890.0"},
            {"opencode_version": 251},
            {"unknown_secret": "nope"},
        ):
            with (
                self.subTest(invalid=invalid),
                self.assertRaises(channel.OperationIOError),
            ):
                channel.metadata({**base, **invalid})

        for forbidden in (
            {"format": "session", "session_count": 1, "standalone": True},
            {"format": "session", "session_count": 1, "opencode_version": "2.5.1"},
            {"format": "host", "kind": "host", "standalone": False},
            {"format": "host", "kind": "host", "opencode_version": "2.5.1"},
        ):
            with (
                self.subTest(forbidden=forbidden),
                self.assertRaises(channel.OperationIOError),
            ):
                channel.metadata(forbidden)

    def test_workspace_inspection_checked_summary_accepts_standalone_and_ordinary(self):
        request = {
            "workspace": WS_STANDALONE,
            "project": "/synthetic/project",
        }
        for standalone, version in ((True, "2.5.1"), (False, "2.4.1"), (False, None)):
            with self.subTest(standalone=standalone, version=version):
                inspector = tui_operations._WorkspaceInspection(
                    request, "/synthetic/project"
                )
                summary = backups.dashboard_summary(
                    _sample_manifest(standalone=standalone, opencode_version=version)
                )
                inspector.inspection(summary)
                self.assertEqual(inspector.summary, summary)


@unittest.skipUnless(AVAILABLE, "optional Textual/pyte dependencies are not installed")
class StandaloneDashboardTests(FastAsyncioTestCase):
    def setUp(self):
        policy = patch.object(channel, "_read_core_pattern", return_value=b"core\n")
        self.policy = policy.start()
        self.addCleanup(policy.stop)

    async def settle(self, app, pilot):
        await app.workers.wait_for_complete()
        await pilot.pause()

    async def test_default_settings_and_ordinary_workspace_scope_remain_global(self):
        self.assertEqual(DEFAULT_SETTINGS["session_scope"], "global")
        backend = _SyntheticBackend(
            [_workspace_report(WS_ORDINARY, "/synthetic/ordinary", standalone=False)]
        )
        app = DashboardApp(backend)
        async with app.run_test(size=(120, 40)) as pilot:
            await self.settle(app, pilot)
            self.assertEqual(app.query_one("#session-scope", Select).value, "global")
            app.action_tab("sessions")
            await pilot.pause()
            self.assertEqual(app.query_one("#session-scope", Select).value, "global")
        self.assertEqual(backend.connection_calls, [])

    async def test_standalone_workspace_defaults_sessions_scope_without_connecting(
        self,
    ):
        backend = _SyntheticBackend(
            [
                _workspace_report(
                    WS_STANDALONE, "/synthetic/standalone", standalone=True
                ),
                _workspace_report(WS_ORDINARY, "/synthetic/ordinary", standalone=False),
            ]
        )
        app = DashboardApp(backend)
        async with app.run_test(size=(120, 40)) as pilot:
            await self.settle(app, pilot)
            self.assertEqual(app.selected, WS_STANDALONE)
            self.assertEqual(app.query_one("#session-scope", Select).value, "workspace")
            app.action_tab("sessions")
            await pilot.pause()
            self.assertEqual(app.query_one("#session-scope", Select).value, "workspace")
            with patch.object(app, "connect_sessions") as connect:
                await pilot.click("#connect-sessions")
                await pilot.pause()
                connect.assert_called_once_with("workspace", WS_STANDALONE)
            # Switching to an ordinary workspace while disconnected reverts to default global.
            app._choose_workspace(WS_ORDINARY)
            await pilot.pause()
            self.assertEqual(app.query_one("#session-scope", Select).value, "global")
            # Switching back to standalone defaults to workspace again.
            app._choose_workspace(WS_STANDALONE)
            await pilot.pause()
            self.assertEqual(app.query_one("#session-scope", Select).value, "workspace")
        self.assertEqual(backend.connection_calls, [])

    async def test_explicit_host_scope_override_and_connected_host_are_preserved(self):
        backend = _SyntheticBackend(
            [
                _workspace_report(
                    WS_STANDALONE, "/synthetic/standalone-a", standalone=True
                ),
                _workspace_report(
                    WS_STANDALONE_2, "/synthetic/standalone-b", standalone=True
                ),
                _workspace_report(WS_ORDINARY, "/synthetic/ordinary", standalone=False),
            ]
        )
        app = DashboardApp(backend)
        async with app.run_test(size=(120, 40)) as pilot:
            await self.settle(app, pilot)
            self.assertEqual(app.query_one("#session-scope", Select).value, "workspace")
            # User explicitly picks a host scope during the session.
            app.action_tab("sessions")
            await pilot.pause()
            app.query_one("#session-scope", Select).value = "global"
            await pilot.pause()
            self.assertEqual(app.query_one("#session-scope", Select).value, "global")
            # Subsequent refresh, tab switch, and selecting another standalone workspace keep host scope.
            app.refresh_report()
            await self.settle(app, pilot)
            app.action_tab("status")
            await pilot.pause()
            app._choose_workspace(WS_STANDALONE_2)
            await pilot.pause()
            app.action_tab("sessions")
            await pilot.pause()
            self.assertEqual(app.query_one("#session-scope", Select).value, "global")

        # When already connected to a host source, selecting a standalone workspace keeps host scope.
        host_backend = _SyntheticBackend(
            [
                _workspace_report(WS_ORDINARY, "/synthetic/ordinary", standalone=False),
                _workspace_report(
                    WS_STANDALONE, "/synthetic/standalone", standalone=True
                ),
            ]
        )
        host_app = DashboardApp(host_backend)
        async with host_app.run_test(size=(120, 40)) as pilot:
            await self.settle(host_app, pilot)
            self.assertEqual(
                host_app.query_one("#session-scope", Select).value, "global"
            )
            host_app.catalog = SimpleNamespace(origin="host", store="/synthetic/host")
            host_app._choose_workspace(WS_STANDALONE)
            await pilot.pause()
            self.assertEqual(
                host_app.query_one("#session-scope", Select).value, "global"
            )
        self.assertEqual(backend.connection_calls, [])
        self.assertEqual(host_backend.connection_calls, [])

    async def test_settings_apply_respects_explicit_scope_and_ignores_unrelated_edits(
        self,
    ):
        backend = _SyntheticBackend(
            [
                _workspace_report(
                    WS_STANDALONE, "/synthetic/standalone", standalone=True
                ),
                _workspace_report(WS_ORDINARY, "/synthetic/ordinary", standalone=False),
            ]
        )
        app = DashboardApp(backend)
        async with app.run_test(size=(120, 40)) as pilot:
            await self.settle(app, pilot)
            self.assertEqual(app.query_one("#session-scope", Select).value, "workspace")
            # Applying an unrelated setting keeps auto-default behavior intact.
            app.apply_settings({**app._settings_snapshot(), "interval": 5})
            await pilot.pause()
            app._choose_workspace(WS_ORDINARY)
            await pilot.pause()
            self.assertEqual(app.query_one("#session-scope", Select).value, "global")
            app._choose_workspace(WS_STANDALONE)
            await pilot.pause()
            self.assertEqual(app.query_one("#session-scope", Select).value, "workspace")
            # Explicitly applying a host scope via Settings overrides standalone auto-default.
            app.apply_settings({**app._settings_snapshot(), "session_scope": "project"})
            await pilot.pause()
            app.action_tab("sessions")
            await pilot.pause()
            self.assertEqual(app.query_one("#session-scope", Select).value, "project")
        self.assertEqual(backend.connection_calls, [])

    async def test_readonly_and_demo_modes_preserve_fences_with_standalone_scope(self):
        ro_backend = _SyntheticBackend(
            [_workspace_report(WS_STANDALONE, "/synthetic/standalone", standalone=True)]
        )
        ro_app = DashboardApp(ro_backend, read_only=True)
        async with ro_app.run_test(size=(120, 40)) as pilot:
            await self.settle(ro_app, pilot)
            self.assertEqual(
                ro_app.query_one("#session-scope", Select).value, "workspace"
            )
            for ident in ("favorite", "archive", "delete"):
                self.assertTrue(ro_app.query_one("#" + ident, Button).disabled)
        self.assertEqual(ro_backend.connection_calls, [])

        demo_app = DashboardApp(DemoBackend(), read_only=True, demo=True)
        async with demo_app.run_test(size=(120, 40)) as pilot:
            await self.settle(demo_app, pilot)
            self.assertEqual(
                demo_app.query_one("#session-scope", Select).value, "global"
            )
            demo_app.connect_sessions("workspace", demo_app.selected)
            self.assertIn(
                "Synthetic demo", str(demo_app.query_one("#notice", Static).render())
            )

    async def test_backup_inspect_and_restore_cards_render_standalone_and_keep_ordinary_unchanged(
        self,
    ):
        app = DashboardApp(DemoBackend(), demo=True)
        async with app.run_test(size=(110, 40)) as pilot:
            await self.settle(app, pilot)

            # 1. BackupWorkflow inspection card for standalone vs non-standalone archive.
            standalone_meta = backups.dashboard_summary(
                _sample_manifest(standalone=True, opencode_version="2.5.1")
            )
            ordinary_meta = backups.dashboard_summary(
                _sample_manifest(standalone=False, opencode_version="2.4.1")
            )

            workflow = BackupWorkflow(None, {"action": "workspace-inspect"})
            with patch.object(BackupWorkflow, "_run"):
                await app.push_screen(workflow)
                await pilot.pause()
            workflow._apply({"kind": "inspection", "metadata": standalone_meta})
            await pilot.pause()
            rendered = str(
                workflow.query_one("#backup-operation-summary", Static).render()
            )
            self.assertIn("Mode: standalone (OpenCode 2.5.1)", rendered)
            self.assertIn(
                "No host OpenCode installation is required on restore", rendered
            )
            self.assertIn('"standalone": true', rendered)
            self.assertIn('"opencode_version": "2.5.1"', rendered)
            workflow._finished({"code": 0})
            workflow.dismiss()
            await pilot.pause()

            ordinary_workflow = BackupWorkflow(None, {"action": "workspace-inspect"})
            with patch.object(BackupWorkflow, "_run"):
                await app.push_screen(ordinary_workflow)
                await pilot.pause()
            ordinary_workflow._apply({"kind": "inspection", "metadata": ordinary_meta})
            await pilot.pause()
            ordinary_rendered = str(
                ordinary_workflow.query_one(
                    "#backup-operation-summary", Static
                ).render()
            )
            self.assertNotIn("Mode: standalone", ordinary_rendered)
            self.assertNotIn("No host OpenCode", ordinary_rendered)
            self.assertTrue(ordinary_rendered.lstrip().startswith("{"))
            ordinary_workflow._finished({"code": 0})
            ordinary_workflow.dismiss()
            await pilot.pause()

            # 2. MetadataReview restore review card for standalone full/portable vs non-standalone.
            for kind, expect_install_note in (("full", False), ("portable", True)):
                with self.subTest(kind=kind):
                    meta = backups.dashboard_summary(
                        _sample_manifest(
                            standalone=True, opencode_version="2.5.1", kind=kind
                        )
                    )
                    review = MetadataReview(meta)
                    await app.push_screen(review)
                    await pilot.pause()
                    banner = str(
                        review.query_one(
                            "#metadata-standalone-summary", Static
                        ).render()
                    )
                    self.assertIn("Mode: standalone (OpenCode 2.5.1)", banner)
                    self.assertIn(
                        "No host OpenCode installation is required on restore", banner
                    )
                    if expect_install_note:
                        self.assertIn(
                            "First start will install pinned OpenCode 2.5.1", banner
                        )
                    review.dismiss(False)
                    await pilot.pause()

            ordinary_review = MetadataReview(ordinary_meta)
            await app.push_screen(ordinary_review)
            await pilot.pause()
            self.assertFalse(ordinary_review.query("#metadata-standalone-summary"))
            ordinary_review.dismiss(False)
            await pilot.pause()

            # 3. BackupPanel #backup-details for standalone, ordinary, and minimal stub rows.
            app._management_records = (
                tui_storage.StorageRecord(
                    app.selected,
                    "/synthetic/standalone",
                    "debian",
                    "oc-box-standalone",
                    "oc-box-home-standalone",
                    "debian:stable",
                    "2.5.1",
                    Path("/synthetic/state"),
                    Path("/synthetic/state/ws/workspace.json"),
                    standalone=True,
                ),
            )
            app._render_management()
            await pilot.pause()
            details = str(app.query_one("#backup-details", Static).render())
            self.assertIn("Mode: standalone (OpenCode 2.5.1)", details)
            self.assertIn("require no host OpenCode on restore", details)

            app._management_records = (
                SimpleNamespace(
                    workspace_id=app.selected,
                    project="/synthetic/ordinary",
                    distro="debian",
                ),
            )
            app._render_management()
            await pilot.pause()
            ordinary_details = str(app.query_one("#backup-details", Static).render())
            self.assertNotIn("Mode: standalone", ordinary_details)
            self.assertIn("No global host database replacement.", ordinary_details)


if __name__ == "__main__":
    unittest.main()
