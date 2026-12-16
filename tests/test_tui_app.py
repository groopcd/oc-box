import copy
import importlib.util
import os
import sys
import tempfile
import threading
import unittest

try:
    from tui_test_support import FastAsyncioTestCase
except ImportError:
    from tests.tui_test_support import FastAsyncioTestCase
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlparse

from oc_box import activity_log
from oc_box import oc_box as box
from oc_box.tui import DemoBackend
from oc_box.tui_backend import (
    DashboardBackend,
    DashboardError,
    SessionConnection,
    TerminalAttachmentError,
    TerminalHandle,
)
from oc_box.tui_logs import LogEntry

AVAILABLE = all(importlib.util.find_spec(name) for name in ("textual", "pyte"))
if AVAILABLE:
    from oc_box.tui_app import (
        DashboardApp,
        Confirm,
        TerminalSessionPicker,
        _session_age,
    )
    from textual.geometry import Offset
    from textual.screen import ModalScreen
    from textual.selection import Selection
    from textual.widgets import (
        Button,
        Collapsible,
        DataTable,
        Input,
        Select,
        Static,
        Switch,
        TabbedContent,
    )
    from oc_box.tui_settings import SettingsPanel, DEFAULT_SETTINGS
    from oc_box.tui_clipboard import ClipboardInput
    from oc_box.tui_status import MonitorPanel


class SessionDemo(DemoBackend):
    def __init__(self):
        self.calls, self.closed = [], 0
        self.active = False
        self.records = {
            "ses_root": {
                "id": "ses_root",
                "projectID": "project_fixture",
                "location": {"directory": "/home/demo/projects/example"},
                "time": {"created": 1, "updated": 2},
                "title": "Root",
            },
            "ses_child": {
                "id": "ses_child",
                "parentID": "ses_root",
                "projectID": "project_fixture",
                "location": {"directory": "/home/demo/projects/other"},
                "time": {"created": 2, "updated": 3},
                "title": "Child",
            },
        }

    def session_connection(self, workspace=None):
        def request(method, target, body=None):
            self.calls.append((method, target, body))
            path = urlparse(target).path
            if path == "/api/session/active":
                return {
                    "data": {"ses_root": {"type": "running"}} if self.active else {}
                }
            if path == "/api/experimental/job":
                return {"data": []}
            if path.startswith("/api/experimental/session/") and path.endswith(
                "/terminal"
            ):
                return {"data": []}
            if path == "/api/session":
                return {
                    "data": copy.deepcopy(list(self.records.values())),
                    "cursor": {"next": None},
                }
            ident = path.rsplit("/", 1)[-1]
            if method == "GET":
                return {"data": copy.deepcopy(self.records[ident])}
            if method == "PATCH":
                if body["archived"]:
                    self.records[ident]["time"]["archived"] = 4
                else:
                    self.records[ident]["time"].pop("archived", None)
                return None
            if method == "DELETE":
                pending = [ident]
                while pending:
                    current = pending.pop()
                    pending.extend(
                        s["id"]
                        for s in self.records.values()
                        if s.get("parentID") == current
                    )
                    del self.records[current]
                return None
            raise AssertionError("Unexpected fixture operation")

        def close():
            self.closed += 1

        return SessionConnection(
            "host", "fixture-host", request, lambda *args: "process-local", close
        )


@unittest.skipUnless(AVAILABLE, "optional Textual/pyte dependencies are not installed")
class DashboardInteractionTests(FastAsyncioTestCase):
    async def settle(self, app, pilot):
        await app.workers.wait_for_complete()
        await pilot.pause()

    async def test_five_tabs_demo_has_no_connections_and_small_terminal_works(self):
        backend = SessionDemo()
        app = DashboardApp(backend, read_only=True, demo=True)
        async with app.run_test(size=(120, 40)) as pilot:
            await self.settle(app, pilot)
            self.assertEqual(app.query_one("#workspaces", DataTable).row_count, 1)
            self.assertEqual(len(app.logs.search()), 2)
            self.assertFalse(backend.calls)
            self.assertTrue(app.query_one("#delete", Button).disabled)
            self.assertTrue(app.query_one("#terminal-owner", Button).disabled)
            for name in ("status", "settings", "sessions", "terminals", "logs"):
                app.action_tab(name)
                await pilot.pause()
                self.assertEqual(app.query_one("#content", TabbedContent).active, name)
            await pilot.resize_terminal(80, 24)
            await pilot.pause()

    async def test_log_search_is_available_outside_logs_and_survives_follow_pause(self):
        app = DashboardApp(DemoBackend(), read_only=True, demo=True)
        async with app.run_test(size=(120, 40)) as pilot:
            await self.settle(app, pilot)
            app._poll_timer.pause()
            app.query_one("#log-search", Input).value = "READY"
            await pilot.pause()
            self.assertEqual(app.query_one("#content", TabbedContent).active, "status")
            self.assertEqual(len(app.logs.search(app.log_query)), 1)
            app.query_one("#log-follow", Switch).value = False
            app.action_logs()
            await pilot.pause()
            self.assertEqual(app.query_one("#content", TabbedContent).active, "logs")
            self.assertTrue(app.query_one("#log-search", Input).has_focus)
            app._apply_logs(
                [
                    LogEntry(
                        "2026-01-01T12:00:02Z", "podman", "info", "More ready output"
                    )
                ],
                private=False,
            )
            self.assertEqual(app.log_query, "READY")
            self.assertEqual(
                [entry.message for entry in app.logs.search(app.log_query)],
                ["More ready output"],
            )
            app.query_one("#log-search", Input).value = "dashboard"
            await pilot.pause()
            self.assertEqual(
                [entry.message for entry in app.logs.search(app.log_query)],
                ["Synthetic dashboard started"],
            )

    def test_session_journal_refuses_resolved_state_symlink_without_changing_ui_paths(
        self,
    ):
        with tempfile.TemporaryDirectory() as temporary:
            state = Path(temporary) / "state"
            state.mkdir(mode=0o700)
            linked = state.with_name("linked-state")
            linked.symlink_to(state, target_is_directory=True)
            catalog = SimpleNamespace(origin="workspace", store="a" * 32)
            private_config = str(Path(temporary) / "config")
            with patch.dict(
                os.environ,
                {"OC_BOX_STATE_HOME": str(linked), "XDG_CONFIG_HOME": private_config},
            ):
                app = DashboardApp(DashboardBackend(box))
                self.assertEqual(app.favorites.root, state / "ui")
                app._journal("session.archived", catalog)
                self.assertFalse((state / "log").exists())
            with patch.dict(
                os.environ,
                {"OC_BOX_STATE_HOME": str(state), "XDG_CONFIG_HOME": private_config},
            ):
                app._journal("session.archived", catalog)
                [record] = activity_log.read_events()
            self.assertEqual(record["event"], "session.archived")
            self.assertEqual(record["command"], "tui")
            self.assertEqual(record["workspace"], catalog.store)

    async def test_session_disconnect_is_beside_connect_and_search_clear_is_local(self):
        for size in ((140, 45), (80, 24)):
            with self.subTest(size=size):
                backend = SessionDemo()
                app = DashboardApp(backend, read_only=True)
                async with app.run_test(size=size) as pilot:
                    await self.settle(app, pilot)
                    app.action_tab("sessions")
                    await pilot.pause()
                    connect = app.query_one("#connect-sessions", Button)
                    disconnect = app.query_one("#disconnect-sessions", Button)
                    self.assertIs(connect.parent, disconnect.parent)
                    self.assertEqual(connect.region.y, disconnect.region.y)
                    self.assertLess(connect.region.right, disconnect.region.x)
                    self.assertLessEqual(
                        disconnect.region.right, disconnect.parent.content_region.right
                    )
                    self.assertEqual(backend.calls, [])
                    await pilot.click("#connect-sessions")
                    await self.settle(app, pilot)
                    self.assertIsNotNone(app.catalog)
                    search = app.query_one("#session-search", Input)
                    search.value = "Root"
                    for _ in range(100):
                        await pilot.pause(0.02)
                        if len(app.visible_sessions) == 1:
                            break
                    self.assertEqual(len(app.visible_sessions), 1)
                    calls = list(backend.calls)
                    generation = app._catalog_generation
                    await pilot.click(search, offset=(search.region.width - 2, 1))
                    for _ in range(100):
                        await pilot.pause(0.02)
                        if len(app.visible_sessions) == 2:
                            break
                    self.assertEqual(search.value, "")
                    self.assertIs(app.focused, search)
                    self.assertEqual(len(app.visible_sessions), 2)
                    self.assertEqual(backend.calls, calls)
                    self.assertEqual(backend.closed, 0)
                    self.assertEqual(app._catalog_generation, generation)
                    self.assertTrue(app.query_one("#delete", Button).disabled)
                    self.assertTrue(app.query_one("#terminal-owner", Button).disabled)
                    await pilot.click("#disconnect-sessions")
                    await self.settle(app, pilot)
                    self.assertIsNone(app.catalog)
                    self.assertEqual(backend.closed, 1)
                    self.assertEqual(backend.calls, calls)
                self.assertEqual(backend.closed, 1)

    async def test_global_inventory_includes_children_and_archive_uses_native_patch(
        self,
    ):
        backend = SessionDemo()
        app = DashboardApp(backend)
        async with app.run_test(size=(140, 45)) as pilot:
            await self.settle(app, pilot)
            app.action_tab("sessions")
            await pilot.pause()
            await pilot.click("#connect-sessions")
            await self.settle(app, pilot)
            self.assertEqual(app.query_one("#session-table", DataTable).row_count, 2)
            self.assertEqual(
                {s["id"] for s in app.visible_sessions}, {"ses_root", "ses_child"}
            )
            await pilot.click("#archive")
            await pilot.pause()
            await pilot.click("#confirm")
            await self.settle(app, pilot)
            self.assertTrue(
                any(
                    method == "PATCH" and body == {"archived": True}
                    for method, _, body in backend.calls
                )
            )
            self.assertEqual(app.catalog.origin, "host")
            app._disconnect_sessions()
            self.assertEqual(backend.closed, 1)
        self.assertEqual(backend.closed, 1)

    async def test_delete_requires_typed_confirmation_and_previews_other_directory_child(
        self,
    ):
        backend = SessionDemo()
        app = DashboardApp(backend)
        async with app.run_test(size=(140, 45)) as pilot:
            await self.settle(app, pilot)
            app.connect_sessions("global", app.selected)
            await self.settle(app, pilot)
            root = next(s for s in app.sessions if s["id"] == "ses_root")
            app.prepare_delete(root, app.catalog)
            await self.settle(app, pilot)
            # Exercise wrong -> valid clicks without the purely visual button
            # cooldown swallowing the second synthetic click on faster runners.
            app.screen.query_one("#confirm", Button).active_effect_duration = 0
            app.screen.query_one("#confirmation", Input).value = "wrong"
            await pilot.click("#confirm")
            await pilot.pause()
            self.assertFalse(any(method == "DELETE" for method, _, _ in backend.calls))
            app.screen.query_one("#confirmation", Input).value = "DELETE"
            await pilot.click("#confirm")
            await self.settle(app, pilot)
            self.assertEqual(backend.records, {})

    async def test_epoch_zero_archive_is_shown_and_restores_instead_of_archiving_again(
        self,
    ):
        backend = SessionDemo()
        backend.records["ses_root"]["time"]["archived"] = 0
        app = DashboardApp(backend)
        async with app.run_test(size=(140, 45)) as pilot:
            await self.settle(app, pilot)
            app.action_tab("sessions")
            app.connect_sessions("global", app.selected)
            await self.settle(app, pilot)
            table = app.query_one("#session-table", DataTable)
            self.assertEqual(table.get_row("ses_root")[3].plain, "archived")
            index = next(
                i
                for i, row in enumerate(app.visible_sessions)
                if row["id"] == "ses_root"
            )
            table.move_cursor(row=index)
            app._archive()
            await pilot.pause()
            await pilot.click("#confirm")
            await self.settle(app, pilot)
            self.assertTrue(
                any(
                    method == "PATCH" and body == {"archived": False}
                    for method, _, body in backend.calls
                )
            )

    async def test_active_session_archive_refuses_without_native_mutation(self):
        backend = SessionDemo()
        backend.active = True
        app = DashboardApp(backend)
        async with app.run_test(size=(120, 40)) as pilot:
            await self.settle(app, pilot)
            app.connect_sessions("global", app.selected)
            await self.settle(app, pilot)
            app.mutate_session(app.catalog, "ses_root", archived=True)
            await self.settle(app, pilot)
            self.assertFalse(
                any(method in ("PATCH", "DELETE") for method, _, _ in backend.calls)
            )

    async def test_refresh_preserves_selected_session_and_stale_connect_is_discarded(
        self,
    ):
        backend = SessionDemo()
        app = DashboardApp(backend)
        async with app.run_test(size=(140, 45)) as pilot:
            await self.settle(app, pilot)
            app.connect_sessions("global", app.selected)
            await self.settle(app, pilot)
            table = app.query_one("#session-table", DataTable)
            index = next(
                i
                for i, row in enumerate(app.visible_sessions)
                if row["id"] == "ses_root"
            )
            table.move_cursor(row=index)
            app._render_workspace()
            self.assertEqual(app._session()["id"], "ses_root")
            stale = backend.session_connection()
            app._connected_sessions(
                stale, app.catalog, [], [], app._catalog_generation - 1
            )
            self.assertEqual(backend.closed, 1)
            self.assertEqual(table.row_count, 2)

    async def test_manual_storage_scan_does_not_block_live_refresh_or_log_search(self):
        class SlowDemo(DemoBackend):
            def __init__(self):
                self.entered, self.finish = threading.Event(), threading.Event()
                self.samples = 0
                self.scans = []

            def collect(self, *, scan_storage=False):
                self.samples += 1
                return super().collect(scan_storage=scan_storage)

            def scan_storage(self, workspace):
                self.scans.append(workspace)
                self.entered.set()
                self.finish.wait(5)
                return super().scan_storage(workspace)

        backend = SlowDemo()
        app = DashboardApp(backend, read_only=True, demo=True)
        async with app.run_test(size=(120, 40)) as pilot:
            await self.settle(app, pilot)
            status = app.query_one("#scan-storage", Button)
            storage = app.query_one("#storage-scan", Button)
            status.scroll_visible(animate=False)
            await pilot.pause()
            self.assertFalse(status.disabled)
            await pilot.click(status)
            try:
                for _ in range(100):
                    await pilot.pause(0.01)
                    if backend.entered.is_set():
                        break
                self.assertTrue(backend.entered.is_set())
                app.refresh_report()
                for _ in range(100):
                    await pilot.pause(0.01)
                    if backend.samples >= 2:
                        break
                self.assertGreaterEqual(backend.samples, 2)
                for button in (status, storage):
                    self.assertEqual(button.label.plain, "Running…")
                    self.assertTrue(button.disabled)
                self.assertIsNone(app.scan_storage(app.selected))
                app.query_one("#log-search", Input).value = "ready"
                await pilot.pause()
                self.assertEqual(len(app.logs.search(app.log_query)), 1)
            finally:
                backend.finish.set()
            await self.settle(app, pilot)
            self.assertEqual(backend.scans, [app.selected])
            self.assertEqual(status.label.plain, "Scan sizes")
            self.assertFalse(status.disabled)
            self.assertEqual(storage.label.plain, "Scan sizes")
            self.assertTrue(storage.disabled)  # demo scope stays disabled
            self.assertEqual(app._workspace()["storage"]["project_bytes"], 2 * 1024**3)
            self.assertTrue(app._workspace().get("storage_sampled_at"))

    async def test_disconnect_cancels_pending_connect_and_pagination_without_more_pages(
        self,
    ):
        for phase in ("connect", "page"):
            with self.subTest(phase=phase):

                class PendingDemo(SessionDemo):
                    def __init__(self):
                        super().__init__()
                        self.entered, self.finish, self.closed_event = (
                            threading.Event(),
                            threading.Event(),
                            threading.Event(),
                        )

                    def session_connection(self, workspace=None):
                        base = super().session_connection(workspace)
                        if phase == "connect":
                            self.entered.set()
                            self.finish.wait(5)

                        def request(method, target, body=None):
                            if (
                                phase == "page"
                                and urlparse(target).path == "/api/session"
                            ):
                                self.calls.append((method, target, body))
                                self.entered.set()
                                self.finish.wait(5)
                                return {
                                    "data": [copy.deepcopy(self.records["ses_root"])],
                                    "cursor": {"next": "next-page"},
                                }
                            return base.request(method, target, body)

                        return SessionConnection(
                            base.origin,
                            base.store,
                            request,
                            base.ownership,
                            self.closed_event.set,
                        )

                backend = PendingDemo()
                app = DashboardApp(backend)
                async with app.run_test(size=(120, 40)) as pilot:
                    await self.settle(app, pilot)
                    app.connect_sessions("global", app.selected)
                    try:
                        for _ in range(100):
                            await pilot.pause(0.01)
                            if backend.entered.is_set():
                                break
                        self.assertTrue(backend.entered.is_set())
                        app._disconnect_sessions()
                    finally:
                        backend.finish.set()
                    await self.settle(app, pilot)
                    self.assertTrue(backend.closed_event.is_set())
                    self.assertIsNone(app.catalog)
                    self.assertIsNone(app._pending_connection)
                    self.assertIsNone(app._pending_cancel)
                    self.assertFalse(
                        any("cursor=" in target for _, target, _ in backend.calls)
                    )
                    self.assertEqual(len(backend.calls), 0 if phase == "connect" else 1)

    async def test_late_mutation_callback_cannot_restore_disconnected_or_replaced_source(
        self,
    ):
        backend = SessionDemo()
        app = DashboardApp(backend)
        async with app.run_test(size=(120, 40)) as pilot:
            await self.settle(app, pilot)
            app.connect_sessions("global", app.selected)
            await self.settle(app, pilot)
            old_catalog, old_rows, old_generation = (
                app.catalog,
                list(app.sessions),
                app._catalog_generation,
            )
            app._disconnect_sessions()
            app._apply_mutation_result(old_catalog, old_rows, old_generation)
            self.assertIsNone(app.catalog)
            self.assertEqual(app.visible_sessions, [])
            app.connect_sessions("global", app.selected)
            await self.settle(app, pilot)
            current, connection = app.catalog, app._session_connection
            app._apply_mutation_result(old_catalog, [], old_generation)
            self.assertIs(app.catalog, current)
            self.assertIs(app._session_connection, connection)
            self.assertEqual(len(app.visible_sessions), 2)

    async def test_terminal_owns_control_keys_but_log_search_remains_clickable(self):
        app = DashboardApp(DemoBackend())
        callback = Mock()
        async with app.run_test(size=(120, 40)) as pilot:
            await self.settle(app, pilot)
            app.action_tab("terminals")
            await pilot.pause()
            widget = app._terminal_widget
            widget.connect(
                [sys.executable, "-u", "-c", "import time; time.sleep(20)"],
                {},
                callback,
            )
            widget.focus()
            with patch.object(widget.transport, "send", return_value=True) as send:
                await pilot.press("ctrl+q", "ctrl+c", "ctrl+l", "q")
                self.assertEqual(
                    [call.args[0] for call in send.call_args_list],
                    [b"\x11", b"\x03", b"\x0c", b"q"],
                )
                self.assertTrue(app.is_running)
                await pilot.click("#log-search")
                app.query_one("#log-search", Input).value = "ready"
                await pilot.pause()
                self.assertEqual(len(app.logs.search(app.log_query)), 1)
                self.assertEqual(widget.state, "connected")
            widget.disconnect()
            callback.assert_called_once()

    async def test_terminal_detach_button_and_ctrl_bracket_close_tty_pane_cleanly(self):
        app = DashboardApp(DemoBackend())
        async with app.run_test(size=(120, 40)) as pilot:
            await self.settle(app, pilot)
            app.action_tab("terminals")
            await pilot.pause()
            widget = app._terminal_widget
            detach_btn = app.query_one("#terminal-disconnect", Button)
            info = app.query_one("#terminal-info", Static)

            # Disconnected by default: TTY pane hidden and Detach button disabled.
            self.assertFalse(widget.display)
            self.assertTrue(detach_btn.disabled)

            for trigger in ("button", "ctrl+]"):
                with self.subTest(trigger=trigger):
                    closed = Mock()
                    handle = TerminalHandle(
                        [
                            sys.executable,
                            "-u",
                            "-c",
                            "import os,time; os.write(1, b'PRIVATE_SHELL_LINE'); time.sleep(20)",
                        ],
                        {},
                        closed,
                        "ses_demo",
                    )
                    app._attach_terminal(handle, "a" * 32)
                    await pilot.pause()
                    self.assertTrue(widget.display)
                    self.assertFalse(detach_btn.disabled)
                    for _ in range(100):
                        if "PRIVATE_SHELL_LINE" in widget.emulator.screen.display[0]:
                            break
                        await pilot.pause(0.02)
                    self.assertIn(
                        "PRIVATE_SHELL_LINE", widget.emulator.screen.display[0]
                    )

                    if trigger == "button":
                        await pilot.click("#terminal-disconnect")
                    else:
                        widget.focus()
                        await pilot.press("ctrl+right_square_bracket")
                    await pilot.pause()

                    closed.assert_called_once_with()
                    self.assertEqual(widget.state, "disconnected")
                    self.assertFalse(widget.display)
                    self.assertTrue(detach_btn.disabled)
                    self.assertNotIn(
                        "PRIVATE_SHELL_LINE", "\n".join(widget.emulator.screen.display)
                    )
                    self.assertIsNone(app._terminal_target)
                    self.assertIn("Explicit connection only.", str(info.render()))
                    self.assertTrue(app.query_one("#terminal-owner", Button).has_focus)

            # Lease release failure on detach closes the TTY pane and shows the exact reason
            # without claiming disconnected or leaving stale output.
            for trigger in ("button", "ctrl+]"):
                with self.subTest(lease_failure=trigger):
                    failing = Mock(side_effect=RuntimeError("PRIVATE_LEASE_ERR"))
                    handle = TerminalHandle(
                        [
                            sys.executable,
                            "-u",
                            "-c",
                            "import os,time; os.write(1, b'SECRET_OUT'); time.sleep(20)",
                        ],
                        {},
                        failing,
                        "ses_demo",
                    )
                    app._attach_terminal(handle, "a" * 32)
                    await pilot.pause()
                    for _ in range(100):
                        if "SECRET_OUT" in widget.emulator.screen.display[0]:
                            break
                        await pilot.pause(0.02)
                    if trigger == "button":
                        await pilot.click("#terminal-disconnect")
                    else:
                        widget.focus()
                        await pilot.press("ctrl+right_square_bracket")
                    await pilot.pause()
                    self.assertFalse(widget.display)
                    self.assertTrue(detach_btn.disabled)
                    self.assertNotIn(
                        "SECRET_OUT", "\n".join(widget.emulator.screen.display)
                    )
                    self.assertIn("failed", str(info.render()))
                    self.assertIn("Terminal lease release failed.", str(info.render()))
                    self.assertNotIn("PRIVATE_LEASE_ERR", str(info.render()))

            # Clean client exit hides pane, disables Detach, clears terminal selection,
            # and omits stray leading separators when reason is empty.
            exited = Mock()
            exit_handle = TerminalHandle(
                [sys.executable, "-u", "-c", "import os; os.write(1, b'BYE')"],
                {},
                exited,
                "ses_exit",
            )
            app._attach_terminal(exit_handle, "a" * 32)
            app.screen.selections = {widget: Selection(Offset(0, 0), Offset(3, 0))}
            for _ in range(100):
                if widget.state == "exited" and not widget.display:
                    break
                await pilot.pause(0.02)
            self.assertEqual(widget.state, "exited")
            self.assertFalse(widget.display)
            self.assertTrue(detach_btn.disabled)
            self.assertNotIn(widget, app.screen.selections)
            info_text = str(info.render())
            self.assertIn("exited", info_text)
            self.assertNotIn("\n · ", info_text)

            # Stale queued Detached message must not hide a newly connected terminal.
            live_close = Mock()
            live_handle = TerminalHandle(
                [sys.executable, "-u", "-c", "import time; time.sleep(20)"],
                {},
                live_close,
                "ses_live",
            )
            app._attach_terminal(live_handle, "a" * 32)
            await pilot.pause()
            app.on_native_terminal_detached(widget.Detached())
            self.assertTrue(widget.display)
            self.assertFalse(detach_btn.disabled)
            await pilot.click("#terminal-disconnect")
            await pilot.pause()
            live_close.assert_called_once_with()

            # Failed connect leaves pane hidden and Detach disabled.
            bad_close = Mock()
            bad_handle = TerminalHandle(
                ["/nonexistent/oc-box-terminal-test"],
                {},
                bad_close,
                "ses_bad",
            )
            with self.assertRaises(Exception):
                app._attach_terminal(bad_handle, "a" * 32)
            await pilot.pause()
            self.assertFalse(widget.display)
            self.assertTrue(detach_btn.disabled)
            bad_close.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
