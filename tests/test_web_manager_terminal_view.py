"""Viewport contracts with the real worker and synthetic PTY; no host services."""

from collections import defaultdict
from dataclasses import FrozenInstanceError, asdict
import json
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from oc_box import tui_backend, tui_terminal, web_manager_terminal as terminal
from oc_box import web_manager_terminal_view as view
from fixture_context import ContextTestCase


REAL_EMULATOR = tui_terminal.TerminalEmulator  # Before any test replaces it.


class FixtureScreen:
    def __init__(self, columns, rows):
        self.columns, self.lines = columns, rows
        self.buffer = defaultdict(
            lambda: defaultdict(lambda: SimpleNamespace(data=" "))
        )
        self.cursor = SimpleNamespace(x=0, y=0, hidden=False)

    def put(self, row, column, value):
        self.buffer[row][column] = SimpleNamespace(data=value)


class FixtureEmulator:
    """Projection-shape fixture, not a VT implementation."""

    def __init__(self, columns, rows, *, history, send):
        self.main = self.screen = FixtureScreen(columns, rows)
        self.alternate = FixtureScreen(columns, rows)
        self.filter = tui_terminal.ControlFilter()
        self.history = history
        self.send = send
        self.feed_hook = None

    def feed(self, content):
        text = self.filter.feed(content)
        if self.feed_hook is not None:
            self.feed_hook(text)
        elif text:
            self.screen.put(0, 0, text)

    def resize(self, columns, rows):
        for screen in (self.main, self.alternate):
            screen.columns, screen.lines = columns, rows


class WorkerFixture(ContextTestCase):
    def setUp(self):
        self.release = Mock()
        self.attach = Mock(
            return_value=tui_backend.TerminalHandle(
                ["synthetic-client"],
                {},
                self.release,
                "ses_fixture",
                existing_only=True,
            )
        )
        self.current = Mock(return_value=True)
        self.pty = Mock(spec=terminal._BoundedPTY())
        self.pty.state = "connected"
        self.pty.cleanup_confirmed = True
        self.pty.read.return_value = b""
        self.pty.send.return_value = True
        self.enter_context(patch.object(terminal, "_BoundedPTY", return_value=self.pty))
        self.clock = Mock(return_value=100)
        self.enter_context(patch.object(terminal, "monotonic", self.clock))
        self.worker = terminal.ManagerTerminal(
            "a" * 32,
            "ses_fixture",
            approved=True,
            current=self.current,
            attach=self.attach,
        )
        self.addCleanup(self.worker.detach)

    def new_view(self, columns=8, rows=3):
        projection = view.ManagerTerminalView(self.worker, columns=columns, rows=rows)
        self.addCleanup(projection.close)
        return projection

    def open(self, columns=8, rows=3):
        self.assertEqual(
            self.worker.open(columns=columns, rows=rows).state, "local-client"
        )


class ViewportTests(WorkerFixture):
    def setUp(self):
        super().setUp()
        self.factory = Mock(side_effect=FixtureEmulator)
        emulator = patch.object(tui_terminal, "TerminalEmulator", self.factory)
        emulator.start()
        self.addCleanup(emulator.stop)

    def test_preopen_preparation_does_not_open_or_read_and_absence_fails_fixed(self):
        with patch.object(tui_terminal, "TerminalEmulator", None):
            with self.assertRaisesRegex(
                view.TerminalViewError, "^viewport-unavailable$"
            ):
                self.new_view()
        with patch.object(
            tui_terminal, "TerminalEmulator", side_effect=ValueError("PRIVATE")
        ):
            with self.assertRaisesRegex(
                view.TerminalViewError, "^viewport-unavailable$"
            ) as exc:
                self.new_view()
            self.assertIsNone(exc.exception.__context__)
        for worker in (None, {}, Mock(spec=terminal.ManagerTerminal)):
            with self.assertRaisesRegex(
                view.TerminalViewError, "^viewport-worker-required$"
            ):
                view.ManagerTerminalView(worker)
        for size in (
            (0, 1),
            (1, 0),
            (True, 1),
            (1, 1.0),
            (terminal.MAX_COLUMNS + 1, 2),
        ):
            with self.assertRaisesRegex(
                view.TerminalViewError, "^viewport-invalid-size$"
            ):
                self.new_view(*size)
        projection = self.new_view()
        self.assertIsNone(projection.poll())
        self.factory.assert_called_once_with(8, 3, history=0, send=None)
        self.attach.assert_not_called()
        self.pty.connect.assert_not_called()
        self.pty.read.assert_not_called()
        self.pty.send.assert_not_called()
        self.open()
        with self.assertRaisesRegex(
            view.TerminalViewError, "^viewport-worker-required$"
        ):
            self.new_view()

    def test_fixed_immutable_matrix_and_cursor_hide_control_characters_and_metadata(
        self,
    ):
        projection = self.new_view()
        self.open()
        terminal_view = projection._emulator.screen
        terminal_view.put(0, 0, "中")
        terminal_view.put(0, 1, "")
        terminal_view.put(0, 2, "e\u0301")
        terminal_view.put(0, 3, "\x1b\x9d\u202e\u2028\udcff")
        terminal_view.put(0, 4, "x" + "\u0300" * 100)
        terminal_view.put(0, 5, "<&")
        terminal_view.put(0, 6, " ")
        terminal_view.title = "PRIVATE-NATIVE-TITLE"
        terminal_view.cursor = SimpleNamespace(x=8, y=2, hidden=True)
        frame = projection.poll()
        self.assertEqual(
            frame.cursor, view.ViewportCursor(column=7, row=2, visible=False)
        )
        self.assertEqual((frame.columns, frame.rows), (8, 3))
        self.assertEqual(
            frame.cells,
            (
                (
                    "中",
                    "",
                    "e\u0301",
                    "\ufffd" * 5,
                    "x" + "\u0300" * 15,
                    "<&",
                    " ",
                    " ",
                ),
                (" ",) * 8,
                (" ",) * 8,
            ),
        )
        fields = asdict(frame)
        self.assertEqual(set(fields), {"columns", "rows", "cursor", "cells"})
        self.assertEqual(set(fields["cursor"]), {"column", "row", "visible"})
        self.assertNotIn("<&", repr(frame))
        encoded = json.dumps(fields, ensure_ascii=False, separators=(",", ":")).encode()
        self.assertNotIn(b"PRIVATE-NATIVE-TITLE", encoded)
        self.assertEqual(set(terminal_view.buffer), {0})
        with self.assertRaises(FrozenInstanceError):
            frame.cursor = None
        self.assertIsNone(projection.poll())  # No idle frame or retained snapshot.
        self.pty.read.assert_called_with(terminal.MAX_READ)
        self.pty.send.assert_not_called()

    def test_real_worker_filters_split_control_strings_before_projection_and_never_uses_send(
        self,
    ):
        projection = self.new_view()
        self.open()
        filtered = Mock()
        projection._emulator.feed_hook = filtered
        self.pty.read.side_effect = [
            b"ok\x1b]52;c;PRIVATE",
            b"CLIPBOARD\x1b\\\x1bPPRIVATE\x1b",
            b"\\\x1b[6n\x1b[c",
        ]
        frame = projection.poll()
        self.assertEqual(frame.cells[0], (" ",) * 8)
        self.assertIsNone(projection.poll())
        self.assertIsNotNone(projection.poll())
        self.assertEqual(
            [call.args for call in filtered.call_args_list],
            [("ok",), ("\x1b[6n\x1b[c",)],
        )
        self.assertIsNone(projection._emulator.send)
        self.pty.send.assert_not_called()

    def test_both_emulators_follow_the_bracketed_paste_mode(self):
        emulators = [view._StdlibTerminalEmulator(8, 3)]
        if REAL_EMULATOR is not None:  # pyte is installed.
            emulators.append(REAL_EMULATOR(8, 3, history=0, send=None))
        for emulator in emulators:
            with self.subTest(emulator=type(emulator).__name__):
                self.assertFalse(emulator.bracketed_paste)
                emulator.feed(b"\x1b[?2004h")
                self.assertTrue(emulator.bracketed_paste)
                emulator.feed(b"\x1b[?2004l")
                self.assertFalse(emulator.bracketed_paste)

    def test_output_left_out_as_unseen_gives_the_same_screen(self):
        emulators = [view._StdlibTerminalEmulator]
        if REAL_EMULATOR is not None:  # pyte is installed.
            emulators.append(lambda c, r: REAL_EMULATOR(c, r, history=0, send=None))
        lines = "".join(
            f"\x1b[3{n % 8}mline {n} " + "x" * (n % 23) + "\x1b[0m\r\n"
            for n in range(60)
        )
        text = lines + "tail\twith\rreturn\nbare feed"
        skipped = view.unseen_output(text, 5)
        self.assertGreater(skipped, len(text) // 2)
        for make in emulators:
            for before in ("", "old\r\nscreen\r\n\x1b[1;4H"):
                whole, part = make(16, 5), make(16, 5)
                for emulator, fed in ((whole, text), (part, text[skipped:])):
                    emulator.feed((before + fed).encode())
                screens = [
                    (
                        [
                            [emulator.screen.buffer[y][x].data for x in range(16)]
                            for y in range(5)
                        ],
                        (emulator.screen.cursor.x, emulator.screen.cursor.y),
                    )
                    for emulator in (whole, part)
                ]
                self.assertEqual(screens[0], screens[1])
        for unsafe in ("\x1b[2J", "\x1b[1;1H", "\x1b[?1049h", "\x0e"):
            self.assertEqual(view.unseen_output(unsafe + lines, 5), 0)
        self.assertEqual(view.unseen_output("a\n" * 40, 5), 0)  # No carriage return.

    def test_hostile_screen_operations_stay_cheap_and_output_scanning_is_linear(self):
        emulators = [view._StdlibTerminalEmulator(400, 160)]
        if REAL_EMULATOR is not None:  # pyte is installed.
            emulators.append(REAL_EMULATOR(400, 160, history=0, send=None))
        hostile = (b"\x1b#8" * 50 + b"x\x1b[2J" * 100 + b"\x1b[?5h\x1b[?5l" * 50) * 4
        for emulator in emulators:
            with self.subTest(emulator=type(emulator).__name__):
                start = monotonic()
                emulator.feed(hostile)
                self.assertLess(monotonic() - start, 20)  # Minutes before.
                emulator.feed(b"\x1b[2J\x1b[Hkept\x1b[1;3H\x1b[K")
                self.assertEqual(
                    [emulator.screen.buffer[0][x].data for x in range(4)],
                    ["k", "e", " ", " "],
                )
        # A backtracking pattern would need years for this.
        start = monotonic()
        self.assertEqual(
            view.unseen_output("a" * 100_000 + "\x1b[K" + "b\r\n" * 20, 5), 0
        )
        self.assertLess(monotonic() - start, 20)

    def test_one_poll_drains_all_waiting_output_before_projecting(self):
        projection = self.new_view()
        self.open()
        self.assertIsNotNone(projection.poll())
        self.pty.read.reset_mock()
        self.pty.read.side_effect = [b"ab", b"cd", b"ef"]
        fed = projection._emulator.feed_hook = Mock()
        with patch.object(
            terminal.ManagerTerminal, "output_ready", side_effect=[True, True, False]
        ):
            self.assertIsNotNone(projection.poll())
        self.assertEqual(self.pty.read.call_count, 3)
        fed.assert_called_once_with("abcdef")  # Gathered, then emulated once.

    def test_output_left_out_still_returns_the_cursor(self):
        projection = self.new_view()
        self.open()
        projection._emulator = view._StdlibTerminalEmulator(8, 3)
        projection._emulator.feed(b"\x1b[1;6H")
        rows = projection._rows
        projection._feed("x\r\n" * 100 + "\n" * (2 * rows) + "Z")
        # The bare line feeds keep the column the last Return left.
        self.assertEqual(projection._emulator.screen.cursor.x, 1)

    def test_a_flood_is_emulated_in_bounded_passes(self):
        projection = self.new_view()
        self.open()
        self.assertIsNotNone(projection.poll())
        self.pty.read.reset_mock()
        self.pty.read.side_effect = [b"y" * terminal.MAX_READ] * 32
        fed = projection._emulator.feed_hook = Mock()
        with (
            patch.object(terminal.ManagerTerminal, "output_ready", return_value=True),
            patch.object(view, "monotonic", return_value=0.0),
        ):
            projection.drain()
        self.assertLessEqual(
            sum(len(call.args[0]) for call in fed.call_args_list),
            view._GATHER_CHARS + terminal.MAX_READ,
        )

    def test_drain_keeps_output_for_a_later_viewport(self):
        projection = self.new_view()
        self.open()
        self.assertIsNotNone(projection.poll())
        self.pty.read.side_effect = [b"ab", b""]
        projection.drain()
        self.assertTrue(projection.unpublished)
        self.assertIsNotNone(projection.poll())
        self.assertFalse(projection.unpublished)

    def test_only_stubs_following_a_wide_lead_are_projected(self):
        projection = self.new_view()
        self.open()
        screen = projection._emulator.screen
        cells = ("", "A", "", "é", "", "中", "", "")
        for column, cell in enumerate(cells):
            screen.put(0, column, cell)
        self.assertEqual(
            projection.poll().cells[0], (" ", "A", " ", "é", " ", "中", "", " ")
        )
        self.assertEqual(tuple(screen.buffer[0][i].data for i in range(8)), cells)

    def test_valid_local_resize_reuses_exact_worker_and_dirty_frame_not_native_ack(
        self,
    ):
        projection = self.new_view()
        self.assertFalse(projection.resize(1, 1))
        self.pty.resize.assert_not_called()
        self.open()
        self.assertIsNotNone(projection.poll())
        for size in (
            (True, 3),
            (9, False),
            (9, 0),
            (9, terminal.MAX_ROWS + 1),
            (8.5, 3),
        ):
            with self.assertRaisesRegex(
                view.TerminalViewError, "^viewport-invalid-size$"
            ):
                projection.resize(*size)
        self.pty.resize.assert_not_called()
        self.assertTrue(projection.resize(terminal.MAX_COLUMNS, terminal.MAX_ROWS))
        self.pty.resize.assert_called_once_with(terminal.MAX_COLUMNS, terminal.MAX_ROWS)
        frame = projection.poll()
        self.assertEqual(
            (frame.columns, frame.rows), (terminal.MAX_COLUMNS, terminal.MAX_ROWS)
        )
        self.assertEqual(len(frame.cells), terminal.MAX_ROWS)
        self.assertTrue(all(len(row) == terminal.MAX_COLUMNS for row in frame.cells))
        self.assertIsNone(projection.poll())
        self.pty.send.assert_not_called()

    def test_output_selected_screen_only_and_snapshot_stays_inside_wire_ceiling(self):
        projection = self.new_view(terminal.MAX_COLUMNS, terminal.MAX_ROWS)
        self.open(terminal.MAX_COLUMNS, terminal.MAX_ROWS)
        emu = projection._emulator
        emu.main.put(0, 0, "PRIVATE-OFFSCREEN")
        emu.screen = emu.alternate
        wide_utf8 = "\U0001f642" * view.MAX_CELL_CODEPOINTS
        for row in range(terminal.MAX_ROWS):
            for column in range(terminal.MAX_COLUMNS):
                emu.screen.put(row, column, wide_utf8)
        frame = projection.poll()
        encoded = view.encode_viewport(frame, terminal.MAX_COLUMNS, terminal.MAX_ROWS)
        self.assertLessEqual(len(encoded), view.MAX_VIEWPORT_JSON_BYTES)
        self.assertNotIn(b"PRIVATE-OFFSCREEN", encoded)
        self.assertEqual(frame.cells[-1][-1], wide_utf8)
        self.assertIsNone(projection.poll())

    def test_lost_authority_while_idle_drops_the_view_and_does_not_read_again(self):
        projection = self.new_view()
        self.open()
        self.assertIsNotNone(projection.poll())
        self.current.return_value = False
        self.assertIsNone(projection.poll())
        self.pty.read.assert_called_once()
        self.assertIsNone(projection._emulator)
        self.assertEqual(self.worker.status.reason, "authorization-lost")
        self.release.assert_called_once()

    def test_last_read_after_local_client_exit_is_not_projected(self):
        projection = self.new_view()
        self.open()
        feed = Mock()
        projection._emulator.feed_hook = feed

        def exit_with_pending_bytes(_):
            self.pty.state = "exited"
            return b"PRIVATE-LATE-BYTES"

        self.pty.read.side_effect = exit_with_pending_bytes
        self.assertIsNone(projection.poll())
        self.assertIsNone(projection._emulator)
        feed.assert_not_called()
        self.assertEqual(self.worker.status.reason, "client-exited")
        self.release.assert_called_once()

    def test_worker_revoke_during_projection_discards_frame_and_releases_locally(self):
        projection = self.new_view()
        self.open()
        emu = projection._emulator
        self.pty.read.return_value = b"PRIVATE-STALE-FRAME"

        def revoke_in_feed(text):
            emu.screen.put(0, 0, text)
            self.worker.revoke()

        emu.feed_hook = revoke_in_feed
        self.assertIsNone(projection.poll())
        self.assertIsNone(projection._emulator)
        self.assertEqual(self.worker.status.reason, "authorization-lost")
        self.release.assert_called_once()
        self.pty.send.assert_not_called()

    def test_resize_revocation_does_not_claim_success(self):
        projection = self.new_view()
        self.open()
        self.pty.resize.side_effect = lambda *_: self.worker.revoke()
        self.assertFalse(projection.resize(2, 1))
        self.assertIsNone(projection.poll())
        self.assertEqual(self.worker.status.reason, "authorization-lost")
        self.release.assert_called_once()

    def test_close_clears_the_view_without_claiming_worker_retirement(self):
        projection = self.new_view()
        self.open()
        emulator = projection._emulator
        emulator.main.put(0, 0, "old main screen")
        emulator.alternate.put(0, 0, "old alternate screen")
        projection.close()
        projection.close()
        self.assertFalse(emulator.main.buffer)
        self.assertFalse(emulator.alternate.buffer)
        self.assertIsNone(projection.poll())
        self.assertFalse(projection.resize(1, 1))
        self.assertIsNone(projection._emulator)
        self.assertEqual(self.worker.status.state, "local-client")
        self.release.assert_not_called()
        self.assertEqual(self.worker.detach().reason, "detached")

    def test_malformed_emulation_fences_worker_with_fixed_category_and_no_parser_context(
        self,
    ):
        projection = self.new_view()
        self.open()
        projection._emulator.feed_hook = Mock(
            side_effect=ValueError("PRIVATE-INTERNAL-OUTPUT")
        )
        self.pty.read.return_value = b"PRIVATE-INTERNAL-OUTPUT"
        with self.assertRaisesRegex(
            view.TerminalViewError, "^viewport-output-unavailable$"
        ) as exc:
            projection.poll()
        self.assertIsNone(exc.exception.__context__)
        self.assertIsNone(projection._emulator)
        self.assertFalse(self.worker.send(b"must not be sent"))
        self.pty.send.assert_not_called()
        self.release.assert_called_once()
        self.assertEqual(self.worker.status.reason, "authorization-lost")
        self.assertIsNone(projection.poll())

    def test_invalid_emulator_cursor_fails_closed(self):
        projection = self.new_view()
        self.open()
        projection._emulator.screen.cursor.x = 9
        with self.assertRaisesRegex(
            view.TerminalViewError, "^viewport-output-unavailable$"
        ):
            projection.poll()
        self.assertEqual(self.worker.check().reason, "authorization-lost")

    def test_filtered_expansion_is_bounded_before_emulation(self):
        projection = self.new_view()
        self.open()
        projection._emulator.feed_hook = Mock()
        self.pty.read.return_value = b"\xff" * terminal.MAX_READ
        self.assertIsNotNone(projection.poll())
        self.pty.read.assert_called_once()
        # A malformed worker adapter could exceed its actual read contract.
        with patch.object(
            self.worker, "read", return_value="\ufffd" * (terminal.MAX_READ + 1024)
        ):
            with self.assertRaisesRegex(
                view.TerminalViewError, "^viewport-output-unavailable$"
            ):
                projection.poll()
        self.assertEqual(self.worker.check().reason, "authorization-lost")


@unittest.skipIf(
    tui_terminal.TerminalEmulator is None, "optional pyte unavailable offline"
)
class RealEmulatorViewportTests(WorkerFixture):
    def test_editing_wide_cells_leaves_no_orphaned_stub_in_browser_view(self):
        projection = self.new_view()
        self.open()
        self.pty.read.side_effect = [
            "中\rA".encode(),
            "\r中\r\x1b[P".encode(),
            "\r中".encode(),
        ]
        self.assertEqual(projection.poll().cells[0][:2], ("A", " "))
        self.assertEqual(projection.poll().cells[0][:2], (" ", " "))
        self.assertEqual(projection.poll().cells[0][:2], ("中", ""))
        self.pty.send.assert_not_called()

    def test_wide_cells_alternate_screen_and_no_output_driven_device_replies(self):
        projection = self.new_view()
        self.open()
        self.pty.read.side_effect = [
            b"\x1b]52;c;CLIPBOARD\x07\x1b]8;;PRIVATE\x1b\\"
            + "中e\u0301".encode()
            + b"\x1b[6n\x1b[c",
            b"\x1b[?1049hALT",
            b"\x1b[?1049l",
        ]
        first = projection.poll()
        self.assertEqual(first.cells[0][:4], ("中", "", "é", " "))
        self.assertEqual(projection.poll().cells[0][:4], ("A", "L", "T", " "))
        self.assertEqual(projection.poll().cells, first.cells)
        self.assertFalse(
            hasattr(projection._emulator.main, "history")
        )  # No scrollback.
        self.assertFalse(hasattr(projection._emulator.alternate, "history"))
        self.pty.send.assert_not_called()

    def test_output_cannot_change_dimensions_and_resize_uses_exact_checked_size(self):
        projection = self.new_view()
        self.open()
        self.pty.read.return_value = b"\x1b[?3h" + b"line\r\n" * 100
        self.assertEqual((projection.poll().columns, projection.poll().rows), (8, 3))
        self.assertTrue(projection.resize(12, 4))
        self.pty.read.return_value = b""
        frame = projection.poll()
        self.assertEqual((frame.columns, frame.rows), (12, 4))
        self.assertFalse(
            hasattr(projection._emulator.main, "history")
        )  # No scrollback.
        self.pty.send.assert_not_called()


if __name__ == "__main__":
    unittest.main()
