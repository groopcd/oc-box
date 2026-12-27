"""Factory advisory frames and host-only prompts through the native PTY relay."""

import errno
import fcntl
import os
from pathlib import Path
import pty
import select
import struct
import subprocess
import sys
import termios
import threading
import time
import tty
import unittest
from unittest.mock import Mock, patch

from oc_box import file_preview_host, host_drop_input, terminal_ui


SOURCE = Path(__file__).resolve().parents[1] / "src"


class FactoryTerminalTests(unittest.TestCase):
    def test_deadline_and_cancellation_rechecked_after_select(self):
        for interrupt in ("deadline", "stopped", "lost tty", "caller cancelled"):
            with self.subTest(interrupt=interrupt):
                now, stopped, foreground, cancelled = [1], [False], [True], [False]
                terminal = terminal_ui._FactoryTerminal(7, 9, 2, lambda: stopped[0])

                def ready(readers, writers, errors, timeout):
                    if interrupt == "deadline":
                        now[0] = 2
                    elif interrupt == "stopped":
                        stopped[0] = True
                    elif interrupt == "lost tty":
                        foreground[0] = False
                    else:
                        cancelled[0] = True
                    return readers, writers, []

                with (
                    patch.object(
                        terminal_ui.time, "monotonic", side_effect=lambda: now[0]
                    ),
                    patch.object(
                        terminal_ui,
                        "factory_terminal_available",
                        side_effect=lambda *_: foreground[0],
                    ),
                    patch.object(terminal_ui.termios, "tcflush"),
                    patch.object(terminal_ui.select, "select", side_effect=ready),
                    patch.object(terminal_ui.os, "read") as read,
                ):
                    terminal.discard_typeahead()
                    self.assertIsNone(
                        terminal.line(deadline=3, cancelled=lambda: cancelled[0])
                    )
                    read.assert_not_called()

    def test_line_byte_limit_and_controls_fail_closed(self):
        limit = terminal_ui._FACTORY_LINE_LIMIT
        cases = (
            ([b"a" * limit, b"\r"], b"a" * limit + b"\n"),
            ([b"a" * limit, b"a", b"\rOK\r"], None),
            ([b"\x1b[?7uAPPROVE\r"], None),
            ([b"\xc2\x9cAPPROVE\r"], None),
            (["Thé".encode(), b"\x7f", b"e\r"], b"The\n"),
            ([b"\x03APPROVE\r"], None),
        )
        for chunks, expected in cases:
            with self.subTest(chunks=len(chunks), expected=expected is not None):
                terminal = terminal_ui._FactoryTerminal(7, 9, 2, lambda: False)
                with (
                    patch.object(terminal_ui.time, "monotonic", return_value=1),
                    patch.object(
                        terminal_ui, "factory_terminal_available", return_value=True
                    ),
                    patch.object(terminal_ui.termios, "tcflush") as flush,
                    patch.object(
                        terminal_ui.select, "select", return_value=([7], [], [])
                    ),
                    patch.object(terminal_ui.os, "read", side_effect=chunks) as read,
                ):
                    terminal.discard_typeahead()
                    self.assertEqual(
                        terminal.line(deadline=2, cancelled=lambda: False), expected
                    )
                    self.assertIsNone(
                        terminal.line(deadline=2, cancelled=lambda: False)
                    )
                    flush.assert_called_once_with(7, termios.TCIFLUSH)
                    self.assertTrue(
                        all(call.args == (7, limit + 1) for call in read.call_args_list)
                    )


class FactoryUserInputTests(unittest.TestCase):
    def acts(self, *reads, gap=0.0):
        user, now = terminal_ui._UserInput(), 100.0
        for content in reads:
            user.feed(content, now)
            now += gap
        return user.recent(now)

    def test_keys_and_clicks_count(self):
        for name, content in {
            "enter": b"\r",
            "typed": b"/factory",
            "accented": "é".encode(),
            "chord": b"\x10",
            "alt enter": b"\x1b\r",
            "alt letter": b"\x1bf",
            "kitty chord": b"\x1b[112;5u",
            "kitty repeat": b"\x1b[13;1:2u",
            "modify other keys": b"\x1b[27;5;13~",
            "function key": b"\x1b[15~",
            "arrow": b"\x1b[B",
            "application arrow": b"\x1bOB",
            "left click": b"\x1b[<0;10;5M",
            "right click": b"\x1b[<2;10;5M",
            "control click": b"\x1b[<16;10;5M",
            "urxvt click": b"\x1b[32;10;5M",
            "old click": b"\x1b[M \x2a\x25",
        }.items():
            with self.subTest(name=name):
                self.assertTrue(self.acts(content))

    def test_what_a_terminal_sends_by_itself_does_not_count(self):
        for name, content in {
            "device attributes": b"\x1b[?62;22c\x1b[>1;10;0c",
            "cursor position": b"\x1b[12;40R\x1b[?12;40;1R",
            "status": b"\x1b[0n\x1b[?997;1n",
            "mode report": b"\x1b[?2026;2$y",
            "kitty keyboard flags": b"\x1b[?5u",
            "size reports": b"\x1b[8;24;80t\x1b[48;24;80;0;0t",
            "title report": b"\x1b]lrun rm\x1b\\",
            "colour reply": b"\x1b]11;rgb:1111/2222/3333\x07",
            "clipboard reply": b"\x1b]52;c;aGVsbG8=\x1b\\",
            "version reply": b"\x1bP>|xterm(390)\x1b\\",
            "graphics reply": b"\x1b_Gi=1;OK\x1b\\",
            "8-bit attributes": b"\x9b?62;22c",
            "8-bit reply": "\x9d11;rgb:0/0/0\x9c".encode(),
            "vt52 identity": b"\x1b/Z",
            "focus": b"\x1b[I\x1b[O",
            "motion": b"\x1b[<35;10;5M\x1b[<32;10;5M",
            "wheel": b"\x1b[<64;10;5M\x1b[<65;10;5M",
            "button release": b"\x1b[<0;10;5m",
            "old release": b"\x1b[M#\x2a\x25",
            "key release": b"\x1b[13;1:3u\x1b[1;1:3B",
            "paste": b"\x1b[200~/factory\r\x1b[201~",
        }.items():
            with self.subTest(name=name):
                self.assertFalse(self.acts(content))
                # Nor in pieces, as a slow link may deliver it.
                pieces = [content[i : i + 1] for i in range(len(content))]
                self.assertFalse(self.acts(*pieces, gap=0.001))

    def test_only_idle_input_ends_a_sequence_and_old_input_expires(self):
        user = terminal_ui._UserInput()
        # A reply split across reads, however far apart the reads are.
        user.feed(b"\x1b[12", 100.0)
        user.feed(b";40R", 103.0)
        self.assertFalse(user.recent(103.0))
        # Escape, then typing: input seen idle shows it began no sequence.
        user.feed(b"\x1b]", 104.0)
        user.quiet(104.1)
        user.quiet(104.5)  # not idle long enough yet
        user.feed(b"a", 104.6)
        self.assertFalse(user.recent(104.6))
        user.quiet(105.0)
        user.quiet(106.0)
        user.feed(b"a", 106.1)
        self.assertTrue(user.recent(106.1))
        # After a menu, which discards input, nothing counts until it is idle.
        user.spend()
        user.feed(b"0R", 107.0)
        self.assertFalse(user.recent(107.0))
        user.quiet(108.0)
        user.quiet(109.0)
        user.feed(b"\r", 109.1)
        self.assertTrue(user.recent(109.1))
        self.assertTrue(self.acts(b"\x1b]", b"\r"))  # no reply holds a return
        user = terminal_ui._UserInput()
        self.assertFalse(user.recent(100.0))
        user.feed(b"\r", 100.0)
        window = terminal_ui._FACTORY_INPUT_SECONDS
        self.assertTrue(user.recent(100.0 + window))
        self.assertFalse(user.recent(100.1 + window))
        user.spend()
        self.assertFalse(user.recent(100.0))


class FactoryLineKeyTests(unittest.TestCase):
    """The menu's line reader on a real terminal pair."""

    def setUp(self):
        self.master, self.slave = pty.openpty()
        for fd in (self.master, self.slave):
            self.addCleanup(os.close, fd)
        tty.setraw(self.slave)
        available = patch.object(
            terminal_ui, "factory_terminal_available", return_value=True
        )
        available.start()
        self.addCleanup(available.stop)

    def line(self, *typed, **options):
        """Read one line while ``typed`` arrives in pieces after the prompt."""

        def type_later():
            for piece in typed:
                time.sleep(0.05)
                os.write(self.master, piece)

        deadline = time.monotonic() + 5
        terminal = terminal_ui._FactoryTerminal(
            self.slave, self.slave, deadline, lambda: False
        )
        typist = threading.Timer(0.05, type_later)
        typist.start()
        try:
            return terminal.line(
                prompt="> ", deadline=deadline, cancelled=lambda: False, **options
            )
        finally:
            typist.join()

    def test_page_keys_answer_only_an_empty_paging_line(self):
        up, down = terminal_ui.FACTORY_PAGE_UP, terminal_ui.FACTORY_PAGE_DOWN
        self.assertEqual(self.line(b"\x1b[6~", paging=True), down)
        self.assertEqual(self.line(b"\x1b", b"[5", b"~", paging=True), up)
        # Without paging, or once something is typed, the key does nothing.
        self.assertEqual(self.line(b"\x1b[6~", b"ok\r"), b"ok\n")
        self.assertEqual(self.line(b"1", b"\x1b[6~", b"2\r", paging=True), b"12\n")

    def test_cursor_keys_are_ignored_and_other_controls_still_spoil_a_line(self):
        keys = (b"\x1b[A", b"\x1b[1;5C", b"\x1bOD", b"\x1b[H", b"\x1b[3~")
        self.assertEqual(self.line(b"y", *keys, b"es\r"), b"yes\n")
        for control in (b"\x1b[?1;2c", b"\x1b[24;80R", b"\x1b[200~", b"\x1bx", b"\x1b"):
            with self.subTest(control=control):
                self.assertIsNone(self.line(control, b"yes\r"))


class FactoryClosingTests(unittest.TestCase):
    """A menu that ends by itself must not let typing through to the app."""

    def setUp(self):
        self.master, self.slave = pty.openpty()
        for fd in (self.master, self.slave):
            self.addCleanup(os.close, fd)
        tty.setraw(self.slave)
        available = patch.object(
            terminal_ui, "factory_terminal_available", return_value=True
        )
        available.start()
        self.addCleanup(available.stop)

    def terminal(self, idle=None, stopped=lambda: False):
        return terminal_ui._FactoryTerminal(
            self.slave, self.slave, time.monotonic() + (idle or 30), stopped, idle
        )

    def typing(self, *pieces):
        """Type ``(pause, bytes)`` pieces from another thread."""

        def type_them():
            for pause, piece in pieces:
                time.sleep(pause)
                os.write(self.master, piece)

        typist = threading.Thread(target=type_them)
        typist.start()
        self.addCleanup(typist.join)

    def read(self, terminal, **options):
        return terminal.line(
            prompt="> ", deadline=float("inf"), cancelled=terminal.cancelled, **options
        )

    def test_the_idle_limit_counts_from_input(self):
        self.typing(*[(0.25, b"a")] * 6, (0.25, b"\r"))
        terminal = self.terminal(idle=0.6)
        self.assertEqual(self.read(terminal), b"aaaaaa\n")  # 1.75 s in all
        self.assertIsNone(terminal.closing_reason())
        started = time.monotonic()
        self.assertIsNone(self.read(terminal))
        self.assertLess(time.monotonic() - started, 1.5)
        self.assertEqual(terminal.closing_reason(), "idle")

    def test_each_way_of_ending_is_told_apart(self):
        for typed, reason in ((b"\x1b\r", "input"), (b"\x03", None)):
            with self.subTest(typed=typed):
                self.typing((0.05, typed))
                terminal = self.terminal()
                self.assertIsNone(self.read(terminal))
                self.assertEqual(terminal.closing_reason(), reason)
        terminal = self.terminal(stopped=lambda: True)
        self.assertEqual(terminal.closing_reason(), "stopping")
        terminal = self.terminal()
        terminal.abandon("error")
        terminal._send = written = Mock()
        self.assertIsNone(self.read(terminal))  # at once, with no new prompt
        written.assert_not_called()

    def test_a_closed_menu_waits_for_a_lone_enter_after_a_pause(self):
        self.typing(
            (0.1, b"ARD 123\r"),  # the end of the line being typed
            (0.05, b"\r"),  # at once: no pause
            (0.1, b"more answers"),
            (0.5, b"\r"),  # after a pause, but it ends a line
            (0.5, b"\r"),
        )
        started = time.monotonic()
        with patch.object(terminal_ui, "_FACTORY_PAUSE_SECONDS", 0.3):
            self.terminal().hold("idle")
        self.assertGreater(time.monotonic() - started, 1.2)
        self.assertEqual(select.select([self.slave], [], [], 0)[0], [])
        shown = os.read(self.master, 4096)
        self.assertIn(b"Factory closed: nothing was typed for 10 minutes.", shown)
        self.assertIn(b"Press Enter on its own to return.", shown)

    def test_a_terminal_left_in_newline_mode_can_still_leave(self):
        self.typing((0.1, b"a line\r\n"), (0.5, b"\r\n"))
        started = time.monotonic()
        with patch.object(terminal_ui, "_FACTORY_PAUSE_SECONDS", 0.3):
            self.terminal().hold("idle")
        self.assertGreater(time.monotonic() - started, 0.5)
        self.assertEqual(select.select([self.slave], [], [], 0)[0], [])

    def test_a_window_that_is_going_away_is_not_held_for_long(self):
        for reason, stopped in (("stopping", False), ("idle", True)):
            with (
                self.subTest(reason=reason),
                patch.object(terminal_ui, "_FACTORY_LEAVING_SECONDS", 0.3),
            ):
                started = time.monotonic()
                self.terminal(stopped=lambda: stopped).hold(reason)
                self.assertLess(time.monotonic() - started, 2)


# A host screen is asked for from another thread, as the channel does: here when
# the app's stand-in signals. It is asked again until it has been shown.
ASKING = r"""
import signal, threading
from oc_box import terminal_ui

def asking(screen):
    requests, wanted, shown = terminal_ui.HostRequests(), threading.Event(), []
    signal.signal(signal.SIGUSR1, lambda *_: wanted.set())

    def once(terminal, **options):
        shown.append(True)
        screen(terminal, **options)

    def ask():
        wanted.wait()
        while not shown:
            requests.show(once)

    threading.Thread(target=ask, daemon=True).start()
    return requests
"""
ASK = "os.kill(os.getppid(), signal.SIGUSR1)"
CONTROLS = b"\x1b[?2004h\x1b]778;other\a text"

DRIVER = r"""
import fcntl, os, select, sys, termios
from oc_box import file_preview_host, host_drop, terminal_ui
from unittest.mock import patch

os.setsid()
fcntl.ioctl(0, termios.TIOCSCTTY, 0)
assert terminal_ui.factory_terminal_available(0, 1)
control = int(sys.argv[2])

def host_screen(terminal, *, deadline, cancelled):
    assert not cancelled()
    assert terminal.line(deadline=deadline, cancelled=cancelled) is None
    for i, expected in enumerate((b'first\n', b'second\n')):
        terminal.write(f'PREPARE-{i}\n', deadline=deadline)
        assert select.select([control], [], [], 4)[0] and os.read(control, 1) == b'!'
        if i == 0:
            terminal.discard_typeahead()
            terminal.write('CHOICE-0: café ', deadline=deadline)
            answer = terminal.line(deadline=deadline, cancelled=cancelled)
        else:
            answer = terminal.line(prompt='CHOICE-1: ', deadline=deadline, cancelled=cancelled)
        assert answer == expected
    terminal.write('BEFORE-RESUME\n', deadline=deadline)
    assert select.select([control], [], [], 4)[0] and os.read(control, 1) == b'!'

def preview_open(*_):
    raise AssertionError('No verified host click')

# Only file-transfer storage discovery is synthetic. Parser, startup, private
# OSC 72 reservation and teardown are the production drop relay.
with patch.object(host_drop.sharing, 'protected_paths', return_value=()):
    drops = host_drop.Relay(None, {}, None, profile='kitty')
raise SystemExit(terminal_ui.run_tui(
    [sys.executable, '-I', '-B', '-c', sys.argv[1]],
    show_loading=False, refresh=0.1, file_drops=drops,
    preview_relay=file_preview_host.Relay(), preview_open=preview_open,
    factory_requests=asking(host_screen),
))
"""

GUEST = rf"""
import os, signal, time, tty
tty.setraw(0)
os.write(1, {file_preview_host.PREFIX!r} + b'ready\a')
os.write(1, b'\x1b]72;fake-drop\a\x1b]52;;?\a\x1b[32mREADY;')
assert os.read(0, 1) == b'\r'  # the user asks for the screen
{ASK}
time.sleep(1)  # while the screen is up, nothing of the app's is shown
os.write(1, b'GUEST-SUFFIX\r\n')
seen = b''
while b'DONE' not in seen:
    seen += os.read(0, 4096)
assert seen == b'DONE', seen
os.write(1, b'GUEST-DONE\r\n')
"""


class FactoryNativeRelayTests(unittest.TestCase):
    def test_foreground_host_prompts_pause_guest_and_discard_answers(self):
        master, slave = pty.openpty()
        for fd in (master, slave):
            self.addCleanup(os.close, fd)
        control_read, control_write = os.pipe()
        for fd in (control_read, control_write):
            self.addCleanup(os.close, fd)
        original = termios.tcgetattr(slave)
        process = subprocess.Popen(
            [sys.executable, "-B", "-c", ASKING + DRIVER, GUEST, str(control_read)],
            stdin=slave,
            stdout=slave,
            stderr=slave,
            pass_fds=(control_read,),
            env={**os.environ, "PYTHONPATH": str(SOURCE)},
        )
        output = bytearray()

        def expect(text):
            deadline = time.monotonic() + 5
            while text not in output and (remaining := deadline - time.monotonic()) > 0:
                if select.select([master], [], [], remaining)[0]:
                    try:
                        output.extend(os.read(master, 8192))
                    except OSError as exc:
                        if exc.errno != errno.EIO:
                            raise
                        break
            self.assertIn(text, output)

        try:
            expect(b"READY;")
            os.write(master, b"\r")
            for idx, reply in enumerate((b"first\r", b"second\r")):
                expect(f"PREPARE-{idx}".encode())
                self.assertNotIn(b"GUEST-SUFFIX", output)
                os.write(master, b"stale\r")
                os.write(control_write, b"!")
                expect("CHOICE-0: café".encode() if idx == 0 else b"CHOICE-1:")
                os.write(master, reply)
            expect(b"BEFORE-RESUME")
            self.assertNotIn(b"GUEST-SUFFIX", output)
            os.write(master, b"late-typeahead\r")
            os.write(control_write, b"!")
            expect(b"GUEST-SUFFIX")
            os.write(master, b"DONE")
            expect(b"GUEST-DONE")
            self.assertEqual(process.wait(timeout=5), 0)
            self.assertEqual(termios.tcgetattr(slave), original)
            self.assertTrue(os.get_blocking(slave))
            self.assertIn(b"\x1b[32m", output)
            for stripped in (
                file_preview_host.PREFIX,
                b"fake-drop",
                b"\x1b]52;",
                b"stale",
                b"first",
                b"second",
                b"late-typeahead",
            ):
                self.assertNotIn(stripped, output)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)

    def test_modes_left_by_a_killed_app_are_switched_off(self):
        driver = (
            "import sys\nfrom oc_box import terminal_ui\n"
            "raise SystemExit(terminal_ui.run_tui("
            "[sys.executable, '-I', '-B', '-c', sys.argv[1]], show_loading=False))"
        )
        enabled = (
            b"\x1b[?1049h\x1b[>1u\x1b[>4;2m\x1b[?1h\x1b=\x1b[?1003h\x1b[?1006h"
            b"\x1b[?2004h\x1b[?2026h\x1b[?25l\x1b[?5h\x1b[4h\x1b(0"
        )
        undone = (
            b"\x18\x1b[0m\x1b[?1003l\x1b[?1006l\x1b[?2004l\x1b[?1l\x1b[?5l\x1b[?2026l\x1b>"
            b"\x1b[>4;0m\x1b[4l\x1b[<1u\x1b[0 q\x1b[r\x1b[?1049l\x1b(B\x1b[?25h"
        )
        cases = (
            ("killed", "os.kill(os.getpid(), 9)", -9, undone),
            ("container stopped", "raise SystemExit(137)", 137, undone),
            (
                "clean exit",
                "os.write(1, b'\\x1b[?1003l\\x1b[?1006l\\x1b[?2004l\\x1b[?2026l"
                "\\x1b[?1l\\x1b[>4;0m\\x1b[<u\\x1b[?1049l\\x1b[?25h"
                "\\x1b[?5l\\x1b[4l\\x1b(B')",
                0,
                b"",
            ),
        )
        for name, ending, status, restored in cases:
            with self.subTest(name):
                master, slave = pty.openpty()
                self.addCleanup(os.close, master)
                self.addCleanup(os.close, slave)
                original = termios.tcgetattr(slave)
                guest = f"import os\nos.write(1, {enabled!r} + b'APP;')\n{ending}"
                process = subprocess.Popen(
                    [sys.executable, "-B", "-c", driver, guest],
                    stdin=slave,
                    stdout=slave,
                    stderr=slave,
                    env={**os.environ, "PYTHONPATH": str(SOURCE)},
                )
                self.addCleanup(process.kill)
                output = bytearray()
                deadline = time.monotonic() + 10
                while True:
                    done = process.poll() is not None
                    if select.select([master], [], [], 0.05)[0]:
                        output.extend(os.read(master, 8192))
                    elif done or time.monotonic() >= deadline:
                        break
                self.assertEqual(process.wait(timeout=5), status % 256)
                self.assertEqual(termios.tcgetattr(slave), original)
                after = bytes(output).partition(b"APP;")[2]
                if restored:
                    self.assertEqual(after, restored)
                else:
                    self.assertNotIn(b"\x18", after)

    def test_restore_resets_screen_insert_and_character_set_modes(self):
        modes = terminal_ui._HostModes()
        for value in b"\x1b[?5h\x1b[4;20h\x1b(0\x1b)0\x0e":
            modes.feed(bytes((value,)))
        self.assertEqual(
            modes.restore(),
            b"\x18\x1b[0m\x1b[?5l\x1b[20l\x1b[4l\x1b(B\x1b)B\x0f",
        )
        modes.feed(b"\x1b[?5l\x1b[4;20l\x1b(B\x1b)B\x0f")
        self.assertEqual(modes.restore(), b"")
        # Line drawing switched on and off again leaves nothing to undo.
        modes.feed(b"\x1b(0qqq\x1b(B\x1b)0\x0ex\x0f\x1b)B")
        self.assertEqual(modes.restore(), b"")

    def test_restore_follows_padded_numbers_and_the_other_character_sets(self):
        for content, undone in (
            (b"\x1b[04h", b"\x1b[4l"),
            (b"\x1b[4\x00h", b"\x1b[4l"),
            (b"\x1b[020h", b"\x1b[20l"),
            (b"\x1b[?000005h", b"\x1b[?5l"),
            (b"\x1b*0\x1bn", b"\x1b*B\x0f"),
            (b"\x1b+0\x1bo", b"\x1b+B\x0f"),
            (b"\xc2\x9b4h", b"\x1b[4l"),
        ):
            with self.subTest(content=content):
                modes = terminal_ui._HostModes()
                for value in content:
                    modes.feed(bytes((value,)))
                self.assertEqual(modes.restore(), b"\x18\x1b[0m" + undone)

    def test_restore_pops_each_screen_own_keyboard_stack(self):
        modes = terminal_ui._HostModes()
        modes.feed(b"\x1b[>1u\x1b[?1049h\x1b[>5u\x1b[>7u\x1b[<u")
        self.assertEqual(
            modes.restore(),
            b"\x18\x1b[0m\x1b[<1u\x1b[0 q\x1b[r\x1b[?1049l\x1b[<1u",
        )
        modes.feed(b"\x1b[?1049l\x1b[<u")
        self.assertEqual(modes.restore(), b"")

    def test_mode_tracking_survives_hostile_parameters(self):
        modes = terminal_ui._HostModes()
        huge = b"9" * 5000
        modes.feed(
            b"\x1b[?" + huge + b";2004h\x1b[>1u\x1b[<" + huge + b"u"
            b"\x1b[>4;" + huge + b"m"
        )
        self.assertEqual(modes.restore(), b"\x18\x1b[0m\x1b[?2004l")
        with patch.object(modes, "_apply", side_effect=ValueError):
            modes.feed(b"\x1b[?1049h")

    def test_host_menu_quiets_terminal_modes_and_repaints_the_app(self):
        driver = r"""
import fcntl, os, sys, termios
from oc_box import terminal_ui

os.setsid()
fcntl.ioctl(0, termios.TIOCSCTTY, 0)

def host_screen(terminal, *, deadline, cancelled):
    answer = terminal.line(
        prompt='CHOICE: ', deadline=deadline, cancelled=cancelled, echo=True
    )
    terminal.write('GOT ' + answer.decode(), deadline=deadline)

raise SystemExit(terminal_ui.run_tui(
    [sys.executable, '-I', '-B', '-c', sys.argv[1]],
    show_loading=False, refresh=0.1, factory_requests=asking(host_screen),
))
"""
        enabled = (
            b"\x1b[?1003h\x1b[?1006h\x1b[?2004h\x1b[?25l\x1b[>5u\x1b[20h\x1b[?9001h"
        )
        guest = rf"""
import os, signal, tty
tty.setraw(0)
sizes = []
def resized(*_):
    sizes.append(os.get_terminal_size(0).lines)
    os.write(1, b'SIZE %d;' % sizes[-1])
signal.signal(signal.SIGWINCH, resized)
os.write(1, b'APP-SCREEN' + {enabled!r})
# Asked for while nobody has typed; only replies the guest itself can provoke
# follow, and then a click.
{ASK}
os.write(1, b'UNASKED;')
while not os.read(0, 4096).endswith(b'R'):
    pass
os.write(1, b'ANSWERED;\x05')
while len(sizes) < 2:
    signal.pause()
"""
        master, slave = pty.openpty()
        for fd in (master, slave):
            self.addCleanup(os.close, fd)
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
        process = subprocess.Popen(
            [sys.executable, "-B", "-c", ASKING + driver, guest],
            stdin=slave,
            stdout=slave,
            stderr=slave,
            env={**os.environ, "PYTHONPATH": str(SOURCE)},
        )
        output = bytearray()

        def expect(text):
            deadline = time.monotonic() + 5
            while text not in output and (remaining := deadline - time.monotonic()) > 0:
                if select.select([master], [], [], remaining)[0]:
                    output.extend(os.read(master, 8192))
            self.assertIn(text, output)

        try:
            expect(b"UNASKED;")
            os.write(master, b"\x1b[?62;22c\x1b[I\x1b[12;40R")
            expect(b"ANSWERED;")
            time.sleep(0.5)  # the relay has had its chances to take the request
            self.assertNotIn(b"CHOICE", output)
            self.assertNotIn(b"\x05", output)  # no answerback to mistake for typing
            os.write(master, b"\x1b[<0;10;5M")
            expect(b"CHOICE: ")
            shown = bytes(output)
            menu = shown.index(b"CHOICE: ")
            quieted = (
                b"?1003l",
                b"?1006l",
                b"?2004l",
                b"?9001l",
                b">0u",
                b"20l",
                b"2J",
            )
            for sequence in quieted:
                self.assertLess(shown.index(b"\x1b[" + sequence), menu)
            os.write(master, "abç\x7fc\r".encode())
            expect(b"SIZE 24;")
            shown = bytes(output)
            self.assertIn("abç\b \bc\r\nGOT abc".encode(), shown)
            restored = shown[shown.index(b"GOT abc") : shown.index(b"SIZE 23;")]
            kept = (b"?1003h", b"?1006h", b"?2004h", b"?9001h", b"<u", b"?25l", b"20h")
            for sequence in kept:
                self.assertIn(b"\x1b[" + sequence, restored)
            self.assertEqual(process.wait(timeout=5), 0)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)

    def test_a_reply_cut_off_while_the_relay_is_busy_is_not_typing(self):
        # The guest asks for the cursor position many times, then reads nothing,
        # so the relay blocks with half a reply read and the rest still queued.
        driver = r"""
import fcntl, os, sys, termios
from oc_box import terminal_ui

os.setsid()
fcntl.ioctl(0, termios.TIOCSCTTY, 0)

def host_screen(terminal, *, deadline, cancelled):
    terminal.write('OPENED', deadline=deadline)

raise SystemExit(terminal_ui.run_tui(
    [sys.executable, '-I', '-B', '-c', sys.argv[1]],
    show_loading=False, factory_requests=asking(host_screen),
))
"""
        queries = 20000
        guest = rf"""
import os, select, signal, time, tty
tty.setraw(0)
os.write(1, b'\x1b[6n' * {queries} + b'ASKED;')
time.sleep(2.5)
while select.select([0], [], [], 1.5)[0]:
    os.read(0, 4096)
{ASK}
os.write(1, b'SENT;')
time.sleep(1.5)
os.write(1, b'END;')
"""
        master, slave = pty.openpty()
        for fd in (master, slave):
            self.addCleanup(os.close, fd)
        process = subprocess.Popen(
            [sys.executable, "-B", "-c", ASKING + driver, guest],
            stdin=slave,
            stdout=slave,
            stderr=slave,
            env={**os.environ, "PYTHONPATH": str(SOURCE)},
        )
        os.set_blocking(master, False)
        output, replies, asked = bytearray(), b"", False
        deadline = time.monotonic() + 20
        try:
            while b"END;" not in output and time.monotonic() < deadline:
                writers = [master] if replies else []
                readable, writable, _ = select.select([master], writers, [], 1)
                if readable:
                    output.extend(os.read(master, 8192))
                if not asked and b"ASKED;" in output:
                    replies, asked = b"\x1b[24;80R" * queries, True
                if writable:
                    replies = replies[os.write(master, replies) :]
            self.assertIn(b"SENT;", output)
            self.assertEqual(replies, b"")
            self.assertNotIn(b"OPENED", output)
            self.assertEqual(process.wait(timeout=5), 0)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)

    def test_what_is_typed_after_an_expired_menu_never_reaches_the_app(self):
        driver = r"""
import fcntl, os, sys, termios
from oc_box import terminal_ui

os.setsid()
fcntl.ioctl(0, termios.TIOCSCTTY, 0)
terminal_ui._FACTORY_IDLE_SECONDS = 1.5

def host_screen(terminal, *, deadline, cancelled):
    terminal.line(prompt='CHOICE: ', deadline=deadline, cancelled=cancelled, echo=True)

raise SystemExit(terminal_ui.run_tui(
    [sys.executable, '-I', '-B', '-c', sys.argv[1]],
    show_loading=False, refresh=0.1, factory_requests=asking(host_screen),
))
"""
        guest = rf"""
import os, signal, tty
tty.setraw(0)
os.write(1, b'READY;')
assert os.read(0, 1) == b'\r'
{ASK}
got = b''
while not got.endswith(b'DONE'):
    got += os.read(0, 4096)
os.write(1, b'GOT %r;' % got)
"""
        master, slave = pty.openpty()
        for fd in (master, slave):
            self.addCleanup(os.close, fd)
        process = subprocess.Popen(
            [sys.executable, "-B", "-c", ASKING + driver, guest],
            stdin=slave,
            stdout=slave,
            stderr=slave,
            env={**os.environ, "PYTHONPATH": str(SOURCE)},
        )
        output = bytearray()

        def expect(text, seconds=6):
            deadline = time.monotonic() + seconds
            while text not in output and (remaining := deadline - time.monotonic()) > 0:
                if select.select([master], [], [], remaining)[0]:
                    output.extend(os.read(master, 8192))
            self.assertIn(text, output)

        try:
            expect(b"READY;")
            os.write(master, b"\r")
            opening = "Opening the apply confirmation\u2026".encode()
            expect(opening)
            expect(b"CHOICE: ")
            self.assertLess(output.index(opening), output.index(b"CHOICE"))
            os.write(master, b"DISC")
            expect(b"Press Enter to return to OpenCode.")
            self.assertIn(b"Factory closed: nothing was typed for", output)
            os.write(master, b"ARD 1b2c3d\r")
            os.write(master, b"Add a summary command\r2\r\r")
            time.sleep(1.3)
            os.write(master, b"\r")  # deliberate
            time.sleep(0.5)
            os.write(master, b"DONE")
            expect(b"GOT b'DONE';")
            self.assertEqual(process.wait(timeout=5), 0)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)

    def test_host_modes_follow_split_output_and_keep_the_latest_mouse_mode_last(self):
        modes = terminal_ui._HostModes()
        for chunk in (
            b"text\x1b[?10",
            b"03;1000h\x1b[?1003h\x1b[?2004h\x1b",
            b"[?2004l",
        ):
            modes.feed(chunk)
        self.assertNotIn(b"2004", modes.suspend())
        self.assertIn(b"\x1b[?1000h\x1b[?1003h", modes.resume())
        self.assertNotIn(b"?25l", modes.resume())
        self.assertNotIn(b"u", modes.resume())

    def test_a_host_menu_starts_without_margins_or_an_origin(self):
        modes = terminal_ui._HostModes()
        modes.feed(b"\x1b[?69h\x1b[5;30s\x1b[3;9r\x1b[?6h\x1b[4h")
        before, cleared, _ = modes.suspend().partition(b"\x1b[2J")
        self.assertTrue(cleared)
        for reset in (b"\x1b[?69l", b"\x1b[?6l", b"\x1b[r", b"\x1b[4l"):
            self.assertIn(reset, before)

    def test_pipe_is_transparent_even_with_a_request_handle(self):
        code = f"""
import sys
from oc_box import terminal_ui
raise SystemExit(terminal_ui.run_tui(
    [sys.executable, '-I', '-c', {f"import os; os.write(1, {CONTROLS!r})"!r}],
    factory_requests=terminal_ui.HostRequests(),
))
"""
        result = subprocess.run(
            [sys.executable, "-B", "-c", code],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=5,
            env={**os.environ, "PYTHONPATH": str(SOURCE)},
        )
        self.assertEqual(
            (result.returncode, result.stdout, result.stderr), (0, CONTROLS, b"")
        )
