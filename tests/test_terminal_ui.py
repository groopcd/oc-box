import os
from pathlib import Path
import pty
import select
import subprocess
import sys
import termios
import time
import unittest
from unittest.mock import patch

from oc_box import terminal_ui


SOURCE = Path(__file__).resolve().parents[1] / "src"


class TerminalModeRestoreTests(unittest.TestCase):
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

    def test_host_modes_follow_split_output(self):
        modes = terminal_ui._HostModes()
        for chunk in (
            b"text\x1b[?10",
            b"03;1000h\x1b[?1003h\x1b[?2004h\x1b",
            b"[?2004l",
        ):
            modes.feed(chunk)
        self.assertEqual(modes.restore(), b"\x18\x1b[0m\x1b[?1000l\x1b[?1003l")


if __name__ == "__main__":
    unittest.main()
