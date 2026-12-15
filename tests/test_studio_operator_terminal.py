"""Exact guest-operator display and crop intent on a synthetic controlling PTY."""

import base64
import os
import pty
import re
import select
import subprocess
import sys
from time import monotonic
import unittest

from tools.studio_installed_fixture import operator_terminal as terminal


_LINK = (
    "http://manager."
    + "a" * 32
    + ".localhost:12345/studio#"
    + base64.urlsafe_b64encode(bytes(32)).rstrip(b"=").decode("ascii")
)
_CROPS = ((10, 10, 40, 20), (80, 20, 160, 20), (10, 70, 20, 20))
_CHILD = """
import fcntl, sys, termios
from time import monotonic
from tools.studio_installed_fixture import operator_terminal as terminal

fcntl.ioctl(0, termios.TIOCSCTTY, 0)
link = "http://manager." + "a" * 32 + ".localhost:12345/studio#" + "A" * 43
with terminal.open_operator_terminal() as tty:
    deadline = monotonic() + 4
    tty.invitation("brave", "primary", link, deadline=deadline)
    try:
        tty.invitation("brave", "primary", link, deadline=deadline)
    except terminal.OperatorTerminalRefused:
        pass
    else:
        raise AssertionError("invitation replayed")
    rects = ((10, 10, 40, 20), (80, 20, 160, 20), (10, 70, 20, 20))
    assert tty.crop("brave", "primary_original_open_code", (800, 600),
                    rects, deadline=deadline) is (sys.argv[1] == "approve")
"""


@unittest.skipUnless(
    os.geteuid() == 0 and os.getegid() == 0, "Requires a synthetic root TTY"
)
class OperatorTerminalTests(unittest.TestCase):
    def test_only_positive_exact_crop_phrase_after_one_private_link(self):
        for answer in ("approve", "decline", "wrong"):
            with self.subTest(answer=answer):
                master, slave = pty.openpty()
                try:
                    with subprocess.Popen(
                        [sys.executable, "-B", "-c", _CHILD, answer],
                        stdin=slave,
                        stdout=slave,
                        stderr=slave,
                        start_new_session=True,
                        env={},
                    ) as child:
                        os.close(slave)
                        slave = None
                        cutoff, body = monotonic() + 4, bytearray()
                        while not body.endswith(b"and press Enter to approve: "):
                            remaining = cutoff - monotonic()
                            self.assertGreater(remaining, 0)
                            self.assertEqual(
                                select.select([master], [], [], remaining)[0], [master]
                            )
                            body.extend(os.read(master, 2048))
                            self.assertLess(len(body), 4096)
                        self.assertEqual(body.count(_LINK.encode("ascii")), 1)
                        self.assertIn(
                            b"Sent bubble: x=10, y=10, width=40, height=20", body
                        )
                        match = re.search(
                            rb"Type (CAPTURE [a-f0-9]{16}) and press", body
                        )
                        self.assertIsNotNone(match)
                        value = {
                            "approve": match[1],
                            "decline": b"",
                            "wrong": b"CAPTURE wrong",
                        }
                        os.write(master, value[answer] + b"\n")
                        result = child.wait(timeout=5)
                        self.assertEqual(result, 1 if answer == "wrong" else 0)
                finally:
                    if slave is not None:
                        os.close(slave)
                    os.close(master)

    def test_invalid_crop_scope_refuses(self):
        terminal._crop_review((800, 600), _CROPS)
        for stage, rects in (
            ((40, 40), _CROPS),
            ((800, 600), _CROPS[:2]),
            ((800, 600), (_CROPS[0],) * 3),
            ((800, 600), (*_CROPS[:2], (10, 10, 513, 9))),
        ):
            with self.assertRaises(terminal.OperatorTerminalRefused):
                terminal._crop_review(stage, rects)
