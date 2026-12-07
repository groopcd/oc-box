"""Synthetic retained PTY checks; no native owner, browser, or GUI."""

import os
import pty
import subprocess
import sys
from time import monotonic
import unittest

from tools.studio_installed_fixture import foreground_invitation as invitation
from tools.studio_installed_fixture.send_coordination import HeldSendChild


_MANAGER = b"http://manager." + b"a" * 32 + b".localhost:12345/studio"
_LINK = _MANAGER + b"#" + b"b" * 42 + b"Y"
_FRAME = invitation._PROMPT + _LINK + b"\r\n"


class ForegroundInvitationTests(unittest.TestCase):
    def test_fragment_stays_out_of_repr_and_can_be_obtained_once(self):
        frame = invitation._parse(bytearray(b"synthetic review\r\n" + _FRAME))
        self.assertEqual(frame.manager_url, _MANAGER.decode("ascii"))
        self.assertNotIn(_LINK.decode("ascii"), repr(frame))
        self.assertEqual(frame.take(), _LINK.decode("ascii"))
        with self.assertRaises(invitation.InvitationRefused):
            frame.take()

    def test_rejects_altered_duplicate_or_extra_invitation_lines(self):
        self.assertIsNone(invitation._parse(_FRAME[:-3]))
        for raw in (
            _FRAME.replace(b".localhost", b".example.invalid"),
            _FRAME.replace(b":12345", b":65536"),
            _FRAME.replace(b"Y\r\n", b"Z\r\n"),
            _FRAME + _FRAME,
            _FRAME + b"unexpected\n",
            b"x" + _FRAME,
            b"x" * 8193,
        ):
            with (
                self.subTest(size=len(raw)),
                self.assertRaises(invitation.InvitationRefused),
            ):
                invitation._parse(raw)

    def test_reads_exact_live_pty_and_refuses_another_attempt(self):
        master, slave = pty.openpty()
        os.set_blocking(master, False)
        program = """\
import os, socket, sys
listeners = []
for _ in range(2):
    stream = socket.socket()
    stream.bind(('127.0.0.1', 0))
    stream.listen()
    listeners.append(stream)
manager, native = (stream.getsockname()[1] for stream in listeners)
raw = bytes.fromhex(sys.argv[1]).replace(b':12345', f':{manager}'.encode())
os.write(1, raw)
os.read(0, 1)
"""
        try:
            with subprocess.Popen(
                [
                    sys.executable,
                    "-I",
                    "-S",
                    "-B",
                    "-c",
                    program,
                    _FRAME.replace(b"\r\n", b"\n").hex(),
                ],
                stdin=subprocess.PIPE,
                stdout=slave,
                stderr=subprocess.DEVNULL,
                env={},
            ) as process:
                os.close(slave)
                slave = None
                held = HeldSendChild(process)
                try:
                    frame = invitation.take(master, held, deadline=monotonic() + 3)
                    self.assertEqual(
                        frame.take(),
                        frame.manager_url + "#" + _LINK.split(b"#")[1].decode("ascii"),
                    )
                    self.assertRegex(
                        frame.native_origin, r"^http://native\.a{32}\.localhost:[0-9]+$"
                    )
                    with self.assertRaises(invitation.InvitationRefused):
                        invitation.take(master, held, deadline=monotonic() + 3)
                finally:
                    process.stdin.close()
                    self.assertEqual(held.reap(deadline=monotonic() + 3), 0)
        finally:
            if slave is not None:
                os.close(slave)
            os.close(master)
