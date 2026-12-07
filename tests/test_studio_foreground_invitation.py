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
_WORKSPACE = "a" * 32
_PROJECT = "/synthetic-project"
_ROOT = "sesSynthetic"
_SEND_TERMINAL = """\
import fcntl, os, select, sys, termios

workspace, project, root, mode = sys.argv[1:]
fcntl.ioctl(0, termios.TIOCSCTTY, 0)

def write(prompt):
    os.write(1, prompt.encode("ascii"))

def test_line(expected):
    assert select.select([0], [], [], 1.5)[0]
    assert os.read(0, 400) == expected

send_workspace = "b" * 32 if mode == "send-scope" else workspace
write(
    "\\nReview Send access on this Studio launch only.\\n"
    f"Workspace: {send_workspace}\\nProject: {project!a}\\nNative root: {root}\\n"
    "Use the provider and default-variant model already selected in this workspace.\\n"
    "Enter only IDs, never a key or configuration. Enter alone declines.\\n"
    "Type SEND <root> <provider-id> <model-id>: "
)
if mode == "send-scope":
    assert not select.select([0], [], [], 0.5)[0]
    sys.exit(0)
test_line(f"SEND {root} fixture model\\n".encode("ascii"))

terminal_root = "sesOther" if mode == "terminal-scope" else root
write(
    "\\nStudio Terminal review for this launch only.\\n"
    f"Workspace: {workspace}\\nProject: {project!a}\\n"
    f"Root session: {terminal_root}\\n"
    "Enter alone declines this attempt.\\n"
    "Type CREATE TERMINAL to record approval for this one attempt: "
)
if mode == "terminal-scope":
    assert not select.select([0], [], [], 0.5)[0]
    sys.exit(0)
test_line(b"CREATE TERMINAL\\n" if mode == "approve" else b"\\n")
test_line(b"\\n")  # Remain live until verification on the parent is complete.
"""


class ForegroundInvitationTests(unittest.TestCase):
    def test_exact_send_and_terminal_reviews_on_the_original_controlling_pty(self):
        for mode in ("approve", "decline", "send-scope", "terminal-scope"):
            with self.subTest(mode=mode):
                self._review_on_private_pty(mode)

    def _review_on_private_pty(self, mode):
        master, slave = pty.openpty()
        os.set_blocking(master, False)
        try:
            with subprocess.Popen(
                [
                    sys.executable,
                    "-I",
                    "-S",
                    "-B",
                    "-c",
                    _SEND_TERMINAL,
                    _WORKSPACE,
                    _PROJECT,
                    _ROOT,
                    mode,
                ],
                stdin=slave,
                stdout=slave,
                stderr=slave,
                env={},
                start_new_session=True,
            ) as process:
                os.close(slave)
                slave = None
                held = HeldSendChild(process)
                review = dict(
                    workspace=_WORKSPACE,
                    project=_PROJECT,
                    root=_ROOT,
                    provider="fixture",
                    model="model",
                    create_terminal=mode == "approve",
                    deadline=monotonic() + 4,
                )
                if mode.endswith("-scope"):
                    with self.assertRaises(invitation.InvitationRefused):
                        invitation.review_owner(master, held, **review)
                else:
                    invitation.review_owner(master, held, **review)
                    os.write(master, b"\n")
                with self.assertRaises(invitation.InvitationRefused):
                    invitation.review_owner(master, held, **review)
                self.assertEqual(held.reap(deadline=monotonic() + 4), 0)
        finally:
            if slave is not None:
                os.close(slave)
            os.close(master)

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
