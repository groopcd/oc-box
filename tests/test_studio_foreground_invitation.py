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

if mode.startswith("connect-"):
    terminal_id = "ptyOriginal" if mode == "connect-approve" else "ptyOther"
    write(
        f"\\nStudio terminal review for workspace {workspace}\\n"
        f"Project: {project!a}\\nRoot session: {root}\\nExisting terminal: {terminal_id}\\n"
        "Allow this original Studio document to control this terminal once.\\n"
        "Type CONNECT TERMINAL and press Enter to approve: "
    )
    if mode == "connect-scope":
        assert not select.select([0], [], [], 0.5)[0]
        sys.exit(0)
    test_line(b"CONNECT TERMINAL\\n")
    test_line(b"\\n")
    sys.exit(0)

if mode.startswith("panels-"):
    write(
        f"\\nStudio read review for workspace {workspace}\\n"
        f"Project: {project!a}\\n"
        "Subject: original manager document and its Chat and "
        f"Original OpenCode views for session {root}.\\n"
        "Both composers can send text with the reviewed native provider and model.\\n"
        "Manager writes require separate host approval.\\n"
        "Read capabilities: logs, sessions, status, storage, storage-measure\\n"
        "Type APPROVE and press Enter to allow these reads: "
    )
    test_line(b"APPROVE\\n")
    review_scope = "b" * 32 if mode == "panels-scope" else workspace
    write(
        f"\\nStudio Backup/Restore and Storage proposal review for {review_scope}\\n"
        "Allow only the original manager document to request an independent host review. "
        "Paths and archive passwords stay here. An approved backup or restore "
        "disconnects Studio and requires a verified shutdown before any writer runs. "
        "Storage removal is not available from Studio.\\n"
        "Type ENABLE WORKSPACE and press Enter to allow these proposals: "
    )
    if mode == "panels-scope":
        assert not select.select([0], [], [], 0.5)[0]
        sys.exit(0)
    test_line(b"ENABLE WORKSPACE\\n" if mode == "panels-enable" else b"\\n")
    write(
        f"\\nSeparate Studio Settings review for workspace {workspace}\\n"
        "Subject: original manager document (not the native iframe).\\n"
        "Allow it to propose the five future-client preference switches only.\\n"
        "Each proposed save still requires its own separate approval here.\\n"
        "Type ENABLE SETTINGS and press Enter to allow proposals: "
    )
    test_line(b"\\n")
    write(
        "\\nSettings was not enabled.\\n\\n"
        "Read approval recorded. Use Show approved panels in the original manager page.\\n"
        "Press Enter or Ctrl-C to disconnect Studio.\\n"
    )
    test_line(b"\\n")
    sys.exit(0)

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

    def test_panel_reviews_are_separate_fixed_decisions_after_invitation(self):
        for mode in ("panels-enable", "panels-decline", "panels-scope"):
            with self.subTest(mode=mode):
                self._review_on_private_pty(mode)

    def test_terminal_connection_approval_matches_the_independently_pinned_pty(self):
        for mode in ("connect-approve", "connect-scope"):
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
                    deadline=monotonic() + 4,
                )
                if mode.startswith("panels-"):
                    reader = invitation.review_panels
                    review["enable_workspace"] = mode == "panels-enable"
                    with self.assertRaises(invitation.InvitationRefused):
                        reader(master, held, **review)
                    # The one-use invitation read is checked in a separate
                    # real-socket fixture; this peer starts after enrollment.
                    held._studio_invitation_taken = True
                elif mode.startswith("connect-"):
                    reader = invitation.review_terminal_connection
                    review["pty_id"] = "ptyOriginal"
                    with self.assertRaises(invitation.InvitationRefused):
                        reader(master, held, **review)
                    held._studio_panels_spent = True
                else:
                    reader = invitation.review_owner
                    review.update(
                        provider="fixture",
                        model="model",
                        create_terminal=mode == "approve",
                    )
                if mode.endswith("-scope"):
                    with self.assertRaises(invitation.InvitationRefused):
                        reader(master, held, **review)
                else:
                    reader(master, held, **review)
                    os.write(master, b"\n")
                with self.assertRaises(invitation.InvitationRefused):
                    reader(master, held, **review)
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
