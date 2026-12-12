"""Exercise session tree backup PTY input and native age publication offline."""

from hashlib import sha256
from contextlib import nullcontext
import json
import os
from pathlib import Path
import pty
import select
import shutil
import subprocess
import sys
import tempfile
import termios
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from oc_box import session_backups
from tools import exercise_studio_installed_podman as exercise
from tools.studio_installed_fixture import (
    archive_session_artifact as artifact,
    archive_session_prompt as prompt,
    archive_session_scope as scope,
    send_coordination,
    workspace_setup,
)


_WORKSPACE = "a" * 32
_PROJECT = "b" * 40
_DIRECTORY = "/synthetic/project"
_PHRASE = b"0123456789abcdef" * 2

_SCRIPT = r"""
import fcntl
import os
from pathlib import Path
import select
import sys
import termios
from time import monotonic

from oc_box import session_backups
from oc_box.web_manager_foreground import _Terminal
from oc_box.web_manager_workspace_actions import _local_line

fcntl.ioctl(0, termios.TIOCSCTTY, 0)
terminal = _Terminal(0)
output, mode = Path(sys.argv[1]), sys.argv[2]
deadline = monotonic() + 15
root = "ses_studio_backup_root"
child = "ses_studio_backup_child"
workspace, project = "a" * 32, "b" * 40
directory = "/synthetic/project"

def line(text):
    return _local_line(terminal, text, deadline=deadline, cancelled=lambda: False)

assert line(
    f"\nSession backup source review: {root}\n"
    "Inspect metadata across the original private store to verify its tree. "
    "Type REVIEW SESSION BACKUP to allow this read: "
) == "REVIEW SESSION BACKUP"
assert line(
    "\nAbsolute, new .ocsession output on this host (Enter to decline): "
) == str(output)
review_child = child if mode == "valid" else "ses_unexpected"
review = (
    f"\nWorkspace: {workspace}\nNative project: {project!a}\nDirectory: {directory!a}\n"
    f"Native subpath: None\nArchive: {str(output)!a}\n"
    "Ordered tree (local workspace, no remote worktree IDs):\n"
    f"  {root!a} parent=None\n  {review_child!a} parent={root!a}\n"
    "Approval disconnects Studio. The exact tree will be checked again on "
    "the original owner. Only verified release permits the encrypted writer. "
    "The password stays on this terminal.\n"
    "Type APPROVE SESSION BACKUP and press Enter: "
)
if mode != "valid":
    terminal.write(review, deadline=deadline)
    assert not select.select([0], [], [], 1)[0]
    sys.exit(0)
assert line(review) == "APPROVE SESSION BACKUP"
payload = {"source": {"origin": "workspace", "store": workspace, "id": root}, "sessions": []}
for index, session in enumerate((root, child)):
    info = {
        "id": session, "projectID": project, "title": "Synthetic tree",
        "location": {"directory": directory}, "time": {"created": 1, "updated": 2},
    }
    if index:
        info["parentID"] = root
    payload["sessions"].append({"info": info, "messages": [{
        "id": f"msg_seed_{index}", "type": "user", "text": f"Synthetic member {index}", "time": {"created": 1},
    }]})
st = output.parent.stat()
# Only the host core-policy admission is simulated in this offline PTY test.
session_backups._publish_studio_tree(output, (st.st_dev, st.st_ino), payload, protect=lambda: None)
"""


def _payload():
    sessions = []
    for index, ident in enumerate(scope.MEMBERS):
        info = {
            "id": ident,
            "projectID": _PROJECT,
            "title": "Synthetic tree",
            "location": {"directory": _DIRECTORY},
            "time": {"created": 1, "updated": 2},
        }
        if index:
            info["parentID"] = scope.ROOT
        sessions.append(
            {
                "info": info,
                "messages": [
                    {
                        "id": f"msg_seed_{index}",
                        "type": "user",
                        "text": f"Synthetic member {index}",
                        "time": {"created": 1},
                    }
                ],
            }
        )
    return {
        "source": {"origin": "workspace", "store": _WORKSPACE, "id": scope.ROOT},
        "sessions": sessions,
    }


def _seed(payload):
    return scope.Seed(
        "sesSynthetic",
        _PROJECT,
        _DIRECTORY,
        (
            (scope.ROOT, None, _PROJECT, _DIRECTORY, None, None),
            (scope.CHILD, scope.ROOT, _PROJECT, _DIRECTORY, None, None),
        ),
        tuple(
            sha256(session_backups._json(row["messages"])).digest()
            for row in payload["sessions"]
        ),
    )


@unittest.skipUnless(
    shutil.which("age") and shutil.which("age-keygen"), "native age unavailable"
)
class SessionArchiveDriverTests(unittest.TestCase):
    def test_real_private_pty_writer_and_ciphertext_match_the_checked_tree(self):
        payload = _payload()
        for mode in ("valid", "changed-tree"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as directory:
                with artifact.destination(Path(directory)) as output:
                    self.run_writer(mode, output, payload)

    def run_writer(self, mode, output, payload):
        master, slave = pty.openpty()
        try:
            os.set_blocking(master, False)
            if hasattr(termios, "tcsetwinsize"):
                termios.tcsetwinsize(slave, (40, 120))
            else:
                import fcntl, struct

                fcntl.ioctl(
                    slave, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 120, 0, 0)
                )
            process = subprocess.Popen(
                [sys.executable, "-B", "-c", _SCRIPT, output.path, mode],
                stdin=slave,
                stdout=slave,
                stderr=slave,
                start_new_session=True,
            )
        finally:
            os.close(slave)
        phrase = bytearray(_PHRASE)
        try:
            held = send_coordination.HeldSendChild(process)
            self.assertTrue(select.select([master], [], [], 3)[0])
            expected = _seed(payload)
            args = dict(
                workspace=_WORKSPACE,
                expected=expected,
                output=output.path,
                passphrase=phrase,
                deadline=monotonic() + 12,
            )
            if mode == "valid":
                prompt.review_session_backup(master, held, **args)
            else:
                with self.assertRaises(prompt.SessionBackupPromptUnverified):
                    prompt.review_session_backup(master, held, **args)
            self.assertEqual(held.reap(deadline=monotonic() + 12), 0)
            if mode != "valid":
                output.require_absent()
                return
            verification = dict(
                age=shutil.which("age"),
                passphrase=phrase,
                expected=expected,
                workspace=_WORKSPACE,
                checked_digest=scope.sha256_payload(payload),
                deadline=monotonic() + 60,
            )
            artifact.verify(output, **verification)
            with self.assertRaises(artifact.SessionArchiveUnverified):
                artifact.verify(output, **{**verification, "checked_digest": b"x" * 32})
            with output.path.open("ab") as stream:
                stream.write(b"\0")
            with self.assertRaises(artifact.SessionArchiveUnverified):
                artifact.verify(output, **verification)
        finally:
            phrase[:] = bytes(len(phrase))
            if process.returncode is None:
                process.terminate()
                process.wait(timeout=4)
            os.close(master)


class SessionArchiveOrderingTests(unittest.TestCase):
    def test_inventory_allows_only_the_exact_verified_restore_addition(self):
        store = object.__new__(workspace_setup._CaseStore)
        expected = (("c" * 64, "d" * 64), ("home-old", "home-new"), "e" * 64)
        containers = (("d" * 64) + "\n" + ("c" * 64) + "\n").encode("ascii")
        for tail in (b"", b"unreviewed\n"):
            with self.subTest(extra=bool(tail)):
                store._command = Mock(
                    side_effect=[
                        containers + tail,
                        b"home-new\nhome-old\n",
                        b"sha256:" + b"e" * 64 + b"\n",
                    ]
                )
                if tail:
                    with self.assertRaises(workspace_setup.WorkspaceSetupRefused):
                        store.inventory(expected, monotonic() + 5)
                else:
                    store.inventory(expected, monotonic() + 5)

    def test_traced_selection_must_precede_the_exact_archive_request(self):
        case = object.__new__(exercise.InstalledSessionBackup)
        case._owned = Mock()
        case._route_control = Mock()
        case._phase, case._deadline = "ready", monotonic() + 5
        options = dict(
            session=object(),
            window=12,
            point=(20, 30),
            xi2_devices=(2, 4),
            deadline=monotonic() + 2,
        )
        with self.assertRaises(ValueError):
            case.request_backup(**options)
        case._route_control.assert_not_called()
        case.select_tree(**options)
        case._route_control.assert_called_once_with(
            "route_session_backup_select", **options
        )
        case.request_backup(**options)
        self.assertEqual(case._phase, "proposed")
        case._route_control.assert_called_with(
            "route_session_backup_request", **options
        )
        with self.assertRaises(ValueError):
            case.select_tree(**options)

    def test_session_writer_cannot_inherit_workspace_result_shape(self):
        case = object.__new__(exercise.InstalledSessionBackup)
        case._owned = Mock()
        case._phase, case._deadline = "armed", monotonic() + 5
        collect = Mock(return_value=True)
        case.foreground = SimpleNamespace(
            _archive_result=SimpleNamespace(collect=collect)
        )
        case._verify_resources = Mock()
        with self.assertRaises(ValueError):
            case.collect_writer()
        case._verify_resources.assert_not_called()

    def test_verified_send_reap_is_required_before_borrowing_original(self):
        case = object.__new__(exercise.InstalledSendCase)
        case._owned = Mock()
        case._phase, case._browser = "spent", "brave"
        case._deadline, case._archive_handoff = monotonic() + 10, False
        case._workspace, case._fixture = (
            _WORKSPACE,
            SimpleNamespace(ROOT="sesSynthetic"),
        )
        case._staged = object()
        original = Mock(
            staged=case._staged, workspace_id=_WORKSPACE, root="sesSynthetic"
        )
        result = json.dumps({"synthetic": {"native": {"root_sha256": "b" * 64}}})
        case._native_results = {"primary": result}
        case._plans = {}
        with self.assertRaises(ValueError):
            case.archive_cases(original)
        original.require_stopped.assert_not_called()
        case._native_results["repeat"] = result
        for role in ("primary", "repeat"):
            process = SimpleNamespace(returncode=0)
            setattr(case, role, SimpleNamespace(process=process))
            case._plans[role] = SimpleNamespace(
                held=SimpleNamespace(_process=process, exit_code=0, custody_lost=False)
            )
        wrong_original = Mock(
            staged=object(), workspace_id=_WORKSPACE, root="sesSynthetic"
        )
        with self.assertRaises(ValueError):
            case.archive_cases(wrong_original)
        case._plans["repeat"].held.custody_lost = True
        with self.assertRaises(ValueError):
            case.archive_cases(original)
        case._plans["repeat"].held.custody_lost = False
        sequence = case.archive_cases(original)
        self.assertIs(sequence._original, original)
        original.require_stopped.assert_called_once_with(deadline=case._deadline)
        with self.assertRaises(ValueError):
            case.archive_cases(original)

    def test_one_setup_restores_and_backs_up_sessions_in_either_order(self):
        for restore_first in (True, False):
            with self.subTest(restore_first=restore_first):
                original = Mock()
                seed = Mock()
                seed.history.return_value = b"h" * 32
                source = SimpleNamespace(
                    _original=original,
                    release_backup_setup=Mock(),
                    close=Mock(),
                )
                witness = SimpleNamespace(source=source)
                restore = SimpleNamespace(
                    _RestoreSource=type(source),
                    bind=Mock(return_value=nullcontext(witness)),
                )
                loader = Mock()
                loader.load.side_effect = {
                    exercise._ARCHIVE_SESSION_SEED: seed,
                    exercise._ARCHIVE_RESTORE: restore,
                }.__getitem__
                send = Mock(
                    _loader=loader,
                    _deadline=monotonic() + 10,
                    _archive_handoff=True,
                    _native_results={
                        "primary": json.dumps(
                            {"primary": {"native": {"root_sha256": "a" * 64}}}
                        )
                    },
                )
                sequence = exercise._InstalledArchiveSequence(send, original)
                backup = Mock(_restore_source=source, _delivered=True)
                restored = Mock(_delivered=True)
                session = Mock(_delivered=True)
                with (
                    patch.object(
                        exercise, "InstalledWorkspaceBackup", return_value=backup
                    ),
                    patch.object(
                        exercise, "InstalledWorkspaceRestore", return_value=restored
                    ),
                    patch.object(
                        exercise, "InstalledSessionBackup", return_value=session
                    ),
                    patch.object(sys, "meta_path", [loader]),
                ):

                    def restore_once():
                        with sequence.workspace_restore(source):
                            pass

                    def sessions_once():
                        with sequence.session_backup():
                            pass

                    with sequence.workspace_backup():
                        with self.assertRaises(ValueError):
                            sessions_once()
                    for step in (
                        (restore_once, sessions_once)
                        if restore_first
                        else (sessions_once, restore_once)
                    ):
                        step()
                    self.assertIs(session._seed, seed.prepare.return_value)
                    with self.assertRaises(ValueError):
                        sessions_once()
                seed.prepare.assert_called_once()
                source.release_backup_setup.assert_called_once_with(
                    send._handoff, shared=True
                )
                original.adopt_archive_restore.assert_called_once_with(
                    witness, deadline=send._deadline
                )
