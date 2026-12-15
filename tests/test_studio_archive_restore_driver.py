"""Offline PTY, archive continuity, and stopped workspace restore checks."""

import copy
from pathlib import Path
import os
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

from oc_box import backup_crypto, history_recovery
from tools import exercise_studio_installed_podman as exercise
from tools.studio_installed_fixture import (
    archive_restore_prompt as prompt,
    archive_workspace_restore as restore,
    send_coordination,
)
import test_web_studio_guest_root_preflight as root_fixture


_WORKSPACE = "a" * 32
_NEW_WORKSPACE = "d" * 32
_CONTAINER = "b" * 64
_NEW_CONTAINER = "c" * 64
_IMAGE = "e" * 64
_PROJECT = "/synthetic/project"
_TARGET = Path("/synthetic/restored")
_ARCHIVE = Path("/synthetic/portable.ocbox")
_PHRASE = b"0123456789abcdef" * 2
_SUMMARY = {"format": "workspace", "kind": "portable", "destination": str(_TARGET)}
_BEFORE, _STARTED, _FINISHED = (
    f"2026-12-07T10:{index:02}:00.123456789Z" for index in range(3)
)
_NEVER = "0001-01-01T00:00:00Z"

_CONSOLE = r"""
import fcntl
import json
import os
import select
import subprocess
import sys
import termios
from time import monotonic

from oc_box.web_manager_foreground import _Terminal
from oc_box.web_manager_workspace_actions import _local_line

mode, key_file = sys.argv[1:]
fcntl.ioctl(0, termios.TIOCSCTTY, 0)
tty = _Terminal(0)
end = monotonic() + 12

def line(prompt):
    return _local_line(tty, prompt, deadline=end, cancelled=lambda: False)

def no_input(wait=0.5):
    assert not select.select([0], [], [], wait)[0]

assert line("\nAbsolute archive path on this host (Enter to decline): ") == "/synthetic/portable.ocbox"
assert line("Absolute NEW project path on this host (Enter to decline): ") == "/synthetic/restored"
assert line(
    "\nWorkspace: " + "a" * 32 + "\nProject: '/synthetic/project'\n"
    "Archive: '/synthetic/portable.ocbox'\nFresh restore destination: '/synthetic/restored'\n"
    "Approval closes this Studio connection and starts the original "
    "owner's normal history and shutdown sequence. No writer will "
    "run unless its native exit, stop and release are verified. "
    "Studio rechecks the verified result connection before "
    "committing. A later disconnect does not cancel a committed handoff. "
    "The archive password stays on this terminal. The final result is "
    "printed here and can be shown by a verified browser result connection.\n"
    "Type APPROVE ARCHIVE HANDOFF and press Enter: "
) == "APPROVE ARCHIVE HANDOFF"
if mode == "echo":
    tty.write("Enter passphrase: ", deadline=end)
    no_input(1)
    sys.exit(0)
opened = subprocess.run(
    ["age", "--decrypt", key_file], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
    timeout=8, check=True,
)
assert opened.stdout == b"synthetic archive"
summary = {
    "format": "workspace", "kind": "portable",
    "destination": "/synthetic/changed" if mode == "wrong-summary" else "/synthetic/restored",
}
review = json.dumps(summary, ensure_ascii=True, indent=2) + \
    "\nType RESTORE and press Enter to approve this authenticated archive: "
if mode in ("wrong-summary", "changed-destination"):
    tty.write(review, deadline=end)
    no_input()
else:
    assert line(review) == "RESTORE"
"""


@unittest.skipUnless(shutil.which("age"), "native age unavailable")
class RestorePromptTests(unittest.TestCase):
    def test_age_unlock_and_exact_second_approval_on_the_original_tty(self):
        with tempfile.TemporaryDirectory() as directory:
            key_file = Path(directory) / "key.age"
            with backup_crypto.memory_file(b"synthetic archive") as seed:
                backup_crypto._passphrase_tool(
                    ["age", "-p", "-o", str(key_file)],
                    _PHRASE.decode("ascii"),
                    source=seed,
                    prompts=(b"Enter passphrase", b"Confirm passphrase"),
                )
            for mode in ("verified", "echo", "wrong-summary", "changed-destination"):
                with self.subTest(mode=mode):
                    self.exercise_tty(mode, key_file)

    def exercise_tty(self, mode, key_file):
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
                [sys.executable, "-B", "-c", _CONSOLE, mode, key_file],
                stdin=slave,
                stdout=slave,
                stderr=slave,
                start_new_session=True,
            )
        finally:
            os.close(slave)
        review_calls = []

        def recheck(*, before_write=False):
            review_calls.append(before_write)
            if before_write and mode == "changed-destination":
                raise ValueError("synthetic changed destination")

        try:
            held = send_coordination.HeldSendChild(process)
            self.assertTrue(select.select([master], [], [], 3)[0])
            arguments = dict(
                workspace=_WORKSPACE,
                project=_PROJECT,
                root="ses_exact",
                archive=_ARCHIVE,
                destination=_TARGET,
                summary=_SUMMARY,
                passphrase=bytearray(_PHRASE),
                recheck=recheck,
                deadline=monotonic() + 12,
            )
            if mode == "verified":
                prompt.review_portable_restore(master, held, **arguments)
            else:
                with self.assertRaises(prompt.RestorePromptUnverified):
                    prompt.review_portable_restore(master, held, **arguments)
            self.assertEqual(held.reap(deadline=monotonic() + 12), 0)
            self.assertEqual(
                review_calls,
                [False, True]
                if mode in ("verified", "changed-destination")
                else [False],
            )
        finally:
            if process.returncode is None:
                process.terminate()
                process.wait(timeout=4)
            os.close(master)


def _data(ident, project):
    return {
        "id": ident,
        "project": project,
        "container_project": "/workspace",
        "home": "/home/synthetic",
        "container": "oc-box-" + ident,
        "home_volume": "oc-box-home-" + ident,
        "opencode_version": "2.4.1",
        "image": _IMAGE,
        "distro": "tumbleweed",
        "ready": True,
        "podman_args": [],
        "devices": [],
    }


def _row(data, home, container, *, created=False):
    return {
        "Id": container,
        "Name": data["container"],
        "Image": _IMAGE,
        "State": {
            "Running": False,
            "Paused": False,
            "Restarting": False,
            "Pid": 0,
            "Status": "configured" if created else "exited",
            "OOMKilled": False,
            "StartedAt": _NEVER if created else _STARTED,
            "FinishedAt": _NEVER if created else _FINISHED,
            "ExitCode": 0 if created else 143,
        },
        "Config": {
            "Labels": {restore.box.LABEL: data["id"], "io.oc-box.managed": "true"},
            "Entrypoint": [history_recovery.PASSIVE_ENTRYPOINT],
            "Cmd": ["-c", history_recovery.PASSIVE_COMMAND],
            "Env": ["PATH=" + history_recovery.history_reader.PATH],
        },
        "HostConfig": {"Init": True, "Privileged": False, "PidMode": ""},
        "Mounts": [
            {
                "Type": "bind",
                "Source": data["project"],
                "Destination": "/workspace",
                "RW": True,
            },
            {
                "Type": "volume",
                "Name": data["home_volume"],
                "Source": home,
                "Destination": data["home"],
                "RW": True,
            },
        ],
    }


class RestoreResourceTests(unittest.TestCase):
    def test_snapshot_copies_exact_root_without_opening_either_database_in_place(self):
        with root_fixture.PreparedRootPreflightTests().store(
            close_before_read=True
        ) as (_, mounts, files):
            until = monotonic() + 12
            before = files[0].read_bytes()
            snapshot, identity = restore._stopped_home(
                *mounts[::2], mounts, "ses_exact", deadline=until
            )
            with tempfile.TemporaryDirectory() as directory:
                output, home = Path(directory) / "project", Path(directory) / "home"
                output.mkdir(mode=0o700)
                shutil.copytree(mounts[2], home)
                new_mounts = (str(output), mounts[1], str(home), mounts[3])
                copied, fresh = restore._stopped_home(
                    str(output), str(home), new_mounts, "ses_exact", deadline=until
                )
                self.assertEqual(copied, snapshot)
                self.assertTrue(set(fresh).isdisjoint(identity))
                with self.assertRaises(restore.RestoreUnverified):
                    restore._stopped_home(
                        str(output), str(home), new_mounts, "ses_other", deadline=until
                    )
            self.assertEqual(files[0].read_bytes(), before)
            self.assertFalse(any(file.exists() for file in files[1:]))

    def test_exact_restored_identity_stopped_readback_and_no_force_source(self):
        for damage in (
            "none",
            "started",
            "same-container",
            "same-home",
            "changed-db",
            "forced",
        ):
            with (
                self.subTest(damage=damage),
                tempfile.TemporaryDirectory() as directory,
            ):
                self.verify_resources(Path(directory), damage)

    def verify_resources(self, batch, damage):
        original = _data(_WORKSPACE, str(batch / "project"))
        target = batch / "restored-workspace"
        target.mkdir()
        (target / "fixture.txt").write_bytes(b"Synthetic Studio workspace\n")
        data = _data(_NEW_WORKSPACE, str(target))
        data.update(
            ready=False,
            image=restore.box.DISTROS["tumbleweed"][0],
            restored_from={
                "workspace_id": _WORKSPACE,
                "backup_created_at": "2026-12-07",
                "kind": "portable",
                "devices": [],
                "podman_args": [],
            },
        )
        state_root = batch / "state"
        path = state_root / "workspaces" / _NEW_WORKSPACE / "workspace.json"
        original_path = state_root / "workspaces" / _WORKSPACE / "workspace.json"
        snapshots = (b"x" * 32, None, None)
        original_home = str(batch / "source-home")
        restored_home = str(batch / "restored-home")
        originals = _row(original, original_home, _CONTAINER)
        restored = _row(data, restored_home, _NEW_CONTAINER, created=True)
        if damage == "started":
            restored["State"]["StartedAt"] = _STARTED
        if damage == "same-container":
            restored["Id"] = _CONTAINER
        if damage == "same-home":
            restored["Mounts"][1]["Source"] = original_home
        if damage == "forced":
            originals["State"]["ExitCode"] = 137
        source = SimpleNamespace(
            path=original_path,
            container_id=_CONTAINER,
            data=original,
            root="ses_exact",
            home=original_home,
            archive=SimpleNamespace(
                sqlite=snapshots,
                manifest={"created_at": "2026-12-07"},
            ),
        )
        engine = Mock()
        engine.inspect.side_effect = lambda ident, _: copy.deepcopy(
            originals if ident == _CONTAINER else restored
        )
        handoff = SimpleNamespace(args=SimpleNamespace(batch=batch))
        check = restore._RestoreWitness(
            handoff, source, engine, None, None, monotonic() + 10
        )
        check._current = Mock()
        check._inventory = Mock()
        check._require_image = Mock()
        check._volume = lambda row: original_home if row is original else restored_home
        check._initial = (_BEFORE, None), snapshots, ((0, 1), (0, 2))
        check._released = (
            (_STARTED, _FINISHED, 143),
            snapshots,
            check._initial[2],
            b"z" * 32,
        )

        def snapshot(project, home, *_args, **options):
            if project == original["project"]:
                result = snapshots, check._initial[2]
                return (
                    (*result, b"z" * 32) if options.get("include_history") else result
                )
            return ((b"y" * 32, None, None) if damage == "changed-db" else snapshots), (
                (0, 3),
                (0, 4),
            )

        def workspace(project=None, *, workspace_id=None):
            if workspace_id == _WORKSPACE or project == original["project"]:
                return original_path, original
            self.assertTrue(project == target or workspace_id == _NEW_WORKSPACE)
            return path, data

        with (
            patch.object(restore.box, "find_workspace", side_effect=workspace),
            patch.object(restore.box, "state_root", return_value=state_root),
            patch.object(
                restore.fence,
                "lookup",
                return_value=SimpleNamespace(status=restore.fence.Status.ABSENT),
            ),
            patch.object(restore.workspace_control, "observe", return_value=None),
            patch.object(restore, "_stopped_home", side_effect=snapshot),
            patch.object(restore.artifact, "recheck"),
        ):
            if damage == "none":
                check.verify()
                check._inventory.assert_called_once_with(
                    restored=(_NEW_CONTAINER, data["home_volume"])
                )
            else:
                with self.assertRaises(restore.RestoreUnverified):
                    check.verify()

    def test_restore_source_requires_backup_release_and_spends_once(self):
        source = object.__new__(restore._RestoreSource)
        source._current = Mock()
        source._handoff = handoff = object()
        source._setup_retired = source._claimed = False
        source._passphrase = bytearray(_PHRASE)
        with self.assertRaises(restore.RestoreUnverified):
            source.claim(handoff)
        source.release_backup_setup(handoff)
        source.claim(handoff)
        with self.assertRaises(restore.RestoreUnverified):
            source.claim(handoff)
        source.close()
        self.assertFalse(any(source._passphrase))

    def test_restore_driver_orders_host_reviews_writer_readback_and_tab(self):
        events = []
        secret = bytearray(_PHRASE)
        source = SimpleNamespace(
            archive=SimpleNamespace(path=_ARCHIVE),
            workspace_id=_WORKSPACE,
            data={"project": _PROJECT},
            root="ses_exact",
            _passphrase=secret,
            close=lambda: secret.clear(),
        )
        case = object.__new__(exercise.InstalledWorkspaceRestore)
        case._owned = Mock()
        case._history_check = None
        case._phase, case._deadline = "armed", monotonic() + 10
        case._original, case.foreground = source, Mock(master=3)
        case._restore = Mock(destination=_TARGET)
        case._restore.verify.side_effect = lambda: events.append("resources")
        case.foreground._archive_result.collect.side_effect = lambda **_: (
            events.append("writer") or True
        )
        case.observe_delivery = Mock(side_effect=lambda: events.append("tab") or True)
        case._loader = Mock()
        case._loader.load.return_value.review_portable_restore.side_effect = (
            lambda *_, **kw: events.append("reviews")
        )
        self.assertTrue(case.run_portable_restore())
        self.assertEqual(events, ["reviews", "writer", "resources", "tab"])
        self.assertFalse(secret)
        with self.assertRaises(ValueError):
            case.run_portable_restore()
