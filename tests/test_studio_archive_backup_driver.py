"""Offline real PTY and age checks for the installed portable backup driver."""

from contextlib import nullcontext
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import pty
import select
import shutil
import subprocess
import sys
import tarfile
import tempfile
import termios
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from oc_box import backup_archive, backup_crypto, backups

from tools import exercise_studio_installed_podman as exercise
from tools.studio_installed_fixture import (
    archive_backup_artifact as artifact,
    archive_backup_prompt as prompt,
    send_coordination,
)


_WORKSPACE = "a" * 32
_PROJECT = "/synthetic/project"
_FILE = Path("/synthetic/output/portable.ocbox")
_FIXTURE_PHRASE = b"0123456789abcdef" * 2
_PTY_SCRIPT = """
import fcntl
import os
import select
import sys
import termios
from time import monotonic

from oc_box import secret_prompt
from oc_box.web_manager_foreground import _Terminal
from oc_box.web_manager_workspace_actions import _local_line

mode = sys.argv[1]
fcntl.ioctl(0, termios.TIOCSCTTY, 0)
tty = _Terminal(0)
end = monotonic() + 5

def line(value):
    return _local_line(tty, value, deadline=end, cancelled=lambda: False)

def no_input():
    assert not select.select([0], [], [], 0.4)[0]

assert line("\\nAbsolute archive path on this host (Enter to decline): ") == "/synthetic/output/portable.ocbox"
assert line("Type FULL or PORTABLE for the new backup: ") == "PORTABLE"
project = "/synthetic/changed" if mode == "scope" else "/synthetic/project"
review = (
    "\\nWorkspace: " + "a" * 32 + "\\n"
    f"Project: {project!a}\\nArchive: '/synthetic/output/portable.ocbox'\\n"
    "Backup kind: portable\\n"
    "Approval closes this Studio connection and starts the original "
    "owner's normal history and shutdown sequence. No writer will "
    "run unless its native exit, stop and release are verified. "
    "Studio rechecks the verified result connection before "
    "committing. A later disconnect does not cancel a committed handoff. "
    "The archive password stays on this terminal. The final result is "
    "printed here and can be shown by a verified browser result connection.\\n"
    "Type APPROVE ARCHIVE HANDOFF and press Enter: "
)
if mode == "scope":
    tty.write(review, deadline=end)
    no_input()
    sys.exit(0)
assert line(review) == "APPROVE ARCHIVE HANDOFF"
if mode == "valid":
    assert secret_prompt.new_passphrase("backup", 8) == "0123456789abcdef" * 2
    sys.exit(0)
phrase_prompt = "New backup passphrase (8+ characters): "
if mode == "repaint":
    attrs = termios.tcgetattr(0)
    attrs[3] &= ~(termios.ECHO | termios.ECHONL | termios.ICANON | termios.IEXTEN | termios.ISIG)
    termios.tcsetattr(0, termios.TCSAFLUSH, attrs)
draw = f"\\x1b[?2004h\\r\\x1b[2K{phrase_prompt} [0 chars, masked]\\r\\x1b[{len(phrase_prompt)}C"
os.write(1, draw.encode("ascii"))
if mode == "repaint":
    data = os.read(0, 64)
    assert len(data) == 32
    os.write(1, data)  # A forbidden unmasked redraw; Enter must not be sent.
no_input()
"""


class ArchivePromptTests(unittest.TestCase):
    def test_original_tty_separate_approval_and_positive_mask_checks(self):
        for mode in ("valid", "scope", "echo", "repaint"):
            with self.subTest(mode=mode):
                master, slave = pty.openpty()
                try:
                    os.set_blocking(master, False)
                    termios.tcsetwinsize(slave, (40, 120))
                    process = subprocess.Popen(
                        [sys.executable, "-B", "-c", _PTY_SCRIPT, mode],
                        stdin=slave,
                        stdout=slave,
                        stderr=slave,
                        start_new_session=True,
                    )
                finally:
                    os.close(slave)
                try:
                    held = send_coordination.HeldSendChild(process)
                    self.assertTrue(select.select([master], [], [], 3)[0])
                    args = dict(
                        workspace=_WORKSPACE,
                        project=_PROJECT,
                        root="sesFixture",
                        output=_FILE,
                        passphrase=bytearray(_FIXTURE_PHRASE),
                        deadline=monotonic() + 5,
                    )
                    if mode == "valid":
                        prompt.review_portable_backup(master, held, **args)
                    else:
                        with self.assertRaisesRegex(
                            prompt.BackupPromptUnverified,
                            "^installed-workspace-backup-prompt-unverified$",
                        ):
                            prompt.review_portable_backup(master, held, **args)
                    self.assertEqual(held.reap(deadline=monotonic() + 6), 0)
                finally:
                    if process.returncode is None:
                        process.terminate()
                        process.wait(timeout=3)
                    os.close(master)

    def test_archive_owner_declines_creation_of_terminal(self):
        case = object.__new__(exercise.InstalledWorkspaceBackup)
        case._owned = Mock()
        case._phase, case._deadline = "spawned", monotonic() + 5
        case.foreground = SimpleNamespace(
            master=3, _archive_result=SimpleNamespace(held=object())
        )
        case._original = SimpleNamespace(
            workspace_id=_WORKSPACE,
            root="sesFixture",
            staged=SimpleNamespace(_paths=(_PROJECT, "/synthetic/home")),
        )
        reader = Mock()
        case._loader = Mock()
        case._loader.load.side_effect = {
            exercise._FOREGROUND_INVITATION: reader,
            exercise._PROVIDER_PROFILE: SimpleNamespace(
                _PROVIDER="fixture", _MODEL="fixture-model"
            ),
        }.__getitem__

        self.assertIs(case.take_invitation(), reader.take.return_value)
        self.assertIs(reader.review_owner.call_args.kwargs["create_terminal"], False)
        self.assertEqual(case._phase, "invited")

    def test_portable_driver_requires_artifact_before_delivery_and_does_not_clean_up(
        self,
    ):
        events = []
        case = object.__new__(exercise.InstalledWorkspaceBackup)
        case._history_check = None
        case._owned = Mock()
        case._phase, case._deadline = "armed", monotonic() + 10
        case._handoff = SimpleNamespace(
            args=SimpleNamespace(batch=Path("/synthetic")),
            runner=SimpleNamespace(system_elf=lambda *_: "a" * 64),
        )
        case._original = Mock(
            workspace_id=_WORKSPACE,
            root="sesFixture",
            staged=SimpleNamespace(_paths=(_PROJECT,)),
        )
        case.foreground = Mock(master=3)
        case.foreground._archive_result.collect.side_effect = lambda **_: (
            events.append("writer") or True
        )
        case._original.require_stopped.side_effect = lambda **_: events.append(
            "stopped"
        )
        case.observe_delivery = Mock(side_effect=lambda: events.append("tab") or True)

        output = SimpleNamespace(path=_FILE)
        secret = None

        def feed(*_, passphrase, **kwargs):
            nonlocal secret
            secret = passphrase
            self.assertEqual(kwargs["output"], output.path)
            events.append("host")

        def verify(*_, passphrase, **kwargs):
            self.assertIs(passphrase, secret)
            self.assertTrue(any(secret))
            events.append("age")

        case._loader = Mock()
        case._loader.load.side_effect = {
            exercise._ARCHIVE_BACKUP_PROMPT: SimpleNamespace(
                review_portable_backup=feed
            ),
            exercise._ARCHIVE_BACKUP_ARTIFACT: SimpleNamespace(
                destination=lambda _: nullcontext(output), verify_stopped_archive=verify
            ),
        }.__getitem__
        self.assertTrue(case.run_portable_backup(age_sha256="a" * 64))
        self.assertEqual(events, ["host", "writer", "stopped", "age", "tab"])
        self.assertFalse(any(secret))
        case.foreground.refuse.assert_not_called()
        with self.assertRaises(ValueError):
            case.run_portable_backup(age_sha256="a" * 64)


def _tar(name, body):
    file = BytesIO()
    with tarfile.open(fileobj=file, mode="w") as archive:
        row = tarfile.TarInfo(name)
        row.size = len(body)
        archive.addfile(row, BytesIO(body))
    return file.getvalue()


@unittest.skipUnless(
    shutil.which("age") and shutil.which("age-keygen"), "native age unavailable"
)
class ArchiveArtifactTests(unittest.TestCase):
    def test_real_age_outer_archive_and_exact_stopped_native_db_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            batch = Path(directory)
            encrypted = batch / "encrypted"
            encrypted.mkdir(mode=0o700)
            data = {
                "id": _WORKSPACE,
                "project": _PROJECT,
                "home": "/home/synthetic",
                "distro": "tumbleweed",
                "image": "b" * 64,
                "created": "2026-12-07",
                "ready": True,
                "opencode_version": "2.4.1",
                "cpus": "1",
                "memory": "1g",
                "pids": 64,
                "devices": [],
                "podman_args": [],
            }
            db = b"SQLite format 3\0synthetic archive bytes"
            sqlite = (sha256(db).digest(), None, None)
            manifest = {
                "format": "oc-box-backup",
                "format_version": 1,
                "kind": "portable",
                "source_workspace_id": _WORKSPACE,
                "project": _PROJECT,
                "container_project": _PROJECT,
                "created_at": "2026-12-07",
                "architecture": "x86_64",
                "image_id": None,
                "configuration": backups.safe_config(data),
                "expanded_byte_limit": 1024**3,
                "sessions": {"host_hints": "not-captured"},
            }
            private = subprocess.run(
                ["age-keygen"],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=5,
                check=True,
            ).stdout
            public = (
                subprocess.run(
                    ["age-keygen", "-y"],
                    input=private,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    timeout=5,
                    check=True,
                )
                .stdout.decode("ascii")
                .strip()
            )

            def encrypt(name, value):
                subprocess.run(
                    ["age", "-r", public, "-o", encrypted / name],
                    input=value,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    check=True,
                    timeout=5,
                )

            with backup_crypto.memory_file(private) as source:
                backup_crypto._passphrase_tool(
                    [
                        "age",
                        "--encrypt",
                        "--passphrase",
                        "--output",
                        str(encrypted / "key.age"),
                    ],
                    _FIXTURE_PHRASE.decode("ascii"),
                    source=source,
                    prompts=(b"Enter passphrase", b"Confirm passphrase"),
                )
            encrypt("home.age", _tar(".local/share/opencode/oc-box-v2.db", db))
            encrypt("project.age", _tar("fixture.txt", b"Synthetic Studio workspace\n"))
            encrypt(
                "registry.age", backup_archive.registry_payload(_WORKSPACE, _PROJECT)
            )
            manifest["components"] = {
                name: backup_crypto.digest(encrypted / name)
                for name in ("home.age", "project.age", "registry.age")
            }
            encrypt("manifest.age", json.dumps(manifest).encode("ascii"))
            with artifact.destination(batch) as output:
                with output.path.open("xb") as stream:
                    output.path.chmod(0o600)
                    backup_crypto.pack(encrypted, stream)
                args = dict(
                    age=shutil.which("age"),
                    passphrase=bytearray(_FIXTURE_PHRASE),
                    data=data,
                    sqlite=sqlite,
                    deadline=monotonic() + 70,
                )
                verified = artifact.verify(output, **args)
                artifact.recheck(verified, deadline=args["deadline"])
                with self.assertRaises(artifact.BackupArtifactUnverified):
                    artifact.verify(
                        output, **{**args, "sqlite": (b"x" * 32, None, None)}
                    )
                with output.path.open("ab") as stream:
                    stream.write(bytes(tarfile.RECORDSIZE))
                with self.assertRaises(artifact.BackupArtifactUnverified):
                    artifact.verify(output, **args)
                with self.assertRaises(artifact.BackupArtifactUnverified):
                    artifact.recheck(verified, deadline=args["deadline"])
            self.assertTrue(output.path.is_file())


if __name__ == "__main__":
    unittest.main()
