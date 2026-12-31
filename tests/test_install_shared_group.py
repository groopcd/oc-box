"""Installing, upgrading and guarding work with Ubuntu's personal group."""

import contextlib
import errno
import io
import os
from pathlib import Path
import shutil
import stat
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from oc_box import history_reader as reader
from oc_box import host_file_open_policy as layout
from oc_box import install_ownership as ownership
from oc_box import installation, oc_box, runtime_safeguard
from oc_box import uninstall_plan, uninstall_review, updater
import test_install_ownership as harness


def group(own):
    return patch.object(reader, "_group_is_own", return_value=own)


class SharedGroupInstallTests(unittest.TestCase):
    setUp = harness.FlatOwnershipTests.setUp
    install = harness.FlatOwnershipTests.install
    review = harness.FlatOwnershipTests.review

    def install_aloud(self):
        return installation.install(self.source, self.home)

    def umask(self, mask):
        self.addCleanup(os.umask, os.umask(mask))

    def older_folders(self):
        """Folders an earlier install, or another program, left group-writable."""
        for folder in (".local", ".local/share", ".local/bin"):
            (self.home / folder).mkdir(exist_ok=True)
            (self.home / folder).chmod(0o775)

    def test_an_install_under_umask_002_leaves_nothing_group_writable(self):
        self.umask(0o002)
        release = self.install()
        shared = [
            path
            for path in self.home.rglob("*")
            if not path.is_symlink() and path.stat().st_mode & 0o022
        ]
        self.assertEqual(shared, [])
        self.assertTrue((release / ownership.INVENTORY).is_file())
        self.assertEqual(os.umask(0o002), 0o002)

    def test_older_group_writable_folders_are_accepted_from_a_personal_group(self):
        self.older_folders()
        with group(True):
            release = self.install()
            self.assertEqual(self.review(release).release, release)
            ownership.verify_active_launcher(self.home, release)
            self.assertEqual(ownership.shared_write_hint(self.home), "")

    def test_a_shared_group_is_refused_with_the_command_that_mends_it(self):
        self.older_folders()
        output = io.StringIO()
        with group(False), contextlib.redirect_stdout(output):
            release = self.install_aloud()
            self.assertFalse((release / ownership.INVENTORY).exists())
            with self.assertRaises(ownership.OwnershipError) as refused:
                ownership.verify_active_launcher(self.home, release)
            hint = ownership.shared_write_hint(self.home)
        expected = "chmod go-w ~/.local ~/.local/share ~/.local/bin"
        self.assertTrue(hint.endswith(expected), hint)
        self.assertEqual(str(refused.exception), hint)
        self.assertNotIn(str(self.home), hint)
        self.assertIn(
            f"Note: automatic uninstall is unavailable. {hint}", output.getvalue()
        )

    def test_a_linked_folder_is_not_reported_and_upgrade_ignores_the_manuals(self):
        real = self.home / "elsewhere"
        real.mkdir()
        (self.home / ".local/share/man").mkdir(parents=True)
        (self.home / ".local/share/man").chmod(0o775)
        (self.home / ".local/bin").symlink_to(real)
        with group(False):
            self.assertEqual(
                ownership.shared_write_hint(self.home, outputs=False), ""
            )
            hint = ownership.shared_write_hint(self.home)
        self.assertTrue(hint.endswith("chmod go-w ~/.local/share/man"), hint)

    def test_rollback_advice_names_the_installer_when_the_old_release_would_refuse(
        self,
    ):
        self.older_folders()
        release = self.home / "restored"
        release.mkdir()
        rules = release / "host_file_open_policy.py"
        with patch.object(updater.Path, "home", return_value=self.home):
            for text, refuses in (
                ("def _trusted_dir(fd):\n", True),
                ("def writable_by_others(info, target):\n", False),
            ):
                rules.write_text(text)
                with self.subTest(text=text):
                    self.assertIs(updater._refuses_this_installation(release), refuses)
            rules.write_text("def _trusted_dir(fd):\n")
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                updater._print_rollback_pause(release, check=False)
        self.assertIn("rerun the verified installer", output.getvalue())
        self.assertNotIn("oc-box upgrade", output.getvalue())

    def test_uninstall_review_says_why_and_what_next(self):
        self.older_folders()
        with group(False), contextlib.redirect_stdout(io.StringIO()):
            release = self.install_aloud()
            review = uninstall_plan.prepare_review(
                uninstall_review.UninstallRequest(full=False, dry_run=True),
                release,
                home=self.home,
            )
        self.assertIsNone(review.installation)
        self.assertIn("chmod go-w ~/.local", review.render())
        self.assertIn("rerun the verified installer", review.render())


class SharedWriteRuleTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()

    def test_write_for_everyone_is_refused_and_owner_only_asks_nobody(self):
        target = self.root / "item"
        target.write_bytes(b"")
        with patch.object(reader, "_group_is_own", return_value=True) as own:
            for mode, expected in ((0o755, False), (0o775, False), (0o777, True)):
                target.chmod(mode)
                with self.subTest(mode=oct(mode)):
                    self.assertEqual(
                        layout.writable_by_others(target.stat(), os.fspath(target)),
                        expected,
                    )
        own.assert_called_once()

    def test_group_write_on_another_user_s_file_is_not_overlooked(self):
        info = SimpleNamespace(
            st_mode=stat.S_IFREG | 0o775, st_uid=os.getuid() + 1, st_gid=os.getgid()
        )
        with group(True):
            self.assertTrue(reader._writable_by_others(info, "/nonexistent"))

    def test_an_access_list_is_seen_through_a_path_only_descriptor(self):
        folder = self.root / "folder"
        folder.mkdir()
        entries = (
            (0x01, 7, 0xFFFFFFFF),
            (0x02, 7, os.getuid() + 1),
            (0x04, 5, 0xFFFFFFFF),
            (0x10, 7, 0xFFFFFFFF),
            (0x20, 5, 0xFFFFFFFF),
        )
        value = struct.pack("<I", 2) + b"".join(
            struct.pack("<HHI", *entry) for entry in entries
        )
        fd = os.open(folder, os.O_PATH)
        self.addCleanup(os.close, fd)
        self.assertFalse(reader._has_access_list(fd))
        try:
            os.setxattr(folder, "system.posix_acl_access", value)
        except OSError as error:
            if error.errno != errno.EOPNOTSUPP:
                raise
            self.skipTest("this filesystem has no access lists")
        self.assertTrue(reader._has_access_list(fd))
        with group(True):
            self.assertTrue(layout.writable_by_others(os.fstat(fd), fd))

    def test_the_guard_pins_a_group_writable_program_from_a_personal_group(self):
        program = self.root / "opencode"
        shutil.copyfile(os.path.realpath(sys.executable), program)
        program.chmod(0o775)
        with patch.object(runtime_safeguard.shutil, "which", return_value=str(program)):
            with group(True), runtime_safeguard.pinned_host(oc_box) as pinned:
                self.assertTrue(stat.S_ISREG(os.fstat(pinned.fd).st_mode))
            with (
                group(False),
                self.assertRaisesRegex(
                    oc_box.BoxError, "Others can write to the host OpenCode"
                ),
            ):
                with runtime_safeguard.pinned_host(oc_box):
                    pass


if __name__ == "__main__":
    unittest.main()
