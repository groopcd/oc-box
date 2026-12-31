"""Group write on OpenCode's files counts only when someone else can use it."""

import contextlib
import errno
import io
import os
from pathlib import Path
import sqlite3
import struct
import tempfile
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from oc_box import history_reader as reader
from oc_box import history_recovery, oc_box
from oc_box import history_sync_reporting as reporting


def _account(name, uid, gid):
    return SimpleNamespace(pw_name=name, pw_uid=uid, pw_gid=gid)


def _group(gid, *members):
    return SimpleNamespace(gr_gid=gid, gr_mem=list(members))


class PersonalGroupTests(unittest.TestCase):
    NAMES = "passwd: files systemd\ngroup: files [SUCCESS=merge] systemd\n"

    def own(self, *, names=NAMES, gid=1000, members=(), others=(), sssd=False, listed=True, enumerated=True):
        uid = os.getuid()
        me = _account("me", uid, 1000)
        with tempfile.TemporaryDirectory() as directory:
            nsswitch = Path(directory) / "nsswitch.conf"
            if names is not None:
                nsswitch.write_text(names)
            socket = Path(directory) / "nss"
            if sssd:
                socket.touch()
            reader._group_is_own_at.cache_clear()
            self.addCleanup(reader._group_is_own_at.cache_clear)
            with (
                patch.object(reader, "_NSSWITCH", str(nsswitch)),
                patch.object(reader, "_SSSD_SOCKET", str(socket)),
                patch.object(reader.pwd, "getpwuid", return_value=me),
                patch.object(
                    reader.pwd,
                    "getpwall",
                    return_value=[*([me] if enumerated else []), *others],
                ),
                patch.object(
                    reader.grp,
                    "getgrall",
                    return_value=[_group(gid, *members)] if listed else [],
                ),
            ):
                return reader._group_is_own(gid)

    def test_a_group_holding_only_this_account(self):
        self.assertTrue(self.own())
        self.assertTrue(self.own(members=("me",)))

    def test_anyone_else_in_the_group(self):
        other = _account("other", os.getuid() + 1, 1000)
        self.assertFalse(self.own(members=("other",)))
        self.assertFalse(self.own(others=(other,)))

    def test_an_account_list_without_this_account_is_not_trusted(self):
        self.assertFalse(self.own(enumerated=False))

    def test_a_group_that_is_not_the_account_s_own_or_is_not_listed(self):
        self.assertFalse(self.own(gid=100))
        self.assertFalse(self.own(listed=False))

    def test_names_that_cannot_all_be_listed(self):
        for names in (
            "passwd: files ldap\ngroup: files\n",
            "passwd: files\ngroup: compat\n",
            "passwd: files\ngroup: files\ninitgroups: files nis\n",
            "passwd: files\n",
            None,
        ):
            with self.subTest(names=names):
                self.assertFalse(self.own(names=names))

    def test_sss_counts_only_while_a_directory_service_runs(self):
        names = "passwd: files sss\ngroup: files sss\n"
        self.assertTrue(self.own(names=names))
        self.assertFalse(self.own(names=names, sssd=True))


class FolderPermissionTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.folder = self.root / "opencode"
        self.folder.mkdir()
        self.folder.chmod(0o775)

    def group(self, own):
        return patch.object(reader, "_group_is_own", return_value=own)

    def deadline(self):
        return monotonic() + 30

    def test_group_write_is_accepted_only_from_a_personal_group(self):
        with self.group(True):
            self.assertFalse(
                reader.host_service_registration_present(
                    self.deadline(), root=self.folder
                )
            )
        with self.group(False), self.assertRaises(reader.Refusal):
            reader.host_service_registration_present(self.deadline(), root=self.folder)

    def test_write_for_everyone_is_always_refused(self):
        self.folder.chmod(0o777)
        with self.group(True), self.assertRaises(reader.Refusal):
            reader.host_service_registration_present(self.deadline(), root=self.folder)

    def test_an_access_list_that_grants_someone_else_is_refused(self):
        entries = (
            (0x01, 7, 0xFFFFFFFF),  # owner
            (0x02, 7, os.getuid() + 1),  # another account
            (0x04, 5, 0xFFFFFFFF),  # group
            (0x10, 7, 0xFFFFFFFF),  # mask, shown as the group bits
            (0x20, 5, 0xFFFFFFFF),  # everyone else
        )
        value = struct.pack("<I", 2) + b"".join(
            struct.pack("<HHI", *entry) for entry in entries
        )
        try:
            os.setxattr(self.folder, "system.posix_acl_access", value)
        except OSError as error:
            if error.errno != errno.EOPNOTSUPP:
                raise
            self.skipTest("this filesystem has no access lists")
        self.assertEqual(self.folder.stat().st_mode & 0o022, 0o020)
        with self.group(True), self.assertRaises(reader.Refusal):
            reader.host_service_registration_present(self.deadline(), root=self.folder)

    def test_database_and_blobs_written_with_umask_002(self):
        database = self.folder / "opencode.db"
        with contextlib.closing(sqlite3.connect(database)) as connection:
            connection.execute("CREATE TABLE t (x)")
        database.chmod(0o664)
        blobs = self.folder / "blobs"
        blobs.mkdir()
        blobs.chmod(0o775)
        blob = blobs / ("a" * 64)
        blob.write_bytes(b"x")
        blob.chmod(0o664)

        def database_refusal():
            with self.assertRaises(reader.Refusal) as caught:
                reader._check_database(database)
            return caught.exception.category

        # Tighten the folders in turn, so the files are judged on their own too.
        for mode in (0o775, 0o755):
            self.folder.chmod(mode)
            blobs.chmod(mode)
            with self.subTest(folder=oct(mode)):
                with self.group(True):
                    # Past the permission checks: this bare file has no schema.
                    self.assertEqual(database_refusal(), "schedule-schema")
                    reader._check_24_blobs(self.folder, self.deadline())
                with self.group(False):
                    self.assertEqual(database_refusal(), "database-unsafe")
                    with self.assertRaises(reader.Refusal):
                        reader._check_24_blobs(self.folder, self.deadline())

    def test_the_warning_names_the_folder_and_the_command(self):
        environment = {
            "XDG_STATE_HOME": str(self.root),
            "XDG_DATA_HOME": str(self.root / "absent"),
        }
        output = io.StringIO()
        with (
            patch.dict(os.environ, environment),
            patch.object(reporting.lifecycle_output, "record"),
            contextlib.redirect_stderr(output),
        ):
            with self.group(True):
                self.assertEqual(reader.folders_writable_by_others(), [])
            with self.group(False):
                reporting.warn_host_service("2.6.7")
        self.assertIn(f"chmod -R go-w {self.folder}\n", output.getvalue())

    def test_a_filesystem_that_cannot_report_access_lists_is_refused(self):
        def fail(number):
            return patch.object(
                reader.os, "getxattr", side_effect=OSError(number, "synthetic")
            )

        check = reader.host_service_registration_present
        with self.group(True):
            with fail(errno.ENODATA):
                self.assertFalse(check(self.deadline(), root=self.folder))
            for number in (errno.EOPNOTSUPP, errno.EACCES):
                with fail(number), self.assertRaises(reader.Refusal):
                    check(self.deadline(), root=self.folder)

    def test_open_blobs_or_database_files_are_reported_too(self):
        environment = {
            "XDG_STATE_HOME": str(self.root / "absent"),
            "XDG_DATA_HOME": str(self.root),
        }
        (self.folder / "blobs").mkdir()
        items = (self.folder / "blobs", self.folder / "blobs" / ("a" * 64),
                 self.folder / "opencode.db")
        for item in items[1:]:
            item.write_bytes(b"")
        with patch.dict(os.environ, environment), self.group(False):
            for opened in items:
                for item in (self.folder, *items):
                    item.chmod(0o755)
                with self.subTest(opened=opened.name):
                    self.assertEqual(reader.folders_writable_by_others(), [])
                    opened.chmod(0o775)
                    self.assertEqual(
                        reader.folders_writable_by_others(), [self.folder]
                    )

    def test_a_refused_sync_ends_with_a_command_that_can_be_copied(self):
        report = history_recovery.Report(manual=True)
        report.reason = "blob-state"
        output = io.StringIO()
        with (
            patch.object(
                reader, "folders_writable_by_others", return_value=[self.folder]
            ),
            patch.object(reporting.lifecycle_output, "record"),
            patch.object(reporting.lifecycle_output, "concise", return_value=True),
            contextlib.redirect_stderr(output),
        ):
            reporting._report_history_result(
                oc_box, report, recovered=False, error=None
            )
        hint = next(
            line for line in output.getvalue().splitlines() if "chmod" in line
        )
        self.assertTrue(hint.endswith(f"chmod -R go-w {self.folder}"), hint)


if __name__ == "__main__":
    unittest.main()
