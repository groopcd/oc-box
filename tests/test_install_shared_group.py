"""Installing, upgrading and guarding work with Ubuntu's personal group."""

import contextlib
import errno
import fcntl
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

from oc_box import guarded_devices, host_backup_auth, package_updates
from oc_box import session_backups, web_ssl
from oc_box import workspace_podman, workspace_uninstall
from oc_box import history_reader as reader
from oc_box import host_backup_restore, workspace_control
from oc_box import tui_backend
from oc_box import host_backup_payload as payload, log_config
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

    def settings(self):
        """A settings folder and file as a 002 umask leaves them."""
        config = self.root / "config"
        folder = config / "oc-box"
        folder.mkdir(parents=True)
        (folder / "config.json").write_text("{}\n")
        for path, mode in (
            (config, 0o775),
            (folder, 0o775),
            (folder / "config.json", 0o664),
        ):
            path.chmod(mode)
        return config

    def test_settings_are_read_from_group_writable_folders_of_a_personal_group(self):
        with patch.dict(os.environ, {"XDG_CONFIG_HOME": str(self.settings())}):
            with group(True):
                log_config.load_host_settings()
            with group(False), self.assertRaises(log_config.LogConfigError):
                log_config.load_host_settings()

    def test_saving_settings_and_restoring_follow_the_group_rule(self):
        config = self.settings()
        folder = os.open(config / "oc-box", os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, folder)
        with patch.dict(os.environ, {"XDG_CONFIG_HOME": str(config)}):
            with group(True):
                shown = log_config.load_host_settings()
            with group(False), self.assertRaises(log_config.LogConfigError):
                log_config.save_host_settings(shown, directory=None, journald=True)
            with group(True):
                log_config.save_host_settings(shown, directory=None, journald=True)
                host_backup_restore._check_directory(folder, owned=True, private=False)
        self.assertEqual(
            stat.S_IMODE((config / "oc-box/config.json").stat().st_mode), 0o600
        )
        with group(False), self.assertRaises(ValueError):
            host_backup_restore._check_directory(folder, owned=True, private=False)

    def test_taking_the_lock_leaves_a_link_or_a_held_lock_alone(self):
        record = self.root / "record.json"
        lock = self.root / "lock"
        script = self.root / "script"
        script.touch()
        script.chmod(0o775)
        lock.symlink_to(script)
        with oc_box.workspace_lock(record):
            pass
        self.assertEqual(stat.S_IMODE(script.stat().st_mode), 0o775)
        lock.unlink()
        lock.touch()
        lock.chmod(0o664)
        with lock.open() as holder:
            fcntl.flock(holder, fcntl.LOCK_EX)
            with self.assertRaises(oc_box.BoxError), oc_box.workspace_lock(record):
                pass
        self.assertEqual(stat.S_IMODE(lock.stat().st_mode), 0o664)

    def test_the_resource_fix_closes_an_older_group_writable_lock(self):
        lock = self.root / "lock"
        lock.touch()
        lock.chmod(0o664)
        directory = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, directory)
        fd = workspace_control._open_file(
            directory, "lock", write=True, private=False, tighten=True
        )
        os.close(fd)
        self.assertEqual(stat.S_IMODE(lock.stat().st_mode), 0o600)

    def test_host_backup_folders_follow_the_group_rule(self):
        folder = self.root / "captured"
        folder.mkdir()
        folder.chmod(0o775)
        fd = os.open(folder, os.O_PATH)
        self.addCleanup(os.close, fd)
        with group(True):
            payload._check_directory(os.fstat(fd), fd, leaf=True)
        with group(False), self.assertRaises(payload.HostPayloadError):
            payload._check_directory(os.fstat(fd), fd, leaf=True)
        with group(True), self.assertRaises(payload.HostPayloadError):
            payload._check_directory(os.fstat(fd), fd, leaf=True, private=True)

    def test_taking_the_workspace_lock_closes_an_older_group_writable_one(self):
        record = self.root / "record.json"
        lock = self.root / "lock"
        for existing in (0o664, None):
            lock.unlink(missing_ok=True)
            if existing is not None:
                lock.touch()
                lock.chmod(existing)
            previous = os.umask(0o002)
            try:
                with oc_box.workspace_lock(record):
                    self.assertEqual(stat.S_IMODE(lock.stat().st_mode), 0o600)
            finally:
                os.umask(previous)

    def test_image_preview_reads_the_cli_config_of_a_personal_group(self):
        config = self.root / "config"
        folder = config / "opencode"
        folder.mkdir(parents=True)
        (folder / "cli.json").write_text("{}\n")
        folder.chmod(0o775)
        (folder / "cli.json").chmod(0o664)
        with patch.object(oc_box, "_config_home", return_value=config.resolve()):
            with group(True):
                oc_box.image_preview_cli_config()
            with group(False), self.assertRaises(oc_box.BoxError):
                oc_box.image_preview_cli_config()
            # The file alone, in a folder only its owner can write.
            folder.chmod(0o755)
            with group(False), self.assertRaises(oc_box.BoxError):
                oc_box.image_preview_cli_config()

    def test_a_group_writable_state_folder_is_not_taken_for_a_host_service(self):
        state = self.root / "state"
        folder = state / "opencode"
        folder.mkdir(parents=True)
        folder.chmod(0o775)
        env = {"XDG_STATE_HOME": str(state.resolve())}
        with group(True):
            self.assertFalse(tui_backend._host_service_present(env))
        with group(False):
            self.assertTrue(tui_backend._host_service_present(env))

    def test_storage_device_registry_and_tls_paths_follow_the_group_rule(self):
        folder = self.root / "shared"
        folder.mkdir()
        bundle = folder / "config.json"
        bundle.write_text("{}")
        folder.chmod(0o775)
        bundle.chmod(0o664)
        fd = os.open(folder, os.O_PATH)
        self.addCleanup(os.close, fd)
        leaf = os.open(bundle, os.O_RDONLY)
        self.addCleanup(os.close, leaf)
        uid = os.getuid()

        def pin():
            with contextlib.ExitStack() as stack:
                workspace_podman._pin(
                    stack, str(folder), uid, owner=uid, directory=True
                )

        checks = (
            ("storage", pin, workspace_podman.InventoryError),
            ("devices", lambda: guarded_devices._read_bundle(bundle), ValueError),
            (
                "registry",
                lambda: workspace_uninstall._verify_owner(
                    os.fstat(fd), fd, owned=True
                ),
                workspace_uninstall.WorkspacePlanError,
            ),
            (
                "studio folder",
                lambda: web_ssl._check_dir_stat(os.fstat(fd), fd),
                web_ssl.WebSSLError,
            ),
        )
        real = layout.writable_by_others

        def below_tmp(info, target):
            # The device check allows no sticky ancestor, and the fixture has one.
            return not info.st_mode & stat.S_ISVTX and real(info, target)

        for name, check, refused in checks:
            with (
                self.subTest(name),
                patch.object(layout, "writable_by_others", side_effect=below_tmp),
            ):
                with group(True):
                    check()
                with group(False), self.assertRaises(refused):
                    check()
        with group(True):
            self.assertTrue(
                web_ssl._is_owner_regular(os.fstat(leaf), leaf, strict_mode=False)
            )
        with group(False):
            self.assertFalse(
                web_ssl._is_owner_regular(os.fstat(leaf), leaf, strict_mode=False)
            )

    def test_credential_restore_and_session_export_folders_follow_the_group_rule(self):
        folder = self.root / "data" / "opencode"
        folder.mkdir(parents=True)
        for path in (folder.parent, folder):
            path.chmod(0o775)

        def destination():
            os.close(host_backup_auth._directory(folder))

        def export():
            with session_backups._parent(folder / "session.ocbox", writing=True):
                pass

        checks = (
            ("restore", destination, host_backup_auth.NativeAuthError),
            ("export", export, session_backups.SessionBackupError),
        )
        for name, check, refused in checks:
            with self.subTest(name):
                with group(True):
                    check()
                with group(False), self.assertRaises(refused):
                    check()

    def test_package_manager_environments_follow_the_group_rule(self):
        folder = self.root / "venv"
        folder.mkdir()
        folder.chmod(0o775)
        with group(True):
            self.assertTrue(package_updates._private(folder))
        with group(False):
            self.assertFalse(package_updates._private(folder))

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

    def test_group_write_on_a_system_file_is_not_overlooked(self):
        info = SimpleNamespace(st_mode=stat.S_IFREG | 0o775, st_uid=0, st_gid=1000)
        with group(True), patch.object(reader.os, "getuid", return_value=1000):
            self.assertTrue(reader._writable_by_others(info, "/nonexistent"))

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
