"""Unit tests for lock-safe automatic pruning of unused old oc-box releases."""

import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from oc_box import install_ownership, installation, oc_box as box, updater

REPO_ROOT = Path(__file__).resolve().parents[1]


class ReleasePruningTests(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(
            self.stack.enter_context(
                tempfile.TemporaryDirectory(prefix="oc-box-prune-test-")
            )
        )
        self.home = self.root / "home"
        self.home.mkdir()
        self.releases = self.home / ".local/share/oc-box/releases"
        # These simulate a GitHub installation, even when the test runner itself
        # is an editable development install.
        self.stack.enter_context(
            patch.object(updater, "editable_source_root", return_value=None)
        )

    def _install_at(self, mtime_sec):
        with contextlib.redirect_stdout(io.StringIO()):
            rel = installation.install(REPO_ROOT, self.home)
        os.utime(rel, (mtime_sec, mtime_sec))
        os.utime(rel / "build-info.json", (mtime_sec, mtime_sec))
        return rel

    def test_prunes_old_unused_releases_keeping_current_and_one_previous(self):
        base = time.time() - 1000
        r1 = self._install_at(base + 10)
        r2 = self._install_at(base + 20)
        self.assertTrue(r1.is_dir())
        self.assertTrue(r2.is_dir())

        r3 = self._install_at(base + 30)
        self.assertFalse(r1.exists())
        self.assertTrue(r2.is_dir())
        self.assertTrue(r3.is_dir())

        r4 = self._install_at(base + 40)
        self.assertFalse(r2.exists())
        self.assertTrue(r3.is_dir())
        self.assertTrue(r4.is_dir())
        self.assertEqual(set(self.releases.iterdir()), {r3, r4})

    def test_preserves_in_use_release_held_by_running_launcher_and_cleans_after_release(
        self,
    ):
        base = time.time() - 1000
        r1 = self._install_at(base + 10)
        r2 = self._install_at(base + 20)
        with install_ownership.installed_runtime_use(r1):
            r3 = self._install_at(base + 30)
            # r1 is older than keep_previous=1, but held by a live shared USE_LOCK.
            self.assertTrue(r1.is_dir())
            self.assertTrue(r2.is_dir())
            self.assertTrue(r3.is_dir())
        # Once the old launcher exits and releases USE_LOCK, the next install prunes r1 and r2.
        r4 = self._install_at(base + 40)
        self.assertFalse(r1.exists())
        self.assertFalse(r2.exists())
        self.assertTrue(r3.is_dir())
        self.assertTrue(r4.is_dir())

    def test_never_deletes_foreign_directories_or_symlinks_or_follows_inner_symlinks(
        self,
    ):
        base = time.time() - 1000
        r1 = self._install_at(base + 10)
        outside = self.root / "outside-precious"
        outside.mkdir()
        sentinel = outside / "keep.txt"
        sentinel.write_text("do-not-delete")
        # Plant a symlink inside r1 pointing outside, plus a foreign dir & symlink under releases/.
        (r1 / "escape-link").symlink_to(outside)
        os.utime(r1, (base + 10, base + 10))
        foreign = self.releases / "custom-user-notes"
        foreign.mkdir()
        (foreign / "note.txt").write_text("user data")
        rel_symlink = self.releases / "000000000000-symlinked"
        rel_symlink.symlink_to(outside)

        r2 = self._install_at(base + 20)
        r3 = self._install_at(base + 30)

        self.assertFalse(r1.exists())
        self.assertTrue(r2.is_dir())
        self.assertTrue(r3.is_dir())
        # Outside target, foreign dir, and top-level symlink must be completely intact!
        self.assertEqual(sentinel.read_text(), "do-not-delete")
        self.assertEqual((foreign / "note.txt").read_text(), "user data")
        self.assertTrue(rel_symlink.is_symlink())

    def test_prunes_legacy_pre_use_lock_release_when_idle(self):
        base = time.time() - 1000
        r1 = self._install_at(base + 10)
        # Simulate a legacy release from before .install-use.lock existed.
        (r1 / install_ownership.USE_LOCK).unlink()
        (r1 / "venv-tui").mkdir()
        (r1 / "venv-tui" / "dummy.bin").write_bytes(b"x" * 1024)
        os.utime(r1, (base + 10, base + 10))

        r2 = self._install_at(base + 20)
        r3 = self._install_at(base + 30)
        self.assertFalse(r1.exists())
        self.assertTrue(r2.is_dir())
        self.assertTrue(r3.is_dir())

    def test_rollback_check_activate_toggle_and_refusals(self):
        import fcntl

        base = time.time() - 1000
        with patch.dict(os.environ, {"HOME": str(self.home), "OC_BOX_CONTAINER": "0"}):
            r1 = self._install_at(base + 10)
            # Only 1 release installed -> rollback refuses cleanly.
            with (
                patch.object(updater, "_regular_user", return_value=True),
                self.assertRaisesRegex(
                    updater.UpdateError, "No previous installed oc-box release"
                ),
            ):
                updater.rollback(r1)

            r2 = self._install_at(base + 20)
            b1 = json.loads((r1 / "build-info.json").read_text())
            b2 = json.loads((r2 / "build-info.json").read_text())
            b1["version"] = "1.9.100.dev0+g1111111"
            b2["version"] = "1.9.101.dev0+g2222222"
            (r1 / "build-info.json").write_text(json.dumps(b1) + "\n")
            (r2 / "build-info.json").write_text(json.dumps(b2) + "\n")
            os.utime(r1, (base + 10, base + 10))
            os.utime(r1 / "build-info.json", (base + 10, base + 10))
            os.utime(r2, (base + 20, base + 20))
            os.utime(r2 / "build-info.json", (base + 20, base + 20))

            # --rollback --check is strictly read-only (does not switch `current` or create .install.lock).
            install_lock = self.home / ".local/share/oc-box/.install.lock"
            if install_lock.exists():
                install_lock.unlink()
            out = io.StringIO()
            with (
                patch.object(updater, "_regular_user", return_value=True),
                contextlib.redirect_stdout(out),
            ):
                self.assertIsNone(updater.rollback(r2, check=True))
            self.assertIn(
                "Rollback target: 1.9.100.dev0+g1111111 (check only).", out.getvalue()
            )
            self.assertEqual((self.home / ".local/share/oc-box/current").resolve(), r2)
            self.assertFalse(install_lock.exists())

            # Real offline rollback switches `current`, launcher, manuals, completion, and keeps r2.
            (r1 / "docs/oc-box.1").write_text("MAN_R1")
            (r1 / "docs/oc-box.info").write_text("INFO_R1")
            (r1 / "completions/oc-box").write_text("# COMP_R1\n")
            out = io.StringIO()
            with (
                patch.object(updater, "_regular_user", return_value=True),
                patch.dict(os.environ, {"XDG_CONFIG_HOME": str(self.home / ".config")}),
                contextlib.redirect_stdout(out),
            ):
                chosen = updater.rollback(r2)
            self.assertEqual(chosen, r1)
            self.assertEqual((self.home / ".local/share/oc-box/current").resolve(), r1)
            self.assertIn(
                str(r1 / "oc_box.py"), (self.home / ".local/bin/oc-box").read_text()
            )
            self.assertEqual(
                (self.home / ".local/share/man/man1/oc-box.1").read_text(), "MAN_R1"
            )
            self.assertEqual(
                (self.home / ".local/share/info/oc-box.info").read_text(), "INFO_R1"
            )
            self.assertEqual(
                (
                    self.home / ".local/share/bash-completion/completions/oc-box"
                ).read_text(),
                "# COMP_R1\n",
            )
            self.assertTrue(r2.is_dir())
            self.assertIn("Rolled back oc-box to 1.9.100.dev0+g1111111", out.getvalue())
            self.assertIn("install receipt", out.getvalue())

            # Running rollback again from r1 toggles cleanly back to r2!
            out = io.StringIO()
            with (
                patch.object(updater, "_regular_user", return_value=True),
                patch.dict(os.environ, {"XDG_CONFIG_HOME": str(self.home / ".config")}),
                contextlib.redirect_stdout(out),
            ):
                back = updater.rollback(r1)
            self.assertEqual(back, r2)
            self.assertEqual((self.home / ".local/share/oc-box/current").resolve(), r2)

            # Planted symlink in candidate docs or PROGRAM_FILES refuses rollback cleanly!
            outside = self.root / "outside-doc"
            outside.write_text("SECRET")
            (r1 / "docs/oc-box.1").unlink()
            (r1 / "docs/oc-box.1").symlink_to(outside)
            with (
                patch.object(updater, "_regular_user", return_value=True),
                self.assertRaisesRegex(
                    updater.UpdateError, "No previous installed oc-box release"
                ),
            ):
                updater.rollback(r2)
            (r1 / "docs/oc-box.1").unlink()
            (r1 / "docs/oc-box.1").write_text("MAN_R1")

            (r1 / "updater.py").unlink()
            (r1 / "updater.py").symlink_to(outside)
            with (
                patch.object(updater, "_regular_user", return_value=True),
                self.assertRaisesRegex(
                    updater.UpdateError, "No previous installed oc-box release"
                ),
            ):
                updater.rollback(r2)
            (r1 / "updater.py").unlink()
            (r1 / "updater.py").write_text("# restored\n")

            # Non-active launcher (r1 when r2 is active) refuses rollback.
            with (
                patch.object(updater, "_regular_user", return_value=True),
                self.assertRaisesRegex(updater.UpdateError, "not the active launcher"),
            ):
                updater.rollback(r1)

            # UPGRADE_LOCK contention refuses rollback cleanly.
            upgrade_lock = (
                self.home / ".local/share/oc-box" / install_ownership.UPGRADE_LOCK
            )
            with upgrade_lock.open("a+") as held:
                fcntl.flock(held.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                with (
                    patch.object(updater, "_regular_user", return_value=True),
                    self.assertRaisesRegex(updater.UpdateError, "in progress"),
                ):
                    updater.rollback(r2)

            # Source checkout, container, root & package-managed installs refuse rollback cleanly.
            with (
                patch.object(updater, "_regular_user", return_value=True),
                self.assertRaisesRegex(
                    updater.UpdateError, "active GitHub installation"
                ),
            ):
                updater.rollback(REPO_ROOT)

            with (
                patch.dict(os.environ, {"OC_BOX_CONTAINER": "1"}),
                self.assertRaisesRegex(updater.UpdateError, "container cannot update"),
            ):
                updater.rollback(r2)

            with (
                patch.object(updater, "_regular_user", return_value=False),
                self.assertRaisesRegex(updater.UpdateError, "regular user"),
            ):
                updater.rollback(r2)

            with (
                patch.object(updater, "package_managed", return_value=True),
                self.assertRaisesRegex(updater.UpdateError, "package manager"),
            ):
                updater.rollback(r2)

    def test_pruning_security_guards_and_legacy_proc_fail_closed(self):

        probe = self.root / "rmtree-probe"
        probe.mkdir()
        (probe / "file.txt").write_text("x")
        fd = os.open(probe, installation._OPEN_DIR_FLAGS)
        try:
            dev = os.fstat(fd).st_dev
            uid = os.geteuid()
            with self.assertRaisesRegex(OSError, "foreign-owned"):
                installation._rmtree_dir_fd(fd, root_dev=dev, uid=uid + 1)
            with self.assertRaisesRegex(OSError, "filesystem boundary"):
                installation._rmtree_dir_fd(fd, root_dev=dev + 1, uid=uid)
            with self.assertRaisesRegex(OSError, "recursion depth"):
                installation._rmtree_dir_fd(fd, root_dev=dev, uid=uid, depth=65)
        finally:
            os.close(fd)
        self.assertTrue((probe / "file.txt").is_file())

        target = Path("/tmp/oc-box-fake-legacy")
        with patch.object(installation.os, "listdir", return_value=[]):
            self.assertTrue(
                installation._legacy_release_in_use(target, uid=os.geteuid())
            )
        with patch.object(installation.os, "listdir", side_effect=OSError("no proc")):
            self.assertTrue(
                installation._legacy_release_in_use(target, uid=os.geteuid())
            )
        my_pid = str(os.getpid())
        with (
            patch.object(installation.os, "listdir", return_value=[my_pid, "999999"]),
            patch.object(
                installation.os,
                "stat",
                return_value=os.stat_result(
                    (0o40555, 1, 1, 1, os.geteuid(), 0, 0, 0, 0, 0)
                ),
            ),
            patch("builtins.open", side_effect=PermissionError("denied")),
        ):
            self.assertTrue(
                installation._legacy_release_in_use(target, uid=os.geteuid())
            )

        base = time.time() - 1000
        r1 = self._install_at(base + 10)
        os.link(r1 / install_ownership.USE_LOCK, r1 / "hardlink-use.lock")
        os.utime(r1, (base + 10, base + 10))
        r2 = self._install_at(base + 20)
        r3 = self._install_at(base + 30)
        self.assertTrue(r1.is_dir())
        (r1 / "hardlink-use.lock").unlink()

    def test_cli_rollback_flag_scoping_and_mutual_exclusivity(self):

        for argv in (
            ["--rollback"],
            ["start", "--rollback"],
            ["sync", "--rollback"],
            ["credentials", "--rollback"],
            ["upgrade", "--rollback", "--force"],
            ["upgrade", "--rollback", "--devel"],
            ["upgrade", "--rollback", "--stable"],
            ["upgrade", "--rollback", "--vault"],
            ["upgrade", "--rollback", "--tui"],
            ["upgrade", "--rollback", "--auto-update", "off"],
        ):
            with self.subTest(argv=argv):
                with self.assertRaises(box.BoxError):
                    box.main(argv)

        with (
            patch.dict(os.environ, {"OC_BOX_CONTAINER": "0"}),
            patch.object(box.os, "geteuid", return_value=1000),
            patch.object(updater, "rollback", return_value=None) as rb,
        ):
            self.assertEqual(box.main(["upgrade", "--rollback", "--check"]), 0)
        rb.assert_called_once_with(box.APP, check=True)

    def test_explicit_prune_check_execute_in_use_rollback_and_refusals(self):
        import fcntl

        base = time.time() - 1000
        target = self.home / ".local/share/oc-box"
        with patch.dict(os.environ, {"HOME": str(self.home), "OC_BOX_CONTAINER": "0"}):
            # Single active release: --prune --check and --prune are clean no-ops.
            r1 = self._install_at(base + 10)
            out = io.StringIO()
            with (
                patch.object(updater, "_regular_user", return_value=True),
                contextlib.redirect_stdout(out),
            ):
                summary = updater.prune(r1, check=True)
            self.assertEqual(summary, {"removed": 0, "in_use": 0, "skipped": 0})
            self.assertIn("No unused old oc-box releases to prune", out.getvalue())

            out = io.StringIO()
            with (
                patch.object(updater, "_regular_user", return_value=True),
                contextlib.redirect_stdout(out),
            ):
                summary = updater.prune(r1)
            self.assertEqual(summary, {"removed": 0, "in_use": 0, "skipped": 0})
            self.assertIn("No unused old oc-box releases were removed.", out.getvalue())
            self.assertNotIn("--rollback", out.getvalue())
            self.assertTrue(r1.is_dir())

            # Install a minimal --no-studio r2: r1 (with Studio) stays retained for rollback.
            # Keep r2's files and locks unmodified so review_installation(r2) stays valid.
            with contextlib.redirect_stdout(io.StringIO()):
                r2 = installation.install(
                    REPO_ROOT, self.home, with_studio=False, remember_features=True
                )
            self.assertTrue((r1 / "web_studio_attach.py").is_file())
            self.assertFalse((r2 / "web_studio_attach.py").exists())

            # Seed protected user state + unrelated release-dir entries that prune must never touch.
            vault_file = target / "credentials/vault.json"
            vault_file.parent.mkdir(parents=True)
            vault_file.write_text('{"synthetic":"vault"}\n')
            ca_file = target / "web-tls/studio-ca/ca.pem"
            ca_file.parent.mkdir(parents=True)
            ca_file.write_text("-----BEGIN CERTIFICATE-----\n")
            foreign = self.releases / "user-notes"
            foreign.mkdir()
            (foreign / "keep.txt").write_text("precious")
            outside = self.root / "outside-target"
            outside.mkdir()
            rel_link = self.releases / "symlinked-dir"
            rel_link.symlink_to(outside)

            # While r1 is held by a live shared USE_LOCK, --prune --check (via /proc/locks,
            # taking ZERO locks) and --prune both keep it.
            install_lock = target / ".install.lock"
            upgrade_lock = target / install_ownership.UPGRADE_LOCK
            before_lock_stamps = (install_lock.lstat(), upgrade_lock.lstat())
            with install_ownership.installed_runtime_use(r1):
                out = io.StringIO()
                with (
                    patch.object(updater, "_regular_user", return_value=True),
                    contextlib.redirect_stdout(out),
                ):
                    summary = updater.prune(r2, check=True)
                self.assertEqual(summary, {"removed": 0, "in_use": 1, "skipped": 0})
                self.assertIn("In-use old oc-box release(s)", out.getvalue())
                self.assertEqual(
                    (install_lock.lstat(), upgrade_lock.lstat()), before_lock_stamps
                )

                out = io.StringIO()
                with (
                    patch.object(updater, "_regular_user", return_value=True),
                    contextlib.redirect_stdout(out),
                ):
                    summary = updater.prune(r2)
                self.assertEqual(summary, {"removed": 0, "in_use": 1, "skipped": 0})
                self.assertIn(
                    "Kept 1 old oc-box release(s) still in use", out.getvalue()
                )
                self.assertTrue(r1.is_dir())

            # Once r1 exits, --prune --check previews removal without mutating disk or locks.
            out = io.StringIO()
            with (
                patch.object(updater, "_regular_user", return_value=True),
                contextlib.redirect_stdout(out),
            ):
                summary = updater.prune(r2, check=True)
            self.assertEqual(summary, {"removed": 1, "in_use": 0, "skipped": 0})
            self.assertIn("Prunable unused old oc-box release(s): 1", out.getvalue())
            self.assertTrue(r1.is_dir())
            self.assertEqual(
                (install_lock.lstat(), upgrade_lock.lstat()), before_lock_stamps
            )

            # Real --prune removes r1 (reclaiming old Studio files) while keeping r2 & all user state intact.
            out = io.StringIO()
            with (
                patch.object(updater, "_regular_user", return_value=True),
                contextlib.redirect_stdout(out),
            ):
                summary = updater.prune(r2)
            self.assertEqual(summary, {"removed": 1, "in_use": 0, "skipped": 0})
            self.assertIn("Removed 1 unused old oc-box release(s).", out.getvalue())
            self.assertIn("oc-box upgrade --rollback", out.getvalue())
            self.assertFalse(r1.exists())
            self.assertTrue(r2.is_dir())
            self.assertEqual((target / "current").resolve(), r2)
            self.assertEqual(vault_file.read_text(), '{"synthetic":"vault"}\n')
            self.assertTrue(ca_file.is_file())
            self.assertTrue((target / "update-features.json").is_file())
            self.assertEqual((foreign / "keep.txt").read_text(), "precious")
            self.assertTrue(rel_link.is_symlink())
            # Ownership verification on r2 stays completely valid after pruning!
            self.assertEqual(
                install_ownership.review_installation(r2, home=self.home).release, r2
            )
            # Offline rollback now refuses cleanly because no previous release remains.
            with (
                patch.object(updater, "_regular_user", return_value=True),
                self.assertRaisesRegex(
                    updater.UpdateError, "No previous installed oc-box release"
                ),
            ):
                updater.rollback(r2)

            # Mixed removed=1, in_use=1: when an old release stays in use, do NOT claim
            # offline --rollback is unavailable!
            os.utime(r2, (base + 20, base + 20))
            os.utime(r2 / "build-info.json", (base + 20, base + 20))
            r2_idle = self._install_at(base + 25)
            with install_ownership.installed_runtime_use(r2):
                r3 = self._install_at(base + 30)
                out = io.StringIO()
                with (
                    patch.object(updater, "_regular_user", return_value=True),
                    contextlib.redirect_stdout(out),
                ):
                    summary = updater.prune(r3)
                self.assertEqual(summary, {"removed": 1, "in_use": 1, "skipped": 0})
                self.assertFalse(r2_idle.exists())
                self.assertTrue(r2.is_dir())
                self.assertNotIn("rollback' is unavailable", out.getvalue())

            # Hardlinked, symlinked, FIFO, or directory USE_LOCK on an inactive release
            # are reported as skipped (fail-closed, never hang or delete).
            for kind in ("hardlink", "symlink", "fifo", "dir"):
                with self.subTest(kind=kind):
                    use_path = r2 / install_ownership.USE_LOCK
                    orig = use_path.read_bytes()
                    if kind == "hardlink":
                        os.link(use_path, r2 / "hardlink-use.lock")
                    elif kind == "symlink":
                        use_path.unlink()
                        use_path.symlink_to(outside)
                    elif kind == "fifo":
                        use_path.unlink()
                        os.mkfifo(use_path, 0o600)
                    elif kind == "dir":
                        use_path.unlink()
                        use_path.mkdir(mode=0o700)
                    try:
                        for check in (True, False):
                            out = io.StringIO()
                            with (
                                patch.object(
                                    updater, "_regular_user", return_value=True
                                ),
                                contextlib.redirect_stdout(out),
                            ):
                                summary = updater.prune(r3, check=check)
                            self.assertEqual(
                                summary, {"removed": 0, "in_use": 0, "skipped": 1}
                            )
                            self.assertTrue(r2.is_dir())
                    finally:
                        if kind == "hardlink":
                            (r2 / "hardlink-use.lock").unlink()
                        else:
                            if kind == "dir":
                                use_path.rmdir()
                            else:
                                use_path.unlink()
                            installation.atomic_file(use_path, orig, 0o600)

            # --prune --check never creates absent lock files.
            install_lock.unlink(missing_ok=True)
            upgrade_lock.unlink(missing_ok=True)
            with (
                patch.object(updater, "_regular_user", return_value=True),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                summary = updater.prune(r3, check=True)
            self.assertEqual(summary, {"removed": 1, "in_use": 0, "skipped": 0})
            self.assertFalse(install_lock.exists())
            self.assertFalse(upgrade_lock.exists())

            # Symlinked .install.lock must raise a fixed message (never leak host path).
            install_lock.symlink_to(outside)
            try:
                with (
                    patch.object(updater, "_regular_user", return_value=True),
                    self.assertRaisesRegex(
                        updater.UpdateError,
                        "installation lock is unavailable or unsafe",
                    ) as caught,
                ):
                    updater.prune(r3)
                self.assertNotIn(str(self.home), str(caught.exception))
            finally:
                install_lock.unlink()

            # Non-active launcher, UPGRADE_LOCK contention, source checkout, container, root, package-managed refuse.
            with (
                patch.object(updater, "_regular_user", return_value=True),
                self.assertRaisesRegex(updater.UpdateError, "not the active launcher"),
            ):
                updater.prune(r2)

            upgrade_lock = target / install_ownership.UPGRADE_LOCK
            with upgrade_lock.open("a+") as held:
                fcntl.flock(held.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                with (
                    patch.object(updater, "_regular_user", return_value=True),
                    self.assertRaisesRegex(updater.UpdateError, "in progress"),
                ):
                    updater.prune(r3)

            with (
                patch.object(updater, "_regular_user", return_value=True),
                self.assertRaisesRegex(
                    updater.UpdateError, "active GitHub installation"
                ),
            ):
                updater.prune(REPO_ROOT)

            with (
                patch.dict(os.environ, {"OC_BOX_CONTAINER": "1"}),
                self.assertRaisesRegex(updater.UpdateError, "container cannot update"),
            ):
                updater.prune(r3)

            with (
                patch.object(updater, "_regular_user", return_value=False),
                self.assertRaisesRegex(updater.UpdateError, "regular user"),
            ):
                updater.prune(r3)

            with (
                patch.object(updater, "package_managed", return_value=True),
                self.assertRaisesRegex(updater.UpdateError, "GitHub installations"),
            ):
                updater.prune(r3)

    def test_cli_prune_flag_scoping_abbreviations_and_mutual_exclusivity(self):

        for argv in (
            ["--prune"],
            ["start", "--prune"],
            ["create", "--prune"],
            ["sync", "--prune"],
            ["credentials", "--prune"],
            ["status", "--prune"],
            ["upgrade", "--prune", "--force"],
            ["upgrade", "--prune", "--rollback"],
            ["upgrade", "--prune", "--devel"],
            ["upgrade", "--prune", "--stable"],
            ["upgrade", "--prune", "--vault"],
            ["upgrade", "--prune", "--without-vault"],
            ["upgrade", "--prune", "--tui"],
            ["upgrade", "--prune", "--without-tui"],
            ["upgrade", "--prune", "--studio"],
            ["upgrade", "--prune", "--without-studio"],
            ["upgrade", "--prune", "--auto-update", "off"],
            ["upgrade", "--prune", "--auto-update", "on"],
        ):
            with self.subTest(argv=argv):
                with self.assertRaises(box.BoxError):
                    box.main(argv)

        for dedicated in ("web", "tui", "doctor", "backup", "restore"):
            with (
                self.subTest(dedicated=dedicated),
                contextlib.redirect_stderr(io.StringIO()),
                self.assertRaises(SystemExit),
            ):
                box.main([dedicated, "--prune"])

        # Existing --pro / --pri abbreviations remain unambiguous alongside --pru (--prune).
        self.assertEqual(
            box.parser().parse_args(["status", "--pro", "/tmp/demo"]).project,
            Path("/tmp/demo"),
        )
        self.assertTrue(
            box.parser().parse_args(["repair", "--pri"]).repair_private_home
        )
        self.assertTrue(box.parser().parse_args(["upgrade", "--pru"]).upgrade_prune)

        for check_flag in ([], ["--check"]):
            with (
                self.subTest(check_flag=check_flag),
                patch.dict(os.environ, {"OC_BOX_CONTAINER": "0"}),
                patch.object(box.os, "geteuid", return_value=1000),
                patch.object(updater, "prune", return_value=None) as pr,
            ):
                self.assertEqual(box.main(["upgrade", "--prune", *check_flag]), 0)
            pr.assert_called_once_with(box.APP, check=bool(check_flag))


if __name__ == "__main__":
    unittest.main()
