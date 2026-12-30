"""After a rollback, refusals name the cause and a command that works there."""

import contextlib
import io
import json
import os
from pathlib import Path
import re
import shlex
import tempfile
import unittest
from unittest.mock import patch

from oc_box import install_ownership, installation, oc_box as box, updater
from oc_box import uninstall_plan, uninstall_review, update_channels


REPO_ROOT = Path(__file__).resolve().parents[1]
OLD_DEVEL = "2.1.800.dev0+g1111111"
OLD_STABLE = "2.0.300+g1111111"
NEW = "2.1.900.dev0+g2222222"
OLD_COMMIT = "1" * 40


class RollbackRecoveryTests(unittest.TestCase):
    def setUp(self):
        for context in (
            patch.object(updater, "editable_source_root", return_value=None),
            patch.object(updater, "_regular_user", return_value=True),
            patch.object(updater, "package_managed", return_value=False),
            patch.object(updater.dependencies, "require"),
            patch.object(installation.shutil, "which", return_value=None),
        ):
            context.start()
            self.addCleanup(context.stop)

    @contextlib.contextmanager
    def installed(self, restored=OLD_DEVEL, *, saved=None):
        """Two real installations of this source in a private home."""
        with tempfile.TemporaryDirectory(prefix="oc-box-rollback-") as temporary:
            home = Path(temporary) / "home"
            home.mkdir()
            environment = {
                "HOME": str(home),
                "XDG_CONFIG_HOME": str(home / ".config"),
                "OC_BOX_CONTAINER": "0",
            }
            with patch.dict(os.environ, environment):
                releases = []
                for version, commit in ((restored, OLD_COMMIT), (NEW, "2" * 40)):
                    build = {"version": version, "commit": commit, "dirty": False}
                    with (
                        patch.object(
                            installation, "get_version_info", return_value=build
                        ),
                        contextlib.redirect_stdout(io.StringIO()),
                    ):
                        releases.append(installation.install(REPO_ROOT, home))
                if saved:
                    update_channels.remember_channel(saved)
                yield home, *releases

    def rollback(self, release, **kwargs):
        with contextlib.redirect_stdout(io.StringIO()) as output:
            updater.rollback(release, **kwargs)
        return output.getvalue()

    def command(self, output):
        found = re.search(r"(?:run:|run) '?(oc-box upgrade[^'\n]*)", output)
        self.assertIsNotNone(found, output)
        return found[1]

    def reaches_install(self, release, command, *, latest):
        """Run the command through the real CLI and updater up to the download."""

        class Downloading(Exception):
            pass

        build = json.loads((release / "build-info.json").read_text())

        def git(arguments, work, **kwargs):
            if arguments[0] == "ls-remote":
                own = arguments[3] == "refs/tags/v" + build["version"].split("+")[0]
                return (OLD_COMMIT if own else "3" * 40) + "\t" + arguments[3]
            raise Downloading

        with patch.object(updater, "upgrade", return_value=None) as parsed:
            with (
                patch.object(box.os, "geteuid", return_value=1000),
                patch.dict(os.environ, {"OC_BOX_CONTAINER": "0"}),
            ):
                self.assertEqual(box.main(shlex.split(command)[1:]), 0)
        options = {
            name: value
            for name, value in parsed.call_args.kwargs.items()
            if name in ("channel", "force") and value
        }
        releases = {
            channel: {"version": version, "tag": "v" + version}
            for channel, version in latest.items()
        }
        with (
            patch.object(updater, "available_releases", return_value=releases),
            patch.object(updater, "git", side_effect=git),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            try:
                updater.upgrade(release, **options)
            except Downloading:
                return True
        return False

    def test_rollback_prints_a_command_that_installs_from_that_state(self):
        # The last column: a plain 'oc-box upgrade' is already enough.
        for restored, saved, expected, switch, plain in (
            (OLD_DEVEL, "stable", "--devel", "from stable to devel", False),
            (OLD_DEVEL, "devel", "--devel", None, False),
            (OLD_STABLE, "devel", "--stable", "from devel to stable", True),
            (OLD_STABLE, "stable", "--stable", None, False),
        ):
            with (
                self.subTest(restored=restored, saved=saved),
                self.installed(restored, saved=saved) as (home, old, new),
            ):
                command = "oc-box upgrade " + expected + " --force"
                preview = self.rollback(new, check=True)
                self.assertEqual(self.command(preview), command)
                self.assertIn("uninstall and automatic updates", preview.lower())
                self.assertEqual((home / ".local/share/oc-box/current").resolve(), new)

                output = self.rollback(new)
                self.assertEqual(self.command(output), command)
                self.assertIn("Uninstall and automatic updates are paused", output)
                for text in (preview, output):
                    if switch:
                        self.assertIn("switches your update channel " + switch, text)
                    else:
                        self.assertNotIn("update channel", text)

                latest = {"stable": "2.0.300", "devel": "2.1.800.dev0"}
                self.assertTrue(self.reaches_install(old, command, latest=latest))
                # Otherwise already the latest, or ahead of the saved channel.
                self.assertEqual(
                    self.reaches_install(old, "oc-box upgrade", latest=latest), plain
                )

    def test_restored_release_is_offered_only_the_options_it_has(self):
        for signature, expected in (
            ("root, *, check=False, channel=None", "oc-box upgrade --devel"),
            ("root, *, check=False", "oc-box upgrade"),
        ):
            with (
                self.subTest(signature=signature),
                self.installed() as (_home, old, new),
            ):
                (old / "updater.py").write_text(f"def upgrade({signature}):\n")
                self.assertEqual(self.command(self.rollback(new)), expected)

    def assert_uninstall_explains(self, home, release, command):
        with self.assertRaisesRegex(
            install_ownership.OwnershipError, "no longer matches its inventory"
        ):
            install_ownership.review_installation(release, home=home)
        snapshot = uninstall_plan.prepare_review(
            uninstall_review.UninstallRequest(full=False, dry_run=True),
            release,
            home=home,
        )
        self.assertIsNone(snapshot.installation)
        self.assertEqual(snapshot.items, ())
        text = snapshot.render()
        self.assertIn("Blockers (nothing may be removed)", text)
        self.assertIn("oc-box upgrade --rollback", text)
        self.assertIn(f"Run '{command}', then uninstall again.", text)

    def test_uninstall_and_automatic_update_name_the_cause_and_command(self):
        with self.installed(saved="stable") as (home, old, new):
            self.rollback(new)
            self.assert_uninstall_explains(home, old, "oc-box upgrade --devel --force")

            config = update_channels.config_path()
            settings = json.loads(config.read_text())
            config.write_text(json.dumps({**settings, "auto_update": True}))
            with (
                patch.object(updater, "_github_upgrade") as upgrade,
                self.assertRaises(updater.UpdateError) as refused,
            ):
                updater.automatic_upgrade(old)
            upgrade.assert_not_called()
            message = str(refused.exception)
            self.assertIn("Automatic updates are paused", message)
            self.assertIn("oc-box upgrade --rollback", message)
            self.assertIn("Run 'oc-box upgrade --devel --force' to resume", message)
            self.assertIn("from stable to devel", message)

            # A second rollback returns to the newer release, which is stale too.
            self.rollback(old)
            self.assert_uninstall_explains(home, new, "oc-box upgrade --devel --force")

    def test_other_changes_keep_the_plain_refusal(self):
        def rewrite_completion(home):
            (home / ".local/share/bash-completion/completions/oc-box").write_text("x")

        def move_link_and_back(home):
            current = home / ".local/share/oc-box/current"
            current.rename(current.with_name("aside"))
            current.with_name("aside").rename(current)

        for change in (rewrite_completion, move_link_and_back):
            with (
                self.subTest(change=change.__name__),
                self.installed() as (home, _old, new),
            ):
                change(home)
                snapshot = uninstall_plan.prepare_review(
                    uninstall_review.UninstallRequest(full=False, dry_run=True),
                    new,
                    home=home,
                )
                self.assertIsNone(snapshot.installation)
                self.assertEqual(
                    snapshot.blockers,
                    ("Automatic removal could not verify the running installation.",),
                )


if __name__ == "__main__":
    unittest.main()
