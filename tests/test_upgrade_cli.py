"""Published-channel CLI routing; no real downloads, installs or workspaces."""

import contextlib
import io
import os
import unittest
from unittest.mock import patch

from oc_box import oc_box as box, updater


class UpgradeCliTests(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.dict(os.environ, {"OC_BOX_CONTAINER": "0"}))
        stack.enter_context(patch.object(os, "geteuid", return_value=1000))
        self.upgrade = stack.enter_context(patch.object(updater, "upgrade"))
        self.settings = stack.enter_context(patch.object(updater, "update_settings"))
        self.packaged = stack.enter_context(
            patch.object(updater, "package_managed", return_value=False)
        )
        self.message = stack.enter_context(
            patch.object(
                updater, "package_upgrade_message", return_value="Owner guidance."
            )
        )

    def test_selectors_default_none_and_are_mutually_exclusive(self):
        self.assertIsNone(box.parser().parse_args(["upgrade"]).update_channel)
        for channel in ("stable", "devel"):
            self.assertEqual(
                box.parser().parse_args(["upgrade", "--" + channel]).update_channel,
                channel,
            )
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            box.main(["upgrade", "--stable", "--devel"])
        self.upgrade.assert_not_called()

    def test_preview_and_channel_route_for_github_and_package_owners(self):
        for packaged in (False, True):
            for channel in (None, "stable", "devel"):
                for check in (False, True):
                    with self.subTest(packaged=packaged, channel=channel, check=check):
                        self.packaged.return_value = packaged
                        args = ["upgrade"]
                        if channel:
                            args.append("--" + channel)
                        if check:
                            args.append("--check")
                        self.assertEqual(box.main(args), 0)
                        self.upgrade.assert_called_once_with(
                            box.APP,
                            check=check,
                            channel=channel,
                            with_vault=False,
                            with_tui=False,
                        )
                        self.upgrade.reset_mock()
        self.settings.assert_not_called()
        self.message.assert_not_called()

    def test_channel_flags_cannot_change_workspace_or_informational_commands(self):
        for channel in ("--stable", "--devel", "--force"):
            for args in ([], ["start"], ["stop"], ["reset"], ["status"], ["--version"]):
                with self.subTest(args=args, channel=channel):
                    with self.assertRaisesRegex(box.BoxError, "only to upgrade"):
                        box.main([*args, channel])
            with self.assertRaisesRegex(box.BoxError, "Credentials accepts only"):
                box.main(["credentials", channel])
            for command in ("tui", "share", "web", "doctor", "backup", "restore"):
                with self.subTest(command=command, channel=channel):
                    with (
                        contextlib.redirect_stderr(io.StringIO()),
                        self.assertRaises(SystemExit),
                    ):
                        box.main([command, channel])
        self.upgrade.assert_not_called()
        self.settings.assert_not_called()

    def test_autoupdate_options_cannot_be_combined_with_preview_or_channel(self):
        for value in ("on", "off"):
            for extra in (
                "--check",
                "--force",
                "--stable",
                "--devel",
                "--vault",
                "--without-vault",
                "--tui",
                "--without-tui",
                "--studio",
                "--without-studio",
            ):
                with self.assertRaisesRegex(box.BoxError, "cannot be combined"):
                    box.main(["upgrade", "--auto-update", value, extra])
        self.packaged.assert_not_called()
        self.settings.assert_not_called()
        self.upgrade.assert_not_called()

    def test_studio_and_without_flags_route_and_enforce_mutual_exclusion(self):
        for pair in (
            ("--vault", "--without-vault"),
            ("--tui", "--without-tui"),
            ("--studio", "--without-studio"),
        ):
            with (
                self.subTest(pair=pair),
                contextlib.redirect_stderr(io.StringIO()),
                self.assertRaises(SystemExit),
            ):
                box.main(["upgrade", *pair])
        self.assertEqual(
            box.main(
                [
                    "upgrade",
                    "--devel",
                    "--without-studio",
                    "--without-tui",
                    "--vault",
                ]
            ),
            0,
        )
        self.upgrade.assert_called_once_with(
            box.APP,
            check=False,
            channel="devel",
            with_vault=True,
            with_tui=False,
            without_tui=True,
            without_studio=True,
        )
        self.upgrade.reset_mock()
        self.assertEqual(box.main(["upgrade", "--studio", "--without-vault"]), 0)
        self.upgrade.assert_called_once_with(
            box.APP,
            check=False,
            channel=None,
            with_vault=False,
            with_tui=False,
            with_studio=True,
            without_vault=True,
        )
        self.upgrade.reset_mock()
        for flag in (
            "--studio",
            "--without-studio",
            "--without-tui",
            "--without-vault",
        ):
            with self.subTest(flag=flag):
                for args in (
                    [],
                    ["start"],
                    ["stop"],
                    ["reset"],
                    ["status"],
                    ["--version"],
                    ["credentials"],
                ):
                    with self.assertRaisesRegex(box.BoxError, "only to upgrade"):
                        box.main([*args, flag])
                with self.assertRaisesRegex(
                    box.BoxError, "Unsupported option for 'create'"
                ):
                    box.main(["create", flag])
                for dedicated in ("web", "tui", "doctor", "backup", "restore"):
                    with (
                        contextlib.redirect_stderr(io.StringIO()),
                        self.assertRaises(SystemExit),
                    ):
                        box.main([dedicated, flag])
                with self.assertRaisesRegex(box.BoxError, "cannot be combined"):
                    box.main(["upgrade", "--rollback", flag])
        # Historical --w shorthand for --workspace remains unambiguous alongside --without-*.
        self.assertEqual(
            box.parser().parse_args(["status", "--w", "abc123"]).workspace, "abc123"
        )
        self.assertEqual(
            box.parser().parse_args(["status", "--w=abc123"]).workspace, "abc123"
        )
        self.upgrade.assert_not_called()

    def test_force_routes_only_explicit_verified_reinstall_requests(self):
        with (
            patch.object(box, "find_workspace") as workspace,
            self.assertRaisesRegex(box.BoxError, "--check and --force"),
        ):
            box.main(["upgrade", "--force", "--check"])
        workspace.assert_not_called()
        self.upgrade.assert_not_called()
        self.assertEqual(box.main(["upgrade", "--force", "--devel", "--vault"]), 0)
        self.upgrade.assert_called_once_with(
            box.APP,
            check=False,
            channel="devel",
            with_vault=True,
            with_tui=False,
            force=True,
        )

    def test_channel_selectors_refuse_unrelated_workspace_options(self):
        for channel in ("--stable", "--devel"):
            for options in (
                ["--project", "/tmp/example-project"],
                ["--workspace", "example-id"],
                ["--new"],
                ["--status"],
                ["--no-vault"],
                ["--maintenance"],
            ):
                with self.subTest(channel=channel, options=options):
                    with self.assertRaises(box.BoxError):
                        box.main(["upgrade", channel, *options])
        self.packaged.assert_not_called()
        self.settings.assert_not_called()
        self.upgrade.assert_not_called()

    def test_ambiguous_package_owner_refusal_never_falls_back_to_github(self):
        self.packaged.return_value = True
        self.upgrade.side_effect = updater.UpdateError("Package owner is ambiguous.")
        with self.assertRaisesRegex(box.BoxError, "Package owner is ambiguous"):
            box.main(["upgrade", "--stable"])
        self.upgrade.assert_called_once_with(
            box.APP, check=False, channel="stable", with_vault=False, with_tui=False
        )
        self.settings.assert_not_called()
        self.message.assert_not_called()

    def test_root_and_container_refuse_before_owner_detection(self):
        for container, uid, message in (
            ("1", 1000, "on the host"),
            ("0", 0, "without sudo"),
        ):
            for args in (
                ["upgrade"],
                ["upgrade", "--devel"],
                ["upgrade", "--check", "--stable"],
                ["upgrade", "--devel", "--vault", "--tui"],
                ["upgrade", "--auto-update", "off"],
            ):
                with self.subTest(container=container, uid=uid, args=args):
                    with (
                        patch.dict(os.environ, {"OC_BOX_CONTAINER": container}),
                        patch.object(os, "geteuid", return_value=uid),
                        self.assertRaisesRegex(box.BoxError, message),
                    ):
                        box.main(args)
        self.packaged.assert_not_called()
        self.settings.assert_not_called()
        self.upgrade.assert_not_called()

    def test_package_autoupdate_does_not_change_github_preferences(self):
        self.packaged.return_value = True
        with self.assertRaisesRegex(box.BoxError, "cannot manage a Python-package"):
            box.main(["upgrade", "--auto-update", "on"])
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(box.main(["upgrade", "--auto-update", "off"]), 0)
        self.assertEqual(output.getvalue(), "Owner guidance.\n")
        self.settings.assert_not_called()
        self.upgrade.assert_not_called()

    def test_github_autoupdate_still_routes_and_owner_refusals_propagate(self):
        for value in ("on", "off"):
            self.assertEqual(box.main(["upgrade", "--auto-update", value]), 0)
            self.settings.assert_called_once_with(value == "on")
            self.settings.reset_mock()
        self.upgrade.side_effect = updater.UpdateError(
            "Editable source: update checkout."
        )
        with self.assertRaisesRegex(box.BoxError, "Editable source"):
            box.main(["upgrade", "--devel"])


if __name__ == "__main__":
    unittest.main()
