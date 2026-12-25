"""Exercise the explicit host launcher boundary for the Factory menu."""

import contextlib
import io
import json
import os
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from oc_box import oc_box as box, terminal_ui, updater, workspace_service as service


class FactoryTerminalLaunchTests(unittest.TestCase):
    def setUp(self):
        self.path = Path("/fixture/workspace.json")
        self.data = {
            "id": "1" * 32,
            "version": 2,
            "opencode_version": "2.5.1",
            "container": "synthetic-container",
            "distro": "debian",
            "home": "/home/ocbox",
            "project": "/fixture/project",
        }
        self.connection = {
            "url": "http://127.0.0.1:4141",
            "password": "synthetic-native-control-password",
            "workspace": self.data["id"],
        }

    def test_refusals_do_not_resolve_workspaces_or_probe_the_backend(self):
        for arguments in (
            ["start", "--factory"],
            ["start", "--factory", "--status"],
            ["start", "--factory", "--lifecycle-diagnostics"],
            ["start", "--factory", "--capture-preparation"],
            ["create", "--factory"],
            ["reset", "--factory"],
            ["terminal", "--factory"],
            ["--project", ".", "web", "--factory"],
        ):
            with (
                self.subTest(arguments=arguments),
                patch.dict(os.environ, {"OC_BOX_CONTAINER": "0"}),
                patch.object(os.path, "lexists", return_value=False),
                patch.object(
                    box, "_factory_foreground", return_value=len(arguments) > 2
                ),
                patch.object(box, "find_workspace") as find,
                patch.object(box, "check_backend") as backend,
                self.assertRaisesRegex(box.BoxError, "owning 'oc-box start'"),
            ):
                box.main(arguments)
            find.assert_not_called()
            backend.assert_not_called()
        with (
            contextlib.redirect_stderr(io.StringIO()),
            self.assertRaises(SystemExit) as result,
        ):
            box.main(["web", "--factory"])
        self.assertEqual(result.exception.code, 2)

    def test_no_factory_applies_only_to_start_and_excludes_factory(self):
        for arguments in (["reset", "--no-factory"], ["terminal", "--no-factory"]):
            with (
                self.subTest(arguments=arguments),
                patch.object(box, "find_workspace") as find,
                self.assertRaisesRegex(box.BoxError, "applies only to start"),
            ):
                box.main(arguments)
            find.assert_not_called()
        self.assertIsNone(box.parser().parse_args(["start"]).factory)
        with (
            contextlib.redirect_stderr(io.StringIO()),
            self.assertRaises(SystemExit),
        ):
            box.parser().parse_args(["start", "--factory", "--no-factory"])

    def test_tty_background_group_cannot_start_factory(self):
        with (
            patch("sys.stdin.isatty", return_value=True),
            patch("sys.stdout.isatty", return_value=True),
            patch.object(os, "tcgetpgrp", return_value=200),
            patch.object(os, "getpgrp", return_value=201),
        ):
            self.assertFalse(box._factory_foreground())

    def test_existing_owner_cannot_turn_start_into_factory_attachment(self):
        with (
            patch.dict(os.environ, {"OC_BOX_CONTAINER": "0"}),
            patch.object(os.path, "lexists", return_value=False),
            patch.object(box, "_factory_foreground", return_value=True),
            patch.object(box, "find_workspace", return_value=(self.path, self.data)),
            patch.object(
                box,
                "_ordinary_workspace_route",
                return_value=contextlib.nullcontext(lambda: None),
            ),
            patch.object(box, "state_root") as state,
            patch.object(box, "check_backend"),
            patch.object(box.workspace_reset, "pending", return_value=False),
            patch.object(updater, "automatic_upgrade"),
            patch.object(service, "controller_running", return_value=True),
            patch.object(service, "attach") as attach,
            patch.object(box, "launch_credentials") as credentials,
            contextlib.redirect_stderr(io.StringIO()),
            self.assertRaisesRegex(box.BoxError, "Exit the current owner"),
        ):
            box.main(["start", "--factory"])
        state.return_value.mkdir.assert_called_once()
        attach.assert_not_called()
        credentials.assert_not_called()

    def test_callback_cannot_arm_a_secondary_or_non_tui_client(self):
        native_tui = [
            box.CONTAINER_OPENCODE,
            box.container_project(self.data),
            "--server",
            self.connection["url"],
        ]
        token = service.CONNECTION.set(self.connection)
        try:
            with (
                patch("sys.stdin.isatty", return_value=True),
                patch("sys.stdout.isatty", return_value=True),
            ):
                for connection, arguments, options in (
                    (self.connection.copy(), native_tui, {"ui_owner": True}),
                    (self.connection, native_tui, {"ui_owner": False}),
                    (
                        self.connection,
                        native_tui,
                        {"ui_owner": True, "force_tty": True},
                    ),
                    (self.connection, ["/bin/true"], {"ui_owner": True}),
                ):
                    with self.assertRaisesRegex(box.BoxError, "private owner TUI"):
                        service.client_command(
                            box,
                            self.data,
                            connection,
                            arguments,
                            interactive=True,
                            factory_open=Mock(),
                            **options,
                        )
        finally:
            service.CONNECTION.reset(token)

    def test_only_the_owner_tui_with_the_menu_can_be_given_a_channel(self):
        native_tui = [
            box.CONTAINER_OPENCODE,
            box.container_project(self.data),
            "--server",
            self.connection["url"],
        ]
        token = service.CONNECTION.set(self.connection)
        try:
            with (
                patch("sys.stdin.isatty", return_value=True),
                patch("sys.stdout.isatty", return_value=True),
            ):
                for name, menu in (
                    ("a" * 32, None),
                    ("a" * 31, Mock()),
                    ("../" + "a" * 29, Mock()),
                    ("a" * 32 + "\n", Mock()),
                    (1, Mock()),
                ):
                    with (
                        self.subTest(name=name, menu=menu is not None),
                        self.assertRaisesRegex(box.BoxError, "Factory channel"),
                    ):
                        service.client_command(
                            box,
                            self.data,
                            self.connection,
                            native_tui,
                            interactive=True,
                            ui_owner=True,
                            factory_open=menu,
                            factory_ui=name,
                        )
        finally:
            service.CONNECTION.reset(token)

    def test_owner_launch_factory_lifetime_and_private_client_environment(self):
        offered = ["publish", "start", "relay", "close", "wait", "history"]
        without = ["publish", "relay", "wait", "history"]
        for outcome, events in (
            ("success", offered),
            # With the channel to the screens inside OpenCode: it gets its own
            # name and is closed before the menu that may stop the coordinator.
            (
                "channel",
                [
                    "publish",
                    "start",
                    "relay",
                    "channel-close",
                    "close",
                    "wait",
                    "history",
                ],
            ),
            ("start-error", ["publish", "start", "close", "wait"]),
            ("wait-error", ["publish", "start", "relay", "close", "wait"]),
            ("v1", []),
            ("unbound", ["publish", "wait"]),
            # Without the flag the menu is offered where it can work, and a
            # launch where it cannot, or where it fails, goes on without it.
            ("default", offered),
            ("default-close-error", offered),
            ("default-start-error", ["publish", "start", "relay", "wait", "history"]),
            ("default-unbound", without),
            ("default-background", without),
            ("default-supervised", without),
            ("default-in-container", without),
            ("default-unreadable-choice", without),
            ("saved-off", without),
            ("no-factory", without),
            ("saved-off-asked-for", offered),
        ):
            with self.subTest(outcome=outcome):
                self.assertEqual(self.exercise_owner_launch(outcome), events)

    def exercise_owner_launch(self, outcome):
        events = []
        with patch.object(service, "socket_path", return_value=self.path):
            owner = service.Owner(box, self.path, self.data)
        owner.bound = not outcome.endswith("unbound")
        owner.listener = object()
        owner.child = Mock()
        owner.child.poll.return_value = None
        owner.connection = self.connection
        publish = owner.publish
        wait_clients = owner.wait_clients

        def publish_session(selected):
            publish(selected)
            events.append("publish")

        def wait_until_clients_exit():
            events.append("wait")
            if outcome == "wait-error":
                raise KeyboardInterrupt
            wait_clients()

        def start_menu():
            self.assertTrue(owner.ready)
            events.append("start")
            if outcome.endswith("start-error"):
                raise OSError("private synthetic error")

        def close_menu():
            events.append("close")
            if outcome == "default-close-error":
                raise TypeError("private synthetic error")

        menu = SimpleNamespace(
            start=start_menu, open=Mock(), close=close_menu, requests=Mock()
        )
        saved = {"factory": False} if outcome.startswith("saved-off") else {}
        unreadable = (
            box.BoxError("private synthetic error")
            if outcome == "default-unreadable-choice"
            else None
        )
        flags = {
            "success": ["--factory"],
            "channel": ["--factory"],
            "start-error": ["--factory"],
            "wait-error": ["--factory"],
            "v1": ["--factory"],
            "unbound": ["--factory"],
            "saved-off-asked-for": ["--factory"],
            "no-factory": ["--no-factory"],
        }.get(outcome, [])
        offered = outcome in (
            "success",
            "channel",
            "wait-error",
            "saved-off-asked-for",
        ) or outcome in ("default", "default-close-error")
        owner.publish = publish_session
        owner.wait_clients = wait_until_clients_exit
        constructor = Mock(return_value=menu)
        channel = SimpleNamespace(
            name="7" * 32, close=lambda: events.append("channel-close")
        )
        open_channel = box._factory_channel

        def factory_channel(*arguments):
            if outcome == "channel":
                return channel
            return open_channel(*arguments)  # off unless enabled

        def relay(command, **options):
            events.append("relay")
            launcher = command.index(self.data["container"]) + 1
            marker = json.loads(command[command.index("-c", launcher) + 2])
            self.assertNotIn("OPENAI_API_KEY", marker)
            self.assertNotIn("OPENAI_API_KEY", options["env"])
            self.assertNotIn("OC_BOX_FACTORY_TUI", options["env"])
            self.assertNotIn(self.connection["password"], " ".join(command))
            self.assertEqual(
                marker.get("OC_BOX_FACTORY_UI"),
                channel.name if outcome == "channel" else None,
            )
            if offered:
                self.assertEqual(marker["OC_BOX_FACTORY_TUI"], "1")
                self.assertIs(options["factory_open"], menu.open)
                # The host's apply confirmation is reachable only with a channel.
                self.assertIs(
                    options.get("factory_requests"),
                    menu.requests if outcome == "channel" else None,
                )
            else:
                self.assertNotIn("OC_BOX_FACTORY_TUI", marker)
                self.assertNotIn("factory_open", options)
            return 0

        args = box.parser().parse_args(["start", *flags])
        version = "1.19.5" if outcome == "v1" else self.data["opencode_version"]
        token = service.CONNECTION.set(self.connection)
        try:
            with (
                patch.dict(
                    sys.modules,
                    {"oc_box.factory_terminal": SimpleNamespace(OwnerMenu=constructor)},
                ),
                patch.dict(
                    os.environ,
                    {
                        "OPENAI_API_KEY": "synthetic-key",
                        "OC_BOX_FACTORY_TUI": "1",
                        "OC_BOX_FACTORY_UI": "8" * 32,
                        "OC_BOX_FACTORY_CHANNEL": "",
                    },
                ),
                patch.object(box, "_factory_channel", side_effect=factory_channel),
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
                patch("sys.stdin.isatty", return_value=True),
                patch("sys.stdout.isatty", return_value=True),
                patch.object(
                    box,
                    "_factory_foreground",
                    return_value=outcome != "default-background",
                ),
                patch.object(
                    box,
                    "_inside_container",
                    return_value=outcome == "default-in-container",
                ),
                patch.object(
                    box.runtime_safeguard,
                    "studio_supervised",
                    return_value=outcome == "default-supervised",
                ),
                patch.object(
                    box,
                    "workspace_ui_preferences",
                    return_value=saved,
                    side_effect=unreadable,
                ),
                patch.object(box, "effective_live_history_sync", return_value=False),
                patch.object(box, "effective_host_file_open", return_value=False),
                patch.object(
                    box, "refresh_sessions", return_value={"last": "ses_shared"}
                ),
                patch.object(terminal_ui, "run_tui", side_effect=relay),
                patch.object(service, "cancel_background_jobs_on_exit"),
                patch.object(
                    service,
                    "wait_history",
                    side_effect=lambda *_: events.append("history"),
                ),
                patch.object(box, "sync_sessions"),
            ):

                def launch():
                    return box.launch_client(
                        self.path, self.data, args, version, None, owner
                    )

                if outcome == "start-error":
                    with self.assertRaisesRegex(
                        box.BoxError, "Factory could not start"
                    ):
                        launch()
                elif outcome == "wait-error":
                    with self.assertRaises(KeyboardInterrupt):
                        launch()
                elif outcome == "v1":
                    with self.assertRaisesRegex(
                        box.BoxError, "stable native OpenCode 2.x"
                    ):
                        launch()
                elif outcome == "unbound":
                    with self.assertRaisesRegex(box.BoxError, "owning 'oc-box start'"):
                        launch()
                else:
                    self.assertEqual(launch(), 0)
        finally:
            service.CONNECTION.reset(token)

        if "start" in events:
            constructor.assert_called_once_with(box, self.path, self.data, owner)
        else:
            constructor.assert_not_called()
        return events
