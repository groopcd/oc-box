"""Compose native tab policy with launcher and existing-owner client routing."""

import contextlib
import copy
import io
import json
import os
from pathlib import Path
import socket
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from urllib.error import HTTPError

from oc_box import native_tabs, oc_box as box, ui_state, workspace_service as service
from oc_box import opencode_v2_io as native


class NativeTabRoutingTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="native-tab-routing-")
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        environment = patch.dict(
            os.environ,
            {"OC_BOX_STATE_HOME": str(root / "state"), "XDG_RUNTIME_DIR": str(root)},
        )
        environment.start()
        self.addCleanup(environment.stop)
        project = root / "project"
        project.mkdir()
        self.path, self.data = box.create_workspace(project, "tumbleweed")
        self.data["opencode_version"] = "2.3.0"
        box.atomic_json(self.path, self.data)
        self.connection = {
            "workspace": self.data["id"],
            "url": "http://127.0.0.1:12345",
            "password": "a" * 43,
        }
        self.inventory = [
            {
                "id": "ses_" + name,
                "location": {"directory": str(project)},
                "time": {"updated": updated},
            }
            for updated, name in enumerate(("a", "b", "c"), 1)
        ]
        self.inventory += [
            {
                "id": "ses_archived",
                "location": {"directory": str(project)},
                "time": {"updated": 4, "archived": 5},
            },
            {
                "id": "ses_child",
                "parentID": "ses_a",
                "location": {"directory": str(project)},
                "time": {"updated": 6},
            },
        ]

    def test_startup_uses_open_membership_without_filtering_synchronized_history(self):
        missing = native_tabs.Snapshot("missing", reason="absent")
        cases = {
            "newest-closed": (
                native_tabs.Snapshot("valid", ("ses_a", "ses_b")),
                [],
                "ses_a",
            ),
            "all-closed": (native_tabs.Snapshot("valid"), [], None),
            "ineligible-open-tabs": (
                native_tabs.Snapshot(
                    "valid", ("ses_archived", "ses_child", "ses_foreign", "ses_missing")
                ),
                [],
                None,
            ),
            "invalid-snapshot": (
                native_tabs.Snapshot("invalid", reason="invalid-state"),
                [],
                None,
            ),
            "first-client": (missing, [], "ses_c"),
            "explicit-resume": (native_tabs.Snapshot("valid"), ["--resume"], "ses_c"),
            "explicit-model": (
                native_tabs.Snapshot("valid"),
                ["--model", "fixture/model"],
                "ses_c",
            ),
            "explicit-new": (native_tabs.Snapshot("valid"), ["--new"], "ses_new"),
            "explicit-import": (native_tabs.Snapshot("valid"), [], "ses_c"),
            "unaudited-release-uses-history-default": (
                native_tabs.Snapshot("valid", ("ses_a",)),
                [],
                "ses_c",
            ),
        }
        matrix = [
            (release, name, snapshot, options, expected)
            for name, (snapshot, options, expected) in cases.items()
            for release in (
                ("2.3.2", "2.6.0", "2.6.2", "2.6.7")
                if name == "unaudited-release-uses-history-default"
                else ("2.3.0", "2.6.1", "2.6.3", "2.6.4", "2.6.5", "2.6.6")
            )
        ]
        for release, name, snapshot, options, expected in matrix:
            with self.subTest(release=release, case=name):
                unaudited = name == "unaudited-release-uses-history-default"
                data = {**self.data, "opencode_version": release}
                args = box.parser().parse_args(["start", *options])
                state = {
                    "last": "ses_c",
                    "sessions": [info["id"] for info in self.inventory],
                }
                before = copy.deepcopy(state)
                owner = SimpleNamespace(
                    connection=self.connection, publish=Mock(), wait_clients=Mock()
                )
                requests = []

                def api(_box, _data, connection, method, target, value=None, **_kwargs):
                    self.assertIs(connection, self.connection)
                    requests.append((method, target))
                    return {"data": {"id": "ses_new"}}

                def client(_box, _data, connection, arguments, **_kwargs):
                    self.assertIs(connection, self.connection)
                    return box.ContainerCommand(arguments, {})

                imported = {} if name == "explicit-import" else None
                with (
                    patch.object(box, "refresh_sessions", return_value=state),
                    patch.object(box, "import_host_session", return_value=state),
                    patch.object(
                        native_tabs, "inspect", return_value=snapshot
                    ) as inspect,
                    patch.object(
                        box, "list_container_sessions", return_value=self.inventory
                    ),
                    patch.object(service, "api", side_effect=api),
                    patch.object(service, "client_command", side_effect=client),
                    patch.object(box, "run_tui", return_value=0) as tui,
                    patch.object(service, "wait_history"),
                    patch.object(box, "sync_sessions") as sync,
                    contextlib.redirect_stdout(io.StringIO()),
                    contextlib.redirect_stderr(io.StringIO()),
                ):
                    self.assertEqual(
                        box.launch_client(
                            self.path, data, args, release, imported, owner
                        ),
                        0,
                    )
                owner.publish.assert_called_once_with(expected)
                command = tui.call_args.args[0]
                self.assertIn(self.connection["url"], command)
                self.assertNotIn("--standalone", command)
                if expected is None:
                    self.assertNotIn("--session", command)
                else:
                    self.assertEqual(command[command.index("--session") + 1], expected)
                self.assertEqual(
                    ("POST", "/api/session") in requests, name == "explicit-new"
                )
                self.assertEqual(
                    inspect.call_count,
                    int(not options and name != "explicit-import" and not unaudited),
                )
                sync.assert_called_once_with(self.path, data)
                self.assertEqual(state, before)

    def test_controller_rechecks_membership_in_its_own_bound_thread_context(self):
        cases = (
            (
                native_tabs.Snapshot("valid", ("ses_a", "ses_b")),
                "ses_c",
                ["ses_a"],
                "ses_a",
            ),
            (
                native_tabs.Snapshot("valid", ("ses_a", "ses_b")),
                "ses_b",
                ["ses_b"],
                "ses_b",
            ),
            (native_tabs.Snapshot("valid"), "ses_c", [], None),
            (
                native_tabs.Snapshot("missing", reason="absent"),
                "ses_c",
                ["ses_c"],
                "ses_c",
            ),
            (native_tabs.Snapshot("missing", reason="absent"), None, [], None),
            (native_tabs.Snapshot("invalid", reason="transport"), "ses_c", [], None),
            (
                native_tabs.Snapshot(
                    "valid", ("ses_missing", "ses_archived", "ses_child", "ses_b")
                ),
                "ses_c",
                ["ses_missing", "ses_archived", "ses_child", "ses_b"],
                "ses_b",
            ),
        )
        for snapshot, current, requested, expected in cases:
            with self.subTest(snapshot=snapshot, current=current):
                data = {**self.data, "opencode_version": "2.6.1"}
                owner = service.Owner(box, self.path, data)
                owner.connection = self.connection
                owner.publish(current)
                observed, results, errors = [], [], []

                def inspect(_box, _data, *, connection, timeout):
                    self.assertIs(connection, self.connection)
                    self.assertEqual(
                        service.live_connection()["workspace"],
                        "unrelated-thread-context",
                    )
                    observed.append("inspect")
                    return snapshot

                def catalog(_box, _data, connection, members, *, timeout):
                    self.assertIs(connection, self.connection)
                    self.assertEqual(
                        service.live_connection()["workspace"],
                        "unrelated-thread-context",
                    )

                    def get_session(method, route):
                        self.assertEqual(method, "GET")
                        self.assertTrue(route.startswith("/api/session/"))
                        ident = route.removeprefix("/api/session/")
                        observed.append(ident)
                        if ident == "ses_missing":
                            raise HTTPError(route, 404, "Missing", None, io.BytesIO())
                        return {
                            "data": next(
                                row for row in self.inventory if row["id"] == ident
                            )
                        }

                    return native.verified_web_sessions(
                        get_session, list(members), directory=self.data["project"]
                    )

                def worker():
                    previous = {"workspace": "unrelated-thread-context"}
                    token = service.CONNECTION.set(previous)
                    try:
                        results.append(owner.default_session())
                        self.assertIs(service.live_connection(), previous)
                    except BaseException as error:
                        errors.append(error)
                    finally:
                        service.CONNECTION.reset(token)

                with (
                    patch.object(native_tabs, "inspect", side_effect=inspect),
                    patch.object(service, "tab_inventory", side_effect=catalog),
                ):
                    thread = threading.Thread(target=worker)
                    thread.start()
                    thread.join(timeout=5)
                self.assertFalse(thread.is_alive())
                self.assertEqual(errors, [])
                self.assertEqual(results, [expected])
                self.assertEqual(observed, ["inspect", *requested])
                self.assertIsNone(service.live_connection())

    def test_controller_catalog_never_uses_credential_forwarding_owner_execution(self):
        owner = service.Owner(box, self.path, self.data)
        owner.connection = self.connection
        owner.publish("ses_c")
        observed = []

        def metadata(command, **settings):
            self.assertTrue(settings["private"])
            self.assertTrue(settings["capture"])
            self.assertNotIn("synthetic-provider", " ".join(command))
            self.assertNotIn(self.connection["password"], " ".join(command))
            self.assertNotIn("OPENAI_API_KEY", command.environment)
            self.assertNotIn("OPENCODE_AUTH_CONTENT", command.environment)
            request = json.loads(settings["input"])
            self.assertEqual(request["directory"], self.data["project"])
            self.assertEqual(
                request["endpoint"],
                {key: self.connection[key] for key in ("url", "password")},
            )
            tail = command[command.index(self.data["container"]) + 1 :]
            self.assertEqual(tail[:5], ["/usr/bin/python3", "-I", "-S", "-B", "-c"])
            self.assertIn("open-tab-sessions", tail)
            self.assertEqual(request["members"], ["ses_a"])
            observed.append(command)
            return SimpleNamespace(returncode=0, stdout=json.dumps(self.inventory[:1]))

        with (
            patch.dict(
                os.environ,
                {
                    "OPENAI_API_KEY": "synthetic-provider",
                    "OPENCODE_AUTH_CONTENT": "synthetic-auth",
                },
            ),
            patch.object(
                native_tabs,
                "inspect",
                return_value=native_tabs.Snapshot("valid", ("ses_a",)),
            ),
            patch.object(
                box,
                "exec_command",
                side_effect=AssertionError("owner environment must not be used"),
            ),
            patch.object(
                box,
                "list_container_sessions",
                side_effect=AssertionError("owner history transport must not be used"),
            ),
            patch.object(box, "run", side_effect=metadata),
        ):
            self.assertEqual(owner.default_session(), "ses_a")
        self.assertEqual(len(observed), 1)

    def test_newer_web_eligible_patch_does_not_change_owner_default_session(self):
        data = {**self.data, "opencode_version": "2.3.2"}
        owner = service.Owner(box, self.path, data)
        owner.connection = self.connection
        owner.publish("ses_c")
        with (
            patch.object(native_tabs, "inspect") as inspect,
            patch.object(service, "tab_inventory") as catalog,
        ):
            self.assertEqual(owner.default_session(), "ses_c")
        inspect.assert_not_called()
        catalog.assert_not_called()

    def test_verified_tabs_authorize_attach_without_caching_a_binding(self):
        for release, live in (
            ("2.7.42", True),
            ("2.6.7", True),
            ("2.6.7", False),
            ("2.7.0", False),
        ):
            with self.subTest(release=release, live=live):
                self._check_verified_attachment(release, live)

    def _check_verified_attachment(self, release, live):
        data = {**self.data, "opencode_version": release}
        owner = service.Owner(box, self.path, data)
        owner.connection = self.connection
        owner.child = Mock(**{"poll.return_value": None})
        owner.publish("ses_c")
        cases = (
            (("ses_archived", "ses_child", "ses_b", "ses_a"), "ses_b"),
            (("ses_archived", "ses_child"), None),
            ((), None),
            (("ses_a", "ses_c"), "ses_c"),
        )
        for members, expected in cases:
            for action in ("info", "attach"):
                with self.subTest(members=members, action=action):
                    report = (
                        ui_state.Snapshot("valid", tabs=members, source="owner-tui")
                        if live
                        else ui_state.Snapshot("missing", reason="unavailable")
                    )
                    with (
                        patch.object(
                            ui_state, "read_snapshot", return_value=report
                        ) as read,
                        patch.object(
                            native_tabs,
                            "inspect",
                            return_value=native_tabs.Snapshot("valid", members),
                        ) as saved,
                        patch.object(
                            service, "tab_inventory", return_value=self.inventory
                        ),
                    ):
                        client, server = socket.socketpair()
                        worker = threading.Thread(target=owner.handle, args=(server,))
                        worker.start()
                        with client:
                            client.settimeout(4)
                            request = {"action": action, "workspace": data["id"]}
                            client.sendall((json.dumps(request) + "\n").encode())
                            self.assertEqual(
                                service.read_control(client)["session"], expected
                            )
                        worker.join(timeout=4)
                        self.assertFalse(worker.is_alive())
                    read.assert_called_once_with(
                        box, data, self.connection, timeout=8, owner_tabs=True
                    )
                    self.assertEqual(saved.call_count, 0 if live else 1)
                    self.assertEqual(owner.session, "ses_c")
                    self.assertEqual(owner.clients, 0)

    def test_unaudited_owner_control_only_verifies_its_original_binding(self):
        present = native_tabs.Snapshot("valid", ("ses_a", "ses_c"))
        active = self.inventory[2]
        cases = {
            "still open": (present, active, "ses_c", "ses_c"),
            "different open tab": (
                native_tabs.Snapshot("valid", ("ses_a",)),
                None,
                "ses_c",
                None,
            ),
            "all closed": (native_tabs.Snapshot("valid"), None, "ses_c", None),
            "missing scope": (
                native_tabs.Snapshot("missing", reason="absent"),
                active,
                "ses_c",
                "ses_c",
            ),
            "invalid scope": (
                native_tabs.Snapshot("invalid", reason="invalid-state"),
                None,
                "ses_c",
                None,
            ),
            "unbound owner": (present, None, None, None),
            "deleted session": (present, 404, "ses_c", None),
            "wrong native ID": (present, self.inventory[0], "ses_c", None),
            "other directory": (
                present,
                {**active, "location": {"directory": "/other"}},
                "ses_c",
                None,
            ),
            "child session": (present, {**active, "parentID": "ses_a"}, "ses_c", None),
            "archived session": (
                present,
                {**active, "time": {"updated": 1, "archived": 0}},
                "ses_c",
                None,
            ),
        }
        data = {**self.data, "opencode_version": "2.7.42"}
        for action in ("info", "attach"):
            for name, (snapshot, native_reply, published, expected) in cases.items():
                with self.subTest(action=action, case=name):
                    owner = service.Owner(box, self.path, data)
                    owner.connection = self.connection
                    owner.child = Mock(**{"poll.return_value": None})
                    owner.publish(published)
                    routes = []

                    def inspect(_box, _data, *, connection, timeout):
                        self.assertIs(connection, self.connection)
                        self.assertEqual(owner.clients, 1)
                        return snapshot

                    def catalog(_box, _data, connection, members, *, timeout):
                        self.assertIs(connection, self.connection)
                        self.assertEqual(owner.clients, 1)
                        self.assertEqual(members, (published,))

                        def get_session(method, route):
                            self.assertEqual(method, "GET")
                            routes.append(route)
                            if native_reply == 404:
                                raise HTTPError(
                                    route, 404, "Missing", None, io.BytesIO()
                                )
                            return {"data": native_reply}

                        return native.verified_web_sessions(
                            get_session, list(members), directory=data["project"]
                        )

                    with (
                        patch.object(
                            native_tabs, "inspect", side_effect=inspect
                        ) as probe,
                        patch.object(
                            service, "tab_inventory", side_effect=catalog
                        ) as lookup,
                    ):
                        client, server = socket.socketpair()
                        worker = threading.Thread(target=owner.handle, args=(server,))
                        worker.start()
                        try:
                            with client:
                                client.settimeout(4)
                                client.sendall(
                                    (
                                        json.dumps(
                                            {"action": action, "workspace": data["id"]}
                                        )
                                        + "\n"
                                    ).encode()
                                )
                                self.assertEqual(
                                    service.read_control(client)["session"], expected
                                )
                                if action == "attach":
                                    self.assertEqual(owner.clients, 1)
                                else:
                                    worker.join(timeout=4)
                                    self.assertEqual(owner.clients, 0)
                        finally:
                            worker.join(timeout=4)
                        self.assertFalse(worker.is_alive())
                        self.assertEqual(owner.clients, 0)
                        self.assertEqual(owner.session, published)
                    self.assertEqual(probe.call_count, int(published is not None))
                    self.assertEqual(lookup.call_count, int(native_reply is not None))
                    self.assertEqual(
                        routes,
                        ["/api/session/ses_c"] if native_reply is not None else [],
                    )


if __name__ == "__main__":
    unittest.main()
