"""Approved workspace reads with synthetic state and no listeners or engine."""

from contextlib import ExitStack
from dataclasses import replace
import base64
import hmac
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from urllib.parse import quote

from oc_box import activity_log
from oc_box import web_history
from oc_box import web_manager_document_reads as document
from oc_box import web_manager_ingress as ingress
from oc_box import web_manager_operations as operations
from oc_box import web_manager_reads as reads
from oc_box import web_manager_reservations as ports
from oc_box import web_manager_settings as settings
from oc_box import web_manager_settings_proposals as proposals
from oc_box import workspace_control
from oc_box import workspace_preferences as preferences
from test_web_manager_ingress import wire
from test_web_manager_possession import form
from guest_owner_fixture import GuestOwnerFixture


class WorkspaceReadTests(GuestOwnerFixture, unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        private = stack.enter_context(TemporaryDirectory(prefix="manager-read-"))
        stack.enter_context(
            patch.dict(os.environ, {"HOME": private, "XDG_CONFIG_HOME": private})
        )
        super().setUp()

    def approve(self, stack, *capabilities):
        proof = self.seal(stack)
        host = "a" * 32 + ".localhost"
        manager = SimpleNamespace(
            origin=f"http://manager.{host}:40001",
            authority=f"manager.{host}:40001",
            role=ports.Role.MANAGER,
        )
        native = SimpleNamespace(origin=f"http://native.{host}:40002")
        pair = SimpleNamespace(manager=manager, native=native)
        self.identity = identity = proof._identity
        self.retire = None

        def on_retirement(_key, retired):
            self.retire = retired
            return True

        self.coordinator = SimpleNamespace(
            _listening=SimpleNamespace(prelisten=pair, _scope=identity),
            _manager=manager,
            _active=SimpleNamespace(registration=(manager, None, object())),
            _workers=SimpleNamespace(on_retirement=on_retirement),
            _scope_current=lambda *, deadline: (
                proof.current(deadline=deadline) is identity
            ),
            _live=lambda: True,
        )
        self.pairing = object()
        launch = SimpleNamespace(
            document=SimpleNamespace(response=object(), pairing=self.pairing)
        )
        self.reader = document._DocumentReads(
            proof,
            self.coordinator,
            lambda response: (
                self.pairing if response is launch.document.response else None
            ),
            None,
            workspace_reads=True,
        )
        self.key = b"x" * 32
        grant = self.reader.approve(
            launch,
            self.key,
            frozenset(capabilities),
            confirm_local=lambda review, **_: review,
        )
        self.assertIsNotNone(grant)

    def dispatch(self, query, operation, *fields):
        acknowledged, write = Mock(return_value=True), Mock(return_value=True)
        exchange = ingress._RequestExchange(
            snapshot=self.reader._snapshot,
            identity=object(),
            deadline=monotonic() + 5,
            local=lambda _: True,
            current=lambda _: True,
            current_after_phase=lambda _, deadline: self.coordinator._scope_current(
                deadline=deadline
            ),
            _write_pair_reply=None,
            _write_mount_reply=None,
            _write_stock_reply=None,
            _event_alive=None,
            _event_current=None,
            _write_event=None,
            _write_read_nonce=acknowledged,
            _write_read_result=write,
            _write_bootstrap=None,
        )
        request = ingress.Request(
            operation,
            ports.Role.MANAGER,
            self.coordinator._manager.origin,
            fields,
            exchange,
            read_query=query,
        )
        self.coordinator._active.exchange = exchange
        self.reader.dispatch(request)
        if self.retire is not None:
            self.assertTrue(self.retire(True))
            self.retire = None
        return acknowledged, write

    def challenge(self, query):
        challenge, write = self.dispatch(query, ingress.Operation.READ_CHALLENGE)
        write.assert_not_called()
        return challenge.call_args.args[1] if challenge.called else None

    def respond(self, query, nonce):
        proof = hmac.digest(
            self.key,
            b"oc-box/studio-manager/read-proof/v1\0"
            + ingress._READ_TARGETS[query]
            + b"\0"
            + nonce,
            "sha256",
        )
        challenge, write = self.dispatch(
            query, ingress.Operation.READ_PROOF, nonce, proof
        )
        challenge.assert_not_called()
        if not write.called:
            return None
        write.assert_called_once()
        self.assertIs(write.call_args.args[1], query)
        body = write.call_args.args[2]
        self.assertLessEqual(len(body), ingress._READ_RESULT_LIMITS[query.kind])
        for secret in (
            self.data["id"],
            self.identity.container_id,
            self.data["project"],
        ):
            self.assertNotIn(secret.encode(), body)
        return json.loads(body)

    def test_settings_bridge_keeps_read_context_separate_from_exact_local_write_review(
        self,
    ):
        with ExitStack() as stack:
            self.approve(stack, document.Capability.STATUS)
            grant = self.reader._grant
            with self.assertRaises(settings.SettingsError):
                settings.SettingsReviewBridge(self.reader, replace(grant))
            bridge = settings.SettingsReviewBridge(self.reader, grant)
            stack.callback(bridge.close)
            settings_file = self.path.with_name(preferences.FILE_NAME)
            preference_lock = self.path.with_name(preferences.LOCK_NAME)
            registration = self.path.read_bytes()

            choices = {"host_drop": False, "host_clipboard": True}
            declined = settings.SettingsRequest(choices)
            receipt = bridge.request(declined, observe=lambda: declined)
            self.assertIsNotNone(receipt)
            self.assertFalse(settings_file.exists())
            self.assertFalse(preference_lock.exists())
            result = bridge.review_local(
                receipt, confirm_local=lambda review, **_: replace(review)
            )
            self.assertEqual(result.state, operations.State.REFUSED)
            self.assertFalse(preference_lock.exists())
            self.assertIsNone(bridge.request(declined, observe=lambda: declined))

            proposal = settings.SettingsRequest(choices)
            receipt = bridge.request(proposal, observe=lambda: proposal)
            self.assertIsNotNone(receipt)
            choices["host_drop"] = True  # Must not change the proposal or result.
            displayed = []

            def approve(review, *, deadline, cancelled):
                self.assertLess(monotonic(), deadline)
                self.assertFalse(cancelled())
                self.assertFalse(settings_file.exists())
                self.assertFalse(preference_lock.exists())
                self.assertEqual(review.workspace, self.data["id"])
                self.assertEqual(
                    review.changes,
                    (
                        ("host_drop", None, False),
                        ("host_clipboard", None, True),
                    ),
                )
                displayed.append(review)
                return review

            result = bridge.review_local(receipt, confirm_local=approve)
            self.assertEqual(
                result,
                operations.Status(
                    operations.State.COMPLETED, operations.Stage.VERIFYING
                ),
            )
            self.assertEqual(len(displayed), 1)
            self.assertIs(
                preferences.read(self.path, self.data["id"])["host_drop"], False
            )
            self.assertIs(
                preferences.read(self.path, self.data["id"])["host_clipboard"], True
            )
            self.assertTrue(preference_lock.exists())
            self.assertEqual(self.path.read_bytes(), registration)

    def test_scoped_settings_status_reports_only_the_exact_locked_worker_result(self):
        with ExitStack() as stack:
            self.approve(stack, document.Capability.STATUS)
            grant = self.reader._grant
            key = b"s" * 32
            broker = proposals.SettingsProposals(self.reader, grant, key)
            stack.callback(broker.close)
            site = self.coordinator._manager
            page = ingress.page.load(
                self.coordinator._listening.prelisten, settings=True
            )
            self.coordinator._worker_current = lambda *_: True
            self.coordinator.fence = lambda: self.fail("Synthetic owner was fenced")
            choices = b"0----"
            domain = b"oc-box/studio-manager/settings-"
            sequence = iter(range(1, 21))

            def post(path, body=b"", *, headers=()):
                server, peer = socket.socketpair()
                with server, peer:
                    peer.settimeout(2)
                    peer.sendall(
                        wire(
                            site,
                            b"POST",
                            path,
                            origin=site.origin,
                            body=body,
                            headers=headers,
                        )
                    )
                    try:
                        ingress._exchange(
                            self.coordinator,
                            site,
                            SimpleNamespace(stream=server),
                            lambda listening, **kw: self.reader.phase(
                                listening, deadline=kw["deadline"]
                            ),
                            lambda request, **_: broker.dispatch(request),
                            manager_reads=True,
                            manager_settings=True,
                            manager_page=page,
                        )
                    except ingress.IngressError:
                        return b""
                    server.shutdown(socket.SHUT_WR)
                    with peer.makefile("rb") as stream:
                        return stream.read(1024)

            def sign(stage, value):
                return hmac.digest(key, domain + stage + b"/v1\0" + value, "sha256")

            def word(reply):
                return base64.urlsafe_b64decode(reply.split(b"\r\n\r\n")[1] + b"=")

            def propose(path, stage, nonce):
                proof = sign(stage, choices + b"\0" + nonce)
                return post(
                    path,
                    b"choices="
                    + choices
                    + b"&"
                    + form((b"challenge", nonce), (b"proof", proof)),
                )

            def continuation():
                challenge = word(post(ingress.SETTINGS_CHALLENGE_PATH))
                follow = word(
                    propose(ingress.SETTINGS_PROPOSE_PATH, b"propose", challenge)
                )
                ack = propose(ingress.SETTINGS_CONTINUE_PATH, b"continue", follow)
                self.assertIn(b"204 No Content", ack)
                self.assertEqual(ack.partition(b"\r\n\r\n")[2], b"")
                return follow

            def status_form(follow, *, stage=b"status-request"):
                challenge = bytes([next(sequence)]) * 32
                binding = follow + challenge
                return binding, form(
                    (b"challenge", challenge), (b"proof", sign(stage, binding))
                )

            def expect(follow, code):
                binding, request = status_form(follow)
                head, sep, body = post(ingress.SETTINGS_STATUS_PATH, request).partition(
                    b"\r\n\r\n"
                )
                self.assertEqual(sep, b"\r\n\r\n")
                self.assertIn(b"Cache-Control: no-store", head)
                self.assertIn(b"Content-Length: 44", head)
                self.assertEqual(
                    body,
                    code
                    + base64.urlsafe_b64encode(
                        sign(b"status-result", code + binding)
                    ).rstrip(b"="),
                )
                return request

            follow = continuation()
            status_path = ingress.SETTINGS_STATUS_PATH
            self.assertEqual(post(status_path, status_form(follow)[1]), b"")
            self.assertTrue(self.retire(True))
            self.assertEqual(
                post(status_path, status_form(follow, stage=b"continue")[1]), b""
            )
            self.assertEqual(post(status_path, status_form(b"x" * 32)[1]), b"")
            self.assertEqual(
                post(
                    status_path,
                    status_form(follow)[1],
                    headers=(b"Cookie: native=value",),
                ),
                b"",
            )
            replay = expect(follow, b"p")
            self.assertFalse(self.path.with_name(preferences.FILE_NAME).exists())
            self.assertFalse(self.path.with_name(preferences.LOCK_NAME).exists())

            def confirm(review, **_):
                expect(follow, b"p")
                self.assertEqual(review.changes, (("host_drop", None, False),))
                return review

            self.assertEqual(
                broker.review_local(confirm_local=confirm),
                operations.Status(
                    operations.State.COMPLETED, operations.Stage.VERIFYING
                ),
            )
            self.assertIs(
                preferences.read(self.path, self.data["id"])["host_drop"], False
            )
            self.assertEqual(post(status_path, replay), b"")
            expect(follow, b"s")
            with patch.object(
                proposals, "monotonic", return_value=broker._receipt.deadline
            ):
                self.assertEqual(post(status_path, status_form(follow)[1]), b"")

            choices = b"1----"
            later = continuation()
            self.assertTrue(self.retire(True))
            fsync = os.fsync

            def fail_after_replace(fd):
                if stat.S_ISDIR(os.fstat(fd).st_mode):
                    raise OSError("private worker detail")
                return fsync(fd)

            with patch.object(preferences.os, "fsync", side_effect=fail_after_replace):
                self.assertEqual(
                    broker.review_local(confirm_local=lambda review, **_: review).state,
                    operations.State.UNCERTAIN,
                )
            self.assertIs(
                preferences.read(self.path, self.data["id"])["host_drop"], True
            )
            expect(later, b"u")
            self.assertEqual(post(ingress.SETTINGS_CHALLENGE_PATH), b"")
            self.reader.close()
            self.assertEqual(post(status_path, status_form(later)[1]), b"")

    def session_catalog_fixture(self, stack, items):
        self.approve(stack, document.Capability.SESSIONS)
        proof = self.reader._owner
        proof._connection["workspace"] = self.data["id"]
        directory = self.data["project"]
        requests = []
        encoded = Path(web_history.__file__).read_text(encoding="utf-8")

        def bridge(command, *, deadline, limit):
            self.assertLess(monotonic(), deadline)
            self.assertEqual(
                limit, ingress._READ_RESULT_LIMITS[reads.ReadKind.SESSIONS]
            )
            self.assertEqual(
                command[-11:],
                [
                    "/usr/bin/python3",
                    "-I",
                    "-S",
                    "-B",
                    "-c",
                    encoded,
                    self.identity.endpoint,
                    directory,
                    "--manager-recent",
                    self.identity.version,
                    str(self.identity.native_pid),
                ],
            )
            self.assertIn(self.identity.container_id, command)
            self.assertNotIn(self.data["container"], command)
            self.assertNotIn(proof._connection["password"], " ".join(command))
            self.assertEqual(
                command.environment,
                {
                    **proof._engine_env,
                    "OPENCODE_PASSWORD": proof._connection["password"],
                },
            )

            def fetch(path, budget):
                requests.append(path)
                if path == "/api/info":
                    row = {
                        "version": self.identity.version,
                        "pid": self.identity.native_pid,
                        "urls": [self.identity.endpoint],
                    }
                elif path == "/api/location":
                    row = {
                        "directory": directory,
                        "project": {
                            "id": "synthetic-project",
                            "directory": directory,
                            "canonical": directory,
                        },
                    }
                else:
                    self.assertEqual(
                        path,
                        (
                            f"/api/session?directory={quote(directory, safe='')}&order=desc&limit=16"
                        ),
                    )
                    row = {"data": items, "cursor": {"next": "private-cursor"}}
                value = json.dumps(row).encode()
                self.assertLessEqual(len(value), budget)
                return value

            result = web_history._manager_recent(
                fetch,
                self.identity.endpoint,
                directory,
                self.identity.version,
                self.identity.native_pid,
                hidden=(proof._connection["password"],),
            )
            return json.dumps(result).encode()

        spy = stack.enter_context(
            patch.object(web_history, "_read_bridge", side_effect=bridge)
        )
        return reads.ReadQuery(reads.ReadKind.SESSIONS), spy, requests

    def test_sessions_approved_recent_workspace_metadata_only(self):
        directory = self.data["project"]
        root = {
            "id": "ses_local_root",
            "projectID": "synthetic-project",
            "location": {"directory": directory},
            "time": {"created": 1, "updated": 2, "archived": 3},
            "title": "Synthetic archived root",
        }
        child = {
            **root,
            "id": "ses_local_child",
            "time": {"created": 11, "updated": 12},
            "parentID": "ses_hidden_parent",
            "title": directory + "/title-file",
            "diagnostic": "private-text",
        }
        with ExitStack() as stack:
            query, bridge, requests = self.session_catalog_fixture(stack, [child, root])
            nonce = self.challenge(query)
            bridge.assert_not_called()
            self.assertEqual(
                self.respond(query, nonce),
                {
                    "sessions": [
                        {
                            "id": "ses_local_child",
                            "title": "ses_local_child",
                            "child": True,
                            "archived": False,
                        },
                        {
                            "id": "ses_local_root",
                            "title": "Synthetic archived root",
                            "child": False,
                            "archived": True,
                        },
                    ],
                    "hasEarlier": True,
                },
            )
            self.assertIsNone(self.respond(query, nonce))
            bridge.assert_called_once()
            self.assertEqual(
                [path.split("?")[0] for path in requests],
                [
                    "/api/info",
                    "/api/location",
                    "/api/session",
                    "/api/info",
                    "/api/location",
                ],
            )

    def test_sessions_refuse_another_project_even_at_the_matching_directory(self):
        row = {
            "id": "ses_foreign",
            "projectID": "foreign-project",
            "location": {"directory": self.data["project"]},
            "time": {"created": 1, "updated": 2},
            "title": "Foreign metadata",
        }
        with ExitStack() as stack:
            query, bridge, _ = self.session_catalog_fixture(stack, [row])
            self.assertIsNone(self.respond(query, self.challenge(query)))
            bridge.assert_called_once()
            self.assertIsNone(self.challenge(query))

    def test_scoped_logs_use_independent_rings_and_withhold_on_owner_loss(self):
        with ExitStack() as stack:
            self.approve(stack, document.Capability.LOGS)
            target = self.data["id"]
            for event, fields in (
                ("command.started", {"command": "list", "workspace": "b" * 32}),
                ("command.started", {"command": "doctor"}),
                ("lifecycle.notice", {"stage": "client", "workspace": target}),
                (
                    "preparation.started",
                    {
                        "command": "start",
                        "stage": "baseline-tools",
                        "workspace": target,
                    },
                ),
            ):
                self.assertTrue(activity_log.record_event(event, **fields))
            self.assertIsNone(self.challenge(reads.ReadQuery(reads.ReadKind.STORAGE)))
            for source, level, expected in (
                ("activity", "warn", "lifecycle.notice stage=client"),
                (
                    "preparation",
                    "debug",
                    "preparation.started command=start stage=baseline-tools",
                ),
            ):
                query = reads.ReadQuery(reads.ReadKind.LOGS, source, level)
                nonce = self.challenge(query)
                result = self.respond(query, nonce)
                self.assertEqual((result["source"], result["level"]), (source, level))
                self.assertEqual(
                    [row["message"] for row in result["entries"]], [expected]
                )
                self.assertFalse(result["truncated"])
                self.assertIsNone(self.respond(query, nonce))

            nonce = self.challenge(query)
            original = reads.web_manager_data.read_logs

            def read_then_lose_owner(*args, **kwargs):
                result = original(*args, **kwargs)
                workspace_control.request_stop(self.path)
                return result

            with patch.object(
                reads.web_manager_data, "read_logs", side_effect=read_then_lose_owner
            ) as read:
                self.assertIsNone(self.respond(query, nonce))
                read.assert_called_once()
                self.assertEqual(read.call_args.kwargs["root"], self.path.parents[2])

    def test_measurement_needs_its_own_grant(self):
        with ExitStack() as stack:
            self.approve(stack, document.Capability.STORAGE)
            self.assertIsNone(self.challenge(reads.ReadQuery(reads.ReadKind.MEASURE)))
            self.assertIsNotNone(
                self.challenge(reads.ReadQuery(reads.ReadKind.STORAGE))
            )

    def test_storage_inventory_never_scans_and_measure_uses_only_bound_roots(self):
        with ExitStack() as stack:
            self.approve(
                stack, document.Capability.STORAGE, document.Capability.STORAGE_MEASURE
            )
            project = Path(self.data["project"])
            name = self.data["home_volume"]
            home = project.parent / "volumes" / name / "_data"
            home.mkdir(parents=True)
            inspect_calls, scan_calls = [], []
            mountpoint = str(home)

            def inspect(*args, **options):
                target = self.identity.container_id
                self.assertIs(options["env"], self.reader._owner._engine_env)
                self.assertLessEqual(options["timeout"], 5)
                self.assertEqual(options["stderr"], subprocess.DEVNULL)
                inspect_calls.append(args)
                if args == ("volume", "inspect", name):
                    row = {
                        "Name": name,
                        "Mountpoint": mountpoint,
                        "Driver": "local",
                        "Labels": {"io.oc-box.workspace": self.data["id"]},
                    }
                else:
                    self.assertIn(
                        args,
                        (
                            ("container", "inspect", target),
                            ("container", "inspect", "--size", target),
                        ),
                    )
                    row = {
                        "Id": target,
                        "State": {
                            "Status": "running",
                            "Running": True,
                            "Paused": False,
                            "Restarting": False,
                            "StartedAt": self.identity.started_at,
                        },
                        "Config": {"Labels": {"io.oc-box.workspace": self.data["id"]}},
                        "HostConfig": {"NetworkMode": "pasta"},
                        "Mounts": [
                            {
                                "Type": "bind",
                                "Source": str(project),
                                "Destination": str(project),
                            },
                            {
                                "Type": "volume",
                                "Source": str(home),
                                "Name": name,
                                "Destination": self.data["home"],
                            },
                        ],
                    }
                    if "--size" in args:
                        row.update(SizeRw=4096, SizeRootFs=8192)
                options["stdout"].write(json.dumps([row]).encode())
                return subprocess.CompletedProcess(args, 0)

            self.podman.side_effect = inspect
            run_admitted = reads.history_recovery.run_admitted

            def scan(command, gate, **options):
                root = Path(os.readlink(options["cwd"]))
                self.assertIn(root, (project, home))
                prefix = ["podman", "unshare"] if root == home else []
                self.assertEqual(
                    command,
                    prefix
                    + [
                        "du",
                        "--summarize",
                        "--one-file-system",
                        "--block-size=1",
                        "--",
                        ".",
                    ],
                )
                self.assertIs(options["env"], self.reader._owner._engine_env)
                self.assertGreater(options["timeout"], 0)
                self.assertLessEqual(options["timeout"], 5)
                scan_calls.append(root)
                # Exercise the actual descriptor-relative subprocess and du;
                # the synthetic private root needs no engine user namespace.
                return run_admitted(command[len(prefix) :], gate, **options)

            stack.enter_context(
                patch.object(reads.history_recovery, "run_admitted", side_effect=scan)
            )
            filesystem = stack.enter_context(
                patch.object(reads.status_report, "filesystem_usage")
            )

            inventory = reads.ReadQuery(reads.ReadKind.STORAGE)
            result = self.respond(inventory, self.challenge(inventory))
            self.assertEqual(result["private_home_state"], "present")
            self.assertEqual(result["project_status"], "present")
            self.assertIsNone(result["project_bytes"])
            self.assertIsNone(result["private_home_bytes"])
            self.assertIsNone(result["writable_layer_bytes"])
            self.assertEqual(scan_calls, [])
            self.assertFalse(any("--size" in args for args in inspect_calls))

            measure = reads.ReadQuery(reads.ReadKind.MEASURE)
            result = self.respond(measure, self.challenge(measure))
            self.assertEqual(scan_calls, [project, home])
            self.assertEqual(result["writable_layer_bytes"], 4096)
            self.assertEqual(result["rootfs_bytes"], 8192)
            self.assertIs(type(result["project_bytes"]), int)
            self.assertIs(type(result["private_home_bytes"]), int)

            mountpoint = str(project)
            result = self.respond(measure, self.challenge(measure))
            self.assertEqual(result["private_home_state"], "unavailable")
            self.assertIsNone(result["private_home_bytes"])
            self.assertEqual(scan_calls, [project, home, project])
            filesystem.assert_not_called()
