"""Accepted-worker terminal pump tests: only synthetic authorities and socketpairs."""

import base64
from contextlib import contextmanager, nullcontext
from dataclasses import replace
import hmac
import json
import os
from queue import Queue
import socket
import struct
from threading import Event, current_thread
from time import monotonic, sleep
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from oc_box import tui_backend, tui_terminal, web_guest_worker_drain as worker
from oc_box import web_manager_access as manager, web_manager_terminal as terminal
from oc_box import web_manager_acceptors as acceptors
from oc_box import web_manager_document_reads as reads
from oc_box import web_manager_foreground as foreground
from oc_box import web_manager_ingress as ingress
from oc_box import web_manager_native_pair as pairing
from oc_box import web_manager_possession as possession
from oc_box import web_manager_reservations as ports
from oc_box import web_manager_resident_terminal as resident
from oc_box import web_manager_terminal_browser as browser
from oc_box import web_manager_terminal_frames as frames
from oc_box import web_manager_terminal_selection as selection
from oc_box import web_manager_terminal_stream as stream
from oc_box import web_manager_stock_session as stock_session
from oc_box.oc_box import ContainerCommand
from oc_box.web_manager_possession import DocumentPossession
from oc_box.web_studio_guest import GuestGrant
from oc_box import web_studio_guest_binding as bindings
from oc_box.web_studio_guest_native_host import Ready
from oc_box.web_studio_guest_owner import GuestOwnerIdentity
from oc_box.web_studio_guest_prepared_carrier import _TerminalBinding, _TerminalPin
from oc_box.web_studio_guest_prepared_profile import PreparedScope, TerminalIntent
from oc_box.web_studio_guest_resident_producer import HeldResidentOwner
from oc_box.web_studio_guest_terminal_loan import OwnerSocketClient, SEAL_SIZE
from fixture_context import ContextTestCase
from test_web_manager_terminal_commands import detach, resize, typed_input
from test_web_manager_terminal_frames import FixtureEmulator


TERMINALS = b"/api/experimental/session/ses_exact/terminal"
CURRENT = TERMINALS + b"/read"
MINTED = b"/api/experimental/persistent-pty/pty_minted"
ROOT = b"/api/session/ses_exact"
PREPARED_READS = [ROOT, MINTED, TERMINALS, CURRENT, ROOT]


class PumpTests(ContextTestCase):
    def setUp(self):
        self.enter_context(patch.dict(os.environ, {"OC_BOX_CONTAINER": "0"}))
        self.enter_context(
            patch.object(tui_terminal, "TerminalEmulator", FixtureEmulator)
        )
        self.configure_scope("http://127.0.0.1:8123", "http://127.0.0.2:8124")
        self.release = Mock()
        self.handle = tui_backend.TerminalHandle(
            ["synthetic-client"],
            {},
            self.release,
            self.target.session_id,
            existing_only=True,
        )
        self.attach = Mock(return_value=self.handle)
        self.released = Mock(
            return_value=self.handle
        )  # Independent synthetic owner witness.
        self.pty = Mock(spec=terminal._BoundedPTY())
        self.pty.state = "connected"
        self.pty.cleanup_confirmed = True
        self.pty.native_exit_verified = False
        self.pty.send.return_value = True
        self.pty.read.return_value = b""
        self.enter_context(patch.object(terminal, "_BoundedPTY", return_value=self.pty))
        self.workers = worker.AcceptedWorkers(activities_per_worker=1)
        self.addCleanup(self.workers.close, timeout=2)
        self.done = Event()
        self.lease_lost = Event()
        self.results = []
        self.errors = []

    def configure_scope(self, native_origin, manager_origin):
        self.scope = manager.ManagerScope(
            "1" * 32,
            "2" * 32,
            "3" * 64,
            native_origin,
            manager_origin,
        )
        self.browser = GuestGrant(expires_at=monotonic() + 15)
        self.access = manager.ManagerAccess(
            self.scope,
            observe_owner=lambda: self.scope,
            observe_browser=lambda browser: browser,
        )
        self.grant = self.access.approve(
            self.browser, frozenset({manager.Capability.TERMINAL_CONTROL})
        )
        self.target = frames.TerminalTarget(self.scope, "ses_fixture")
        self.approval = frames.TerminalApproval(self.grant, self.target)

    def _selection_fixture(self, *, prepared=False, version="2.4.1"):
        identity = GuestOwnerIdentity(
            "1" * 32,
            "2" * 32,
            "3" * 64,
            "synthetic",
            "http://127.0.0.1:8126",
            123,
            version,
        )
        allocation = ports.DualReservations()
        self.addCleanup(allocation.close)
        pair = allocation.take()
        listening = allocation.activate(
            pair,
            expected_scope=identity,
            recheck=lambda *a, **k: identity,
        )
        owner = HeldResidentOwner(
            Ready(identity, "A" * 43),
            None,
            SimpleNamespace(
                _scope=SimpleNamespace(
                    workdir="/fixture", engine_environment=(("PATH", "/usr/bin"),)
                )
            ),
            SimpleNamespace(
                _box=SimpleNamespace(
                    maintenance_host_env=lambda: {"PATH": "/usr/bin"},
                    ContainerCommand=ContainerCommand,
                ),
                _path="/synthetic/workspace.json",
                _baseline="synthetic",
                _proof=SimpleNamespace(data={"project": "/fixture"}),
                _engine=lambda: ("/proc/synthetic/fd/8", "--remote=false"),
            ),
        )
        self.enter_context(
            patch.object(
                HeldResidentOwner,
                "_control_withheld",
                lambda value: (
                    value is owner and current_thread() is coordinator._foreground
                ),
            )
        )
        requests, replies = Queue(maxsize=1), Queue(maxsize=1)

        def admitted(site, use):
            try:
                self.assertIs(site, pair.manager)
                replies.put(requests.get(timeout=2)(use), timeout=2)
            except Exception as error:
                replies.put(error, timeout=2)

        coordinator = acceptors.PairedAcceptors(
            allocation,
            listening,
            observe=lambda *a, **k: identity,
            native=None,
            manager=admitted,
        )
        self.addCleanup(coordinator.drain_review)
        self.assertTrue(coordinator.start())
        scope = manager.ResidentTerminalScope(
            owner, coordinator, deadline=monotonic() + 2
        )

        transport = pairing.OriginalPairTransport.__new__(pairing.OriginalPairTransport)
        transport._owner, transport._pair = owner, pair
        transport._listening, transport._coordinator = listening, coordinator
        transport._workspace_only = prepared
        lease = transport._resident_lease = bindings._ResidentLease(
            transport, owner, identity
        )
        transport._resident_ready = identity
        transport._selected = stock_session.selected_session(
            pair.native.origin, "ses_exact", "/fixture"
        )
        transport._selected_project = "project_exact"
        self.enter_context(
            patch.object(
                HeldResidentOwner,
                "_borrow",
                lambda candidate, gateway, expected, deadline, **_: (
                    identity
                    if candidate is owner
                    and gateway is transport
                    and expected is identity
                    and monotonic() < deadline
                    else None
                ),
            )
        )
        reader = reads._DocumentReads(
            owner,
            coordinator,
            transport._paired_for,
            None,
            workspace_reads=True,
            browser_page=True,
        )
        end = monotonic() + 10
        response = possession.ResponseWitness(
            listening, object(), object(), b"d" * 32, end
        )
        pair_record = transport._checked_pairing = possession._CheckedPairing(
            listening, response.exchange, response.digest
        )
        document = DocumentPossession(response, pair_record, object(), end)
        mounting = possession.BeforeMountAssociation(
            response, pair_record, object(), end
        )
        grant = reads.ReadGrant(
            reads.ReadScope(identity, pair.native.origin, pair.manager.origin),
            frozenset({manager.Capability.SESSIONS}),
            end,
        )
        key = b"T" * 32
        reader._grant, reader._launch = (
            grant,
            possession._ReadLaunch(mounting, document),
        )
        reader._key = key
        transport._state = SimpleNamespace(
            _reads=reader, _selected_session=transport._selected
        )
        prepared_terminal = (
            resident.NativeTerminal(identity, "ses_exact", "pty_minted", "/fixture", 71)
            if prepared
            else None
        )
        witness = selection.TerminalSelection(
            scope, transport, reader, grant, prepared_terminal=prepared_terminal
        )

        native_requests = []
        metadata_thread = None
        metadata = {
            ROOT: {
                "id": "ses_exact",
                "location": {"directory": "/fixture"},
                "projectID": "project_exact",
                "time": {"created": 1, "updated": 2},
            },
            TERMINALS: [
                {"id": "pty_other", "status": "running"},
                {
                    "id": "pty_reviewed",
                    "status": "running",
                    "sessionID": "ses_exact",
                    "cwd": "/fixture",
                    "pid": 42,
                },
            ],
            CURRENT: {"ptyID": "pty_reviewed"},
        }
        if prepared:
            row = {
                "id": "pty_minted",
                "sessionID": "ses_exact",
                "cwd": "/fixture",
                "pid": 71,
                "status": "running",
            }
            metadata.update({MINTED: row, TERMINALS: [dict(row)], CURRENT: None})
        native = SimpleNamespace(on_request=None)

        def send(raw):
            self.assertIs(current_thread(), metadata_thread)
            method, path, _ = raw.split(b"\r\n", 1)[0].split(b" ")
            self.assertEqual(method, b"GET")
            self.assertEqual(raw.split(b"\r\n\r\n", 1)[1], b"")
            native_requests.append(path)
            if native.on_request is not None:
                if native.on_request(path) is False:
                    return False
            body = json.dumps({"data": metadata[path]}).encode("ascii")
            peer.reply = (
                b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nContent-Type: application/json\r\n"
                + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
                + body
            )
            return True

        peer = SimpleNamespace(
            _native_identity=identity,
            _queued_data=None,
            _rx_credit=None,
            _input=b"",
            _header=None,
            ended=False,
            reply=None,
            open=Mock(),
            send=send,
            advance=Mock(),
            receive=lambda: peer.reply,
            consumed=lambda: setattr(peer, "reply", None),
        )
        proc = Mock()

        def start(original_lease, *, deadline, current, running):
            nonlocal metadata_thread
            metadata_thread = current_thread()
            self.assertIsNot(metadata_thread, coordinator._foreground)
            self.assertIs(original_lease, lease)
            self.assertTrue(current(deadline) and running())
            with coordinator._workers._lock:
                self.assertEqual(
                    sum(
                        len(row.activities)
                        for row in coordinator._workers._workers.values()
                    ),
                    1,
                )
            return peer

        def retire():
            self.assertIs(current_thread(), metadata_thread)
            return True

        proc.start.side_effect = start
        proc.retire.side_effect = retire
        self.enter_context(
            patch.object(selection.duplex, "_DuplexProcess", return_value=proc)
        )

        def connect(operation):
            requests.put(operation, timeout=2)
            return socket.create_connection(pair.manager.address, timeout=2)

        def dispatch(operation):
            with connect(operation):
                return replies.get(timeout=2)

        def upgrade_head(
            nonce, *, root=b"ses_exact", connection=b"keep-alive, Upgrade"
        ):
            proof = hmac.digest(key, selection._DOMAIN + nonce + root, "sha256")
            origin = scope.manager_origin.encode("ascii")
            authority = origin.removeprefix(b"http://")
            proof_word = b".".join(
                base64.urlsafe_b64encode(value).rstrip(b"=") for value in (nonce, proof)
            )
            head = b"\r\n".join(
                (
                    b"GET " + browser.PATH + b" HTTP/1.1",
                    b"Host: " + authority,
                    b"Origin: " + origin,
                    b"Connection: " + connection,
                    b"Upgrade: websocket",
                    b"Sec-WebSocket-Version: 13",
                    b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
                    b"Sec-WebSocket-Protocol: "
                    + browser.PROTOCOL
                    + b", oc-box.proof."
                    + proof_word,
                )
            )
            return head

        def upgrade(nonce, **options):
            return browser.parse_upgrade(
                upgrade_head(nonce, **options),
                authority=pair.manager.authority.encode("ascii"),
                origin=pair.manager.origin.encode("ascii"),
            )

        return SimpleNamespace(
            coordinator=coordinator,
            identity=identity,
            owner=owner,
            reader=reader,
            witness=witness,
            prepared_terminal=prepared_terminal,
            document=document,
            end=end,
            native_requests=native_requests,
            native=native,
            metadata=metadata,
            proc=proc,
            peer=peer,
            connect=connect,
            dispatch=dispatch,
            replies=replies,
            upgrade=upgrade,
            upgrade_head=upgrade_head,
        )

    def test_exact_document_selects_native_pty_in_one_counted_read_without_grant(self):
        fixture = self._selection_fixture()

        def challenge(use):
            return fixture.witness.challenge(use, deadline=fixture.end)

        self.assertIsInstance(
            fixture.dispatch(challenge), resident.ResidentTerminalError
        )
        fixture.reader._approval_reported = True
        nonce = fixture.dispatch(challenge)
        self.assertIs(type(nonce), bytes)
        self.assertEqual(fixture.native_requests, [])
        upgrade = fixture.upgrade(nonce)

        def observe(use):
            observed = fixture.witness.observe(use, upgrade, deadline=fixture.end)
            self.assertIs(observed.worker, use)
            return observed

        observed = fixture.dispatch(observe)
        self.assertIs(type(observed), selection.SelectionObservation)
        self.assertIs(observed.document, fixture.document)
        self.assertIs(observed.terminal.identity, fixture.identity)
        self.assertEqual(observed.terminal.pty_id, "pty_reviewed")
        self.assertEqual(observed.terminal.pty_pid, 42)
        self.assertEqual(fixture.native_requests, list(fixture.metadata))
        self.assertIsInstance(fixture.dispatch(observe), resident.ResidentTerminalError)
        fixture.proc.start.assert_called_once()
        fixture.proc.retire.assert_called_once()
        self.pty.connect.assert_not_called()
        self.assertIs(
            fixture.coordinator.drain_review().verdict, worker.DrainReview.VERIFIED
        )

    def _broker_fixture(self, *, prepared=False, version="2.4.1"):
        fixture = self._selection_fixture(prepared=prepared, version=version)
        fixture.reader._approval_reported = True
        broker = selection.TerminalBroker(fixture.witness)
        proof = hmac.digest(fixture.reader._key, selection._CHALLENGE_DOMAIN, "sha256")
        nonce = fixture.dispatch(
            lambda use: broker.challenge(use, proof=proof, deadline=fixture.end)
        )
        self.assertIs(type(nonce), bytes)
        return fixture, broker, nonce

    def _review_on_foreground(self, fixture, broker, decision):
        tty = foreground._Terminal(-1)
        with (
            patch.object(foreground._Terminal, "check"),
            patch.object(foreground._Terminal, "discard_typeahead") as flushed,
            patch.object(foreground._Terminal, "write") as prompt,
        ):
            answers = []

            def line(**options):
                if flushed.called and not answers:
                    answers.append(decision(**options))
                    return answers[0]
                if answers:
                    return b"\n"  # Exit the general foreground wait explicitly.
                sleep(0.01)
                return None

            deadline = monotonic() + 2
            with patch.object(foreground._Terminal, "line", side_effect=line):
                value = foreground.settings_driver.wait(
                    tty,
                    None,
                    fixture.witness._grant,
                    identity=fixture.identity,
                    held=lambda: monotonic() < deadline,
                    service_session=lambda: broker.service(tty),
                )
            self.assertEqual(value, b"\n")
            flushed.assert_called_once()
            review_text = prompt.call_args.args[0]
            self.assertIn("Project: '/fixture'\n", review_text)
            self.assertIn("Root session: ses_exact\n", review_text)
            target = fixture.prepared_terminal
            pty_id = target.pty_id if target is not None else "pty_reviewed"
            self.assertIn(f"Existing terminal: {pty_id}\n", review_text)
            self.assertIn("Type CONNECT TERMINAL", review_text)
            self.assertNotIn("CREATE AND CONNECT", review_text)

    def test_broker_keeps_native_read_on_worker_across_foreground_and_records_local_reap(
        self,
    ):
        fixture = self._selection_fixture(prepared=True)
        coordinator = fixture.coordinator
        listening = coordinator._listening
        site = listening.prelisten.manager
        snapshot = ingress.PhaseSnapshot(listening, ingress.Phase.MANAGER_READS)
        page = ingress.page.load(
            listening.prelisten,
            chat=True,
            send_only_chat=True,
            settings=True,
            workspace_only=True,
            terminal=True,
            selected=fixture.witness._profile,
        )
        broker = selection.TerminalBroker(fixture.witness)

        def consume(use):
            ingress._exchange(
                coordinator,
                site,
                use,
                lambda *a, **k: snapshot,
                lambda *a, **k: self.fail(
                    "A dedicated terminal request reached generic dispatch."
                ),
                manager_page=page,
                manager_reads=True,
                terminal_broker=lambda: broker,
            )

        proof = hmac.digest(fixture.reader._key, selection._CHALLENGE_DOMAIN, "sha256")
        challenge = (
            b"POST "
            + browser.CHALLENGE_PATH
            + b" HTTP/1.1\r\n"
            + f"Host: {site.authority}\r\nOrigin: {site.origin}\r\n".encode("ascii")
            + b"Content-Type: application/octet-stream\r\nContent-Length: 32\r\n\r\n"
        )
        for value in (proof, b"wrong proof".ljust(32)):
            with fixture.connect(consume) as rejected:
                # The exact signed approval reply is still required.
                fixture.reader._approval_reported = value != proof
                rejected.sendall(challenge + value)
                self.assertIs(
                    type(fixture.replies.get(timeout=2)), resident.ResidentTerminalError
                )
                self.assertEqual(rejected.recv(1), b"")
        with fixture.connect(consume) as request:
            request.sendall(challenge + proof)
            self.assertIsNone(fixture.replies.get(timeout=2))
            response = b"".join(iter(lambda: request.recv(4096), b""))
            head, _, encoded = response.partition(b"\r\n\r\n")
            self.assertIn(b"Content-Length: 43\r\n", head)
            nonce = base64.urlsafe_b64decode(encoded + b"=")
        upgrade = fixture.upgrade(nonce)
        head = fixture.upgrade_head(nonce) + b"\r\n\r\n"
        for invalid in (
            head + b"extra",
            head.replace(
                browser.PATH + b" HTTP", browser.PATH + b"?session=ses_other HTTP"
            ),
            head[:-2] + b"Cookie: forbidden=1\r\n\r\n",
        ):
            with fixture.connect(consume) as rejected:
                rejected.sendall(invalid)
                self.assertIs(
                    type(fixture.replies.get(timeout=2)), ingress.IngressError
                )
                self.assertEqual(rejected.recv(1), b"")
        fixture.proc.start.assert_not_called()
        self.enter_context(
            patch.object(resident.workspace_control, "unchanged", return_value=True)
        )
        self.enter_context(
            patch.object(
                resident.workspace_control,
                "admission",
                side_effect=lambda *a, **k: nullcontext(),
            )
        )

        def reaped():
            self.pty.returncode = 0
            self.pty.fd = self.pty.process = None

        self.pty.disconnect.side_effect = reaped
        peer = fixture.connect(consume)
        self.addCleanup(peer.close)
        peer.sendall(head)

        def approve(*, deadline, cancelled):
            self.assertFalse(cancelled())
            self.assertEqual(fixture.native_requests, PREPARED_READS * 2)
            self.pty.connect.assert_not_called()
            fixture.proc.retire.assert_not_called()
            peer.settimeout(0.02)
            try:
                with self.assertRaises(TimeoutError):
                    peer.recv(1)
            finally:
                peer.settimeout(2)
            return b"CONNECT TERMINAL\n"

        self._review_on_foreground(fixture, broker, approve)
        self.assertIs(type(broker.prepared), resident._PreparedTerminal)
        self.assertEqual(self.read_exact(peer, len(upgrade.reply)), upgrade.reply)
        # A local-client publication means that the direct client spawned.
        self.assertEqual(
            self.read_exact(peer, 2 + stream._HEADER.size),
            b"\x82\x09"
            + stream._HEADER.pack(b"OMS\x01", stream.Record.LOCAL_CLIENT, 0),
        )
        self.assertEqual(fixture.native_requests, PREPARED_READS * 4)
        fixture.proc.start.assert_called_once()
        fixture.proc.retire.assert_called_once()
        fixture.peer.open.assert_called_once()
        self.pty.connect.assert_called_once()
        attempt = broker.prepared.native_attempt
        self.assertIs(attempt.terminal, fixture.prepared_terminal)
        self.assertEqual(attempt.minted_project, "project_exact")
        command = self.pty.connect.call_args.args[0]
        self.assertEqual(
            command[-7:],
            [
                resident.session_terminal.RESIDENT_MINTED_ARGUMENT,
                "pty_minted",
                "123",
                attempt.attachment_id,
                "71",
                "project_exact",
                fixture.identity.version,
            ],
        )
        peer.close()
        self.assertIsNone(fixture.replies.get(timeout=2))
        self.assertTrue(fixture.owner._terminal_claim.locked())
        self.assertIsNone(
            broker.prepared.pending_for_stop(
                owner=fixture.owner, coordinator=fixture.coordinator
            )
        )
        self.assertIs(
            fixture.coordinator.drain_review().verdict, worker.DrainReview.UNCONFIRMED
        )
        launch = foreground._ForegroundLaunch(
            fixture.owner, fixture.identity, frozenset()
        )
        launch._terminal_broker = broker
        launch.state = SimpleNamespace(coordinator=fixture.coordinator)
        self.assertIs(launch.terminal_prepared, broker.prepared)
        pending = launch.pending_terminal_for_stop()
        self.assertIs(pending.attempt, attempt)
        self.assertFalse(fixture.coordinator._workers.drained())

    def test_broker_rejects_nonoriginal_root_and_spends_the_signed_upgrade_attempt(
        self,
    ):
        fixture, broker, nonce = self._broker_fixture()
        wrong = fixture.upgrade(nonce, root=b"ses_other")
        right = fixture.upgrade(nonce, connection=b"Upgrade")
        for upgrade in (wrong, right):
            result = fixture.dispatch(
                lambda use: broker.serve(use, upgrade, deadline=fixture.end)
            )
            self.assertIs(type(result), resident.ResidentTerminalError)
        fixture.proc.start.assert_not_called()
        self.pty.connect.assert_not_called()
        self.assertIsNone(broker.prepared)
        self.assertFalse(fixture.owner._terminal_claim.locked())

    def test_broker_does_not_prepare_if_pty_changes_during_review(self):
        fixture, broker, nonce = self._broker_fixture()
        upgrade = fixture.upgrade(nonce)
        with fixture.connect(
            lambda use: broker.serve(use, upgrade, deadline=fixture.end)
        ) as peer:

            def approve(**_):
                fixture.metadata[b"/api/experimental/session/ses_exact/terminal"][1][
                    "pid"
                ] = 43
                return b"CONNECT TERMINAL\n"

            self._review_on_foreground(fixture, broker, approve)
            self.assertIs(
                type(fixture.replies.get(timeout=2)), resident.ResidentTerminalError
            )
            self.assertEqual(peer.recv(1), b"")
        fixture.proc.retire.assert_called_once()
        self.pty.connect.assert_not_called()
        self.assertIsNone(broker.prepared)
        self.assertFalse(fixture.owner._terminal_claim.locked())

    def test_metadata_retirement_failure_preserves_spent_review_without_upgrade(self):
        fixture, broker, nonce = self._broker_fixture()
        fixture.proc.retire.side_effect = None
        fixture.proc.retire.return_value = False
        upgrade = fixture.upgrade(nonce)
        with fixture.connect(
            lambda use: broker.serve(use, upgrade, deadline=fixture.end)
        ) as peer:
            self._review_on_foreground(
                fixture, broker, lambda **_: b"CONNECT TERMINAL\n"
            )
            self.assertIs(
                type(fixture.replies.get(timeout=2)), resident.ResidentTerminalError
            )
            self.assertEqual(peer.recv(1), b"")
        self.pty.connect.assert_not_called()
        self.assertTrue(fixture.owner._terminal_claim.locked())
        self.assertIsNone(broker.prepared.native_attempt)
        self.assertIs(
            fixture.coordinator.drain_review().verdict, worker.DrainReview.UNCONFIRMED
        )
        self.assertIsNone(
            broker.prepared.pending_for_stop(
                owner=fixture.owner, coordinator=fixture.coordinator
            )
        )

    def test_browser_bytes_arriving_during_host_review_fence_original_exchange(self):
        fixture, broker, nonce = self._broker_fixture()
        upgrade = fixture.upgrade(nonce)
        with fixture.connect(
            lambda use: broker.serve(use, upgrade, deadline=fixture.end)
        ) as peer:

            def approve(*, deadline, cancelled):
                peer.sendall(b"trailing request bytes before 101")
                until = min(deadline, monotonic() + 2)
                while not cancelled() and monotonic() < until:
                    sleep(0.01)
                self.assertTrue(cancelled())
                return b"CONNECT TERMINAL\n"

            self._review_on_foreground(fixture, broker, approve)
            self.assertIs(
                type(fixture.replies.get(timeout=2)), resident.ResidentTerminalError
            )
        self.pty.connect.assert_not_called()
        self.assertIsNone(broker.prepared)
        self.assertFalse(fixture.owner._terminal_claim.locked())

    def _prepared_terminal_fixture(self, *, version="2.4.1"):
        fixture, broker, nonce = self._broker_fixture(prepared=True, version=version)
        held = False

        @contextmanager
        def admission(path, *, timeout):
            nonlocal held
            self.assertFalse(held)
            self.assertIsNot(current_thread(), fixture.coordinator._foreground)
            self.assertEqual(path, "/synthetic/workspace.json")
            self.assertGreater(timeout, 0)
            fixture.proc.retire.assert_called_once()
            held = True
            try:
                yield
            finally:
                held = False

        self.enter_context(
            patch.object(resident.workspace_control, "admission", side_effect=admission)
        )
        fixture.unchanged = self.enter_context(
            patch.object(resident.workspace_control, "unchanged", return_value=True)
        )
        upgrade = fixture.upgrade(nonce)
        fixture.peer_stream = fixture.connect(
            lambda use: broker.serve(use, upgrade, deadline=fixture.end)
        )
        self.addCleanup(fixture.peer_stream.close)
        return fixture, broker, upgrade

    def test_approved_broker_spawns_only_the_original_loan_under_admission(self):
        fixture, broker, upgrade = self._prepared_terminal_fixture()
        identity, custody = fixture.identity, fixture.owner.custody
        target = fixture.prepared_terminal
        scope = PreparedScope(
            (
                identity.workspace_id,
                identity.container_id,
                identity.started_at,
                identity.generation,
            ),
            b"S" * SEAL_SIZE,
            target.directory,
            "/private",
            None,
            terminal_intent=TerminalIntent(target.session_id),
        )
        channel = object.__new__(OwnerSocketClient)
        channel._seal, channel._port = scope.seal, 8126
        custody._held = SimpleNamespace(_scope=scope)
        custody._terminal_socket_client = channel
        custody._seal = scope.seal
        foreground = SimpleNamespace()
        custody._first_terminal = _TerminalBinding(
            _TerminalPin(foreground, target.session_id), target
        )
        foreground._terminal_binding = custody._first_terminal
        custody._terminal_uncertain = False
        command = ["fixed-borrowed-client"]
        descriptors = (123, 124)
        events = []

        @contextmanager
        def loan(chosen, attempt, password, *, deadline):
            self.assertIs(chosen, channel)
            self.assertIs(attempt.terminal, target)
            self.assertEqual(password, fixture.owner.ready.password)
            self.assertGreater(deadline, monotonic())
            fixture.proc.retire.assert_called_once()
            self.assertIsNone(broker.prepared.native_attempt)
            events.append("loan")
            try:
                yield command, descriptors
            finally:
                events.append("closed")

        def start(argv, env, **options):
            self.assertEqual(events, ["loan"])
            self.assertIs(argv, command)
            self.assertEqual(env, {})
            self.assertEqual(options["_pass_fds"], descriptors)
            self.assertIs(broker.prepared.native_attempt.terminal, target)
            events.append("spawn")

        self.pty.connect.side_effect = start
        with (
            patch.object(resident.attachment, "prepare_child", side_effect=loan),
            patch.object(
                resident, "_command", side_effect=AssertionError("legacy exec")
            ),
        ):
            self._review_on_foreground(
                fixture, broker, lambda **_: b"CONNECT TERMINAL\n"
            )
            peer = fixture.peer_stream
            self.assertEqual(self.read_exact(peer, len(upgrade.reply)), upgrade.reply)
            self.assertEqual(
                self.read_exact(peer, 2 + stream._HEADER.size),
                b"\x82\x09"
                + stream._HEADER.pack(b"OMS\x01", stream.Record.LOCAL_CLIENT, 0),
            )
            self.assertEqual(events, ["loan", "spawn", "closed"])
            peer.close()
            result = fixture.replies.get(timeout=2)
            self.assertIs(type(result), stream.StreamResult)
            self.assertFalse(result.activity_confirmed)
            self.assertIsNone(broker.prepared._native_exit)

    def test_broker_only_attaches_to_the_prepared_pty_after_typed_connect_review(self):
        # Owner admission is synthetic. The terminal must preserve that
        # exact identity rather than repeat a release choice downstream.
        fixture, broker, upgrade = self._prepared_terminal_fixture(version="2.4.3")

        def approve(*, deadline, cancelled):
            self.assertFalse(cancelled())
            self.assertEqual(fixture.native_requests, PREPARED_READS * 2)
            fixture.proc.retire.assert_not_called()
            self.pty.connect.assert_not_called()
            return b"CONNECT TERMINAL\n"

        def reaped():
            self.pty.returncode = 0
            self.pty.fd = self.pty.process = None

        self.pty.disconnect.side_effect = reaped
        self._review_on_foreground(fixture, broker, approve)
        peer = fixture.peer_stream
        self.assertEqual(self.read_exact(peer, len(upgrade.reply)), upgrade.reply)

        def record():
            first, count = self.read_exact(peer, 2)
            self.assertEqual(first, 0x82)
            if count == 126:
                (count,) = struct.unpack("!H", self.read_exact(peer, 2))
            payload = self.read_exact(peer, count)
            _, kind, size = stream._HEADER.unpack_from(payload)
            body = payload[stream._HEADER.size :]
            self.assertEqual(size, len(body))
            return stream.Record(kind), body

        self.assertEqual(record(), (stream.Record.LOCAL_CLIENT, b""))
        self.assertEqual(record()[0], stream.Record.VIEWPORT)
        self.assertEqual(fixture.native_requests, PREPARED_READS * 4)
        self.assertIsNone(fixture.metadata[CURRENT])
        attempt = broker.prepared.native_attempt
        self.assertIs(attempt.terminal, fixture.prepared_terminal)
        self.assertEqual(attempt.minted_project, "project_exact")
        self.assertEqual(
            self.pty.connect.call_args.args[0][-7:],
            [
                resident.session_terminal.RESIDENT_MINTED_ARGUMENT,
                "pty_minted",
                "123",
                attempt.attachment_id,
                "71",
                "project_exact",
                fixture.identity.version,
            ],
        )
        # A popout/redock changes renderer geometry via the same stream.
        for serial, revision, columns, rows in ((1, 0, 100, 31), (2, 1, 80, 24)):
            payload = resize(columns, rows, serial=serial, revision=revision)
            mask = b"abcd"
            peer.sendall(
                bytes((0x82, 0x80 | len(payload)))
                + mask
                + bytes(
                    byte ^ mask[index % len(mask)] for index, byte in enumerate(payload)
                )
            )
            self.assertEqual(
                record(),
                (
                    stream.Record.RESIZE_ACK,
                    stream._SIZE_ACK.pack(serial, revision + 1, columns, rows),
                ),
            )
            self.assertEqual(record()[0], stream.Record.VIEWPORT)
        fixture.proc.start.assert_called_once()
        fixture.peer.open.assert_called_once()
        fixture.proc.retire.assert_called_once()
        self.pty.connect.assert_called_once()
        self.assertIs(broker.prepared.native_attempt, attempt)
        peer.close()
        self.assertIs(type(fixture.replies.get(timeout=2)), stream.StreamResult)
        self.assertTrue(fixture.owner._terminal_claim.locked())
        self.assertIs(
            fixture.coordinator.drain_review().verdict, worker.DrainReview.UNCONFIRMED
        )
        pending = broker.prepared.pending_for_stop(
            owner=fixture.owner, coordinator=fixture.coordinator
        )
        self.assertIs(pending.attempt, attempt)
        self.assertIsNone(pending.native_exit)
        with self.assertRaises(resident.ResidentTerminalError):
            broker.prepared.serve(rechecked=fixture.prepared_terminal)
        self.pty.connect.assert_called_once()

    def test_prepared_exit_receipt_is_bound_to_attempt_and_original_worker_drain(self):
        for case, verified, cleanup in (
            ("exact", True, True),
            ("status without passive proof", False, True),
            ("unclosed local I/O", True, False),
        ):
            with self.subTest(case=case):
                self.pty.state = "connected"
                self.pty.cleanup_confirmed = True
                self.pty.native_exit_verified = False
                fixture, broker, upgrade = self._prepared_terminal_fixture()
                exited = Event()

                def read(_limit):
                    if exited.is_set():
                        self.pty.state = "exited"
                        self.pty.native_exit_verified = verified
                        self.pty.cleanup_confirmed = cleanup
                        self.pty.returncode = (
                            resident.session_terminal.RESIDENT_MINTED_EXITED_ZERO
                        )
                        self.pty.fd = self.pty.process = None
                    return b""

                self.pty.read.side_effect = read
                self._review_on_foreground(
                    fixture, broker, lambda **_: b"CONNECT TERMINAL\n"
                )
                peer = fixture.peer_stream
                self.assertEqual(
                    self.read_exact(peer, len(upgrade.reply)), upgrade.reply
                )
                self.assertEqual(
                    self.read_exact(peer, 2 + stream._HEADER.size),
                    b"\x82\x09"
                    + stream._HEADER.pack(b"OMS\x01", stream.Record.LOCAL_CLIENT, 0),
                )
                attempt = broker.prepared.native_attempt
                self.assertIs(attempt.terminal, fixture.prepared_terminal)

                def pending_for_stop():
                    return broker.prepared.pending_for_stop(
                        owner=fixture.owner, coordinator=fixture.coordinator
                    )

                self.assertIsNone(pending_for_stop())
                exited.set()
                result = fixture.replies.get(timeout=2)
                self.assertIs(type(result), stream.StreamResult)
                self.assertIs(result.status.local_cleanup_confirmed, cleanup)
                self.assertFalse(result.activity_confirmed)
                self.assertIsNone(pending_for_stop())
                self.assertIs(
                    fixture.coordinator.drain_review().verdict,
                    worker.DrainReview.UNCONFIRMED,
                )
                pending = pending_for_stop()
                if not cleanup:
                    self.assertIsNone(pending)
                    continue
                self.assertIs(pending.attempt, attempt)
                if not verified:
                    self.assertIsNone(pending.native_exit)
                    continue
                self.assertIs(type(pending.native_exit), worker._NativeTerminalExit)
                self.assertIs(pending.native_exit.attempt, attempt)
                with patch.object(
                    fixture.coordinator._workers,
                    "_pending_terminal",
                    replace(pending, native_exit=worker._NativeTerminalExit(attempt)),
                ):
                    self.assertIsNone(pending_for_stop())

    def test_prepared_terminal_requires_connect_phrase_and_never_retries(self):
        fixture, broker, _ = self._prepared_terminal_fixture()
        self._review_on_foreground(
            fixture, broker, lambda **_: b"CREATE AND CONNECT TERMINAL\n"
        )
        self.assertIsNone(fixture.replies.get(timeout=2))
        self.assertEqual(fixture.peer_stream.recv(1), b"")
        self.assertIsNone(broker.prepared)
        self.assertFalse(fixture.owner._terminal_claim.locked())
        self.assertTrue(fixture.witness._spent)
        self.assertEqual(fixture.native_requests, PREPARED_READS * 2)
        fixture.proc.start.assert_called_once()
        fixture.proc.retire.assert_called_once()
        self.pty.connect.assert_not_called()
        self.assertIs(
            fixture.coordinator.drain_review().verdict, worker.DrainReview.UNCONFIRMED
        )

    def test_existing_only_observation_does_not_authorize_an_empty_terminal(self):
        fixture, _, nonce = self._broker_fixture()
        fixture.metadata.update({TERMINALS: [], CURRENT: None})
        upgrade = fixture.upgrade(nonce)
        result = fixture.dispatch(
            lambda use: fixture.witness.observe(use, upgrade, deadline=fixture.end)
        )
        self.assertIs(type(result), resident.ResidentTerminalError)
        self.assertEqual(fixture.native_requests, [ROOT, TERMINALS, CURRENT])
        self.assertFalse(fixture.owner._terminal_claim.locked())
        self.pty.connect.assert_not_called()

    def test_broker_cannot_offer_connection_to_an_empty_terminal(self):
        fixture, broker, nonce = self._broker_fixture()
        fixture.metadata.update({TERMINALS: [], CURRENT: None})
        upgrade = fixture.upgrade(nonce)
        result = fixture.dispatch(
            lambda use: broker.serve(use, upgrade, deadline=fixture.end)
        )
        self.assertIs(type(result), resident.ResidentTerminalError)
        self.assertIsNone(broker.prepared)
        self.assertEqual(fixture.native_requests, [ROOT, TERMINALS, CURRENT])
        self.pty.connect.assert_not_called()
        self.assertIs(
            fixture.coordinator.drain_review().verdict, worker.DrainReview.VERIFIED
        )

    def test_workspace_only_selection_refuses_missing_prepared_receipt(self):
        fixture = self._selection_fixture(prepared=True)
        witness = fixture.witness
        with self.assertRaises(resident.ResidentTerminalError):
            selection.TerminalSelection(
                witness._scope, witness._transport, fixture.reader, witness._grant
            )
        self.assertEqual(fixture.native_requests, [])
        fixture.proc.start.assert_not_called()
        self.pty.connect.assert_not_called()

    def test_prepared_terminal_requires_the_original_identity_root_directory_and_pid(
        self,
    ):
        fixture = self._selection_fixture(prepared=True)
        witness = fixture.witness
        for changes in (
            {"identity": replace(fixture.identity)},
            {"session_id": "ses_other"},
            {"directory": "/other"},
            {"pty_id": "pty_other/metadata"},
            {"pty_pid": None},
            {"pty_pid": True},
            {"pty_pid": 0},
        ):
            with self.subTest(changes=changes):
                prepared = replace(fixture.prepared_terminal, **changes)
                with self.assertRaises(resident.ResidentTerminalError):
                    selection.TerminalSelection(
                        witness._scope,
                        witness._transport,
                        fixture.reader,
                        witness._grant,
                        prepared_terminal=prepared,
                    )
        self.assertEqual(fixture.native_requests, [])
        fixture.proc.start.assert_not_called()
        self.pty.connect.assert_not_called()

    def test_prepared_terminal_final_read_refuses_a_competing_terminal(self):
        fixture, broker, _ = self._prepared_terminal_fixture()

        def competing_terminal(path):
            if path == TERMINALS and fixture.native_requests.count(TERMINALS) == 4:
                fixture.metadata[TERMINALS].append(
                    {"id": "pty_other", "status": "exited"}
                )

        fixture.native.on_request = competing_terminal
        self._review_on_foreground(fixture, broker, lambda **_: b"CONNECT TERMINAL\n")
        self.assertIs(
            type(fixture.replies.get(timeout=2)), resident.ResidentTerminalError
        )
        self.assertEqual(fixture.peer_stream.recv(1), b"")
        self.assertEqual(fixture.native_requests, PREPARED_READS * 4)
        self.assertIsNone(broker.prepared.native_attempt)
        self.assertTrue(fixture.owner._terminal_claim.locked())
        self.pty.connect.assert_not_called()
        self.assertIs(
            fixture.coordinator.drain_review().verdict, worker.DrainReview.UNCONFIRMED
        )

    def test_prepared_terminal_requires_exact_receipt_after_final_read(self):
        fixture, broker, _ = self._prepared_terminal_fixture()
        selected = selection._selected

        def substitute(*args, **kwargs):
            target = selected(*args, **kwargs)
            if fixture.native_requests == PREPARED_READS * 4:
                # Matching fields are insufficient at the counted attach boundary.
                return replace(target)
            return target

        with patch.object(selection, "_selected", side_effect=substitute):
            self._review_on_foreground(
                fixture, broker, lambda **_: b"CONNECT TERMINAL\n"
            )
            self.assertIsInstance(
                fixture.replies.get(timeout=2), resident.ResidentTerminalError
            )
        self.assertEqual(fixture.peer_stream.recv(1), b"")
        self.assertIsNone(broker.prepared.native_attempt)
        fixture.proc.retire.assert_called_once()
        self.pty.connect.assert_not_called()
        self.assertIs(
            fixture.coordinator.drain_review().verdict, worker.DrainReview.UNCONFIRMED
        )

    def test_prepared_terminal_rechecks_stop_intent_before_attach_spawn(self):
        fixture, broker, upgrade = self._prepared_terminal_fixture()

        def publish_stop(path):
            if path == ROOT and fixture.native_requests == PREPARED_READS * 4:
                fixture.unchanged.return_value = False

        fixture.native.on_request = publish_stop
        self._review_on_foreground(fixture, broker, lambda **_: b"CONNECT TERMINAL\n")
        peer = fixture.peer_stream
        self.assertEqual(self.read_exact(peer, len(upgrade.reply)), upgrade.reply)
        result = fixture.replies.get(timeout=2)
        self.assertIs(type(result), stream.StreamResult)
        self.assertEqual(result.status.reason, "client-launch")
        self.assertIsNone(broker.prepared.native_attempt)
        self.assertEqual(fixture.native_requests, PREPARED_READS * 4)
        fixture.unchanged.assert_called_once()
        self.pty.connect.assert_not_called()
        self.assertIs(
            fixture.coordinator.drain_review().verdict, worker.DrainReview.UNCONFIRMED
        )

    def test_changed_prepared_pty_or_root_refuses_connect_without_fallback(self):
        for case in (
            "missing reply",
            "wrong metadata PID",
            "wrong list PID",
            "disappeared PTY",
            "current PTY already selected",
            "wrong root project",
            "child session",
        ):
            with self.subTest(case=case):
                fixture, broker, _ = self._prepared_terminal_fixture()

                def approve(**_):
                    if case == "missing reply":
                        fixture.native.on_request = lambda path: path != MINTED
                    elif case == "wrong metadata PID":
                        fixture.metadata[MINTED]["pid"] += 1
                    elif case == "wrong list PID":
                        fixture.metadata[TERMINALS][0]["pid"] += 1
                    elif case == "disappeared PTY":
                        fixture.metadata[TERMINALS].clear()
                    elif case == "current PTY already selected":
                        fixture.metadata[CURRENT] = {"ptyID": "pty_minted"}
                    elif case == "wrong root project":
                        fixture.metadata[ROOT]["projectID"] = "project_other"
                    else:
                        fixture.metadata[ROOT]["parentID"] = "ses_other"
                    return b"CONNECT TERMINAL\n"

                self._review_on_foreground(fixture, broker, approve)
                self.assertIsInstance(fixture.replies.get(timeout=2), ValueError)
                self.assertEqual(fixture.peer_stream.recv(1), b"")
                self.assertTrue(fixture.witness._spent)
                fixture.proc.start.assert_called_once()
                fixture.proc.retire.assert_called_once()
                self.assertFalse(fixture.owner._terminal_claim.locked())
                self.assertIsNone(broker.prepared)
                self.pty.connect.assert_not_called()
                self.assertIs(
                    fixture.coordinator.drain_review().verdict,
                    worker.DrainReview.UNCONFIRMED,
                )

    def test_prepared_terminal_without_an_attach_still_fences_normal_drain(self):
        fixture, broker, _ = self._prepared_terminal_fixture()
        retire = fixture.proc.retire.side_effect

        def lose_original_document():
            fixture.reader._approval_reported = False
            return retire()

        fixture.proc.retire.side_effect = lose_original_document
        self._review_on_foreground(fixture, broker, lambda **_: b"CONNECT TERMINAL\n")
        self.assertIs(
            type(fixture.replies.get(timeout=2)), resident.ResidentTerminalError
        )
        self.assertEqual(fixture.peer_stream.recv(1), b"")
        self.assertEqual(fixture.native_requests, PREPARED_READS * 4)
        self.pty.connect.assert_not_called()
        self.assertIsNone(broker.prepared.native_attempt)
        self.assertTrue(fixture.owner._terminal_claim.locked())
        self.assertIs(
            fixture.coordinator.drain_review().verdict, worker.DrainReview.UNCONFIRMED
        )
        self.assertIsNone(
            broker.prepared.pending_for_stop(
                owner=fixture.owner, coordinator=fixture.coordinator
            )
        )

    def test_prepared_terminal_refuses_peer_loss_before_and_after_metadata_retirement(
        self,
    ):
        for stage in ("final metadata read", "metadata retirement"):
            for loss in ("early bytes", "half close"):
                with self.subTest(stage=stage, loss=loss):
                    fixture, broker, _ = self._prepared_terminal_fixture()
                    peer = fixture.peer_stream
                    retire = fixture.proc.retire.side_effect

                    def lose_peer():
                        if loss == "early bytes":
                            peer.sendall(b"before upgrade")
                        else:
                            peer.shutdown(socket.SHUT_WR)

                    def finishing_read(path):
                        if (
                            path == ROOT
                            and fixture.native_requests == PREPARED_READS * 4
                        ):
                            lose_peer()

                    def retiring():
                        confirmed = retire()
                        lose_peer()
                        return confirmed

                    if stage == "final metadata read":
                        fixture.native.on_request = finishing_read
                    else:
                        fixture.proc.retire.side_effect = retiring

                    self._review_on_foreground(
                        fixture, broker, lambda **_: b"CONNECT TERMINAL\n"
                    )
                    self.assertIs(
                        type(fixture.replies.get(timeout=2)),
                        resident.ResidentTerminalError,
                    )
                    try:
                        self.assertEqual(peer.recv(1), b"")
                    except ConnectionResetError:
                        self.assertEqual(loss, "early bytes")
                    self.assertEqual(fixture.native_requests, PREPARED_READS * 4)
                    fixture.proc.retire.assert_called_once()
                    self.assertIsNone(broker.prepared.native_attempt)
                    self.pty.connect.assert_not_called()
                    self.assertIs(
                        fixture.coordinator.drain_review().verdict,
                        worker.DrainReview.UNCONFIRMED,
                    )

    def test_terminal_101_refuses_bytes_arriving_after_writable_validation(self):
        owned, peer = socket.socketpair()
        with owned, peer:
            peer.setblocking(False)
            pump = object.__new__(stream._Pump)
            pump.stream = owned
            pump.use = object()
            pump.end = monotonic() + 2
            pump.admission = SimpleNamespace(
                upgrade=SimpleNamespace(
                    reply=b"HTTP/1.1 101 Switching Protocols\r\n\r\n"
                ),
                workers=SimpleNamespace(current=lambda _: True),
            )

            def ready(event, deadline, authorize):
                self.assertTrue(pump._flags(event, 0) & event)
                self.assertLess(monotonic(), deadline)
                self.assertTrue(authorize())
                peer.sendall(b"before upgrade")
                return True

            pump._ready = ready
            pump.authorized = lambda *_: True
            with self.assertRaises(stream.TerminalStreamError):
                pump.upgrade()
            with self.assertRaises(BlockingIOError):
                peer.recv(1)

    def run_worker(self, *, small_buffer=False, upgrade=None, single_lifetime=False):
        owned, peer = socket.socketpair()
        self.addCleanup(peer.close)
        peer.settimeout(2)
        if small_buffer:
            owned.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)

        def run(use):
            admitted = stream.TerminalStreamAdmission(
                self.workers,
                use,
                object(),
                self.access,
                self.approval,
                self.browser,
                self.scope.manager_origin,
                upgrade=upgrade,
                single_lifetime=single_lifetime,
            )
            owner_thread = current_thread()

            def observe(original, *, lease, deadline):
                if (
                    current_thread() is not owner_thread
                    or original is not admitted
                    or (
                        lease is not None
                        and (lease is not self.handle or self.lease_lost.is_set())
                    )
                    or monotonic() >= deadline
                ):
                    return None
                return admitted

            try:
                self.results.append(
                    stream.pump_terminal_stream(
                        admitted,
                        observe=observe,
                        attach=self.attach,
                        observe_released=None if single_lifetime else self.released,
                    )
                )
                self.worker_live_after_run = self.workers.current(use)
            except Exception as error:
                self.errors.append(error)
            finally:
                self.done.set()

        if not self.workers.dispatch(owned, run):
            owned.close()
            self.fail("Synthetic worker was not counted.")
        return peer

    def result(self):
        self.assertTrue(self.done.wait(2), "Original worker did not leave its pump.")
        self.assertEqual(self.errors, [])
        self.assertEqual(len(self.results), 1)
        return self.results[0]

    def read_exact(self, sock, size):
        data = bytearray()
        while len(data) < size:
            part = sock.recv(size - len(data))
            self.assertTrue(part, "Truncated output record.")
            data.extend(part)
        return bytes(data)

    def header(self, sock):
        magic, kind, size = stream._HEADER.unpack(
            self.read_exact(sock, stream._HEADER.size)
        )
        self.assertEqual(magic, b"OMS\x01")
        self.assertLessEqual(
            size, stream.MAX_VIEWPORT_JSON_BYTES + stream._COUNTERS.size
        )
        return stream.Record(kind), size

    def read_record(self, sock):
        kind, size = self.header(sock)
        return kind, self.read_exact(sock, size)

    def started(self, sock):
        self.assertEqual(self.read_record(sock), (stream.Record.LOCAL_CLIENT, b""))
        kind, body = self.read_record(sock)
        self.assertEqual(kind, stream.Record.VIEWPORT)
        self.assertEqual(stream._COUNTERS.unpack_from(body), (1, 0))
        self.assertEqual(json.loads(body[stream._COUNTERS.size :])["columns"], 80)

    def test_fragmented_binary_input_resize_and_detach_share_one_counted_lease(self):
        peer = self.run_worker()
        self.started(peer)
        data = b"\x00\x03\xff\x1b[19~"
        request = typed_input(data)
        peer.sendall(request[:-1])
        peer.settimeout(0.06)
        with self.assertRaises(TimeoutError):
            peer.recv(1)
        self.pty.send.assert_not_called()
        peer.settimeout(2)
        peer.sendall(request[-1:])
        kind, body = self.read_record(peer)
        self.assertEqual(
            (kind, stream._COUNTERS.unpack(body)), (stream.Record.INPUT_ACK, (1, 0))
        )
        self.pty.send.assert_called_once_with(data)

        peer.sendall(resize(10, 4, serial=2))
        kind, body = self.read_record(peer)
        self.assertEqual(
            (kind, stream._SIZE_ACK.unpack(body)),
            (stream.Record.RESIZE_ACK, (2, 1, 10, 4)),
        )
        kind, body = self.read_record(peer)
        self.assertEqual(kind, stream.Record.VIEWPORT)
        self.assertEqual(stream._COUNTERS.unpack_from(body), (2, 1))
        self.assertEqual(json.loads(body[stream._COUNTERS.size :])["columns"], 10)

        peer.sendall(detach(3))
        kind, body = self.read_record(peer)
        self.assertEqual(kind, stream.Record.RETIRED)
        self.assertEqual(stream._RETIRE.unpack_from(body), (3, 1))
        self.assertEqual(body[stream._RETIRE.size :], b"detached")
        result = self.result()
        self.assertEqual(
            result.status, terminal.TerminalStatus("retired", "detached", True)
        )
        self.assertTrue(result.retirement_sent)
        self.assertTrue(result.activity_confirmed)
        self.assertFalse(self.worker_live_after_run)
        self.assertEqual(peer.recv(1), b"")
        self.assertIs(self.workers.close_review(timeout=2), worker.DrainReview.VERIFIED)
        self.attach.assert_called_once_with(
            self.scope.workspace_id, "ses_fixture", existing_only=True
        )
        self.release.assert_called_once()
        self.assertIs(self.released.call_args.kwargs["lease"], self.handle)

    def test_backpressured_viewport_never_appends_retirement_to_partial_record(self):
        peer = self.run_worker(small_buffer=True)
        self.started(peer)
        peer.sendall(resize(400, 160))
        self.assertEqual(self.read_record(peer)[0], stream.Record.RESIZE_ACK)
        kind, size = self.header(peer)
        self.assertEqual(kind, stream.Record.VIEWPORT)
        self.assertGreater(size, 100_000)
        # The worker times out writing this body. Do not drain it while active.
        result = self.result()
        self.assertFalse(result.retirement_sent)
        self.assertTrue(result.activity_confirmed)
        sent = 0
        while part := peer.recv(8192):
            sent += len(part)
        self.assertLess(sent, size)
        self.pty.send.assert_not_called()
        self.release.assert_called_once()

    def test_lease_revocation_during_partial_command_does_not_dispatch_or_restart(self):
        peer = self.run_worker()
        self.started(peer)
        peer.sendall(typed_input(b"xy")[:-1])
        self.lease_lost.set()
        result = self.result()
        self.assertEqual(result.status.reason, "authorization-lost")
        self.assertFalse(result.retirement_sent)
        self.assertTrue(result.activity_confirmed)
        try:
            self.assertEqual(peer.recv(1), b"")
        except ConnectionResetError:
            pass  # The unread command prefix may reset the closed exchange.
        self.pty.send.assert_not_called()
        self.attach.assert_called_once()
        self.release.assert_called_once()

    def test_local_cleanup_cannot_discharge_missing_owner_release_proof(self):
        self.released.return_value = None
        peer = self.run_worker()
        self.started(peer)
        peer.sendall(detach())
        kind, body = self.read_record(peer)
        self.assertEqual(kind, stream.Record.RETIRED)
        self.assertEqual(
            stream._RETIRE.unpack_from(body), (1, 1)
        )  # Local cleanup only.
        result = self.result()
        self.assertTrue(result.retirement_sent)
        self.assertTrue(result.status.local_cleanup_confirmed)
        self.assertFalse(result.activity_confirmed)
        self.assertIs(
            self.workers.close_review(timeout=2), worker.DrainReview.UNCONFIRMED
        )

    def test_single_lifetime_refuses_detach_opcode(self):
        self._exercise_forbidden_detach(detach())

    def test_single_lifetime_refuses_the_whole_input_containing_ctrl_bracket(self):
        self._exercise_forbidden_detach(typed_input(b"prefix\x1dsuffix"))

    def _exercise_forbidden_detach(self, command):
        peer = self.run_worker(single_lifetime=True)
        self.started(peer)
        peer.sendall(command)
        result = self.result()
        self.assertEqual(
            result.status,
            terminal.TerminalStatus("retired", "authorization-lost", True),
        )
        self.assertFalse(result.retirement_sent)
        self.assertFalse(result.activity_confirmed)
        self.assertFalse(self.worker_live_after_run)
        self.assertEqual(peer.recv(1), b"")
        self.pty.send.assert_not_called()
        self.attach.assert_called_once()
        self.release.assert_called_once()
        self.released.assert_not_called()
        self.assertIs(
            self.workers.close_review(timeout=2), worker.DrainReview.UNCONFIRMED
        )

    def test_resident_terminal_keeps_the_reviewed_pty_and_requires_native_retirement(
        self,
    ):
        self._exercise_resident_terminal(retirement_verified=False)

    def test_independent_retirement_releases_the_original_owner_slot(self):
        self._exercise_resident_terminal(retirement_verified=True)

    def test_single_lifetime_peer_close_leaves_original_claim_and_drain_unconfirmed(
        self,
    ):
        self._exercise_resident_terminal(single_lifetime=True)

    def test_exact_single_lifetime_reap_is_only_pending_after_other_workers_close(self):
        self._exercise_resident_terminal(single_lifetime=True, local_reap=True)

    def test_single_lifetime_approval_is_spent_even_if_exchange_is_lost_before_spawn(
        self,
    ):
        self._exercise_resident_terminal(single_lifetime=True, lose_exchange=True)

    def _exercise_resident_terminal(
        self,
        *,
        retirement_verified=False,
        single_lifetime=False,
        lose_exchange=False,
        local_reap=False,
    ):
        allocation = ports.DualReservations()
        self.addCleanup(allocation.close)
        pair = allocation.take()
        identity = GuestOwnerIdentity(
            "1" * 32,
            "2" * 32,
            "3" * 64,
            "synthetic",
            "http://127.0.0.1:8126",
            123,
            "2.4.1",
        )
        listening = allocation.activate(
            pair,
            expected_scope=identity,
            recheck=lambda *_args, **_kw: identity,
        )
        box = SimpleNamespace(
            maintenance_host_env=lambda: {"PATH": "/usr/bin"},
            ContainerCommand=ContainerCommand,
        )
        plan = SimpleNamespace(
            engine_environment=(("PATH", "/usr/bin"),),
            workdir="/fixture",
        )
        target = resident.RunningGuest(
            identity.workspace_id,
            identity.container_id,
            identity.started_at,
            identity.generation,
        )
        owner = HeldResidentOwner(
            Ready(identity, "A" * 43),
            SimpleNamespace(
                _identity=identity,
                _target=target,
                _ticket=object(),
                _release_attempted=False,
            ),
            SimpleNamespace(_scope=plan),
            SimpleNamespace(
                _box=box,
                _path="/synthetic/workspace.json",
                _baseline="synthetic",
                _engine=lambda: ("/proc/synthetic/fd/8", "--remote=false"),
                _proof=SimpleNamespace(data={"project": "/synthetic/project"}),
            ),
        )
        self.enter_context(
            patch.object(
                HeldResidentOwner, "_control_withheld", lambda value: value is owner
            )
        )
        self.enter_context(
            patch.object(resident.workspace_control, "unchanged", return_value=True)
        )
        barrier = self.enter_context(
            patch.object(
                resident.workspace_control,
                "admission",
                side_effect=lambda *a, **k: nullcontext(),
            )
        )
        open_worker = Queue(maxsize=1)
        approved = Queue(maxsize=1)

        def admitted(site, use):
            try:
                self.assertIs(site, pair.manager)
                open_worker.put(use, timeout=2)
                self.results.append(approved.get(timeout=2).serve())
            except Exception as error:
                self.errors.append(error)
            finally:
                self.done.set()

        coordinator = acceptors.PairedAcceptors(
            allocation,
            listening,
            observe=lambda *_args, **_kw: identity,
            native=None,
            manager=admitted,
        )
        self.addCleanup(coordinator.drain_review)
        with self.assertRaises(manager.ManagerAccessError):
            manager.ManagerScope(
                identity.workspace_id,
                identity.generation,
                identity.container_id,
                pair.native.origin,
                pair.manager.origin,
            )
        with self.assertRaises(manager.ManagerAccessError):
            manager.ResidentTerminalScope(owner, coordinator, deadline=monotonic() + 2)
        self.assertTrue(coordinator.start())
        scope = manager.ResidentTerminalScope(
            owner, coordinator, deadline=monotonic() + 2
        )
        origin = scope.manager_origin.encode("ascii")
        host = origin.removeprefix(b"http://")
        original_challenge, original_proof = b"n" * 32, b"p" * 32
        proof_word = b".".join(
            base64.urlsafe_b64encode(value).rstrip(b"=")
            for value in (original_challenge, original_proof)
        )
        head = b"\r\n".join(
            (
                b"GET " + browser.PATH + b" HTTP/1.1",
                b"Host: " + host,
                b"Origin: " + origin,
                b"Connection: Upgrade",
                b"Upgrade: websocket",
                b"Sec-WebSocket-Version: 13",
                b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
                b"Sec-WebSocket-Protocol: "
                + browser.PROTOCOL
                + b", oc-box.proof."
                + proof_word,
                b"Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits",
            )
        )
        for invalid in (
            head.replace(b"Origin:", b"Other:"),
            head.replace(b"Origin: " + origin, b"Origin: http://unrelated.localhost"),
            head.replace(b"Connection: Upgrade", b"Connection: Upgrade, close"),
            head.replace(b"Connection: Upgrade", b"Connection: Upgrade, Upgrade"),
            head + b"\r\nCookie: secret",
            head + b"\r\nContent-Length: 0",
            head + b"\r\nHost: " + host,
        ):
            with self.assertRaises(browser.TerminalBrowserError):
                browser.parse_upgrade(invalid, authority=host, origin=origin)
        upgrade = browser.parse_upgrade(head, authority=host, origin=origin)
        self.assertEqual(
            (upgrade.challenge, upgrade.proof), (original_challenge, original_proof)
        )
        self.assertIn(
            b"Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", upgrade.reply
        )
        self.assertNotIn(proof_word, upgrade.reply)
        self.assertNotIn(b"Extensions", upgrade.reply)

        def masked(record, *, flags=0x82):
            mask = b"ABCD"
            self.assertLess(len(record), 126)
            return (
                bytes((flags, 128 | len(record)))
                + mask
                + bytes(value ^ mask[i % 4] for i, value in enumerate(record))
            )

        def framed(peer):
            flag, size = self.read_exact(peer, 2)
            self.assertEqual(flag, 0x82)
            if size in (126, 127):
                size = int.from_bytes(
                    self.read_exact(peer, 2 if size == 126 else 8), "big"
                )
            self.assertLessEqual(size, stream.MAX_VIEWPORT_JSON_BYTES + 32)
            record = self.read_exact(peer, size)
            magic, kind, body_size = stream._HEADER.unpack_from(record)
            self.assertEqual(
                (magic, body_size), (b"OMS\x01", len(record) - stream._HEADER.size)
            )
            return stream.Record(kind), record[stream._HEADER.size :]

        peer = socket.create_connection(pair.manager.address, timeout=2)
        self.addCleanup(peer.close)
        use = open_worker.get(timeout=2)
        document = DocumentPossession(object(), object(), object(), monotonic() + 8)
        selected = resident.NativeTerminal(
            identity, "ses_fixture", "pty_fixture", "/fixture"
        )
        observed_retirement = Mock(
            side_effect=lambda _owner, attempt, **_kw: (
                attempt if retirement_verified else None
            )
        )
        witness = resident.ResidentTerminalWitness(
            owner,
            lambda observed, **_: identity if observed is owner else None,
            lambda observed, session, **_: (
                selected
                if observed is owner and session == selected.session_id
                else None
            ),
            None if single_lifetime else observed_retirement,
        )
        exchange_lost = Event()

        def observe_exchange(candidate, stream_use, original_upgrade, *, deadline):
            if (
                candidate is document
                and stream_use is use
                and original_upgrade is upgrade
                and not exchange_lost.is_set()
                and monotonic() < deadline
            ):
                return document
            return None

        def confirm_local(review, **_options):
            self.pty.connect.assert_not_called()
            self.assertIs(review.document, document)
            self.assertIs(review.scope, scope)
            self.assertIs(review.terminal, selected)
            self.assertIs(review.single_lifetime, single_lifetime)
            return review

        declined = browser.parse_upgrade(head, authority=host, origin=origin)
        with self.assertRaises(resident.ResidentTerminalError):
            resident.review_terminal(
                scope,
                witness,
                document,
                use,
                declined,
                self.browser,
                selected.session_id,
                observe_exchange=lambda *_args, **_kwargs: document,
                confirm_local=lambda *_args, **_kwargs: None,
                single_lifetime=single_lifetime,
            )
        self.assertFalse(owner._terminal_claim.locked())
        prepared = resident.review_terminal(
            scope,
            witness,
            document,
            use,
            upgrade,
            self.browser,
            selected.session_id,
            observe_exchange=observe_exchange,
            confirm_local=confirm_local,
            single_lifetime=single_lifetime,
        )
        self.assertTrue(owner._terminal_claim.locked())
        self.assertIsNone(prepared.native_attempt)
        duplicate_scope = manager.ResidentTerminalScope(
            owner, coordinator, deadline=monotonic() + 2
        )
        duplicate_upgrade = browser.parse_upgrade(head, authority=host, origin=origin)
        duplicate_confirmation = Mock(side_effect=confirm_local)
        with self.assertRaises(resident.ResidentTerminalError):
            resident.review_terminal(
                duplicate_scope,
                witness,
                document,
                use,
                duplicate_upgrade,
                self.browser,
                selected.session_id,
                observe_exchange=lambda *_args, **_kwargs: document,
                confirm_local=duplicate_confirmation,
                single_lifetime=single_lifetime,
            )
        duplicate_confirmation.assert_not_called()
        if lose_exchange:
            exchange_lost.set()
            approved.put(prepared, timeout=2)
            self.assertTrue(self.done.wait(2))
            self.assertEqual(len(self.errors), 1)
            self.assertIs(type(self.errors[0]), resident.ResidentTerminalError)
            self.assertEqual(self.results, [])
            self.assertTrue(owner._terminal_claim.locked())
            self.assertIsNone(prepared.native_attempt)
            barrier.assert_not_called()
            self.pty.connect.assert_not_called()
            observed_retirement.assert_not_called()
            self.assertIs(
                coordinator.drain_review().verdict, worker.DrainReview.VERIFIED
            )
            return
        approved.put(prepared, timeout=2)
        self.assertEqual(self.read_exact(peer, len(upgrade.reply)), upgrade.reply)
        self.assertEqual(framed(peer), (stream.Record.LOCAL_CLIENT, b""))
        self.assertEqual(framed(peer)[0], stream.Record.VIEWPORT)
        request = typed_input(b"xy")
        peer.sendall(masked(request[:8], flags=0x02) + masked(request[8:], flags=0x80))
        self.assertEqual(
            framed(peer), (stream.Record.INPUT_ACK, struct.pack("!QQ", 1, 0))
        )
        self.pty.send.assert_called_once_with(b"xy")
        if single_lifetime:
            peer.sendall(masked(resize(10, 4, serial=2)))
            self.assertEqual(
                framed(peer),
                (stream.Record.RESIZE_ACK, stream._SIZE_ACK.pack(2, 1, 10, 4)),
            )
            self.assertEqual(framed(peer)[0], stream.Record.VIEWPORT)
            if local_reap:
                # The exact direct client's synthetic reap is delivered at
                # local PTY close, never by the browser or stop observer.
                def reap():
                    self.pty.connect.assert_called_once()
                    self.pty.returncode = 0
                    self.pty.fd = self.pty.process = None

                self.pty.disconnect.side_effect = reap
            peer.close()
        else:
            peer.sendall(masked(detach(2)))
            self.assertEqual(
                framed(peer),
                (stream.Record.RETIRED, stream._RETIRE.pack(2, 1) + b"detached"),
            )
        result = self.result()
        self.assertIs(result.retirement_sent, not single_lifetime)
        self.assertTrue(result.status.local_cleanup_confirmed)
        self.assertIs(result.activity_confirmed, retirement_verified)
        self.assertIs(owner._terminal_claim.locked(), not retirement_verified)
        barrier.assert_called_once()
        attempt = prepared.native_attempt
        self.assertIs(type(attempt), resident.NativeAttempt)
        if single_lifetime:
            observed_retirement.assert_not_called()
        else:
            observed_retirement.assert_called_once()
            original, retired = observed_retirement.call_args.args
            self.assertIs(original, owner)
            self.assertIs(retired, attempt)
        self.assertIs(attempt.terminal, selected)
        command, env = self.pty.connect.call_args.args
        self.assertEqual(
            command[:10],
            [
                "/proc/synthetic/fd/8",
                "--remote=false",
                "exec",
                "-i",
                "-t",
                "--workdir",
                "/fixture",
                "--env",
                "OPENCODE_PASSWORD",
                identity.container_id,
            ],
        )
        self.assertEqual(
            command[-8:],
            [
                identity.endpoint,
                selected.session_id,
                selected.directory,
                resident.session_terminal.RESIDENT_ARGUMENT,
                selected.pty_id,
                str(identity.native_pid),
                attempt.attachment_id,
                identity.version,
            ],
        )
        self.assertNotIn(owner.ready.password, " ".join(command))
        self.assertEqual(
            env, {"PATH": "/usr/bin", "OPENCODE_PASSWORD": owner.ready.password}
        )
        if local_reap:
            self._assert_pending_terminal(prepared, owner, coordinator, use)
            return
        self.assertIs(
            coordinator.drain_review().verdict,
            worker.DrainReview.VERIFIED
            if retirement_verified
            else worker.DrainReview.UNCONFIRMED,
        )
        self.assertIsNone(
            prepared.pending_for_stop(owner=owner, coordinator=coordinator)
        )

    def _assert_pending_terminal(self, prepared, owner, coordinator, terminal_use):
        registry = coordinator._workers
        other, peer = socket.socketpair()
        self.addCleanup(peer.close)
        admitted, finish = Event(), Event()
        results = Queue()

        def unfinished(use):
            ordinary = registry.admit(use, wake=lambda: None)
            admitted.set()
            if finish.wait(3):
                results.put(registry.complete(use, ordinary, confirmed=True))

        def pending():
            return prepared.pending_for_stop(owner=owner, coordinator=coordinator)

        if not registry.dispatch(other, unfinished):
            other.close()
            self.fail("The unrelated activity could not be registered.")
        try:
            self.assertTrue(admitted.wait(2))
            self.assertIs(
                coordinator.drain_review(timeout=0).workers, worker.DrainReview.WAITING
            )
            self.assertIsNone(pending())
        finally:
            finish.set()
        self.assertIs(results.get(timeout=2), True)
        receipt = coordinator.drain_review()
        self.assertIs(receipt.native_acceptor, worker.DrainReview.VERIFIED)
        self.assertIs(receipt.manager_acceptor, worker.DrainReview.VERIFIED)
        self.assertTrue(receipt.sockets.confirmed)
        self.assertIs(receipt.verdict, worker.DrainReview.UNCONFIRMED)
        self.assertFalse(registry.drained())
        self.assertEqual(terminal_use.stream.fileno(), -1)
        self.assertTrue(terminal_use.cancelled)
        exact = pending()
        self.assertIsNotNone(exact)
        self.assertIs(exact.attempt, prepared.native_attempt)
        verify = Mock(return_value=None)
        stop = dict(
            owner=owner,
            coordinator=coordinator,
            deadline=monotonic() + 2,
            verify_stopped=verify,
        )
        with self.assertRaises(resident.ResidentTerminalError):
            prepared.verify_original_stop(exact, ticket=owner.run._ticket, **stop)
        owner.run._release_attempted = True
        with self.assertRaises(resident.ResidentTerminalError):
            prepared.verify_original_stop(exact, ticket=object(), **stop)
        verify.assert_not_called()
        with self.assertRaises(resident.ResidentTerminalError):
            prepared.verify_original_stop(exact, ticket=owner.run._ticket, **stop)
        verify.assert_called_once_with(
            owner.run._ticket, exact, deadline=stop["deadline"]
        )
        verify.return_value = owner.run._target  # Simulated independent stopped state.
        self.assertIs(
            prepared.verify_original_stop(exact, ticket=owner.run._ticket, **stop),
            owner.run._target,
        )
        self.assertIs(pending(), exact)
        self.assertFalse(registry.drained())
        self.assertTrue(owner._terminal_claim.locked())


if __name__ == "__main__":
    unittest.main()
