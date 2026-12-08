"""Offline owner-thread composition through the installed wait callback."""

from contextlib import contextmanager, ExitStack
from dataclasses import replace
import os
from pathlib import Path
import socket
from threading import Event, Lock, Thread
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from oc_box.web_manager_document_reads import ReadScope
from tools.studio_installed_fixture import foreground_send_service as service
from tools.studio_installed_fixture import native_send_witness as native
from tools.studio_installed_fixture import prepared_terminal_identity


_ROOT = service.wire.legacy.GUEST_SESSION
_PRIMARY = ("primary", "primary_original_open_code")


class Composition(unittest.TestCase):
    def setUp(self):
        stack = self.stack = ExitStack()
        self.addCleanup(stack.close)
        self.fixture = SimpleNamespace(
            approved=False, cleanup=True, missing_native=False
        )
        self.log = []
        self.identity = service.GuestOwnerIdentity(
            "1" * 32,
            "new-gen",
            "2" * 64,
            "new-start",
            "http://127.0.0.1:42",
            41,
            "2.4.1",
        )
        self.scope = service.foreground_controls.release_scope(
            "a" * 40,
            "b" * 64,
            self.identity.workspace_id,
            _ROOT,
            service.release._digest(self.identity.container_id),
        )
        self.deadline = monotonic() + 15
        self.path = Path("/synthetic") / self.identity.workspace_id / "workspace.json"
        self.outer = SimpleNamespace(
            data={"id": self.identity.workspace_id},
            path=self.path,
            address=Path("/synthetic/socket"),
        )
        custody = object.__new__(native.Custody)
        owner = native.HeldResidentOwner(
            SimpleNamespace(identity=self.identity),
            None,
            custody,
            SimpleNamespace(_owner=self.outer, _engine=object()),
        )
        self.run = native._ForegroundLaunch(
            owner, self.identity, (), workspace_only=True, send_only_chat=True
        )
        source = self.run.transport = object.__new__(native.OriginalPairTransport)
        source._allocation = SimpleNamespace(_foreground=service.main_thread())
        self.lease = native._ResidentLease(source, owner, self.identity)
        source._selected = SimpleNamespace(session=_ROOT)
        source._selected_project = "fixture"
        source._coordinator = SimpleNamespace(_scope_current=lambda **_: True)
        source._native_turn = None
        source._native_turn_verified = False
        self.grant = service.ReadGrant(
            ReadScope(self.identity, "", ""), frozenset(), self.deadline
        )
        self.grant_reads = SimpleNamespace(
            _grant=self.grant,
            _grant_is_current=lambda grant: grant is self.grant_reads._grant,
        )
        self.state = self.run.state = source._state = SimpleNamespace(
            _lock=Lock(),
            _selected_session=source._selected,
            _chat=object(),
            _chat_ready=lambda: True,
            _chat_reads_current=lambda: self.fixture.approved,
            _chat_write_active=lambda: False,
            _reads=self.grant_reads,
            _original_spent=True,
            _session_ready=True,
            _stock_entry=object(),
            _send_gate=SimpleNamespace(unconfirmed=False, active=None, dispatched=None),
            _composer_gate=None,
            _chat_send_blocked=False,
            _read_only_chat=False,
            _chat_requires_read_grant=True,
            _session_project=source._selected_project,
            _response=object(),
            _pairing=object(),
        )
        self.state._stock_event = SimpleNamespace(
            entry=self.state._stock_entry,
            response=self.state._response,
            pairing=self.state._pairing,
        )
        self.retained = self.outer._retained_studio = (
            service.installed.retained._RetainedStudio(self.outer)
        )
        self.retained._resident_owner = owner
        self.retained._resident_launch = self.run
        stack.enter_context(patch.object(type(self.retained), "_require_held"))
        stack.enter_context(
            patch.object(
                native.HeldResidentOwner, "_control_withheld", return_value=True
            )
        )
        stack.enter_context(
            patch.object(
                native.OriginalPairTransport, "reviewed_send_ready", return_value=True
            )
        )
        stack.enter_context(
            patch.object(native.sessions, "_source_binding", return_value=self.lease)
        )
        stack.enter_context(
            patch.object(
                service.installed._InstalledObservation, "_current", return_value=True
            )
        )
        stack.enter_context(patch.object(service.installed, "_observation_tty"))
        stack.enter_context(
            patch.object(service.PreservedFDQualification, "open", self.qualification())
        )
        stack.enter_context(
            patch.object(service.ProviderBootstrap, "open", self.bootstrap())
        )
        stack.enter_context(
            patch.object(service.ProviderBootstrap, "finish", self.finish())
        )
        stack.enter_context(
            patch.object(
                service.send.ChildSendAttempt, "observe", self.native_observation()
            )
        )
        self.publish = stack.enter_context(
            patch.object(service.release.PrimaryReleaseChild, "publish", autospec=True)
        )

    def endpoint(self):
        left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.stack.enter_context(left)
        self.stack.enter_context(right)
        return left

    def controls(self, role):
        roles = _PRIMARY if role == "primary" else ("repeat",)
        receiver_type = (
            service.release.PrimaryReleaseChild
            if role == "primary"
            else service.release.RepeatReleaseChild
        )
        receiver = object.__new__(receiver_type)
        receiver._scope, receiver._deadline = self.scope, self.deadline
        receiver._pid, receiver._parent = os.getpid(), os.getppid()
        receiver._sock, receiver._spent = self.endpoint(), False
        attempts = {}
        for label in roles:
            attempt = object.__new__(service.send.ChildSendAttempt)
            attempt._role, attempt._pid, attempt._parent = (
                label,
                os.getpid(),
                os.getppid(),
            )
            attempt._wire = SimpleNamespace(sock=self.endpoint())
            attempt._spent = False
            attempts[label] = attempt
        return SimpleNamespace(
            role=role,
            scope=self.scope,
            deadline=self.deadline,
            release=receiver,
            sends=attempts,
        )

    def bind(self, controls, *, browser="brave", **overrides):
        options = dict(
            scope=self.scope,
            root=_ROOT,
            browser=browser,
            sources=service.ProviderSources(b"legacy", b"wire", b"child"),
            artifacts=service.ReviewedArtifacts(("", ""), ("", ""), ("", "")),
            image_id="d" * 64,
            observe_profile=Mock(),
        )
        joined = self.stack.enter_context(
            service.ForegroundSendService(controls, **(options | overrides))
        )
        observation = self.retained._installed_observation = (
            service.installed._InstalledObservation(
                Path("/synthetic/oc-box"),
                self.path,
                _ROOT,
                self.deadline,
                joined.service,
            )
        )
        return joined, observation

    def step(self, observation):
        observation._service_wait(self.run, self.retained, Mock(), self.grant, _ROOT)

    def qualification(self):
        @contextmanager
        def open(qualification, *, deadline):
            self.assertIs(qualification.run, self.run)
            self.assertLessEqual(deadline, self.deadline)
            self.log.append("qualification")
            checked = service.CheckedPreservedFD(
                self.identity, self.run.owner._producer._engine, lambda _: checked
            )
            self.fixture.checked = checked
            try:
                yield checked
            finally:
                self.log.append("qualification-closed")

        return open

    def bootstrap(self):
        @contextmanager
        def open(bootstrap):
            slot = bootstrap._slot
            self.assertIs(bootstrap._preserved_fd, self.fixture.checked)
            self.assertIs(bootstrap._resolve_guest_pid, None)
            self.log.append(("provider-ready", slot.plan.role))
            bootstrap._started = True
            yield bootstrap
            if self.fixture.cleanup:
                # Only this simulated exact reap marks the real sequence
                # slot committed; merely obtaining a receipt is insufficient.
                bootstrap._driver = SimpleNamespace(cleanup_confirmed=True)
                bootstrap._guest_reap = (41, (2, 31))
                slot._sequence._receipts.append(slot._receipt)
                slot._sequence._pending = None
                self.log.append(("provider-reaped", slot.plan.role))

        return open

    def finish(self):
        def finish(bootstrap):
            slot = bootstrap._slot
            slot._finishing = True
            self.assertTrue(slot.verify_send(self.identity, self.deadline))
            slot._receipt = service.ProviderReceipt(
                slot.plan.role, native._digest(slot.plan.role)
            )
            return slot._receipt

        return finish

    def native_observation(self):
        def observe(attempt, witness, *, deadline):
            role = attempt._role
            self.log.append(("send-retired", role))
            attempt._spent = True
            attempt._wire.sock.close()
            if self.fixture.missing_native:
                return None
            plan = witness._plan[len(witness._receipts)]
            self.assertEqual(role, plan.role)
            turn = native._Turn(
                self.scope.root_sha256,
                "1" * 64,
                "2" * 64,
                native._digest(plan.prompt),
                native._digest(plan.reply),
            )
            receipt = native.NativeReceipt(role, turn.user_id_sha256, turn)
            witness._receipts[role] = (receipt, Event(), deadline)
            if role == "primary":
                self.run.transport._native_turn = object()
            return receipt

        return observe

    def released(self, observation):
        self.run.outcome = service.installed.browser.Outcome.CLOSED
        self.outer._retained_studio = None
        self.retained._release = service.installed.retained.Release(
            service.installed.DrainReview.VERIFIED, "released"
        )
        self.run._history = service.installed.CheckedHistory(self.identity, b"")
        history = self.run.owner.custody._workspace_receipt = (
            service.installed.WorkspaceHistoryReceipt(self.run._history, "c" * 64)
        )
        observation._service = None
        observation._result = service.installed.Result(
            service.installed.Step.WORKSPACE_COMPLETE,
            self.run.outcome,
            self.run,
            history,
            self.retained._release,
        )

    def primary(self):
        joined, observation = self.bind(self.controls("primary"))
        self.fixture.approved = True
        return joined, observation

    def test_primary_uses_two_waits_and_holds_one_qualification_through_verified_refresh(
        self,
    ):
        controls = self.controls("primary")
        joined, observation = self.bind(controls)
        self.step(observation)
        self.assertEqual(self.log, [])
        self.fixture.approved = True
        self.step(observation)
        self.assertEqual(
            self.log,
            [
                "qualification",
                ("provider-ready", "primary"),
                ("send-retired", "primary"),
                ("provider-reaped", "primary"),
            ],
        )
        self.assertFalse(observation._complete)
        self.step(observation)
        self.run.transport._native_turn = None
        self.step(observation)
        self.assertEqual(
            len(self.log), 4
        )  # Clearing without verification is insufficient.
        self.run.transport._native_turn_verified = True
        self.step(observation)
        self.assertTrue(observation._complete)
        self.assertEqual(
            self.log[4:],
            [
                ("provider-ready", _PRIMARY[1]),
                ("send-retired", _PRIMARY[1]),
                ("provider-reaped", _PRIMARY[1]),
                "qualification-closed",
            ],
        )
        self.publish.assert_not_called()
        self.released(observation)
        evidence = joined.finalize(observation)
        self.assertEqual(tuple(evidence), _PRIMARY)
        for row in evidence.values():
            self.assertTrue(row["checks"]["provider_receipt_and_exact_reap"])
            self.assertEqual(row["provider_requests"], 1)
            self.assertEqual(row["queue_id_sha256"], row["native"]["user_id_sha256"])
        self.publish.assert_called_once_with(
            controls.release,
            joined._witness,
            observation.result,
            providers=joined._providers,
        )
        with self.assertRaises(service.ForegroundSendRefused):
            joined.finalize(observation)

    def test_retired_channel_without_native_or_exact_reap_disables_observation(self):
        for missing_native in (True, False):
            with self.subTest(missing_native=missing_native):
                if not missing_native:
                    self.run.transport = self.state_source_clone()
                joined, observation = self.primary()
                self.fixture.missing_native = missing_native
                self.fixture.cleanup = False
                self.step(observation)
                self.assertIsNone(observation._service)
                self.assertFalse(observation._complete)
                self.assertFalse(joined.cleanup_confirmed)
                with self.assertRaises(service.ForegroundSendRefused):
                    joined.finalize(observation)
        self.publish.assert_not_called()

    def state_source_clone(self):
        source = object.__new__(native.OriginalPairTransport)
        vars(source).update(vars(self.run.transport))
        self.lease = native._ResidentLease(source, self.run.owner, self.identity)
        self.stack.enter_context(
            patch.object(native.sessions, "_source_binding", return_value=self.lease)
        )
        return source

    def test_replaced_stock_lane_refuses_second_send(self):
        joined, observation = self.primary()
        self.step(observation)
        self.state._stock_entry = self.state._stock_event.entry = object()
        self.run.transport._native_turn = None
        self.run.transport._native_turn_verified = True
        self.step(observation)
        self.assertIsNone(observation._service)
        self.assertEqual(self.log[-1], "qualification-closed")
        self.assertNotIn(("provider-ready", _PRIMARY[1]), self.log)
        with self.assertRaises(service.ForegroundSendRefused):
            joined.finalize(observation)

    def test_completed_service_refuses_result_from_another_launch(self):
        joined, observation = self.primary()
        self.step(observation)
        self.run.transport._native_turn = None
        self.run.transport._native_turn_verified = True
        self.step(observation)
        self.assertTrue(observation._complete)
        self.released(observation)
        observation._result = replace(observation.result, launch=object())
        with self.assertRaises(service.ForegroundSendRefused):
            joined.finalize(observation)
        self.publish.assert_not_called()

    def test_terminal_identity_uses_the_canonical_wait_and_final_success_deadline(self):
        for wrapped in (True, False):
            with self.subTest(wrapped=wrapped):
                result = object.__new__(service.foreground_controls._ChildResult)
                result._scope = self.scope
                result._terminal_enabled = True
                joined, observation = self.bind(
                    self.controls("primary"), terminal_result=result
                )
                self.assertEqual(observation._service, joined.service)
                if wrapped:

                    def wrapper(run, *, deadline):
                        return joined.service(run, deadline=deadline)

                    observation._service = wrapper
                self.fixture.approved = True

                def publish(received, sender, run, *, deadline):
                    self.assertIs(received, result)
                    self.assertIs(sender, joined)
                    self.assertIs(run, self.run)
                    self.assertEqual(
                        tuple(row.role for row in sender._native), _PRIMARY
                    )
                    self.assertEqual(self.log[-1], "qualification-closed")
                    self.assertTrue(sender.cleanup_confirmed)
                    self.assertEqual(deadline, sender._until)
                    self.assertLess(monotonic(), deadline)

                with patch.object(
                    prepared_terminal_identity, "publish", side_effect=publish
                ) as emit:
                    self.step(observation)
                    emit.assert_not_called()
                    if wrapped:
                        self.assertIsNone(observation._service)
                        self.assertFalse(observation._complete)
                    else:
                        self.run.transport._native_turn = None
                        self.run.transport._native_turn_verified = True
                        self.step(observation)
                        self.assertTrue(observation._complete)
                        self.step(observation)
                        emit.assert_called_once()

    def test_chat_may_finish_before_original_is_mounted(self):
        _, observation = self.primary()
        self.state._original_spent = False
        self.step(observation)
        self.assertIn(("provider-reaped", "primary"), self.log)
        self.run.transport._native_turn = None
        self.run.transport._native_turn_verified = True
        self.step(observation)
        self.assertNotIn(("provider-ready", _PRIMARY[1]), self.log)
        self.state._original_spent = True
        self.step(observation)
        self.assertTrue(observation._complete)

    def test_repeat_binds_the_actual_authenticated_receiver(self):
        controls = self.controls("repeat")
        with self.assertRaises(service.ForegroundSendRefused):
            self.bind(controls, browser="firefox")
        joined, observation = self.bind(controls)
        projection = service.release._PrimaryProjection(
            self.scope,
            native._digest("old-gen"),
            native._digest("old-start"),
            "3" * 64,
            "4" * 64,
            7,
            tuple(native._digest(f"event-{index}") for index in range(6)),
            20,
            (("5" * 64, "6" * 64), ("7" * 64, "8" * 64)),
            ("9" * 64, "f" * 64),
        )
        self.fixture.approved = True
        from tools.studio_installed_fixture import repeat_owner_history

        history = Mock()
        with (
            patch.object(service.release, "_write_one") as request,
            patch.object(service.release, "_read_one", return_value=b"synthetic"),
            patch.object(service.release, "_projection", return_value=projection),
            patch.object(
                repeat_owner_history, "RepeatOwnerHistory", return_value=history
            ),
        ):
            self.step(observation)
        self.assertTrue(observation._complete)
        request.assert_called_once()
        self.assertIs(joined._witness._repeat_release.child, controls.release)
        self.assertIs(joined._witness._repeat_release.primary, projection)
        self.assertEqual(
            self.log,
            [
                "qualification",
                ("provider-ready", "repeat"),
                ("send-retired", "repeat"),
                ("provider-reaped", "repeat"),
                "qualification-closed",
            ],
        )
        self.released(observation)
        self.assertEqual(tuple(joined.finalize(observation)), ("repeat",))
        history.capture_live.assert_called_once()
        history.finalized.assert_called_once()
        self.publish.assert_not_called()

    def test_rejects_foreign_scope_and_service_calls_outside_the_wait(self):
        controls = self.controls("primary")
        with self.assertRaises(service.ForegroundSendRefused):
            self.bind(controls, scope=replace(self.scope, workspace_sha256="7" * 64))
        joined, observation = self.bind(controls)
        outcomes = []

        def wrong_thread():
            try:
                joined.service(self.run, deadline=self.deadline)
            except service.ForegroundSendRefused:
                outcomes.append("refused")

        thread = Thread(target=wrong_thread)
        thread.start()
        thread.join(1)
        self.assertEqual(outcomes, ["refused"])
        with self.assertRaises(service.ForegroundSendRefused):
            joined.service(self.run, deadline=self.deadline)
        self.assertIsNone(observation._launch)
        self.assertEqual(self.log, [])


if __name__ == "__main__":
    unittest.main()
