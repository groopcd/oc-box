"""Foreground launch/retention with a synthetic terminal and no browser or native exec."""

import base64
from contextlib import ExitStack, nullcontext
from dataclasses import replace
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, PropertyMock, patch

from oc_box import web_manager_acceptors as acceptors
from oc_box import web_manager_foreground as foreground
from oc_box import web_manager_foreground_settings as settings_driver
from oc_box import web_manager_operations as operations
from oc_box import web_manager_possession as possession
from oc_box.web_guest_worker_drain import (
    DrainReview,
    _NativeTerminalExit,
    _PendingTerminal,
)
from oc_box.web_manager_document_reads import ReadReview, ReadScope
from oc_box.web_studio_guest_prepared_carrier import (
    Custody,
    _TerminalBinding,
    _TerminalPin,
)
from oc_box.web_studio_guest_prepared_profile import NativeSendReview
from oc_box.web_studio_installed import _InstalledObservation
from test_web_studio_guest_owner import GuestOwnerFixture


class ForegroundSettingsTests(unittest.TestCase):
    def test_archive_receiver_waits_only_for_a_locally_closed_handoff(self):
        for drain, pending, handoff, outcome, waits in (
            (DrainReview.VERIFIED, None, object(), foreground.Outcome.CLOSED, True),
            (
                DrainReview.UNCONFIRMED,
                object(),
                object(),
                foreground.Outcome.CLOSED,
                True,
            ),
            (DrainReview.UNCONFIRMED, None, object(), foreground.Outcome.CLOSED, False),
            (DrainReview.UNCONFIRMED, object(), None, foreground.Outcome.CLOSED, False),
            (
                DrainReview.UNCONFIRMED,
                object(),
                object(),
                foreground.Outcome.INTERRUPTED,
                False,
            ),
        ):
            with self.subTest(drain=drain, outcome=outcome, waits=waits):
                launch = foreground._ForegroundLaunch(None, None, frozenset())
                launch._retirement = drain
                launch._workspace_handoff = handoff
                receiver = launch._archive_receiver = Mock()
                with (
                    patch.object(
                        foreground, "_terminal", return_value=nullcontext(object())
                    ),
                    patch.object(launch, "_serve", return_value=outcome),
                    patch.object(launch, "retire", return_value=drain),
                    patch.object(
                        launch, "_workspace_terminal_stop_pending", return_value=pending
                    ),
                ):
                    self.assertIs(
                        foreground._run_foreground(launch, "ses_fixture"), launch
                    )
                self.assertEqual(receiver.stop_unsealed.call_count, int(waits))
                self.assertEqual(receiver.close.call_count, int(not waits))

    def binding_options(self, launch):
        terminal, transport, allocation = Mock(), Mock(), Mock()
        transport.bind.return_value.coordinator._listening._scope = object()

        def reserve(*, _retain):
            _retain(allocation)

        with (
            patch.object(foreground.ports, "DualReservations", side_effect=reserve),
            patch.object(
                foreground.pairing, "OriginalPairTransport", return_value=transport
            ),
        ):
            self.assertIs(
                launch._serve(terminal, "ses_fixture"), foreground.Outcome.REFUSED
            )
        terminal.write.assert_not_called()
        return transport.bind.call_args.kwargs

    def test_read_only_resident_pairs_without_enabling_native_input(self):
        resident = object.__new__(foreground.HeldResidentOwner)
        launch = foreground._ForegroundLaunch(
            resident, object(), frozenset({foreground.Capability.STATUS})
        )
        options = self.binding_options(launch)
        self.assertEqual(options["stock_session"], "ses_fixture")
        for flag in ("chat", "read_only_chat"):
            self.assertIs(options[flag], True)
        for flag in ("stock_send", "stock_composer", "manager_settings"):
            self.assertIs(options[flag], False)
        self.assertNotIn("send_only_chat", options)

    def test_unready_reviewed_send_starts_drain_census_without_issuing_invitation(self):
        resident = object.__new__(foreground.HeldResidentOwner)
        launch = foreground._ForegroundLaunch(
            resident,
            object(),
            frozenset({foreground.Capability.STATUS}),
            send_only_chat=True,
        )
        transport, terminal, allocation = Mock(), Mock(), Mock()
        state = transport.bind.return_value
        coordinator = state.coordinator
        coordinator._listening._scope = launch._identity
        coordinator.start.return_value = True
        transport.reviewed_send_ready.return_value = False
        state._expires = monotonic() + 4
        terminal.write.side_effect = OSError()

        def reserve(*, _retain):
            _retain(allocation)

        with (
            patch.object(foreground.ports, "DualReservations", side_effect=reserve),
            patch.object(
                foreground.pairing, "OriginalPairTransport", return_value=transport
            ),
        ):
            self.assertIs(
                launch._serve(terminal, "ses_fixture"), foreground.Outcome.NOT_APPROVED
            )
        coordinator.start.assert_called_once_with()
        state.take_invitation.assert_not_called()
        state.approve_manager_reads.assert_not_called()

    def test_terminal_binding_requires_the_disabled_gate_reviewed_workspace_and_sessions(
        self,
    ):
        resident = object.__new__(foreground.HeldResidentOwner)
        self.assertIs(foreground._WORKSPACE_TERMINAL_ENABLED, False)
        for enabled, workspace, sessions in (
            (False, True, True),
            (True, False, True),
            (True, True, False),
            (True, True, True),
        ):
            capabilities = frozenset(
                {
                    foreground.Capability.SESSIONS
                    if sessions
                    else foreground.Capability.STATUS
                }
            )
            launch = foreground._ForegroundLaunch(
                resident,
                object(),
                capabilities,
                settings=workspace,
                send_only_chat=workspace,
                workspace_only=workspace,
            )
            with (
                self.subTest(enabled=enabled, workspace=workspace, sessions=sessions),
                patch.object(foreground, "_WORKSPACE_TERMINAL_ENABLED", enabled),
                patch.object(
                    launch, "_first_terminal_decision", return_value=False
                ) as review,
            ):
                options = self.binding_options(launch)
                self.assertNotIn("manager_terminal", options)
                self.assertEqual(
                    review.call_count, int(enabled and workspace and sessions)
                )
                self.assertIsNone(launch.terminal_prepared)
                self.assertIsNone(launch.pending_terminal_for_stop())

    def test_pre_spawn_terminal_decision_and_creation_precede_any_pairing(self):
        for decision, verified, creates, pairs in (
            (True, True, True, True),
            (True, False, True, False),
            (False, False, False, True),
            (None, False, False, False),
        ):
            with self.subTest(decision=decision, verified=verified):
                resident = object.__new__(foreground.HeldResidentOwner)
                launch = foreground._ForegroundLaunch(
                    resident,
                    SimpleNamespace(workspace_id="a" * 32),
                    frozenset({foreground.Capability.SESSIONS}),
                    settings=True,
                    send_only_chat=True,
                    workspace_only=True,
                )
                transport, terminal, allocation = Mock(), Mock(), Mock()
                state = transport.bind.return_value
                state.coordinator._listening._scope = launch._identity
                state._expires = monotonic() + 4
                binding = _TerminalBinding(
                    _TerminalPin(launch, "ses_fixture"), object()
                )
                custody = Mock()
                object.__setattr__(resident, "custody", custody)
                events = []

                def reviewed(root):
                    self.assertEqual(root, "ses_fixture")
                    events.append("decision")
                    return decision

                def prepare(*args, deadline):
                    self.assertEqual(args, (launch, "ses_fixture"))
                    self.assertEqual(launch._first_terminal_review, "ses_fixture")
                    self.assertIsNone(launch.allocation)
                    transport.bind.assert_not_called()
                    events.append("prepare")
                    return binding if verified else None

                custody._first_terminal_decision.side_effect = reviewed
                custody.prepare_first_terminal.side_effect = prepare

                def accept(run, selected, root, *, deadline):
                    self.assertIs(run, launch)
                    self.assertIs(selected, binding)
                    self.assertEqual(root, "ses_fixture")
                    self.assertIsNone(launch._terminal_binding)
                    launch._terminal_binding = selected
                    return selected

                custody.accept_first_terminal.side_effect = accept

                def reserve(*, _retain):
                    self.assertIsNone(launch._first_terminal_review)
                    events.append("reserve")
                    _retain(allocation)

                def invite():
                    transport.reviewed_send_ready.assert_called_once_with()
                    self.assertIs(
                        launch._terminal_binding, binding if verified else None
                    )
                    events.append("invite")
                    return None  # Verify ordering without a browser invitation.

                state.take_invitation.side_effect = invite
                with (
                    patch.object(foreground, "_WORKSPACE_TERMINAL_ENABLED", True),
                    patch.object(
                        foreground.ports, "DualReservations", side_effect=reserve
                    ),
                    patch.object(
                        foreground.pairing,
                        "OriginalPairTransport",
                        return_value=transport,
                    ),
                ):
                    self.assertIs(
                        launch._serve(terminal, "ses_fixture"),
                        foreground.Outcome.OWNER_LOST
                        if decision is None
                        else foreground.Outcome.REFUSED,
                    )
                expected = ["decision"]
                if creates:
                    expected.append("prepare")
                if pairs:
                    expected += ["reserve", "invite"]
                self.assertEqual(events, expected)
                self.assertIsNone(launch._first_terminal_review)
                if pairs:
                    self.assertIs(
                        transport.bind.call_args.kwargs.get("manager_terminal", False),
                        verified,
                    )
                else:
                    transport.bind.assert_not_called()
                    state.take_invitation.assert_not_called()
                terminal.line.assert_not_called()
                self.assertFalse(
                    any(
                        "CREATE TERMINAL" in call.args[0]
                        for call in terminal.write.call_args_list
                    )
                )

    def test_interrupted_prepared_binding_is_fenced_before_pairing(self):
        for phase in ("accept", "reservation"):
            with self.subTest(phase=phase):
                resident = object.__new__(foreground.HeldResidentOwner)
                launch = foreground._ForegroundLaunch(
                    resident,
                    SimpleNamespace(workspace_id="a" * 32),
                    frozenset({foreground.Capability.SESSIONS}),
                    settings=True,
                    send_only_chat=True,
                    workspace_only=True,
                )
                custody = Mock()
                object.__setattr__(resident, "custody", custody)
                custody._first_terminal_decision.return_value = True
                binding = _TerminalBinding(
                    _TerminalPin(launch, "ses_fixture"), object()
                )
                custody.prepare_first_terminal.return_value = binding
                custody.abort_first_terminal.return_value = True

                def accept(run, selected, root, *, deadline):
                    self.assertIs(run, launch)
                    self.assertIs(selected, binding)
                    self.assertEqual(root, "ses_fixture")
                    self.assertIsNone(launch._terminal_binding)
                    if phase == "accept":
                        raise KeyboardInterrupt
                    launch._terminal_binding = selected
                    return selected

                custody.accept_first_terminal.side_effect = accept
                with (
                    patch.object(foreground, "_WORKSPACE_TERMINAL_ENABLED", True),
                    patch.object(
                        foreground, "_terminal", return_value=nullcontext(Mock())
                    ),
                    patch.object(foreground.owners, "_foreground", return_value=True),
                    patch.object(
                        foreground.ports,
                        "DualReservations",
                        side_effect=KeyboardInterrupt,
                    ) as reserve,
                ):
                    self.assertIs(
                        foreground._run_foreground(launch, "ses_fixture"), launch
                    )
                custody.abort_first_terminal.assert_called_once_with(launch)
                self.assertIsNone(launch._first_terminal_review)
                self.assertIs(launch.outcome, foreground.Outcome.INTERRUPTED)
                self.assertIsNone(launch._workspace_terminal_stop_pending())
                self.assertEqual(reserve.call_count, int(phase == "reservation"))

    def test_lost_foreground_terminal_closes_the_unpublished_loan(self):
        resident = object.__new__(foreground.HeldResidentOwner)
        custody = object.__new__(Custody)
        object.__setattr__(resident, "custody", custody)
        custody._first_terminal = custody._terminal_socket_client = None
        custody._terminal_uncertain = False
        channel = custody._pending_terminal_socket_client = Mock()
        launch = foreground._ForegroundLaunch(
            resident,
            SimpleNamespace(workspace_id="a" * 32),
            frozenset({foreground.Capability.SESSIONS}),
            settings=True,
            send_only_chat=True,
            workspace_only=True,
        )
        with (
            patch.object(foreground, "_terminal", side_effect=foreground.LaunchError),
            patch.object(foreground.owners, "_foreground", return_value=True),
            patch.object(custody, "_on_owner_thread", return_value=True),
        ):
            self.assertIs(foreground._run_foreground(launch, "ses_fixture"), launch)
        self.assertIs(launch.outcome, foreground.Outcome.REFUSED)
        self.assertTrue(custody._terminal_uncertain)
        self.assertIsNone(custody._pending_terminal_socket_client)
        self.assertIsNone(launch._workspace_terminal_stop_pending())
        channel.close.assert_called_once()

    def test_prepared_terminal_cannot_use_browser_only_shutdown(self):
        launch = foreground._ForegroundLaunch(None, None, frozenset())
        launch._terminal_binding = object()
        with patch.object(launch, "_resident_workers_drained", return_value=True):
            self.assertFalse(launch._resident_shutdown_current(None))

    def test_minted_terminal_exit_must_be_acknowledged_on_the_original_custody(self):
        for outcome in ("no receipt", "wrong attempt", "guest refusal", "verified"):
            with self.subTest(outcome=outcome):
                custody = object.__new__(foreground.Custody)
                identity, attempt = object(), object()
                launch = foreground._ForegroundLaunch(
                    SimpleNamespace(custody=custody), identity, frozenset()
                )
                launch._terminal_binding = binding = object()
                receipt = (
                    None
                    if outcome == "no receipt"
                    else _NativeTerminalExit(
                        object() if outcome == "wrong attempt" else attempt
                    )
                )
                pending = _PendingTerminal(object(), attempt, receipt)
                checked = custody._checked = foreground.CheckedHistory(
                    identity, b"synthetic history", pending
                )
                deadline = monotonic() + 3

                def history(**options):
                    finish.assert_called_once_with(binding, pending, deadline=deadline)
                    self.assertIs(options["terminal_pending"], pending)
                    return checked

                with (
                    patch.object(
                        launch, "_resident_shutdown_current", return_value=True
                    ),
                    patch.object(
                        custody,
                        "finish_first_terminal",
                        return_value=receipt if outcome == "verified" else None,
                    ) as finish,
                    patch.object(
                        custody, "checked_history", side_effect=history
                    ) as check,
                ):
                    result = launch.checked_resident_history(
                        deadline=deadline, terminal_pending=pending
                    )
                self.assertIs(result, checked if outcome == "verified" else None)
                self.assertEqual(
                    finish.call_count, int(outcome in ("guest refusal", "verified"))
                )
                self.assertEqual(check.call_count, int(outcome == "verified"))

    def test_writable_stock_modes_require_review_from_the_original_resident(self):
        resident_class = foreground.HeldResidentOwner
        resident = object.__new__(resident_class)
        identity = object.__new__(foreground.guest.GuestOwnerIdentity)
        object.__setattr__(identity, "version", "2.4.1")
        object.__setattr__(resident, "ready", SimpleNamespace(identity=identity))
        scope = SimpleNamespace(
            _may_launch_resident=Mock(return_value=True), _resident_launch=None
        )
        options = dict(
            mode=foreground.Mode.REVIEWED_SEND_2_4_1,
            capabilities=frozenset({foreground.Capability.STATUS}),
            selected_root="ses_fixture",
        )
        review = NativeSendReview("ses_fixture", "test", "reviewed")
        with (
            patch.object(foreground.guest, "_regular_host", return_value=True),
            patch.object(resident_class, "_control_withheld", return_value=True),
            patch.object(
                resident_class,
                "owner",
                new_callable=PropertyMock,
                return_value=SimpleNamespace(_retained_studio=scope),
            ),
            patch.object(
                resident_class,
                "native_send_review",
                new_callable=PropertyMock,
                create=True,
            ) as custody,
            patch.object(
                foreground, "_run_foreground", side_effect=lambda held, _: held
            ) as run,
        ):
            for mode in (
                foreground.Mode.REVIEWED_SEND_2_4_1,
                foreground.Mode.REVIEWED_WORKSPACE_2_4_1,
            ):
                options["mode"] = mode
                scope._resident_launch = None
                run.reset_mock()
                for candidate in (
                    None,
                    "provider/model",
                    SimpleNamespace(
                        root="ses_fixture", provider_id="test", model_id="reviewed"
                    ),
                    NativeSendReview("ses_other", "test", "reviewed"),
                    NativeSendReview("ses_fixture", "@test", "reviewed"),
                    NativeSendReview("ses_fixture", "test", "reviewed+unsupported"),
                ):
                    with self.subTest(mode=mode, candidate=candidate):
                        custody.return_value = candidate
                        with self.assertRaises(foreground.LaunchError):
                            foreground.launch_resident(resident, **options)
                        self.assertIsNone(scope._resident_launch)
                        run.assert_not_called()
                custody.return_value = review
                held = foreground.launch_resident(resident, **options)
                self.assertIs(held, scope._resident_launch)
                run.assert_called_once_with(held, "ses_fixture")
                bound = self.binding_options(held)
                self.assertEqual(bound["stock_session"], "ses_fixture")
                for flag in (
                    "chat",
                    "send_only_chat",
                    "stock_send",
                    "manager_workspace_reads",
                ):
                    self.assertIs(bound[flag], True)
                for flag in ("read_only_chat", "stock_composer"):
                    self.assertIs(bound[flag], False)
                workspace_only = mode is foreground.Mode.REVIEWED_WORKSPACE_2_4_1
                self.assertIs(bound.get("workspace_only", False), workspace_only)
                self.assertIs(bound["manager_settings"], workspace_only)
                self.assertIsNone(bound["archive_result"])

    def test_workspace_composers_wait_for_read_approval_and_separate_settings_arm(self):
        identity = SimpleNamespace(workspace_id="a" * 32)
        resident = object.__new__(foreground.HeldResidentOwner)
        capabilities = frozenset(
            {foreground.Capability.STATUS, foreground.Capability.SESSIONS}
        )
        scope = ReadScope(
            identity, "http://native.localhost", "http://manager.localhost"
        )
        for answer, enabled, decision, shape, outcome, observed in (
            (b"APPROVE\n", False, None, "pinned", foreground.Outcome.CLOSED, False),
            (b"APPROVE\n", False, True, "pinned", foreground.Outcome.CLOSED, False),
            (b"APPROVE\n", False, False, "absent", foreground.Outcome.CLOSED, False),
            (
                b"APPROVE\n",
                False,
                False,
                "substitute",
                foreground.Outcome.CLOSED,
                False,
            ),
            (b"APPROVE\n", False, False, "pinned", foreground.Outcome.CLOSED, True),
            (b"APPROVE\n", True, True, "pinned", foreground.Outcome.CLOSED, True),
            (b"\n", True, True, "pinned", foreground.Outcome.NOT_APPROVED, False),
        ):
            with (
                self.subTest(
                    outcome=outcome, enabled=enabled, decision=decision, observer=shape
                ),
                ExitStack() as stack,
            ):
                terminal, transport, allocation = Mock(), Mock(), Mock()
                observer = (
                    object.__new__(_InstalledObservation) if shape == "pinned" else None
                )
                if shape == "substitute":
                    observer = Mock()
                service = stack.enter_context(
                    patch.object(_InstalledObservation, "_service_wait", autospec=True)
                )
                retained = SimpleNamespace(_installed_observation=observer)
                object.__setattr__(resident, "custody", object.__new__(Custody))
                state = transport.bind.return_value
                state.coordinator._listening._scope = identity
                state.take_invitation.return_value = b"i" * 32
                state._expires = monotonic() + 30
                state._reads.arm_session_actions.return_value = None
                state._reads.arm_session_backup.return_value = None
                state._reads.finish_workspace_review.return_value = None
                terminal.line.side_effect = [answer, b"\n", b"\n"]
                grant = settings_driver.ReadGrant(scope, capabilities, state._expires)
                review = ReadReview(
                    scope,
                    "/work/project",
                    "original document",
                    capabilities,
                    state._expires,
                )
                state._reads._grant_is_current.side_effect = lambda value: (
                    value is grant
                )
                state._reads._observe_grant.side_effect = lambda value, **_: (
                    value is grant
                )

                def approve(requested, *, confirm_local):
                    self.assertIs(requested, capabilities)
                    state._reads.expect_workspace_review.assert_called_once_with()
                    state._reads.finish_workspace_review.assert_not_called()
                    return (
                        grant
                        if confirm_local(
                            review, deadline=state._expires, cancelled=lambda: False
                        )
                        is review
                        else None
                    )

                state.approve_manager_reads.side_effect = approve

                def reserve(*, _retain):
                    _retain(allocation)

                stack.enter_context(
                    patch.object(foreground, "_WORKSPACE_TERMINAL_ENABLED", enabled)
                )
                stack.enter_context(
                    patch.object(
                        foreground.HeldResidentOwner,
                        "owner",
                        new_callable=PropertyMock,
                        return_value=SimpleNamespace(_retained_studio=retained),
                    )
                )
                stack.enter_context(
                    patch.object(
                        foreground.ports, "DualReservations", side_effect=reserve
                    )
                )
                stack.enter_context(
                    patch.object(
                        foreground.pairing,
                        "OriginalPairTransport",
                        return_value=transport,
                    )
                )
                stack.enter_context(
                    patch.object(foreground.owners, "_foreground", return_value=True)
                )
                stack.enter_context(
                    patch.object(
                        foreground.HeldResidentOwner,
                        "data",
                        new_callable=PropertyMock,
                        return_value={"project": review.project},
                    )
                )
                launch = foreground._ForegroundLaunch(
                    resident,
                    identity,
                    capabilities,
                    settings=True,
                    send_only_chat=True,
                    workspace_only=True,
                )

                def observe(candidate, run, scope, tty, approved, root):
                    self.assertIs(candidate, observer)
                    self.assertIs(run, launch)
                    self.assertIs(scope, retained)
                    self.assertIs(tty, terminal)
                    self.assertIs(approved, grant)
                    self.assertEqual(root, "ses_fixture")
                    self.assertEqual(terminal.line.call_count, 2)
                    self.assertIn(
                        "Read approval recorded.", terminal.write.call_args.args[0]
                    )

                service.side_effect = observe
                with (
                    patch.object(
                        Custody, "_first_terminal_decision", return_value=decision
                    ) as decide,
                    patch.object(
                        Custody,
                        "prepare_first_terminal",
                        return_value=_TerminalBinding(
                            _TerminalPin(launch, "ses_fixture"), object()
                        ),
                    ) as prepare_terminal,
                    patch.object(
                        Custody,
                        "accept_first_terminal",
                        side_effect=lambda run, binding, root, **_: (
                            setattr(run, "_terminal_binding", binding) or binding
                        ),
                    ),
                    patch.object(launch, "_arm_terminal") as arm_terminal,
                ):
                    self.assertIs(launch._serve(terminal, "ses_fixture"), outcome)
                self.assertEqual(
                    prepare_terminal.call_count, int(enabled and decision is True)
                )
                self.assertEqual(
                    arm_terminal.call_count,
                    int(enabled and outcome is foreground.Outcome.CLOSED),
                )
                self.assertEqual(decide.call_count, int(enabled or shape == "pinned"))
                self.assertIs(
                    transport.bind.call_args.kwargs.get("manager_terminal", False),
                    enabled and decision is True,
                )
                notices = [call.args[0] for call in terminal.write.call_args_list]
                self.assertIn(
                    "Original OpenCode views for session ses_fixture.", notices[1]
                )
                self.assertIn(
                    "Manager writes require separate host approval.", notices[1]
                )
                state.arm_manager_settings.assert_not_called()  # No ENABLE SETTINGS.
                if outcome is foreground.Outcome.CLOSED:
                    self.assertIn("Type ENABLE SETTINGS", notices[2])
                    state._reads.finish_workspace_review.assert_called_once_with(
                        grant, None
                    )
                else:
                    self.assertEqual(len(notices), 2)
                    state._reads.finish_workspace_review.assert_not_called()
                    state._reads.arm_session_actions.assert_not_called()
                self.assertEqual(
                    service.call_count,
                    int(observed),
                )
                if shape == "substitute":
                    observer._service_wait.assert_not_called()

    def test_independent_arm_and_exact_save_review_service_between_exit_waits(self):
        identity = SimpleNamespace(workspace_id="a" * 32)
        grant = settings_driver.ReadGrant(
            ReadScope(identity, "http://native.localhost", "http://manager.localhost"),
            frozenset({foreground.Capability.STATUS}),
            monotonic() + 30,
        )
        terminal, state, broker = Mock(), Mock(), Mock()
        state._reads._grant_is_current.side_effect = lambda candidate: (
            candidate is grant
        )
        state._reads._observe_grant.side_effect = lambda candidate, **_: (
            candidate is grant
        )
        state.arm_manager_settings.return_value = broker
        saved = (
            ("host_drop", True),
            ("host_clipboard", None),
            ("host_clipboard_symlinks", False),
            ("host_file_open", None),
            ("image_preview", True),
        )
        review = settings_driver.LocalSettingsReview(
            identity.workspace_id,
            (("host_drop", True, False), ("host_clipboard", None, True)),
            saved,
        )
        lines = iter(
            [
                ("arm", b"ENABLE SETTINGS\n"),
                ("idle", None),
                ("save", b"APPROVE\n"),
                ("idle", None),
                ("save", b"SAVE SETTINGS\r\n"),
                ("idle", b"\n"),
            ]
        )

        def line(*, deadline, cancelled):
            self.assertFalse(cancelled())
            kind, answer = next(lines)
            if kind == "idle":
                self.assertLessEqual(deadline - monotonic(), settings_driver._SLICE)
            else:
                message = terminal.write.call_args.args[0]
                self.assertIn(f"workspace {identity.workspace_id}", message)
                if kind == "arm":
                    state.arm_manager_settings.assert_not_called()
                    self.assertIn("Type ENABLE SETTINGS", message)
                else:
                    self.assertIn("Type SAVE SETTINGS", message)
                    for row in (
                        "host_drop: on -> off",
                        "host_clipboard: not explicitly saved (inherit) -> on",
                        "host_clipboard_symlinks: off -> unchanged",
                        "host_file_open: not explicitly saved (inherit) -> unchanged",
                        "image_preview: on -> unchanged",
                    ):
                        self.assertIn(row, message)
            return answer

        decisions = []

        def service(*, confirm_local):
            if broker.review_local.call_count == 1:
                return None  # The first short wait must not block proposal handling.
            approved = (
                confirm_local(review, deadline=monotonic() + 2, cancelled=lambda: False)
                is review
            )
            decisions.append(approved)
            return operations.Status(
                operations.State.COMPLETED if approved else operations.State.REFUSED,
                operations.Stage.VERIFYING if approved else None,
            )

        terminal.line.side_effect = line
        broker.review_local.side_effect = service
        held = lambda: True
        self.assertIs(
            settings_driver.arm(terminal, state, grant, identity=identity, held=held),
            broker,
        )
        state.arm_manager_settings.assert_called_once_with(grant)
        self.assertEqual(
            settings_driver.wait(terminal, broker, grant, identity=identity, held=held),
            b"\n",
        )
        self.assertEqual(decisions, [False, True])
        self.assertEqual(terminal.discard_typeahead.call_count, 3)
        self.assertIn("saved and verified", terminal.write.call_args.args[0])


class ForegroundStudioTests(GuestOwnerFixture, unittest.TestCase):
    def test_exact_foreground_review_keeps_owner_on_unconfirmed_browser_drain(self):
        capabilities = frozenset(
            {foreground.Capability.STATUS, foreground.Capability.LOGS}
        )
        with ExitStack() as stack:
            proof = self.seal(stack)
            identity = proof._identity
            terminal = Mock()
            review_lines = []
            drains = []

            def reserve(transport, listening, *, deadline):
                self.assertIs(transport._owner, proof)
                self.assertIs(transport._coordinator._listening, listening)
                transport._listening = listening
                return possession.ReservedNative(listening, "A" * 22, monotonic() + 30)

            def write(text, *, deadline):
                self.assertGreater(deadline, monotonic())
                review_lines.append(text)
                if len(review_lines) != 1:
                    return
                # The earlier browser proof tests verify the production
                # producer. Supply its exact typed record shape here to isolate
                # foreground scheduling, prompting, ownership and drain.
                held = proof._foreground_studio
                state = held.state
                self.assertTrue(state.coordinator._started)
                fragment = base64.urlsafe_b64encode(state._invite).rstrip(b"=").decode()
                self.assertEqual(
                    text.splitlines()[-1],
                    held.pair.manager.origin + "/studio#" + fragment,
                )
                with state._lock:
                    listening = state._listening
                    expiration = min(state._expires, monotonic() + 5)
                    enrolled, exchanged = object(), object()
                    response = possession.ResponseWitness(
                        listening,
                        exchanged,
                        enrolled,
                        b"r" * 32,
                        expiration,
                    )
                    pairing = possession._CheckedPairing(
                        listening, exchanged, response.digest
                    )
                    held.transport._checked_pairing = state._pairing = pairing
                    state._enrollment = enrolled
                    state._response = state._document_response = response
                    state._mount_receipt = possession.BeforeMountAssociation(
                        response,
                        pairing,
                        object(),
                        expiration,
                    )
                    state._document = possession.DocumentPossession(
                        response,
                        pairing,
                        object(),
                        expiration,
                    )
                    state._read_key = b"s" * 32

            def line(*, deadline, cancelled):
                self.assertFalse(cancelled())
                if len(review_lines) == 2:
                    self.assertIn(
                        f"workspace {identity.workspace_id}", review_lines[-1]
                    )
                    self.assertIn(
                        f"Project: {self.data['project']!a}", review_lines[-1]
                    )
                    self.assertIn("Read capabilities: logs, status", review_lines[-1])
                    self.assertIn("not the native iframe", review_lines[-1])
                    self.assertIsNone(proof._foreground_studio.state._reads._grant)
                    terminal.discard_typeahead.assert_called_once()
                    return b"APPROVE\n"
                grant = proof._foreground_studio.state._reads._grant
                self.assertIs(grant.scope.service, identity)
                self.assertEqual(grant.capabilities, capabilities)
                return b"\n"

            actual_drain = acceptors.PairedAcceptors.drain_review

            def uncertain(coordinator, **kwargs):
                self.assertIs(
                    coordinator, proof._foreground_studio.transport._coordinator
                )
                actual = actual_drain(coordinator, **kwargs)
                self.assertIs(actual.verdict, DrainReview.VERIFIED)
                result = replace(actual, workers=DrainReview.UNCONFIRMED)
                drains.append(result)
                return result

            terminal.write.side_effect = write
            terminal.line.side_effect = line
            with (
                patch.object(
                    foreground, "_terminal", return_value=nullcontext(terminal)
                ),
                # This fixture covers the browser/terminal sublayer only.
                patch.object(
                    self.owner,
                    "_retained_studio",
                    Mock(_may_launch=Mock(return_value=True)),
                ),
                patch.object(
                    foreground.pairing.OriginalPairTransport, "_reserve", new=reserve
                ),
                patch.object(acceptors.PairedAcceptors, "drain_review", new=uncertain),
            ):
                held = foreground.launch(
                    proof,
                    mode=foreground.Mode.READ_ONLY_2_4_1,
                    capabilities=capabilities,
                )
                self.assertIs(held.outcome, foreground.Outcome.CLOSED)
                self.assertEqual(
                    sum(text.count("/studio#") for text in review_lines), 1
                )
                self.assertIs(held, proof._foreground_studio)
                self.assertIs(held.owner, proof)
                self.assertIs(held.browser, drains[0])
                self.assertIs(held.retire(), DrainReview.UNCONFIRMED)
                self.assertEqual(len(drains), 1)
                self.assertFalse(held.cleanup_verified)
                self.assertIsNone(held.state._reads._grant)
                with self.assertRaisesRegex(
                    self.owner.box.BoxError, "cleanup is not verified"
                ):
                    self.owner.shutdown()
                self.assertFalse(self.owner.closing)
                self.assertIs(proof.current(), identity)
