"""Original private pipe exchange with synthetic guest/native observations."""

from contextlib import contextmanager, ExitStack, nullcontext
from dataclasses import dataclass
import os
from pathlib import Path
from queue import Queue
import select
from threading import Thread
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from oc_box import web_guest_worker_drain as drain
from oc_box import web_manager_foreground as foreground
from oc_box import web_manager_resident_terminal as terminal
from oc_box import web_studio_guest_prepared_carrier as carrier
from oc_box import web_studio_guest_prepared_supervisor as supervisor
from oc_box import web_studio_guest_prepared_wire as wire
from oc_box.web_guest_worker_drain import _PendingTerminal
from oc_box.web_studio_guest_resident_authority import GuestAuthority


_SEAL = b"s" * 16
_ROOT = "ses_fixture"
_DIR = "/synthetic/project"


@dataclass(frozen=True)
class _FixtureExit:
    attempt: object


@dataclass(frozen=True)
class _FixturePending:
    call: object
    attempt: object
    native_exit: object = None


class TerminalWireTests(unittest.TestCase):
    def test_only_canonical_records_for_the_exact_seal_and_sequence(self):
        error = supervisor.prepared.PreparedProfileError
        records = (
            wire.TerminalPin(_ROOT),
            wire.TerminalBind("pty_fixture", 7),
            wire.TerminalExit("pty_fixture", 7),
        )
        for record in records:
            frame = wire.terminal_frame(record, _SEAL, 4)
            self.assertEqual(wire.parse_terminal_frame(frame, _SEAL, 4), record)
            self.assertEqual(
                len(wire.terminal_ack(_SEAL, frame)), wire.TERMINAL_ACK_SIZE
            )
            for candidate, seal, sequence in (
                (frame, b"x" * 16, 4),
                (frame, _SEAL, 5),
                (frame[:-1], _SEAL, 4),
                (frame + b"\0", _SEAL, 4),
                (frame.replace(b'["', b"[ "), _SEAL, 4),
            ):
                with self.assertRaises(error):
                    wire.parse_terminal_frame(candidate, seal, sequence)
        for record in (
            wire.TerminalPin("not_a_root"),
            wire.TerminalBind("pty_fixture", True),
            wire.TerminalBind("pty_fixture", 1),
            wire.TerminalExit("pty_fixture", False),
        ):
            with self.assertRaises(error):
                wire.terminal_frame(record, _SEAL, 4)

    def exchange(self, case):
        outcomes = Queue()
        proof = Mock()
        review = supervisor.prepared.NativeSendReview(_ROOT, "provider", "model")
        identity = SimpleNamespace(
            pid=31, url="http://127.0.0.1:12345", version="2.4.1"
        )
        selected = terminal.NativeTerminal(identity, _ROOT, "pty_fixture", _DIR, 47)
        scope = SimpleNamespace(native_send_review=review, cwd=_DIR)
        pinned = False

        def native(method, route, *, deadline, max_body):
            nonlocal pinned
            self.assertEqual((method, max_body), ("GET", 8192))
            self.assertEqual(route, f"/api/experimental/session/{_ROOT}/terminal")
            if not pinned:
                pinned = True
                return {"data": []}
            row = {
                "id": selected.pty_id,
                "sessionID": _ROOT,
                "cwd": _DIR,
                "pid": 48 if case == "foreign-bind" else selected.pty_pid,
                "status": "running",
            }
            if case == "extra-task":
                proof.capture.side_effect = supervisor.prepared.PreparedProfileError()
            return {
                "data": [row, {**row, "id": "pty_other"}]
                if case == "competing"
                else [row]
            }

        with ExitStack() as stack:
            if not hasattr(drain, "_NativeTerminalExit"):
                # The producer's receipt lands in a separate source change.
                stack.enter_context(
                    patch.object(
                        drain, "_NativeTerminalExit", _FixtureExit, create=True
                    )
                )
                stack.enter_context(
                    patch.object(carrier, "_PendingTerminal", _FixturePending)
                )
            guest_in, host_out = os.pipe()
            host_in, guest_out = os.pipe()
            writer = stack.enter_context(os.fdopen(host_out, "wb", buffering=0))
            stack.enter_context(os.fdopen(host_in, "rb", buffering=0))
            os.set_blocking(host_in, False)
            os.set_blocking(host_out, False)

            def serve():
                with (
                    os.fdopen(guest_in, "rb", buffering=0) as source,
                    os.fdopen(guest_out, "wb", buffering=0) as sink,
                ):
                    authority = GuestAuthority(source, sink)
                    authority._sequence = 3
                    authority._seal, authority._identity = _SEAL, identity
                    state = supervisor._Supervisor(authority, scope)
                    state.child, state.native = object(), 27
                    state.entry = Mock(verified=True)
                    try:
                        outcomes.put(state._history_request("synthetic"))
                    except Exception as error:
                        outcomes.put(error)
                    finally:
                        state._pins.close()

            custody = object.__new__(carrier.Custody)
            launch = object.__new__(foreground._ForegroundLaunch)
            owner = SimpleNamespace(
                custody=custody,
                _control_withheld=lambda: True,
                owner=SimpleNamespace(
                    _retained_studio=SimpleNamespace(_resident_launch=launch)
                ),
            )
            launch.owner, launch._identity = owner, identity
            launch._workspace_only = launch._send_only_chat = True
            launch.outcome = None
            custody._held = SimpleNamespace(
                _owner=SimpleNamespace(
                    _prepared_owner=owner, _path=Path("/synthetic/registry")
                ),
                _scope=scope,
            )
            custody._ready = SimpleNamespace(identity=identity)
            custody._run = SimpleNamespace(_identity=identity, check_live_borrow=Mock())
            custody._tx, custody._rx = (host_out,), (host_in,)
            custody._seal, custody._sequence = _SEAL, 3
            custody._readable = select.poll()
            custody._readable.register(host_in, select.POLLIN)
            custody._first_terminal = custody._restore_review = custody._result = (
                custody._fixture
            ) = None
            custody._history_attempted = custody._restore_attempted = (
                custody._retirement_attempted
            ) = False
            custody._terminal_uncertain = False
            custody._native_send_granted = review
            custody._on_owner_thread = Mock(return_value=True)
            custody._check_outer = custody._check_handles = Mock()
            custody._wait = Mock(return_value=None)
            gated = False

            @contextmanager
            def admission(*args, **kwargs):
                nonlocal gated
                self.assertFalse(gated)
                gated = True
                try:
                    yield
                finally:
                    gated = False

            for source, name, value in (
                (supervisor, "_child_alive", Mock()),
                (supervisor.resident, "_no_system_config", Mock()),
                (supervisor.history, "_exact_native", Mock()),
                (
                    supervisor.history.native,
                    "endpoint_request",
                    Mock(return_value=native),
                ),
                (
                    supervisor.terminal_exit,
                    "pin_before_create",
                    Mock(return_value=nullcontext(proof)),
                ),
                (
                    carrier.workspace_control,
                    "admission",
                    admission,
                ),
                (
                    carrier.workspace_control,
                    "retirement_gate",
                    Mock(side_effect=lambda *a, **k: nullcontext()),
                ),
            ):
                stack.enter_context(patch.object(source, name, value))
            worker = Thread(target=serve, daemon=True)
            worker.start()
            try:
                deadline = lambda: monotonic() + 2
                if case == "partial":
                    os.write(host_out, wire.TERMINAL_PIN + _SEAL)
                    writer.close()
                    self.assertIsInstance(outcomes.get(timeout=3), ValueError)
                    return
                pin = custody.pin_first_terminal(launch, _ROOT, deadline=deadline())
                self.assertIsNotNone(pin)
                if case == "duplicate":
                    with self.assertRaises(carrier.host.CustodyError):
                        custody._terminal_exchange(
                            launch, wire.TerminalPin(_ROOT), deadline=deadline()
                        )
                    self.assertTrue(custody._terminal_uncertain)
                    self.assertIsInstance(outcomes.get(timeout=3), ValueError)
                    return
                if case != "unused":
                    binding = custody.bind_first_terminal(
                        pin, selected, deadline=deadline()
                    )
                    if case in ("foreign-bind", "competing", "extra-task"):
                        self.assertIsNone(binding)
                        self.assertTrue(custody._terminal_uncertain)
                        self.assertIsInstance(outcomes.get(timeout=3), ValueError)
                        return
                    self.assertIsNotNone(binding)
                    proof.capture.assert_called_once()
                if case == "complete":
                    attempt = terminal.NativeAttempt(
                        selected, "private-attachment", "project"
                    )
                    receipt = drain._NativeTerminalExit(attempt)
                    pending = carrier._PendingTerminal(object(), attempt, receipt)
                    launch._resident_shutdown_current = lambda candidate: (
                        candidate is pending
                    )

                    def fenced(*, deadline, terminal_pending):
                        self.assertFalse(gated)
                        return identity if terminal_pending is pending else None

                    launch._resident_work_fenced = fenced
                    self.assertIs(
                        custody.finish_first_terminal(
                            binding, pending, deadline=deadline()
                        ),
                        receipt,
                    )
                os.write(host_out, wire.SETTLE + _SEAL)
                outcome = outcomes.get(timeout=3)
                if case == "complete":
                    self.assertIs(outcome, proof)
                    self.assertEqual(
                        proof.observe_normal_exit.call_args.args,
                        (selected.pty_pid,),
                    )
                elif case == "unused":
                    self.assertIsNone(outcome)
                    proof.capture.assert_not_called()
                else:
                    self.assertIsInstance(outcome, ValueError)
                    proof.observe_normal_exit.assert_not_called()
            finally:
                writer.close()
                worker.join(timeout=3)
                self.assertFalse(worker.is_alive())

    def test_single_use_phases_over_original_pipes(self):
        for case in (
            "complete",
            "unused",
            "missing-exit",
            "foreign-bind",
            "competing",
            "extra-task",
            "duplicate",
            "partial",
        ):
            with self.subTest(case=case):
                self.exchange(case)

    def test_created_terminal_cannot_use_history_without_exact_exit_ack(self):
        identity = SimpleNamespace(version="2.4.1")
        selected = terminal.NativeTerminal(identity, _ROOT, "pty_fixture", _DIR, 47)
        pending = _PendingTerminal(
            object(), terminal.NativeAttempt(selected, "private-attachment", "project")
        )
        pin = carrier._TerminalPin(object(), _ROOT)
        for state, attempt, uncertain in (
            (pin, pending, False),
            (carrier._TerminalBinding(pin, selected), None, False),
            (pending, None, False),
            (pin, None, True),
        ):
            custody = object.__new__(carrier.Custody)
            custody._on_owner_thread = Mock(return_value=True)
            custody._history_attempted = custody._restore_attempted = False
            custody._restore_review = custody._result = None
            custody._ready = SimpleNamespace(identity=identity)
            custody._run = SimpleNamespace(_identity=identity)
            custody._first_terminal, custody._terminal_uncertain = state, uncertain
            current = Mock(return_value=identity)
            self.assertIsNone(
                custody.checked_history(
                    deadline=monotonic() + 2, current=current, terminal_pending=attempt
                )
            )
            current.assert_not_called()
