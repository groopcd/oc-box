"""Original private pipe exchange with synthetic guest/native observations."""

from contextlib import contextmanager, ExitStack, nullcontext
from dataclasses import dataclass
import os
from pathlib import Path
from queue import Queue
import select
import signal
import socket
import sys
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
    def test_terminal_intent_refuses_before_guest_exec_setup(self):
        authority = object.__new__(GuestAuthority)
        authority.begin = Mock(return_value=True)
        scope = SimpleNamespace(
            native_send_review=supervisor.prepared.NativeSendReview(
                _ROOT, "fixture", "model"
            ),
            terminal_intent=supervisor.prepared.TerminalIntent(_ROOT),
        )
        state = supervisor._Supervisor(authority, None)
        with (
            patch.object(supervisor.resource, "setrlimit"),
            patch.object(supervisor.signal, "signal"),
            patch.object(
                supervisor.signal,
                "getsignal",
                side_effect=lambda sig: (
                    signal.SIG_DFL if sig == signal.SIGCHLD else signal.SIG_IGN
                ),
            ),
            patch.object(wire, "receive", return_value=scope),
            patch.object(supervisor.resident, "_sealed_native") as seal,
            self.assertRaises(supervisor.prepared.PreparedProfileError),
        ):
            state._run(monotonic() + 5)
        seal.assert_not_called()

    def test_foreground_uses_only_the_live_admitted_pre_spawn_decision(self):
        review = supervisor.prepared.NativeSendReview(_ROOT, "provider", "model")
        identity = object()
        owner = SimpleNamespace()
        scope = SimpleNamespace(native_send_review=review, terminal_intent=None)
        custody = object.__new__(carrier.Custody)
        custody._held = SimpleNamespace(
            _scope=scope,
            _owner=SimpleNamespace(
                _owner=owner, _path=Path("/synthetic"), _baseline="token"
            ),
        )
        custody._ready = SimpleNamespace(identity=identity)
        custody._run = SimpleNamespace(_identity=identity)
        custody._result = None
        custody._native_send_granted = review
        custody._on_owner_thread = Mock(return_value=True)
        with patch.object(
            carrier.workspace_control, "unchanged", return_value=True
        ) as current:
            self.assertIsNone(custody._first_terminal_decision(_ROOT))
            owner._terminal_review_declined = scope
            self.assertIs(custody._first_terminal_decision(_ROOT), False)
            owner._terminal_review_declined = None
            scope.terminal_intent = supervisor.prepared.TerminalIntent(_ROOT)
            self.assertIs(custody._first_terminal_decision(_ROOT), True)
            self.assertIsNone(custody._first_terminal_decision("ses_other"))
            current.return_value = False
            self.assertIsNone(custody._first_terminal_decision(_ROOT))

    def test_terminal_tcp_census_requires_only_the_exact_loopback_listener(self):
        prefix = b"  sl  local_address rem_address   st\n"
        loopback = int.from_bytes(socket.inet_aton("127.0.0.1"), sys.byteorder)
        endpoint = f"{loopback:08X}:3039".encode("ascii")
        listener = b"0: " + endpoint + b" 00000000:0000 0A 0:0 00:0 0 42 0 123\n"
        finished = b"1: " + endpoint + b" 0100007F:4567 06 0:0 00:0 0 0 0 0\n"

        def verify(rows):
            supervisor._check_terminal_tcp_table(rows, 12345, 42, 123, monotonic() + 1)

        verify(prefix + listener + finished)
        for rows in (
            b"",
            prefix + finished,
            prefix + listener + listener,
            prefix + listener.replace(endpoint, b"00000000:3039"),
            prefix + listener.replace(b" 42 ", b" 7 "),
            prefix + listener.replace(b" 123\n", b" 124\n"),
            prefix + listener + finished.replace(b" 06 ", b" 01 "),
            prefix + listener + b"2: truncated\n",
        ):
            with (
                self.subTest(rows=rows),
                self.assertRaises(supervisor.prepared.PreparedProfileError),
            ):
                verify(rows)

    def test_only_canonical_records_for_the_exact_seal_and_sequence(self):
        error = supervisor.prepared.PreparedProfileError
        records = (
            wire.TerminalPin(_ROOT),
            wire.TerminalCreate(_ROOT),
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

    def test_create_result_is_bound_to_the_exact_request_and_sequence(self):
        error = supervisor.prepared.PreparedProfileError
        request = wire.terminal_frame(wire.TerminalCreate(_ROOT), _SEAL, 4)
        other = wire.terminal_frame(wire.TerminalCreate("ses_other"), _SEAL, 4)
        wrong_kind = wire.terminal_frame(wire.TerminalPin(_ROOT), _SEAL, 4)
        for outcome in (None, wire.TerminalBind("pty_fixture", 47)):
            reply = wire.terminal_create_result(request, _SEAL, 4, outcome)
            self.assertEqual(len(reply), wire.TERMINAL_CREATE_RESULT_SIZE)
            self.assertEqual(
                wire.parse_terminal_create_result(reply, request, _SEAL, 4), outcome
            )
            for frame, ask, seal, sequence in (
                (reply, other, _SEAL, 4),
                (reply, wrong_kind, _SEAL, 4),
                (reply, request, b"x" * 16, 4),
                (reply, request, _SEAL, 5),
                (reply[:-1], request, _SEAL, 4),
                (reply + b"\0", request, _SEAL, 4),
                (reply[:-1] + b"X", request, _SEAL, 4),
            ):
                with self.assertRaises(error):
                    wire.parse_terminal_create_result(frame, ask, seal, sequence)

    def exchange(self, case):
        outcomes = Queue()
        proof = Mock()
        review = supervisor.prepared.NativeSendReview(_ROOT, "provider", "model")
        identity = SimpleNamespace(
            pid=31, url="http://127.0.0.1:12345", version="2.4.1"
        )
        selected = terminal.NativeTerminal(identity, _ROOT, "pty_fixture", _DIR, 47)
        scope = SimpleNamespace(
            native_send_review=review,
            terminal_intent=(
                None
                if case == "prepair-no-intent"
                else supervisor.prepared.TerminalIntent(_ROOT)
            ),
            cwd=_DIR,
        )
        pinned = False
        stopped = False
        posts = []
        post_lists = 0
        prepair = case.startswith("prepair-")
        route_base = f"/api/experimental/session/{_ROOT}/terminal"
        detail = f"/api/session/{_ROOT}"
        row = {
            "id": selected.pty_id,
            "sessionID": _ROOT,
            "cwd": _DIR,
            "pid": selected.pty_pid,
            "status": "running",
        }

        def native(method, route, data=None, *, deadline, max_body=8192):
            nonlocal pinned, stopped, post_lists
            self.assertEqual(max_body, 8192)
            if method == "POST":
                self.assertTrue(prepair)
                self.assertEqual(route, route_base)
                self.assertEqual(
                    data,
                    {
                        "args": [],
                        "cwd": _DIR,
                        "title": "Terminal",
                        "env": {},
                        "size": {"cols": 80, "rows": 24},
                    },
                )
                posts.append(data)
                self.assertEqual(len(posts), 1)
                if case == "prepair-lost-reply":
                    raise OSError
                return {"data": row}
            self.assertEqual(method, "GET")
            if route == detail:
                return {
                    "data": {
                        "id": _ROOT,
                        "projectID": "project",
                        "location": {
                            "directory": "/different"
                            if case == "prepair-root"
                            else _DIR
                        },
                        "time": {"created": 1, "updated": 2},
                    }
                }
            if route == "/api/session/active":
                return {"data": {_ROOT: "running"} if case == "prepair-busy" else {}}
            if route == "/api/experimental/job":
                return {"data": []}
            if route == detail + "/inbox":
                return {"data": [{}] if case == "prepair-inbox" else []}
            if route == route_base + "/read":
                if case == "prepair-stop" and not posts:
                    stopped = True
                return {"data": None}
            if route == "/api/experimental/persistent-pty/" + selected.pty_id:
                return {"data": {**row, "pid": 48} if case == "prepair-pid" else row}
            self.assertEqual(route, route_base)
            if not pinned:
                pinned = True
                return {"data": []}
            if not posts:
                return {"data": [row] if case == "prepair-existing" else []}
            post_lists += 1
            if case == "prepair-extra-task":
                proof.capture.side_effect = supervisor.prepared.PreparedProfileError()
            if case == "prepair-bind-drift" and post_lists == 2:
                return {"data": [{**row, "pid": 48}]}
            return {
                "data": [row, {**row, "id": "pty_other"}]
                if case == "prepair-competing"
                or (case == "prepair-bind-competing" and post_lists == 2)
                else [row]
            }

        def quiet(candidate, endpoint, store, *, fenced, deadline, during, _retain):
            self.assertIs(candidate, identity)
            self.assertIs(fenced(identity, deadline), identity)
            during(native)
            db = Mock()
            db.execute.return_value.fetchone.return_value = (1,)
            return supervisor.history._DataVersion(db)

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
                    state._live_history_source = lambda: (
                        identity,
                        Path("/synthetic/data"),
                        None,
                        lambda candidate, until: identity,
                    )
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
            launch.allocation = launch.pair = launch.transport = launch.state = None
            launch.sockets = launch.browser = launch._terminal_broker = None
            launch._first_terminal_review = _ROOT
            launch._terminal_binding = None
            custody._held = SimpleNamespace(
                _owner=SimpleNamespace(
                    _prepared_owner=owner,
                    _path=Path("/synthetic/registry"),
                    _baseline="synthetic-stop-token",
                    _owner=owner.owner,
                    _managed_gateway=None,
                    _reviewed_gateway=None,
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
            custody._terminal_create_attempted = custody._terminal_uncertain = False
            custody._pending_terminal_socket_client = (
                custody._terminal_socket_client
            ) = None
            custody._native_send_granted = review
            custody._on_owner_thread = Mock(return_value=True)
            custody._check_outer = custody._check_handles = Mock()
            custody._wait = Mock(return_value=None)
            gated = False

            def live(*args, **kwargs):
                if stopped:
                    raise carrier.host.CustodyError()

            custody._run.check_live_borrow.side_effect = live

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
                (
                    supervisor,
                    "_terminal_socket_census",
                    Mock(
                        side_effect=("listener", "changed listener")
                        if case == "prepair-socket-drift"
                        else None,
                        return_value="listener",
                    ),
                ),
                (supervisor.resident, "_no_system_config", Mock()),
                (supervisor.history, "_exact_native", Mock()),
                (supervisor.history, "observe_quiet", quiet),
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
                (carrier.workspace_control, "unchanged", lambda *_: not stopped),
            ):
                stack.enter_context(patch.object(source, name, value))
            if prepair and case != "prepair-unqualified":
                exclusion = object()
                replaced = object()
                lost_after_spawn = {
                    "prepair-proof-lost": 2,
                    "prepair-proof-replaced-before-bind": 5,
                    "prepair-proof-lost-at-bind-ack": 6,
                }.get(case)
                calls = 0

                def observation(_owner, native, root, directory, deadline):
                    nonlocal calls
                    self.assertIs(native, identity)
                    self.assertEqual((root, directory), (_ROOT, _DIR))
                    calls += 1
                    if calls == lost_after_spawn:
                        return (
                            replaced if case.endswith("replaced-before-bind") else None
                        )
                    return exclusion

                stack.enter_context(
                    patch.object(
                        supervisor, "_qualify_terminal_creator_exclusion", observation
                    )
                )
            worker = Thread(target=serve, daemon=True)
            worker.start()
            try:
                deadline = lambda: monotonic() + 2
                if case == "partial":
                    os.write(host_out, wire.TERMINAL_PIN + _SEAL)
                    writer.close()
                    self.assertIsInstance(outcomes.get(timeout=3), ValueError)
                    return
                if prepair:
                    if case == "prepair-no-review":
                        launch._first_terminal_review = None
                    if case in ("prepair-allocated", "prepair-pending-allocated"):
                        launch.allocation = object()
                    if case == "prepair-before-bind":
                        exchange = custody._terminal_exchange

                        def interrupt_before_bind(launch, record, **kwargs):
                            if type(record) is wire.TerminalBind:
                                raise KeyboardInterrupt
                            return exchange(launch, record, **kwargs)

                        custody._terminal_exchange = interrupt_before_bind
                        with self.assertRaises(KeyboardInterrupt):
                            custody.prepare_first_terminal(
                                launch, _ROOT, deadline=deadline()
                            )
                        binding = None
                    else:
                        original_exchange = custody._terminal_exchange
                        pending_channel = Mock()
                        if case == "prepair-pending-allocated":
                            custody._pending_terminal_socket_client = pending_channel
                        if case in (
                            "prepair-complete",
                            "prepair-loan-publication-failed",
                            "prepair-handoff-interrupted",
                        ):
                            custody._pending_terminal_socket_client = pending_channel

                            def exchange(*args, **kwargs):
                                self.assertIsNone(custody._terminal_socket_client)
                                return original_exchange(*args, **kwargs)

                            custody._terminal_exchange = exchange
                            if case in (
                                "prepair-loan-publication-failed",
                                "prepair-handoff-interrupted",
                            ):

                                def reject_publication():
                                    self.assertTrue(custody._terminal_uncertain)
                                    self.assertIsNone(custody._terminal_socket_client)
                                    if case == "prepair-handoff-interrupted":
                                        raise KeyboardInterrupt
                                    raise ValueError("synthetic quiet/unspent refusal")

                                pending_channel.check_before_bind.side_effect = (
                                    reject_publication
                                )
                        binding = custody.prepare_first_terminal(
                            launch, _ROOT, deadline=deadline()
                        )
                        custody._terminal_exchange = original_exchange
                        if case == "prepair-pending-allocated":
                            self.assertIsNone(binding)
                            self.assertIsNone(custody._first_terminal)
                            self.assertIsNone(custody._pending_terminal_socket_client)
                            self.assertTrue(custody._terminal_uncertain)
                            pending_channel.check_before_bind.assert_not_called()
                            self.assertIsNone(
                                custody.prepare_first_terminal(
                                    launch, _ROOT, deadline=deadline()
                                )
                            )
                            pending_channel.close.assert_called_once()
                            self.assertEqual(posts, [])
                            proof.capture.assert_not_called()
                            return
                        if binding is not None:
                            self.assertIsNone(custody._terminal_socket_client)
                            if case in (
                                "prepair-complete",
                                "prepair-loan-publication-failed",
                                "prepair-handoff-interrupted",
                            ):
                                self.assertTrue(custody._terminal_uncertain)
                            try:
                                binding = custody.accept_first_terminal(
                                    launch, binding, _ROOT, deadline=deadline()
                                )
                            except (KeyboardInterrupt, ValueError) as error:
                                self.assertIs(
                                    type(error),
                                    {
                                        "prepair-loan-publication-failed": ValueError,
                                        "prepair-handoff-interrupted": KeyboardInterrupt,
                                    }.get(case),
                                )
                                binding = None
                        if case == "prepair-complete":
                            self.assertIs(
                                custody._terminal_socket_client, pending_channel
                            )
                            self.assertIsNone(custody._pending_terminal_socket_client)
                            self.assertIs(launch._terminal_binding, binding)
                            pending_channel.check_before_bind.assert_called_once()
                        if case in (
                            "prepair-loan-publication-failed",
                            "prepair-handoff-interrupted",
                        ):
                            self.assertIsNone(binding)
                            self.assertTrue(custody._terminal_uncertain)
                            self.assertIs(
                                type(custody._first_terminal), carrier._TerminalBinding
                            )
                            self.assertIsNone(custody._terminal_socket_client)
                            self.assertIsNone(custody._pending_terminal_socket_client)
                            self.assertIsNone(launch._terminal_binding)
                            pending_channel.check_before_bind.assert_called_once()
                            pending_channel.close.assert_called_once()
                            self.assertEqual(len(posts), 1)
                            proof.capture.assert_called_once()
                            self.assertIsNone(
                                custody.prepare_first_terminal(
                                    launch, _ROOT, deadline=deadline()
                                )
                            )
                            self.assertIsNone(
                                custody.finish_first_terminal(
                                    custody._first_terminal, None, deadline=deadline()
                                )
                            )
                            proof.observe_normal_exit.assert_not_called()
                            self.assertTrue(worker.is_alive())
                            return
                    self.assertIsNone(
                        custody.prepare_first_terminal(
                            launch, _ROOT, deadline=deadline()
                        )
                    )
                    if case in (
                        "prepair-complete",
                        "prepair-replay",
                        "prepair-missing-exit",
                        "prepair-undrained",
                        "prepair-loan-fence-failed",
                    ):
                        self.assertIs(type(binding), carrier._TerminalBinding)
                        self.assertIs(type(binding.created), terminal.NativeTerminal)
                        self.assertTrue(
                            terminal._same_terminal(selected, binding.created)
                        )
                        self.assertFalse(custody._terminal_uncertain)
                        self.assertEqual(len(posts), 1)
                        proof.capture.assert_called_once()
                        selected = binding.created
                        if case == "prepair-replay":
                            os.write(
                                host_out,
                                wire.terminal_frame(
                                    wire.TerminalCreate(_ROOT),
                                    _SEAL,
                                    custody._sequence + 1,
                                ),
                            )
                            self.assertIsInstance(outcomes.get(timeout=3), ValueError)
                            self.assertEqual(len(posts), 1)
                            return
                    else:
                        self.assertIsNone(binding)
                        uncertain = case in (
                            "prepair-stop",
                            "prepair-lost-reply",
                            "prepair-competing",
                            "prepair-pid",
                            "prepair-before-bind",
                            "prepair-extra-task",
                            "prepair-bind-drift",
                            "prepair-bind-competing",
                            "prepair-socket-drift",
                            "prepair-proof-replaced-before-bind",
                            "prepair-proof-lost-at-bind-ack",
                        )
                        self.assertEqual(custody._terminal_uncertain, uncertain)
                        self.assertEqual(
                            len(posts),
                            int(
                                uncertain
                                and case not in ("prepair-stop", "prepair-socket-drift")
                            ),
                        )
                        self.assertEqual(
                            proof.capture.call_count,
                            int(
                                case
                                in (
                                    "prepair-extra-task",
                                    "prepair-proof-lost-at-bind-ack",
                                )
                            ),
                        )
                        if case in (
                            "prepair-lost-reply",
                            "prepair-competing",
                            "prepair-pid",
                            "prepair-extra-task",
                            "prepair-bind-drift",
                            "prepair-bind-competing",
                            "prepair-socket-drift",
                            "prepair-proof-replaced-before-bind",
                            "prepair-proof-lost-at-bind-ack",
                        ):
                            self.assertIsInstance(
                                outcomes.get(timeout=3), (ValueError, OSError)
                            )
                        elif case != "prepair-stop":
                            os.write(host_out, wire.SETTLE + _SEAL)
                            result = outcomes.get(timeout=3)
                            if case == "prepair-before-bind":
                                self.assertIsInstance(result, ValueError)
                            else:
                                self.assertIsNone(result)
                        return
                else:
                    custody._terminal_exchange(
                        launch,
                        wire.TerminalPin(_ROOT),
                        deadline=deadline(),
                        prepair_root=_ROOT,
                    )
                if case == "duplicate":
                    with self.assertRaises(carrier.host.CustodyError):
                        custody._terminal_exchange(
                            launch,
                            wire.TerminalPin(_ROOT),
                            deadline=deadline(),
                            prepair_root=_ROOT,
                        )
                    self.assertTrue(custody._terminal_uncertain)
                    self.assertIsInstance(outcomes.get(timeout=3), ValueError)
                    return
                if case == "premature-bind":
                    os.write(
                        host_out,
                        wire.terminal_frame(
                            wire.TerminalBind(selected.pty_id, selected.pty_pid),
                            _SEAL,
                            custody._sequence + 1,
                        ),
                    )
                    self.assertIsInstance(outcomes.get(timeout=3), ValueError)
                    proof.capture.assert_not_called()
                    self.assertEqual(posts, [])
                    return
                if case in (
                    "prepair-complete",
                    "prepair-undrained",
                    "prepair-loan-fence-failed",
                ):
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
                    from oc_box import web_guest_duplex_exec

                    channel = Mock()
                    if case == "prepair-undrained":
                        launch._resident_work_fenced = lambda **_: None
                    elif case == "prepair-loan-fence-failed":
                        channel.fence_for_exit.side_effect = ValueError
                    with patch.object(
                        web_guest_duplex_exec,
                        "_bound_socket_client",
                        return_value=channel,
                    ):
                        self.assertIs(
                            custody.finish_first_terminal(
                                binding, pending, deadline=deadline()
                            ),
                            receipt if case == "prepair-complete" else None,
                        )
                    if case != "prepair-complete":
                        self.assertTrue(custody._terminal_uncertain)
                        self.assertIs(custody._first_terminal, binding)
                        proof.observe_normal_exit.assert_not_called()
                        channel.close.assert_not_called()
                        if case == "prepair-undrained":
                            channel.fence_for_exit.assert_not_called()
                        else:
                            channel.fence_for_exit.assert_called_once()
                        return
                    channel.fence_for_exit.assert_called_once()
                    channel.close.assert_called_once()
                os.write(host_out, wire.SETTLE + _SEAL)
                outcome = outcomes.get(timeout=3)
                if case == "prepair-complete":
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
            "unused",
            "duplicate",
            "partial",
            "premature-bind",
        ):
            with self.subTest(case=case):
                self.exchange(case)

    def test_pre_pair_review_and_guest_exclusion_over_original_pipes(self):
        for case in (
            "prepair-unqualified",
            "prepair-complete",
            "prepair-loan-publication-failed",
            "prepair-handoff-interrupted",
            "prepair-undrained",
            "prepair-loan-fence-failed",
            "prepair-replay",
            "prepair-proof-lost",
            "prepair-proof-replaced-before-bind",
            "prepair-proof-lost-at-bind-ack",
            "prepair-no-review",
            "prepair-no-intent",
            "prepair-allocated",
            "prepair-pending-allocated",
            "prepair-root",
            "prepair-busy",
            "prepair-inbox",
            "prepair-existing",
            "prepair-stop",
            "prepair-lost-reply",
            "prepair-competing",
            "prepair-pid",
            "prepair-before-bind",
            "prepair-extra-task",
            "prepair-bind-drift",
            "prepair-bind-competing",
            "prepair-socket-drift",
            "prepair-missing-exit",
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
