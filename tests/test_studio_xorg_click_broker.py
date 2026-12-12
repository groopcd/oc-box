"""Offline framed Xorg broker tests with real Unix sockets and pidfds."""

from contextlib import contextmanager, ExitStack
from dataclasses import replace
import errno
import os
import socket
from struct import pack
import subprocess
from tempfile import TemporaryDirectory
from threading import current_thread, Event, Thread
from time import monotonic_ns
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from pathlib import Path
from hashlib import sha256

from tools.studio_installed_fixture import xorg_click_broker as broker
from tools.studio_installed_fixture import xorg_click_broker_wire as wire
from tools.studio_installed_fixture.x11_delivery import DeliveryUnverified

import test_studio_xorg_click_scope as scope_tests
from test_studio_xorg_click_scope import (
    _BASE,
    _BROWSER_PID,
    _DOCUMENT,
    _LOCAL,
    _MASK,
    _MASTER,
    _POINT,
    _ROOT,
    _SOURCE,
    _WINDOW,
    _XI,
    _XORG_PID,
    _script,
)


_BOOT = b"fedcba98-0123-4567-89ab-0123456789ab\n"
_DIGEST = bytes(range(32))
_PID_CRED = (os.getpid(), os.getuid(), os.getgid())
_VIEWPORT = (100, 50, 900, 500)


def _deadline(seconds=4):
    return monotonic_ns() + seconds * broker.trace._NS


def _claimed(role="show-panels", *, pid=_BROWSER_PID, server=_XORG_PID):
    scope = broker.supervisor.ClickScope(
        "brave",
        role,
        "2",
        ":4",
        server,
        broker.Target(pid, _BASE, _WINDOW, _ROOT, *_POINT),
        _MASK,
        _LOCAL,
        _XI,
        (_MASTER, _SOURCE),
    )
    return wire.Placement(scope, _DOCUMENT, _VIEWPORT)


class FrameTests(unittest.TestCase):
    def test_brave_repeat_cannot_use_the_primary_broker_binding(self):
        inputs = broker.BatchInputs(
            *(
                f"{index:x}" * (40 if name.endswith("_commit") else 64)
                for index, name in enumerate(broker.BatchInputs.__dataclass_fields__)
            )
        )
        case = broker.CaseBinding("brave", 1234, 1234, "a" * 64, "b" * 64, "c" * 64)
        original = broker._case_digest(inputs, case, _BOOT)
        repeat = broker._case_digest(inputs, case, _BOOT, owner_role="repeat")
        self.assertNotEqual(original, repeat)
        with self.assertRaises(DeliveryUnverified):
            broker._case_digest(
                inputs, replace(case, name="firefox"), _BOOT, owner_role="repeat"
            )

    def test_placement_wire_is_fixed_and_refuses_extra_or_inconsistent_geometry(self):
        claimed = _claimed()
        raw = claimed.encode()
        kwargs = dict(browser="brave", role="show-panels", session="2", display=":4")
        self.assertEqual(wire.Placement.decode(raw, **kwargs), claimed)
        malformed = (
            raw + b"x",
            raw[:-1],
            replace(claimed, viewport=(101, 50, 900, 500)).encode(),
            replace(claimed, document_rect=(500, 500, 100, 100)).encode(),
        )
        for data in malformed:
            with self.subTest(size=len(data)), self.assertRaises(DeliveryUnverified):
                wire.Placement.decode(data, **kwargs)

    def test_truncated_unexpected_and_swapped_descriptors_are_refused_without_leaks(
        self,
    ):
        sender, receiver = wire.private_pair()
        with sender, receiver, ExitStack() as files:
            receiver.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            original = os.pidfd_open(os.getpid())
            files.callback(os.close, original)
            baseline = set(os.listdir("/proc/self/fd"))
            for payload, rights, data in (
                (b"x", 0, pack("=i", original)),
                (b"x", 2, pack("=i", original)),
                (b"x", 2, pack("=iiii", *([original] * 4))),
                (b"x" * (wire._SIZE + 1), 2, pack("=ii", original, original)),
            ):
                sender.sendmsg(
                    [payload], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, data)]
                )
                with self.assertRaises(DeliveryUnverified):
                    wire.receive(receiver, _PID_CRED, rights=rights, own=files)
                self.assertEqual(set(os.listdir("/proc/self/fd")), baseline)
            wire.send(sender, b"x", (original,))
            raw, (received,) = wire.receive(receiver, _PID_CRED, rights=1, own=files)
            self.assertEqual(raw, b"x")
            self.assertFalse(os.get_inheritable(received))
            wire.live_pidfds(received, original, os.getpid())
            with self.assertRaises(DeliveryUnverified):
                wire.live_pidfds(received, original, os.getpid() + 1)

    def test_closed_schedule_and_boot_case_binding(self):
        inputs = broker.BatchInputs("a" * 40, "b" * 40, *("1" * 64,) * 7, "2" * 64)
        case = broker.CaseBinding("brave", 1000, 1000, "c" * 64, "d" * 64)
        self.assertNotEqual(
            broker._case_digest(inputs, case, _BOOT),
            broker._case_digest(
                inputs, replace(case, admission_sha256="e" * 64), _BOOT
            ),
        )
        self.assertNotEqual(
            broker._case_digest(inputs, case, _BOOT),
            broker._case_digest(
                inputs, case, b"00000000-0123-4567-89ab-0123456789ab\n"
            ),
        )
        for actions, browser in (
            ((), "brave"),
            ((broker.Action("repeat", _POINT),), "firefox"),
        ):
            with self.assertRaises(DeliveryUnverified):
                broker._schedule(actions, browser)
        with self.assertRaises(DeliveryUnverified):
            broker.Action("open-custom", _POINT)

    def test_exercise_script_pin_refuses_replacement_even_with_identical_bytes(self):
        with TemporaryDirectory() as directory, ExitStack() as files:
            inputs = Path(directory).resolve() / "inputs"
            inputs.mkdir()
            path = inputs / "exercise.py"
            data = b"# inert verified exercise bytes\n"
            path.write_bytes(data)
            path.chmod(0o400)
            current = broker._script_pin(
                files, path, sha256(data).hexdigest(), os.getuid()
            )
            current()
            replacement = inputs / "replacement"
            replacement.write_bytes(data)
            replacement.chmod(0o400)
            replacement.replace(path)
            with self.assertRaises(DeliveryUnverified):
                current()


class PlacementProbeTests(unittest.TestCase):
    def test_independent_x11_sample_derives_only_the_reviewed_route(self):
        # The actor's binder queries focus first; the independent root probe
        # requires the same two reads in the opposite order.
        script = _script()
        script[6:10] = script[7:10] + script[6:7]
        case = SimpleNamespace(name="brave")
        seat = SimpleNamespace(
            session="2", display=":4", browser_pid=_BROWSER_PID, xorg_pid=_XORG_PID
        )
        action = broker.Action("show-panels", _POINT)
        probe = scope_tests.ProbeTests()
        with probe._inert(script) as (raw, observed):
            control = broker.collect._Wire(
                raw, b"synthetic-cookie", _deadline() / broker.trace._NS
            )
            actual = broker._control_sample(
                control, case, seat, action, _claimed(), _deadline()
            )
            self.assertEqual(actual, _claimed().scope)
        self.assertEqual(observed, [request for request, _ in script])


class BrokerTests(unittest.TestCase):
    @contextmanager
    def _bound(self, *, roles=("show-panels", "open-status")):
        # Only the boot, already-pinned identity, geometry probe and loader
        # backends are substituted. The broker's full framing is real.
        parent, actor_end = wire.private_pair()
        with parent, actor_end, ExitStack() as files:
            for item in (parent, actor_end):
                item.setblocking(False)
                item.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            # Distinct inert process identities keep the pidfd checks real.
            procs = []
            for _ in range(2):
                proc = subprocess.Popen(["/usr/bin/sleep", "10"])
                files.callback(proc.wait)
                files.callback(proc.terminate)
                procs.append(proc)
            browser, xorg = (proc.pid for proc in procs)
            actorfd, browserfd, xorgfd = (
                os.pidfd_open(pid) for pid in (os.getpid(), browser, xorg)
            )
            for fd in (actorfd, browserfd, xorgfd):
                files.callback(os.close, fd)
            case = SimpleNamespace(name="brave", uid=os.getuid(), gid=os.getgid())
            root = object.__new__(broker.RootActionBroker)
            broker._Endpoint.__init__(root, parent)
            root._files = ExitStack()
            root._case, root._digest, root._deadline = case, _DIGEST, _deadline(10)
            root._actions = tuple(broker.Action(role, _POINT) for role in roles)
            root._seat = None
            root._actor = SimpleNamespace(pid=os.getpid(), pidfd=actorfd)
            root._check_actor = Mock()
            root._deployment = SimpleNamespace(_boot=Mock())
            loan = Mock()
            root._supervisor = Mock(return_value=loan)
            seat = broker.StockSeat(
                "2", ":4", browser, browserfd, "3" * 64, xorg, xorgfd
            )
            actor = object.__new__(broker.ActorActionBroker)
            broker._Endpoint.__init__(actor, actor_end)
            actor._case, actor._digest, actor._deadline = case, _DIGEST, root._deadline
            actor._boot, actor._supervisor_fd, actor._supervisor = (
                _BOOT,
                actorfd,
                os.getpid(),
            )
            files.callback(root.close)
            yield root, actor, loan, seat

    @contextmanager
    def _run_actor(self, actor, callback):
        errors = []

        def run():
            actor._owner = os.getpid(), current_thread()
            try:
                with actor:
                    callback()
            except Exception as error:
                errors.append(error)

        thread = Thread(target=run)
        thread.start()
        try:
            yield errors
        finally:
            thread.join(timeout=5)
            self.assertFalse(thread.is_alive())

    def test_exact_ordered_rounds_lend_one_fd_and_require_retirement_then_eof(self):
        with self._bound() as (root, actor, loan, seat):
            seen = []
            placement_deadlines = []

            def request():
                for action in root._actions:
                    claimed = _claimed(
                        action.role, pid=seat.browser_pid, server=seat.xorg_pid
                    )
                    measured = (
                        claimed.scope,
                        claimed.document_rect,
                        claimed.viewport,
                        ("inert",),
                    )
                    until = _deadline(2) / broker.trace._NS
                    placement_deadlines.append(int(until * broker.trace._NS))
                    bound = broker.scope_probe._BoundClick(
                        measured,
                        lambda _: measured,
                        SimpleNamespace(pidfd=seat.xorg_pidfd),
                        seat.browser_pidfd,
                        until,
                    )
                    with actor.loan(bound, deadline=_deadline()):
                        seen.append(action.role)

            @contextmanager
            def arm(endpoint, **kwargs):
                self.assertEqual(endpoint.family, socket.AF_UNIX)
                self.assertEqual(endpoint.type, socket.SOCK_SEQPACKET)
                self.assertFalse(endpoint.get_inheritable())
                yield

            @contextmanager
            def remeasure(_, __, action, claimed, ___, deadline):
                self.assertEqual(action.role, claimed.scope.role)
                self.assertEqual(deadline, placement_deadlines[root._index])
                yield claimed.scope

            # Exercise the root and actor endpoints together on hosts where
            # fixture tests run as an ordinary user, without elevating them.
            original_expect = wire.expect

            def same_thread_credential(sock, expected, *args, **kwargs):
                return original_expect(sock, _PID_CRED, *args, **kwargs)

            with (
                patch.object(wire, "expect", side_effect=same_thread_credential),
                patch.object(broker, "_read", return_value=_BOOT),
                patch.object(broker, "_same_case_account"),
                patch.object(broker, "_remeasure", side_effect=remeasure) as probe,
                patch.object(
                    broker.supervisor, "approved_actor", side_effect=arm
                ) as offered,
                self._run_actor(actor, request) as errors,
            ):
                self.assertEqual(root.serve_next(seat, deadline=_deadline(3)), 1)
                self.assertEqual(root.serve_next(seat, deadline=_deadline(3)), 2)
                root.finish(deadline=_deadline())
            self.assertEqual(
                (probe.call_count, offered.call_count, loan.serve.call_count), (2, 2, 2)
            )
            self.assertEqual(seen, ["show-panels", "open-status"])
            self.assertFalse(errors)
            self.assertEqual(broker._MAX_STEP_NS, 20 * broker.trace._NS)

    def test_replay_extra_bytes_wrong_point_and_wrong_pidfd_never_lend(self):
        for refusal in (
            "replay",
            "extra",
            "point",
            "pidfd",
            "duplicate",
            "late-placement",
        ):
            with (
                self.subTest(refusal=refusal),
                self._bound() as (root, actor, loan, seat),
            ):
                claimed = _claimed(pid=seat.browser_pid, server=seat.xorg_pid)

                duplicate_sent = Event()

                def request():
                    challenge, _ = wire.expect(
                        actor._control,
                        _PID_CRED,
                        _deadline(),
                        liveness=actor._supervisor_fd,
                    )
                    auth = challenge[4:]
                    until = wire._AUTH.unpack(auth)[-1]
                    expiry = wire._PLACEMENT_EXPIRY.pack(until)
                    frame = wire._PLACE + auth + claimed.encode() + expiry
                    fds = (seat.xorg_pidfd, seat.browser_pidfd)
                    if refusal == "replay":
                        frame = (
                            wire._PLACE + bytes(len(auth)) + claimed.encode() + expiry
                        )
                    elif refusal == "extra":
                        frame += b"x"
                    elif refusal == "point":
                        changed = replace(
                            claimed.scope,
                            target=replace(claimed.scope.target, root_x=_POINT[0] + 1),
                        )
                        frame = (
                            wire._PLACE
                            + auth
                            + replace(
                                claimed, scope=changed, viewport=(101, 50, 900, 500)
                            ).encode()
                            + expiry
                        )
                    elif refusal == "pidfd":
                        fds = fds[::-1]
                    elif refusal == "late-placement":
                        frame = frame[: -len(expiry)] + wire._PLACEMENT_EXPIRY.pack(
                            until + 1
                        )
                    if refusal == "extra":
                        actor._control.sendmsg(
                            [frame],
                            [(socket.SOL_SOCKET, socket.SCM_RIGHTS, pack("=ii", *fds))],
                        )
                    else:
                        wire.send(actor._control, frame, fds)
                    if refusal == "duplicate":
                        wire.send(actor._control, frame, fds)
                        duplicate_sent.set()
                    try:
                        stopped = wire.expect(
                            actor._control, _PID_CRED, _deadline(), liveness=None
                        )
                    except ConnectionResetError:
                        return  # A retained surplus packet resets this endpoint on close.
                    except DeliveryUnverified:
                        if (
                            actor._control.getsockopt(
                                socket.SOL_SOCKET, socket.SO_ERROR
                            )
                            == errno.ECONNRESET
                        ):
                            return  # POLLERR reports the same ECONNRESET on peer close.
                        raise
                    self.assertEqual(stopped, (b"", ()))

                @contextmanager
                def remeasure(*_):
                    if refusal == "duplicate":
                        self.assertTrue(duplicate_sent.wait(2))
                    yield claimed.scope

                with (
                    patch.object(broker, "_same_case_account"),
                    patch.object(broker, "_remeasure", side_effect=remeasure),
                    self._run_actor(actor, request) as errors,
                ):
                    with self.assertRaises(DeliveryUnverified):
                        root.serve_next(seat, deadline=_deadline())
                    with self.assertRaises(DeliveryUnverified):
                        root.serve_next(seat, deadline=_deadline())
                self.assertFalse(errors)
                loan.serve.assert_not_called()

    def test_actor_refuses_a_challenge_for_a_different_role_before_placement(self):
        with self._bound() as (root, actor, loan, seat):
            claimed = _claimed(pid=seat.browser_pid, server=seat.xorg_pid)
            measured = (
                claimed.scope,
                claimed.document_rect,
                claimed.viewport,
                ("inert",),
            )

            def request():
                bound = broker.scope_probe._BoundClick(
                    measured,
                    lambda _: self.fail("foreign role rechecked"),
                    SimpleNamespace(pidfd=seat.xorg_pidfd),
                    seat.browser_pidfd,
                    _deadline(5) / broker.trace._NS,
                )
                with self.assertRaises(DeliveryUnverified):
                    with actor.loan(bound, deadline=_deadline()):
                        self.fail("foreign role received a loan")

            original_expect = wire.expect
            with (
                patch.object(
                    wire,
                    "expect",
                    side_effect=lambda sock, _, *a, **kw: original_expect(
                        sock, _PID_CRED, *a, **kw
                    ),
                ),
                patch.object(broker, "_read", return_value=_BOOT),
                self._run_actor(actor, request) as errors,
            ):
                tag = broker.supervisor._ROLES["workspace-restore"][0]
                auth = wire._AUTH.pack(_DIGEST, 0, tag, bytes(range(16)), _deadline(3))
                wire.send(root._control, wire._CHALLENGE + auth)
                self.assertEqual(
                    wire.expect(root._control, _PID_CRED, _deadline(), liveness=None),
                    (b"", ()),
                )
            self.assertFalse(errors)
            loan.serve.assert_not_called()
