"""Offline control wire tests: inert direct children and synthetic Events only."""

from contextlib import contextmanager, suppress
import os
from pathlib import Path
import select
import signal
import socket
import struct
import subprocess
import sys
from threading import current_thread, main_thread
from time import monotonic
from types import ModuleType
import unittest

from tools.studio_installed_fixture import send_coordination as coordination


_CHAT = "primary"
_ORIGINAL = "primary_original_open_code"
_ROLES = (_CHAT, _ORIGINAL, "repeat")
_REFUSAL = coordination.SendCoordinationRefused
_PHASE = coordination.SendPhase
_TEST = str(Path(__file__).resolve())
_BOOTSTRAP = "import runpy,sys; runpy.run_path(sys.argv[1])['_child'](*sys.argv[2:])"


def _deadline():
    return monotonic() + 5


def _notice(fd, deadline):
    if select.select([fd], [], [], max(0, deadline - monotonic()))[0]:
        return os.read(fd, 1)
    return None


def _synthetic_observation(fd, commands, notices, role, mode, deadline):
    # This is deliberately separate from native observation tests. Substitute
    # a local witness that checks which thread and flags the seam actually uses.
    module = ModuleType("tools.studio_installed_fixture.native_send_witness")

    class LocalReceipt:
        def __init__(self):
            self.role = role

    class LocalWitness:
        def observe(
            self,
            actual_role,
            deadline,
            ready,
            gesture_started,
            gesture_finished,
            cancelled,
        ):
            assert current_thread() is main_thread() and actual_role == role
            self.flags = ready, gesture_started, gesture_finished, cancelled
            assert all(not flag.is_set() for flag in self.flags)
            os.write(notices, b"o")
            try:
                # The test controls witness readiness independently of both
                # endpoints and only reports FINISH on the foreground.
                if _notice(commands, deadline) != b"r" or cancelled.is_set():
                    return None
                ready.set()
                if mode == "drop-ready":
                    assert _notice(commands, deadline) == b"d"
                    ready.clear()
                    os.write(notices, b"l")
                while not gesture_finished.wait(0.01):
                    if cancelled.is_set() or monotonic() >= deadline:
                        return None
                assert gesture_started.is_set()
                os.write(notices, b"f")
                if mode == "hold-readback":
                    while not cancelled.wait(0.01):
                        if monotonic() >= deadline:
                            break
                if mode != "clean":
                    return None
                return receipt
            finally:
                ready.clear()

    module.PreparedSendWitness = LocalWitness
    module.NativeReceipt = LocalReceipt
    sys.modules[module.__name__] = module
    witness, receipt = LocalWitness(), LocalReceipt()
    child = coordination.ChildSendAttempt(fd, role)
    assert not os.get_inheritable(fd)
    send = child._wire.send

    def checked_send(operation):
        ready, started, finished, cancelled = witness.flags
        if operation in (b"R", b"A"):
            assert current_thread() is not main_thread() and ready.is_set()
            assert started.is_set() == (operation == b"A")
            assert not (finished.is_set() or cancelled.is_set())
        else:
            assert operation == b"X" and current_thread() is main_thread()
            assert finished.is_set() and not (cancelled.is_set() or ready.is_set())
        send(operation)

    child._wire.send = checked_send
    try:
        actual = child.observe(witness, deadline=deadline)
    except _REFUSAL:
        assert witness.flags[-1].is_set()
        os.write(notices, b"e")
    else:
        assert actual is receipt
        os.write(notices, b"x")
    try:
        child.observe(witness, deadline=deadline)
    except _REFUSAL:
        pass
    else:
        raise AssertionError("an inherited endpoint cannot be reused")


def _raw_child(fd, commands, notices, role, mode, deadline):
    with socket.socket(fileno=fd) as peer:
        peer.settimeout(max(0, deadline - monotonic()))
        assert _notice(commands, deadline) == b"r"
        ready = b"OSW1" + coordination._ROLES[role] + b"R"
        if mode == "descendant":
            pid = os.fork()
            if pid == 0:
                peer.send(ready)
                os._exit(0)
            assert os.waitpid(pid, 0) == (pid, 0)
        elif mode == "rights":
            peer.sendmsg(
                [ready],
                [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("=i", commands))],
            )
        elif mode in ("extra-retirement", "exited-after-retirement"):
            peer.send(ready)
            assert peer.recv(32) == ready[:-1] + b"S"
            peer.send(ready[:-1] + b"A")
            assert peer.recv(32) == ready[:-1] + b"F" and peer.recv(32) == b""
            peer.send(ready[:-1] + b"X")
            if mode == "extra-retirement":
                peer.send(ready[:-1] + b"X")
            peer.shutdown(socket.SHUT_WR)
        else:
            packet = {
                "wrong-role": b"OSW1\xffR",
                "short": ready[:-1],
                "oversized": ready + b"x",
                "coalesced": ready * 2,
                "empty": b"",
            }[mode]
            assert peer.send(packet) == len(packet)
        os.write(notices, b"p")


def _child(fd, commands, notices, role, mode, deadline):
    fd, commands, notices, deadline = (
        int(fd),
        int(commands),
        int(notices),
        float(deadline),
    )
    if mode in ("clean", "hold-readback", "native-refuses", "drop-ready"):
        _synthetic_observation(fd, commands, notices, role, mode, deadline)
    else:
        _raw_child(fd, commands, notices, role, mode, deadline)
    if mode != "exited-after-retirement":
        _notice(commands, deadline)  # Leave lifecycle custody independent of the wire.


@unittest.skipUnless(
    sys.platform == "linux" and hasattr(os, "pidfd_open") and hasattr(os, "P_PIDFD"),
    "Linux credentialed sockets and pidfd waits required",
)
class SendCoordinationTests(unittest.TestCase):
    @contextmanager
    def attempt(self, *, role=_CHAT, child_role=None, mode="clean", bind=True):
        with coordination.ParentSendAttempt(role) as parent:
            cr, cw = os.pipe()
            rr, rw = os.pipe()
            try:
                with parent.inherit_fd() as fd:
                    self.assertFalse(os.get_inheritable(fd))
                    process = subprocess.Popen(
                        [
                            sys.executable,
                            "-B",
                            "-c",
                            _BOOTSTRAP,
                            _TEST,
                            str(fd),
                            str(cr),
                            str(rw),
                            child_role or role,
                            mode,
                            str(_deadline()),
                        ],
                        pass_fds=(fd, cr, rw),
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
            finally:
                os.close(cr)
                os.close(rw)
            held = coordination.HeldSendChild(process)
            try:
                if bind:
                    parent.bind(held, deadline=_deadline())
                yield parent, held, cw, rr
            finally:
                parent.cancel()
                os.close(cw)
                os.close(rr)
                if held.reap(deadline=_deadline()) is None:
                    # Emergency cleanup of the test's own inert subprocess.
                    with suppress(ProcessLookupError):
                        process.kill()
                    process.wait(timeout=5)

    def notice(self, fd, expected):
        self.assertEqual(_notice(fd, _deadline()), expected)

    def test_exact_roles_order_local_flags_retirement_and_separate_reap(self):
        for role in _ROLES:
            with (
                self.subTest(role=role),
                self.attempt(role=role) as (parent, held, cw, rr),
            ):
                self.notice(rr, b"o")
                self.assertFalse(select.select([parent._wire.sock], [], [], 0)[0])
                with self.assertRaises(_REFUSAL):
                    parent.start()
                with self.assertRaises(_REFUSAL), parent.inherit_fd():
                    self.fail("parent loaned an endpoint twice")
                os.write(cw, b"r")
                parent.wait_ready()
                self.assertEqual(parent.readback().phase, _PHASE.READY)
                parent.start()
                self.assertEqual(parent.readback().phase, _PHASE.ACKNOWLEDGED)
                with self.assertRaises(_REFUSAL):
                    parent.start()
                self.assertIsNone(_notice(rr, monotonic()))
                parent.finish()
                self.notice(rr, b"f")
                parent.wait_retired()
                self.notice(rr, b"x")
                self.assertEqual(
                    parent.readback(),
                    coordination.SendChannelReadback(_PHASE.RETIRED, False),
                )
                self.assertIsNone(held.exit_code)
                os.write(cw, b"q")
                self.assertEqual(held.reap(deadline=_deadline()), 0)
                self.assertFalse(held.custody_lost)

    def test_malformed_cross_role_ancillary_and_descendant_packets_refuse(self):
        for mode in (
            "wrong-role",
            "short",
            "oversized",
            "coalesced",
            "empty",
            "rights",
            "descendant",
        ):
            with (
                self.subTest(mode=mode),
                self.attempt(mode=mode) as (parent, held, cw, rr),
            ):
                descriptors = len(os.listdir("/proc/self/fd"))
                os.write(cw, b"r")
                self.notice(rr, b"p")
                with self.assertRaises(_REFUSAL):
                    parent.wait_ready()
                self.assertEqual(
                    parent.readback(),
                    coordination.SendChannelReadback(_PHASE.BOUND, True),
                )
                self.assertEqual(len(os.listdir("/proc/self/fd")), descriptors - 1)
                self.assertIsNone(held.exit_code)

    def test_role_mismatch_between_exact_peers_refuses_before_start(self):
        with self.attempt(child_role=_ORIGINAL) as (parent, _, cw, rr):
            self.notice(rr, b"o")
            os.write(cw, b"r")
            with self.assertRaises(_REFUSAL):
                parent.wait_ready()
            self.notice(rr, b"e")
            self.assertEqual(parent.readback().phase, _PHASE.BOUND)
            self.assertTrue(parent.readback().lost)

    def test_retirement_requires_exact_eof(self):
        with self.attempt(mode="extra-retirement") as (parent, _, cw, rr):
            os.write(cw, b"r")
            parent.wait_ready()
            parent.start()
            parent.finish()
            self.notice(rr, b"p")
            with self.assertRaises(_REFUSAL):
                parent.wait_retired()
            self.assertEqual(parent.readback().phase, _PHASE.FINISH_SENT)
            self.assertTrue(parent.readback().lost)

    def test_clean_buffered_frames_do_not_replace_live_exact_child(self):
        with self.attempt(mode="exited-after-retirement") as (parent, held, cw, rr):
            os.write(cw, b"r")
            parent.wait_ready()
            parent.start()
            parent.finish()
            self.notice(rr, b"p")
            self.assertTrue(select.select([held._pidfd], [], [], 5)[0])
            with self.assertRaisesRegex(_REFUSAL, "send-child-not-live"):
                parent.wait_retired()
            self.assertEqual(held.reap(deadline=_deadline()), 0)
            self.assertEqual(parent.readback().phase, _PHASE.FINISH_SENT)
            self.assertTrue(parent.readback().lost)

    def test_drop_of_live_witness_after_ready_refuses_start(self):
        with self.attempt(mode="drop-ready") as (parent, _, cw, rr):
            self.notice(rr, b"o")
            os.write(cw, b"r")
            parent.wait_ready()
            os.write(cw, b"d")
            self.notice(rr, b"l")
            with self.assertRaises(_REFUSAL):
                parent.start()
            self.notice(rr, b"e")
            self.assertIn(parent.readback().phase, (_PHASE.READY, _PHASE.START_SENT))
            self.assertTrue(parent.readback().lost)

    def test_early_and_trailing_commands_do_not_release_the_witness(self):
        for early in (True, False):
            with self.subTest(early=early), self.attempt() as (parent, _, cw, rr):
                self.notice(rr, b"o")
                if early:
                    parent._wire.send(b"S")
                    with self.assertRaises(_REFUSAL):
                        parent.wait_ready()
                    os.write(cw, b"r")
                else:
                    os.write(cw, b"r")
                    parent.wait_ready()
                    parent.start()
                    parent._wire.send(b"F")
                    parent._wire.send(b"F")
                    parent._wire.sock.shutdown(socket.SHUT_WR)
                self.notice(rr, b"e")  # no local FINISH notice

    def test_cancellation_before_and_after_finish_and_native_refusal(self):
        for mode in ("before-start", "after-finish", "native-refuses"):
            child_mode = "hold-readback" if mode == "after-finish" else "native-refuses"
            with (
                self.subTest(mode=mode),
                self.attempt(mode=child_mode) as (parent, held, cw, rr),
            ):
                self.notice(rr, b"o")
                os.write(cw, b"r")
                parent.wait_ready()
                if mode != "before-start":
                    parent.start()
                    parent.finish()
                    self.notice(rr, b"f")
                if mode != "native-refuses":
                    parent.cancel()
                self.notice(rr, b"e")
                with self.assertRaises(_REFUSAL):
                    parent.wait_retired()
                phase = _PHASE.READY if mode == "before-start" else _PHASE.FINISH_SENT
                self.assertEqual(
                    parent.readback(), coordination.SendChannelReadback(phase, True)
                )
                os.write(cw, b"q")
                self.assertEqual(held.reap(deadline=_deadline()), 0)
                self.assertTrue(parent.readback().lost)

    def test_parent_deadline_and_late_reap_do_not_clear_loss(self):
        with self.attempt(bind=False) as (parent, held, cw, rr):
            self.notice(rr, b"o")
            parent.bind(held, deadline=monotonic() + 0.04)
            with self.assertRaisesRegex(_REFUSAL, "send-coordination-timeout"):
                parent.wait_ready()
            self.assertIsNone(held.reap(deadline=monotonic() + 0.04))
            os.write(cw, b"rq")
            self.notice(rr, b"e")
            self.assertEqual(held.reap(deadline=_deadline()), 0)
            self.assertTrue(held.custody_lost)
            self.assertTrue(parent.readback().lost)

    def test_bad_role_and_unbounded_deadline_refuse(self):
        with self.assertRaisesRegex(_REFUSAL, "send-role-unverified"):
            coordination.ParentSendAttempt("original")
        with self.attempt(bind=False) as (parent, held, cw, rr):
            self.notice(rr, b"o")
            with self.assertRaisesRegex(_REFUSAL, "send-deadline-unavailable"):
                parent.bind(held, deadline=float("inf"))
            self.assertTrue(parent.readback().lost)
            os.write(cw, b"r")
            self.notice(rr, b"e")

    def test_process_custody_respects_signal_exit_and_competing_waiter(self):
        for competing in (False, True):
            with self.subTest(competing=competing):
                process = subprocess.Popen(
                    [
                        sys.executable,
                        "-B",
                        "-c",
                        "import os,signal; os.read(0,1); os.kill(os.getpid(),signal.SIGTERM)",
                    ],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                try:
                    with self.assertRaises(_REFUSAL):
                        coordination.HeldSendChild(process.pid)
                    held = coordination.HeldSendChild(process)
                finally:
                    process.stdin.close()
                if competing:
                    self.assertEqual(process.wait(timeout=5), -signal.SIGTERM)
                    self.assertIsNone(held.reap(deadline=_deadline()))
                    self.assertTrue(held.custody_lost)
                else:
                    self.assertEqual(held.reap(deadline=_deadline()), -signal.SIGTERM)
                    self.assertFalse(held.custody_lost)
