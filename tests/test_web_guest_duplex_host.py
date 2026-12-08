"""Exercise exact private pipes and child retirement without Podman or Gateway."""

from contextlib import contextmanager, nullcontext
from dataclasses import replace
import gc
import os
from pathlib import Path
import socket
import subprocess
import sys
from threading import Thread
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from oc_box import web_guest_duplex_host as host
from oc_box import web_guest_duplex_exec as executor
from oc_box.web_manager_resident_terminal import NativeTerminal
from oc_box.web_studio_guest_owner import GuestOwnerIdentity
from oc_box.web_studio_guest_prepared_carrier import _TerminalBinding, _TerminalPin
from oc_box.web_studio_guest_prepared_profile import PreparedScope, TerminalIntent
from oc_box.web_studio_guest_terminal_loan import (
    OwnerSocketClient,
    SEAL_SIZE,
    TerminalLoanError,
)
from oc_box import web_guest_duplex_worker as worker


_SCRIPT = Path(worker.__file__).resolve()
_FAKE = """
import os, sys, time
inp = sys.stdin.buffer
mode = sys.argv[1]
def frame(op, payload):
    return b"OGD\\x03" + bytes([op]) + len(payload).to_bytes(2, "big") + payload
if mode in ("early-receipt", "early-credit", "queued-credit"):
    opened = inp.read(23)
    tag = opened[7:]
    os.write(1, frame(2, tag))
    early = frame(7, tag + b"X" * 16 + b"\\1") if mode == "early-receipt" else frame(4, bytes(7) + b"\\1" + b"A" * 16)
    if mode == "queued-credit":
        os.write(1, frame(3, bytes(7) + b"\\1" + b"B" * 16 + b"native-data"))
    os.write(1, early)
    inp.read()
    sys.exit(0)
framed = inp.read()
tag, challenge = framed[-32:-16], framed[-16:]
receipt = frame(7, tag + challenge + b"\\0")
if mode == "wrong-tag":
    receipt = frame(7, bytes([tag[0] ^ 1]) + tag[1:] + challenge + b"\\0")
elif mode in ("wrong-challenge", "stale-challenge"):
    if mode == "stale-challenge":
        challenge = tag
        receipt = frame(7, tag + challenge + b"\\0")
    else:
        receipt = frame(7, tag + bytes([challenge[0] ^ 1]) + challenge[1:] + b"\\0")
elif mode == "wrong-disposition":
    receipt = receipt[:-1] + b"\\1"
elif mode == "short":
    receipt = receipt[:-1]
elif mode == "missing":
    receipt = b""
elif mode == "duplicate":
    receipt += receipt
os.write(1, receipt)
if mode in ("surplus", "keep-open"):
    time.sleep(0.1 if mode == "surplus" else 1)
    if mode == "surplus":
        os.write(1, b"x")
if mode == "nonzero":
    sys.exit(3)
"""


class DuplexHostTests(unittest.TestCase):
    def protected_resident(self, port):
        identity = GuestOwnerIdentity(
            "workspace",
            "generation",
            "container",
            "started",
            f"http://127.0.0.1:{port}",
            4321,
            "2.4.1",
        )
        scope = PreparedScope(
            ("workspace", "container", "started", "generation"),
            b"x" * SEAL_SIZE,
            "/project",
            "/private",
            None,
            terminal_intent=TerminalIntent("sesSynthetic"),
        )
        channel = object.__new__(OwnerSocketClient)
        channel._seal = scope.seal
        channel._port = port
        foreground = SimpleNamespace()
        custody = SimpleNamespace(
            _held=SimpleNamespace(_scope=scope),
            _terminal_socket_client=channel,
            _seal=scope.seal,
            _first_terminal=_TerminalBinding(
                _TerminalPin(foreground, scope.terminal_intent.root),
                NativeTerminal(
                    identity,
                    scope.terminal_intent.root,
                    "ptySynthetic",
                    scope.cwd,
                    4322,
                ),
            ),
            _terminal_uncertain=False,
        )
        foreground._terminal_binding = custody._first_terminal
        owner = SimpleNamespace(
            owner=SimpleNamespace(path=Path("/synthetic")),
            ready=SimpleNamespace(password="synthetic"),
            custody=custody,
        )
        return SimpleNamespace(
            identity=identity,
            owner=owner,
            current=lambda *_, **__: identity,
        )

    def test_protected_worker_refuses_missing_or_unbound_loans_without_exec(self):
        for mode in (
            "missing",
            "wrong-seal",
            "before-bind",
            "uncertain",
            "no-intent",
            "loan-refused",
        ):
            with self.subTest(mode=mode):
                resident = self.protected_resident(4321)
                custody = resident.owner.custody
                if mode == "missing":
                    del custody._terminal_socket_client
                elif mode == "wrong-seal":
                    custody._terminal_socket_client._seal = b"y" * SEAL_SIZE
                elif mode == "before-bind":
                    custody._first_terminal = None
                elif mode == "uncertain":
                    custody._terminal_uncertain = True
                elif mode == "no-intent":
                    custody._held._scope = replace(
                        custody._held._scope, terminal_intent=None
                    )
                process = executor._DuplexProcess()
                with (
                    patch.object(executor, "_resident_lease", return_value=resident),
                    patch.object(
                        executor, "_command", side_effect=AssertionError("redial")
                    ),
                    patch.object(
                        executor.workspace_control,
                        "admission",
                        return_value=nullcontext(),
                    ),
                    patch.object(
                        executor.subprocess,
                        "Popen",
                        side_effect=AssertionError("spawn"),
                    ),
                    patch.object(
                        OwnerSocketClient, "take", side_effect=TerminalLoanError()
                    ) as take,
                ):
                    with self.assertRaises(executor.GuestExecError):
                        process.start(
                            resident,
                            deadline=monotonic() + 3,
                            current=lambda _: True,
                            running=lambda: True,
                        )
                    self.assertEqual(take.call_count, int(mode == "loan-refused"))
                    self.assertTrue(process.retire())

    def test_counted_host_worker_borrows_and_retires_the_original_socket(self):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            port = listener.getsockname()[1]
            connected = socket.create_connection(listener.getsockname(), timeout=3)
            remote, _ = listener.accept()
            with connected, remote:
                remote.settimeout(3)
                resident = self.protected_resident(port)
                identity = resident.identity
                process = executor._DuplexProcess()

                def native_info():
                    try:
                        request = bytearray()
                        while not request.endswith(b"\r\n\r\n") and len(request) < 4096:
                            part = remote.recv(1024)
                            if not part:
                                return
                            request.extend(part)
                        body = (
                            b'{"version":"2.4.1","pid":4321,"hostname":"synthetic",'
                            + f'"urls":["{identity.endpoint}"],'.encode()
                            + b'"paths":{"tmp":"/tmp/synthetic"},"capabilities":{"persistentPty":true}}'
                        )
                        remote.sendall(
                            b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nContent-Type: application/json\r\n"
                            + f"Content-Length: {len(body)}\r\n\r\n".encode()
                            + body
                        )
                    except OSError:
                        return

                service = Thread(target=native_info)
                service.start()

                def adopt(*, deadline, into):
                    return into.enter_context(connected)

                try:
                    with (
                        patch.object(
                            executor, "_resident_lease", return_value=resident
                        ),
                        patch.object(
                            executor.workspace_control,
                            "admission",
                            return_value=nullcontext(),
                        ),
                        patch.object(
                            executor, "_command", side_effect=AssertionError("redial")
                        ),
                        patch.object(
                            OwnerSocketClient, "take", side_effect=adopt
                        ) as take,
                    ):
                        tunnel = process.start(
                            resident,
                            deadline=monotonic() + 4,
                            current=lambda _: True,
                            running=lambda: True,
                        )
                        take.assert_called_once()
                        self.assertIs(tunnel, process._tunnel)
                        self.assertEqual(connected.fileno(), -1)
                        self.assertTrue(process.retire())
                    self.assertEqual(remote.recv(1), b"")
                    listener.setblocking(False)
                    with self.assertRaises(BlockingIOError):
                        listener.accept()
                finally:
                    if process._tunnel is not None:
                        process._tunnel.abandon()
                    child = process._child
                    if child is not None:
                        if child.poll() is None:
                            child.kill()
                            child.wait(timeout=2)
                        child.stdin.close()
                        child.stdout.close()
                    service.join(timeout=3)

    def test_interrupted_host_worker_take_closes_the_registered_socket_without_spawn(
        self,
    ):
        connected, peer = socket.socketpair()
        process = executor._DuplexProcess()
        with connected, peer:
            peer.settimeout(2)

            def interrupted(*, into, deadline):
                into.enter_context(connected)
                raise KeyboardInterrupt

            channel = Mock()
            channel.take.side_effect = interrupted
            with (
                patch.object(executor.subprocess, "Popen") as spawn,
                self.assertRaises(KeyboardInterrupt),
            ):
                process._spawn_socket_worker(
                    channel, deadline=monotonic() + 3, current=lambda _: True
                )
            spawn.assert_not_called()
            self.assertFalse(process._attempted)
            self.assertEqual(connected.fileno(), -1)
            self.assertEqual(peer.recv(1), b"")

    @contextmanager
    def child(self, arguments):
        proc = subprocess.Popen(
            [sys.executable, "-I", "-S", "-B", *arguments],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env={},
            bufsize=0,
        )
        tunnel = None
        try:
            tunnel = host.DuplexHost(proc)
            yield proc, tunnel
        finally:
            if tunnel is not None:
                tunnel.abandon()
            # Bounded test-only fallback for a local synthetic child.
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=2)
            for stream in (proc.stdin, proc.stdout):
                stream.close()

    @contextmanager
    def listener(self):
        with socket.socket() as peer:
            peer.bind(("127.0.0.1", 0))
            peer.listen(1)
            peer.settimeout(2)
            with self.child([str(_SCRIPT), str(peer.getsockname()[1])]) as active:
                yield peer, *active

    def advance_until(self, tunnel, predicate):
        end = monotonic() + 3
        while not predicate():
            self.assertLess(monotonic(), end)
            tunnel.advance(milliseconds=20)

    def open(self, peer, tunnel):
        tunnel.open()
        self.advance_until(tunnel, lambda: tunnel.ready)
        native, _ = peer.accept()
        native.settimeout(2)
        return native

    def test_cancel_before_emitting_open_never_dials_and_reaps_cleanly(self):
        for queued in (False, True):
            with self.subTest(queued=queued), self.listener() as (peer, proc, tunnel):
                if queued:
                    tunnel.open()
                self.assertTrue(tunnel.close())
                self.assertTrue(tunnel.close())
                self.assertEqual(proc.returncode, 0)
                with self.assertRaises(ChildProcessError):
                    os.waitpid(proc.pid, os.WNOHANG)
                peer.settimeout(0.05)
                with self.assertRaises(TimeoutError):
                    peer.accept()

    def test_duplex_credits_keep_opaque_bytes_and_idle_cancel_retires(self):
        with self.listener() as (peer, proc, tunnel), self.open(peer, tunnel) as native:
            a = b"upgrade\x00\xff\r\n"
            b = b"native\x82\x00\x81"
            self.assertTrue(tunnel.send(a))
            self.assertFalse(tunnel.send(b"unspent credit"))
            native.sendall(b)
            self.advance_until(tunnel, lambda: tunnel.receive() is not None)
            self.assertEqual(tunnel.receive(), b)
            self.assertEqual(native.recv(4096), a)
            tunnel.consumed()
            self.advance_until(tunnel, lambda: tunnel._queued_data is None)
            # The upgrade can be idle with no data to flush before cancellation.
            self.assertTrue(tunnel.close())
            self.assertEqual(native.recv(1), b"")
            self.assertEqual(proc.returncode, 0)
            with self.assertRaises(host.DuplexHostError):
                tunnel.receive()

    def test_close_retires_with_backpressured_output_and_discards_pending_bytes(self):
        with self.listener() as (peer, proc, tunnel), self.open(peer, tunnel) as native:
            native.sendall(b"x" * (4 * worker.MAX_DATA))
            self.advance_until(tunnel, lambda: tunnel.receive() is not None)
            self.assertIsNotNone(tunnel._rx_credit)
            self.assertTrue(tunnel.close())
            try:
                self.assertEqual(native.recv(1), b"")
            except ConnectionResetError:
                # Native still had unread bytes when the worker closed.
                pass
            self.assertEqual(proc.returncode, 0)

    def test_native_eof_is_not_a_receipt_and_still_needs_cancel(self):
        with self.listener() as (peer, proc, tunnel), self.open(peer, tunnel) as native:
            native.shutdown(socket.SHUT_WR)
            self.advance_until(tunnel, lambda: tunnel.ended)
            self.assertFalse(tunnel._receipt)
            self.assertTrue(tunnel.close())
            self.assertEqual(proc.returncode, 0)

    def test_wrong_missing_late_or_unreaped_retirement_stays_false(self):
        for mode in (
            "wrong-tag",
            "wrong-challenge",
            "stale-challenge",
            "wrong-disposition",
            "short",
            "missing",
            "surplus",
            "duplicate",
            "keep-open",
            "nonzero",
        ):
            with (
                self.subTest(mode=mode),
                self.child(["-c", _FAKE, mode]) as (_, tunnel),
            ):
                self.assertFalse(tunnel.close(timeout=0.5))
                tunnel.abandon()
                self.assertFalse(tunnel.close())

    def test_receipt_plus_eof_does_not_accept_lost_kernel_wait_evidence(self):
        waitid = os.waitid
        with self.child(["-c", _FAKE, "clean"]) as (_, tunnel):

            def stolen(kind, pidfd, options):
                found = waitid(kind, pidfd, options)
                if found is not None:
                    raise ChildProcessError()
                return found

            with patch.object(host.os, "waitid", side_effect=stolen):
                self.assertFalse(tunnel.close())
            self.assertFalse(tunnel.close())

    def test_buffered_receipt_cannot_become_valid_when_close_sends_cancel(self):
        with self.child(["-c", _FAKE, "early-receipt"]) as (_, tunnel):
            tunnel.open()
            self.advance_until(tunnel, lambda: tunnel.ready)
            self.assertFalse(tunnel.close())
            self.assertFalse(tunnel._receipt)
            self.assertFalse(tunnel.close())

    def test_unsolicited_credit_is_refused_at_its_header(self):
        with self.child(["-c", _FAKE, "early-credit"]) as (_, tunnel):
            tunnel.open()
            self.advance_until(tunnel, lambda: tunnel.ready)
            with self.assertRaises(host.DuplexHostError):
                self.advance_until(tunnel, lambda: False)
            self.assertFalse(tunnel.close())

    def test_premature_credit_buffered_behind_native_data_cannot_ack_later_send(self):
        with self.child(["-c", _FAKE, "queued-credit"]) as (_, tunnel):
            tunnel.open()
            self.advance_until(tunnel, lambda: tunnel.receive() is not None)
            # Even if the pending DATA is fully emitted, the prior ACK
            # cannot know the new per-DATA challenge.
            with patch.object(host.secrets, "token_bytes", return_value=b"C" * 16):
                self.assertTrue(tunnel.send(b"outgoing"))
            tunnel._write()  # This single tiny record fits in one pipe write.
            self.assertFalse(tunnel._out)
            self.assertEqual(tunnel._send_serial, 1)
            with self.assertRaises(host.DuplexHostError):
                self.advance_until(tunnel, lambda: False)
            self.assertEqual(tunnel._queued_data, 1)
            self.assertFalse(tunnel.close())

    def test_blocking_mode_drift_refuses_before_sending_cancel(self):
        with self.child(["-c", _FAKE, "clean"]) as (_, tunnel):
            os.set_blocking(tunnel._tx_pin[0], True)
            self.assertFalse(tunnel.close())
            self.assertFalse(tunnel._cancel_sent)

    def test_expired_during_poll_does_not_send_cancel(self):
        with self.child(["-c", _FAKE, "clean"]) as (_, tunnel):
            clock = [100.0]
            poller = host.select.poll()

            class LatePoll:
                register = poller.register

                def poll(self, timeout):
                    result = poller.poll(timeout)
                    clock[0] += 1
                    return result

            with (
                patch.object(host.select, "poll", return_value=LatePoll()),
                patch.object(host, "monotonic", side_effect=lambda: clock[0]),
            ):
                self.assertFalse(tunnel.close(timeout=0.5))
            self.assertFalse(tunnel._cancel_sent)

    def test_unresolved_abandon_retains_original_pidfd_without_second_signal(self):
        with self.child(["-c", _FAKE, "keep-open"]) as (proc, tunnel):
            send = host.signal.pidfd_send_signal
            with patch.object(host.signal, "pidfd_send_signal", wraps=send) as forced:
                with patch.object(
                    tunnel, "_wait_exact", side_effect=host.DuplexHostError
                ):
                    self.assertFalse(tunnel.abandon())
                self.assertIsNotNone(tunnel._pidfd)
                self.assertTrue(tunnel.abandon())
                forced.assert_called_once()
            self.assertIsNone(tunnel._pidfd)
            self.assertIsNotNone(proc.returncode)
            self.assertFalse(tunnel.close())

    def test_an_unexpected_duplicate_stdin_writer_is_not_eof(self):
        with self.listener() as (peer, proc, tunnel), self.open(peer, tunnel) as native:
            leaked = os.dup(tunnel._tx_pin[0])
            try:
                self.assertFalse(tunnel.close(timeout=0.25))
                self.assertFalse(tunnel._receipt)
                self.assertEqual(native.recv(1), b"")
            finally:
                os.close(leaked)
            self.assertFalse(tunnel.close())
            tunnel.abandon()
            self.assertIsNotNone(proc.returncode)

    def test_substituted_pipe_survives_abandon_and_object_collection(self):
        read, write = os.pipe()
        displaced = None
        try:
            with self.child(["-c", _FAKE, "clean"]) as (proc, tunnel):
                displaced = tunnel._rx_pin[0]
                os.dup2(read, displaced, inheritable=False)
                self.assertFalse(tunnel.close())
                tunnel.abandon()
                self.assertIsNotNone(proc.returncode)
            del tunnel, proc
            gc.collect()
            os.write(write, b"still open")
            self.assertEqual(os.read(displaced, 10), b"still open")
        finally:
            for fd in (displaced, read, write):
                if fd is not None:
                    os.close(fd)

    def test_foreign_thread_cannot_spend_original_cancellation(self):
        with self.listener() as (_, proc, tunnel):
            result = []

            def attempt():
                try:
                    tunnel.close()
                except host.DuplexHostError:
                    result.append("refused")

            thread = Thread(target=attempt)
            thread.start()
            thread.join(2)
            self.assertEqual(result, ["refused"])
            self.assertTrue(tunnel.close())
            self.assertEqual(proc.returncode, 0)


if __name__ == "__main__":
    unittest.main()
