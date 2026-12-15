"""Direct synthetic transport checks; no Gateway, Podman, or native service."""

import contextlib
import fcntl
import os
from pathlib import Path
import select
import socket
import struct
import subprocess
import sys
import termios
from time import monotonic
import unittest
from unittest.mock import Mock

from oc_box import web_guest_duplex_worker as worker


_SCRIPT = Path(worker.__file__).resolve()
_TAG = b"\x9a" * 16
_OTHER_TAG = b"\xbd" * 16
_CHALLENGE = b"\xc1" * 16
_CREDIT = b"\xd2" * 16
_HEADER = struct.Struct("!4sBH")
_SERIAL = struct.Struct("!Q")
_CREDIT_SIZE = _SERIAL.size + len(_CREDIT)


def _wire(op, payload=b""):
    return _HEADER.pack(b"OGD\x03", op, len(payload)) + payload


def _cancel_frame(tag=_TAG):
    return _wire(worker.Op.CANCEL, tag + _CHALLENGE)


def _data(serial, payload):
    return _wire(worker.Op.DATA, _SERIAL.pack(serial) + _CREDIT + payload)


def _ack(serial):
    return _wire(worker.Op.ACK, _SERIAL.pack(serial) + _CREDIT)


class DuplexWorkerTests(unittest.TestCase):
    @contextlib.contextmanager
    def _process(self, port, *, native_pid=None):
        extra = [] if native_pid is None else [str(native_pid)]
        with subprocess.Popen(
            [sys.executable, "-I", "-S", "-B", str(_SCRIPT), str(port), *extra],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
            env={},
        ) as proc:
            os.set_blocking(proc.stdin.fileno(), False)
            try:
                yield proc
            finally:
                if proc.returncode is None:
                    proc.stdin.close()
                    try:
                        proc.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=2)

    @contextlib.contextmanager
    def _listener(self, *, backpressure=False, defer_accept=False, native_pid=None):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            if backpressure:
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            if defer_accept:
                listener.setsockopt(socket.IPPROTO_TCP, socket.TCP_DEFER_ACCEPT, 3)
            listener.settimeout(3)
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            with self._process(
                listener.getsockname()[1], native_pid=native_pid
            ) as proc:
                yield listener, proc

    def test_one_loan_uses_the_retained_peer_and_cannot_reopen(self):
        for mode in ("same-namespace", "owner-verified", "cancel-before-open"):
            with self.subTest(mode=mode):
                self._check_single_loan(mode)

    def _check_single_loan(self, mode):
        program = """\
import runpy, socket, sys
source, loan, port, pid = sys.argv[1:]
mod = runpy.run_path(source)
stream = socket.socket(fileno=int(loan))
stream.set_inheritable(False)
if pid:
    mod["run_connected"](stream, int(port), int(pid))
else:
    mod["run_owner_verified"](stream, int(port))
"""
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            address = listener.getsockname()
            with socket.create_connection(address, timeout=3) as connected:
                peer, _ = listener.accept()
                with (
                    peer,
                    subprocess.Popen(
                        [
                            sys.executable,
                            "-I",
                            "-S",
                            "-B",
                            "-c",
                            program,
                            str(_SCRIPT),
                            str(connected.fileno()),
                            str(address[1]),
                            str(os.getpid()) if mode == "same-namespace" else "",
                        ],
                        pass_fds=(connected.fileno(),),
                        stdin=subprocess.PIPE,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        bufsize=0,
                        env={},
                    ) as proc,
                ):
                    connected.close()
                    peer.settimeout(3)
                    if mode != "cancel-before-open":
                        self._write(proc, _wire(worker.Op.OPEN, _TAG))
                        self.assertEqual(self._frame(proc), (worker.Op.READY, _TAG))
                        self._write(proc, _data(1, b"through original socket"))
                        self.assertEqual(
                            self._peer_read(peer, 23), b"through original socket"
                        )
                        self.assertEqual(
                            self._frame(proc),
                            (worker.Op.ACK, _SERIAL.pack(1) + _CREDIT),
                        )
                    self._cancel(proc)
                    self._retired(
                        proc,
                        worker.Closure.NEVER_OPENED
                        if mode == "cancel-before-open"
                        else worker.Closure.SOCKET_CLOSED,
                    )
                    self.assertEqual(peer.recv(1), b"")
                    listener.setblocking(False)
                    with self.assertRaises(BlockingIOError):
                        listener.accept()

    def _write(self, proc, data):
        remaining = memoryview(data)
        end = monotonic() + 3
        while remaining:
            self.assertTrue(
                select.select([], [proc.stdin], [], max(0, end - monotonic()))[1]
            )
            try:
                sent = os.write(proc.stdin.fileno(), remaining)
            except BlockingIOError:
                continue
            self.assertGreater(sent, 0)
            remaining = remaining[sent:]

    def _read(self, proc, size):
        end = monotonic() + 3
        payload = bytearray()
        while len(payload) < size:
            self.assertTrue(
                select.select([proc.stdout], [], [], max(0, end - monotonic()))[0]
            )
            chunk = os.read(proc.stdout.fileno(), size - len(payload))
            if not chunk:
                break
            payload.extend(chunk)
        return bytes(payload)

    def _frame(self, proc):
        head = self._read(proc, _HEADER.size)
        self.assertEqual(len(head), _HEADER.size)
        magic, code, size = _HEADER.unpack(head)
        self.assertEqual(magic, b"OGD\x03")
        self.assertLessEqual(size, worker.MAX_DATA + _CREDIT_SIZE)
        payload = self._read(proc, size)
        self.assertEqual(len(payload), size)
        return worker.Op(code), payload

    @contextlib.contextmanager
    def _open(self, *, backpressure=False, small_output=False, fragment=False):
        with self._listener(backpressure=backpressure) as (listener, proc):
            if small_output:
                fcntl.fcntl(proc.stdout.fileno(), fcntl.F_SETPIPE_SZ, 4096)
            frame = _wire(worker.Op.OPEN, _TAG)
            if fragment:
                for byte in frame:
                    self._write(proc, bytes([byte]))
            else:
                self._write(proc, frame)
            peer, _ = listener.accept()
            with peer:
                peer.settimeout(3)
                self.assertEqual(self._frame(proc), (worker.Op.READY, _TAG))
                yield proc, peer

    def _cancel(self, proc):
        self._write(proc, _cancel_frame())
        proc.stdin.close()

    def _retired(self, proc, status=worker.Closure.SOCKET_CLOSED, *, first=None):
        result = self._frame(proc) if first is None else first
        self.assertEqual(
            result, (worker.Op.CLOSED, _TAG + _CHALLENGE + bytes([status]))
        )
        self.assertEqual(self._read(proc, 1), b"")
        self.assertEqual(proc.wait(timeout=3), 0)
        self.assertEqual(proc.stderr.read(1), b"")

    def _failed(self, proc):
        self.assertEqual(self._read(proc, 1), b"")
        self.assertEqual(proc.wait(timeout=3), 1)
        self.assertEqual(proc.stderr.read(1), b"")

    def _peer_read(self, peer, size):
        pending = bytearray()
        while len(pending) < size:
            part = peer.recv(size - len(pending))
            self.assertTrue(part)
            pending.extend(part)
        return bytes(pending)

    def test_protocol_record_sizes_and_version(self):
        for op, payload in (
            (worker.Op.OPEN, _TAG),
            (worker.Op.READY, _TAG),
            (worker.Op.DATA, _SERIAL.pack(1) + _CREDIT + b"\x00" * worker.MAX_DATA),
            (worker.Op.ACK, _SERIAL.pack(1) + _CREDIT),
            (worker.Op.END, b""),
            (worker.Op.CANCEL, _TAG + _CHALLENGE),
            (worker.Op.CLOSED, _TAG + _CHALLENGE + b"\x01"),
        ):
            with self.subTest(op=op):
                self.assertEqual(worker.encode(op, payload), _wire(op, payload))
                self.assertEqual(
                    worker.decode_header(_wire(op, payload)[: _HEADER.size]),
                    (op, len(payload)),
                )
        for raw in (
            b"OGD",
            _HEADER.pack(b"OGD\x02", worker.Op.OPEN, len(_TAG)),
            _HEADER.pack(b"OGD\x03", 255, 0),
            _HEADER.pack(
                b"OGD\x03", worker.Op.DATA, _CREDIT_SIZE + worker.MAX_DATA + 1
            ),
            _HEADER.pack(b"OGD\x03", worker.Op.DATA, _CREDIT_SIZE),
            _HEADER.pack(b"OGD\x03", worker.Op.ACK, _SERIAL.size),
            _HEADER.pack(b"OGD\x03", worker.Op.CANCEL, len(_TAG)),
            _HEADER.pack(b"OGD\x03", worker.Op.CLOSED, len(_TAG)),
        ):
            with self.assertRaises(worker.DuplexError):
                worker.decode_header(raw)

    def test_precancel_requires_control_eof_and_never_dials(self):
        with self._listener() as (listener, proc):
            self._write(proc, _cancel_frame())
            self.assertFalse(select.select([listener, proc.stdout], [], [], 0.1)[0])
            proc.stdin.close()
            self._retired(proc, worker.Closure.NEVER_OPENED)
            self.assertFalse(select.select([listener], [], [], 0)[0])

    def test_open_then_immediate_cancel_never_forwards_bytes(self):
        with self._listener() as (listener, proc):
            self._write(proc, _wire(worker.Op.OPEN, _TAG) + _cancel_frame())
            proc.stdin.close()
            result = self._frame(proc)
            if result[0] == worker.Op.READY:
                self.assertEqual(result, (worker.Op.READY, _TAG))
                result = self._frame(proc)
            self._retired(proc, first=result)
            if select.select([listener], [], [], 0)[0]:
                peer, _ = listener.accept()
                with peer:
                    peer.settimeout(3)
                    self.assertEqual(peer.recv(1), b"")

    @unittest.skipUnless(hasattr(socket, "TCP_DEFER_ACCEPT"), "needs TCP_DEFER_ACCEPT")
    def test_deferred_peer_receives_only_one_byte_before_verified_ready(self):
        for route in (b"/api/info", b"/other"):
            with (
                self.subTest(route=route),
                self._listener(defer_accept=True, native_pid=os.getpid()) as (
                    listener,
                    proc,
                ),
            ):
                self._write(proc, _wire(worker.Op.OPEN, _TAG))
                peer, _ = listener.accept()
                with peer:
                    peer.settimeout(2)
                    self.assertEqual(self._frame(proc), (worker.Op.READY, _TAG))
                    self.assertEqual(peer.recv(1), b"G")
                    self.assertFalse(select.select([peer], [], [], 0)[0])
                    request = b"GET " + route + b" HTTP/1.1\r\nHost: localhost\r\n\r\n"
                    self._write(proc, _data(1, request))
                    if route == b"/api/info":
                        self.assertEqual(
                            b"G" + self._peer_read(peer, len(request) - 1), request
                        )
                        self.assertEqual(
                            self._frame(proc),
                            (worker.Op.ACK, _SERIAL.pack(1) + _CREDIT),
                        )
                        onward = b"POST /synthetic HTTP/1.1\r\nHost: localhost\r\n\r\n"
                        self._write(proc, _data(2, onward))
                        self.assertEqual(self._peer_read(peer, len(onward)), onward)
                        self.assertEqual(
                            self._frame(proc),
                            (worker.Op.ACK, _SERIAL.pack(2) + _CREDIT),
                        )
                        self._cancel(proc)
                        self._retired(proc)
                    else:
                        self._failed(proc)
                    self.assertEqual(peer.recv(1), b"")

    def test_native_pid_without_the_listener_refuses_before_sending_a_byte(self):
        with (
            self._listener() as (_, other),
            self._listener(native_pid=other.pid) as (listener, proc),
        ):
            self._write(proc, _wire(worker.Op.OPEN, _TAG))
            peer, _ = listener.accept()
            with peer:
                peer.settimeout(2)
                self._failed(proc)
                self.assertEqual(peer.recv(1), b"")
            self._cancel(other)
            self._retired(other, worker.Closure.NEVER_OPENED)

    def test_ready_then_duplex_keeps_credits_independent_and_bytes_opaque(self):
        with self._open(fragment=True) as (proc, peer):
            response = b"HTTP/1.1 101 Switching Protocols\r\n\r\n\x82\x02\x00\xff"
            peer.sendall(response)
            op, payload = self._frame(proc)
            self.assertEqual(op, worker.Op.DATA)
            self.assertEqual(payload[:8], _SERIAL.pack(1))
            self.assertEqual(payload[_CREDIT_SIZE:], response)
            credit = payload[:_CREDIT_SIZE]
            request = b"\x82\x02\xff\x00"
            self._write(proc, _data(1, request))
            self.assertEqual(self._peer_read(peer, len(request)), request)
            self.assertEqual(
                self._frame(proc), (worker.Op.ACK, _SERIAL.pack(1) + _CREDIT)
            )
            # Native output is withheld until the exact credit returns.
            peer.sendall(b"\x00next")
            self.assertFalse(select.select([proc.stdout], [], [], 0.1)[0])
            self._write(proc, _wire(worker.Op.ACK, credit))
            op, payload = self._frame(proc)
            self.assertEqual(op, worker.Op.DATA)
            self.assertEqual(payload[:8], _SERIAL.pack(2))
            self.assertEqual(payload[_CREDIT_SIZE:], b"\x00next")
            self._cancel(proc)
            self._retired(proc)
            self.assertEqual(peer.recv(1), b"")

    def test_native_eof_requires_explicit_cancel_and_drops_crossing_data(self):
        with self._open() as (proc, peer):
            peer.shutdown(socket.SHUT_WR)
            self.assertEqual(self._frame(proc), (worker.Op.END, b""))
            self.assertEqual(peer.recv(1), b"")
            self._write(proc, _data(1, b"discard") + _cancel_frame())
            proc.stdin.close()
            self._retired(proc)
        with self._open() as (proc, peer):
            peer.shutdown(socket.SHUT_WR)
            self.assertEqual(self._frame(proc), (worker.Op.END, b""))
            proc.stdin.close()
            self._failed(proc)

    def test_combined_native_fin_and_error_is_not_an_orderly_end(self):
        # A Linux FIN followed by an abortive close may deliver all these
        # readiness bits together even when recv would report an empty read.
        transfer = worker._Worker(123)
        transfer.ready = True
        transfer.native = Mock()
        transfer.native.recv.return_value = b""
        with self.assertRaises(worker.DuplexError):
            transfer._pump_native(select.POLLIN | select.POLLHUP | select.POLLERR)
        transfer.native.recv.assert_not_called()
        self.assertFalse(transfer.ended)
        self.assertFalse(transfer.output)

    def test_idle_stdout_loss_retires_native_socket_without_stdin_input(self):
        with self._open() as (proc, peer):
            self.assertFalse(proc.stdin.closed)
            proc.stdout.close()
            self.assertEqual(proc.wait(timeout=2), 1)
            self.assertEqual(peer.recv(1), b"")
            self.assertFalse(proc.stdin.closed)
            self.assertEqual(proc.stderr.read(1), b"")

    def test_cancel_deadline_does_not_wait_forever_for_stdin_eof(self):
        with self._open() as (proc, peer):
            self._write(proc, _cancel_frame())
            self.assertEqual(peer.recv(1), b"")
            self.assertEqual(proc.wait(timeout=worker._CLOSE_SECONDS + 2), 1)
            self._failed(proc)

    def test_lost_stdout_cannot_turn_socket_close_into_success(self):
        with self._open() as (proc, peer):
            proc.stdout.close()
            self._cancel(proc)
            self.assertEqual(peer.recv(1), b"")
            self.assertEqual(proc.wait(timeout=3), 1)
            self.assertEqual(proc.stderr.read(1), b"")

    def test_cancel_closes_native_before_blocked_stdout_is_drained(self):
        with self._open(small_output=True) as (proc, peer):
            capacity = fcntl.fcntl(proc.stdout.fileno(), fcntl.F_GETPIPE_SZ)
            if capacity >= worker.MAX_DATA + _HEADER.size + _CREDIT_SIZE:
                self.skipTest("Minimum pipe capacity exceeds one maximum data record.")
            payload = b"\x00" * worker.MAX_DATA
            peer.sendall(payload)
            self.assertTrue(select.select([proc.stdout], [], [], 2)[0])
            queued = struct.unpack(
                "i", fcntl.ioctl(proc.stdout.fileno(), termios.FIONREAD, bytes(4))
            )[0]
            self.assertEqual(queued, capacity)
            self._cancel(proc)
            # The native side must close while we still have not consumed
            # the backpressured response record or returned its credit.
            try:
                self.assertEqual(peer.recv(1), b"")
            except ConnectionResetError:
                pass  # Unread native bytes can make local TCP close reset.
            op, data = self._frame(proc)
            self.assertEqual(op, worker.Op.DATA)
            self.assertEqual(data[:8], _SERIAL.pack(1))
            self.assertTrue(
                data[_CREDIT_SIZE:] and payload.startswith(data[_CREDIT_SIZE:])
            )
            self._retired(proc)

    def test_cancel_bypasses_a_blocked_native_write(self):
        with self._open(backpressure=True) as (proc, peer):
            request = b"\xa5" * worker.MAX_DATA
            for serial in range(1, 513):
                self._write(proc, _data(serial, request))
                if not select.select([proc.stdout], [], [], 0.2)[0]:
                    break
                self.assertEqual(
                    self._frame(proc), (worker.Op.ACK, _SERIAL.pack(serial) + _CREDIT)
                )
            else:
                self.fail("Fixture could not fill the native TCP send path.")
            self.assertGreater(serial, 1)
            self._cancel(proc)
            # No peer reads or credit release are needed for the receipt.
            self._retired(proc)
            self.assertTrue(peer.recv(1))  # A receipt does not undo accepted writes.

    def test_bare_eof_and_malformed_control_never_acknowledge_closure(self):
        for data in (
            b"",
            _wire(worker.Op.OPEN, _TAG)[:-1],
            _cancel_frame()[:-1],
            _cancel_frame() + b"\x00",
            _cancel_frame() * 2,
            _data(1, b"before open"),
            _HEADER.pack(b"OGD\x03", worker.Op.DATA, 0xFFFF),
        ):
            with self.subTest(size=len(data)), self._listener() as (listener, proc):
                self._write(proc, data)
                proc.stdin.close()
                self._failed(proc)
                self.assertFalse(select.select([listener], [], [], 0)[0])
        for data in (
            b"",
            _cancel_frame(_OTHER_TAG),
            _wire(worker.Op.OPEN, _TAG),
        ):
            with self.subTest(size=len(data)), self._open() as (proc, peer):
                self._write(proc, data)
                proc.stdin.close()
                self._failed(proc)
                self.assertEqual(peer.recv(1), b"")

    def test_bad_credits_fail_without_receipt(self):
        for bad in (_ack(2), _data(2, b"skip")):
            with self.subTest(op=bad[4]), self._open() as (proc, _):
                self._write(proc, bad)
                proc.stdin.close()
                self._failed(proc)
        with self._open() as (proc, peer):
            peer.sendall(b"first")
            op, payload = self._frame(proc)
            self.assertEqual(op, worker.Op.DATA)
            self.assertEqual(payload[:8], _SERIAL.pack(1))
            self.assertEqual(payload[_CREDIT_SIZE:], b"first")
            seen = _wire(worker.Op.ACK, payload[:_CREDIT_SIZE])
            self._write(proc, seen + seen + _cancel_frame())
            proc.stdin.close()
            self._failed(proc)

    def test_wrong_port_syntax_does_not_start_worker(self):
        for port in ("0", "00080", "+80", "65536", "127.0.0.1:80"):
            with self.subTest(port=port), self._process(port) as proc:
                proc.stdin.close()
                self._failed(proc)


if __name__ == "__main__":
    unittest.main()
