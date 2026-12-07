"""Unserved native-side duplex proof over the original exec's private pipes."""

from collections import deque
from dataclasses import dataclass
from enum import IntEnum
import errno
import math
import os
import secrets
import select
import socket
import stat
import struct
import sys
from time import monotonic, sleep


MAX_DATA = 16 * 1024
TAG_SIZE = 16
_VERSION = b"OGD\x03"
_HEADER = struct.Struct("!4sBH")
_SERIAL = struct.Struct("!Q")
_CREDIT_SIZE = _SERIAL.size + TAG_SIZE
_START_SECONDS = 6
_FRAME_SECONDS = 15
_CLOSE_SECONDS = 5
_INFO_REQUEST_LINE = b"GET /api/info HTTP/1.1\r\n"


class Op(IntEnum):
    OPEN = 1
    READY = 2
    DATA = 3
    ACK = 4
    END = 5
    CANCEL = 6
    CLOSED = 7


class Closure(IntEnum):
    NEVER_OPENED = 0
    SOCKET_CLOSED = 1


class DuplexError(ValueError):
    def __init__(self):
        super().__init__("Native duplex worker protocol failed.")


def _tcp_socket_path(proc, server_port, client_port, deadline):
    """Match one exact loopback listener or one reverse established tuple."""
    inodes = set()
    state = b"0A" if client_port is None else b"01"
    for name, address in (
        ("tcp", b"0100007F"),
        ("tcp6", b"0000000000000000FFFF00000100007F"),
    ):
        local = address + f":{server_port:04X}".encode("ascii")
        remote = (
            b"0" * len(address) + b":0000"
            if client_port is None
            else address + f":{client_port:04X}".encode("ascii")
        )
        with open(proc + "/net/" + name, "rb") as table:
            for count, line in enumerate(table, 1):
                if count > 4096 or monotonic() >= deadline:
                    raise DuplexError()
                fields = line.split()
                if fields[1:4] == [local, remote, state]:
                    if len(fields) < 10 or not fields[9].isdigit():
                        raise DuplexError()
                    inodes.add(fields[9])
    if len(inodes) > 1:
        raise DuplexError()
    if not inodes or b"0" in inodes:
        return None
    inode = int(next(iter(inodes)))
    target = f"socket:[{inode}]"
    with os.scandir(proc + "/fd") as files:
        for count, item in enumerate(files, 1):
            if count > 512 or monotonic() >= deadline:
                raise DuplexError()
            try:
                if os.readlink(item.path) == target:
                    return item.path, inode
            except FileNotFoundError:
                pass  # An unrelated native descriptor may close.
    return None


def _owns_tcp_socket(proc, server_port, client_port, deadline):
    return _tcp_socket_path(proc, server_port, client_port, deadline) is not None


def _original_peer(stream, pid, deadline):
    """Prove the connected server-side socket belongs to the retained native PID.

    Check the accepted socket, not just a listener or an HTTP claim. The
    resident parent retains the native PID and never releases it on loss.
    """
    local, remote = stream.getpeername(), stream.getsockname()
    if local[0] != "127.0.0.1" or remote[0] != "127.0.0.1":
        raise DuplexError()
    proc = f"/proc/{pid}"
    if not os.path.samestat(os.stat(proc + "/ns/net"), os.stat("/proc/self/ns/net")):
        raise DuplexError()
    primed = False
    while monotonic() < deadline:
        if _owns_tcp_socket(proc, local[1], remote[1], deadline):
            return primed
        if not primed:
            # Stock may defer accept until data arrives. With the original
            # listener proved, send only the first byte of the fixed info
            # request. Require the accepted socket before any more bytes.
            if (
                not _owns_tcp_socket(proc, local[1], None, deadline)
                or monotonic() >= deadline
                or stream.send(_INFO_REQUEST_LINE[:1]) != 1
            ):
                raise DuplexError()
            primed = True
        sleep(min(0.01, max(0, deadline - monotonic())))
    raise DuplexError()


def _check_size(op, size):
    if op == Op.DATA:
        valid = _CREDIT_SIZE < size <= _CREDIT_SIZE + MAX_DATA
    elif op == Op.ACK:
        valid = size == _CREDIT_SIZE
    elif op == Op.END:
        valid = size == 0
    elif op in (Op.CANCEL, Op.CLOSED):
        valid = size == 2 * TAG_SIZE + int(op == Op.CLOSED)
    else:
        valid = size == TAG_SIZE
    if not valid:
        raise DuplexError()


def encode(op: Op, payload: bytes) -> bytes:
    if type(op) is not Op or type(payload) is not bytes:
        raise DuplexError()
    _check_size(op, len(payload))
    return _HEADER.pack(_VERSION, op, len(payload)) + payload


def decode_header(header: bytes | bytearray) -> tuple[Op, int]:
    if len(header) != _HEADER.size:
        raise DuplexError()
    version, code, size = _HEADER.unpack(header)
    try:
        op = Op(code)
    except ValueError:
        raise DuplexError() from None
    if version != _VERSION:
        raise DuplexError()
    _check_size(op, size)
    return op, size


@dataclass
class _Output:
    op: Op
    wire: bytes
    deadline: float
    sent: int = 0


class _Worker:
    def __init__(self, port, native_pid=None, *, connected=None):
        self.port, self.native_pid = port, native_pid
        self.native = None
        self._connected_loan = connected
        self.opened = self.connecting = self.ready = self.ended = False
        self.primed = False
        self.tag = self.challenge = None
        self.cancelled = self.input_eof = self.done = False
        self.phase_deadline = monotonic() + _START_SECONDS
        self.partial_deadline = self.write_deadline = self.credit_deadline = None
        self.input = bytearray()
        self.header = None
        self.output = deque()
        self.to_native = None
        self.input_serial = self.output_serial = 0
        self.owe_ack = self.await_ack = None
        self.data_emitted = False

    def _send(self, op, payload=b""):
        # At most one DATA and one ACK, or one terminal record behind a
        # partially emitted frame. READY/END do not create further credit.
        if len(self.output) >= 2:
            raise DuplexError()
        deadline = (
            self.phase_deadline if self.cancelled else monotonic() + _FRAME_SECONDS
        )
        self.output.append(_Output(op, encode(op, payload), deadline))

    def _close_native(self):
        if self._connected_loan is not None:
            pending, self._connected_loan = self._connected_loan, None
            pending.close()
        if self.native is not None:
            native, self.native = self.native, None
            native.close()  # No duplicate, linger setting, or reopen.

    def _connected(self):
        if self.native_pid is not None:
            self.primed = _original_peer(
                self.native,
                self.native_pid,
                min(self.phase_deadline, monotonic() + 1),
            )
        self.connecting = False
        self._send(Op.READY, self.tag)

    def _open(self, tag):
        self.tag = tag
        self.opened = True
        if self._connected_loan is not None:
            self.native, self._connected_loan = self._connected_loan, None
            self.native.setblocking(False)
            self._connected()
            return
        self.native = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.native.setblocking(False)
        status = self.native.connect_ex(("127.0.0.1", self.port))
        if status == 0:
            self._connected()
        elif status in (errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EINTR):
            self.connecting = True
        else:
            raise DuplexError()

    def _cancel(self, payload):
        tag, challenge = payload[:TAG_SIZE], payload[TAG_SIZE:]
        if self.tag is not None and tag != self.tag:
            raise DuplexError()
        self.tag = tag
        self.challenge = challenge
        self.cancelled = True
        self.phase_deadline = monotonic() + _CLOSE_SECONDS
        self._close_native()
        self.to_native = None
        # A frame with an emitted prefix must finish before CLOSED can be
        # decoded. Discard every record that has not started; no new DATA.
        partial = self.output[0] if self.output and self.output[0].sent else None
        self.output.clear()
        if partial is not None:
            self.output.append(partial)

    def _receive(self, op, payload):
        if op == Op.CANCEL:
            self._cancel(payload)
        elif self.tag is None and op == Op.OPEN:
            self._open(payload)
        elif self.ready and op == Op.DATA:
            serial = _SERIAL.unpack_from(payload)[0]
            if self.owe_ack is not None or serial != self.input_serial + 1:
                raise DuplexError()
            start = _CREDIT_SIZE
            if self.primed:
                if not payload.startswith(_INFO_REQUEST_LINE, start):
                    raise DuplexError()
                start += 1  # The first byte is already on this socket.
                self.primed = False
            self.input_serial = serial
            self.owe_ack = payload[:_CREDIT_SIZE]
            # At most one DATA can cross an observed native EOF before its
            # END reaches the host. Do not send or credit that DATA.
            if not self.ended:
                self.to_native = memoryview(payload)[start:]
                self.write_deadline = monotonic() + _FRAME_SECONDS
        elif self.ready and op == Op.ACK:
            if not self.data_emitted or payload != self.await_ack:
                raise DuplexError()
            self.await_ack = self.credit_deadline = None
            self.data_emitted = False
        else:
            raise DuplexError()

    def _read_input(self):
        # Keep watching input even with a full native write slot or blocked
        # stdout. Read only the current bounded frame (or one trailing byte).
        try:
            if self.cancelled:
                if os.read(0, 1):
                    raise DuplexError()
                self.input_eof = True
                status = Closure.SOCKET_CLOSED if self.opened else Closure.NEVER_OPENED
                self._send(Op.CLOSED, self.tag + self.challenge + bytes([status]))
                return
            limit = self.header[1] if self.header is not None else _HEADER.size
            chunk = os.read(0, limit - len(self.input))
        except BlockingIOError:
            return
        if not chunk:
            raise DuplexError()  # Even record-aligned EOF is not CANCEL.
        if self.partial_deadline is None:
            self.partial_deadline = monotonic() + _FRAME_SECONDS
        self.input.extend(chunk)
        if len(self.input) < limit:
            return
        if self.header is None:
            self.header = decode_header(self.input)
            self.input.clear()
            if self.header[1]:
                return
        op = self.header[0]
        payload = bytes(self.input)
        self.input.clear()
        self.header = self.partial_deadline = None
        self._receive(op, payload)

    def _write_output(self):
        record = self.output[0]
        try:
            count = os.write(1, memoryview(record.wire)[record.sent :])
        except BlockingIOError:
            return
        if not count:
            raise DuplexError()
        record.sent += count
        if record.sent != len(record.wire):
            return
        self.output.popleft()
        if record.op == Op.CLOSED:
            self.done = True
        elif not self.cancelled:
            if record.op == Op.ACK:
                self.owe_ack = None
            elif record.op == Op.DATA:
                self.data_emitted = True
            elif record.op == Op.READY:
                self.ready = True
                self.phase_deadline = None

    def _native_events(self):
        if self.connecting:
            return select.POLLOUT
        if not self.ready:
            return 0
        read = select.POLLIN if self.await_ack is None else 0
        return read | (select.POLLOUT if self.to_native is not None else 0)

    def _pump_native(self, events):
        # Linux can report FIN and a subsequent TCP reset together. A
        # zero-byte recv in that case is not an orderly END.
        if events & (select.POLLERR | select.POLLNVAL):
            raise DuplexError()
        if self.connecting:
            if self.native.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR):
                raise DuplexError()
            self._connected()
            return
        if self.await_ack is None and events & (select.POLLIN | select.POLLHUP):
            try:
                data = self.native.recv(MAX_DATA)
            except BlockingIOError:
                data = None
            if data == b"":
                self._close_native()
                self.to_native = self.write_deadline = None
                self.ended = True
                self.phase_deadline = monotonic() + _FRAME_SECONDS
                self._send(Op.END)
                return
            if data:
                self.output_serial += 1
                if self.output_serial >= 2**64:
                    raise DuplexError()
                self.await_ack = _SERIAL.pack(self.output_serial) + secrets.token_bytes(
                    TAG_SIZE
                )
                self.credit_deadline = monotonic() + _FRAME_SECONDS
                self._send(Op.DATA, self.await_ack + data)
        if self.to_native is not None and events & (select.POLLOUT | select.POLLHUP):
            try:
                count = self.native.send(self.to_native)
            except BlockingIOError:
                return
            if not count:
                raise DuplexError()
            self.to_native = self.to_native[count:]
            if not self.to_native:
                self.to_native = self.write_deadline = None
                self._send(Op.ACK, self.owe_ack)

    def _deadline(self):
        if self.cancelled:
            return self.phase_deadline
        return min(
            (
                value
                for value in (
                    self.phase_deadline,
                    self.partial_deadline,
                    self.write_deadline,
                    self.credit_deadline,
                    self.output[0].deadline if self.output else None,
                )
                if value is not None
            ),
            default=None,
        )

    def run(self):
        try:
            while not self.done:
                poller = select.poll()
                if not self.input_eof:
                    poller.register(0, select.POLLIN)
                # Observe loss of the sole stdout reader even while idle.
                # Error/hangup flags are reported regardless of the mask.
                poller.register(1, select.POLLOUT if self.output else 0)
                native = self.native
                native_fd = None
                if native is not None and (mask := self._native_events()):
                    native_fd = native.fileno()
                    poller.register(native_fd, mask)
                end = self._deadline()
                timeout = None if end is None else end - monotonic()
                if timeout is not None and timeout <= 0:
                    raise DuplexError()
                events = dict(
                    poller.poll(None if timeout is None else math.ceil(timeout * 1000))
                )
                if end is not None and monotonic() >= end:
                    raise DuplexError()
                if events.get(1, 0) & (
                    select.POLLERR | select.POLLHUP | select.POLLNVAL
                ):
                    raise DuplexError()
                if 0 in events:
                    self._read_input()
                if 1 in events and self.output:
                    self._write_output()
                if native_fd in events and self.native is native:
                    self._pump_native(events[native_fd])
        finally:
            self._close_native()


def _run_worker(worker):
    try:
        source, sink = os.fstat(0), os.fstat(1)
        if (
            not stat.S_ISFIFO(source.st_mode)
            or not stat.S_ISFIFO(sink.st_mode)
            or (source.st_dev, source.st_ino) == (sink.st_dev, sink.st_ino)
        ):
            raise DuplexError()
        os.set_blocking(0, False)
        os.set_blocking(1, False)
        worker.run()
    finally:
        worker._close_native()


def _run_loan(stream, port, native_pid):
    """Use one exclusively loaned original native socket, never a new connect.

    The same-namespace entry supplies a native PID. The owner-verified entry
    consumes a socket already checked by the direct-parent carrier.
    """
    if type(stream) is not socket.socket:
        raise DuplexError()
    with stream:
        if (
            stream.family != socket.AF_INET
            or stream.type != socket.SOCK_STREAM
            or stream.fileno() < 3
            or os.get_inheritable(stream.fileno())
            or type(port) is not int
            or not 1 <= port <= 65535
            or stream.getpeername() != ("127.0.0.1", port)
        ):
            raise DuplexError()
        _run_worker(_Worker(port, native_pid, connected=stream))


def run_connected(stream, port, native_pid):
    """Reverify a socket loan in the original native PID and network view."""
    if type(native_pid) is not int or not 1 < native_pid <= 2**31 - 1:
        if type(stream) is socket.socket:
            stream.close()
        raise DuplexError()
    _run_loan(stream, port, native_pid)


def run_owner_verified(stream, port):
    """Use a single socket verified by the retained owner before transfer.

    This private entry is for the fixed, counted host worker outside the
    native PID/network view. The host launcher must exclusively receive
    the descriptor from the authenticated original carrier; the endpoint
    tuple alone cannot prove that provenance. There is no CLI for this
    entry and no reconnect on failure.
    """
    _run_loan(stream, port, None)


def main(args: list[str]) -> int:
    try:
        if len(args) not in (1, 2):
            raise DuplexError()
        text = args[0]
        if not 1 <= len(text) <= 5 or not text.isascii() or not text.isdecimal():
            raise DuplexError()
        port = int(text)
        if not 1 <= port <= 65535 or text != str(port):
            raise DuplexError()
        pid = None
        if len(args) == 2:
            text = args[1]
            if not 1 <= len(text) <= 10 or not text.isascii() or not text.isdecimal():
                raise DuplexError()
            pid = int(text)
            if not 1 < pid <= 2**31 - 1 or text != str(pid):
                raise DuplexError()
        _run_worker(_Worker(port, pid))
    except (OSError, DuplexError):
        return 1  # No arguments, OS errors, or traffic in diagnostics.
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
