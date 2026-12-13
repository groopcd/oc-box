"""One independent, result-only connection. No owner, grant or executor."""

import base64
import binascii
from contextlib import contextmanager
from enum import Enum
from hashlib import sha1
import hmac
import re
import secrets
import select
import socket
from threading import Event, Lock, Thread
from time import monotonic

if __package__:
    from . import web_manager_workspace_actions as actions, workspace_service as sockets
    from .web_manager_operations import State
else:
    import web_manager_workspace_actions as actions
    import workspace_service as sockets
    from web_manager_operations import State


_PATH = b"/oc-box/studio/archive-result"
_PROTOCOL = b"oc-box.archive-result.v1"
_GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_MANAGER = re.compile(r"http://manager\.([0-9a-f]{32})\.localhost:([1-9][0-9]{0,4})")
_HEAD_LIMIT = 8192
_PROOF_SECONDS = 12
_SLICE = 0.1
_SEND_SECONDS = 1
_JOIN_SECONDS = _SEND_SECONDS + 2 * _SLICE
_HEADERS = frozenset(
    b"host origin connection upgrade sec-websocket-key sec-websocket-version "
    b"sec-websocket-protocol sec-websocket-extensions user-agent accept accept-language "
    b"accept-encoding pragma cache-control sec-fetch-site sec-fetch-mode sec-fetch-dest "
    b"sec-fetch-user sec-fetch-storage-access sec-gpc dnt priority save-data "
    b"upgrade-insecure-requests sec-ch-ua sec-ch-ua-mobile sec-ch-ua-platform "
    b"sec-ch-ua-platform-version sec-ch-ua-arch sec-ch-ua-bitness sec-ch-ua-model "
    b"sec-ch-ua-wow64 sec-ch-ua-full-version sec-ch-ua-full-version-list "
    b"sec-ch-prefers-color-scheme sec-ch-prefers-reduced-motion".split()
)
_CODES = {
    State.COMPLETED: b"s",
    State.REFUSED: b"n",
    State.UNCERTAIN: b"u",
}


class ReceiverError(ValueError):
    def __init__(self):
        super().__init__("The private Studio archive result receiver is unavailable.")


class Retirement(Enum):
    """Local receiver cleanup only, independent of delivery and owner drain."""

    VERIFIED = "verified"
    UNCONFIRMED = "unconfirmed"


def _mac(key, kind, value):
    return hmac.digest(
        key,
        b"oc-box/studio-manager/archive-receiver-" + kind + b"/v1\0" + value,
        "sha256",
    )


def _upgrade(head, authority, origin):
    if type(head) is not bytes or not 1 <= len(head) <= _HEAD_LIMIT - 4:
        raise ReceiverError()
    start, *lines = head.split(b"\r\n")
    if start != b"GET " + _PATH + b" HTTP/1.1" or not 1 <= len(lines) <= 32:
        raise ReceiverError()
    fields = {}
    for line in lines:
        name, sep, value = line.partition(b":")
        name = name.lower()
        if (
            not sep
            or name not in _HEADERS
            or name in fields
            or any(not 32 <= ch <= 126 for ch in value)
        ):
            raise ReceiverError()
        fields[name] = value.strip(b" ")
    key = fields.get(b"sec-websocket-key", b"")
    connection = tuple(
        part.strip(b" ") for part in fields.get(b"connection", b"").lower().split(b",")
    )
    if (
        fields.get(b"host") != authority
        or fields.get(b"origin") != origin
        or fields.get(b"upgrade", b"").lower() != b"websocket"
        or connection
        not in ((b"upgrade",), (b"keep-alive", b"upgrade"), (b"upgrade", b"keep-alive"))
        or fields.get(b"sec-websocket-version") != b"13"
        or fields.get(b"sec-websocket-protocol") != _PROTOCOL
        or len(key) != 24
    ):
        raise ReceiverError()
    try:
        decoded = base64.b64decode(key, validate=True)
    except binascii.Error:
        raise ReceiverError() from None
    if len(decoded) != 16 or base64.b64encode(decoded) != key:
        raise ReceiverError()
    accept = base64.b64encode(sha1(key + _GUID, usedforsecurity=False).digest())
    # No extension negotiation, credentials, non-upgrade requests or CORS.
    return (
        b"HTTP/1.1 101 Switching Protocols\r\n"
        b"Connection: Upgrade\r\nUpgrade: websocket\r\n"
        b"Sec-WebSocket-Accept: " + accept + b"\r\n"
        b"Sec-WebSocket-Protocol: " + _PROTOCOL + b"\r\n\r\n"
    )


def _proof(read):
    if read(2) != b"\x82\xa0":  # One final, masked, 32-byte binary message.
        raise ReceiverError()
    mask = read(4)
    return bytes(value ^ mask[i % 4] for i, value in enumerate(read(32)))


class Receiver:
    """Reserve a separate loopback port and accept at most one socket.

    Only the original verified broker can arm and seal this receiver. Once
    captured, any readable client bytes (including EOF) retire it. Publishing
    a detached result cannot authorize any action or start a replacement.
    """

    def __init__(self, manager_origin):
        match = (
            _MANAGER.fullmatch(manager_origin) if type(manager_origin) is str else None
        )
        if match is None or int(match[2]) > 65535:
            raise ReceiverError()
        self._manager_origin = manager_origin.encode("ascii")
        self._gate = Lock()
        self._stop = Event()
        self._thread = self._audience = self._delivery = None
        self._proved_peer = None
        self._sealed = self._finished = False
        self._retirement = self._listener_closed = self._peer_closed = None
        self._worker_completed = False
        self._deadline = self._proof_deadline = 0
        stream = socket.socket(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP)
        try:
            stream.bind(("127.0.0.1", 0))
            self._stamp, self._address = sockets._gateway_listener_snapshot(
                stream, accepting=False
            )
        except BaseException:
            stream.close()
            raise
        self._listener = stream
        self._authority = f"result.{match[1]}.localhost:{self._address[1]}".encode(
            "ascii"
        )
        self.origin = "ws://" + self._authority.decode("ascii")

    def arm(self, audience, key, *, deadline):
        with self._gate:
            if (
                self._stop.is_set()
                or self._thread is not None
                or type(audience) is not actions._ArchiveResultAudience
                or type(key) is not bytes
                or len(key) != 32
                or not monotonic() < deadline < float("inf")
            ):
                return
            try:
                # Closing only wakes the worker cooperatively. A spurious
                # readiness event must not strand it in a blocking accept.
                self._listener.setblocking(False)
                self._listener.listen(1)
                if not self._listener_current():
                    raise ReceiverError()
                self._audience = audience
                self._deadline = deadline
                self._proof_deadline = min(deadline, monotonic() + _PROOF_SECONDS)
                # This thread owns only this socket pair and a result-only key.
                self._thread = Thread(target=self._serve, args=(key,), daemon=True)
                self._thread.start()
            except BaseException as error:
                self._stop.set()
                self._retirement = Retirement.UNCONFIRMED
                # Keep the original thread reference even if start raised:
                # it may have crossed the OS boundary. It cannot accept
                # while this lock is held, and sees stop before admission.
                self._retire_listener()
                if not isinstance(error, Exception):
                    raise

    def waiting(self, audience):
        with self._gate:
            return (
                self._audience is audience
                and self._proved_peer is None
                and not self._stop.is_set()
                and monotonic() < self._proof_deadline
            )

    def _proof_current(self, audience, until):
        if (
            self._audience is not audience
            or self._proved_peer is None
            or self._sealed
            or self._stop.is_set()
            or self._deadline != until
            or monotonic() >= until
        ):
            return False
        peer, stamp = self._proved_peer
        try:
            return (
                self._peer_current(peer, stamp)
                and not any(select.select([peer], [], [peer], 0))
                and monotonic() < until
            )
        except (OSError, ValueError):
            return False

    def proof_current(self, audience, *, until):
        with self._gate:
            return self._proof_current(audience, until)

    @contextmanager
    def seal(self, audience, *, until, deadline):
        """Seal the proved peer and keep its local state fixed through admission."""
        with self._gate:
            now = monotonic()
            if (
                now < deadline <= now + actions._ARCHIVE_RESULT_SECONDS
                and self._proof_current(audience, until)
                and monotonic() < deadline
            ):
                self._sealed = True
                self._deadline = deadline
                # The peer can disconnect after this observation. That can
                # lose the result, but cannot undo a committed host handoff.
                yield True
            else:
                yield False

    def abandon(self, audience):
        """Retire the exact proposal, including a seal that did not commit."""
        with self._gate:
            if self._audience is audience:
                self._stop.set()

    def stop_unsealed(self):
        with self._gate:
            if not self._sealed:
                self._stop.set()

    def finish(self, delivery):
        """Publish once and return the independent local retirement verdict."""
        with self._gate:
            if self._finished:
                if self._retirement is None:
                    self._retirement = Retirement.UNCONFIRMED
                return self._retirement
            self._finished = True
            if (
                self._sealed
                and not self._stop.is_set()
                and type(delivery) is actions._ArchiveResult
                and monotonic() < self._deadline
            ):
                self._delivery = delivery
                worker = self._thread
            else:
                worker = None
        if worker is not None:
            self._join_worker(worker)
        return self.close()

    def close(self):
        """Cooperatively stop; report verified only with exact close and exit."""
        with self._gate:
            self._stop.set()
            if self._retirement is Retirement.VERIFIED:
                return self._retirement
            worker = self._thread
            if worker is None:
                # No worker was created and the foreground never accepts.
                self._retire_listener()
                if self._retirement is None:
                    self._retirement = Retirement.VERIFIED
                return self._retirement
        return self._join_worker(worker)

    def _join_worker(self, worker):
        try:
            deadline = monotonic() + _JOIN_SECONDS
            worker.join(_JOIN_SECONDS)
            exited = not worker.is_alive() and monotonic() < deadline
        except (Exception, KeyboardInterrupt):
            exited = False
        with self._gate:
            if not (
                exited
                and worker is self._thread
                and self._worker_completed
                and self._listener_closed is True
                and self._peer_closed is True
            ):
                self._stop.set()
                self._retirement = Retirement.UNCONFIRMED
            elif self._retirement is None:
                self._retirement = Retirement.VERIFIED
            return self._retirement

    # These socket observations and the cached close verdict use _gate.
    def _listener_current(self):
        try:
            if sockets._gateway_listener_snapshot(self._listener, accepting=True) == (
                self._stamp,
                self._address,
            ):
                return True
        except (OSError, ValueError):
            pass
        self._retirement = Retirement.UNCONFIRMED
        return False

    def _peer_current(self, peer, stamp):
        try:
            if sockets._gateway_socket_identity(peer) == stamp:
                return True
        except (OSError, ValueError):
            pass
        self._retirement = Retirement.UNCONFIRMED
        return False

    def _retire_listener(self):
        if self._listener_closed is None:
            self._listener_closed = _close_socket(self._listener, self._stamp)
            if not self._listener_closed:
                self._retirement = Retirement.UNCONFIRMED
        return self._listener_closed

    def _receive(self, peer, size):
        while not self._stop.is_set():
            remaining = self._proof_deadline - monotonic()
            if remaining <= 0:
                break
            if select.select([peer], [], [], min(_SLICE, remaining))[0]:
                if value := peer.recv(size):
                    return value
                break
        raise ReceiverError()

    def _capture(self, peer, key, stamp):
        head = bytearray()
        while b"\r\n\r\n" not in head:
            room = _HEAD_LIMIT - len(head)
            if room <= 0:
                raise ReceiverError()
            head.extend(self._receive(peer, room))
        boundary = head.find(b"\r\n\r\n") + 4
        if boundary != len(head) or select.select([peer], [], [], 0)[0]:
            raise ReceiverError()
        reply = _upgrade(bytes(head[:-4]), self._authority, self._manager_origin)
        challenge = secrets.token_bytes(32)
        self._send(peer, reply + b"\x82\x20" + challenge, self._proof_deadline)

        def exact(size):
            data = bytearray()
            while len(data) < size:
                data.extend(self._receive(peer, size - len(data)))
            return bytes(data)

        if not hmac.compare_digest(_proof(exact), _mac(key, b"prove", challenge)):
            raise ReceiverError()
        with self._gate:
            if (
                self._stop.is_set()
                or monotonic() >= self._proof_deadline
                or not self._peer_current(peer, stamp)
                or select.select([peer], [], [], 0)[0]
            ):
                raise ReceiverError()
            self._proved_peer = (peer, stamp)
        return challenge

    def _send(self, peer, data, deadline):
        left = deadline - monotonic()
        if left <= 0 or self._stop.is_set():
            raise ReceiverError()
        peer.settimeout(min(left, _SEND_SECONDS))
        peer.sendall(data)

    def _await_delivery(self, peer, key, challenge, stamp):
        while not self._stop.is_set():
            with self._gate:
                deadline = self._deadline
                if monotonic() >= deadline:
                    return
                delivery, audience = self._delivery, self._audience
            # Do not read another application frame, even to report an error.
            if select.select([peer], [], [], 0 if delivery else _SLICE)[0]:
                return
            if delivery is None:
                continue
            with self._gate:
                if not self._peer_current(peer, stamp):
                    return
            result = delivery.take(audience)
            if result is None or result[0] is not audience.operation:
                return
            code = _CODES.get(result[1])
            if code is not None and not select.select([peer], [], [], 0)[0]:
                body = code + _mac(key, b"result", challenge + code)
                self._send(peer, b"\x82\x21" + body + b"\x88\x02\x03\xe8", deadline)
            return

    def _serve(self, key):
        peer = stamp = None
        peer_closed = True  # No accept has been attempted.
        try:
            while not self._stop.is_set() and monotonic() < self._proof_deadline:
                if select.select([self._listener], [], [], _SLICE)[0]:
                    with self._gate:
                        if self._stop.is_set() or not self._listener_current():
                            return
                        peer_closed = False  # Accept is in flight.
                        try:
                            peer, address = self._listener.accept()
                        except BlockingIOError:
                            peer_closed = True  # Kernel had no socket to return.
                            continue
                        stamp = sockets._gateway_socket_identity(peer)
                        if not self._retire_listener():
                            return
                    if (
                        address[0] != "127.0.0.1"
                        or peer.getsockname() != self._address
                        or peer.get_inheritable()
                    ):
                        return
                    challenge = self._capture(peer, key, stamp)
                    self._await_delivery(peer, key, challenge, stamp)
                    return
        except Exception:
            # The result-only lane has no diagnostic or error response body.
            pass
        finally:
            with self._gate:
                self._stop.set()
                self._proved_peer = None
            if peer is not None:
                peer_closed = _close_socket(peer, stamp)
            with self._gate:
                self._peer_closed = peer_closed
                if not peer_closed:
                    self._retirement = Retirement.UNCONFIRMED
                self._retire_listener()
                self._audience = self._delivery = None
                self._worker_completed = True


def _close_socket(stream, stamp):
    try:
        if stamp is not None:
            return sockets._close_exact_gateway_socket(stream, stamp) is True
    except (Exception, KeyboardInterrupt):
        pass
    try:
        # A wrapper without verified close evidence must not close a
        # potentially reused descriptor via a later finalizer.
        stream.detach()
    except (Exception, KeyboardInterrupt):
        pass
    return False
