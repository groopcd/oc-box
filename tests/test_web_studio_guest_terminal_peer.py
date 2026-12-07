"""Real kernel socket/FD checks using synthetic, directly retained children."""

import base64
from contextlib import contextmanager
from hashlib import sha1
import os
import select
import socket
import subprocess
import sys
from threading import Thread
from time import monotonic
import unittest
from unittest.mock import patch
from urllib.parse import urlparse

from oc_box import web_studio_guest_terminal_peer as terminal
from oc_box.web_studio_guest_native_startup import NativeIdentity


_PASSWORD = "A" * 43
_AUTH = b"Authorization: Basic " + base64.b64encode(b"opencode:" + _PASSWORD.encode())
_SERVICE = r"""
import json
import os
import socket
import sys

mode = sys.argv[1]

def request(stream):
    raw = bytearray()
    while b"\r\n\r\n" not in raw:
        data = stream.recv(1024)
        assert data and len(raw) < 8192
        raw.extend(data)
    head, payload = raw.split(b"\r\n\r\n", 1)
    first, *headers = head.split(b"\r\n")
    assert bytes.fromhex(sys.argv[2]) in headers
    length = next((int(row[16:]) for row in headers if row.startswith(b"Content-Length: ")), 0)
    while len(payload) < length:
        data = stream.recv(length - len(payload))
        assert data
        payload.extend(data)
    assert len(payload) == length
    return first, json.loads(payload) if length else None

def listen(port=0):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_DEFER_ACCEPT, 3)
    sock.bind(("127.0.0.1", port))
    sock.listen()
    return sock

listener = listen()
port = listener.getsockname()[1]
print(port, flush=True)
if mode == "replace":
    assert sys.stdin.buffer.read(1) == b"R"
    listener.close()
    listener = listen(port)
    print("replaced", flush=True)

with listener, listener.accept()[0] as stream:
    stream.settimeout(3)
    assert request(stream) == (b"GET /api/info HTTP/1.1", None)
    print("authenticated", flush=True)
    info = {
        "version": "2.4.1",
        "pid": os.getpid() + int(mode == "wrong-pid"),
        "hostname": "synthetic",
        "urls": ["http://127.0.0.1:" + str(port)],
        "paths": {"tmp": "/tmp/synthetic"},
        "capabilities": {"persistentPty": True},
    }
    body = json.dumps(info).encode()
    head = [
        b"HTTP/1.1 200 OK",
        b"Connection: keep-alive",
        b"Content-Type: application/json",
        b"Content-Length: " + str(len(body)).encode(),
    ]
    if mode == "ambiguous":
        head.append(head[-1])
    stream.sendall(b"\r\n".join(head) + b"\r\n\r\n" + body)
    if mode.startswith("create") and mode != "create-blocked":
        method, payload = request(stream)
        assert method == b"POST /api/experimental/session/sesFixture/terminal HTTP/1.1"
        assert payload["cwd"] == "/fixture/project"
        assert payload["command"] == "/usr/bin/bash"
        assert payload["args"] == ["--noprofile", "--norc", "-i"]
        assert payload["env"] == {"INPUTRC": "/etc/inputrc"}
        print("posted", flush=True)
        if mode in ("create", "create-surplus"):
            payload = json.dumps({"data": {
                "id": "ptyOriginal", "sessionID": "sesFixture",
                "cwd": "/fixture/project", "status": "running", "pid": 123,
            }}).encode()
            stream.sendall(
                b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\n"
                b"Content-Length: " + str(len(payload)).encode() + b"\r\n\r\n" + payload
            )
            if mode == "create-surplus":
                import time
                time.sleep(0.05)
                stream.sendall(b"X")
        stream.shutdown(socket.SHUT_WR)
    elif stream.recv(1) == b"X":
        stream.sendall(b"Y")
    assert stream.recv(1) == b""
    print("eof", flush=True)
"""


class TerminalPeerTests(unittest.TestCase):
    @contextmanager
    def _socketpair(self):
        front, server = socket.socketpair()
        with front, server:
            yield front, server

    def test_websocket_upgrade_uses_only_the_supplied_peer(self):
        address = urlparse("http://127.0.0.1:8081")
        route = "/api/experimental/persistent-pty/ptyFixture/connect?takeover=false"
        for extra in (b"", b"Connection: upgrade\r\n"):
            with (
                self.subTest(extra=bool(extra)),
                self._socketpair() as (front, server),
            ):
                verified = []

                def listen():
                    with server:
                        raw = bytearray()
                        server.settimeout(1)
                        while b"\r\n\r\n" not in raw and len(raw) < 4096:
                            chunk = server.recv(1024)
                            if not chunk:
                                break
                            raw.extend(chunk)
                        verified.append(
                            raw.startswith(f"GET {route} HTTP/1.1\r\n".encode())
                        )
                        key = next(
                            row.split(b": ", 1)[1]
                            for row in raw.split(b"\r\n")
                            if row.startswith(b"Sec-WebSocket-Key: ")
                        )
                        accept = base64.b64encode(
                            sha1(
                                key + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11",
                                usedforsecurity=False,
                            ).digest()
                        )
                        server.sendall(
                            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                            b"Connection: upgrade\r\nSec-WebSocket-Accept: "
                            + accept
                            + b"\r\n"
                            + extra
                            + b"\r\n"
                        )

                thread = Thread(target=listen)
                thread.start()
                try:
                    with patch.object(socket, "create_connection") as redial:
                        if extra:
                            with self.assertRaises(ValueError):
                                terminal.terminal.WebSocket(
                                    address,
                                    route,
                                    "Basic fixture",
                                    _connected=front,
                                    _deadline=monotonic() + 2,
                                )
                        else:
                            tested = terminal.terminal.WebSocket(
                                address,
                                route,
                                "Basic fixture",
                                _connected=front,
                                _deadline=monotonic() + 2,
                            )
                            self.assertIs(tested.socket, front)
                        redial.assert_not_called()
                finally:
                    thread.join(timeout=2)
                self.assertFalse(thread.is_alive())
                self.assertEqual(verified, [True])

    @contextmanager
    def _child(self, source, args=(), *, pass_fds=()):
        with subprocess.Popen(
            (sys.executable, "-I", "-S", "-B", "-c", source, *args),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            pass_fds=pass_fds,
            env={},
            bufsize=0,
        ) as child:
            try:
                yield child
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait(timeout=3)

    def _line(self, child):
        self.assertTrue(select.select([child.stdout], [], [], 3)[0])
        return child.stdout.readline()

    @contextmanager
    def _peer(self, child, port):
        identity = NativeIdentity(f"http://127.0.0.1:{port}", child.pid, "2.4.1")
        original = os.open(sys.executable, os.O_PATH | os.O_CLOEXEC)
        try:
            with terminal.pin_original_peer(
                child, identity, original, _PASSWORD, deadline=monotonic() + 3
            ) as peer:
                yield peer
        finally:
            os.close(original)

    def test_kernel_verified_connection_reuses_the_probe_socket_without_inheritance(
        self,
    ):
        with self._child(_SERVICE, ("ok", _AUTH.hex())) as child:
            with self._peer(child, int(self._line(child))) as peer:
                with peer.connect(deadline=monotonic() + 3) as stream:
                    self.assertEqual(self._line(child), b"authenticated\n")
                    self.assertFalse(os.get_inheritable(stream.fileno()))
                    # Exec even without close_fds still cannot inherit the
                    # socket, and the server needn't accept a new connection.
                    target = os.readlink(f"/proc/self/fd/{stream.fileno()}")
                    result = subprocess.run(
                        (
                            sys.executable,
                            "-I",
                            "-S",
                            "-B",
                            "-c",
                            "import os, sys\n"
                            "try: target = os.readlink('/proc/self/fd/' + sys.argv[1])\n"
                            "except FileNotFoundError: target = None\n"
                            "sys.exit(target == sys.argv[2])\n",
                            str(stream.fileno()),
                            target,
                        ),
                        close_fds=False,
                        timeout=3,
                    )
                    self.assertEqual(result.returncode, 0)
                    stream.sendall(b"X")
                    self.assertEqual(stream.recv(1), b"Y")
                self.assertEqual(stream.fileno(), -1)
                self.assertEqual(self._line(child), b"eof\n")
            with self.assertRaises(terminal.TerminalPeerError):
                with peer.connect(deadline=monotonic() + 3):
                    self.fail("retired peer reopened")
            self.assertEqual(child.wait(timeout=3), 0)

    def test_matching_listener_does_not_authorize_a_foreign_acceptor(self):
        # The exact child and the competitor retain the same listener (such
        # as via an inherited fd), but only the competitor accepts this TCP
        # connection. It must receive no credentials or complete HTTP line.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.setsockopt(socket.IPPROTO_TCP, socket.TCP_DEFER_ACCEPT, 3)
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            listener.settimeout(3)
            borrowed = listener.fileno()
            with self._child(
                "import sys; print('holding', flush=True); sys.stdin.buffer.read()",
                pass_fds=(borrowed,),
            ) as child:
                self.assertEqual(self._line(child), b"holding\n")
                observed = []

                def competitor():
                    with listener.accept()[0] as stream:
                        stream.settimeout(3)
                        observed.append(stream.recv(256))
                        observed.append(stream.recv(256))

                worker = Thread(target=competitor)
                worker.start()
                try:
                    with self._peer(child, listener.getsockname()[1]) as peer:
                        with self.assertRaises(terminal.TerminalPeerError):
                            with peer.connect(deadline=monotonic() + 0.8):
                                self.fail("foreign acceptor reached HTTP admission")
                finally:
                    worker.join(timeout=4)
                self.assertFalse(worker.is_alive())
                self.assertEqual(observed, [b"G", b""])

    def test_same_pid_and_port_do_not_authorize_replaced_listener(self):
        with self._child(_SERVICE, ("replace", _AUTH.hex())) as child:
            with self._peer(child, int(self._line(child))) as peer:
                child.stdin.write(b"R")
                self.assertEqual(self._line(child), b"replaced\n")
                for _ in range(2):
                    with self.assertRaises(terminal.TerminalPeerError):
                        with peer.connect(deadline=monotonic() + 3):
                            self.fail("replaced listener was admitted")
                self.assertFalse(select.select([child.stdout], [], [], 0)[0])

    def test_peer_authentication_refuses_wrong_pid_or_ambiguous_framing(self):
        for mode in ("wrong-pid", "ambiguous"):
            with (
                self.subTest(mode=mode),
                self._child(_SERVICE, (mode, _AUTH.hex())) as child,
            ):
                with self._peer(child, int(self._line(child))) as peer:
                    with self.assertRaises(terminal.TerminalPeerError):
                        with peer.connect(deadline=monotonic() + 3):
                            self.fail("invalid response authorized the loan")
                    self.assertEqual(self._line(child), b"authenticated\n")
                    self.assertEqual(self._line(child), b"eof\n")
                self.assertEqual(child.wait(timeout=3), 0)

    def test_create_uses_authenticated_socket_and_never_replays_after_lost_reply(self):
        route = "/api/experimental/session/sesFixture/terminal"
        cwd = "/fixture/project"
        for mode in ("create", "create-lost", "create-surplus"):
            with (
                self.subTest(mode=mode),
                self._child(_SERVICE, (mode, _AUTH.hex())) as child,
                self._peer(child, int(self._line(child))) as peer,
            ):
                request = peer.first_terminal_requests("sesFixture", cwd)
                for when in (
                    lambda: request(
                        "GET", "/api/session/sesOther", deadline=monotonic() + 3
                    ),
                    lambda: request("POST", route + "/read", deadline=monotonic() + 3),
                    lambda: request(
                        "GET",
                        "/api/experimental/persistent-pty/ptyOther",
                        deadline=monotonic() + 3,
                    ),
                ):
                    with self.assertRaises(terminal.TerminalPeerError):
                        when()
                self.assertFalse(select.select([child.stdout], [], [], 0)[0])
                if mode == "create":
                    result = request("POST", route, deadline=monotonic() + 3)
                    self.assertEqual(result["data"]["id"], "ptyOriginal")
                else:
                    with self.assertRaises(terminal.TerminalPeerError):
                        request("POST", route, deadline=monotonic() + 3)
                for when in (
                    lambda: request("POST", route, deadline=monotonic() + 3),
                    lambda: peer.first_terminal_requests("sesFixture", cwd),
                ):
                    with self.assertRaises(terminal.TerminalPeerError):
                        when()
                self.assertEqual(self._line(child), b"authenticated\n")
                self.assertEqual(self._line(child), b"posted\n")
                self.assertEqual(self._line(child), b"eof\n")
                self.assertEqual(child.wait(timeout=3), 0)

    def test_loss_of_protection_after_authentication_sends_no_post(self):
        route = "/api/experimental/session/sesFixture/terminal"
        with (
            self._child(_SERVICE, ("create-blocked", _AUTH.hex())) as child,
            self._peer(child, int(self._line(child))) as peer,
        ):
            checks = []

            def lost(_deadline):
                self.assertEqual(self._line(child), b"authenticated\n")
                checks.append(True)
                raise terminal.TerminalPeerError()

            request = peer.first_terminal_requests(
                "sesFixture", "/fixture/project", before_dispatch=lost
            )
            for _ in range(2):
                with self.assertRaises(terminal.TerminalPeerError):
                    request("POST", route, deadline=monotonic() + 3)
            self.assertEqual(checks, [True])
            self.assertEqual(self._line(child), b"eof\n")
            self.assertEqual(child.wait(timeout=3), 0)
