"""Private socket loan behavior using real AF_UNIX credentials and pidfds."""

from contextlib import contextmanager
import os
from pathlib import Path
import select
import socket
import subprocess
import sys
from time import monotonic
import unittest
from unittest.mock import patch

from oc_box import web_studio_guest_terminal_loan as loan


_OWNER = """
import os, socket, sys
from contextlib import contextmanager
from time import monotonic

from oc_box import web_studio_guest_terminal_loan as loan

fd, host, port, mode = sys.argv[1:]
wire = socket.socket(fileno=int(fd))
wire.set_inheritable(False)
host = int(host)

@contextmanager
def open_socket(_, *, deadline):
    with socket.create_connection(("127.0.0.1", int(port)), timeout=2) as stream:
        yield stream

# Only synthetic dials here. The exact native peer binding is tested
# separately, including against the unmodified 2.4.1 listener.
loan.native._OriginalTerminalPeer.connect = open_socket
held = object.__new__(loan.native._OriginalTerminalPeer)
server = loan.OwnerSocketServer(
    wire, held, host_pid=host, host_uid=os.getuid(), host_gid=os.getgid(),
    seal=b"S" * loan.SEAL_SIZE, deadline=monotonic() + 4,
)
try:
    if mode == "ok":
        server.serve_next(deadline=monotonic() + 4)
        server.serve_next(deadline=monotonic() + 4)
        print("closed copies", flush=True)
        sys.stdin.buffer.read(1)
    elif mode == "bad-request":
        try:
            server.serve_next(deadline=monotonic() + 4)
        except loan.TerminalLoanError:
            print("refused", flush=True)
        else:
            raise AssertionError("invalid request admitted")
    else:
        bound = int((monotonic() + 4) * loan._SECOND)
        raw = loan._receive(wire, bound, server._sender)
        _, seal, number, nonce, until = loan._FRAME.unpack(raw)
        packet = loan._pack(b"TSL1", seal, number, nonce, until)
        if mode == "pipe":
            one, two = os.pipe()
            try:
                wire.sendmsg([packet], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, loan._FD.pack(one))])
            finally:
                os.close(one)
                os.close(two)
        else:
            with held.connect(deadline=until / loan._SECOND) as stream:
                loan._send(wire, packet, until, stream)
        if mode == "wrong-serial":
            loan._send(wire, loan._pack(b"TSC1", seal, number + 1, nonce, until), until)
        elif mode == "wrong-sender":
            other = os.fork()
            if other == 0:
                loan._send(wire, loan._pack(b"TSC1", seal, number, nonce, until), until)
                os._exit(0)
            assert os.waitpid(other, 0) == (other, 0)
        sys.stdin.buffer.read(1)
finally:
    server.close()
"""


class TerminalLoanTests(unittest.TestCase):
    @contextmanager
    def _launch(self, listener, mode):
        host, owner = loan.private_pair()
        with host, owner:
            env = {
                "PYTHONPATH": str(Path(loan.__file__).resolve().parents[1]),
                "PYTHONDONTWRITEBYTECODE": "1",
            }
            with subprocess.Popen(
                [
                    sys.executable,
                    "-B",
                    "-c",
                    _OWNER,
                    str(owner.fileno()),
                    str(os.getpid()),
                    str(listener.getsockname()[1]),
                    mode,
                ],
                pass_fds=(owner.fileno(),),
                env=env,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            ) as child:
                owner.close()
                pidfd = os.pidfd_open(child.pid)
                try:
                    yield host, child, pidfd
                finally:
                    os.close(pidfd)
                    child.stdin.close()
                    try:
                        self.assertEqual(
                            child.wait(timeout=5), 0, child.stderr.read().decode()
                        )
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait(timeout=2)
                        raise

    def _client(self, endpoint, child, pidfd, listener):
        return loan.OwnerSocketClient(
            endpoint,
            pid=child.pid,
            pidfd=pidfd,
            uid=os.getuid(),
            gid=os.getgid(),
            seal=b"S" * loan.SEAL_SIZE,
            port=listener.getsockname()[1],
            deadline=monotonic() + 4,
        )

    @contextmanager
    def _listener(self):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(2)
            listener.settimeout(3)
            yield listener

    def test_each_request_moves_one_socket_and_closes_the_owner_alias(self):
        with (
            self._listener() as listener,
            self._launch(listener, "ok") as (endpoint, child, pidfd),
        ):
            client = self._client(endpoint, child, pidfd, listener)
            try:
                for marker in (b"a", b"b"):
                    with client.take(deadline=monotonic() + 3) as stream:
                        peer, _ = listener.accept()
                        with peer:
                            peer.settimeout(2)
                            self.assertFalse(os.get_inheritable(stream.fileno()))
                            stream.sendall(marker)
                            self.assertEqual(peer.recv(1), marker)
                            stream.close()
                            self.assertEqual(peer.recv(1), b"")
                self.assertTrue(select.select([child.stdout], [], [], 2)[0])
                self.assertEqual(child.stdout.readline(), b"closed copies\n")
            finally:
                client.close()

    def test_unconfirmed_or_mismatched_close_destroys_socket_and_channel(self):
        for mode in ("wrong-serial", "wrong-sender", "missing-close"):
            with (
                self.subTest(mode=mode),
                self._listener() as listener,
                self._launch(listener, mode) as (endpoint, child, pidfd),
            ):
                client = self._client(endpoint, child, pidfd, listener)
                try:
                    with self.assertRaises(loan.TerminalLoanError):
                        client.take(deadline=monotonic() + 0.8)
                    self.assertEqual(endpoint.fileno(), -1)
                    with self.assertRaises(loan.TerminalLoanError):
                        client.take(deadline=monotonic() + 1)
                    peer, _ = listener.accept()
                    with peer:
                        peer.settimeout(2)
                        self.assertEqual(peer.recv(1), b"")
                finally:
                    client.close()

    def test_stale_request_never_opens_a_connection(self):
        with (
            self._listener() as listener,
            self._launch(listener, "bad-request") as (endpoint, child, pidfd),
        ):
            client = self._client(endpoint, child, pidfd, listener)
            try:
                until = int((monotonic() + 2) * loan._SECOND)
                endpoint.send(
                    loan._pack(b"TSQ1", b"S" * loan.SEAL_SIZE, 2, b"X" * 16, until)
                )
                self.assertTrue(select.select([child.stdout], [], [], 2)[0])
                self.assertEqual(child.stdout.readline(), b"refused\n")
                listener.setblocking(False)
                with self.assertRaises(BlockingIOError):
                    listener.accept()
            finally:
                client.close()

    def test_request_with_unexpected_descriptor_refuses_before_dial(self):
        with (
            self._listener() as listener,
            self._launch(listener, "bad-request") as (endpoint, child, pidfd),
        ):
            client = self._client(endpoint, child, pidfd, listener)
            try:
                until = int((monotonic() + 2) * loan._SECOND)
                frame = loan._pack(b"TSQ1", b"S" * loan.SEAL_SIZE, 1, b"X" * 16, until)
                endpoint.sendmsg(
                    [frame],
                    [
                        (
                            socket.SOL_SOCKET,
                            socket.SCM_RIGHTS,
                            loan._FD.pack(listener.fileno()),
                        )
                    ],
                )
                self.assertTrue(select.select([child.stdout], [], [], 2)[0])
                self.assertEqual(child.stdout.readline(), b"refused\n")
                listener.setblocking(False)
                with self.assertRaises(BlockingIOError):
                    listener.accept()
            finally:
                client.close()

    def test_non_socket_reply_does_not_leak_rcvd_or_duplicated_fd(self):
        with (
            self._listener() as listener,
            self._launch(listener, "pipe") as (endpoint, child, pidfd),
        ):
            client = self._client(endpoint, child, pidfd, listener)
            try:
                baseline = len(os.listdir("/proc/self/fd"))
                with self.assertRaises(loan.TerminalLoanError):
                    client.take(deadline=monotonic() + 2)
                self.assertEqual(len(os.listdir("/proc/self/fd")), baseline - 2)
            finally:
                client.close()

    def test_waiter_expiring_after_lock_does_not_poison_channel(self):
        with (
            self._listener() as listener,
            self._launch(listener, "ok") as (endpoint, child, pidfd),
        ):
            client = self._client(endpoint, child, pidfd, listener)
            try:
                with patch.object(
                    loan, "_deadline", side_effect=loan.TerminalLoanError
                ):
                    with self.assertRaises(loan.TerminalLoanError):
                        client.take(deadline=monotonic() + 3)
                self.assertFalse(client._closed)
                self.assertEqual(client._serial, 0)
                for _ in range(2):
                    with client.take(deadline=monotonic() + 3) as stream:
                        peer, _ = listener.accept()
                        with peer:
                            stream.sendall(b"X")
                            self.assertEqual(peer.recv(1), b"X")
            finally:
                client.close()
