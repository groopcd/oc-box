"""Private socket loan behavior using real AF_UNIX credentials and pidfds."""

from contextlib import contextmanager, ExitStack, nullcontext
import os
from pathlib import Path
import select
import shutil
import signal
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

fd, host, host_pin, port, mode = sys.argv[1:]
wire = socket.socket(fileno=int(fd))
wire.set_inheritable(False)
host = int(host)
host_pin = int(host_pin)
os.set_inheritable(host_pin, False)

@contextmanager
def open_socket(_, *, deadline):
    with socket.create_connection(("127.0.0.1", int(port)), timeout=2) as stream:
        yield stream

# Only synthetic dials here. The exact native peer binding is tested
# separately, including against the unmodified 2.4.1 listener.
loan.native._OriginalTerminalPeer.connect = open_socket
held = object.__new__(loan.native._OriginalTerminalPeer)
server = loan.OwnerSocketServer(
    wire, held, host_pid=host, host_pidfd=host_pin, host_uid=os.getuid(), host_gid=os.getgid(),
    seal=b"S" * loan.SEAL_SIZE, deadline=monotonic() + 4,
)
os.close(host_pin)
try:
    if mode == "ok":
        server.serve_next(deadline=monotonic() + 4)
        server.serve_next(deadline=monotonic() + 4)
        server.fence_for_exit()
        print("closed copies", flush=True)
        sys.stdin.buffer.read(1)
    elif mode in ("interrupt", "lost-placement"):
        checks = []

        def current(_deadline):
            checks.append(True)
            if len(checks) == 3:
                raise ValueError("synthetic placement lost after owner closes its copy")

        try:
            server.serve_next(
                deadline=monotonic() + 4,
                current=current if mode == "lost-placement" else None,
            )
        except loan.TerminalLoanError:
            # The borrower can close the channel before the close receipt.
            pass
        else:
            assert mode != "lost-placement"
        # The loan reader checks both socket readiness and the exact owner
        # pidfd. Keep the synthetic owner alive until the reader is done.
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
        raw = loan._receive(wire, bound, server._sender, watch=server._pidfd)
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
    def setUp(self):
        if not hasattr(os, "pidfd_open"):
            self.skipTest("Linux pidfds unavailable")
        try:
            host, owner = loan.private_pair()
            with host, owner, os.fdopen(os.pidfd_open(os.getpid()), "rb") as sender:
                loan._pin_pidfd(sender.fileno())
        except (OSError, loan.TerminalLoanError):
            self.skipTest("Linux pidfs and per-message pidfds unavailable")

    @contextmanager
    def _launch(self, listener, mode):
        host, owner = loan.private_pair()
        with host, owner, os.fdopen(os.pidfd_open(os.getpid()), "rb") as sender:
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
                    str(sender.fileno()),
                    str(listener.getsockname()[1]),
                    mode,
                ],
                pass_fds=(owner.fileno(), sender.fileno()),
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
                    with ExitStack() as held:
                        stream = client.take(deadline=monotonic() + 3, into=held)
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
                client.fence_for_exit()
                self.assertGreaterEqual(endpoint.fileno(), 3)
                with self.assertRaises(loan.TerminalLoanError):
                    client.take(deadline=monotonic() + 1, into=ExitStack())
            finally:
                client.close()

    def test_unconfirmed_or_mismatched_close_destroys_socket_and_channel(self):
        for mode in ("wrong-serial", "wrong-sender", "missing-close", "lost-placement"):
            with (
                self.subTest(mode=mode),
                self._listener() as listener,
                self._launch(listener, mode) as (endpoint, child, pidfd),
            ):
                client = self._client(endpoint, child, pidfd, listener)
                try:
                    with self.assertRaises(loan.TerminalLoanError):
                        client.take(deadline=monotonic() + 0.8, into=ExitStack())
                    self.assertEqual(endpoint.fileno(), -1)
                    with self.assertRaises(loan.TerminalLoanError):
                        client.take(deadline=monotonic() + 1, into=ExitStack())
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
                    client.take(deadline=monotonic() + 2, into=ExitStack())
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
                        client.take(deadline=monotonic() + 3, into=ExitStack())
                self.assertFalse(client._closed)
                self.assertEqual(client._serial, 0)
                for _ in range(2):
                    with ExitStack() as held:
                        stream = client.take(deadline=monotonic() + 3, into=held)
                        peer, _ = listener.accept()
                        with peer:
                            stream.sendall(b"X")
                            self.assertEqual(peer.recv(1), b"X")
                self.assertTrue(select.select([child.stdout], [], [], 2)[0])
                self.assertEqual(child.stdout.readline(), b"closed copies\n")
            finally:
                client.close()

    def test_receive_and_adoption_interrupts_close_the_original_connection(self):
        for phase in ("receive", "adopt", "cleanup"):
            with self.subTest(phase=phase):
                self._interrupted_transfer(phase)

    def _interrupted_transfer(self, phase):
        with (
            self._listener() as listener,
            self._launch(listener, "interrupt") as (endpoint, child, pidfd),
        ):
            client = self._client(endpoint, child, pidfd, listener)
            try:
                recvmsg = socket.socket.recvmsg
                dup = os.dup
                close = os.close
                raw = []
                baseline = len(os.listdir("/proc/self/fd"))

                def interrupt_after_receive(stream, *args):
                    result = recvmsg(stream, *args)
                    self.assertEqual(len(result[1]), 3)
                    if phase == "receive":
                        signal.raise_signal(signal.SIGINT)
                    if phase == "cleanup":
                        for level, kind, data in result[1]:
                            if level == socket.SOL_SOCKET and kind in (
                                socket.SCM_RIGHTS,
                                loan._SCM_PIDFD,
                            ):
                                raw.extend(fd for (fd,) in loan._FD.iter_unpack(data))
                    return result

                def interrupt_after_duplicate(fd):
                    duplicate = dup(fd)
                    signal.raise_signal(signal.SIGINT)
                    return duplicate

                def interrupt_between_callbacks(fd):
                    if raw and fd == raw[-1]:
                        signal.raise_signal(signal.SIGINT)
                    close(fd)

                inject = {
                    "receive": nullcontext(),
                    "adopt": patch.object(
                        os, "dup", side_effect=interrupt_after_duplicate
                    ),
                    "cleanup": patch.object(
                        os, "close", side_effect=interrupt_between_callbacks
                    ),
                }[phase]
                with (
                    patch.object(socket.socket, "recvmsg", interrupt_after_receive),
                    inject,
                    self.assertRaises(KeyboardInterrupt),
                ):
                    client.take(deadline=monotonic() + 3, into=ExitStack())
                self.assertEqual(len(os.listdir("/proc/self/fd")), baseline - 2)
                peer, _ = listener.accept()
                with peer:
                    peer.settimeout(2)
                    self.assertEqual(peer.recv(1), b"")
            finally:
                client.close()

    def test_interrupted_final_transfer_remains_owned_by_the_caller_stack(self):
        with (
            self._listener() as listener,
            self._launch(listener, "interrupt") as (endpoint, child, pidfd),
        ):
            client = self._client(endpoint, child, pidfd, listener)
            move = ExitStack.pop_all
            original = ExitStack.enter_context
            moved = []
            try:
                with ExitStack() as caller:

                    def adopt(stack, value):
                        if stack is caller:
                            moved.append(value)
                        return original(stack, value)

                    def interrupt_after_transfer(stack):
                        transferred = move(stack)
                        signal.raise_signal(signal.SIGINT)
                        return transferred

                    with (
                        patch.object(ExitStack, "enter_context", adopt),
                        patch.object(ExitStack, "pop_all", interrupt_after_transfer),
                        self.assertRaises(KeyboardInterrupt),
                    ):
                        client.take(deadline=monotonic() + 3, into=caller)
                    self.assertEqual(len(moved), 1)
                    self.assertEqual(moved[0].fileno(), -1)
                self.assertTrue(client._closed)
                self.assertFalse(client._lock.locked())
                peer, _ = listener.accept()
                with peer:
                    peer.settimeout(2)
                    self.assertEqual(peer.recv(1), b"")
            finally:
                client.close()

    def test_interrupt_after_before_bind_lock_acquire_leaves_cleanup_possible(self):
        with (
            self._listener() as listener,
            self._launch(listener, "interrupt") as (endpoint, child, pidfd),
        ):
            client = self._client(endpoint, child, pidfd, listener)
            lock = client._lock

            class InterruptOnAcquire:
                def acquire(self, **options):
                    acquired = lock.acquire(**options)
                    signal.raise_signal(signal.SIGINT)
                    return acquired

                def release(self):
                    lock.release()

            client._lock = InterruptOnAcquire()
            try:
                with self.assertRaises(KeyboardInterrupt):
                    client.check_before_bind()
                self.assertFalse(lock.locked())
                self.assertEqual(client._serial, 0)
            finally:
                client._lock = lock
                if lock.locked():  # Keep a regression failure bounded.
                    lock.release()
                client.close()

    def test_interrupt_between_socket_and_pidfd_close_releases_both(self):
        with (
            self._listener() as listener,
            self._launch(listener, "interrupt") as (endpoint, child, pidfd),
        ):
            client = self._client(endpoint, child, pidfd, listener)
            watch = client._pidfd
            original = socket.socket.close

            def close_and_interrupt(stream):
                original(stream)
                if stream is endpoint:
                    signal.raise_signal(signal.SIGINT)

            with (
                patch.object(socket.socket, "close", close_and_interrupt),
                self.assertRaises(KeyboardInterrupt),
            ):
                client.close()
            self.assertFalse(client._lock.locked())
            self.assertTrue(client._closed)
            self.assertEqual(endpoint.fileno(), -1)
            self.assertIsNone(client._pidfd)
            with self.assertRaises(OSError):
                os.fstat(watch)
            client.close()

    def test_pid_zero_in_sibling_still_requires_exact_sender(self):
        unshare = shutil.which("unshare")
        if unshare is None:
            self.skipTest("disposable PID namespaces unavailable")
        prefix = (unshare, "--user", "--map-root-user", "--pid", "--fork", "--")
        if subprocess.run(
            (*prefix, "/bin/true"), capture_output=True, timeout=4
        ).returncode:
            self.skipTest("disposable PID namespaces unavailable")

        program = """
import os, socket, sys
import select
from time import monotonic_ns
from oc_box import web_studio_guest_terminal_loan as loan

endpoint, pin, mode = sys.argv[1:]
pin = int(pin)
os.set_inheritable(pin, False)
with socket.socket(fileno=int(endpoint)) as wire:
    observed = loan._CRED.pack(0, os.getuid(), os.getgid())
    if mode == "foreign":
        # The other ancestor has the same receiver-visible credentials.
        # The kernel pidfs identity is what must distinguish it.
        poller = select.poll()
        poller.register(wire, select.POLLIN)
        assert poller.poll(2000)
        _, controls, _, _ = wire.recvmsg(
            loan._FRAME.size, 128, socket.MSG_PEEK | socket.MSG_CMSG_CLOEXEC
        )
        translated = []
        for level, kind, value in controls:
            assert level == socket.SOL_SOCKET
            if kind == loan._SCM_PIDFD:
                (received,) = loan._FD.unpack(value)
                try:
                    assert not os.path.samestat(os.fstat(received), os.fstat(pin))
                finally:
                    os.close(received)
            elif kind == socket.SCM_CREDENTIALS:
                translated.append(value)
        assert translated == [observed]
    try:
        raw = loan._receive(wire, monotonic_ns() + 3_000_000_000, observed, watch=pin)
    except loan.TerminalLoanError:
        assert mode == "foreign"
    else:
        assert mode == "original" and raw == bytes(loan._FRAME.size)
"""
        for mode in ("original", "foreign"):
            with self.subTest(mode=mode):
                host, owner = loan.private_pair()
                pin = os.pidfd_open(os.getpid())
                with host, owner, os.fdopen(pin, "rb"):
                    args = (
                        *prefix,
                        sys.executable,
                        "-B",
                        "-c",
                        program,
                        str(owner.fileno()),
                        str(pin),
                        mode,
                    )
                    env = {"PYTHONPATH": str(Path(loan.__file__).resolve().parents[1])}
                    with subprocess.Popen(
                        args,
                        pass_fds=(owner.fileno(), pin),
                        env=env,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.PIPE,
                    ) as sibling:
                        owner.close()
                        payload = bytes(loan._FRAME.size)
                        if mode == "foreign":
                            code = (
                                "import socket,sys; "
                                "wire=socket.socket(fileno=int(sys.argv[1])); "
                                "wire.sendall(bytes(int(sys.argv[2]))); "
                                "sys.stdin.buffer.read(1)"
                            )
                            with subprocess.Popen(
                                (
                                    sys.executable,
                                    "-I",
                                    "-S",
                                    "-c",
                                    code,
                                    str(host.fileno()),
                                    str(len(payload)),
                                ),
                                stdin=subprocess.PIPE,
                                pass_fds=(host.fileno(),),
                            ) as other:
                                self.assertEqual(
                                    sibling.wait(timeout=5), 0, sibling.stderr.read()
                                )
                                other.stdin.close()
                                self.assertEqual(other.wait(timeout=3), 0)
                        else:
                            host.send(payload)
                            self.assertEqual(
                                sibling.wait(timeout=5), 0, sibling.stderr.read()
                            )
