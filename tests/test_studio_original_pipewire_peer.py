"""The crop bridge's exact-peer gate; only private synthetic sockets here."""

from contextlib import ExitStack, nullcontext
import os
import select
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from tools.studio_installed_fixture import original_live_capture as live
from tools.studio_installed_fixture import original_pipewire_peer as peer


def _answer(inode, remote, cookie, uid):
    def attribute(key, payload):
        return (
            peer._ATTRIBUTE.pack(4 + len(payload), key)
            + payload
            + b"\0" * (-len(payload) % 4)
        )

    message = peer._DIAG_MESSAGE.pack(
        socket.AF_UNIX, socket.SOCK_STREAM, 1, 0, inode, *cookie
    )
    message += attribute(2, peer._UINT.pack(remote))
    message += attribute(6, b"\0")
    message += attribute(7, peer._UINT.pack(uid))
    return peer._NL_HEADER.pack(16 + len(message), 20, 0, 81, 519) + message


class OriginalPipeWirePeerTests(unittest.TestCase):
    def test_exact_kernel_message_shape_and_refusals(self):
        packet = _answer(41, 52, (7, 9), 1000)
        values = [packet, 0, (0, 0), 519, 81, 41, (7, 9), 1000]
        self.assertEqual(peer._decode_diag(*values), (52, (7, 9)))
        self.assertEqual(
            peer._decode_diag(_answer(41, 0, (7, 9), 1000), *values[1:]),
            (0, (7, 9)),
        )
        for offset, changed in (
            (0, packet + b"\0" * 4),
            (0, packet[:-1]),
            (0, packet[:32] + b"\x09" + packet[33:]),  # Invalid attr length.
            (0, packet[:44] + b"\x02" + packet[45:]),  # Shutdown.
            (0, _answer(41, 41, (7, 9), 1000)),
            (1, socket.MSG_TRUNC),
            (2, (200, 0)),
            (2, (0, 1)),
            (3, 520),
            (4, 82),
            (5, 53),
            (6, (9, 7)),
            (7, 1001),
        ):
            invalid = values.copy()
            invalid[offset] = changed
            with (
                self.subTest(offset=offset),
                self.assertRaisesRegex(live.area.AreaUnverified, f"^{peer._PEER}$"),
            ):
                peer._decode_diag(*invalid)

    def test_kernel_readback_for_private_stream_when_module_is_present(self):
        client, server = socket.socketpair()
        with client, server:
            _, inode, cookie = peer._local_identity(client, os.getuid(), os.getgid())
            try:
                target, echoed = peer._diag(inode, cookie, os.getuid(), monotonic() + 1)
            except live.area.AreaUnverified:
                if not os.path.isdir("/sys/module/unix_diag"):
                    self.skipTest("kernel unix_diag is unavailable in this environment")
                raise
            self.assertEqual(echoed, cookie)
            self.assertEqual(target, os.fstat(server.fileno()).st_ino)
            reverse, accepted_cookie = peer._diag(
                target, None, os.getuid(), monotonic() + 1
            )
            self.assertEqual(reverse, inode)
            self.assertNotEqual(accepted_cookie, cookie)

    def test_post_worker_custody_loss_closes_frame_without_returning_it(self):
        source = live._SeatedSource.__new__(live._SeatedSource)
        source.admission = SimpleNamespace(
            compositor=(123, os.getuid(), os.getgid()),
            compositor_pidfd=24,
            bus_peer=(12, os.getuid(), os.getgid()),
            pipewire_peer=(13, os.getuid(), os.getgid()),
        )
        source.image, source.serial = 32, 42
        source.bus, source.pipewire = object(), object()
        source.binding = SimpleNamespace(stage_size=(1280, 800))
        source.current = Mock()
        checked = Mock()
        source.pipewire_process = Mock()
        source.pipewire_process.accepted.return_value = nullcontext(checked)

        with ExitStack() as files:
            bus, bus_other = socket.socketpair()
            wire, wire_other = socket.socketpair()
            for endpoint in (bus, bus_other, wire, wire_other):
                files.enter_context(endpoint)
            source._connect = Mock(side_effect=(bus, wire))
            fd = os.memfd_create("synthetic-ordered-crop", os.MFD_CLOEXEC)

            def refuse_after_worker(*_, **__):
                self.assertEqual(checked.recheck.call_count, 1)
                checked.recheck.side_effect = live.area.AreaUnverified(peer._PEER)
                return source.serial, fd

            with (
                patch.object(
                    live, "_run_worker", side_effect=refuse_after_worker
                ) as worker,
                self.assertRaisesRegex(live.area.AreaUnverified, f"^{peer._PEER}$"),
            ):
                source._worker(rect=(20, 20, 40, 18), deadline=monotonic() + 4)
            self.assertEqual(
                worker.call_args.args[2], (bus.fileno(), 24, wire.fileno())
            )
            self.assertIs(source.pipewire_process.accepted.call_args.args[0], wire)
            with self.assertRaises(OSError):
                os.fstat(fd)

    def test_listener_pid_does_not_qualify_and_removal_refuses_even_with_held_inode(
        self,
    ):
        # The listening parent and accepting child model systemd fd activation.
        # Real SCM/PID ownership, fd traversal and O_PATH. Only diag and the
        # independently reviewed service's process profile are mocked.
        with (
            TemporaryDirectory(prefix="studio-socket-admission-") as temporary,
            ExitStack() as files,
        ):
            path = temporary + "/pipewire-0"
            listener = files.enter_context(
                socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            )
            client = files.enter_context(
                socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            )
            listener.bind(path)
            listener.listen()
            child = subprocess.Popen(
                [
                    sys.executable,
                    "-I",
                    "-c",
                    """
import os, socket, sys
with socket.socket(fileno=int(sys.argv[1])) as inherited:
    accepted, _ = inherited.accept()
with accepted:
    print(os.fstat(accepted.fileno()).st_ino, flush=True)
    sys.stdin.buffer.read(1)
print("closed", flush=True)
sys.stdin.buffer.read(1)
""",
                    str(listener.fileno()),
                ],
                pass_fds=(listener.fileno(),),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
            )
            try:
                client.settimeout(2)
                client.connect(path)
                self.assertEqual(live.x11._peer(client)[0], os.getpid())
                ready = select.select([child.stdout], [], [], 2)
                self.assertTrue(ready[0])
                remote = int(child.stdout.readline(64))
                _, inode, local_cookie = peer._local_identity(
                    client, os.getuid(), os.getgid()
                )
                remote_cookie = (32435, 7)

                def evidence(subject, cookie, uid, deadline):
                    self.assertEqual(uid, os.getuid())
                    self.assertLess(monotonic(), deadline)
                    if subject == inode:
                        self.assertEqual(cookie, local_cookie)
                        return remote, local_cookie
                    self.assertEqual(subject, remote)
                    self.assertIn(cookie, (None, remote_cookie))
                    return inode, remote_cookie

                def process(pid):
                    result = peer._ServingProcess.__new__(peer._ServingProcess)
                    result.uid, result.gid = os.getuid(), os.getgid()
                    result.pidfd = os.pidfd_open(pid)
                    files.callback(os.close, result.pidfd)
                    result.watch = select.poll()
                    result.watch.register(result.pidfd, select.POLLIN)
                    result.fds = os.open(
                        f"/proc/{pid}/fd", os.O_RDONLY | os.O_DIRECTORY
                    )
                    files.callback(os.close, result.fds)
                    return result

                with (
                    patch.object(
                        peer._ServingProcess, "current", lambda self, _: self._alive()
                    ),
                    patch.object(peer, "_diag", side_effect=evidence),
                ):
                    with (
                        self.assertRaises(live.area.AreaUnverified),
                        process(os.getpid()).accepted(client, monotonic() + 2),
                    ):
                        self.fail("listener ownership is not accepted-socket custody")
                    with process(child.pid).accepted(
                        client, monotonic() + 2
                    ) as admitted:
                        admitted.recheck(monotonic() + 1)
                        child.stdin.write(b"x")
                        child.stdin.flush()
                        self.assertTrue(select.select([child.stdout], [], [], 2)[0])
                        self.assertEqual(child.stdout.readline(64), b"closed\n")
                        with self.assertRaises(live.area.AreaUnverified):
                            admitted.recheck(monotonic() + 1)
            finally:
                child.stdin.close()
                try:
                    child.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=2)
                child.stdout.close()
