"""Real Linux subprocesses and unnamed sockets; no engine or network."""

import errno
import os
import select
import socket
import subprocess
import sys
from time import monotonic
import unittest

from tools.studio_installed_fixture import provider_exec_fd as fdwire
from tools.studio_installed_fixture.provider_receipts import ProviderEvidenceRefused


_ROLE = "primary_original_open_code"


@unittest.skipUnless(
    sys.platform == "linux" and os.uname().machine == "x86_64", "Linux x86_64 required"
)
class KernelHandoffCases(unittest.TestCase):
    def channel(self):
        try:
            return fdwire.CredentialHandoff(_ROLE)
        except OSError as error:
            if error.errno in (errno.ENOPROTOOPT, errno.EOPNOTSUPP):
                self.skipTest("kernel does not support SO_PASSPIDFD")
            raise

    def start(self, channel, body, *, inherit=True):
        fd = channel.launch_fd()
        source = (
            "import os, socket, struct\n"
            f"fd = {fd}\nhello = {channel.hello!r}\n"
            f"{fdwire.GUEST_HANDOFF}\n{body}\n"
        )
        child = subprocess.Popen(
            (sys.executable, "-I", "-S", "-B", "-c", source),
            pass_fds=(fd,) if inherit else (),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            bufsize=0,
        )
        self.addCleanup(child.wait, timeout=6)
        self.addCleanup(child.stdout.close)
        self.addCleanup(child.stdin.close)
        channel.launched()
        return child

    def test_exact_kernel_sender_and_pidfd_before_guest_closes_and_serves(self):
        with self.channel() as channel:
            # A monitor may retain its own copy until exit. A guest shutdown
            # must still make the original host side observe strict EOF.
            monitor_copy = os.dup(channel.fd)
            self.addCleanup(os.close, monitor_copy)
            child = self.start(
                channel,
                "verify_provider_fd(fd, hello)\n"
                "os.write(1, b'AFTER CLOSE\\n')\n"
                "os.read(0, 1)",
            )
            endpoint = f"/proc/{child.pid}/fd/{channel.fd}"
            deadline = monotonic() + 3
            with channel.claim(deadline) as (pid, pidfd):
                self.assertEqual(pid, child.pid)
                self.assertFalse(os.get_inheritable(pidfd))
                with open(f"/proc/self/fdinfo/{pidfd}", encoding="ascii") as info:
                    self.assertIn(f"Pid:\t{pid}\n", info.read())
                seen = os.stat(endpoint)
                self.assertEqual((seen.st_dev, seen.st_ino), channel.stamp)
                self.assertFalse(select.select([child.stdout], [], [], 0)[0])
            channel.release(deadline)
            self.assertTrue(select.select([child.stdout], [], [], 2)[0])
            self.assertEqual(os.read(child.stdout.fileno(), 32), b"AFTER CLOSE\n")
            self.assertFalse(os.path.lexists(endpoint))
            child.stdin.close()
            self.assertEqual(child.wait(timeout=3), 0)
            with self.assertRaises(ProviderEvidenceRefused):
                with channel.claim(deadline):
                    self.fail("duplicate claim")

    def test_kernel_identity_is_sender_not_foreground_proxy_and_keeps_real_exit(self):
        with self.channel() as channel:
            worker = (
                "import os, socket\n"
                + fdwire.GUEST_HANDOFF
                + f"\nverify_provider_fd({channel.fd}, {channel.hello!r})\n"
                + "os.read(0, 1)\nraise SystemExit(7)\n"
            )
            proxy = self.start(
                channel,
                "import subprocess, sys\n"
                f"p = subprocess.Popen([sys.executable, '-I', '-S', '-B', '-c', {worker!r}],"
                " pass_fds=(fd,))\n"
                "os.close(fd)\nraise SystemExit(p.wait(timeout=6))",
            )
            deadline = monotonic() + 3
            with channel.claim(deadline) as (pid, pidfd):
                self.assertNotEqual(pid, proxy.pid)
                self.assertIsNone(
                    os.waitid(os.P_PID, proxy.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                )
                with open(f"/proc/{pid}/status", encoding="ascii") as status:
                    self.assertIn(f"PPid:\t{proxy.pid}\n", status.read())
                held = os.dup(pidfd)
                self.addCleanup(os.close, held)
            channel.release(deadline)
            proxy.stdin.close()
            self.assertEqual(proxy.wait(timeout=3), 7)
            with open(f"/proc/self/fdinfo/{held}", encoding="ascii") as info:
                self.assertIn("Pid:\t-1\n", info.read())

    def test_missing_preserved_descriptor_and_wrong_frame_refuse(self):
        for inherit, suffix in (
            (False, ""),
            (True, "b'Pid=42'"),
            (True, "hello + b'x'"),
        ):
            with (
                self.subTest(inherit=inherit, suffix=suffix),
                self.channel() as channel,
            ):
                body = f"socket.socket(fileno=fd).send({suffix})" if inherit else "pass"
                self.start(channel, body, inherit=inherit)
                with self.assertRaises(ProviderEvidenceRefused):
                    with channel.claim(monotonic() + 3):
                        self.fail("unverified credential packet")

    def test_unsolicited_rights_are_refused_and_closed(self):
        with self.channel() as channel:
            child = self.start(
                channel,
                "with socket.socket(fileno=fd) as peer:\n"
                "    peer.sendmsg([hello], [(socket.SOL_SOCKET, socket.SCM_RIGHTS,"
                " struct.pack('i', 0))])\n"
                "    os.read(0, 1)",
            )
            before = set(os.listdir("/proc/self/fd"))
            with self.assertRaises(ProviderEvidenceRefused):
                with channel.claim(monotonic() + 3):
                    self.fail("unexpected descriptor adopted")
            self.assertEqual(set(os.listdir("/proc/self/fd")), before)
            child.stdin.close()
            self.assertEqual(child.wait(timeout=3), 0)

    def test_extra_packet_never_releases_the_waiting_sender(self):
        with self.channel() as channel:
            child = self.start(
                channel,
                "with socket.socket(fileno=fd) as peer:\n"
                "    peer.send(hello)\n"
                "    peer.send(hello)\n"
                "    os.write(1, b'QUEUED\\n')\n"
                "    try: answer = peer.recv(7)\n"
                "    except ConnectionResetError: answer = b''\n"
                "    if answer: raise SystemExit(4)",
            )
            deadline = monotonic() + 3
            with channel.claim(deadline):
                self.assertTrue(select.select([child.stdout], [], [], 2)[0])
                self.assertEqual(os.read(child.stdout.fileno(), 16), b"QUEUED\n")
            with self.assertRaises(ProviderEvidenceRefused):
                channel.release(deadline)
        self.assertEqual(child.wait(timeout=3), 0)
