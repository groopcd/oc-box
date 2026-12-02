"""Offline DNS, bounded relay and kernel process-lifetime tests."""

from contextlib import ExitStack
import errno
from ipaddress import IPv4Address
import os
from queue import Queue
import select
import signal
import socket
import struct
import subprocess
import sys
from threading import Event, Thread
from time import monotonic_ns
from unittest import TestCase, skipUnless
from unittest.mock import MagicMock, Mock, patch

from tools.studio_installed_fixture import conversion_registry_guardian as guardian


def _query(ident, kind=1, name=guardian._NAME):
    return (
        struct.pack("!6H", ident, 0x0100, 1, 0, 0, 0)
        + name
        + struct.pack("!HH", kind, 1)
    )


def _answer(question, *addresses, kind=1):
    records = b"".join(
        b"\xc0\x0c" + struct.pack("!HHIH", kind, 1, 2, 4) + IPv4Address(address).packed
        for address in addresses
    )
    return (
        question[:2]
        + struct.pack("!5H", 0x8180, 1, len(addresses), 0, 0)
        + question[12:]
        + records
    )


class RegistryDNSTests(TestCase):
    def test_only_exact_registry_questions_and_local_peer_answers(self):
        primary = _query(37)
        ipv6 = _query(38, 28)
        self.assertEqual(guardian._query(primary), (37, 1))
        self.assertEqual(guardian._query(ipv6), (38, 28))
        self.assertEqual(
            guardian._reply(primary),
            primary[:2]
            + struct.pack("!5H", 0x8180, 1, 1, 0, 0)
            + primary[12:]
            + b"\xc0\x0c"
            + struct.pack("!HHIH", 1, 1, 0, 4)
            + b"\xc6\x12\x0b\x01",
        )
        self.assertEqual(
            guardian._reply(ipv6),
            ipv6[:2] + struct.pack("!5H", 0x8180, 1, 0, 0, 0) + ipv6[12:],
        )
        for packet in (
            _query(1, name=b"\x08registry\x05npmjs\x03net\0"),
            _query(1, 16),
            _query(1) + b"\0",
            _query(1).replace(b"\x01\x00", b"\x81\x00", 1),
        ):
            with self.assertRaises(guardian.GuardianUnverified):
                guardian._reply(packet)

    def test_public_dns_answer_is_bound_and_excludes_nonpublic_or_indirect_results(
        self,
    ):
        question = _query(42)
        valid = _answer(question, "1.1.1.1", "8.8.8.8")
        self.assertEqual(
            guardian._public_addresses(question, valid), ("1.1.1.1", "8.8.8.8")
        )
        for reply in (
            _answer(question, "1.1.1.1", kind=5),
            _answer(question, "1.1.1.1", "224.1.1.1"),
            _answer(question, "127.0.0.1"),
            _answer(question, "100.64.0.1"),
            _answer(question, "198.18.11.1"),
            _answer(question, "192.0.0.9"),
            _answer(question, "8.8.8.8", "8.8.8.8"),
            _answer(_query(41), "1.1.1.1"),
            valid + b"\0",
        ):
            with self.assertRaises(guardian.GuardianUnverified):
                guardian._public_addresses(question, reply)

    def test_first_pair_is_held_without_any_answers_until_the_control_grant(self):
        dns, control = Mock(), Mock()
        addr = (guardian._LOCAL, 12345)
        dns.recvfrom.side_effect = [(_query(7), addr), (_query(8, 28), addr)]
        control.send.return_value = 1
        with ExitStack() as stack:
            stack.enter_context(
                patch.object(
                    guardian,
                    "_readable",
                    side_effect=[([dns], []), ([dns], []), ([control], [])],
                )
            )
            grant = stack.enter_context(
                patch.object(guardian, "_grant", return_value=[10, 11, 12, 13])
            )
            deadline = monotonic_ns() + 10 * guardian._NS
            held, lifetime, until = guardian._hold(dns, control, deadline, stack)
            grant.assert_called_once_with(control, stack)
        self.assertEqual(held, {1: (_query(7), addr), 28: (_query(8, 28), addr)})
        self.assertEqual(lifetime, [10, 11, 12, 13])
        self.assertLess(until, deadline)
        control.send.assert_called_once_with(b"H")
        dns.sendto.assert_not_called()

    def test_early_grant_or_repeated_question_cannot_release_an_unbound_lookup(self):
        dns, control = Mock(), Mock()
        dns.recvfrom.return_value = (_query(7), (guardian._LOCAL, 12345))
        control.send.return_value = 1
        for ready in ([([control], [])], [([dns], []), ([dns], [])]):
            with ExitStack() as stack:
                stack.enter_context(
                    patch.object(guardian, "_readable", side_effect=ready)
                )
                grant = stack.enter_context(patch.object(guardian, "_grant"))
                with self.assertRaises(guardian.GuardianUnverified):
                    guardian._hold(dns, control, monotonic_ns() + guardian._NS, stack)
                grant.assert_not_called()
        dns.sendto.assert_not_called()

    def test_held_query_cannot_be_granted_after_its_hold_deadline(self):
        dns, control = Mock(), Mock()
        dns.recvfrom.return_value = (_query(7), (guardian._LOCAL, 12345))
        control.send.return_value = 1
        deadline = 100 * guardian._NS
        with (
            ExitStack() as stack,
            patch.object(
                guardian, "_readable", side_effect=[([dns], []), ([control], [])]
            ),
            patch.object(
                guardian,
                "monotonic_ns",
                side_effect=[1, 2, 2 + guardian._HOLD_NS],
            ),
            patch.object(guardian, "_grant") as grant,
            self.assertRaises(guardian.GuardianUnverified),
        ):
            guardian._hold(dns, control, deadline, stack)
        grant.assert_not_called()
        dns.sendto.assert_not_called()

    @skipUnless(hasattr(os, "pidfd_open"), "Linux pidfds")
    def test_distinct_rights_slots_cannot_alias_one_pidfd(self):
        with ExitStack() as stack:
            sender, receiver = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            stack.enter_context(sender)
            stack.enter_context(receiver)
            fd = os.pidfd_open(os.getpid())
            stack.callback(os.close, fd)
            sender.sendmsg(
                [b"G"],
                [
                    (
                        socket.SOL_SOCKET,
                        socket.SCM_RIGHTS,
                        struct.pack("=4i", *(fd,) * 4),
                    )
                ],
            )
            with self.assertRaises(guardian.GuardianUnverified):
                guardian._grant(receiver, stack)


class GuardianAdmissionTests(TestCase):
    def test_missing_supervisor_refuses_before_opening_sockets(self):
        with (
            patch.object(guardian, "_require_guest_root") as root,
            patch.object(guardian, "_device_socket") as device_socket,
            self.assertRaisesRegex(
                guardian.GuardianUnverified,
                "^conversion-registry-egress-proof-unavailable$",
            ),
        ):
            guardian.serve(
                None,
                parent=100,
                namespace=40,
                private_ifindex=2,
                uplink="eth1",
                uplink_ifindex=3,
                resolver="10.0.2.3",
                deadline_ns=monotonic_ns() + 10 * guardian._NS,
            )
        root.assert_not_called()
        device_socket.assert_not_called()

    def test_no_tcp_listener_or_public_resolution_before_guardian_grant(self):
        control = MagicMock(
            family=socket.AF_UNIX,
            type=socket.SOCK_SEQPACKET,
        )
        control.getsockname.return_value = control.getpeername.return_value = ""
        control.getsockopt.return_value = struct.pack("=3i", 100, 0, os.getgid())
        control.send.side_effect = len
        dns = MagicMock()
        dns.__enter__.return_value = dns
        with (
            patch.object(guardian, "_require_verified_supervisor"),
            patch.object(guardian, "_require_guest_root"),
            patch.object(guardian.os, "getppid", return_value=100),
            patch.object(guardian.stage_egress, "_network", return_value=40),
            patch.object(guardian.stage_egress, "_net_identity", return_value=40),
            patch.object(guardian.Path, "read_bytes", return_value=b"0\n"),
            patch.object(guardian.stage_egress, "_read", return_value=b"Threads:\t1\n"),
            patch.object(guardian.socket, "if_nametoindex", side_effect=[2, 3]),
            patch.object(guardian, "_arm_lifetime"),
            patch.object(guardian, "_device_socket", return_value=dns) as device_socket,
            patch.object(guardian, "_hold", side_effect=guardian.GuardianUnverified()),
            patch.object(guardian, "_resolve") as resolve,
            self.assertRaises(guardian.GuardianUnverified),
        ):
            guardian.serve(
                control,
                parent=100,
                namespace=40,
                private_ifindex=2,
                uplink="eth1",
                uplink_ifindex=3,
                resolver="10.0.2.3",
                deadline_ns=monotonic_ns() + 10 * guardian._NS,
            )
        device_socket.assert_called_once_with(
            socket.SOCK_DGRAM, guardian._PRIVATE_INTERFACE
        )
        dns.bind.assert_called_once_with((guardian._PEER, 53))
        dns.sendto.assert_not_called()
        resolve.assert_not_called()


class TunnelLifetimeTests(TestCase):
    def test_revocation_closes_both_ends_of_an_active_pair(self):
        # Only AF_UNIX pairs are used; the connector is a modeled upstream.
        with ExitStack() as stack:
            client, local = socket.socketpair()
            remote, external = socket.socketpair()
            for stream in (client, local, remote, external):
                stack.enter_context(stream)
                stream.settimeout(1)
            upstream = Mock(wraps=remote)
            upstream.connect_ex.return_value = errno.EINPROGRESS
            upstream.getsockopt.return_value = 0
            control, listener, dns = Mock(), Mock(), Mock()
            listener.accept.return_value = (client, (guardian._LOCAL, 12345))
            local.sendall(b"opaque TLS record")
            stack.enter_context(
                patch.object(guardian, "_device_socket", return_value=upstream)
            )
            stack.enter_context(
                patch.object(
                    guardian,
                    "_readable",
                    side_effect=[
                        ([listener], []),
                        ([], [upstream]),
                        ([client], []),
                        ([], [upstream]),
                        ([control, listener], []),
                    ],
                )
            )
            guardian._serve(
                dns,
                listener,
                [control],
                "uplink",
                ("8.8.8.8",),
                monotonic_ns() + guardian._NS,
            )
            upstream.connect_ex.assert_called_once_with(("8.8.8.8", 443))
            self.assertEqual(external.recv(100), b"opaque TLS record")
            self.assertEqual(external.recv(1), b"")
            self.assertEqual(local.recv(1), b"")
            listener.accept.assert_called_once()

    @skipUnless(
        sys.platform == "linux" and os.uname().machine == "x86_64",
        "Linux x86_64 ABI",
    )
    def test_absolute_kernel_deadline_closes_fds_even_while_guardian_is_stopped(self):
        source = """\
import os, signal, time
from tools.studio_installed_fixture import conversion_registry_guardian as guardian
guardian._arm_lifetime(os.getppid(), time.monotonic_ns() + 1_000_000_000)
print("armed", flush=True)
os.kill(os.getpid(), signal.SIGSTOP)
raise AssertionError("an absent deadline could let this process run")
"""
        child = subprocess.Popen(
            [sys.executable, "-B", "-c", source],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            self.assertTrue(select.select([child.stdout], [], [], 3)[0])
            self.assertEqual(child.stdout.readline(), b"armed\n")
            self.assertEqual(child.wait(timeout=3), -signal.SIGKILL)
            self.assertEqual(child.stdout.read(), b"")
            self.assertEqual(child.stderr.read(), b"")
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=3)
            child.stdout.close()
            child.stderr.close()

    @skipUnless(
        sys.platform == "linux" and os.uname().machine == "x86_64",
        "Linux x86_64 ABI",
    )
    def test_kernel_parent_loss_closes_guardian_fds_before_its_deadline(self):
        source = """\
import os, signal, time
from tools.studio_installed_fixture import conversion_registry_guardian as guardian
guardian._arm_lifetime(os.getppid(), time.monotonic_ns() + 30_000_000_000)
print("armed", flush=True)
os.kill(os.getpid(), signal.SIGSTOP)
"""
        launched, exit_parent = Queue(), Event()

        def parent():
            launched.put(
                subprocess.Popen(
                    [sys.executable, "-B", "-c", source],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                )
            )
            exit_parent.wait(8)

        # Linux parent-death signals follow the creating task. Using a thread
        # lets this test lose the creating task and still reap the exact child.
        owner = Thread(target=parent)
        owner.start()
        child = launched.get(timeout=3)
        try:
            self.assertTrue(select.select([child.stdout], [], [], 3)[0])
            self.assertEqual(child.stdout.readline(), b"armed\n")
            exit_parent.set()
            owner.join(timeout=3)
            self.assertFalse(owner.is_alive())
            self.assertEqual(child.wait(timeout=3), -signal.SIGKILL)
            self.assertEqual(child.stdout.read(), b"")
        finally:
            exit_parent.set()
            owner.join(timeout=3)
            if child.poll() is None:
                child.kill()
                child.wait(timeout=3)
            child.stdout.close()
