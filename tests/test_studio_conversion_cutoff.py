"""Contained socket/capture tests, not a stock guest or nft acceptance."""

import shutil
from pathlib import Path
import socket
import subprocess
import sys
import struct
from unittest import TestCase
from unittest.mock import Mock, patch
from contextlib import ExitStack

from oc_box import studio_approval as protocol
from tools.studio_installed_fixture import conversion_cutoff as cutoff
from tools.studio_installed_fixture import conversion_guest_io as guest
from tools.studio_installed_fixture import conversion_registry_fence as fence
from tools.studio_installed_fixture import conversion_registry_link as link


class ContainedCutoffTests(TestCase):
    def test_live_kernel_loopback_echo_and_unblocked_flow_refusal(self):
        if not hasattr(socket, "AF_PACKET"):
            self.skipTest("Linux packet sockets unavailable")
        command = [sys.executable, "-B", "-c", _LOOPBACK]
        try:
            with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800)):
                pass
        except PermissionError:
            unshare, ip = shutil.which("unshare"), shutil.which("ip")
            if not unshare or not ip:
                self.skipTest("isolated packet capture tools unavailable")
            probe = subprocess.run(
                [
                    unshare,
                    "--user",
                    "--map-root-user",
                    "--net",
                    "/bin/sh",
                    "-c",
                    '"$1" link set lo up',
                    "capture",
                    ip,
                ],
                capture_output=True,
                timeout=5,
            )
            if probe.returncode != 0:
                self.skipTest("disposable network namespace unavailable")
            command[:0] = [
                unshare,
                "--user",
                "--map-root-user",
                "--net",
                "/bin/sh",
                "-c",
                '"$1" link set lo up || exit 77; shift; exec "$@"',
                "capture",
                ip,
            ]
        result = subprocess.run(command, capture_output=True, timeout=9)
        if result.returncode == 77 or b"unshare failed" in result.stderr:
            self.skipTest("disposable network namespace unavailable")
        self.assertEqual(result.returncode, 0, result.stderr.decode())


_LOOPBACK = r"""
from contextlib import ExitStack
import os, select, socket
from oc_box import studio_approval as protocol
from tools.studio_installed_fixture import conversion_cutoff as cutoff
from tools.studio_installed_fixture import conversion_guest_io as guest
from tools.studio_installed_fixture import conversion_registry_fence as fence
from tools.studio_installed_fixture import conversion_registry_guardian as guardian

with ExitStack() as files:
    listener = files.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
    listener.bind(("127.0.0.1", 0)); listener.listen(8)
    address = listener.getsockname()
    packet = files.enter_context(socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(cutoff._IP)))
    packet.bind(("lo", cutoff._IP)); packet.setblocking(False)
    cutoff.install_witness_filter(packet, local="127.0.0.1", peer="127.0.0.1", service=address[1])
    capture = cutoff._Packets(packet, "lo", local="127.0.0.1", peer="127.0.0.1", service=address[1])
    deadline = protocol.monotonic_ns() + 5 * protocol.SECOND
    token = os.urandom(fence._WITNESS_TOKEN)
    source = fence._WITNESS_PORTS[1]
    dns, closed = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    files.enter_context(dns); files.enter_context(closed)
    def serve():
        def unsafe(*args, **kwargs):
            raise AssertionError("local witness reached the uplink constructor")
        guardian._Tunnel = unsafe
        guardian._LOCAL = "127.0.0.1"
        guardian._serve(dns, listener, [closed], None, (), deadline, witness=token)
    child = files.enter_context(
        guest.child(serve, keep=(listener.fileno(), dns.fileno(), closed.fileno()), deadline_ns=deadline)
    )

    stream = files.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
    stream.setblocking(False)
    stream.bind(("127.0.0.1", source))
    alive = child._live
    cutoff._connect(stream, address, deadline, alive)
    sent = cutoff._echo(stream, token, deadline, alive)
    assert any(port == source and data == sent for port, _, data in capture.read())
    assert cutoff._state(stream, cutoff._TCP_ESTABLISHED)
    # Selecting a fictitious withdrawal point cannot disguise an unblocked
    # established flow: actual peer ingress/echo must reject the claim.
    assert stream.send(token + os.urandom(fence._WITNESS_TOKEN)) == 32
    try:
        cutoff._quiet([stream], capture, {source}, protocol.monotonic_ns() + 450_000_000, alive)
    except protocol.Unverified:
        pass
    else:
        raise AssertionError("flow observed after alleged withdrawal")
    assert select.select([stream], [], [], 1)[0]
    assert stream.recv(32).startswith(token)

    fresh = files.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
    fresh.setblocking(False)
    fresh.bind(("127.0.0.1", fence._WITNESS_PORTS[2]))
    cutoff._connect(fresh, address, deadline, alive)
    try:
        cutoff._quiet([fresh], capture, {fence._WITNESS_PORTS[2]},
                       protocol.monotonic_ns() + 450_000_000, alive)
    except protocol.Unverified:
        pass
    else:
        raise AssertionError("fresh SYN passed the alleged withdrawal")
    dns.send(b"stop")
    guest.reap(child, deadline)
"""


class AdmissionTests(TestCase):
    def test_signed_debian_ip_uses_the_canonical_executable_without_following_links(
        self,
    ):
        self.assertEqual(link._IP, Path("/usr/bin/ip"))
        with (
            ExitStack() as files,
            patch.object(link.os, "open", side_effect=OSError) as open_elf,
            self.assertRaises(OSError),
        ):
            link._pin_executable(
                files, link._IP, "a" * 64, protocol.monotonic_ns() + protocol.SECOND
            )
        (path, flags) = open_elf.call_args.args
        self.assertEqual(path, Path("/usr/bin/ip"))
        self.assertTrue(flags & link.os.O_NOFOLLOW)
        open_elf.assert_called_once()

    def test_signed_tool_readback_is_bounded_before_its_result_is_used(self):
        limit = protocol.monotonic_ns() + 3 * protocol.SECOND
        argv = [
            sys.executable,
            "-B",
            "-c",
            "import sys; sys.stdout.buffer.write(sys.stdin.buffer.read())",
        ]
        self.assertEqual(
            guest.bounded_command(
                argv, deadline_ns=limit, limit=6, input_bytes=b"rules\n"
            ),
            b"rules\n",
        )
        with self.assertRaises(protocol.Unverified):
            guest.bounded_command(
                argv, deadline_ns=limit, limit=5, input_bytes=b"rules\n"
            )

    def test_cutoff_needs_both_kernel_drop_deltas_and_a_live_control(self):
        _, _, fresh, control = fence._WITNESS_PORTS
        for refusal in (None, "stale counter", "fresh ingress", "no control"):
            with self.subTest(refusal=refusal):
                with ExitStack() as files:
                    capture, rules, binding = Mock(), Mock(), Mock()
                    probe, active = Mock(), Mock()
                    probe.__enter__ = Mock(return_value=probe)
                    probe.__exit__ = Mock(return_value=False)
                    active.send.side_effect = len
                    rules._withdrawn, rules._closed = True, False
                    probe.connect_ex.return_value = cutoff.errno.EINPROGRESS
                    capture.read.return_value = []
                    baseline = {
                        key: (0, 0)
                        for key in ("early", "established", "fresh", "control")
                    }
                    after = baseline | {
                        "established": (1, 72),
                        "fresh": (1, 60),
                        "control": (1, 60),
                    }
                    if refusal == "stale counter":
                        after["established"] = baseline["established"]
                    rules.cutoff_counters.side_effect = [baseline, after]
                    observed = (
                        [(fresh, 2, b"")]
                        if refusal == "fresh ingress"
                        else [(control, 2, b"")]
                    )
                    witness = cutoff.Cutoff(
                        files,
                        capture,
                        Mock(return_value=probe),
                        lambda: None,
                        protocol.monotonic_ns() + protocol.SECOND,
                    )
                    witness._fence, witness._binding, witness._established = (
                        rules,
                        binding,
                        active,
                    )
                    witness._phase = 2
                    with (
                        patch.object(cutoff, "_quiet"),
                        patch.object(cutoff, "_state", return_value=True),
                        patch.object(
                            witness,
                            "_control",
                            return_value=observed,
                            side_effect=protocol.Unverified()
                            if refusal == "no control"
                            else None,
                        ),
                    ):
                        if refusal is None:
                            self.assertEqual(witness.deny(binding), (True, True))
                            with self.assertRaises(protocol.Unverified):
                                witness.deny(binding)
                        else:
                            with self.assertRaises(protocol.Unverified):
                                witness.deny(binding)
                            with self.assertRaises(protocol.Unverified):
                                witness.deny(binding)

    def test_rtnetlink_peer_id_requires_one_kernel_reply(self):
        header = link._NL_HEADER.pack(28, 88, 0, 17, 42)
        message = header + b"\0" * 4 + link._NL_ATTR.pack(8, 1) + struct.pack("=i", 5)
        self.assertEqual(link._netns_id(message, 17, 42), 5)
        for substituted in (
            message[:-4] + struct.pack("=i", -1),
            message[:20] + link._NL_ATTR.pack(8, 3) + message[24:],
            message + message,
        ):
            with self.assertRaises(protocol.Unverified):
                link._netns_id(substituted, 17, 42)
        with self.assertRaises(protocol.Unverified):
            link._netns_id(message, 18, 42)

    def test_signed_guest_entry_stays_closed_before_native_effects(self):
        candidate = link.IsolatedLink(None, ip_sha256="0" * 64, nft_sha256="1" * 64)
        with (
            patch.object(link, "_pin_executable") as tool,
            patch.object(link.guest, "child") as fork,
            self.assertRaisesRegex(
                fence.FenceUnverified, "^conversion-registry-egress-proof-unavailable$"
            ),
            candidate(deadline_ns=0, approval=None),
        ):
            self.fail("unqualified live guest")
        tool.assert_not_called()
        fork.assert_not_called()

    def test_route_and_link_evidence_are_closed(self):
        actual = {
            "ifindex": 7,
            "link_index": 8,
            "address": "02:00:00:00:00:07",
            "link_netnsid": 0,
            "link_type": "ether",
            "linkinfo": {"info_kind": "veth"},
            "flags": ["UP", "LOWER_UP"],
        }
        link._veth(actual, 7, 8, "02:00:00:00:00:07")
        for changed in (
            {"link_index": 9},
            {"linkinfo": {"info_kind": "bridge"}},
            {"master": "docker0"},
            {"xdp": {}},
        ):
            with self.subTest(changed=changed), self.assertRaises(protocol.Unverified):
                link._veth(actual | changed, 7, 8, "02:00:00:00:00:07")
        for extra in (
            {"dst": "192.0.2.0/24", "scope": "link", "dev": "ocbstage0"},
            {"dst": "default", "gateway": "198.18.11.3", "dev": "ocbstage0"},
            {"dst": "default", "gateway": "198.18.11.1", "dev": "eth0"},
        ):
            with (
                self.subTest(extra=extra),
                patch.object(
                    link,
                    "_ip",
                    return_value=[
                        {"dst": "198.18.11.0/30", "scope": "link", "dev": "ocbstage0"},
                        extra,
                    ],
                ),
                self.assertRaises(protocol.Unverified),
            ):
                link._approval_routes(Mock(), 0)

    def test_counters_cannot_authorize_extra_public_or_established_rules(self):
        rules = fence._Rules("ocbox-studio-pasta-" + "2" * 32, 27, witness=True)
        raw = rules.install()
        baseline = rules.readback(raw.encode(), 0, 0)
        self.assertEqual(
            baseline,
            {key: (0, 0) for key in ("early", "established", "fresh", "control")},
        )
        count = raw.replace(
            "counter fresh {\npackets 0 bytes 0", "counter fresh {\npackets 1 bytes 60"
        )
        self.assertEqual(rules.readback(count.encode(), 0, 0)["fresh"], (1, 60))
        self.assertIn("flush set inet ocbox_studio witness", rules.update(0, 0))
        self.assertIn(
            "add element inet ocbox_studio witness { 198.18.11.1 timeout 3s }",
            rules.update(0, 0, 3),
        )
        control_only = raw.replace(
            "set witness {\ntype ipv4_addr\nsize 1\nflags timeout\n}",
            "set witness {\ntype ipv4_addr\nsize 1\nflags timeout\n"
            "elements = { 198.18.11.1 timeout 3s expires 2s }\n}",
        )
        self.assertNotEqual(raw, control_only)
        rules.readback(control_only.encode(), 0, 0, 3)
        with self.assertRaises(fence.FenceUnverified):
            rules.readback(control_only.encode(), 0, 0)
        for altered in (
            raw.replace('counter name "fresh" drop', 'counter name "fresh" accept'),
            raw.replace("policy drop;", "ct state established accept", 1),
            raw.replace("198.18.11.1", "203.0.113.1", 1),
            raw.replace(
                "dport 49824 accept", 'dport 49824 accept\n oifname "eth0" accept'
            ),
        ):
            self.assertNotEqual(raw, altered)
            with self.assertRaises(fence.FenceUnverified):
                rules.readback(altered.encode(), 0, 0)
