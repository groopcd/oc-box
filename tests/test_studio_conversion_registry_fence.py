"""Offline tests: no nft, setns, cgroup writes or Internet sockets."""

from contextlib import ExitStack
from dataclasses import replace
from pathlib import Path
import os
import socket
import struct
from tempfile import TemporaryDirectory
from time import monotonic_ns
from unittest import TestCase
from unittest.mock import Mock, patch

from tools.studio_installed_fixture import conversion_registry_fence as fence
from tools.studio_installed_fixture import conversion_stage_egress as egress


_LEAF = "ocbox-studio-pasta-" + "a" * 32
_STAGE = egress.Stage(
    "a" * 64,
    13,
    Path("/tmp/oc-box-native-preflight-cp9s_pq9"),
    Path("/run/user/1000"),
    Path("/run/user/1000/netns/netns-01234567-89ab-cdef-0123-456789abcdef"),
    "b" * 64,
    Path("/usr/bin/podman"),
    Path("/usr/bin/pasta"),
)
_POLICY = f"""\
table inet ocbox_studio {{
    set dns {{
        type ipv4_addr
        size 1
        flags timeout
    }}
    set tls {{
        type ipv4_addr
        size 1
        flags timeout
    }}
    chain output {{
        type filter hook output priority -300; policy drop;
        oifname "lo" accept
        oifname "ocbstage0" ip saddr 198.18.11.2 ip daddr @dns udp dport 53 socket cgroupv2 level 1 "{_LEAF}" accept
        oifname "ocbstage0" ip saddr 198.18.11.2 ip daddr @tls tcp dport 443 socket cgroupv2 level 1 "{_LEAF}" accept
    }}
    chain input {{
        type filter hook input priority -300; policy drop;
        iifname "lo" accept
        iifname "ocbstage0" ip saddr @dns ip daddr 198.18.11.2 udp sport 53 accept
        iifname "ocbstage0" ip saddr @tls ip daddr 198.18.11.2 tcp sport 443 accept
    }}
    chain forward {{
        type filter hook forward priority -300; policy drop;
    }}
}}
"""


def _element(raw, name, seconds):
    header = f"set {name} {{"
    begin = raw.index(header) + len(header)
    last = raw.index("    }", begin)
    return (
        raw[:last]
        + f"        elements = {{ 198.18.11.1 timeout {seconds}s expires 1s }}\n"
        + raw[last:]
    )


class KernelPolicyTests(TestCase):
    def setUp(self):
        self.rules = fence._Rules(_LEAF, 42)

    def test_first_exec_and_fork_are_distinct_real_ptrace_events(self):
        import subprocess
        import sys

        # Use a dedicated tracer process. If it fails after arming EXITKILL,
        # the kernel terminates its exact traced descendants.
        script = """
import ctypes, os, signal, sys
from tools.studio_installed_fixture import conversion_registry_fence as fence

ptrace = ctypes.CDLL(None, use_errno=True).ptrace
pid = os.fork()
if pid == 0:
    if ptrace(0, 0, None, None):  # TRACEME
        os._exit(77)
    os.kill(os.getpid(), signal.SIGSTOP)
    os.execv(sys.executable, [sys.executable, "-B", "-c",
                             "import os; child = os.fork(); os._exit(0)"])

_, status = os.waitpid(pid, 0)
if os.WIFEXITED(status) and os.WEXITSTATUS(status) == 77:
    sys.exit(77)
assert os.WIFSTOPPED(status)
opts = 0x100000 | 0x10 | 0x02  # EXITKILL | TRACEEXEC | TRACEFORK
if ptrace(0x4200, pid, None, ctypes.c_void_p(opts)):
    os.kill(pid, signal.SIGKILL)
    os.waitpid(pid, 0)
    raise RuntimeError("trace options unavailable")
assert ptrace(7, pid, None, None) == 0
_, status = os.waitpid(pid, 0)
assert fence._stock_exec_stop(pid, status)
try:
    fence._forked_pid(pid, status)
except fence.FenceUnverified:
    pass
else:
    raise RuntimeError("exec admitted as fork")
assert ptrace(7, pid, None, None) == 0
_, status = os.waitpid(pid, 0)
assert not fence._stock_exec_stop(pid, status)
child = fence._forked_pid(pid, status)
assert child > 1
for observed in (pid, child):
    os.kill(observed, signal.SIGKILL)
for observed in (pid, child):
    while not os.WIFSIGNALED(os.waitpid(observed, 0x40000000)[1]):
        pass
"""
        result = subprocess.run(
            [sys.executable, "-B", "-c", script], capture_output=True, timeout=5
        )
        if result.returncode == 77:
            self.skipTest("private child ptrace unavailable")
        self.assertEqual(result.returncode, 0, result.stderr.decode())

    def test_only_the_two_expiring_peer_ports_and_the_original_socket_leaf(self):
        self.assertEqual(self.rules.install().split(), _POLICY.split())
        self.rules.readback(_POLICY.encode(), 0, 0)
        local = _element(_POLICY, "dns", 3)
        self.rules.readback(local.encode(), 3, 0)
        active = _element(local, "tls", 3)
        self.rules.readback(active.replace(f'"{_LEAF}"', "42").encode(), 3, 3)
        self.rules.readback(active.replace("size 1", "size 1 # count 1").encode(), 3, 3)
        self.assertEqual(
            self.rules.update(3, 0),
            "flush set inet ocbox_studio dns\n"
            "add element inet ocbox_studio dns { 198.18.11.1 timeout 3s }\n"
            "flush set inet ocbox_studio tls\n",
        )
        self.assertEqual(
            self.rules.update(0, 0),
            "flush set inet ocbox_studio dns\nflush set inet ocbox_studio tls\n",
        )

    def test_wrong_interface_scope_port_expiry_or_extra_rule_refuses(self):
        local = _element(_POLICY, "dns", 3)
        cases = {
            "wrong ifname": local.replace('"ocbstage0"', '"other"'),
            "wrong socket cgroup": local.replace(f'"{_LEAF}"', "43"),
            "extra allowed port": local.replace("tcp dport 443", "tcp dport 80"),
            "wider input": local.replace("ip saddr @tls", "ip saddr 0.0.0.0/0"),
            "missing deadline": local.replace(" expires 1s", ""),
            "other peer": local.replace("198.18.11.1", "127.0.0.1"),
            "expired": local.replace("expires 1s", "expires 0s"),
            "unexpected set element count": local.replace("size 1", "size 1 # count 2"),
            "early TCP": _element(local, "tls", 3),
            "established shortcut": local.replace(
                'oifname "lo" accept',
                'oifname "lo" accept\nct state established accept',
            ),
            "extra table": local + "table ip nat { }\n",
        }
        for case, policy in cases.items():
            with self.subTest(case=case), self.assertRaises(fence.FenceUnverified):
                self.rules.readback(policy.encode(), 3, 0)
        with self.assertRaises(fence.FenceUnverified):
            self.rules.update(601, 0)


class KernelHandoffTests(TestCase):
    def test_missing_supervisor_refuses_before_any_kernel_setup(self):
        with (
            patch.object(fence, "_require_guest_root") as root,
            patch.object(fence, "_nft") as nft,
            self.assertRaisesRegex(
                fence.FenceUnverified,
                "^conversion-registry-egress-proof-unavailable$",
            ),
            fence.kernel_fence(
                leaf=_LEAF,
                upstream=40,
                browser=41,
                interface=5,
                deadline_ns=monotonic_ns() + 10 * fence._NS,
                control=None,
                guardian=egress.HeldProcess(10, 0),
            ),
        ):
            self.fail("unavailable fence admitted")
        root.assert_not_called()
        nft.assert_not_called()

    def test_exact_exec_stop_enrolls_before_any_dns_permission(self):
        for variant in ("stock", "late stop", "inherited socket"):
            with self.subTest(variant=variant), ExitStack() as stack:
                root = Path(stack.enter_context(TemporaryDirectory()))
                attach, pasta = (egress.HeldProcess(pid, 0) for pid in (10, 11))
                for task in (attach, pasta):
                    proc = root / str(task.pid)
                    proc.mkdir()
                    (proc / "exe").symlink_to(__file__)
                proc = root / str(pasta.pid)
                (proc / "status").write_bytes(
                    b"PPid:\t10\nState:\tt (tracing stop)\n"
                    + f"TracerPid:\t{os.getpid()}\n".encode()
                )
                (proc / "fd").mkdir()
                (proc / "cgroup").write_text(f"0::/{_LEAF}\n")
                if variant == "inherited socket":
                    stream = stack.enter_context(socket.socket(socket.AF_UNIX))
                    stream.bind(str(proc / "fd/3"))
                process_list = root / "cgroup.procs"
                process_list.touch()
                group = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
                stack.callback(os.close, group)
                elf = stack.enter_context(open(__file__, "rb")).fileno()
                lease = fence._Fence(
                    stack,
                    _LEAF,
                    group,
                    40,
                    41,
                    5,
                    monotonic_ns() + 10 * fence._NS,
                    None,
                    None,
                )
                commands = dict(zip((root / "10", proc), _STAGE._commands()))
                for obj, name, implementation in (
                    (egress.HeldProcess, "_live", lambda p: root / str(p.pid)),
                    (egress, "_argv", commands.__getitem__),
                    (egress, "_network", lambda _p: 40),
                    (egress, "_net_identity", lambda item: item),
                    (fence, "_pasta_resolver", lambda _p: True),
                    (
                        fence,
                        "_stock_exec_stop",
                        lambda _, status: status == fence._EXEC_STOP,
                    ),
                ):
                    stack.enter_context(patch.object(obj, name, implementation))
                stack.enter_context(patch.object(lease, "_readback"))
                close = stack.enter_context(patch.object(lease, "close"))
                updates = []
                stack.enter_context(
                    patch.object(
                        lease,
                        "_set",
                        side_effect=lambda **opts: updates.append(
                            (process_list.read_bytes(), opts)
                        ),
                    )
                )
                wait = 0 if variant == "late stop" else fence._EXEC_STOP
                if variant == "stock":
                    lease.capture(_STAGE, attach, pasta, elf, elf, wait_status=wait)
                    self.assertEqual(len(updates), 1)
                    self.assertEqual(updates[0][0], b"11")
                    self.assertEqual(set(updates[0][1]), {"dns"})
                    close.assert_not_called()
                else:
                    with self.assertRaises(fence.FenceUnverified):
                        lease.capture(_STAGE, attach, pasta, elf, elf, wait_status=wait)
                    self.assertEqual(updates, [])
                    self.assertEqual(process_list.read_bytes(), b"")
                    close.assert_called_once()

    def exercise(
        self,
        *,
        held="valid",
        listener="valid",
        stage_lost_at=None,
        bad_policy=False,
        captured_pid=0,
        mismatch=None,
        replay=False,
    ):
        if not hasattr(os, "pidfd_open"):
            self.skipTest("Linux pidfds")
        events = []
        token = bytes(range(fence._TOKEN_BYTES))
        now = monotonic_ns()
        clock = [now]
        hold_until = now + 4 * fence._NS
        with ExitStack() as stack:
            with open(__file__, "rb") as source:
                fd = os.dup(source.fileno())
            stack.callback(os.close, fd)
            parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            stack.enter_context(parent)
            stack.enter_context(child)
            parent.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            child.setblocking(False)
            if held != "missing":
                deadline = now if held == "expired" else hold_until
                packet = fence._TIMED.pack(b"H", deadline)
                child.send(packet + b"x" if held == "oversized" else packet)
            if held == "prequeued":
                child.send(b"L" + b"x" * fence._TOKEN_BYTES)
            task = egress.HeldProcess(10, fd)
            pidfd = os.pidfd_open(os.getpid())
            stack.callback(os.close, pidfd)
            lease = fence._Fence(
                stack,
                _LEAF,
                fd,
                40,
                41,
                5,
                now + 10 * fence._NS,
                parent,
                egress.HeldProcess(os.getpid(), pidfd),
            )
            lease._expected = replace(_STAGE, init_pid=captured_pid)
            lease._attach = task
            lease._podman_stamp = egress._executable_stamp(os.fstat(fd))
            lease._pasta_stamp = egress._executable_stamp(os.fstat(fd))
            lease._dns_seconds = 3
            stage = egress.HeldProcess(13, fd)
            pasta = egress.HeldProcess(14, fd)
            lease._first_pasta = Mock()
            lease._first_pasta._exited.return_value = True
            lease._daemon = None if mismatch == "daemon lineage" else pasta
            podman = fd
            if mismatch == "podman ELF":
                podman = stack.enter_context(open(fence.__file__, "rb")).fileno()
            binding = egress._Binding(
                _STAGE,
                task,
                task,
                stage,
                pasta,
                podman,
                fd,
                fd,
                40,
                41,
            )
            if mismatch == "script digest":
                binding.expected = replace(_STAGE, script_sha256="c" * 64)

            def recheck(*_):
                events.append("stage")
                if events.count("stage") == stage_lost_at:
                    raise egress.StageEgressUnverified()

            def set_policy(**opts):
                events.append(opts)
                # The guardian cannot publish its held DNS answer yet.
                with self.assertRaises(BlockingIOError):
                    child.recv(32)
                if bad_policy:
                    raise fence.FenceUnverified()

            wait_for_listener = lease._wait_for_listener

            def deliver_listener(sent_token, until):
                self.assertEqual(sent_token, token)
                self.assertEqual(until, hold_until)
                self.assertFalse(
                    any(isinstance(s, dict) and "tls" in s for s in events)
                )
                packet, rights, flags, _ = child.recvmsg(32, socket.CMSG_SPACE(16))
                with ExitStack() as rights_files:
                    for _, _, data in rights:
                        for (passed,) in struct.iter_unpack("=i", data):
                            rights_files.callback(os.close, passed)
                    self.assertEqual(len(rights), 1)
                    self.assertEqual(len(rights[0][2]), 16)
                    self.assertEqual(packet, b"G" + token)
                    self.assertEqual(flags, 0)
                events.append("prepare")
                if listener == "missing":
                    with patch.object(
                        fence.select, "select", return_value=([], [], [])
                    ):
                        wait_for_listener(token, until)
                    self.fail("missing listener receipt admitted")
                if listener == "closed":
                    child.shutdown(socket.SHUT_WR)
                else:
                    if listener == "wrong process":
                        lease._guardian = egress.HeldProcess(os.getpid() + 1, pidfd)
                    value = b"x" * len(token) if listener == "wrong token" else token
                    child.send(b"L" + value)
                    if listener == "duplicate":
                        child.send(b"L" + token)
                    if listener == "late":
                        clock[0] = until
                    if listener == "short budget":
                        clock[0] = until - fence._NS
                    if listener == "guardian exited":
                        with patch.object(
                            fence.select,
                            "select",
                            return_value=([parent, pidfd], [], []),
                        ):
                            wait_for_listener(token, until)
                        self.fail("exited guardian receipt admitted")
                wait_for_listener(token, until)
                events.append("listener")

            stack.enter_context(
                patch.object(
                    egress.HeldProcess, "_live", lambda p: Path(f"/proc/{p.pid}")
                )
            )
            stack.enter_context(
                patch.object(fence, "monotonic_ns", side_effect=lambda: clock[0])
            )
            stack.enter_context(patch.object(fence.os, "urandom", return_value=token))
            stack.enter_context(
                patch.object(egress, "_net_identity", lambda item: item)
            )
            stack.enter_context(patch.object(egress._Binding, "recheck", recheck))
            stack.enter_context(patch.object(lease, "_member"))
            stack.enter_context(
                patch.object(
                    lease, "_readback", side_effect=lambda **opts: events.append(opts)
                )
            )
            stack.enter_context(patch.object(lease, "_set", side_effect=set_policy))
            stack.enter_context(patch.object(lease, "_seconds", return_value=4))
            stack.enter_context(
                patch.object(lease, "_wait_for_listener", side_effect=deliver_listener)
            )
            stack.enter_context(
                patch.object(
                    lease, "close", side_effect=lambda: events.append("revoke")
                )
            )
            if (
                held == listener == "valid"
                and stage_lost_at is None
                and not bad_policy
                and not mismatch
                and captured_pid in (0, 13)
            ):
                lease.activate(binding, pasta)
                self.assertEqual(child.recv(32), b"C" + token)
                if replay:
                    child.send(fence._TIMED.pack(b"H", hold_until))
                    with self.assertRaises(fence.FenceUnverified):
                        lease.activate(binding, pasta)
                    with self.assertRaises(BlockingIOError):
                        child.recv(32)
            else:
                with self.assertRaises(fence.FenceUnverified):
                    lease.activate(binding, pasta)
                with self.assertRaises(BlockingIOError):
                    child.recv(2, socket.MSG_DONTWAIT)
        return events

    def test_no_tls_without_the_held_lookup(self):
        for held in ("missing", "oversized", "expired"):
            with self.subTest(held=held):
                self.assertEqual(self.exercise(held=held), ["revoke"])
        self.assertEqual(
            self.exercise(held="prequeued"), [{"dns": 3}, "stage", "revoke"]
        )

    def test_tls_requires_one_current_receipt_from_the_exact_guardian(self):
        prefix = [{"dns": 3}, "stage", "prepare"]
        for listener in (
            "missing",
            "closed",
            "wrong token",
            "wrong process",
            "late",
            "guardian exited",
        ):
            with self.subTest(listener=listener):
                self.assertEqual(self.exercise(listener=listener), prefix + ["revoke"])
        for listener in ("duplicate", "short budget"):
            with self.subTest(listener=listener):
                self.assertEqual(
                    self.exercise(listener=listener),
                    prefix + ["listener", "stage", "revoke"],
                )

    def test_receipt_rechecks_the_stage_before_and_after_the_kernel_transaction(self):
        ready = [{"dns": 3}, "stage", "prepare", "listener", "stage"]
        steps = ready + [{"dns": 4, "tls": 4}, "stage"]
        self.assertEqual(self.exercise(), steps)
        self.assertEqual(self.exercise(captured_pid=13), steps)
        self.assertEqual(self.exercise(stage_lost_at=2), ready + ["revoke"])
        self.assertEqual(self.exercise(stage_lost_at=3), steps + ["revoke"])
        self.assertEqual(self.exercise(bad_policy=True), steps[:-1] + ["revoke"])
        self.assertEqual(self.exercise(replay=True), steps + ["revoke"])

    def test_activation_cannot_change_attested_stage_inputs(self):
        self.assertEqual(self.exercise(captured_pid=12), ["revoke"])
        self.assertEqual(self.exercise(mismatch="daemon lineage"), ["revoke"])
        for mismatch in ("script digest", "podman ELF"):
            with self.subTest(mismatch=mismatch):
                self.assertEqual(self.exercise(mismatch=mismatch), ["revoke"])

    def test_revocation_requires_empty_permissions_after_guardian_exit(self):
        for confirmed in (True, False):
            with self.subTest(confirmed=confirmed), ExitStack() as stack:
                events = []
                task = egress.HeldProcess(10, 99)
                wire = Mock()
                wire.shutdown.side_effect = lambda _: events.append("EOF")
                fd = stack.enter_context(open(__file__, "rb")).fileno()
                lease = fence._Fence(
                    stack, _LEAF, fd, 40, 41, 5, monotonic_ns(), wire, task
                )

                def verify_empty():
                    events.append("empty policy")
                    if not confirmed:
                        raise fence.FenceUnverified()

                stack.enter_context(patch.object(lease, "_scope"))
                stack.enter_context(
                    patch.object(
                        lease, "_set", side_effect=lambda: events.append("flush")
                    )
                )
                stack.enter_context(
                    patch.object(lease, "_readback", side_effect=verify_empty)
                )
                stack.enter_context(
                    patch.object(
                        fence.select, "select", return_value=([task.pidfd], [], [])
                    )
                )
                stack.enter_context(
                    patch.object(
                        egress.HeldProcess,
                        "_exited",
                        side_effect=lambda: events.append("guardian exited") or True,
                    )
                )
                if confirmed:
                    lease.close()
                    lease.close()
                else:
                    with self.assertRaises(fence.FenceUnverified):
                        lease.close()
                self.assertEqual(
                    events, ["EOF", "flush", "guardian exited", "empty policy"]
                )
                self.assertIs(lease._revoked, confirmed)

    def test_guardian_signal_failure_still_withdraws_the_private_grant(self):
        task = egress.HeldProcess(10, 99)
        wire = Mock()
        wire.shutdown.side_effect = OSError()
        with ExitStack() as stack:
            fd = stack.enter_context(open(__file__, "rb")).fileno()
            lease = fence._Fence(
                stack, _LEAF, fd, 40, 41, 5, monotonic_ns(), wire, task
            )
            with (
                patch.object(lease, "_scope"),
                patch.object(lease, "_set") as revoke,
                patch.object(egress.HeldProcess, "_exited", side_effect=[False, True]),
                patch.object(
                    fence.select, "select", return_value=([task.pidfd], [], [])
                ),
                patch.object(
                    fence.signal, "pidfd_send_signal", side_effect=PermissionError
                ),
                self.assertRaises(fence.FenceUnverified),
            ):
                lease.close()
            revoke.assert_called_once_with()
            self.assertFalse(lease._revoked)
