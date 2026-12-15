"""Offline tests: real inert sockets/pidfds, no perf, BPF load, or desktop."""

from contextlib import ExitStack
import ctypes
from hashlib import sha256
from io import BytesIO
import os
from pathlib import Path
import shutil
import signal
import socket
from struct import pack
from subprocess import Popen
import subprocess
import sys
from time import monotonic_ns
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from tools.studio_installed_fixture import (
    _xorg_click_kernel as kernel,
    xorg_click_loader as loader,
    xorg_click_supervisor as supervisor,
    xorg_click_trace as trace,
)
from tools.studio_installed_fixture.send_coordination import HeldSendChild
from tools.studio_installed_fixture.x11_delivery import DeliveryUnverified, Target


_NONCE = bytes(range(16))
_RESULT = trace._RESULT.pack(_NONCE, 2, 0, 0, 2) + bytes(2 * trace._EVENT.size)
_OBJECT = b"inert BPF object"
_CREDS = (os.getpid(), os.getuid(), os.getgid())


def _due():
    return monotonic_ns() + 2 * trace._NS


def _plan(expiry, **overrides):
    fields = dict(
        expiry=expiry,
        nonce=_NONCE,
        pid=os.getpid(),
        base=0x400000,
        index=2,
        xid=0x400020,
        root=0x1001,
        x=120 << 16,
        y=54 << 16,
        wx=20 << 16,
        wy=24 << 16,
        opcode=131,
        device=2,
        source=4,
    )
    fields.update(overrides)
    return trace._CONFIG.pack(*fields.values())


class ScopeTests(unittest.TestCase):
    def test_unqualified_paths_refuse_before_obtaining_any_resources(self):
        with patch.object(loader.socket, "socketpair", side_effect=AssertionError):
            with self.assertRaisesRegex(DeliveryUnverified, "supervisor-unavailable"):
                loader.arm_probe(None)
            with self.assertRaisesRegex(DeliveryUnverified, "supervisor-unavailable"):
                loader._worker_exchange(None, None, None)
            with self.assertRaisesRegex(DeliveryUnverified, "supervisor-unavailable"):
                loader._worker_exchange(None, None, None, expected_boot=bytes(37))
            with self.assertRaisesRegex(DeliveryUnverified, "supervisor-unavailable"):
                with loader._supervisor_exchange(None, None, None, None, None, None):
                    self.fail("unavailable adapter yielded")

    def test_only_one_bounded_exact_plan_shape(self):
        expiry = _due()
        self.assertEqual(
            loader._plan_values(_plan(expiry), 1000, 1000, expiry),
            (expiry, _NONCE, os.getpid()),
        )
        for variant in (
            {"nonce": bytes(16)},
            {"pid": 1},
            {"base": 3},
            {"index": 3},
            {"xid": 0x800010},
            {"root": 0x400020},
            {"x": (20 << 16) + 1},
            {"wx": -65536},
            {"opcode": 127},
            {"source": 2},
        ):
            with self.subTest(variant=variant), self.assertRaises(DeliveryUnverified):
                loader._plan_values(_plan(expiry, **variant), 1000, 1000, expiry)
        for invalid in (
            (_plan(expiry) + b"x", 1000, 1000, expiry),
            (_plan(expiry), 0, 1000, expiry),
            (_plan(expiry), 1000, 0, expiry),
            (_plan(expiry), 1000, 1000, expiry - 1),
            (_plan(1), 1000, 1000, expiry),
        ):
            with self.assertRaises(DeliveryUnverified):
                loader._plan_values(*invalid)

    def test_pidfd_identity_and_authenticated_ancillary_custody(self):
        parent, worker = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        original = os.pidfd_open(os.getpid())
        with parent, worker, ExitStack() as held:
            held.callback(os.close, original)
            loader._pidinfo(original, os.getpid())
            with self.assertRaises(DeliveryUnverified):
                loader._pidinfo(original, os.getpid() + 1)
            worker.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            descriptors = set(os.listdir("/proc/self/fd"))
            for sender, payload, want_descriptor in (
                ((_CREDS[0] + 1, *_CREDS[1:]), b"plan", True),
                (_CREDS, b"x" * (loader._MAX_FRAME + 1), True),
                (_CREDS, b"unexpected-fd", False),
            ):
                loader._send(parent, payload, original)
                with self.assertRaises(DeliveryUnverified):
                    loader._receive(
                        worker,
                        sender,
                        descriptor_into=held if want_descriptor else None,
                    )
                self.assertEqual(set(os.listdir("/proc/self/fd")), descriptors)
            loader._send(parent, b"plan", original)
            raw, copy = loader._receive(worker, _CREDS, descriptor_into=held)
            self.assertEqual(raw, b"plan")
            self.assertFalse(os.get_inheritable(copy))
            loader._pidinfo(copy, os.getpid())
            parent.shutdown(socket.SHUT_WR)
            self.assertEqual(loader._receive(worker, _CREDS), (b"", None))

    def test_inert_task_requires_exact_binary_and_account_after_pidfd_binding(self):
        try:
            os.stat("/proc/1/ns/pid")
        except PermissionError:
            self.skipTest("requires readable /proc/1/ns/pid")
        executable = Path("/proc/self/exe").readlink()
        with ExitStack() as held, patch.object(loader, "_XORG", executable):
            pid = os.getpid()
            original = os.pidfd_open(pid)
            held.callback(os.close, original)
            with (
                ExitStack() as files,
                self.assertRaisesRegex(DeliveryUnverified, "elf"),
            ):
                loader._PinnedTask(files, pid, os.getuid(), os.getgid(), original)
            with ExitStack() as files, patch.object(trace, "_stock_elf"):
                task = loader._PinnedTask(
                    files, pid, os.getuid(), os.getgid(), original
                )
                self.assertIsNone(task.current())
                task.uid += 1
                with self.assertRaises(DeliveryUnverified):
                    task.current()


_INERT_WORKER = """
import os, signal, socket, sys
from contextlib import ExitStack
from tools.studio_installed_fixture import xorg_click_loader as m
from tools.studio_installed_fixture import xorg_click_trace as t
fd, deadline = map(int, sys.argv[1:3])
mode = sys.argv[3]
creds = (os.getppid(), os.getuid(), os.getgid())
with socket.socket(fileno=fd) as wire, ExitStack() as fds:
    assert wire.getsockname() == wire.getpeername() == ""
    assert wire.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, m._CRED.size) == m._CRED.pack(*creds)
    raw, original = m._expect(wire, creds, deadline, descriptor_into=fds)
    assert raw.startswith(m._PLAN) and len(raw) == 84
    _, nonce, pid, *rest = t._CONFIG.unpack(raw[12:])
    m._pidinfo(original, pid)
    m._send(wire, m._READY + nonce)
    if mode == "hang":
        signal.pause()
    if m._expect(wire, creds, deadline) != (m._STOP + nonce, None):
        sys.exit(9)
    assert m._expect(wire, creds, deadline) == (b"", None)
    fds.close()
    result = m._RESULT + t._RESULT.pack(nonce, 2, 0, 0, 2) + bytes(96)
    if mode == "foreign":
        foreign = os.fork()
        if foreign == 0:
            m._send(wire, result)
            os._exit(0)
        os.waitpid(foreign, 0)
    else:
        m._send(wire, result)
    if mode == "extra":
        m._send(wire, b"surplus")
    if mode == "exit":
        sys.exit(4)
"""


class CustodyTests(unittest.TestCase):
    def test_result_waits_for_exact_child_reap_and_eof(self):
        for mode in ("ok", "cancel", "extra", "exit", "leak", "foreign", "hang"):
            processes = []

            def spawn(fd, deadline):
                if mode == "leak":
                    files.callback(os.close, os.dup(fd))
                process = Popen(
                    [
                        sys.executable,
                        "-B",
                        "-c",
                        _INERT_WORKER,
                        str(fd),
                        str(deadline),
                        mode,
                    ],
                    pass_fds=(fd,),
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                processes.append(process)
                return HeldSendChild(process)

            with (
                self.subTest(mode=mode),
                ExitStack() as files,
                patch.object(loader, "_require_verified_supervisor"),
            ):
                original = os.pidfd_open(os.getpid())
                files.callback(os.close, original)
                expiry = _due()
                plan = trace.ProbePlan(os.getpid(), -1, _plan(expiry))
                manager = loader._supervisor_exchange(
                    plan, original, 1000, 1000, expiry, spawn
                )
                if mode == "ok":
                    with manager as take:
                        with self.assertRaises(DeliveryUnverified):
                            take()
                    self.assertEqual(take(), _RESULT)
                    with self.assertRaises(DeliveryUnverified):
                        take()
                elif mode in ("cancel", "hang"):
                    with self.assertRaises(KeyboardInterrupt):
                        with manager as take:
                            raise KeyboardInterrupt
                    with self.assertRaises(DeliveryUnverified):
                        take()
                else:
                    with self.assertRaises(DeliveryUnverified):
                        with manager as take:
                            pass
                    with self.assertRaises(DeliveryUnverified):
                        take()
                self.assertIsNotNone(processes[0].returncode)
                if mode == "hang":
                    self.assertEqual(processes[0].returncode, -signal.SIGKILL)


class SupervisorTests(unittest.TestCase):
    def _scope(self, **changes):
        fields = dict(
            browser="brave",
            role="primary",
            session="3",
            display=":0",
            server_pid=os.getpid(),
            target=Target(os.getpid() + 1, 0x400000, 0x400020, 0x1001, 120, 54),
            resource_mask=0x1FFFFF,
            event_point=(20, 24),
            xi_opcode=131,
            devices=(2, 4),
        )
        fields.update(changes)
        return supervisor.ClickScope(**fields)

    def test_review_binds_stock_role_and_exact_geometry_devices_and_lifetime(self):
        expiry = _due()
        scope = self._scope()
        self.assertEqual(
            scope.check(_plan(expiry), 1000, 1000, expiry)[:2], (expiry, _NONCE)
        )
        for change in (
            {"pid": os.getpid() + 1},
            {"xid": 0x400022},
            {"root": 0x1002},
            {"x": 121 << 16},
            {"wy": 25 << 16},
            {"opcode": 132},
            {"source": 5},
            {"expiry": 1},
        ):
            with self.subTest(change=change), self.assertRaises(DeliveryUnverified):
                values = {"expiry": expiry} | change
                scope.check(_plan(**values), 1000, 1000, expiry)
        for change in (
            {"browser": "chromium"},
            {"browser": "firefox", "role": "repeat"},
            {"role": "arbitrary"},
            {"display": "example:0"},
            {"session": "../3"},
        ):
            with self.subTest(change=change), self.assertRaises(DeliveryUnverified):
                self._scope(**change)

    def test_in_process_probe_cannot_replace_supervisor(self):
        probe = SimpleNamespace(arm=lambda _: self.fail("untrusted substitute entered"))
        token = loader._ACTOR.set(probe)
        try:
            with self.assertRaisesRegex(DeliveryUnverified, "supervisor-unavailable"):
                loader.arm_probe(None)
        finally:
            loader._ACTOR.reset(token)

    def test_missing_or_mismatched_caller_role_spends_the_loan_without_a_packet(self):
        scope = self._scope(role="show-panels")
        for supplied in (
            {},
            {"action_role": "return-chat"},
            {"action_role": b"show-panels"},
        ):
            with (
                self.subTest(supplied=supplied),
                ExitStack() as files,
                patch.object(
                    supervisor.ClickScope, "check", side_effect=AssertionError
                ),
                patch.object(loader, "_live_pidfd", side_effect=AssertionError),
            ):
                expiry = _due()
                plan = trace.ProbePlan(scope.server_pid, -1, _plan(expiry))
                actor_end, root_end = socket.socketpair(
                    socket.AF_UNIX, socket.SOCK_SEQPACKET
                )
                files.enter_context(actor_end)
                files.enter_context(root_end)
                placement = SimpleNamespace(scope=scope)
                actor = supervisor._ActorProbe(
                    actor_end, os.getpid(), -1, placement, expiry
                )
                files.callback(loader._ACTOR.reset, loader._ACTOR.set(actor))
                with self.assertRaisesRegex(
                    DeliveryUnverified, "action-role-unverified"
                ):
                    with loader.arm_probe(plan, **supplied):
                        self.fail("wrong role armed")
                root_end.settimeout(1)
                self.assertEqual(root_end.recv(1), b"")
                with self.assertRaisesRegex(DeliveryUnverified, "scope-unverified"):
                    with loader.arm_probe(plan, action_role="show-panels"):
                        self.fail("refused loan armed again")

    def test_fixed_first_party_roles_use_distinct_versioned_requests(self):
        for action_role, tag in (
            ("show-panels", b"P"),
            ("return-chat", b"B"),
            ("check-original-turn", b"K"),
            ("workspace-backup", b"W"),
            ("workspace-restore", b"T"),
            ("session-backup-select", b"S"),
            ("session-backup-request", b"Q"),
            ("open-status", b"1"),
            ("open-sessions", b"2"),
            ("open-logs", b"3"),
            ("open-storage", b"4"),
            ("open-backups", b"5"),
            ("open-terminals", b"6"),
            ("terminal-dock-resize", b"D"),
            ("terminal-popout", b"U"),
            ("terminal-redock", b"L"),
        ):
            with (
                self.subTest(action_role=action_role),
                ExitStack() as files,
                patch.object(supervisor.os, "getuid", return_value=1000),
                patch.object(supervisor.os, "getgid", return_value=1000),
                patch.object(loader, "_live_pidfd"),
                patch.object(trace, "_stock_elf"),
                patch.object(
                    loader, "_expect", side_effect=DeliveryUnverified("inert-stop")
                ),
            ):
                scope = self._scope(role=action_role)
                expiry = _due()
                plan = trace.ProbePlan(scope.server_pid, -1, _plan(expiry))
                actor_end, root_end = socket.socketpair(
                    socket.AF_UNIX, socket.SOCK_SEQPACKET
                )
                files.enter_context(actor_end)
                files.enter_context(root_end)
                placement = SimpleNamespace(
                    scope=scope, xorg_pidfd=-1, recheck=lambda **_: scope
                )
                actor = supervisor._ActorProbe(
                    actor_end, os.getpid(), -1, placement, expiry
                )
                files.callback(loader._ACTOR.reset, loader._ACTOR.set(actor))
                with self.assertRaisesRegex(DeliveryUnverified, "inert-stop"):
                    with loader.arm_probe(plan, action_role=action_role):
                        self.fail("inert peer armed")
                root_end.settimeout(1)
                self.assertEqual(
                    root_end.recv(loader._MAX_FRAME), b"XCG2" + tag + plan.config
                )
                self.assertEqual(root_end.recv(1), b"")

    def test_worker_sources_require_every_exact_pin(self):
        folder = Path(loader.__file__).resolve().parent
        pins = {
            name + ".py": sha256((folder / (name + ".py")).read_bytes()).hexdigest()
            for name in supervisor._MEMBERS
        }
        data = supervisor._worker_sources(folder, pins)
        with ZipFile(BytesIO(data)) as archive:
            self.assertEqual(
                set(archive.namelist()),
                {
                    f"{supervisor._WORKER_PACKAGE}/{name}"
                    for name in (*pins, "__init__.py")
                },
            )
        pins["xorg_click_loader.py"] = "0" * 64
        with self.assertRaisesRegex(DeliveryUnverified, "deployment-unverified"):
            supervisor._worker_sources(folder, pins)

    def test_actual_clean_exec_bootstrap_and_sealed_input_handoff(self):
        # Exercise fd exec and isolated zip import without ever arming a probe.
        bundle = BytesIO()
        package = supervisor._WORKER_PACKAGE
        with ZipFile(bundle, "w") as archive:
            archive.writestr(f"{package}/__init__.py", b"")
            archive.writestr(
                f"{package}/xorg_click_loader.py",
                "import os\n"
                "def _worker_exchange(wire, fd, deadline, *, expected_boot):\n"
                "    assert os.environ == {'LC_ALL': 'C.UTF-8'}\n"
                "    assert os.pread(fd, 6, 0) == b'inert'\n"
                "    assert not os.get_inheritable(fd)\n"
                "    assert expected_boot == b'inert-test\\n'\n"
                "    wire.send(b'isolated')\n",
            )
        data = bundle.getvalue()
        guest = object.__new__(supervisor.GuestClickSupervisor)
        executable = Path("/proc/self/exe").readlink()
        with ExitStack() as files:
            pin = os.open(executable, os.O_RDONLY | os.O_CLOEXEC)
            files.callback(os.close, pin)
            guest._python = (
                executable,
                pin,
                supervisor.stock_window._file_stamp(os.fstat(pin)),
            )
            guest._bundle = supervisor._sealed(files, "inert-test-worker", data)
            guest._object = supervisor._sealed(files, "inert-test-object", b"inert")
            guest._bundle_digest = sha256(data).hexdigest()
            guest._boot_id = "inert-test"
            parent, worker = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            with parent, worker:
                expiry = _due()
                child = guest._spawn(worker.fileno(), expiry)
                worker.close()
                parent.settimeout(1)
                try:
                    self.assertEqual(parent.recv(32), b"isolated")
                    self.assertEqual(parent.recv(32), b"")
                    self.assertEqual(child.reap(deadline=expiry / trace._NS), 0)
                finally:
                    loader._retire(child)


class _FakeBPF:
    def __init__(self):
        self.events = []
        self.names = tuple(kernel._MAPS)
        self.fds = [os.open("/dev/null", os.O_RDONLY | os.O_CLOEXEC) for _ in range(4)]
        self.plan = bytes(trace._CONFIG.size)
        self.result = bytes(trace.SNAPSHOT_SIZE)

    def bpf_object__open_mem(self, *_):
        return "object"

    def libbpf_get_error(self, *_):
        return 0

    def bpf_object__next_program(self, _, previous):
        return "program" if previous is None else None

    def bpf_program__name(self, _):
        return b"stock_click"

    def bpf_program__type(self, _):
        return 2

    def bpf_object__load(self, _):
        self.events.append("load")
        return 0

    def bpf_object__next_map(self, _, previous):
        return {None: 0x100, 0x100: 0x101, 0x101: 0x102, 0x102: None}[previous]

    def bpf_map__name(self, handle):
        return self.names[handle - 0x100]

    def bpf_map__fd(self, handle):
        return self.fds[handle - 0x100]

    def bpf_obj_get_info_by_fd(self, fd, output, _):
        name = self.names[self.fds.index(fd)]
        size, flags = kernel._MAPS[name]
        data = pack("=IIIIII16s", 2, fd + 1, 4, size, 1, flags, name)
        ctypes.memmove(output, data, len(data))
        return 0

    def bpf_program__fd(self, _):
        return self.fds[3]

    def bpf_map_update_elem(self, fd, _, plan, __):
        self.events.append("write-plan")
        self.plan = plan.raw
        return 0

    def bpf_map_freeze(self, fd):
        self.events.append("freeze-plan")
        return 0

    def bpf_map_lookup_elem(self, fd, _, output):
        if fd == self.fds[0]:
            self.events.append("read-plan")
            data = self.plan
        elif fd == self.fds[1]:
            self.events.append("read-result")
            data = self.result
        else:
            raise AssertionError("private recipient state was read")
        ctypes.memmove(output, data, len(data))
        return 0

    def bpf_object__close(self, _):
        self.events.append("close-object")
        for fd in self.fds:
            os.close(fd)


class KernelContractTests(unittest.TestCase):
    def test_wrong_bpf_object_refuses_before_loading_library(self):
        with (
            patch.object(kernel, "_bpf_api", side_effect=AssertionError),
            self.assertRaises(DeliveryUnverified),
        ):
            kernel._capture(None, b"", _OBJECT, None)

    def test_frozen_plan_and_detach_before_snapshot_read(self):
        for stop_failure in (False, True):
            lib = _FakeBPF()
            perf = os.open("/dev/null", os.O_RDONLY | os.O_CLOEXEC)
            task = SimpleNamespace(current=lambda: None)
            plan = _plan(_due())

            def ioctl(fd, code, argument):
                self.assertEqual(fd, perf)
                phase, expected = {
                    kernel._SET_BPF: ("attach", lib.fds[3]),
                    kernel._ENABLE: ("enable", 0),
                    kernel._DISABLE: ("disable", 0),
                }[code]
                self.assertEqual(argument, expected)
                lib.events.append(phase)
                return 0

            def stop():
                lib.events.append("stop")
                if stop_failure:
                    raise InterruptedError
                lib.result = _RESULT

            with (
                self.subTest(stop_failure=stop_failure),
                patch.object(kernel, "_OBJECT_SHA256", sha256(_OBJECT).hexdigest()),
                patch.object(kernel, "_bpf_api", return_value=lib),
                patch.object(kernel, "_open_perf", return_value=perf),
                patch.object(kernel.fcntl, "ioctl", side_effect=ioctl),
            ):
                if stop_failure:
                    with self.assertRaises(InterruptedError):
                        kernel._capture(task, plan, _OBJECT, stop)
                else:
                    self.assertEqual(
                        kernel._capture(task, plan, _OBJECT, stop), _RESULT
                    )
            expected = [
                "load",
                "read-plan",
                "write-plan",
                "freeze-plan",
                "read-plan",
                "read-result",
                "attach",
                "enable",
                "stop",
                "disable",
            ]
            if not stop_failure:
                expected.append("read-result")
            self.assertEqual(lib.events, [*expected, "close-object"])
            for fd in (*lib.fds, perf):
                with self.assertRaises(OSError):
                    os.fstat(fd)

    @unittest.skipUnless(shutil.which("cc"), "offline UAPI check needs a C compiler")
    def test_amd64_perf_snapshot_abi_matches_linux_headers(self):
        staged_attr = kernel._perf_attr(7, 0xA00000)
        self.assertEqual(
            kernel._PERF_ATTR.unpack(staged_attr),
            (7, 72, 0, 1, 0, 0, 1, 0, 0, 0xA00000, trace.PROBE_OFFSET),
        )
        source = f"""
        #include <linux/bpf.h>
        #include <linux/perf_event.h>
        #include <stddef.h>
        #include <sys/ioctl.h>
        #include <sys/syscall.h>
        _Static_assert(PERF_ATTR_SIZE_VER1 == {len(staged_attr)}, "perf length");
        _Static_assert(offsetof(struct perf_event_attr, config1) == 56, "pathname");
        _Static_assert(offsetof(struct perf_event_attr, config2) == 64, "offset");
        _Static_assert(PERF_EVENT_IOC_SET_BPF == {kernel._SET_BPF}, "SET_BPF");
        _Static_assert(PERF_EVENT_IOC_ENABLE == {kernel._ENABLE}, "ENABLE");
        _Static_assert(PERF_EVENT_IOC_DISABLE == {kernel._DISABLE}, "DISABLE");
        _Static_assert(PERF_FLAG_FD_CLOEXEC == 8 && SYS_perf_event_open == 298, "open");
        _Static_assert(BPF_MAP_TYPE_ARRAY == 2 && BPF_PROG_TYPE_KPROBE == 2, "types");
        _Static_assert(BPF_F_RDONLY == 8 && BPF_F_WRONLY == 16 &&
                       BPF_F_RDONLY_PROG == 128, "map flags");
        _Static_assert(offsetof(struct bpf_map_info, name) == 24, "map info");
        """
        subprocess.run(
            ["cc", "-x", "c", "-fsyntax-only", "-"],
            input=source,
            text=True,
            check=True,
            timeout=10,
        )
