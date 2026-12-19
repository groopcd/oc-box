"""Real private descriptor descent without a live desktop or a guest."""

from contextlib import ExitStack
import os
from pathlib import Path
import shutil
import socket
import struct
import sys
from tempfile import TemporaryDirectory
from time import monotonic
import unittest
from unittest.mock import patch

from tools import run_studio_external_acceptance as runner
from tools.studio_installed_fixture import case_worker_coordination as workers
from tools.studio_installed_fixture import original_capture_admission as admission
from tools.studio_installed_fixture import operator_coordination as operator


_BOOT = b"c2d1a987-1437-4dab-912e-94323a32fb17\n"
_PATH = Path(__file__).resolve()
_SCOPE = ("--", "--")  # Only the internal exec-slot parser is under test here.


def _words(case, deadline):
    return (
        runner._case_child_words(case, deadline, _BOOT, "1" * 64, "2" * 64, "3" * 64)
        + _SCOPE
    )


def _case(role, uid=65534, gid=65534):
    return runner.GuestCase(role, uid, gid, (), (), "4" * 64, "5" * 64, "6" * 64)


def _context(case, capture, stack):
    return runner._CaseExerciseContext(
        _PATH,
        "1" * 64,
        "2" * 40,
        os.getppid(),
        (),
        {},
        case.admission_sha256,
        case.launcher_sha256,
        _BOOT,
        None,
        case.store_sha256,
        "3" * 40,
        capture,
        case.name,
        stack,
    )


_CHILD = r"""
import os, socket, subprocess, sys
from contextlib import ExitStack
sys.path.insert(0, sys.argv[1])
from tools import run_studio_external_acceptance as runner
from tools.studio_installed_fixture import case_worker_coordination as workers
from tools.studio_installed_fixture import original_capture_admission as admission
hop, result, *words = sys.argv[2:]
result = int(result)
assert os.get_inheritable(result)
os.set_inheritable(result, False)
words, operator_fd, operator_root = runner._operator_words(words)
words, actor_fd, monitor = runner._xorg_actor_words(words)
verified_words, descriptor, root = runner._original_capture_words(words)
assert descriptor is not None and descriptor != result
assert os.get_inheritable(descriptor)
os.set_inheritable(descriptor, False)
workers._adopt_xorg_actor(actor_fd, result, descriptor)
workers._adopt_operator(operator_fd, result, descriptor, actor_fd)
case = runner._case_child_arguments(verified_words).case
deadline = runner._case_child_arguments(verified_words).deadline
with ExitStack() as files:
    loan = files.enter_context(workers.OriginalCaptureLoan(descriptor, case.name, root))
    actor = None if actor_fd is None else files.enter_context(
        workers.XorgActorLoan(actor_fd, case.name, monitor))
    studio_operator = None if operator_fd is None else files.enter_context(
        workers.StudioOperatorLoan(operator_fd, case.name, operator_root))
    # A normal exec with no pass_fds does not get either private channel.
    subprocess.run([sys.executable, "-I", "-S", "-B", "-c",
        "import os,sys\nfor v in sys.argv[1:]:\n try: os.fstat(int(v))\n except OSError: continue\n raise AssertionError('inherited private fd')",
         *(str(fd) for fd in (descriptor, result, actor_fd, operator_fd) if fd is not None)],
        check=True, timeout=3)
    if hop != "exercise":
        def argv(_case, fd, _deadline):
            return [sys.executable, "-I", "-S", "-B", "-c", sys.argv_code,
                    sys.argv[1], "runner" if hop == "worker" else "exercise", str(fd),
                    *verified_words]
        # Supply the same staged test code, never the real guest desktop.
        sys.argv_code = open(os.environ["STUDIO_TEST_SCRIPT"], encoding="utf-8").read()
        with workers.DirectCaseChild(argv, cwd="/", env=os.environ, original_capture=loan,
                                      xorg_actor=actor, studio_operator=studio_operator) as child:
            next_child = child.spawn(case, result, deadline)
            assert next_child.wait(timeout=4) == 0
        for closed in (descriptor, actor_fd, operator_fd):
            if closed is None: continue
            try: os.fstat(closed)
            except OSError: pass
            else: raise AssertionError("intermediate copy survived spawn")
    else:
        from pathlib import Path
        inputs = workers.BatchInputs(*(
            f"{i:x}" * (40 if name.endswith("_commit") else 64)
            for i, name in enumerate(workers.BatchInputs.__dataclass_fields__)))
        binding = workers.CaseBinding(case.name, case.uid, case.gid,
            case.admission_sha256, case.launcher_sha256, case.store_sha256)
        context = runner._CaseExerciseContext(
            Path("/synthetic"), "", "", os.getppid(), (), {},
            case.admission_sha256, case.launcher_sha256, workers._read_boot_id(), None, case.store_sha256,
            "0"*40, loan, case.name, files,
             _actor_loan=actor, _operator_loan=studio_operator, _source_inputs=inputs,
             _case_binding=binding, _deadline=deadline)
        with context.take_original_capture() as wire:
            assert not wire.get_inheritable()
            raw, loans, peer = admission._receive(wire, files, deadline)
            assert raw == b"x" * (admission._FRAME.size + 32) and len(loans) == 5 and peer == root
        try: context.take_original_capture()
        except workers.CaseWorkerRefused: pass
        else: raise AssertionError("replayed root receiver")
        if actor is not None:
            from importlib import import_module
            fixture = import_module("_installed_studio_fixture.xorg_click_broker")
            fixture._same_case_account = lambda case: (case.uid, case.gid)
            peer = context.take_xorg_actor()
            assert type(peer) is fixture.ActorActionBroker
            assert peer._supervisor == monitor and not os.get_inheritable(peer._supervisor_fd)
            peer._control.settimeout(3)
            assert peer._control.recv(40) == b"root actor challenge"
            peer._control.send(b"actor response")
            try: context.take_xorg_actor()
            except runner.Refused: pass
            else: raise AssertionError("replayed actor endpoint")
            peer.close()
        if studio_operator is not None:
            fixture = import_module("_installed_studio_fixture.operator_coordination")
            fixture._boot = workers._read_boot_id
            with context.take_studio_operator() as peer:
                assert type(peer) is fixture.ExerciseOperator
                assert peer.primary_plan.actions()[0] == ("show-panels", (4, 5))
                try: context.take_studio_operator()
                except runner.Refused: pass
                else: raise AssertionError("replayed operator endpoint")
        with socket.socket(fileno=result) as only_result:
            only_result.send(b"exercise consumed capture")
"""


class OrderedCaptureTransportTests(unittest.TestCase):
    def test_internal_slot_is_closed_to_conversion_and_needs_exact_browser_tail(self):
        for role in ("brave", "firefox", "conversion-decline", "conversion-approve"):
            with self.subTest(role=role):
                words = _words(_case(role), monotonic() + 2)
                tail = (runner._ORIGINAL_CAPTURE_SLOT, "12", "142")
                if role in runner._BROWSERS:
                    self.assertEqual(
                        runner._original_capture_words(words + tail), (words, 12, 142)
                    )
                    for suffix in (
                        (),
                        ("12", "142"),
                        (tail[0], "02", "142"),
                        (*tail, *tail),
                    ):
                        with self.assertRaises(runner.Refused):
                            runner._original_capture_words(words + suffix)
                else:
                    self.assertEqual(
                        runner._original_capture_words(words), (words, None, None)
                    )
                    with self.assertRaises(runner.Refused):
                        runner._original_capture_words(words + tail)
                    with self.assertRaises(workers.CaseWorkerRefused):
                        workers._adopt_capture(words + tail, 11)
                    with ExitStack() as files, self.assertRaises(runner.Refused):
                        _context(_case(role), None, files).take_original_capture()

    def test_actor_slot_requires_capture_and_is_browser_only(self):
        actor = (runner._XORG_ACTOR_SLOT, "14", "214")
        capture = (runner._ORIGINAL_CAPTURE_SLOT, "12", "142")
        for role in ("brave", "firefox", "conversion-decline", "conversion-approve"):
            words = _words(_case(role), monotonic() + 2)
            for malformed in (
                words + actor,
                words + actor + capture,
                words + capture + actor + actor,
            ):
                with self.subTest(role=role), self.assertRaises(runner.Refused):
                    runner._xorg_actor_words(malformed)
            if role in runner._BROWSERS:
                self.assertEqual(
                    runner._xorg_actor_words(words + capture + actor),
                    (words + capture, 14, 214),
                )
            else:
                with self.assertRaises(runner.Refused):
                    runner._xorg_actor_words(words + capture + actor)
            with ExitStack() as files, self.assertRaises(runner.Refused):
                _context(_case(role), None, files).take_xorg_actor()

    def test_supervisor_actor_map_requires_distinct_browser_endpoints(self):
        left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        with left, right, socket.socket(fileno=os.dup(right.fileno())) as alias:
            endpoint = runner.XorgActorControl(right, os.getpid())
            self.assertIsNone(runner._check_xorg_actor_endpoints(None))
            for mapping in (
                {"brave": endpoint},
                {
                    "brave": endpoint,
                    "firefox": endpoint,
                    "conversion-decline": endpoint,
                },
                {
                    "brave": endpoint,
                    "firefox": runner.XorgActorControl(alias, os.getpid()),
                },
                {"brave": endpoint, "firefox": right.fileno()},
            ):
                with self.assertRaises(runner.Refused):
                    runner._check_xorg_actor_endpoints(mapping)

    @unittest.skipUnless(
        os.getuid() == os.getgid() == 0, "kernel authenticates root actor loans"
    )
    def test_actor_rejects_wrong_root_peer_capture_socket_and_aliases(self):
        with ExitStack() as files:
            capture_peer, capture = socket.socketpair(
                socket.AF_UNIX, socket.SOCK_SEQPACKET
            )
            actor_peer, actor = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            for stream in (capture_peer, capture, actor_peer, actor):
                files.enter_context(stream)
            capture.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            for stream, pid in ((actor, os.getpid() + 1), (capture, os.getpid())):
                with self.assertRaises(workers.CaseWorkerRefused):
                    workers.XorgActorLoan(stream.fileno(), "brave", pid)
            capture_loan = files.enter_context(
                workers.OriginalCaptureLoan(capture.fileno(), "brave", os.getpid())
            )
            capture.detach()
            actor_loan = files.enter_context(
                workers.XorgActorLoan(actor.fileno(), "brave", os.getpid())
            )
            actor.detach()
            alias = os.dup(actor_loan._fd)
            files.callback(os.close, alias)
            with (
                workers.DirectCaseChild(
                    lambda *_: self.fail("alias reached argv"),
                    cwd="/",
                    env={},
                    original_capture=capture_loan,
                    xorg_actor=actor_loan,
                ) as child,
                self.assertRaises(workers.CaseWorkerRefused),
            ):
                child.spawn(_case("brave"), alias, monotonic() + 2)

    def test_guest_display_is_read_only_for_the_independently_bound_logind_session(
        self,
    ):
        bus = unittest.mock.Mock()
        bus.read.side_effect = (
            b'o "/org/freedesktop/login1/session/c12"',
            b's ":1"',
        )
        with (
            patch.object(admission, "_guest") as guest,
            patch.object(admission, "_account") as account,
            patch.object(admission, "_Bus", return_value=bus),
        ):
            bus._stamp.return_value = bus.stamp
            self.assertEqual(
                admission.reviewed_display(
                    role="firefox",
                    uid=1012,
                    gid=1013,
                    boot=_BOOT,
                    session="c12",
                    deadline=monotonic() + 2,
                ),
                ":1",
            )
            guest.assert_called_once_with(_BOOT, supervisor=True)
            account.assert_called_once_with("firefox", 1012, 1013)
            self.assertEqual(bus.read.call_args_list[0].args[-1], "c12")
            self.assertEqual(
                bus.read.call_args_list[1].args[-2:],
                (
                    "org.freedesktop.login1.Session",
                    "Display",
                ),
            )

    @unittest.skipUnless(
        os.getuid() == os.getgid() == 0, "kernel authenticates root capture loans"
    )
    def test_root_to_worker_runner_exercise_over_one_private_receiver(self):
        self._round_trip(actor_enabled=False)

    @unittest.skipUnless(
        os.getuid() == os.getgid() == 0, "kernel authenticates root actor loans"
    )
    def test_distinct_live_root_monitor_actor_descends_and_consumes_once(self):
        self._round_trip(actor_enabled=True)

    @unittest.skipUnless(
        os.getuid() == os.getgid() == 0, "kernel authenticates root operator loans"
    )
    def test_operator_endpoint_descends_separately_and_is_consumed_once(self):
        self._round_trip(actor_enabled=True, operator_enabled=True)

    def _round_trip(self, *, actor_enabled, operator_enabled=False):
        # The synthetic browser account cannot traverse the runner's private TMPDIR.
        with (
            TemporaryDirectory(dir="/tmp", prefix="studio-capture-descent-") as temp,
            ExitStack() as files,
        ):
            temp_root = Path(temp)
            script = temp_root / "hop.py"
            script.write_text(_CHILD)
            script.parent.chmod(0o755)
            script.chmod(0o444)
            tools = temp_root / "tools"
            (tools / "studio_installed_fixture").mkdir(parents=True)
            shutil.copyfile(runner.__file__, tools / Path(runner.__file__).name)
            names = (*runner._CAPTURE_IMPORTS, "case_worker_coordination")
            for name in names:
                item = Path(workers.__file__).with_name(name + ".py")
                shutil.copyfile(item, tools / "studio_installed_fixture" / item.name)
            sealed = temp_root / "_installed_studio_fixture"
            sealed.mkdir()
            for item in Path(workers.__file__).parent.glob("*.py"):
                shutil.copyfile(item, sealed / item.name)
            root, loan = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            parent, result = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            for stream in (root, loan, parent, result):
                files.enter_context(stream)
            loan.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            with root:
                pidfd = os.pidfd_open(os.getpid())
                try:
                    root.sendmsg(
                        [b"x" * (admission._FRAME.size + 32)],
                        [
                            (
                                socket.SOL_SOCKET,
                                socket.SCM_RIGHTS,
                                struct.pack("=5i", *([pidfd] * 5)),
                            )
                        ],
                    )
                finally:
                    os.close(pidfd)
            capture_fd = loan.fileno()
            transfer = files.enter_context(
                workers.OriginalCaptureLoan(capture_fd, "brave", os.getpid())
            )
            loan.detach()
            case = _case("brave")
            actor = None
            if actor_enabled:
                monitor, endpoint = socket.socketpair(
                    socket.AF_UNIX, socket.SOCK_SEQPACKET
                )
                for stream in (monitor, endpoint):
                    files.enter_context(stream)
                actor_fd = endpoint.fileno()
                actor = files.enter_context(
                    workers.XorgActorLoan(actor_fd, case.name, os.getpid())
                )
                endpoint.detach()
            studio_operator = None
            if operator_enabled:
                host, borrower = socket.socketpair(
                    socket.AF_UNIX, socket.SOCK_SEQPACKET
                )
                for stream in (host, borrower):
                    files.enter_context(stream)
                host.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
                operator_fd = borrower.fileno()
                studio_operator = files.enter_context(
                    workers.StudioOperatorLoan(operator_fd, case.name, os.getpid())
                )
                borrower.detach()
            since = monotonic() + 10

            def argv(_case, fd, deadline):
                return [
                    sys.executable,
                    "-I",
                    "-S",
                    "-B",
                    "-c",
                    _CHILD,
                    str(temp_root),
                    "worker",
                    str(fd),
                    *_words(case, deadline),
                ]

            child = files.enter_context(
                workers.DirectCaseChild(
                    argv,
                    cwd="/",
                    env={"STUDIO_TEST_SCRIPT": str(script)},
                    credentials={
                        "user": case.uid,
                        "group": case.gid,
                        "extra_groups": (),
                    },
                    original_capture=transfer,
                    xorg_actor=actor,
                    studio_operator=studio_operator,
                )
            )
            process = child.spawn(case, result.fileno(), since)
            result.close()
            with self.assertRaises(OSError):
                os.fstat(capture_fd)
            if actor_enabled:
                with self.assertRaises(OSError):
                    os.fstat(actor_fd)
                monitor.settimeout(8)
                monitor.send(b"root actor challenge")
                self.assertEqual(monitor.recv(128), b"actor response")
                self.assertEqual(monitor.recv(1), b"")
            if operator_enabled:
                with self.assertRaises(OSError):
                    os.fstat(operator_fd)
                # Use the real child protocol and kernel credentials; the
                # separately tested root handler owns the graphical TTY.
                host.settimeout(4)
                ready, controls, flags, _ = host.recvmsg(256, socket.CMSG_SPACE(12))
                self.assertFalse(flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC))
                self.assertEqual(len(controls), 1)
                level, kind, data = controls[0]
                self.assertEqual(
                    (level, kind), (socket.SOL_SOCKET, socket.SCM_CREDENTIALS)
                )
                pid, uid, gid = struct.unpack("=iII", data)
                self.assertEqual((uid, gid), (case.uid, case.gid))
                scope = operator.CaseScope(
                    case.name,
                    "primary",
                    uid,
                    gid,
                    workers._read_boot_id(),
                    case.admission_sha256,
                    "3" * 64,
                    case.launcher_sha256,
                    case.store_sha256,
                    slot="primary-pair",
                )
                self.assertEqual(
                    ready, operator._frame(operator._READY, scope._binding())
                )
                wire = operator._Wire(host, peer_pid=pid, uid=uid, gid=gid)
                challenge = scope._binding() + b"t" * 32
                wire.send(operator._frame(operator._HELLO, challenge))
                pidfd = os.pidfd_open(pid)
                files.callback(os.close, pidfd)
                self.assertEqual(
                    wire.receive(pidfd, since, lambda _: None),
                    operator._frame(operator._BOUND, challenge),
                )
                plan = operator.PrimaryPlan("a" * 64, "b" * 64, ((4, 5),) * 12)
                wire.send(operator._frame(operator._PLAN, challenge, plan._pack()))
            parent.settimeout(8)
            self.assertEqual(parent.recv(256), b"exercise consumed capture")
            self.assertEqual(parent.recv(1), b"")
            self.assertEqual(process.wait(timeout=2), 0)

    @unittest.skipUnless(
        os.getuid() == os.getgid() == 0, "kernel authenticates root capture loans"
    )
    def test_report_descriptor_substitution_and_wrong_role_refuse_before_spawn(self):
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        with a, b:
            b.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            with self.assertRaises(workers.CaseWorkerRefused):
                workers.OriginalCaptureLoan(
                    a.fileno(), "brave", os.getpid()
                )  # No PASSCRED.
            fd = b.detach()
            with workers.OriginalCaptureLoan(fd, "brave", os.getpid()) as capture:
                alias = os.dup(fd)
                try:
                    with workers.DirectCaseChild(
                        lambda *_: self.fail("argv evaluated"),
                        cwd="/",
                        env={},
                        original_capture=capture,
                    ) as child:
                        for name, result in (
                            ("brave", fd),
                            ("brave", alias),
                            ("firefox", a.fileno()),
                            ("conversion-approve", a.fileno()),
                        ):
                            with (
                                self.subTest(name=name),
                                self.assertRaises(workers.CaseWorkerRefused),
                            ):
                                child.spawn(_case(name), result, monotonic() + 2)
                finally:
                    os.close(alias)

    @unittest.skipUnless(
        os.getuid() == os.getgid() == 0, "kernel authenticates root capture loans"
    )
    def test_failed_spawn_spends_capture_loan_without_closing_distinct_report(self):
        sender, receiver = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        with sender, receiver, open(os.devnull, "rb") as report:
            receiver.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            fd = receiver.detach()
            with (
                workers.OriginalCaptureLoan(fd, "brave", os.getpid()) as capture,
                patch.object(
                    workers,
                    "Popen",
                    side_effect=OSError("fixture spawn failed"),
                ) as spawn,
            ):
                with workers.DirectCaseChild(
                    lambda *_: ["ignored"], cwd="/", env={}, original_capture=capture
                ) as child:
                    with self.assertRaises(OSError):
                        child.spawn(_case("brave"), report.fileno(), monotonic() + 2)
                    with self.assertRaises(workers.CaseWorkerRefused):
                        child.spawn(_case("brave"), report.fileno(), monotonic() + 2)
                self.assertEqual(
                    spawn.call_args.kwargs["pass_fds"], (report.fileno(), fd)
                )
                with self.assertRaises(OSError):
                    os.fstat(fd)
                os.fstat(report.fileno())
