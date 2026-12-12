"""Offline operator transport: real Linux peer credentials, pidfds and socket I/O."""

from contextlib import ExitStack
from dataclasses import replace
from hashlib import sha256
import os
from pathlib import Path
import signal
import socket
from subprocess import DEVNULL, Popen
import sys
from tempfile import TemporaryDirectory
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from tools import run_studio_external_acceptance as runner
from tools.studio_installed_fixture import operator_coordination as operator


_BOOT = Path("/proc/sys/kernel/random/boot_id").read_bytes()
_MANAGER = "http://manager." + "1" * 32 + ".localhost:54321/studio"
_LINK = _MANAGER + "#" + "A" * 43
_STAGE = (1920, 1080)
_RECTS = ((1, 10, 120, 25), (8, 60, 432, 45), (455, 72, 24, 24))
_UID = 62003
_GID = 62003
_CHILD = r"""
import os, runpy, socket, struct, sys, time
from contextlib import ExitStack
from pathlib import Path
operator = runpy.run_path(sys.argv[1])
fd, mode = int(sys.argv[2]), sys.argv[3]
uid, gid, parent = os.getuid(), os.getgid(), os.getppid()
boot = Path("/proc/sys/kernel/random/boot_id").read_bytes()
operator["_boot"].__globals__["_boot"] = lambda: boot
manager = "http://manager." + "1" * 32 + ".localhost:54321/studio"
link = manager + "#" + "A" * 43
deadline = float(sys.argv[4])
from hashlib import sha256
digest = sha256(Path(__file__).read_bytes()).hexdigest()
scope = operator["CaseScope"](
    "firefox" if mode == "wrong-case" else "brave",
    "repeat" if mode == "repeat-workflow" else "primary", uid, gid,
    boot, "1" * 64, digest, "2" * 64, "3" * 64,
    slot="repeat-workflow" if mode == "repeat-workflow" else
         "primary-pair" if mode.startswith("pair-") else "primary_original_open_code",
)
try:
    if mode in ("fork", "rights", "surplus"):
        sock = socket.socket(fileno=fd)
        frame = operator["_frame"](operator["_READY"], scope._binding())
        if mode == "fork":
            child = os.fork()
            if child == 0:
                sock.send(frame)
                os._exit(0)
            os.waitpid(child, 0)
        elif mode == "rights":
            sock.sendmsg([frame], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("=i", 0))])
        else:
            sock.send(frame + b"x" * 256)
        sock.recv(1)
    else:
        with operator["ExerciseOperator"](fd, scope, deadline=deadline) as client:
            assert not os.get_inheritable(fd)
            if mode == "stall":
                time.sleep(10)
            if mode == "exit":
                sys.exit(0)
            if mode.startswith("pair-"):
                assert client.primary_plan.actions()[1] == ("primary", (21, 31))
                client.prepare("blank", deadline=deadline)
                if mode.startswith("pair-loan"):
                    workspace = operator["RepeatWorkspace"]("4" * 32, "5" * 64, "6" * 64)
                    client.bind_repeat_workspace(workspace, deadline=deadline)
            if mode == "repeat-workflow":
                assert [role for role, _ in client.repeat_plan.actions()].count("repeat") == 1
                client.prepare("blank", deadline=deadline)
            client.invitation(operator["Invitation"](link))
            if mode == "second-invitation":
                client.invitation(operator["Invitation"](link))
            if mode == "wrong-origin":
                manager = manager.replace("54321", "12345")
            review = operator["CropReview"]((1920, 1080), ((1, 10, 120, 25), (8, 60, 432, 45), (455, 72, 24, 24)))
            if mode == "repeat-workflow":
                for step in operator["_REPEAT_STEPS"]:
                    if step == "crop-repeat":
                        client.crop(review, manager_url=manager, deadline=deadline, step=step)
                    else:
                        client.prepare(step, deadline=deadline)
                client.finish_repeat(deadline=deadline)
                sys.exit(0)
            if mode.startswith("pair-"):
                plan = client.primary_plan
                if mode.startswith("pair-storage"):
                    assert type(plan) is operator["StoragePrimaryPlan"]
                if mode.startswith("pair-manager-v2"):
                    assert type(plan) is operator["ManagerPrimaryPlanV2"]
                for step in plan._STEPS:
                    if mode == "pair-storage-skipped" and step == "storage-refresh":
                        continue
                    if mode == "pair-manager-v2-wrong" and step == "storage-measure":
                        step = "sessions-inspect-tree"
                    if step in operator["_PAIR_CROPS"]:
                        if step == "crop-original" and mode == "pair-wrong-crop":
                            step = "crop-primary"
                        client.crop(review, manager_url=manager, deadline=deadline, step=step)
                    else:
                        client.prepare(step, deadline=deadline)
                client.finish_primary(deadline=deadline)
                if mode.startswith("pair-loan"):
                    if mode == "pair-loan-wrong":
                        workspace = operator["RepeatWorkspace"]("7" * 32, "5" * 64, "6" * 64)
                    with ExitStack() as files:
                        endpoints = client.take_repeat_sockets(workspace, deadline=deadline, into=files)
                        assert len(endpoints) == 2 and not any(wire.get_inheritable() for wire in endpoints)
                        assert not os.path.samestat(*(os.fstat(wire.fileno()) for wire in endpoints))
                        for wire in endpoints:
                            assert wire.recv(16) == b"fixture"
                        try:
                            client.take_repeat_sockets(workspace, deadline=deadline, into=files)
                        except operator["OperatorRefused"]:
                            pass
                        else:
                            raise AssertionError("replayed repeat loan")
                    assert all(wire.fileno() == -1 for wire in endpoints)
                assert client._wire.sock.fileno() == -1
                sys.exit(0)
            if mode == "extra-after-last":
                send = client._wire.send
                def extra(body):
                    send(body)
                    if body.startswith(operator["_MAGIC"] + operator["_LAST"]):
                        send(body)
                client._wire.send = extra
            client.crop(review, manager_url=manager, deadline=deadline)
            if mode == "success":
                assert client._wire.sock.fileno() == -1
except (operator["OperatorRefused"], OSError):
    sys.exit(19)
"""


def _scope(exercise, **kwargs):
    values = dict(
        browser="brave",
        owner_role="primary",
        uid=_UID,
        gid=_GID,
        boot=_BOOT,
        admission_sha256="1" * 64,
        exercise_sha256=exercise,
        launcher_sha256="2" * 64,
        store_sha256="3" * 64,
    )
    return operator.CaseScope(**(values | kwargs))


class ClosedRecords(unittest.TestCase):
    def test_v2_wire_rejects_unknown_flags_role_dependencies_and_duplicate_points(self):
        cls = operator.ManagerPrimaryPlanV2
        base = operator.ManagerPrimaryPlan._POINTS
        roles = operator._MANAGER_OPTIONAL
        points = tuple((i, i + 1) for i in range(len(base) + len(roles)))
        plan = cls("a" * 64, "b" * 64, points, optional=roles)
        wire = plan._pack()
        self.assertEqual(cls._unpack(wire).actions(), plan.actions())
        for invalid in (b"Z2" + wire[2:], wire[:2] + b"\xff" + wire[3:], wire[:-2]):
            with self.assertRaises(operator.OperatorRefused):
                cls._unpack(invalid)
        for partial in (
            ("storage-measure",),
            ("sessions-favorite",),
            ("sessions-inspect-tree",),
        ):
            with self.assertRaises(operator.OperatorRefused):
                cls(
                    "a" * 64,
                    "b" * 64,
                    points[: len(base) + len(partial)],
                    optional=partial,
                )
        with self.assertRaises(operator.OperatorRefused):
            cls("a" * 64, "b" * 64, (*points[:-1], points[-2]), optional=roles)

    @unittest.skipUnless(
        os.getuid() == os.getgid() == 0, "repeat sockets require a root creator"
    )
    def test_runner_keeps_repeat_sockets_owned_across_adoption(self):
        workspace = operator.RepeatWorkspace("4" * 32, "5" * 64, "6" * 64)
        for stage in ("after-receive", "during-actor", "during-operator", "success"):
            with self.subTest(stage=stage), ExitStack() as files:
                primary = object.__new__(operator.ExerciseOperator)
                primary._scope = _scope("a" * 64, slot="primary-pair")
                primary._supervisor = os.getpid()
                peer_a, source_a = socket.socketpair(type=socket.SOCK_SEQPACKET)
                peer_b, source_b = socket.socketpair(type=socket.SOCK_SEQPACKET)
                for wire in (peer_a, source_a, peer_b, source_b):
                    files.enter_context(wire)
                received = []

                def receive(selected, *, deadline, into):
                    self.assertIs(selected, workspace)
                    for wire in (source_a, source_b):
                        received.append(into.enter_context(wire.dup()))
                    if stage == "after-receive":
                        raise KeyboardInterrupt
                    return tuple(received)

                primary.take_repeat_sockets = receive
                deadline = monotonic() + 5
                scope = primary._scope
                case = SimpleNamespace(
                    name="brave",
                    uid=scope.uid,
                    gid=scope.gid,
                    admission_sha256=scope.admission_sha256,
                    launcher_sha256=scope.launcher_sha256,
                    store_sha256=scope.store_sha256,
                )
                context = runner._CaseExerciseContext(
                    Path(__file__),
                    "",
                    "",
                    os.getppid(),
                    (),
                    {},
                    scope.admission_sha256,
                    scope.launcher_sha256,
                    scope.boot,
                    None,
                    scope.store_sha256,
                    "",
                    None,
                    "brave",
                    files,
                    _operator_loan=SimpleNamespace(_supervisor=os.getpid(), _fd=None),
                    _source_inputs=SimpleNamespace(
                        exercise_sha256=scope.exercise_sha256
                    ),
                    _case_binding=case,
                    _deadline=deadline,
                )
                with (
                    patch.dict(sys.modules, {runner._EXERCISE_OPERATOR: operator}),
                    patch.object(
                        runner._CaseExerciseContext, "_adopt_xorg_actor"
                    ) as actor,
                    patch.object(operator.ExerciseOperator, "borrow") as borrow,
                ):
                    if stage == "during-actor":
                        actor.side_effect = KeyboardInterrupt
                    if stage == "during-operator":
                        borrow.side_effect = ValueError
                    before = set(os.listdir("/proc/self/fd"))
                    if stage == "success":
                        self.assertEqual(
                            context.take_studio_repeat(
                                primary, workspace, deadline=deadline
                            ),
                            (actor.return_value, borrow.return_value),
                        )
                        self.assertTrue(all(wire.fileno() >= 3 for wire in received))
                        files.close()
                        self.assertTrue(all(wire.fileno() == -1 for wire in received))
                    else:
                        error = (
                            runner.Refused
                            if stage == "during-operator"
                            else KeyboardInterrupt
                        )
                        with self.assertRaises(error):
                            context.take_studio_repeat(
                                primary, workspace, deadline=deadline
                            )
                        self.assertEqual(set(os.listdir("/proc/self/fd")), before)
                        self.assertTrue(all(wire.fileno() == -1 for wire in received))

    def test_caller_owns_both_rights_when_sigint_arrives_during_recvmsg(self):
        class InterruptedReceiver(socket.socket):
            def recvmsg(self, *args):
                packet = super().recvmsg(*args)
                signal.raise_signal(signal.SIGINT)
                return packet

        sender, raw = socket.socketpair(type=socket.SOCK_SEQPACKET)
        with sender, InterruptedReceiver(fileno=raw.detach()) as receiver:
            first, second = socket.socketpair(type=socket.SOCK_SEQPACKET)
            with first, second:
                receiver.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
                wire = operator._Wire(
                    receiver, peer_pid=os.getpid(), uid=os.getuid(), gid=os.getgid()
                )
                sender.sendmsg(
                    [operator._MAGIC + b"fixture"],
                    [
                        (
                            socket.SOL_SOCKET,
                            socket.SCM_RIGHTS,
                            operator._FD_PAIR.pack(
                                first.fileno(),
                                second.fileno(),
                            ),
                        )
                    ],
                )
                before = set(os.listdir("/proc/self/fd"))
                with self.assertRaises(KeyboardInterrupt), ExitStack() as files:
                    wire._receive(into=files)
                self.assertEqual(set(os.listdir("/proc/self/fd")), before)

    def test_malformed_first_right_does_not_leak_the_second(self):
        sender, receiver = socket.socketpair(type=socket.SOCK_SEQPACKET)
        with sender, receiver, open("/dev/null", "rb") as invalid:
            receiver.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            wire = operator._Wire(
                receiver, peer_pid=os.getpid(), uid=os.getuid(), gid=os.getgid()
            )
            sender.sendmsg(
                [operator._MAGIC + b"fixture"],
                [
                    (
                        socket.SOL_SOCKET,
                        socket.SCM_RIGHTS,
                        operator._FD_PAIR.pack(
                            invalid.fileno(),
                            sender.fileno(),
                        ),
                    )
                ],
            )
            before = set(os.listdir("/proc/self/fd"))
            with self.assertRaises(operator.OperatorRefused), ExitStack() as files:
                wire._receive(into=files)
            self.assertEqual(set(os.listdir("/proc/self/fd")), before)

    def test_invitation_is_canonical_loopback_and_has_no_secret_repr(self):
        invitation = operator.Invitation(_LINK)
        self.assertEqual(invitation.manager_url, _MANAGER)
        self.assertNotIn(_LINK, repr(invitation))
        for bad in (
            _LINK.replace("localhost", "example.invalid"),
            _LINK.replace("54321", "65536"),
            _LINK.replace("54321", "05432"),
            _LINK + "\n",
            _LINK[:-1] + "B",  # Noncanonical trailing base64 bits.
        ):
            with self.subTest(bad=bad), self.assertRaises(operator.OperatorRefused):
                operator.Invitation(bad)

    def test_primary_plan_has_only_fixed_actions_and_no_paths(self):
        points = tuple((20 + i, 30 + i) for i in range(12))
        plan = operator.PrimaryPlan("a" * 64, "b" * 64, points)
        self.assertEqual(plan, operator.PrimaryPlan._unpack(plan._pack()))
        self.assertEqual(
            [role for role, _ in plan.actions()],
            [
                "show-panels",
                "primary",
                "refresh-chat",
                "open-original",
                "primary_original_open_code",
                "check-original-turn",
                "return-chat",
                "refresh-chat",
            ],
        )
        for bad in (points[:-1], ((True, 31), *points[1:]), ((32768, 31), *points[1:])):
            with self.subTest(bad=bad), self.assertRaises(operator.OperatorRefused):
                operator.PrimaryPlan("a" * 64, "b" * 64, bad)

    def test_only_the_current_browser_role_and_exact_rectangles_are_admitted(self):
        review = operator.CropReview(_STAGE, _RECTS)
        self.assertEqual(operator.CropReview._unpack(review._pack()), review)
        for stage, rects in (
            (_STAGE, (_RECTS[0],) * 3),
            (_STAGE, ((True, 1, 3, 3), *_RECTS[1:])),
            (_STAGE, ((1, 1, 513, 1), *_RECTS[1:])),
            (_STAGE, ((1900, 1, 30, 1), *_RECTS[1:])),
            ((32768, 1), _RECTS),
        ):
            with self.assertRaises(operator.OperatorRefused):
                operator.CropReview(stage, rects)
        for changes in (
            {"browser": "conversion-decline"},
            {"owner_role": "repeat"},
            {"browser": "firefox", "owner_role": "repeat", "slot": "repeat"},
            {"uid": 0},
        ):
            with self.assertRaises(operator.OperatorRefused):
                _scope("4" * 64, **changes)
        choices = (
            _scope("4" * 64, slot="primary"),
            _scope("4" * 64),
            _scope("4" * 64, owner_role="repeat", slot="repeat"),
        )
        self.assertEqual(len({scope._binding() for scope in choices}), len(choices))


@unittest.skipUnless(
    os.getuid() == os.geteuid() == 0 and hasattr(os, "pidfd_open"),
    "kernel cross-account tests require a root test process",
)
class KernelChannel(unittest.TestCase):
    def setUp(self):
        self._stack = ExitStack()
        self.addCleanup(self._stack.close)
        self.scratch = Path(
            self._stack.enter_context(
                TemporaryDirectory(dir="/tmp", prefix="studio-operator-test-")
            )
        )
        self.scratch.chmod(0o755)
        self.module = self.scratch / "operator.py"
        self.module.write_bytes(Path(operator.__file__).read_bytes())
        self.module.chmod(0o444)
        self.exercise = self.scratch / "exercise.py"
        self.exercise.write_text(_CHILD)
        self.exercise.chmod(0o400)
        os.chown(self.exercise, _UID, _GID)
        self.scope = _scope(sha256(self.exercise.read_bytes()).hexdigest())
        self.process = None
        self._stack.enter_context(patch.object(operator, "_boot", return_value=_BOOT))
        # Rootless containers may lack CAP_SYS_PTRACE even in their isolated
        # user namespace. Keep kernel credentials, pidfd, status, argv, file
        # content, sessions and sockets real. Stub only inaccessible reads.
        self._stack.enter_context(
            patch.object(operator, "_domain", side_effect=self.domain)
        )
        original_stat = Path.stat

        def process_links(path, *args, **kwargs):
            try:
                return original_stat(path, *args, **kwargs)
            except PermissionError:
                if self.process is None:
                    raise
                if path == Path(f"/proc/{self.process.pid}/exe"):
                    return original_stat(Path(sys.executable).resolve(strict=True))
                if str(path) in {
                    f"/proc/{self.process.pid}/fd/{fd}" for fd in (0, 1, 2)
                }:
                    return os.stat("/dev/null")
                raise

        self._stack.enter_context(patch.object(Path, "stat", process_links))
        self.terminal = Mock()
        self.terminal.invitation.return_value = None
        self.terminal.crop.return_value = True
        self.terminal.prepare.return_value = True

    @staticmethod
    def domain(path):
        try:
            return tuple(
                operator._stamp((path / "ns" / name).stat())
                for name in operator._NAMESPACES
            )
        except PermissionError:
            return KernelChannel.domain(Path("/proc/self"))

    def launch(self, mode, *, scope=None, seconds=3, uid=_UID):
        deadline = monotonic() + seconds
        channel = self._stack.enter_context(
            operator.OperatorCase(scope or self.scope, deadline=deadline)
        )
        with channel.loan() as fd:
            argv = (
                str(Path(sys.executable).resolve(strict=True)),
                "-I",
                "-S",
                "-B",
                str(self.exercise),
                str(self.module),
                str(fd),
                mode,
                repr(deadline),
            )
            self.process = Popen(
                argv,
                user=uid,
                group=_GID,
                extra_groups=(),
                start_new_session=True,
                pass_fds=(fd,),
                stdin=DEVNULL,
                stdout=DEVNULL,
                stderr=DEVNULL,
                env={},
            )
            self.addCleanup(self.reap, self.process)
        pidfd = os.pidfd_open(self.process.pid)
        self.addCleanup(os.close, pidfd)
        return channel, operator.ExercisePeer(
            self.process.pid, pidfd, os.getpid(), argv
        )

    @staticmethod
    def reap(process):
        if process.poll() is None:
            process.terminate()
            process.wait(timeout=3)

    def test_exact_child_delivers_once_and_retires_before_capture(self):
        channel, peer = self.launch("success")
        self.assertTrue(channel.serve(peer, self.terminal, manager_url=_MANAGER))
        self.assertEqual(self.process.wait(timeout=3), 0)
        invitation, crop = self.terminal.mock_calls
        self.assertEqual(invitation.args, ("brave", "primary", _LINK))
        self.assertEqual(
            crop.args, ("brave", "primary_original_open_code", _STAGE, _RECTS)
        )
        self.assertLessEqual(invitation.kwargs["deadline"], channel._deadline)
        self.assertLessEqual(crop.kwargs["deadline"], channel._deadline)
        with self.assertRaises(operator.OperatorRefused):
            channel.serve(peer, self.terminal)
        with self.assertRaises(operator.OperatorRefused), channel.loan():
            self.fail("the spent channel approved another loan")

    def test_decline_is_not_a_crop_approval(self):
        channel, peer = self.launch("success")
        self.terminal.crop.return_value = False
        self.assertIs(channel.serve(peer, self.terminal), False)
        self.assertEqual(self.process.wait(timeout=3), 19)

    def test_primary_pair_shows_one_link_and_reviews_both_roles_before_retirement(self):
        plan = operator.PrimaryPlan(
            "a" * 64, "b" * 64, tuple((20 + i, 30 + i) for i in range(12))
        )
        scope = replace(self.scope, slot="primary-pair")
        for mode in ("pair-success", "pair-wrong-crop", "pair-decline-second"):
            with self.subTest(mode=mode):
                self.terminal.reset_mock()
                self.terminal.crop.side_effect = [True, mode != "pair-decline-second"]
                channel, peer = self.launch(mode, scope=scope)
                observed = []

                def action_ready(step):
                    self.assertEqual(
                        self.terminal.prepare.call_args.args,
                        ("brave", step, plan.point(step)),
                    )
                    observed.append(step)

                def serve():
                    return channel.serve(
                        peer,
                        self.terminal,
                        primary_plan=plan,
                        action_ready=action_ready,
                    )

                if mode == "pair-wrong-crop":
                    with self.assertRaises(operator.OperatorRefused):
                        serve()
                else:
                    self.assertIs(serve(), mode == "pair-success")
                self.assertEqual(
                    self.process.wait(timeout=3), 0 if mode == "pair-success" else 19
                )
                self.terminal.invitation.assert_called_once()
                self.assertEqual(
                    self.terminal.mock_calls[0].args, ("brave", "blank", None)
                )
                self.assertEqual(
                    [call.args[1] for call in self.terminal.crop.call_args_list],
                    ["primary"]
                    if mode == "pair-wrong-crop"
                    else [
                        "primary",
                        "primary_original_open_code",
                    ],
                )
                if mode != "pair-success":
                    self.assertFalse(
                        any(
                            call.args[1] == "close-browser"
                            for call in self.terminal.prepare.call_args_list
                        )
                    )
                self.assertEqual(
                    observed,
                    list(operator._PRIMARY_ACTIONS)[
                        : 8 if mode == "pair-success" else 6
                    ],
                )

    def test_brave_repeat_uses_distinct_scope_plan_invitation_and_one_crop(self):
        scope = replace(self.scope, slot="repeat-workflow", owner_role="repeat")
        with self.assertRaises(operator.OperatorRefused):
            replace(scope, browser="firefox")
        plan = operator.RepeatPlan("a" * 64, "b" * 64, ((20, 30),) * 12)
        channel, peer = self.launch("repeat-workflow", scope=scope)
        dispatched = []
        self.assertTrue(
            channel.serve(
                peer, self.terminal, repeat_plan=plan, action_ready=dispatched.append
            )
        )
        self.assertEqual(self.process.wait(timeout=3), 0)
        self.assertEqual(dispatched, list(operator._REPEAT_ACTIONS))
        self.terminal.invitation.assert_called_once()
        self.assertEqual(
            self.terminal.invitation.call_args.args[:2], ("brave", "repeat")
        )
        self.terminal.crop.assert_called_once()
        self.assertEqual(self.terminal.crop.call_args.args[:2], ("brave", "repeat"))

    def test_optional_storage_action_is_not_the_open_storage_action(self):
        scope = replace(self.scope, slot="primary-pair")
        cls = operator.StoragePrimaryPlan
        plan = cls(
            "a" * 64, "b" * 64, tuple((20 + i, 30 + i) for i in range(len(cls._POINTS)))
        )
        for mode in ("pair-storage", "pair-storage-skipped"):
            with self.subTest(mode=mode):
                channel, peer = self.launch(mode, scope=scope)
                observed = []

                def serve():
                    return channel.serve(
                        peer,
                        self.terminal,
                        primary_plan=plan,
                        action_ready=observed.append,
                    )

                if mode == "pair-storage":
                    self.assertTrue(serve())
                    self.assertEqual(
                        observed[-6:],
                        [
                            "manager-show-original",
                            "open-sessions",
                            "open-logs",
                            "open-storage",
                            "storage-refresh",
                            "open-terminals",
                        ],
                    )
                    self.assertEqual(self.process.wait(timeout=3), 0)
                else:
                    with self.assertRaises(operator.OperatorRefused):
                        serve()
                    self.assertEqual(observed[-1], "open-storage")
                    self.assertEqual(self.process.wait(timeout=3), 19)

    def test_v2_schedule_rejects_substituting_the_tree_slot_for_measurement(self):
        roles = operator._MANAGER_OPTIONAL
        cls = operator.ManagerPrimaryPlanV2
        plan = cls(
            "a" * 64,
            "b" * 64,
            tuple(
                (20 + i, 30 + i)
                for i in range(len(operator.ManagerPrimaryPlan._POINTS) + len(roles))
            ),
            optional=roles,
        )
        scope = replace(self.scope, slot="primary-pair")
        for mode in ("pair-manager-v2", "pair-manager-v2-wrong"):
            with self.subTest(mode=mode):
                channel, peer = self.launch(mode, scope=scope)
                observed = []

                def serve():
                    return channel.serve(
                        peer,
                        self.terminal,
                        primary_plan=plan,
                        action_ready=observed.append,
                    )

                if mode == "pair-manager-v2-wrong":
                    with self.assertRaises(operator.OperatorRefused):
                        serve()
                    self.assertEqual(observed[-1], "storage-refresh")
                    self.assertEqual(observed.count("sessions-inspect-tree"), 1)
                    self.assertEqual(self.process.wait(timeout=3), 19)
                else:
                    self.assertTrue(serve())
                    self.assertEqual(
                        observed[-10:],
                        [
                            "manager-show-original",
                            "open-sessions",
                            "sessions-refresh",
                            "sessions-favorite",
                            "sessions-inspect-tree",
                            "open-logs",
                            "open-storage",
                            "storage-refresh",
                            "storage-measure",
                            "open-terminals",
                        ],
                    )
                    self.assertEqual(self.process.wait(timeout=3), 0)

    def test_primary_lends_only_once_after_retirement_and_exact_scope(self):
        from contextlib import contextmanager

        workspace = operator.RepeatWorkspace("4" * 32, "5" * 64, "6" * 64)
        plan = operator.PrimaryPlan(
            "a" * 64, "b" * 64, tuple((20 + i, 30 + i) for i in range(12))
        )
        scope = replace(self.scope, slot="primary-pair")
        for mode in ("pair-loan", "pair-loan-wrong"):
            with self.subTest(mode=mode):
                seen = []
                channel, peer = self.launch(mode, scope=scope)

                def remember(selected):
                    self.assertEqual(selected, workspace)
                    seen.append(selected)

                @contextmanager
                def loan(selected):
                    self.assertIs(selected, seen[0])
                    self.assertEqual(
                        self.terminal.prepare.call_args.args[:2],
                        ("brave", "close-browser"),
                    )
                    seen.append("loan")
                    left, first = socket.socketpair(type=socket.SOCK_SEQPACKET)
                    right, second = socket.socketpair(type=socket.SOCK_SEQPACKET)
                    with left, right, first, second:
                        left.send(b"fixture")
                        right.send(b"fixture")
                        yield first.fileno(), second.fileno()

                def serve():
                    return channel.serve(
                        peer,
                        self.terminal,
                        primary_plan=plan,
                        repeat_handoff=(remember, loan),
                    )

                if mode == "pair-loan":
                    self.assertTrue(serve())
                    self.assertEqual(seen, [workspace, "loan"])
                    self.assertEqual(self.process.wait(timeout=3), 0)
                else:
                    with self.assertRaises(operator.OperatorRefused):
                        serve()
                    self.assertEqual(seen, [workspace])
                    self.assertEqual(self.process.wait(timeout=3), 19)

    def test_wrong_pidfd_does_not_reach_the_terminal(self):
        channel, peer = self.launch("success")
        wrong_pidfd = os.pidfd_open(os.getpid())
        self.addCleanup(os.close, wrong_pidfd)
        with self.assertRaisesRegex(operator.OperatorRefused, "peer-unverified"):
            channel.serve(replace(peer, pidfd=wrong_pidfd), self.terminal)
        self.terminal.invitation.assert_not_called()

    def test_nonoriginal_boot_never_provides_a_loan(self):
        with self.assertRaises(operator.OperatorRefused):
            operator.OperatorCase(
                replace(self.scope, boot=b"12345678-1234-1234-1234-123456789abc\n"),
                deadline=monotonic() + 1,
            )

    def test_exercise_in_another_domain_or_uid_is_not_admitted(self):
        channel, peer = self.launch("success")
        domain = operator._domain(Path("/proc/self"))
        with (
            patch.object(
                operator,
                "_domain",
                side_effect=lambda path: (
                    (("changed", 0),) if path == Path(f"/proc/{peer.pid}") else domain
                ),
            ),
            self.assertRaisesRegex(operator.OperatorRefused, "exercise-unverified"),
        ):
            channel.serve(peer, self.terminal)
        self.reap(self.process)
        channel, peer = self.launch("success", uid=_UID + 1)
        with self.assertRaisesRegex(operator.OperatorRefused, "exercise-unverified"):
            channel.serve(peer, self.terminal)
        self.terminal.invitation.assert_not_called()

    def test_different_exercise_bytes_or_launch_argv_refuse_before_display(self):
        channel, peer = self.launch("success")
        with self.assertRaisesRegex(operator.OperatorRefused, "exercise-unverified"):
            channel.serve(replace(peer, argv=(*peer.argv[:-1], "0")), self.terminal)
        self.reap(self.process)
        channel, peer = self.launch(
            "success", scope=replace(self.scope, exercise_sha256="4" * 64)
        )
        with self.assertRaisesRegex(operator.OperatorRefused, "exercise-unverified"):
            channel.serve(peer, self.terminal)
        self.terminal.invitation.assert_not_called()

    def test_forked_sender_is_not_the_admitted_exercise(self):
        channel, peer = self.launch("fork")
        with self.assertRaises(operator.OperatorRefused):
            channel.serve(peer, self.terminal)
        self.terminal.invitation.assert_not_called()

    def test_wrong_browser_scope_or_exact_manager_binding_never_displays(self):
        for mode, manager in (
            ("wrong-case", None),
            ("success", _MANAGER.replace("54321", "12345")),
        ):
            with self.subTest(mode=mode):
                channel, peer = self.launch(mode)
                with self.assertRaises(operator.OperatorRefused):
                    channel.serve(peer, self.terminal, manager_url=manager)
                self.reap(self.process)
                self.terminal.invitation.assert_not_called()

    def test_ancillary_fds_and_oversize_frames_are_refused(self):
        for mode in ("rights", "surplus"):
            with self.subTest(mode=mode):
                channel, peer = self.launch(mode)
                before = set(os.listdir("/proc/self/fd"))
                with self.assertRaises(operator.OperatorRefused):
                    channel.serve(peer, self.terminal)
                self.process.wait(timeout=3)
                self.assertLessEqual(set(os.listdir("/proc/self/fd")), before)
                self.terminal.invitation.assert_not_called()

    def test_repeated_invitation_and_another_manager_cannot_review(self):
        for mode in ("second-invitation", "wrong-origin"):
            with self.subTest(mode=mode):
                self.terminal.reset_mock()
                channel, peer = self.launch(mode)
                with self.assertRaises(operator.OperatorRefused):
                    channel.serve(peer, self.terminal)
                self.process.wait(timeout=3)
                self.terminal.invitation.assert_called_once()
                self.terminal.crop.assert_not_called()

    def test_unsolicited_frame_after_approval_prevents_retirement(self):
        channel, peer = self.launch("extra-after-last")
        with self.assertRaises(operator.OperatorRefused):
            channel.serve(peer, self.terminal)
        self.assertEqual(self.process.wait(timeout=3), 19)
        self.terminal.crop.assert_called_once()

    def test_wait_is_bounded_and_exited_peer_never_displays(self):
        for mode, seconds in (("stall", 0.35), ("exit", 3)):
            with self.subTest(mode=mode):
                channel, peer = self.launch(mode, seconds=seconds)
                with self.assertRaises(operator.OperatorRefused):
                    channel.serve(peer, self.terminal)
                self.terminal.invitation.assert_not_called()
                self.reap(self.process)

    def test_v3_primary_and_archive_plans_round_trip_without_breaking_v2(self):
        points = tuple(
            (30 + i * 2, 40 + i * 2)
            for i in range(len(operator.ManagerPrimaryPlanV3._V3_POINTS))
        )
        v3 = operator.ManagerPrimaryPlanV3(
            "a" * 64, "b" * 64, points, dock_size=(82, 25), fit_size=(92, 29)
        )
        unpacked = operator.ManagerPrimaryPlanV3._unpack(v3._pack())
        self.assertEqual(unpacked.points, v3.points)
        self.assertEqual(unpacked.dock_size, (82, 25))
        self.assertEqual(unpacked.fit_size, (92, 29))
        self.assertEqual(
            unpacked.point("primary-open-draft"), unpacked.point("open-original")
        )
        self.assertEqual(
            unpacked.point("primary-chat-for-send"), unpacked.point("return-chat")
        )
        self.assertEqual(unpacked.terminal_roles, operator._TERMINAL_ACTIONS)
        for cls in operator._ARCHIVE_PLANS:
            plan = cls(
                "a" * 64,
                "b" * 64,
                tuple((10 + i, 20 + i) for i in range(len(cls._POINTS))),
            )
            self.assertEqual(cls._unpack(plan._pack()).points, plan.points)


if __name__ == "__main__":
    unittest.main()
