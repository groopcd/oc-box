"""Contained approval-carrier tests; no network-policy or Podman operations."""

from contextlib import ExitStack
import os
from pathlib import Path
import select
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic_ns
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import MagicMock, Mock, patch

from oc_box import studio_approval as protocol
from tools import run_studio_external_acceptance as runner
from tools.studio_installed_fixture import (
    case_worker_coordination as ordered,
    conversion_carrier as carrier,
    conversion_case as case,
    conversion_case_supervisor as supervisor,
    conversion_deployment as deployment,
    conversion_placement as placement,
    conversion_registry_link as link,
    conversion_registry_fence as registry,
    conversion_stage_egress as egress,
)


class CarrierTests(TestCase):
    def test_worker_marks_private_descriptors_cloexec_before_loading_runner(self):
        with ExitStack() as files:
            upstream = files.enter_context(socket.socket()).fileno()
            descriptors = []
            for _ in range(4):
                fd = os.open("/dev/null", os.O_RDONLY)
                os.set_inheritable(fd, True)
                descriptors.append(fd)
            words = (placement.CASE, *("x",) * 10, *placement.words_for(descriptors))
            with ordered._approval_exec(words, upstream) as (pinned, custody):
                self.assertEqual(pinned, tuple(descriptors))
                self.assertTrue(all(not os.get_inheritable(fd) for fd in pinned))
                self.assertEqual(runner._approval_words(words), (words[:-5], pinned))
                with (
                    self.assertRaises(runner.Refused),
                    runner._approval_child(
                        words, upstream, "runner", (pinned, custody)
                    ),
                ):
                    self.fail("a worker loan changed roles")
            for fd in descriptors:
                with self.assertRaises(OSError):
                    os.fstat(fd)

    def test_nursery_does_not_greet_wrong_case_aliased_socket_or_worker_namespace(self):
        ident = supervisor.CaseIdentity(
            b"b" * 16, "1" * 64, "2" * 64, "3" * 64, 21, 22, "4" * 64
        )
        scope = Path("/fixture/approval")
        for refusal in ("case", "alias", "net"):
            with self.subTest(refusal=refusal), ExitStack() as files:
                nursery = object.__new__(supervisor.Supervisor)
                nursery._used = False
                nursery.topology = link.Topology(
                    ident.boot, 0, 0, 0, 0, 0, 2, 3, "", "", "", 4, ""
                )
                nursery.runtime = Path("/fixture/a/r")
                nursery.store = (None,) * 3
                exercise = Mock()
                exercise._live.return_value = Path("/proc/123")
                ancestry = carrier._Ancestry(
                    (exercise,),
                    1,
                    scope,
                    (1, 2),
                    ident,
                    "conversion-decline" if refusal == "case" else placement.CASE,
                )
                (control, _), (approval, _) = supervisor._new_channels(files)
                if refusal == "alias":
                    approval = files.enter_context(control.dup())
                with (
                    patch.object(registry, "_require_verified_supervisor"),
                    patch.object(registry, "_require_guest_root"),
                    patch.object(link.Topology, "namespaces"),
                    patch.object(carrier._Ancestry, "current", return_value=True),
                    patch.object(egress, "_net_identity", return_value=(1, 2)),
                    patch.object(egress, "_network", return_value=(1, 3)),
                    patch.object(protocol, "boot_identity", return_value=ident.boot),
                    patch.object(protocol, "Wire") as wire,
                    self.assertRaises(supervisor.SupervisorRefused),
                ):
                    nursery.serve(
                        control,
                        approval,
                        ancestry=ancestry,
                        identity=ident,
                        deadline_ns=0,
                        scope=scope,
                    )
                wire.assert_not_called()

    def test_nursery_checks_ancestry_again_after_the_startup_handshake(self):
        ident = supervisor.CaseIdentity(
            b"b" * 16, "1" * 64, "2" * 64, "3" * 64, 21, 22, "4" * 64
        )
        scope = Path("/fixture/approval")
        deadline = monotonic_ns() + protocol.SECOND
        with ExitStack() as files:
            nursery = object.__new__(supervisor.Supervisor)
            nursery._used = False
            nursery.topology = link.Topology(
                ident.boot, 0, 0, 0, 0, 0, 2, 3, "", "", "", 4, ""
            )
            nursery.runtime = Path("/fixture/a/r")
            nursery.store = (None,) * 3
            exercise = Mock()
            exercise._live.return_value = Path("/proc/123")
            ancestry = carrier._Ancestry(
                (exercise,), 1, scope, (1, 2), ident, placement.CASE
            )
            (control, _), (approval, _) = supervisor._new_channels(files)
            with (
                patch.object(registry, "_require_verified_supervisor"),
                patch.object(registry, "_require_guest_root"),
                patch.object(link.Topology, "namespaces"),
                patch.object(carrier._Ancestry, "current", side_effect=(True, False)),
                patch.object(egress, "_net_identity", return_value=(1, 2)),
                patch.object(egress, "_network", return_value=(1, 2)),
                patch.object(protocol, "boot_identity", return_value=ident.boot),
                patch.object(protocol, "Wire") as wire,
                self.assertRaises(supervisor.SupervisorRefused),
            ):
                nursery.serve(
                    control,
                    approval,
                    ancestry=ancestry,
                    identity=ident,
                    deadline_ns=deadline,
                    scope=scope,
                )
            wire.return_value.server_start.assert_called_once_with(ident.boot, deadline)
            wire.return_value.send.assert_not_called()

    def test_owner_ack_is_provisional_until_approver_reap_and_scope_retirement(self):
        deadline = monotonic_ns() + 3 * protocol.SECOND
        for failure in ("deny-or-reap", "scope", "final-binding", None):
            with self.subTest(failure=failure):
                events = Mock()
                if failure == "deny-or-reap":
                    events.reap.side_effect = protocol.Unverified()
                if failure == "scope":
                    events.retire.side_effect = protocol.Unverified()
                events.recheck.return_value = failure != "final-binding"
                with patch.object(deployment.guest, "reap", events.reap):
                    args = dict(
                        retire_scope=events.retire, reviewed_guest=events.recheck
                    )
                    if failure is None:
                        result = deployment._complete(
                            7, b"provisional", deadline, **args
                        )
                        self.assertIs(type(result), deployment.CompletedApproval)
                        self.assertEqual(result.ordered_result, b"provisional")
                    else:
                        with self.assertRaises(protocol.Unverified):
                            deployment._complete(7, b"provisional", deadline, **args)
                expected = ["reap"]
                if failure != "deny-or-reap":
                    expected.append("retire")
                if failure in (None, "final-binding"):
                    expected.append("recheck")
                self.assertEqual([call[0] for call in events.mock_calls], expected)

    def test_approval_slot_is_final_and_unavailable_to_neighbor_cases(self):
        slot = placement.words_for((8, 9, 10, 11))
        words = (placement.CASE, "synthetic")
        self.assertEqual(
            placement.split_words((*words, *slot)), (words, (8, 9, 10, 11))
        )
        with self.assertRaises(placement.PlacementRefused):
            placement.open_role(words, role="worker", upstream_fd=18)
        for name in ("brave", "firefox", "conversion-decline"):
            self.assertEqual(placement.split_words((name,)), ((name,), None))
            with self.assertRaises(placement.PlacementRefused):
                placement.split_words((name, *slot))
        for invalid in (
            (*words, *slot, "unexpected"),
            (*words, *slot, *slot),
            (*words, *placement.words_for((8, 9, 9, 11))),
        ):
            with self.assertRaises(placement.PlacementRefused):
                placement.split_words(invalid)

    def test_exercise_take_closes_wrapper_copies_before_returning(self):
        with ExitStack() as files:
            channels = [files.enter_context(wire) for wire in socket.socketpair()]
            with ExitStack() as originals:
                fds = []
                for _ in range(4):
                    fd = os.dup(channels[1].fileno())
                    originals.callback(os.close, fd)
                    fds.append(fd)
                loan = object.__new__(placement.Loan)
                loan._fds = tuple(fds)
                loan._files = originals.pop_all()
                loan.role, loan.digest, loan.cutoff = "exercise", b"d" * 32, 19
                loan._spent = False
                files.enter_context(loan)
                with patch.object(placement.Loan, "check"):
                    passed, stamp, cutoff = loan.take_exercise()
                    for fd in passed:
                        files.callback(os.close, fd)
                    self.assertEqual((stamp, cutoff), (b"d" * 32, 19))
                    self.assertEqual(
                        [placement._stamp(os.fstat(fd)) for fd in passed],
                        [placement._stamp(os.fstat(channels[1].fileno()))] * 3,
                    )
                    for fd in fds:
                        with self.assertRaises(OSError):
                            os.fstat(fd)
                    self.assertTrue(loan._spent)

    def test_sealed_scope_binds_the_original_descriptor_tuple(self):
        if os.getuid() != 0:
            self.skipTest(
                "root-owned sealed receipt required; no privileges are acquired"
            )
        with ExitStack() as files:
            (_, control), (_, approval) = supervisor._new_channels(files)
            control.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 0)
            sdk = os.memfd_create("synthetic-sdk", os.MFD_CLOEXEC)
            files.callback(os.close, sdk)
            boot = b"b" * 16
            descriptors = (control.fileno(), approval.fileno(), sdk)
            certificate = placement.seal(
                digest=b"d" * 32,
                boot_id=boot,
                cutoff=monotonic_ns() + 2 * protocol.SECOND,
                carrier=os.getppid(),
                approver=os.getpid(),
                uid=123,
                gid=456,
                token=b"1" * 32,
                ifindex=2,
                namespace=(1, 2),
                cgroup=(3, 4),
                descriptors=tuple(placement._stamp(os.fstat(fd)) for fd in descriptors),
            )
            files.callback(os.close, certificate)
            other = os.memfd_create("other-sdk", os.MFD_CLOEXEC)
            files.callback(os.close, other)
            upstream = files.enter_context(socket.socket()).fileno()
            words = (placement.CASE, "123", "456", "2.0", boot.hex(), *("x",) * 6)
            for changed in (False, True):
                with self.subTest(changed=changed):
                    replacement = other if changed else sdk
                    inherited = tuple(
                        os.dup(fd)
                        for fd in (
                            control.fileno(),
                            approval.fileno(),
                            replacement,
                            certificate,
                        )
                    )
                    for fd in inherited:
                        os.set_inheritable(fd, True)
                    with patch.object(placement.Loan, "check", return_value=True):
                        if changed:
                            with self.assertRaises(placement.PlacementRefused):
                                placement.Loan.adopt(
                                    words,
                                    inherited,
                                    role="worker",
                                    upstream_fd=upstream,
                                )
                        else:
                            with placement.Loan.adopt(
                                words, inherited, role="worker", upstream_fd=upstream
                            ) as loan:
                                self.assertEqual(loan.digest, b"d" * 32)
                                self.assertTrue(
                                    all(not os.get_inheritable(fd) for fd in inherited)
                                )

    def test_real_arrival_keeps_unnamed_socket_for_the_root_greeting(self):
        if os.getuid() != 0:
            self.skipTest("root peer credentials required; no privileges are acquired")
        with ExitStack() as files:
            (root, receiving), (_, approval) = supervisor._new_channels(files)
            root.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            receiving.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 0)
            ident = SimpleNamespace(
                uid=os.getuid(),
                gid=os.getgid(),
                digest=lambda: b"s" * 32,
            )
            deadline = monotonic_ns() + 3 * protocol.SECOND
            child = os.fork()
            if child == 0:
                try:
                    with ExitStack() as custody:
                        case._announce(custody, receiving, approval, ident, deadline)
                        assert receiving.getsockname() == receiving.getpeername() == ""
                        assert receiving.recv(1) == b"V"
                    os._exit(0)
                except BaseException:
                    os._exit(1)
            try:
                self.assertEqual(select.select([root], [], [], 3)[0], [root])
                self.assertEqual(carrier._exercise_arrival(root, ident), child)
                self.assertEqual(root.getsockname(), "")
                receiving.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
                receiving.close()
                root.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 0)
                self.assertEqual(root.send(b"V"), 1)
            finally:
                self.assertEqual(os.waitpid(child, 0), (child, 0))

    def test_scope_identity_requires_both_exact_leaf_and_namespace(self):
        with TemporaryDirectory() as directory:
            proc = Path(directory)
            task = proc / "42"
            (task / "ns").mkdir(parents=True)
            current = task / "ns/net"
            current.touch()
            (task / "cgroup").write_bytes(b"0::/approval\n")
            net = placement._stamp(current.stat())
            placement.current_scope(42, proc / "approval", net, proc=proc)
            for name, identity in (("other", net), ("approval", (-1, -1))):
                with self.assertRaises(placement.PlacementRefused):
                    placement.current_scope(42, proc / name, identity, proc=proc)

    def test_pidfd_and_kernel_wait_are_required_for_success(self):
        with ExitStack() as files:
            proc = files.enter_context(subprocess.Popen(["/usr/bin/true"]))
            worker = carrier._Worker(None, None, (), lambda: None)
            worker.process = proc
            worker.pidfd = os.pidfd_open(proc.pid)
            worker._exec_verified = True
            files.callback(os.close, worker.pidfd)
            self.assertEqual(
                select.select([worker.pidfd], [], [], 3)[0], [worker.pidfd]
            )
            with self.assertRaises(protocol.Unverified):
                worker.require_reaped()
            proc.returncode = 0
            with self.assertRaises(protocol.Unverified):
                worker.require_reaped()  # An exited but unreaped process is insufficient.
            proc.returncode = None
            self.assertEqual(proc.wait(timeout=3), 0)
            worker.require_reaped()

    def test_fork_to_exec_timeout_keeps_exact_child_for_cleanup(self):
        bridge = SimpleNamespace(
            carrier=os.getpid(),
            plan=SimpleNamespace(batch=Path.cwd(), environment={}),
        )
        worker = carrier._Worker(bridge, None, (), lambda: None)

        def never_exec():
            signal.pause()

        import signal

        try:
            with self.assertRaises(protocol.Unverified):
                worker._fork_worker(
                    ("/usr/bin/false",),
                    never_exec,
                    (),
                    (),
                    monotonic_ns() + 200_000_000,
                )
            self.assertIsNotNone(worker.pidfd)
            self.assertFalse(worker._exec_verified)
        finally:
            worker.close()
        self.assertEqual(worker.process.returncode, -signal.SIGKILL)

    def test_pidfd_open_failure_never_releases_or_signals_the_forked_child(self):
        with TemporaryDirectory() as directory:
            batch = Path(directory)
            marker = batch / "placement-ran"
            worker = carrier._Worker(
                SimpleNamespace(
                    carrier=os.getpid(),
                    plan=SimpleNamespace(batch=batch, environment={}),
                ),
                None,
                (),
                lambda: None,
            )
            deadline = monotonic_ns() + 2 * protocol.SECOND
            with (
                patch.object(os, "pidfd_open", side_effect=OSError) as pidfd,
                patch.object(os, "kill") as numeric_signal,
                patch.object(carrier.signal, "pidfd_send_signal") as exact_signal,
            ):
                with self.assertRaises(protocol.Unverified):
                    worker._fork_worker(
                        ("/usr/bin/true",), marker.touch, (), (), deadline
                    )
                worker.close()
            pidfd.assert_called_once_with(worker.process.pid)
            numeric_signal.assert_not_called()
            exact_signal.assert_not_called()
            self.assertFalse(marker.exists())
            self.assertEqual(worker.process.returncode, 1)
            with self.assertRaises(ChildProcessError):
                os.waitpid(worker.process.pid, os.WNOHANG)

    def test_guardian_helper_never_runs_when_the_pidfd_cannot_be_opened(self):
        with TemporaryDirectory() as directory:
            marker = Path(directory) / "guardian-ran"
            with (
                patch.object(os, "pidfd_open", side_effect=OSError) as pidfd,
                patch.object(os, "kill") as numeric_signal,
                patch.object(carrier.signal, "pidfd_send_signal") as exact_signal,
                self.assertRaises(protocol.Unverified),
                carrier.guest.child(
                    marker.touch, deadline_ns=monotonic_ns() + 2 * protocol.SECOND
                ),
            ):
                self.fail("guardian entered without pidfd custody")
            child = pidfd.call_args.args[0]
            pidfd.assert_called_once()
            numeric_signal.assert_not_called()
            exact_signal.assert_not_called()
            self.assertFalse(marker.exists())
            with self.assertRaises(ChildProcessError):
                os.waitpid(child, os.WNOHANG)

    def test_child_refuses_grant_if_cutoff_expires_during_receipt(self):
        incoming, outgoing = MagicMock(), MagicMock()
        for stream in (incoming, outgoing):
            stream.__enter__.return_value = stream
        incoming.read.return_value = b"G"
        with (
            patch.object(carrier.guest.os, "pipe2", return_value=(10, 11)),
            patch.object(carrier.guest.os, "fdopen", side_effect=(incoming, outgoing)),
            patch.object(
                carrier.guest.select, "select", return_value=([incoming], [], [])
            ),
            patch.object(
                protocol.Wire, "remaining", side_effect=(1, protocol.Unverified())
            ) as remaining,
            carrier.guest.fork_gate(1) as (child_ready, _),
        ):
            with self.assertRaises(protocol.Unverified):
                child_ready()
        incoming.close.assert_called_once()
        incoming.read.assert_called_once_with(1)
        self.assertEqual(remaining.call_count, 2)

    def test_exact_ancestry_and_role_commands_are_checked_from_live_processes(self):
        with TemporaryDirectory() as directory, ExitStack() as files:
            batch = Path(directory)
            worker_path, runner_path, exercise = (
                batch / name for name in ("worker.py", "runner.py", "exercise.py")
            )
            interpreter = Path(sys.executable).resolve()
            xyz = "0" * 64
            uid, gid = os.getuid(), os.getgid()
            common = (
                placement.CASE,
                str(uid),
                str(gid),
                "5.0",
                "c5868682-1340-4b44-93e1-bcdd839bb8a2",
                xyz,
                xyz,
                xyz,
                "a" * 64,
                "b" * 64,
                "c" * 64,
                "--",
                "--r",
                "--",
                str(exercise),
                "--e",
            )
            identity = SimpleNamespace(
                uid=uid,
                gid=gid,
                admission="a" * 64,
                launcher="b" * 64,
                store="c" * 64,
                boot=bytes.fromhex(common[4].replace("-", "")),
            )
            plan = carrier.OrderedPlan(
                interpreter,
                worker_path,
                runner_path,
                xyz,
                ("--r",),
                (str(exercise), "--e"),
                common,
                batch,
                {},
            ).bind(batch, identity, deadline_ns=123 * protocol.SECOND)
            self.assertEqual(plan.common[3], "123.0")
            loans = (12, 13, 14, 15)
            launchers = (
                (worker_path, plan.argv("runner", 16, loans)),
                (runner_path, plan.argv("exercise", 17, loans)),
            )
            for script, argv in launchers:
                script.write_text(
                    "import subprocess\n"
                    f"raise SystemExit(subprocess.run({argv!r}, start_new_session=True).returncode)\n"
                )
            exercise.write_text(
                "import os, sys\nprint(os.getpid(), flush=True)\nsys.stdin.buffer.read(1)\n"
            )
            proc = files.enter_context(
                subprocess.Popen(
                    plan.argv("worker", 18, loans),
                    cwd=batch,
                    start_new_session=True,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                )
            )
            files.callback(proc.stdin.close)
            fd = os.pidfd_open(proc.pid)
            files.callback(os.close, fd)
            worker = egress.HeldProcess(proc.pid, fd)
            self.assertEqual(select.select([proc.stdout], [], [], 3)[0], [proc.stdout])
            pid = int(proc.stdout.readline())
            plan.verify(worker, "worker", loans, result_fd=18)
            root = os.getpid()
            with (
                patch.object(carrier.os, "getppid", return_value=root),
                patch.object(placement, "current_scope") as scope,
            ):
                chain = carrier._exercise_chain(
                    files,
                    plan,
                    identity,
                    worker,
                    pid,
                    batch / "approval",
                    (1, 2),
                    loans,
                )
                self.assertEqual(chain.exercise.pid, pid)
                self.assertTrue(chain.current())
                self.assertEqual(scope.call_count, 6)
                for wrong_pid, wrong_fds in ((proc.pid, loans), (pid, (9, *loans[1:]))):
                    with self.assertRaises((protocol.Unverified, ProcessLookupError)):
                        carrier._exercise_chain(
                            files,
                            plan,
                            identity,
                            worker,
                            wrong_pid,
                            batch / "approval",
                            (1, 2),
                            wrong_fds,
                        )
                with patch.object(
                    placement, "process_status", return_value={b"PPid": (root,)}
                ):
                    with self.assertRaises(protocol.Unverified):
                        chain.current()
            proc.stdin.close()
            self.assertEqual(proc.wait(timeout=3), 0)

    def test_unapproved_case_cannot_reach_the_approval_spawn(self):
        bridge = SimpleNamespace(identity=SimpleNamespace(uid=23, gid=24))
        worker = carrier._Worker(bridge, None, (), Mock())
        with (
            patch.object(carrier._Worker, "_fork_worker") as launch,
            self.assertRaises(protocol.Unverified),
        ):
            worker.spawn(SimpleNamespace(name="conversion-decline"), 8, 15)
        launch.assert_not_called()
