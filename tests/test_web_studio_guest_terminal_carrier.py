"""Real child pidfd and pipe checks, independent of the sibling placement probe."""

from contextlib import contextmanager, ExitStack
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from oc_box import web_studio_guest_terminal_carrier as carrier


_CHILD = (
    "import os; assert os.read(0, 1) == b'X'; os.write(1, b'receipt'); os._exit(23)"
)


class ParkedSupervisorTests(unittest.TestCase):
    @contextmanager
    def original(self):
        with ExitStack() as resources:
            root = Path(resources.enter_context(TemporaryDirectory()))
            (root / "etc").mkdir()
            engine = object.__new__(carrier.authority._EnginePlacement)
            engine._root = carrier.authority._open(resources, root, carrier._DIR)
            engine._init = SimpleNamespace(
                _directory=carrier.authority._open(
                    resources, f"/proc/{os.getpid()}", carrier._DIR
                )
            )
            resources.enter_context(
                patch.object(
                    carrier.authority._EnginePlacement,
                    "check",
                    return_value=carrier.authority.UserNamespaceFit(True, True),
                )
            )
            yield root, engine

    @contextmanager
    def child(self, *, park=True):
        with ExitStack() as resources:
            _, engine = resources.enter_context(self.original())
            policy = resources.enter_context(
                carrier.pin_original_system_policy(engine, deadline=monotonic() + 3)
            )
            stderr = os.memfd_create("fixture-prepared-errors", os.MFD_CLOEXEC)
            resources.callback(os.close, stderr)
            os.fchmod(stderr, 0o600)
            child = resources.enter_context(
                subprocess.Popen(
                    (sys.executable, "-I", "-S", "-B", "-c", _CHILD),
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=stderr,
                    env={},
                    bufsize=0,
                )
            )
            pidfd = os.pidfd_open(child.pid)
            resources.callback(os.close, pidfd)
            placement = object.__new__(carrier.authority._SiblingPlacement)
            placement._engine = engine
            placement._pid, placement._pidfd = child.pid, pidfd
            placement._task = carrier.authority._open(
                resources, f"/proc/{child.pid}", carrier._DIR
            )

            def finish():
                if child.poll() is None:
                    signal.pidfd_send_signal(pidfd, signal.SIGCONT)
                    child.stdin.write(b"X")
                    self.assertEqual(child.wait(timeout=3), 23)

            resources.callback(finish)
            if park:
                signal.pidfd_send_signal(pidfd, signal.SIGSTOP)
                deadline = monotonic() + 3
                while os.waitid(os.P_PIDFD, pidfd, carrier._STOP) is None:
                    self.assertLess(monotonic(), deadline)
                    sleep(0.01)
            # Namespace/cgroup validation is exercised separately. Do not
            # replace the kernel stop, pidfd, stdio, or private stderr checks.
            resources.enter_context(
                patch.object(
                    carrier.authority._SiblingPlacement, "check", return_value=placement
                )
            )
            yield child, placement, policy, stderr

    def test_holds_original_wait_until_actual_stdout_eof(self):
        with self.child() as (child, placement, policy, stderr):
            deadline = monotonic() + 3
            with carrier.pin_parked_supervisor(
                placement, policy, child.stdin, child.stdout, stderr, deadline=deadline
            ) as held:
                identity = held.check_parked(deadline=deadline)
                self.assertEqual(identity.pid, child.pid)
                self.assertGreater(identity.start_ticks, 0)
                self.assertIs(held.check_parked(deadline=deadline), identity)
                self.assertIsNone(held.observe_exit(deadline=deadline))
                signal.pidfd_send_signal(placement._pidfd, signal.SIGCONT)
                child.stdin.write(b"X")
                self.assertTrue(select.select([placement._pidfd], [], [], 2)[0])
                self.assertEqual(held.observe_exit(deadline=deadline), 23)
                with self.assertRaises(carrier.authority.TerminalAuthorityError):
                    held.reap_after_eof(deadline=deadline)
                self.assertEqual(child.stdout.read(7), b"receipt")
                self.assertEqual(held.reap_after_eof(deadline=deadline), 23)
                child.returncode = 23  # The test holder already performed the wait.
                with self.assertRaises(ChildProcessError):
                    os.waitid(os.P_PIDFD, placement._pidfd, os.WEXITED | os.WNOHANG)

    def test_foreign_pipe_refuses_and_spends_the_engine_custody_attempt(self):
        with self.child() as (child, placement, policy, stderr):
            reader, writer = os.pipe()
            try:
                with os.fdopen(reader, "rb", buffering=0) as pipe:
                    for stdout in (pipe, child.stdout):
                        with self.assertRaises(
                            carrier.authority.TerminalAuthorityError
                        ):
                            with carrier.pin_parked_supervisor(
                                placement,
                                policy,
                                child.stdin,
                                stdout,
                                stderr,
                                deadline=monotonic() + 3,
                            ):
                                self.fail("foreign or replayed custody")
            finally:
                os.close(writer)
            self.assertFalse(child.stdin.closed or child.stdout.closed)
            self.assertEqual(
                os.waitid(os.P_PIDFD, placement._pidfd, carrier._STOP).si_status,
                signal.SIGSTOP,
            )

    def test_live_child_without_a_positive_kernel_stop_is_not_parked(self):
        with self.child(park=False) as (child, placement, policy, stderr):
            with self.assertRaises(carrier.authority.TerminalAuthorityError):
                with carrier.pin_parked_supervisor(
                    placement,
                    policy,
                    child.stdin,
                    child.stdout,
                    stderr,
                    deadline=monotonic() + 3,
                ):
                    self.fail("child was not parked")
            self.assertFalse(child.stdin.closed or child.stdout.closed)

    def test_original_policy_pin_refuses_new_policy_and_cannot_be_rebased(self):
        with self.original() as (root, engine):
            config = root / "etc/opencode"
            deadline = monotonic() + 3
            with carrier.pin_original_system_policy(engine, deadline=deadline) as held:
                self.assertIs(held.check(deadline=deadline), held)
                config.mkdir()
                managed = config / "opencode.json"
                managed.write_text("{}", encoding="ascii")
                with self.assertRaises(carrier.authority.TerminalAuthorityError):
                    held.check(deadline=deadline)
                managed.unlink()
                config.rmdir()
                with self.assertRaises(carrier.authority.TerminalAuthorityError):
                    held.check(deadline=deadline)
            config.mkdir()
            (config / "opencode.json").write_text("{}", encoding="ascii")
            with self.assertRaises(carrier.authority.TerminalAuthorityError):
                with carrier.pin_original_system_policy(engine, deadline=deadline):
                    self.fail("managed configuration was ignored")

    def test_original_policy_refuses_a_dangling_managed_config_symlink(self):
        with self.original() as (root, engine):
            (root / "etc/opencode").symlink_to("missing", target_is_directory=True)
            with self.assertRaises(carrier.authority.TerminalAuthorityError):
                with carrier.pin_original_system_policy(
                    engine, deadline=monotonic() + 3
                ):
                    self.fail("a dangling managed config link was treated as absent")
