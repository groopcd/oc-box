"""Local synthetic children only; no native server, engine or network."""

import os
import select
import signal
import subprocess
import sys
from time import monotonic
import unittest
from unittest.mock import Mock, patch

from oc_box import opencode_v2_io as worker
from oc_box import web_studio_guest_native_retirement as retirement


_READY = b"synthetic-ready\n"
_PEEK = os.WEXITED | os.WNOHANG | os.WNOWAIT
Result = retirement.Retirement


@unittest.skipUnless(
    hasattr(os, "P_PIDFD") and hasattr(os, "pidfd_open"), "requires Linux pidfd wait"
)
class NativeRetirementTests(unittest.TestCase):
    def setUp(self):
        self.scope = ["synthetic original scope"]
        for owner, name in (
            (os, "kill"),
            (os, "killpg"),
            (signal, "pidfd_send_signal"),
            (subprocess.Popen, "kill"),
            (subprocess.Popen, "terminate"),
        ):
            if hasattr(owner, name):
                mock = patch.object(owner, name, side_effect=AssertionError("no force"))
                probe = mock.start()
                self.addCleanup(mock.stop)
                self.addCleanup(probe.assert_not_called)

    def native_child(self, *, code=0, hold=False, close_stdout=False, surplus=b""):
        gate, release = os.pipe() if hold else (None, None)
        try:
            program = (
                "import os, sys\n"
                f"os.write(1, {_READY!r})\n"
                "if sys.stdin.buffer.read(): sys.exit(99)\n"
                + ("os.close(1)\n" if close_stdout else "")
                + (f"os.read({gate}, 1)\n" if hold else "")
                + (f"os.write(1, {surplus!r})\n" if surplus else "")
                + f"sys.exit({code})\n"
            )
            child = subprocess.Popen(
                [sys.executable, "-I", "-S", "-B", "-c", program],
                env={},
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                bufsize=0,
                pass_fds=(gate,) if hold else (),
            )
        except BaseException:
            if hold:
                os.close(release)
            raise
        finally:
            if hold:
                os.close(gate)

        def finish_test_child():
            # This releases only the synthetic child. No second request or
            # result goes through the holder on fixture teardown.
            try:
                child.stdin.close()
            finally:
                if hold:
                    os.close(release)
            try:
                child.wait(timeout=3)
            finally:
                child.stdout.close()

        self.addCleanup(finish_test_child)
        self.assertTrue(select.select([child.stdout], [], [], 3)[0])
        self.assertEqual(os.read(child.stdout.fileno(), len(_READY)), _READY)
        return child

    def bind(self, child, *, current=None):
        held = retirement.GuestNativeRetirement(
            child,
            native_pid=child.pid,
            scope=self.scope,
            current=(lambda deadline: self.scope) if current is None else current,
        )
        self.addCleanup(os.close, held.pidfd)
        return held

    def assert_reaped(self, held, child, code):
        self.assertEqual(held.exit_code, code)
        self.assertEqual(child.returncode, code)
        with self.assertRaises(ChildProcessError):
            os.waitid(os.P_PIDFD, held.pidfd, _PEEK)

    def assert_held(self, held, child, *, input_closed):
        self.assertIs(held.input_closed, input_closed)
        self.assertIs(child.stdin.closed, input_closed)
        self.assertFalse(child.stdout.closed)
        self.assertIsNone(held.exit_code)
        self.assertIsNone(child.returncode)
        # Exact owner PID still exists and has not reported terminal status.
        self.assertIsNone(os.waitid(os.P_PIDFD, held.pidfd, _PEEK))

    def test_clean_zero_and_nonzero_require_real_exact_reap(self):
        for code, result in ((0, Result.CLEAN_REAP), (9, Result.NONZERO)):
            with self.subTest(code=code):
                child = self.native_child(code=code)
                current = Mock(return_value=self.scope)
                held = self.bind(child, current=current)
                deadline = monotonic() + 2
                self.assertIs(held.retire(deadline=deadline), result)
                self.assertTrue(held.input_closed)
                self.assertFalse(child.stdout.closed)
                self.assert_reaped(held, child, code)
                self.assertGreaterEqual(current.call_count, 4)
                self.assertTrue(
                    all(call.args == (deadline,) for call in current.call_args_list)
                )
                current.reset_mock()
                self.assertIs(held.retire(deadline=monotonic() + 2), result)
                current.assert_not_called()

    def test_timeout_preserves_alive_child_no_retry_or_reap(self):
        child = self.native_child(hold=True)
        current = Mock(return_value=self.scope)
        held = self.bind(child, current=current)
        self.assertIs(held.retire(deadline=monotonic() + 0.12), Result.TIMED_OUT)
        self.assert_held(held, child, input_closed=True)
        current.reset_mock()
        self.assertIs(held.retire(deadline=monotonic() + 2), Result.TIMED_OUT)
        current.assert_not_called()

    def test_strict_stdout_eof_without_a_kernel_exit_does_not_confirm(self):
        child = self.native_child(hold=True, close_stdout=True)
        held = self.bind(child)
        self.assertIs(held.retire(deadline=monotonic() + 0.25), Result.TIMED_OUT)
        self.assert_held(held, child, input_closed=True)
        output = select.poll()
        output.register(child.stdout.fileno(), select.POLLIN)
        self.assertEqual(list(dict(output.poll(1000)).values()), [select.POLLHUP])

    def test_wrong_native_pid_or_boolean_scope_does_not_acquire_original(self):
        child = self.native_child(hold=True)
        for pid, scope in ((child.pid + 1, self.scope), (child.pid, True)):
            with self.subTest(pid_matches=pid == child.pid):
                with self.assertRaisesRegex(ValueError, "could not be verified"):
                    retirement.GuestNativeRetirement(
                        child, native_pid=pid, scope=scope, current=lambda _: scope
                    )
                self.assertFalse(child.stdin.closed or child.stdout.closed)
                self.assertIsNone(os.waitid(os.P_PID, child.pid, _PEEK))

    def test_lost_caller_before_or_after_eof_preserves_original_child(self):
        for after in (False, True):
            with self.subTest(after=after):
                child = self.native_child(hold=True)
                caller_read, caller_write = os.pipe()
                caller = select.poll()
                caller.register(caller_read, select.POLLIN)

                def disconnect_caller():
                    nonlocal caller_write
                    if caller_write is not None:
                        os.close(caller_write)
                        caller_write = None

                def current(deadline):
                    if after and held.input_closed:
                        disconnect_caller()
                    events = caller.poll(0)
                    return None if events else self.scope

                try:
                    held = self.bind(child, current=current)
                    if not after:
                        disconnect_caller()
                    self.assertIs(
                        held.retire(deadline=monotonic() + 2), Result.SCOPE_LOST
                    )
                    self.assert_held(held, child, input_closed=after)
                finally:
                    disconnect_caller()
                    os.close(caller_read)

    def test_equal_but_foreign_scope_never_sends_eof(self):
        child = self.native_child(hold=True)
        held = self.bind(child, current=lambda deadline: list(self.scope))
        self.assertIs(held.retire(deadline=monotonic() + 2), Result.SCOPE_LOST)
        self.assert_held(held, child, input_closed=False)
        with self.assertRaisesRegex(ValueError, "could not be verified"):
            self.bind(child)
        self.assert_held(held, child, input_closed=False)

    def test_interrupt_after_input_close_retains_the_exact_unreaped_handles(self):
        child = self.native_child(hold=True)

        def current(deadline):
            if held.input_closed:
                raise KeyboardInterrupt
            return self.scope

        held = self.bind(child, current=current)
        self.assertIs(held.retire(deadline=monotonic() + 2), Result.UNCONFIRMED)
        self.assert_held(held, child, input_closed=True)

    def test_scope_loss_after_real_reap_does_not_promote_zero(self):
        child = self.native_child()
        current = Mock(return_value=self.scope)
        held = self.bind(child, current=current)
        consume = held._wait_event

        def lose_scope(*, peek):
            result = consume(peek=peek)
            if not peek:
                current.return_value = None
            return result

        with patch.object(held, "_wait_event", side_effect=lose_scope):
            self.assertIs(held.retire(deadline=monotonic() + 2), Result.SCOPE_LOST)
        self.assert_reaped(held, child, 0)
        self.assertFalse(child.stdout.closed)

    def test_missing_exact_wait_is_not_success_even_if_another_reaper_saw_zero(self):
        child = self.native_child()
        held = self.bind(child)
        original_waitid = os.waitid

        def reaped_elsewhere(kind, fd, options):
            value = original_waitid(kind, fd, options)
            if value is not None and options & os.WNOWAIT:
                gone = original_waitid(kind, fd, options & ~os.WNOWAIT)
                self.assertEqual(gone.si_status, 0)
            return value

        with patch.object(retirement.os, "waitid", side_effect=reaped_elsewhere):
            self.assertIs(held.retire(deadline=monotonic() + 2), Result.UNCONFIRMED)
        self.assertTrue(held.input_closed)
        self.assertIsNone(held.exit_code)
        self.assertIsNone(child.returncode)
        self.assertFalse(child.stdout.closed)

    def test_unexpected_post_eof_stdout_is_neither_read_nor_a_receipt(self):
        unexpected = b"synthetic surplus"
        child = self.native_child(surplus=unexpected)
        held = self.bind(child)
        self.assertIs(held.retire(deadline=monotonic() + 2), Result.UNCONFIRMED)
        self.assertTrue(held.input_closed)
        self.assertIsNone(held.exit_code)
        self.assertEqual(os.read(child.stdout.fileno(), len(unexpected)), unexpected)

    def test_substituted_pipe_is_not_closed_or_used(self):
        child = self.native_child(hold=True)
        held = self.bind(child)
        original = child.stdin
        read_fd, write_fd = os.pipe()
        try:
            with os.fdopen(write_fd, "wb", buffering=0) as substitute:
                with patch.object(child, "stdin", substitute):
                    self.assertIs(
                        held.retire(deadline=monotonic() + 2), Result.UNCONFIRMED
                    )
                    self.assertFalse(substitute.closed)
            self.assertIs(child.stdin, original)
            self.assert_held(held, child, input_closed=False)
        finally:
            os.close(read_fd)


class LegacyGuestContextHazardTests(unittest.TestCase):
    def test_interrupt_with_strict_reap_still_calls_force_and_discards_streams(self):
        child = Mock(pid=5101, returncode=None)
        child.poll.return_value = None
        request = Mock(return_value={"data": {"status": "completed"}})
        exit_info = {}

        def after_timeout(*args):
            if wait.call_count == 1:
                raise subprocess.TimeoutExpired("synthetic", 5)
            child.returncode = -signal.SIGKILL

        with (
            patch.dict(os.environ, {}, clear=True),
            patch.object(worker.secrets, "token_urlsafe", return_value="synthetic"),
            patch.object(worker.subprocess, "Popen", return_value=child),
            patch.object(
                worker.select, "select", return_value=([child.stdout], [], [])
            ),
            patch.object(worker.os, "read", return_value=b'{"url":"synthetic"}\n'),
            patch.object(worker, "endpoint_request", return_value=request),
            patch.object(
                worker, "_wait_exact_child", side_effect=after_timeout
            ) as wait,
            patch.object(worker.os, "killpg") as force,
            self.assertRaises(KeyboardInterrupt),
        ):
            with worker.server(
                "/synthetic/native", strict_reap=True, exit_info=exit_info
            ):
                raise KeyboardInterrupt
        child.stdin.close.assert_called_once()
        child.stdout.close.assert_called_once()
        force.assert_called_once_with(child.pid, signal.SIGKILL)
        self.assertEqual(exit_info, {"forced": True, "code": -signal.SIGKILL})
