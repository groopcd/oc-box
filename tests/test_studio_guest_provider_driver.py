"""Synthetic subprocess/pipe tests; no engine, sockets, or native state."""

import os
import select
import subprocess
import sys
from time import monotonic
import unittest
from unittest.mock import Mock, patch

import studio_guest_provider_driver as driver


_READY = b'{"protocol":"studio-guest-provider-v1","event":"ready","port":38971}\n'
_COMPLETE = (
    b'{"protocol":"studio-guest-provider-v1","event":"result","status":"complete",'
    b'"requests":1,"completed":1}\n'
)


class ProviderDriverTests(unittest.TestCase):
    def fixture_child(self, code, *, pass_fds=(), bufsize=0):
        child = subprocess.Popen(
            [sys.executable, "-I", "-S", "-B", "-c", "import os, sys\n" + code],
            env={},
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            bufsize=bufsize,
            pass_fds=pass_fds,
        )

        def cleanup():
            # Only these synthetic test processes may be force-reaped.
            if child.poll() is None:
                child.kill()
                child.wait(timeout=3)
            for pipe in (child.stdin, child.stdout):
                pipe.close()

        self.addCleanup(cleanup)
        return child

    def echo_turn(
        self, *, ready=_READY, result=_COMPLETE, exit_code=0, gate=None, eof=True
    ):
        # A nonempty control string is accepted here only if FINISH occurs
        # once and is immediately followed by EOF. Production never runs this.
        hold = (
            ""
            if gate is None
            else (("os.close(1)\n" if eof else "") + f"os.read({gate}, 1)\n")
        )
        return self.fixture_child(
            f"os.write(1, {ready!r})\n"
            "control = sys.stdin.buffer.read()\n"
            "if control == b'': sys.exit(7)\n"
            "if control != b'FINISH\\n': sys.exit(8)\n"
            f"os.write(1, {result!r})\n" + hold + f"sys.exit({exit_code})\n",
            pass_fds=() if gate is None else (gate,),
        )

    def bind(self, child, *, current=None, verify_send=None, seconds=3):
        return driver.GuestProviderDriver(
            child,
            deadline=monotonic() + seconds,
            current=(lambda deadline: True) if current is None else current,
            verify_send=(lambda deadline: True) if verify_send is None else verify_send,
        )

    def assert_reaped(self, child, status):
        self.assertEqual(child.returncode, status)
        self.assertTrue(child.stdin.closed and child.stdout.closed)
        with self.assertRaises(ChildProcessError):
            os.waitpid(child.pid, os.WNOHANG)

    def test_exact_ready_one_finish_exact_receipt_eof_and_kernel_reap(self):
        child = self.echo_turn()
        observed = Mock(return_value=True)
        use = self.bind(child, verify_send=observed)
        with use:
            self.assertEqual(use.ready(), 38971)
            observed.assert_not_called()
            use.finish()
            observed.assert_called_once()
            self.assertGreater(observed.call_args.args[0], monotonic())
            with self.assertRaises(driver.ProviderReceiptError):
                use.finish()
        self.assertTrue(use.cleanup_confirmed)
        self.assert_reaped(child, 0)

    def test_wrong_truncated_missing_and_duplicate_ready_never_send_finish(self):
        for ready in (
            _READY.replace(b"38971", b"38972"),
            _READY[:-1],
            b"",
            _READY * 2,
            _COMPLETE,
        ):
            with self.subTest(ready=ready):
                child = self.echo_turn(ready=ready)
                verify_send = Mock(return_value=True)
                use = self.bind(child, verify_send=verify_send, seconds=0.25)
                with self.assertRaisesRegex(driver.ProviderReceiptError, "readiness"):
                    with use:
                        use.ready()
                verify_send.assert_not_called()
                self.assertTrue(use.cleanup_confirmed)
                self.assert_reaped(child, 7)

    def test_unverified_send_or_observed_scope_loss_does_not_send_finish(self):
        for outcome in ("refusal", "truthy", "exception", "lost-scope"):
            with self.subTest(outcome=outcome):
                child = self.echo_turn()
                live = True

                def verify_send(deadline):
                    nonlocal live
                    if outcome == "exception":
                        raise RuntimeError("synthetic private data")
                    if outcome == "lost-scope":
                        live = False
                        return True
                    return 1 if outcome == "truthy" else False

                use = self.bind(
                    child, current=lambda deadline: live, verify_send=verify_send
                )
                with self.assertRaisesRegex(
                    driver.ProviderReceiptError, "completion"
                ) as error:
                    with use:
                        use.ready()
                        use.finish()
                self.assertNotIn("private data", str(error.exception))
                self.assertTrue(use.cleanup_confirmed)
                self.assert_reaped(child, 7)

    def test_premature_complete_during_verification_does_not_spend_finish(self):
        gate, release = os.pipe()
        try:
            child = self.fixture_child(
                f"os.write(1, {_READY!r})\n"
                f"os.read({gate}, 1)\n"
                f"os.write(1, {_COMPLETE!r})\n"
                "sys.exit(8 if sys.stdin.buffer.read() else 7)\n",
                pass_fds=(gate,),
            )

            def verify_send(deadline):
                os.write(release, b"x")
                readable, _, _ = select.select(
                    [child.stdout], [], [], max(0, deadline - monotonic())
                )
                self.assertTrue(readable)
                return True

            use = self.bind(child, verify_send=verify_send)
            with self.assertRaisesRegex(driver.ProviderReceiptError, "completion"):
                with use:
                    use.ready()
                    use.finish()
            self.assertTrue(use.cleanup_confirmed)
            self.assert_reaped(child, 7)
        finally:
            os.close(gate)
            os.close(release)

    def test_surplus_missing_truncated_or_nonzero_completion_refuses(self):
        for result, code in (
            (_COMPLETE * 2, 0),
            (_COMPLETE + b"\n", 0),
            (_COMPLETE[:-1], 0),
            (_COMPLETE.replace(b'requests":1', b'requests":true'), 0),
            (_COMPLETE.replace(b'"complete"', b'"incomplete"'), 0),
            (b"", 0),
            (_COMPLETE, 9),
        ):
            with self.subTest(result=result, code=code):
                child = self.echo_turn(result=result, exit_code=code)
                use = self.bind(child)
                with self.assertRaisesRegex(driver.ProviderReceiptError, "completion"):
                    with use:
                        use.ready()
                        use.finish()
                self.assertTrue(use.cleanup_confirmed)
                self.assert_reaped(child, code)

    def test_leaving_without_finish_is_not_a_pass_even_when_reaped(self):
        child = self.echo_turn()
        use = self.bind(child)
        with self.assertRaisesRegex(driver.ProviderReceiptError, "receipt"):
            with use:
                use.ready()
        self.assertTrue(use.cleanup_confirmed)
        self.assert_reaped(child, 7)

    def test_interruption_preserves_primary_error_and_cancels_without_finish(self):
        child = self.echo_turn()
        verify_send = Mock(side_effect=KeyboardInterrupt)
        use = self.bind(child, verify_send=verify_send)
        with self.assertRaises(KeyboardInterrupt):
            with use:
                use.ready()
                use.finish()
        self.assertTrue(use.cleanup_confirmed)
        self.assert_reaped(child, 7)

    def test_receipt_without_eof_or_clean_reap_stays_unconfirmed(self):
        for eof in (False, True):
            with self.subTest(eof=eof):
                gate, release = os.pipe()
                try:
                    child = self.echo_turn(gate=gate, eof=eof)
                    use = self.bind(child, seconds=0.35)
                    with (
                        patch.object(driver, "_CANCEL_SECONDS", 0.1),
                        self.assertRaisesRegex(
                            driver.ProviderReceiptError, "completion"
                        ),
                    ):
                        with use:
                            use.ready()
                            use.finish()
                    self.assertFalse(use.cleanup_confirmed)
                    self.assertIsNone(child.returncode)
                    self.assertFalse(
                        use.cancel()
                    )  # No retry or restart on uncertainty.
                finally:
                    os.close(gate)
                    os.close(release)
                self.assertEqual(child.wait(timeout=3), 0)

    def test_abandoned_or_absent_kernel_wait_is_not_clean_exit(self):
        child = self.echo_turn()
        use = self.bind(child)
        with (
            patch.object(driver, "_wait_exact_child", side_effect=ChildProcessError),
            self.assertRaisesRegex(driver.ProviderReceiptError, "completion"),
        ):
            with use:
                use.ready()
                use.finish()
        self.assertFalse(use.cleanup_confirmed)
        self.assertIsNone(child.returncode)
        self.assertEqual(child.wait(timeout=3), 0)

    def test_loss_of_fixture_scope_after_reap_does_not_confirm_receipt(self):
        child = self.echo_turn()
        use = self.bind(child, current=lambda deadline: child.returncode is None)
        with self.assertRaisesRegex(driver.ProviderReceiptError, "completion"):
            with use:
                use.ready()
                use.finish()
        self.assertTrue(use.cleanup_confirmed)
        self.assert_reaped(child, 0)

    def test_handoff_refuses_argv_and_buffered_child_pipes(self):
        with self.assertRaisesRegex(driver.ProviderReceiptError, "handoff"):
            self.bind(["not-an-executable"])
        child = self.fixture_child("sys.stdin.buffer.read()\n", bufsize=-1)
        with self.assertRaisesRegex(driver.ProviderReceiptError, "handoff"):
            self.bind(child)
        self.assertFalse(child.stdin.closed or child.stdout.closed)

    def test_pipe_replacement_is_neither_used_nor_closed(self):
        child = self.echo_turn()
        use = self.bind(child)
        original = child.stdin
        read_fd, write_fd = os.pipe()
        try:
            with os.fdopen(write_fd, "wb", buffering=0) as substitute:
                child.stdin = substitute
                try:
                    with self.assertRaisesRegex(
                        driver.ProviderReceiptError, "completion"
                    ):
                        with use:
                            use.ready()
                            use.finish()
                    self.assertFalse(use.cleanup_confirmed)
                    self.assertFalse(substitute.closed or original.closed)
                finally:
                    child.stdin = original
                os.set_blocking(read_fd, False)
                with self.assertRaises(BlockingIOError):
                    os.read(read_fd, 32)
        finally:
            os.close(read_fd)
        original.close()
        self.assertEqual(child.wait(timeout=3), 7)
