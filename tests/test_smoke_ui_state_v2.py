from contextlib import ExitStack
import signal
import unittest
from unittest.mock import Mock, patch

import smoke_ui_state_v2 as smoke


class NativeClientCloseTests(unittest.TestCase):
    def setUp(self):
        patches = ExitStack()
        self.addCleanup(patches.close)
        self.system = patches.enter_context(patch.object(smoke, "os"))
        self.clock = patches.enter_context(patch.object(smoke, "time"))
        self.clock.monotonic.return_value = 0

        self.client = smoke.Client.__new__(smoke.Client)
        self.client.process = Mock(pid=42)
        self.client.process.wait.return_value = 0
        self.client.master = 17
        self.client.reset_terminal()
        self.client.watch()
        self.client.feed(b"synthetic output")
        self.client.native = object()
        self.client.control = Mock()
        self.client.drain = Mock()

    def test_clean_exit_between_readiness_polls(self):
        # The old readiness predicate sees None, then its liveness check
        # sees 0 and raises even though the child exited normally.
        self.client.process.poll.side_effect = [None, None, 0, 0]

        self.client.close()

        self.client.control.assert_called_once_with(self.client.native, "exit")
        self.client.drain.assert_called_once_with(0.05)
        self.system.killpg.assert_not_called()
        self.system.close.assert_called_once_with(self.client.master)
        self.assertEqual("".join(map("".join, self.client.cells)).strip(), "")

    def test_nonzero_exit_fails_without_forced_cleanup(self):
        self.client.process.poll.side_effect = [None, 3, 3]
        self.client.process.wait.return_value = 3

        with self.assertRaisesRegex(smoke.Failure, "native-client-clean-exit"):
            self.client.close()

        self.system.killpg.assert_not_called()

    def test_timeout_fails_even_if_cleanup_exits_zero(self):
        self.client.process.poll.return_value = None
        self.clock.monotonic.side_effect = [0, 7.96875, 8]

        with self.assertRaisesRegex(smoke.Failure, "native-client-exit-timeout"):
            self.client.close()

        self.client.drain.assert_called_once_with(0.03125)
        self.system.killpg.assert_called_once_with(42, signal.SIGTERM)
        self.client.process.wait.assert_called_once_with(timeout=5)
