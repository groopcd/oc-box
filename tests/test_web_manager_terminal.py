"""Host adapter contracts, using only mocks and a synthetic local PTY child."""

import os
import signal
import subprocess
import sys
import time
import unittest
from unittest.mock import Mock, call, patch

from oc_box import tui_backend
from oc_box import web_manager_terminal as terminal
from fixture_context import ContextTestCase


WORKSPACE = "a" * 32
SESSION = "ses_fixture"


def handle(close, *, session=SESSION, existing_only=True, command=None):
    return tui_backend.TerminalHandle(
        command if command is not None else ["synthetic-native-client"],
        {"SYNTHETIC_CLIENT_ENV": "fixture"},
        close,
        session,
        existing_only=existing_only,
    )


class ManagerTerminalTests(ContextTestCase):
    def setUp(self):
        self.release = Mock()
        self.attach = Mock(return_value=handle(self.release))
        self.current = Mock(return_value=True)
        self.bounded_pty = terminal._BoundedPTY
        self.transport = Mock(spec=self.bounded_pty())
        self.transport.state = "connected"
        self.transport.read.return_value = b""
        self.transport.send.return_value = True
        self.transport.cleanup_confirmed = True
        self.enter_context(
            patch.object(terminal, "_BoundedPTY", return_value=self.transport)
        )
        self.clock = Mock(return_value=100)
        self.enter_context(patch.object(terminal, "monotonic", self.clock))

    def manager(self, **kwargs):
        options = dict(approved=True, current=self.current, attach=self.attach)
        return terminal.ManagerTerminal(
            kwargs.pop("workspace", WORKSPACE),
            kwargs.pop("session", SESSION),
            **(options | kwargs),
        )

    def test_host_approval_and_exact_target_are_required_before_any_attach(self):
        for options, reason in (
            ({"approved": False}, "host-approval-required"),
            ({"approved": 1}, "host-approval-required"),
            ({"workspace": "/synthetic-project"}, "invalid-target"),
            ({"session": None}, "invalid-target"),
            ({"session": "ses_" + "x" * 200}, "invalid-target"),
            ({"session": "ses_../other"}, "invalid-target"),
        ):
            with (
                self.subTest(options=options),
                self.assertRaisesRegex(
                    terminal.ManagerTerminalError, "^" + reason + "$"
                ),
            ):
                self.manager(**options)
        self.attach.assert_not_called()
        self.transport.connect.assert_not_called()
        self.current.assert_not_called()

    def test_one_open_and_detach_only_local_without_sending_exit_or_output(self):
        client = self.manager()
        self.assertEqual(client.read(), "")
        self.assertFalse(client.send(b"pwd\r"))
        self.attach.assert_not_called()
        with self.assertRaisesRegex(terminal.ManagerTerminalError, "^invalid-size$"):
            client.open(columns=True)
        self.assertEqual(client.open(columns=92, rows=34).state, "local-client")
        self.assertEqual(client.open().state, "local-client")
        self.attach.assert_called_once_with(WORKSPACE, SESSION, existing_only=True)
        command, env = self.transport.connect.call_args.args
        self.assertIs(command, self.attach.return_value.command)
        self.assertIs(env, self.attach.return_value.environment)
        self.assertEqual(
            self.transport.connect.call_args.kwargs, {"columns": 92, "rows": 34}
        )
        self.assertIsNone(client.status.local_cleanup_confirmed)
        status = client.detach()
        self.assertEqual(status, terminal.TerminalStatus("retired", "detached", True))
        self.assertIs(client.detach(), status)
        self.assertIs(client.open(), status)
        self.assertFalse(client.send(b"exit\r"))
        self.transport.connect.assert_called_once()
        self.transport.send.assert_not_called()
        self.transport.disconnect.assert_called_once_with()
        self.release.assert_called_once_with()

    def test_closed_client_contract_releases_issued_handle_without_fallback(self):
        for value in (
            handle(self.release, session="ses_other"),
            handle(self.release, existing_only=False),
            handle(self.release, existing_only=1),
        ):
            with self.subTest(
                session=value.session_id, existing_only=value.existing_only
            ):
                self.attach.return_value = value
                self.attach.reset_mock()
                self.release.reset_mock()
                client = self.manager()
                self.assertEqual(client.open().reason, "client-contract")
                self.assertTrue(client.status.local_cleanup_confirmed)
                self.assertEqual(client.open().reason, "client-contract")
                self.release.assert_called_once_with()
                self.attach.assert_called_once_with(
                    WORKSPACE, SESSION, existing_only=True
                )
        self.transport.connect.assert_not_called()

    def test_legacy_callable_without_mode_never_retried_without_it(self):
        legacy_calls = Mock()

        def legacy_attach(workspace, session):
            legacy_calls(workspace, session)

        client = self.manager(attach=legacy_attach)
        self.assertEqual(client.open().reason, "workspace-validation")
        self.transport.connect.assert_not_called()
        self.release.assert_not_called()
        legacy_calls.assert_not_called()

    def test_no_attach_on_missing_authority_and_no_spawn_after_attach_loses_it(self):
        for unavailable in (False, None, 1, RuntimeError("PRIVATE_DIAGNOSTIC")):
            self.current = Mock(
                return_value=unavailable,
                side_effect=unavailable if isinstance(unavailable, Exception) else None,
            )
            client = self.manager()
            self.assertEqual(client.open().reason, "authorization-lost")
            self.assertTrue(client.status.local_cleanup_confirmed)
        self.attach.assert_not_called()
        self.current = Mock(side_effect=[True, False, True])
        client = self.manager()
        self.assertEqual(client.open().reason, "authorization-lost")
        self.assertEqual(client.open().reason, "authorization-lost")
        self.attach.assert_called_once_with(WORKSPACE, SESSION, existing_only=True)
        self.transport.connect.assert_not_called()
        self.release.assert_called_once_with()

    def test_revoke_mid_read_discards_output_and_retires_permanently(self):
        client = self.manager()
        client.open()

        def lose_authority(_):
            client.revoke()
            return b"PRIVATE_IN_FLIGHT_TERMINAL_BYTES"

        self.transport.read.side_effect = lose_authority
        self.assertEqual(client.read(), "")
        self.assertEqual(
            client.status,
            terminal.TerminalStatus("retired", "authorization-lost", True),
        )
        self.assertFalse(client.resize(100, 30))
        self.assertFalse(client.send(b"pwd\r"))
        self.transport.resize.assert_not_called()
        self.transport.send.assert_not_called()
        self.release.assert_called_once_with()

    def test_revoke_during_spawn_does_not_publish_a_usable_client(self):
        client = self.manager()
        self.transport.connect.side_effect = lambda *args, **kwargs: client.revoke()
        self.assertEqual(
            client.open(),
            terminal.TerminalStatus("retired", "authorization-lost", True),
        )
        self.transport.disconnect.assert_called_once_with()
        self.transport.read.assert_not_called()
        self.release.assert_called_once_with()

    def test_thirty_idle_minutes_end_the_client_and_only_input_restarts_them(self):
        client = self.manager()
        self.assertEqual(client.open().state, "local-client")
        self.clock.return_value += terminal.IDLE_SECONDS - 1
        self.assertFalse(client.expire_idle())
        self.assertTrue(client.send(b"\x03"))
        self.clock.return_value += terminal.IDLE_SECONDS - 1
        self.assertFalse(client.expire_idle())
        self.transport.read.return_value = b"output"
        client.read()
        client.resize(10, 10)
        self.assertFalse(client.expire_idle())
        self.clock.return_value += 1
        self.assertTrue(client.expire_idle())
        self.assertEqual(client.status.reason, "idle")
        self.assertEqual(client.open().reason, "idle")
        self.attach.assert_called_once_with(WORKSPACE, SESSION, existing_only=True)
        self.release.assert_called_once_with()

    def test_bounds_and_incremental_control_filter(self):
        client = self.manager()
        client.open()
        for value in (0, -1, True, 1.5, terminal.MAX_READ + 1):
            with self.assertRaisesRegex(
                terminal.ManagerTerminalError, "^invalid-read-limit$"
            ):
                client.read(value)
        self.transport.read.assert_not_called()
        self.transport.read.side_effect = [
            b"before\x1b]52;c;PRIVATE",
            b"_CLIPBOARD\x1b\\\x1bPPRIVATE\x1b",
            b"\\\x1b[34m" + "中".encode()[:2],
            "中".encode()[2:] + b"\x1b[0mafter",
        ]
        self.assertEqual(
            "".join(client.read(128) for _ in range(4)), "before\x1b[34m中\x1b[0mafter"
        )
        self.assertEqual(self.transport.read.call_args_list, [call(128)] * 4)
        for value in (
            None,
            "\x03",
            b"",
            bytearray(b"1"),
            b"x" * (terminal.MAX_WRITE + 1),
        ):
            self.assertFalse(client.send(value))
        for size in ((0, 5), (10, 0), (False, 1), (10, terminal.MAX_ROWS + 1)):
            self.assertFalse(client.resize(*size))
        self.transport.send.assert_not_called()
        self.transport.resize.assert_not_called()
        payload = b"\x03\x1b[A\r"
        self.transport.send.return_value = False
        self.assertFalse(client.send(payload))
        self.transport.send.assert_called_once_with(payload)
        self.assertTrue(client.resize(120, 35))
        self.transport.resize.assert_called_once_with(120, 35)
        self.assertEqual(client.status.state, "local-client")

    def test_fixed_failures_do_not_claim_verified_remote_or_local_cleanup(self):
        self.attach.side_effect = tui_backend.TerminalAttachmentError(
            "owner-unavailable"
        )
        client = self.manager()
        self.assertEqual(
            client.open(),
            terminal.TerminalStatus("retired", "owner-unavailable", False),
        )
        self.release.assert_not_called()
        self.attach.side_effect = None
        self.transport.connect.side_effect = terminal.tui_terminal.TerminalError(
            "PRIVATE LAUNCH ERROR"
        )
        self.release.side_effect = RuntimeError("PRIVATE LEASE ERROR")
        client = self.manager()
        self.assertEqual(
            client.open(), terminal.TerminalStatus("retired", "client-launch", False)
        )
        self.assertEqual(client.detach().reason, "client-launch")
        self.release.assert_called_once_with()

    def test_unreaped_local_client_has_finite_waits_and_still_releases_lease(self):
        with patch.object(terminal, "_BoundedPTY", self.bounded_pty):
            client = self.manager()
        # Exercise bounded disconnect without launching or signaling a child.
        client._status = terminal.TerminalStatus("local-client")
        client._release = self.release
        child = Mock(pid=99999, returncode=None)
        child.wait.side_effect = subprocess.TimeoutExpired("synthetic", 0.2)
        client._pty.process = child
        with patch.object(terminal.os, "killpg") as kill:
            self.assertEqual(
                client.detach(), terminal.TerminalStatus("retired", "detached", False)
            )
        self.assertEqual(
            kill.call_args_list,
            [call(99999, signal.SIGTERM), call(99999, signal.SIGKILL)],
        )
        self.assertEqual(
            child.wait.call_args_list, [call(timeout=terminal._REAP_WAIT)] * 2
        )
        self.release.assert_called_once_with()

    def test_already_reaped_leader_is_not_used_to_signal_a_process_group(self):
        transport = self.bounded_pty()
        child = Mock(pid=99999, returncode=0)
        transport.process = child
        with patch.object(terminal.os, "killpg") as kill:
            transport.disconnect()
        self.assertTrue(transport.cleanup_confirmed)
        kill.assert_not_called()
        child.wait.assert_not_called()

    def test_minted_status_requires_exact_passive_reap_and_fd_close(self):
        exit_zero = terminal.session_terminal.RESIDENT_MINTED_EXITED_ZERO
        for case, minted, state, code, close_error, expected in (
            ("exact", True, "exited", exit_zero, None, True),
            ("ordinary", False, "exited", exit_zero, None, False),
            ("withdrawn", True, "disconnected", exit_zero, None, False),
            ("bare zero", True, "exited", 0, None, False),
            ("podman error", True, "exited", 125, None, False),
            ("signal", True, "exited", -signal.SIGTERM, None, False),
            ("unclosed fd", True, "exited", exit_zero, OSError(), False),
        ):
            with self.subTest(case=case):
                transport = self.bounded_pty(minted=minted)
                child = Mock(returncode=code)
                child.wait.return_value = code
                transport.process, transport.fd = child, 321
                with (
                    patch.object(
                        terminal.os, "close", side_effect=close_error
                    ) as close,
                    patch.object(terminal.os, "killpg") as kill,
                ):
                    transport.disconnect(_state=state)
                    transport.disconnect()
                close.assert_called_once_with(321)
                child.wait.assert_called_once()
                kill.assert_not_called()
                self.assertIs(transport.native_exit_verified, expected)
                self.assertIs(transport.cleanup_confirmed, close_error is None)
                self.assertEqual(transport.returncode, code)
                self.assertIsNone(transport.process)

    def test_unreaped_minted_client_is_retained_without_signaling_or_retry(self):
        transport = self.bounded_pty(minted=True)
        child = Mock(returncode=None)
        child.wait.side_effect = subprocess.TimeoutExpired("synthetic", 0.2)
        transport.process = child
        with patch.object(terminal.os, "killpg") as kill:
            transport.disconnect(_state="exited")
            transport.disconnect()
        child.wait.assert_called_once_with(timeout=terminal._REAP_WAIT)
        kill.assert_not_called()
        self.assertIs(transport.process, child)
        self.assertIsNone(transport.returncode)
        self.assertFalse(transport.cleanup_confirmed)
        self.assertFalse(transport.native_exit_verified)


class SyntheticPTYTests(unittest.TestCase):
    def test_local_pty_resize_control_input_backpressure_and_revoke(self):
        child = """
import os, signal, time
assert os.isatty(0) and os.isatty(1)
assert 'SYNTHETIC_AMBIENT_ENV' not in os.environ
assert os.environ['SYNTHETIC_CLIENT_ENV'] == 'fixture'
os.write(2, b'PRIVATE_SYNTHETIC_STDERR')
def resized(*args):
    size = os.get_terminal_size(1)
    os.write(1, ('SIZE:%d:%d' % (size.columns, size.lines)).encode())
signal.signal(signal.SIGWINCH, resized)
resized()
os.write(1, b'\\x1b]52;c;PRIVATE_SYNTHETIC_CLIPBOARD\\x07READY')
os.write(1, os.read(0, 1).hex().encode())
while True:
    os.write(1, b'X' * 4096)
"""
        release = Mock()
        attach = Mock(
            return_value=handle(release, command=[sys.executable, "-u", "-c", child])
        )
        client = terminal.ManagerTerminal(
            WORKSPACE, SESSION, approved=True, current=lambda: True, attach=attach
        )
        self.addCleanup(client.detach)

        def collect(checkpoint):
            deadline = time.monotonic() + 4
            content = ""
            while time.monotonic() < deadline and len(content) < 64 * 1024:
                content += client.read(128)
                if checkpoint in content:
                    return content
                time.sleep(0.005)
            self.fail("Synthetic local client did not reach its checkpoint")

        with patch.dict(os.environ, {"SYNTHETIC_AMBIENT_ENV": "private"}):
            self.assertEqual(client.open(columns=90, rows=30).state, "local-client")
        output = collect("READY")
        self.assertEqual(output, "SIZE:90:30READY")
        self.assertTrue(client.resize(110, 40))
        self.assertIn("SIZE:110:40", collect("SIZE:110:40"))
        self.assertTrue(client.send(b"\x03"))
        self.assertIn("03", collect("03"))
        process, fd = client._pty.process, client._pty.fd
        client.revoke()  # No reads needed to let a backpressured child retire.
        self.assertEqual(
            client.check(),
            terminal.TerminalStatus("retired", "authorization-lost", True),
        )
        self.assertIsNotNone(process.returncode)
        with self.assertRaises(OSError):
            os.fstat(fd)
        self.assertEqual(client.read(), "")
        release.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
