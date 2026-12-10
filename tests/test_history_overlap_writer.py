"""Focused tests for the pinned audited host archive service."""

import contextlib
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

from oc_box import history_overlap_writer as writer
from oc_box import history_reader
from oc_box.runtime_safeguard import HostBinary


ARCHIVE_VERSION = "2.4.3"
SECRET = "synthetic-transcript-not-for-diagnostics"


def deadline():
    return time.monotonic() + 5


class WireTests(unittest.TestCase):
    def response(self, *, status=b"200 OK", headers=b"", body=b"{}", length=None):
        length = len(body) if length is None else length
        return (
            b"HTTP/1.1 " + status + b"\r\n"
            b"Content-Type: application/json\r\nConnection: close\r\n"
            b"Content-Length: "
            + str(length).encode()
            + b"\r\n"
            + headers
            + b"\r\n"
            + body
        )

    def decode(self, wire, **options):
        left, right = socket.socketpair()
        with left, right:
            right.sendall(wire)
            right.shutdown(socket.SHUT_WR)
            return writer._Exchange(
                left, 1234, "synthetic-password", deadline()
            ).receive(close=True, **options)

    def test_strict_http_response(self):
        self.assertEqual(self.decode(self.response())[::2], (200, {}))
        invalid = (
            self.response(
                status=b"302 Found", headers=b"Location: http://127.0.0.1:99/\r\n"
            ),
            self.response(headers=b"Content-Length: 2\r\n"),
            self.response(headers=b"Transfer-Encoding: chunked\r\n"),
            self.response(headers=b"Set-Cookie: token=unexpected\r\n"),
            self.response(body=b'{"data":1,"data":2}'),
            self.response(body=b'{"data":NaN}'),
            self.response(length=12),
            self.response(length=1),
            self.response() + b"x",
            self.response(headers=b"X-Long: " + b"a" * writer._MAX_HEADER + b"\r\n"),
        )
        for wire in invalid:
            with (
                self.subTest(wire_prefix=wire[:40]),
                self.assertRaises(writer.WriterRefusal),
            ):
                self.decode(wire)


class PinnedArchiveServiceTests(unittest.TestCase):
    def enter(self, manager):
        return self.stack.enter_context(manager)

    def setUp(self):
        verify_ready = writer._ready
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.enter(tempfile.TemporaryDirectory()))
        self.cwd = self.root / "controller"
        self.cwd.mkdir(mode=0o700)
        self.tmpdir = self.root / "tmp"
        self.tmpdir.mkdir(mode=0o700)
        self.env = history_reader.fence_environment(
            {
                "HOME": str(self.root / "home"),
                "XDG_DATA_HOME": str(self.root / "data"),
                "TMPDIR": str(self.tmpdir),
                "PATH": "/usr/bin:/bin",
                "LANG": "C.UTF-8",
            },
            version=ARCHIVE_VERSION,
        )
        self.host = HostBinary(10, (), history_reader._DISCONNECT_READER_243_DIGEST)
        self.child_factory = self.enter(patch.object(writer, "_Child", autospec=True))
        self.child = self.child_factory.return_value
        self.child.port.return_value = 1234
        self.child.retire.return_value = True
        self.child.process = Mock(pid=4321)
        self.child.own_socket.return_value = b"12345"
        self.ready = self.enter(
            patch.object(writer, "_ready", side_effect=verify_ready)
        )
        raw_socket = self.enter(patch.object(writer.socket, "socket"))
        self.stream = raw_socket.return_value.__enter__.return_value
        self.stream.getsockname.return_value = ("127.0.0.1", 4567)
        self.exchange = self.enter(
            patch.object(writer, "_Exchange", autospec=True)
        ).return_value
        self.exchange.port = self.child.port.return_value
        self.exchange.get.return_value = (
            401,
            {b"www-authenticate": b'Basic realm="Secure Area"'},
            {"_tag": "UnauthorizedError", "message": "Authentication required"},
        )
        self.identity = {
            "version": ARCHIVE_VERSION,
            "pid": self.child.process.pid,
            "hostname": socket.gethostname(),
            "urls": ["http://127.0.0.1:1234"],
            "paths": {"tmp": self.env["TMPDIR"] + "/opencode"},
            "capabilities": {"persistentPty": True},
        }
        self.exchange.get.side_effect = self.reply
        self.enter(patch.object(history_reader, "_check_system_config"))
        popen = self.enter(
            patch.object(subprocess, "Popen", side_effect=AssertionError("real launch"))
        )
        self.addCleanup(popen.assert_not_called)
        self.addCleanup(self.exchange.send.assert_not_called)

    def reply(self, path, *, authenticated=True):
        if path == "/api/info":
            if authenticated:
                return 200, {}, self.identity
            return self.exchange.get.return_value
        self.assertTrue(authenticated)
        self.assertEqual(path, "/api/experimental/migration/v1")
        return 200, {}, {"status": "completed"}

    def lease(self, *, host=None, env=None, gate=contextlib.nullcontext):
        return writer.pinned_archive_service(
            self.host if host is None else host,
            self.env if env is None else env,
            self.cwd,
            gate=gate,
            deadline=deadline(),
        )

    def test_yields_only_the_verified_endpoint_and_rechecks_before_retiring(self):
        gate = Mock(side_effect=contextlib.nullcontext)
        with self.lease(gate=gate) as connection:
            self.assertEqual(set(connection), {"url", "password"})
            self.assertEqual(connection["url"], "http://127.0.0.1:1234")
            host, child_env, cwd, *_ = self.child.start.call_args.args
            self.assertIs(host, self.host)
            self.assertEqual(cwd, str(self.cwd))
            self.assertEqual(
                child_env, {**self.env, "OPENCODE_PASSWORD": connection["password"]}
            )
            self.ready.assert_called_once()
            self.child.retire.assert_not_called()
        gate.assert_called_once_with()
        self.child.start.assert_called_once()
        self.assertEqual(self.ready.call_count, 2)
        self.child.retire.assert_called_once_with()

    def test_refuses_unowned_or_changed_listener_before_connecting(self):
        for startup in (True, False):
            with self.subTest(startup=startup):
                self.child.reset_mock()
                self.stream.reset_mock()
                self.child.own_socket.return_value = b"12345"
                self.child.own_socket.side_effect = (
                    writer.WriterRefusal("identity") if startup else None
                )
                with self.assertRaises(writer.WriterRefusal) as failure:
                    with self.lease():
                        if startup:
                            self.fail("yielded without owning the listener")
                        self.child.own_socket.return_value = b"54321"
                self.assertEqual(failure.exception.category, "identity")
                self.assertEqual(self.stream.connect.call_count, 0 if startup else 1)
                self.child.start.assert_called_once()
                self.child.retire.assert_called_once_with()

    def test_refuses_wrong_native_pid_before_or_after_the_action(self):
        for startup in (True, False):
            with self.subTest(startup=startup):
                self.child.reset_mock()
                self.identity["pid"] = 9999 if startup else self.child.process.pid
                with self.assertRaises(writer.WriterRefusal) as failure:
                    with self.lease():
                        if startup:
                            self.fail("yielded with the wrong native PID")
                        self.identity["pid"] = 9999
                self.assertEqual(failure.exception.category, "identity")
                self.assertFalse(failure.exception.history_destination_cleanup_failed)
                self.child.start.assert_called_once()
                self.child.retire.assert_called_once_with()

    def test_refuses_replaced_controller_before_reconnecting(self):
        with self.assertRaises(writer.WriterRefusal) as failure:
            with self.lease():
                self.cwd.rename(self.root / "previous-controller")
                self.cwd.mkdir(mode=0o700)
        self.assertEqual(failure.exception.category, "identity")
        self.stream.connect.assert_called_once_with(("127.0.0.1", 1234))
        self.child.retire.assert_called_once_with()

    def test_retirement_refusal_cannot_be_waived_by_a_completed_action(self):
        self.child.retire.return_value = False
        for cleanup_error in (None, OSError(SECRET)):
            with self.subTest(cleanup_error=type(cleanup_error)):
                self.child.retire.reset_mock()
                self.child.retire.side_effect = cleanup_error
                with self.assertRaises(writer.WriterRefusal) as failure:
                    with self.lease():
                        pass
                self.assertEqual(failure.exception.category, "cleanup")
                self.assertTrue(failure.exception.history_destination_cleanup_failed)
                self.assertNotIn(SECRET, str(failure.exception))
                self.child.retire.assert_called_once_with()

    def test_preserves_original_action_error_when_retirement_raises(self):
        for cleanup_error in (None, OSError(SECRET)):
            with self.subTest(cleanup_error=type(cleanup_error)):
                self.child.retire.reset_mock()
                self.child.retire.side_effect = cleanup_error
                original = RuntimeError("synthetic external command failure")
                with self.assertRaises(RuntimeError) as failure:
                    with self.lease():
                        raise original
                self.assertIs(failure.exception, original)
                self.assertIs(
                    getattr(original, "history_destination_cleanup_failed", False),
                    cleanup_error is not None,
                )
                self.child.retire.assert_called_once_with()

    def test_pinned_archive_service_supports_audited_250_and_blocks_cross_release_digest(
        self,
    ):
        host_250 = HostBinary(10, (), history_reader._DISCONNECT_READER_250_DIGEST)
        env_250 = history_reader.fence_environment(self.env, version="2.5.0")
        with self.assertRaises(writer.WriterRefusal) as mismatch:
            with writer.pinned_archive_service(
                host_250,
                env_250,
                self.cwd,
                gate=contextlib.nullcontext,
                deadline=deadline(),
                version="2.5.0",
            ):
                self.fail("yielded with 2.4.3 /api/info identity")
        self.assertEqual(mismatch.exception.category, "identity")
        self.child.retire.assert_called_once_with()

        self.child.reset_mock()
        self.identity["version"] = "2.5.0"
        with writer.pinned_archive_service(
            host_250,
            env_250,
            self.cwd,
            gate=contextlib.nullcontext,
            deadline=deadline(),
            version="2.5.0",
        ) as connection:
            self.assertEqual(connection["url"], "http://127.0.0.1:1234")
        self.child.start.assert_called_once()
        self.child.retire.assert_called_once_with()

        self.child.reset_mock()
        for host, env, release, category in (
            (self.host, env_250, "2.5.0", "unsupported"),
            (host_250, self.env, "2.4.3", "unsupported"),
            (host_250, env_250, "2.5.1", "unsupported"),
            (host_250, {**env_250, "OPENCODE_FLAGS": "-machines"}, "2.5.0", "binding"),
        ):
            with (
                self.subTest(release=release, category=category),
                self.assertRaises(writer.WriterRefusal) as failure,
            ):
                with writer.pinned_archive_service(
                    host,
                    env,
                    self.cwd,
                    gate=contextlib.nullcontext,
                    deadline=deadline(),
                    version=release,
                ):
                    self.fail("yielded after refusal")
            self.assertEqual(failure.exception.category, category)
        self.child.start.assert_not_called()

    def test_refusal_does_not_start_an_alternate_child(self):
        for options, category in (
            ({"host": HostBinary(10, (), "0" * 64)}, "unsupported"),
            ({"env": {**self.env, "OPENCODE_PASSWORD": SECRET}}, "binding"),
            ({"gate": Mock(side_effect=ValueError(SECRET))}, "admission"),
        ):
            with self.subTest(category=category):
                with self.assertRaises(writer.WriterRefusal) as failure:
                    with self.lease(**options):
                        self.fail("yielded after a refusal")
                self.assertEqual(failure.exception.category, category)
                self.assertNotIn(SECRET, str(failure.exception))
        self.child.start.assert_not_called()
        self.stream.connect.assert_not_called()

    def test_deferred_retirement_interrupt_preserves_action_cleanup_uncertainty(self):
        timeout = subprocess.TimeoutExpired("synthetic", 1)
        timeout.history_local_cleanup_failed = True

        def retire():
            signal.raise_signal(signal.SIGINT)
            return True

        self.child.retire.side_effect = retire
        wrapped = RuntimeError("synthetic external command failure")
        wrapped.__cause__ = timeout
        first_interrupt = KeyboardInterrupt()
        first_interrupt.history_local_cleanup_failed = True
        for original in (wrapped, first_interrupt):
            with self.subTest(original=type(original)):
                interrupted = KeyboardInterrupt()

                def interrupt(_signal, _frame):
                    raise interrupted

                self.child.retire.reset_mock()
                previous = signal.signal(signal.SIGINT, interrupt)
                try:
                    with self.assertRaises(KeyboardInterrupt) as failure:
                        with self.lease():
                            raise original
                finally:
                    signal.signal(signal.SIGINT, previous)
                self.assertIs(failure.exception, interrupted)
                self.assertTrue(interrupted.history_local_cleanup_failed)
                self.assertFalse(
                    getattr(interrupted, "history_destination_cleanup_failed", False)
                )
                self.child.retire.assert_called_once_with()


class ChildRetirementTests(unittest.TestCase):
    def start(self, code):
        child = writer._Child()
        child.process = subprocess.Popen(
            [sys.executable, "-IBS", "-c", code],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env={},
            start_new_session=True,
        )
        child.pidfd = os.pidfd_open(child.process.pid)
        os.set_blocking(child.process.stdout.fileno(), False)
        self.addCleanup(
            lambda: child.retire() if child.process.returncode is None else None
        )
        return child

    def test_requires_direct_wait_and_clean_eof(self):
        for code, expected, status in (
            ("import sys; sys.stdin.read()", True, 0),
            ("import sys; sys.stdin.read(); print('extra')", False, 0),
            ("import sys; sys.stdin.read(); sys.exit(3)", False, 3),
            ("import time; time.sleep(120)", False, -signal.SIGKILL),
        ):
            with self.subTest(expected=expected, status=status):
                child = self.start(code)
                with patch.object(writer, "_EOF_GRACE", 0.3):
                    self.assertIs(child.retire(), expected)
                self.assertEqual(child.process.returncode, status)
                with self.assertRaises(ChildProcessError):
                    os.waitpid(child.process.pid, os.WNOHANG)


if __name__ == "__main__":
    unittest.main()
