"""Synthetic retained native children; authenticated wire replies are injected."""

import base64
from contextlib import ExitStack
from itertools import repeat
import json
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
from unittest.mock import Mock, patch

from oc_box import web_studio_guest_durable_fence as fence, workspace_control
from oc_box import web_studio_guest_native_control as control
from oc_box import web_studio_guest_native_entry as entry
from oc_box import web_studio_guest_native_host as host
from oc_box import web_studio_guest_native_retirement as retirement
from oc_box import web_studio_guest_native_startup as startup
from test_web_studio_guest_durable_fence import _lock


_URL = "http://127.0.0.1:23456"
_LINE = b'{"url":"http://127.0.0.1:23456"}\n'
_PASSWORD = "a" * 42 + "A"
_AUTH = "Basic " + base64.b64encode(("opencode:" + _PASSWORD).encode()).decode()
_PEEK = os.WEXITED | os.WNOHANG | os.WNOWAIT
Result = startup.Startup


def _reply(status, payload):
    data = json.dumps(payload).encode()
    return (
        status,
        {
            "content-type": ["application/json"],
            "content-length": [str(len(data))],
        },
        data,
    )


class _ResidentNativeFixture(unittest.TestCase):
    def setUp(self):
        private = TemporaryDirectory(prefix="studio-native-startup-unit-")
        self.addCleanup(private.cleanup)
        self.root = Path(private.name)
        self.scope = object()
        self.counter = 0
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

    def private_stderr(self):
        fd = os.memfd_create("studio-startup-unit-errors", os.MFD_CLOEXEC)
        self.addCleanup(os.close, fd)
        os.fchmod(fd, 0o600)
        return fd

    def launch(
        self,
        *,
        line=_LINE,
        exit_code=None,
        eof_code=0,
        hold_eof=False,
        request=None,
        receipt=b"",
    ):
        self.counter += 1
        binary = self.root / f"synthetic-native-{self.counter}"
        gate, release = os.pipe() if hold_eof else (None, None)
        if request is not None:
            action = (
                f"if sys.stdin.buffer.read({len(request)}) != {request!r}: sys.exit(99)\n"
                f"os.write(1, {receipt!r})\n"
            )
        elif exit_code is None:
            action = (
                "if sys.stdin.buffer.read(): sys.exit(99)\n"
                + (f"os.read({gate}, 1)\n" if hold_eof else "")
                + f"sys.exit({eof_code})\n"
            )
        else:
            action = f"sys.exit({exit_code})\n"
        binary.write_text(
            f"#!{sys.executable}\n"
            "import os, sys\n"
            "assert sys.argv[1:] == ['serve', '--stdio', '--port', '0']\n"
            "os.write(2, b'synthetic private stderr')\n"
            f"os.write(1, {line!r})\n" + action,
            encoding="utf-8",
        )
        binary.chmod(0o700)
        errors = self.private_stderr()
        try:
            child = subprocess.Popen(
                [str(binary), "serve", "--stdio", "--port", "0"],
                cwd=self.root,
                env={},
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=errors,
                bufsize=0,
                pass_fds=(gate,) if hold_eof else (),
            )
        except BaseException:
            if hold_eof:
                os.close(release)
            raise
        finally:
            if hold_eof:
                os.close(gate)

        def finish_test_child():
            # Only the test supervisor handles cleanup of this synthetic child.
            child.stdin.close()
            if hold_eof:
                os.close(release)
            try:
                child.wait(timeout=3)
            finally:
                child.stdout.close()

        self.addCleanup(finish_test_child)
        return child, str(binary), errors

    def bind(self, opened, **overrides):
        child, binary, errors = opened
        return startup.GuestNativeStartup(
            child,
            **{
                "binary": binary,
                "stderr_fd": errors,
                "password": _PASSWORD,
                "scope": self.scope,
                "current": lambda deadline: self.scope,
                **overrides,
            },
        )

    def transport(self, child, *, migrations=("completed",), info=None, anonymous=401):
        observed = {
            "version": "2.4.1",
            "pid": child.pid,
            "urls": [_URL],
            "hostname": "synthetic",
            "paths": {"tmp": "/synthetic"},
            "capabilities": {"persistentPty": True},
            **(info or {}),
        }
        replies = iter(migrations)

        def exchange(port, authority, deadline, route, *, auth):
            self.assertEqual((port, authority), (23456, "127.0.0.1:23456"))
            self.assertGreater(deadline, monotonic())
            if auth is None:
                self.assertEqual(route, "/api/info")
                return _reply(anonymous, observed if anonymous == 200 else {})
            self.assertEqual(auth, _AUTH)
            if route == "/api/info":
                return _reply(200, observed)
            self.assertEqual(route, "/api/experimental/migration/v1")
            return _reply(200, {"status": next(replies)})

        return patch.object(startup.wire, "_exchange", side_effect=exchange)

    def assert_original_live(self, child):
        self.assertFalse(child.stdin.closed or child.stdout.closed)
        self.assertIsNone(child.returncode)
        self.assertIsNone(os.waitid(os.P_PID, child.pid, _PEEK))


class ResidentNativeStartupTests(_ResidentNativeFixture):
    def test_exact_ready_and_migration_handoff_leave_original_wait_to_monitor(self):
        opened = self.launch()
        child, _, errors = opened
        held = self.bind(opened)
        real_waitid = os.waitid
        with (
            self.transport(child, migrations=("running", "completed")) as transport,
            patch.object(startup.os, "waitid", wraps=real_waitid) as peek,
            patch.object(child, "poll", side_effect=AssertionError("not a reap")),
            patch.object(child, "wait", side_effect=AssertionError("not a reap")),
        ):
            self.assertIs(held.wait_ready(deadline=monotonic() + 2), Result.READY)
            self.assertEqual(
                (held.identity.url, held.identity.pid, held.identity.version),
                (_URL, child.pid, "2.4.1"),
            )
            permit = object()
            monitor = held.handoff_retirement(
                deadline=monotonic() + 2, scope=permit, current=lambda _: permit
            )
            self.assertIsNotNone(monitor)
            self.addCleanup(os.close, monitor.pidfd)
            self.assertTrue(all(call.args[-1] == _PEEK for call in peek.call_args_list))
            self.assertEqual(
                [call.args[3] for call in transport.call_args_list],
                [
                    "/api/info",
                    "/api/info",
                    "/api/experimental/migration/v1",
                    "/api/experimental/migration/v1",
                    "/api/info",
                ],
            )
        self.assert_original_live(child)
        self.assertIsNone(
            held.handoff_retirement(
                deadline=monotonic() + 2, scope=permit, current=lambda _: permit
            )
        )
        self.assertIs(
            monitor.retire(deadline=monotonic() + 2), retirement.Retirement.CLEAN_REAP
        )
        self.assertEqual(os.pread(errors, 100, 0), b"synthetic private stderr")

    def test_wrong_or_surplus_frames_never_query_loopback(self):
        for line in (
            _LINE + _LINE,
            _LINE + b"x",
            b"x" * 4096,
            _LINE.replace(b"127.0.0.1", b"127.0.0.2"),
            _LINE.replace(b'{"url"', b'{"url":"fake","url"'),
        ):
            with self.subTest(length=len(line)):
                opened = self.launch(line=line)
                child, _, _ = opened
                held = self.bind(opened)
                with patch.object(startup.wire, "_exchange") as get:
                    self.assertIs(
                        held.wait_ready(deadline=monotonic() + 2), Result.REFUSED
                    )
                    get.assert_not_called()
                self.assertIsNone(held.identity)
                self.assert_original_live(child)

    def test_anonymous_or_wrong_identity_cannot_advance_migration(self):
        for fault in (
            {"anonymous": 200},
            {"info": {"pid": 1}},
            {"info": {"version": "2.4.2"}},
            {"info": {"urls": ["http://127.0.0.1:23457"]}},
        ):
            with self.subTest(fault=fault):
                opened = self.launch()
                child, _, _ = opened
                held = self.bind(opened)
                with self.transport(child, **fault) as get:
                    self.assertIs(
                        held.wait_ready(deadline=monotonic() + 2), Result.REFUSED
                    )
                    self.assertTrue(
                        all(call.args[3] == "/api/info" for call in get.call_args_list)
                    )
                self.assert_original_live(child)

    def test_unsettled_migration_or_late_original_wait_does_not_confirm(self):
        for line, migrations, result in (
            (_LINE, ("error",), Result.REFUSED),
            (_LINE, repeat("running"), Result.TIMED_OUT),
            (b"", (), Result.TIMED_OUT),
        ):
            with self.subTest(result=result):
                opened = self.launch(line=line)
                child, _, _ = opened
                held = self.bind(opened)
                with self.transport(child, migrations=migrations) as get:
                    self.assertIs(held.wait_ready(deadline=monotonic() + 0.3), result)
                    if not line:
                        get.assert_not_called()
                self.assertIs(held.wait_ready(deadline=monotonic() + 2), result)
                self.assert_original_live(child)

    def test_lost_scope_or_surplus_while_querying_cannot_admit_readiness(self):
        for lose_scope in (True, False):
            with self.subTest(lose_scope=lose_scope):
                opened = self.launch()
                child, _, _ = opened
                current = Mock(return_value=self.scope)
                held = self.bind(opened, current=current)

                def exchange(*args, **kwargs):
                    if lose_scope:
                        current.return_value = None
                    else:
                        # Inject a byte into this synthetic child's stdout pipe
                        # after the launcher accepted its initial line.
                        fd = os.open(
                            f"/proc/{child.pid}/fd/1",
                            os.O_WRONLY | os.O_NONBLOCK | os.O_CLOEXEC,
                        )
                        try:
                            os.write(fd, b"x")
                        finally:
                            os.close(fd)
                    return _reply(401, {})

                with patch.object(
                    startup.wire, "_exchange", side_effect=exchange
                ) as get:
                    self.assertIs(
                        held.wait_ready(deadline=monotonic() + 2),
                        Result.SCOPE_LOST if lose_scope else Result.REFUSED,
                    )
                    get.assert_called_once()
                self.assertIsNone(held.identity)
                self.assert_original_live(child)

    def test_child_exit_is_observed_but_kernel_status_is_not_consumed(self):
        opened = self.launch(line=b"", exit_code=17)
        child, _, _ = opened
        self.assertTrue(select.select([child.stdout], [], [], 8)[0])
        deadline = monotonic() + 8
        while os.waitid(os.P_PID, child.pid, _PEEK) is None and monotonic() < deadline:
            sleep(0.01)
        self.assertIsNotNone(os.waitid(os.P_PID, child.pid, _PEEK))
        held = self.bind(opened)
        with patch.object(startup.wire, "_exchange") as get:
            self.assertIs(held.wait_ready(deadline=monotonic() + 8), Result.REFUSED)
            get.assert_not_called()
        self.assertIsNone(child.returncode)
        status = os.waitid(os.P_PID, child.pid, _PEEK)
        self.assertEqual((status.si_pid, status.si_status), (child.pid, 17))
        self.assertFalse(child.stdin.closed or child.stdout.closed)

    def test_cancellation_and_loss_do_not_release_or_reopen_original(self):
        for current, result in (
            (lambda _: None, Result.SCOPE_LOST),
            (Mock(side_effect=KeyboardInterrupt), Result.UNCONFIRMED),
        ):
            with self.subTest(result=result):
                opened = self.launch()
                child, _, _ = opened
                held = self.bind(opened, current=current)
                with patch.object(startup.wire, "_exchange") as get:
                    self.assertIs(held.wait_ready(deadline=monotonic() + 2), result)
                    self.assertIs(held.wait_ready(deadline=monotonic() + 2), result)
                    get.assert_not_called()
                with self.assertRaises(startup.StartupError):
                    self.bind(opened)
                self.assert_original_live(child)

    def test_loss_before_handoff_is_sticky_and_does_not_send_eof(self):
        opened = self.launch()
        child, _, _ = opened
        current = Mock(return_value=self.scope)
        held = self.bind(opened, current=current)
        with self.transport(child):
            self.assertIs(held.wait_ready(deadline=monotonic() + 2), Result.READY)
        permit = object()
        current.return_value = None
        self.assertIsNone(
            held.handoff_retirement(
                deadline=monotonic() + 2, scope=permit, current=lambda _: permit
            )
        )
        current.return_value = self.scope
        self.assertIsNone(
            held.handoff_retirement(
                deadline=monotonic() + 2, scope=permit, current=lambda _: permit
            )
        )
        self.assert_original_live(child)

    def test_different_private_stderr_sink_cannot_admit_readiness(self):
        opened = self.launch()
        child, _, _ = opened
        decoy = self.private_stderr()
        held = self.bind(opened, stderr_fd=decoy)
        with patch.object(startup.wire, "_exchange") as get:
            self.assertIs(held.wait_ready(deadline=monotonic() + 2), Result.REFUSED)
            get.assert_not_called()
        self.assert_original_live(child)
        self.assertEqual(os.fstat(decoy).st_size, 0)


_SEAL = b"fixture-seal-001"
_REQUEST = b"OGN\x01R" + _SEAL
_CANCEL = b"OGN\x01C" + _SEAL
_RECEIPT = b"OGN\x01Z" + _SEAL


class ResidentExecCustodyTests(_ResidentNativeFixture):
    def exec_custody(self, stack, *, receipt=_RECEIPT):
        project_id = "1" * 32
        path = (
            self.root / str(self.counter) / "workspaces" / project_id / "workspace.json"
        )
        path.parent.mkdir(parents=True, mode=0o700)
        path.write_text(json.dumps({"id": project_id, "version": 2}))
        stack.enter_context(_lock(path))
        target = fence.RunningGuest(
            project_id, "2" * 64, "2026-03-04T05:06:07Z", "3" * 32
        )
        current = Mock(return_value=None)
        run = fence.arm(
            path,
            target,
            baseline=workspace_control.capture(path),
            verify_running=lambda _: target,
            current=current,
            deadline=monotonic() + 2,
        )
        frame = (
            json.dumps(
                {
                    "protocol": entry.READY_PROTOCOL,
                    "seal": _SEAL.hex(),
                    "endpoint": {"url": _URL, "password": _PASSWORD},
                    "native": {"version": "2.4.1", "pid": 42, "urls": [_URL]},
                },
                separators=(",", ":"),
            )
            + "\n"
        ).encode()
        child, _, _ = self.launch(line=frame, request=_REQUEST, receipt=receipt)
        for operation in ("poll", "wait"):
            stack.enter_context(
                patch.object(
                    child, operation, side_effect=AssertionError("not custody")
                )
            )
        held = host.ResidentExecCustody(
            child,
            original_pid=child.pid,
            seal=_SEAL,
            run=run,
            scope=self.scope,
            current=lambda _: self.scope,
        )
        self.addCleanup(os.close, held.pidfd)
        ready = held.ready(deadline=monotonic() + 2)
        self.assertIsNotNone(ready)
        self.assertEqual(
            (ready.identity.native_pid, ready.identity.container_id),
            (42, target.container_id),
        )
        self.assert_original_live(child)
        current.return_value = ready.identity
        run.review_active(ready.identity, deadline=monotonic() + 2)
        return held, child, run, path

    def test_exact_resident_receipt_eof_and_kernel_reap_record_original_ticket(self):
        with ExitStack() as stack:
            held, child, run, path = self.exec_custody(stack)
            ticket = run.begin_retirement(deadline=monotonic() + 2)
            authorize = Mock(return_value=ticket)
            result = held.retire(ticket, deadline=monotonic() + 2, authorize=authorize)
            self.assertIs(result, host.Result.RECEIPT_RECORDED)
            authorize.assert_called_once()
            self.assertEqual(held.exit_code, 0)
            self.assertEqual(child.returncode, 0)
            with self.assertRaises(ChildProcessError):
                os.waitid(os.P_PID, child.pid, _PEEK)
            self.assertIs(
                fence.lookup(path, run._target.workspace_id).phase, fence.Phase.RECEIPT
            )
            self.assertIs(
                held.retire(ticket, deadline=monotonic() + 2, authorize=authorize),
                result,
            )
            authorize.assert_called_once()

    def test_missing_ticket_never_writes_and_surplus_receipt_never_reaps(self):
        for admitted in (False, True):
            with self.subTest(admitted=admitted), ExitStack() as stack:
                held, child, run, path = self.exec_custody(
                    stack, receipt=_RECEIPT + b"x"
                )
                ticket = (
                    run.begin_retirement(deadline=monotonic() + 2) if admitted else None
                )
                authorize = Mock(return_value=ticket)
                writes = stack.enter_context(
                    patch.object(host.os, "write", wraps=os.write)
                )
                self.assertIs(
                    held.retire(ticket, deadline=monotonic() + 2, authorize=authorize),
                    host.Result.RETAIN_ORIGINAL,
                )
                if admitted:
                    authorize.assert_called_once()
                    writes.assert_called_once_with(child.stdin.fileno(), _REQUEST)
                    self.assertTrue(select.select([held.pidfd], [], [], 2)[0])
                    self.assertEqual(os.waitid(os.P_PID, child.pid, _PEEK).si_status, 0)
                else:
                    authorize.assert_not_called()
                    writes.assert_not_called()
                    self.assert_original_live(child)
                self.assertIsNone(held.exit_code)
                self.assertIsNone(child.returncode)
                self.assertFalse(child.stdin.closed or child.stdout.closed)
                expected = fence.Phase.RETIRING if admitted else fence.Phase.ARMED
                self.assertIs(
                    fence.lookup(path, run._target.workspace_id).phase, expected
                )


class ResidentNativeEntryTests(_ResidentNativeFixture):
    def held_entry(self):
        child, binary, errors = self.launch()
        rx, writer = os.pipe()
        reader, tx = os.pipe()
        rx = os.fdopen(rx, "rb", buffering=0)
        tx = os.fdopen(tx, "wb", buffering=0)
        writer = os.fdopen(writer, "wb", buffering=0)
        reader = os.fdopen(reader, "rb", buffering=0)
        for endpoint in (rx, tx, writer, reader):
            self.addCleanup(endpoint.close)
        os.set_blocking(reader.fileno(), False)
        permit = object()
        allowed = Mock(return_value=permit)
        held = entry.ResidentGuestEntry(
            child,
            rx,
            tx,
            binary=binary,
            stderr_fd=errors,
            password=_PASSWORD,
            seal=_SEAL,
            startup_scope=self.scope,
            current_startup=lambda _: self.scope,
            retirement_scope=permit,
            current_retirement=allowed,
        )

        def dispose_test_pin():
            if held._startup is not None and held._startup._retirement is not None:
                os.close(held._startup._retirement.pidfd)

        self.addCleanup(dispose_test_pin)
        return held, child, errors, writer, reader, allowed

    def test_entry_publishes_one_ready_and_retires_original_only_on_request(self):
        held, child, errors, writer, reader, allowed = self.held_entry()
        with (
            self.transport(child),
            patch.object(child, "poll", side_effect=AssertionError("premature reap")),
            patch.object(child, "wait", side_effect=AssertionError("premature reap")),
        ):
            self.assertIs(
                held.ready(deadline=monotonic() + 2),
                entry.Readiness.WRITTEN_WITHOUT_ACK,
            )
            frame = os.read(reader.fileno(), 512)
            self.assertTrue(frame.endswith(b"\n") and frame.count(b"\n") == 1)
            self.assertEqual(
                json.loads(frame),
                {
                    "protocol": "oc-box.studio-guest-resident/1",
                    "seal": _SEAL.hex(),
                    "endpoint": {"url": _URL, "password": _PASSWORD},
                    "native": {"version": "2.4.1", "pid": child.pid, "urls": [_URL]},
                },
            )
            allowed.assert_not_called()
            self.assert_original_live(child)
            self.assertIs(
                held.ready(deadline=monotonic() + 2),
                entry.Readiness.WRITTEN_WITHOUT_ACK,
            )
            with self.assertRaises(BlockingIOError):
                os.read(reader.fileno(), 512)
            writer.write(_REQUEST)
            result = held.retire(deadline=monotonic() + 2)
        self.assertEqual(
            result,
            control.ControlResult(
                control.Verdict.LOCAL_CLEAN_REAP,
                retirement.Retirement.CLEAN_REAP,
                control.Delivery.WRITTEN_WITHOUT_ACK,
            ),
        )
        self.assertEqual(os.read(reader.fileno(), 64), _RECEIPT)
        self.assertEqual(child.returncode, 0)
        with self.assertRaises(ChildProcessError):
            os.waitid(os.P_PID, child.pid, _PEEK)
        allowed.reset_mock()
        self.assertIs(held.retire(deadline=monotonic() + 2), result)
        allowed.assert_not_called()
        self.assertEqual(os.pread(errors, 100, 0), b"synthetic private stderr")
        self.assertFalse(child.stdout.closed)
        with self.assertRaises(BlockingIOError):
            os.read(reader.fileno(), 64)  # No implicit outer receipt EOF.

    def test_entry_retains_original_on_parent_loss_before_or_after_ready(self):
        for before in (True, False):
            with self.subTest(before=before):
                held, child, errors, writer, reader, allowed = self.held_entry()
                if before:
                    writer.close()
                with self.transport(child) as transport:
                    result = held.ready(deadline=monotonic() + 2)
                if before:
                    self.assertIs(result, entry.Readiness.RETAIN_ORIGINAL)
                    transport.assert_not_called()
                else:
                    self.assertIs(result, entry.Readiness.WRITTEN_WITHOUT_ACK)
                    self.assertTrue(os.read(reader.fileno(), 512).endswith(b"\n"))
                    writer.close()
                    result = held.retire(deadline=monotonic() + 2)
                    self.assertIs(result.verdict, control.Verdict.CALLER_LOST)
                allowed.assert_not_called()
                self.assert_original_live(child)
                self.assertEqual(os.fstat(errors).st_mode & 0o777, 0o600)
                with self.assertRaises(BlockingIOError):
                    os.read(reader.fileno(), 64)


class ResidentNativeControlTests(_ResidentNativeFixture):
    def control_fixture(self, *, witness=None, eof_code=0, hold_eof=False):
        opened = self.launch(eof_code=eof_code, hold_eof=hold_eof)
        child, _, errors = opened
        held = self.bind(opened)
        with self.transport(child):
            self.assertIs(held.wait_ready(deadline=monotonic() + 2), Result.READY)
        rx, writer = os.pipe()
        reader, tx = os.pipe()
        f = SimpleNamespace(
            child=child,
            held=held,
            errors=errors,
            scope=object(),
            rx=os.fdopen(rx, "rb", buffering=0),
            tx=os.fdopen(tx, "wb", buffering=0),
            writer=os.fdopen(writer, "wb", buffering=0),
            reader=os.fdopen(reader, "rb", buffering=0),
        )
        for endpoint in (f.rx, f.tx, f.writer, f.reader):
            self.addCleanup(endpoint.close)
        os.set_blocking(f.reader.fileno(), False)

        def verify(identity, deadline):
            self.assertIs(identity, held.identity)
            return f.scope if witness is None else witness(f)

        f.current = Mock(side_effect=verify)
        f.controller = control.ResidentNativeControl(
            held, f.rx, f.tx, seal=_SEAL, scope=f.scope, current=f.current
        )

        def release_test_pin():
            if held._retirement is not None:
                os.close(held._retirement.pidfd)

        self.addCleanup(release_test_pin)
        return f

    def assert_no_receipt(self, f):
        self.assertFalse(f.tx.closed or f.rx.closed)
        with self.assertRaises(BlockingIOError):
            os.read(f.reader.fileno(), 64)

    def test_exact_request_reaps_original_and_writes_one_unacknowledged_receipt(self):
        f = self.control_fixture()
        f.writer.write(_REQUEST)
        result = f.controller.run(deadline=monotonic() + 2)
        self.assertEqual(
            result,
            control.ControlResult(
                control.Verdict.LOCAL_CLEAN_REAP,
                retirement.Retirement.CLEAN_REAP,
                control.Delivery.WRITTEN_WITHOUT_ACK,
            ),
        )
        self.assertEqual(f.child.returncode, 0)
        with self.assertRaises(ChildProcessError):
            os.waitid(os.P_PID, f.child.pid, _PEEK)
        self.assertEqual(os.read(f.reader.fileno(), 64), _RECEIPT)
        self.assertTrue(f.child.stdin.closed)
        self.assertFalse(f.child.stdout.closed)
        self.assertEqual(os.pread(f.errors, 100, 0), b"synthetic private stderr")
        f.current.reset_mock()
        f.writer.write(_REQUEST)
        self.assertIs(f.controller.run(deadline=monotonic() + 2), result)
        f.current.assert_not_called()
        self.assert_no_receipt(f)

    def test_cancel_corrupt_duplicate_and_parent_eof_do_not_consult_authority(self):
        for record, disconnect, expected in (
            (_CANCEL, False, control.Verdict.CANCELLED),
            (_REQUEST[:-1] + b"X", False, control.Verdict.REFUSED),
            (b"BAD" + _REQUEST[3:], False, control.Verdict.REFUSED),
            (_REQUEST * 2, False, control.Verdict.REFUSED),
            (b"", True, control.Verdict.CALLER_LOST),
            (_REQUEST, True, control.Verdict.CALLER_LOST),
            (_REQUEST[:-1], True, control.Verdict.CALLER_LOST),
        ):
            with self.subTest(expected=expected, size=len(record), eof=disconnect):
                f = self.control_fixture()
                if record:
                    f.writer.write(record)
                if disconnect:
                    f.writer.close()
                result = f.controller.run(deadline=monotonic() + 2)
                self.assertEqual(result, control.ControlResult(expected))
                f.current.assert_not_called()
                self.assertFalse(f.held._handoff_attempted)
                self.assert_original_live(f.child)
                self.assert_no_receipt(f)

    def test_late_tail_or_foreign_retirement_scope_cannot_reopen_attempt(self):
        for late in (True, False):
            with self.subTest(late=late):
                f = self.control_fixture(witness=lambda _: object())
                f.writer.write(_REQUEST[:-1] if late else _REQUEST)
                result = f.controller.run(deadline=monotonic() + 0.25)
                self.assertEqual(
                    result,
                    control.ControlResult(
                        control.Verdict.TIMED_OUT
                        if late
                        else control.Verdict.SCOPE_LOST
                    ),
                )
                if late:
                    f.current.assert_not_called()
                    f.writer.write(_REQUEST[-1:])
                f.current.reset_mock()
                self.assertIs(f.controller.run(deadline=monotonic() + 2), result)
                f.current.assert_not_called()
                with self.assertRaises(control.ControlError):
                    control.ResidentNativeControl(
                        f.held, f.rx, f.tx, seal=_SEAL, scope=f.scope, current=f.current
                    )
                self.assert_original_live(f.child)
                self.assert_no_receipt(f)

    def test_lost_receipt_peer_before_request_never_authorizes_native_eof(self):
        f = self.control_fixture()
        f.writer.write(_REQUEST)
        f.reader.close()
        self.assertEqual(
            f.controller.run(deadline=monotonic() + 2),
            control.ControlResult(control.Verdict.CALLER_LOST),
        )
        f.current.assert_not_called()
        self.assert_original_live(f.child)
        self.assertFalse(f.tx.closed or f.rx.closed)

    def test_late_duplicate_or_disconnection_cannot_confirm_inflight_retirement(self):
        for duplicate in (True, False):
            with self.subTest(duplicate=duplicate):

                def witness(f):
                    if f.child.stdin.closed:
                        if duplicate:
                            f.writer.write(_REQUEST)
                        else:
                            f.writer.close()
                    return f.scope

                f = self.control_fixture(witness=witness)
                f.writer.write(_REQUEST)
                result = f.controller.run(deadline=monotonic() + 2)
                self.assertEqual(
                    result,
                    control.ControlResult(
                        control.Verdict.UNCONFIRMED
                        if duplicate
                        else control.Verdict.CALLER_LOST,
                        retirement.Retirement.SCOPE_LOST,
                    ),
                )
                # The first authorized EOF cannot be undone. No further I/O to
                # native or consuming wait may occur on observed loss.
                self.assertTrue(f.child.stdin.closed)
                self.assertIsNone(f.child.returncode)
                self.assertFalse(f.child.stdout.closed)
                self.assert_no_receipt(f)

    def test_broken_write_after_exact_clean_reap_is_not_receipt_delivery(self):
        f = self.control_fixture()
        f.writer.write(_REQUEST)
        write = os.write

        def disconnect_on_write(fd, frame):
            self.assertEqual(fd, f.tx.fileno())
            self.assertEqual(frame, _RECEIPT)
            f.reader.close()
            return write(fd, frame)

        with patch.object(control.os, "write", side_effect=disconnect_on_write) as sent:
            result = f.controller.run(deadline=monotonic() + 2)
            self.assertEqual(
                result,
                control.ControlResult(
                    control.Verdict.LOCAL_CLEAN_REAP,
                    retirement.Retirement.CLEAN_REAP,
                    control.Delivery.UNCONFIRMED,
                ),
            )
            self.assertIs(f.controller.run(deadline=monotonic() + 2), result)
            sent.assert_called_once()
        self.assertEqual(f.child.returncode, 0)
        self.assertFalse(f.tx.closed or f.rx.closed or f.child.stdout.closed)

    def test_native_nonzero_has_no_clean_receipt(self):
        f = self.control_fixture(eof_code=7)
        f.writer.write(_REQUEST)
        self.assertEqual(
            f.controller.run(deadline=monotonic() + 2),
            control.ControlResult(
                control.Verdict.UNCONFIRMED, retirement.Retirement.NONZERO
            ),
        )
        self.assertEqual(f.child.returncode, 7)
        self.assert_no_receipt(f)

    def test_native_timeout_retains_original_after_authorized_eof(self):
        f = self.control_fixture(hold_eof=True)
        f.writer.write(_REQUEST)
        result = f.controller.run(deadline=monotonic() + 0.25)
        self.assertIs(result.verdict, control.Verdict.TIMED_OUT, result)
        self.assertIn(
            result.native,
            (retirement.Retirement.TIMED_OUT, retirement.Retirement.SCOPE_LOST),
        )
        self.assertIs(result.delivery, control.Delivery.NOT_ATTEMPTED)
        self.assertTrue(f.child.stdin.closed)
        self.assertFalse(f.child.stdout.closed)
        self.assertIsNone(f.child.returncode)
        self.assertIsNone(os.waitid(os.P_PIDFD, f.held._retirement.pidfd, _PEEK))
        self.assert_no_receipt(f)
