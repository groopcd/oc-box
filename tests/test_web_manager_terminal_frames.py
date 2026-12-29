"""Unserved publisher: real grant/worker/view, synthetic PTY and transport."""

from collections import defaultdict
from dataclasses import replace
import json
import os
from threading import Thread, current_thread
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from oc_box import tui_backend, tui_terminal, web_manager_access as manager
from oc_box import web_manager_terminal as terminal
from oc_box import web_manager_terminal_frames as frames
from oc_box import web_manager_terminal_view as view
from oc_box.web_manager_access import GuestGrant
from fixture_context import ContextTestCase


class FixtureEmulator:
    def __init__(self, columns, rows, *, history, send):
        assert history == 0 and send is None
        self.main = self.screen = self._screen(columns, rows)
        self.alternate = self._screen(columns, rows)

    @staticmethod
    def _screen(columns, rows):
        return SimpleNamespace(
            columns=columns,
            lines=rows,
            buffer=defaultdict(lambda: defaultdict(lambda: SimpleNamespace(data=" "))),
            cursor=SimpleNamespace(x=0, y=0, hidden=False),
        )

    def feed(self, data):
        assert data == b"later"
        self.screen.buffer[0][0] = SimpleNamespace(data="later")

    def resize(self, columns, rows):
        for screen in (self.main, self.alternate):
            screen.columns, screen.lines = columns, rows


class PublisherFixture(ContextTestCase):
    def setUp(self):
        self.enter_context(patch.dict(os.environ, {"OC_BOX_CONTAINER": "0"}))
        self.clock = Mock(return_value=100.0)
        for module in (frames, terminal, manager):
            self.enter_context(patch.object(module, "monotonic", self.clock))
        self.scope = manager.ManagerScope(
            "1" * 32,
            "2" * 32,
            "3" * 64,
            "http://127.0.0.1:8123",
            "http://127.0.0.2:8124",
        )
        self.target = frames.TerminalTarget(self.scope, "ses_fixture")
        self.browser = GuestGrant(expires_at=500.0)
        self.owner = Mock(return_value=self.scope)
        self.observe_browser = Mock(side_effect=lambda original: original)
        self.observe_target = Mock(return_value=self.target)
        self.access, self.grant = self.approve(manager.Capability.TERMINAL_CONTROL)
        self.release = Mock()
        self.attach = Mock(
            return_value=tui_backend.TerminalHandle(
                ["synthetic-client"],
                {},
                self.release,
                self.target.session_id,
                existing_only=True,
            )
        )
        self.pty = Mock(spec=terminal._BoundedPTY())
        self.pty.state = "connected"
        self.pty.cleanup_confirmed = True
        self.pty.read.return_value = b""
        self.enter_context(patch.object(terminal, "_BoundedPTY", return_value=self.pty))
        self.records = []
        self.publish = Mock(side_effect=self.accept)

    def approve(self, capability):
        access = manager.ManagerAccess(
            self.scope,
            observe_owner=self.owner,
            observe_browser=self.observe_browser,
        )
        return access, access.approve(self.browser, frozenset({capability}))

    def accept(self, record, *, deadline, authorize):
        self.assertGreater(deadline, self.clock())
        self.assertTrue(authorize())
        self.records.append(record)
        return True

    def stream(self, **overrides):
        return frames.ManagerTerminalFrames(
            **{
                "target": self.target,
                "access": self.access,
                "grant": self.grant,
                "browser": self.browser,
                "origin": self.scope.manager_origin,
                "approval": frames.TerminalApproval(self.grant, self.target),
                "observe_target": self.observe_target,
                "attach": self.attach,
                "publish": self.publish,
                **overrides,
            }
        )


class PublisherTests(PublisherFixture):
    def setUp(self):
        super().setUp()
        self.enter_context(
            patch.object(tui_terminal, "TerminalEmulator", FixtureEmulator)
        )

    def test_idle_lifecycle_one_worker_one_projection_and_no_output_driven_input(self):
        stream = self.stream()
        self.assertFalse(stream.poll())
        self.attach.assert_not_called()
        with stream:
            self.assertEqual(stream.status.state, "local-client")
            self.attach.assert_called_once_with(
                self.scope.workspace_id, "ses_fixture", existing_only=True
            )
            self.pty.connect.assert_called_once_with(
                ["synthetic-client"], {}, columns=80, rows=24
            )
            self.assertTrue(stream.poll())
            self.assertFalse(stream.poll())  # No idle frame or replay.
            self.pty.read.return_value = b"later"
            self.assertTrue(stream.poll())
            self.assertEqual(
                [(item.sequence, item.revision) for item in self.records],
                [(1, 0), (2, 0)],
            )
            frame = json.loads(self.records[1].snapshot)
            self.assertEqual(set(frame), {"columns", "rows", "cursor", "cells"})
            self.assertEqual(frame["cells"][0][0], "later")
            self.assertNotIn("later", repr(self.records[1]))
            self.assertNotIn(b"ses_fixture", self.records[1].snapshot)
        self.assertEqual(
            stream.status, terminal.TerminalStatus("retired", "detached", True)
        )
        self.assertIsNone(stream.failure)
        stream.close()
        self.assertFalse(stream.poll())
        with self.assertRaisesRegex(
            frames.TerminalFramesError, "^terminal-frame-attempt-spent$"
        ):
            with stream:
                self.fail("attempt reopened")
        self.assertEqual(self.pty.read.call_count, 3)
        self.pty.send.assert_not_called()
        self.pty.disconnect.assert_called_once()
        self.release.assert_called_once()

    def test_admission_checks_exact_target_browser_origin_grant_and_host_mode(self):
        bad_target = frames.TerminalTarget(self.scope, "/private/path")
        for kwargs in (
            {"approval": frames.TerminalApproval(self.grant, replace(self.target))},
            {"approval": frames.TerminalApproval(replace(self.grant), self.target)},
            {"browser": replace(self.browser)},
            {"origin": self.scope.native_origin},
            {"access": object()},
            {"target": replace(self.target, scope=replace(self.scope))},
            {
                "target": bad_target,
                "approval": frames.TerminalApproval(self.grant, bad_target),
            },
            {"read_only": True},
            {"demo": True},
        ):
            with (
                self.subTest(kwargs=list(kwargs)),
                self.assertRaisesRegex(
                    frames.TerminalFramesError,
                    "^terminal-frame-admission-required$",
                ),
            ):
                self.stream(**kwargs)
        with (
            patch.dict(os.environ, {"OC_BOX_CONTAINER": "1"}),
            self.assertRaises(frames.TerminalFramesError),
        ):
            self.stream()
        status_only, status_grant = self.approve(manager.Capability.STATUS)
        fake_grant = replace(self.grant)
        for overrides in (
            {
                "grant": fake_grant,
                "approval": frames.TerminalApproval(fake_grant, self.target),
            },
            {
                "access": status_only,
                "grant": status_grant,
                "approval": frames.TerminalApproval(status_grant, self.target),
            },
            {"observe_target": lambda: replace(self.target)},
        ):
            with self.stream(**overrides) as stream:
                self.assertEqual(stream.status.reason, "authorization-lost")
                self.assertFalse(stream.poll())
        self.attach.assert_not_called()
        self.pty.connect.assert_not_called()
        self.publish.assert_not_called()

    def test_exact_foreground_receipt_cannot_be_spent_on_a_second_attempt(self):
        approval = frames.TerminalApproval(self.grant, self.target)
        stream = self.stream(approval=approval)
        with self.assertRaisesRegex(
            frames.TerminalFramesError, "^terminal-frame-admission-required$"
        ):
            self.stream(approval=approval)
        with stream:
            self.assertTrue(stream.poll())
        with self.assertRaises(frames.TerminalFramesError):
            self.stream(approval=approval)
        self.attach.assert_called_once()

    def test_missing_pyte_refuses_before_native_attach(self):
        with (
            patch.object(tui_terminal, "TerminalEmulator", None),
            self.stream() as stream,
        ):
            self.assertEqual(stream.failure, "viewport-unavailable")
            self.assertEqual(stream.status.state, "retired")
            self.assertFalse(stream.poll())
        self.attach.assert_not_called()
        self.publish.assert_not_called()

    def test_resize_ack_order_exact_geometry_stale_requests_and_same_size(self):
        with self.stream() as stream:

            def publish(record, *, deadline, authorize):
                if type(record) is frames.ResizeAck:
                    with self.assertRaises(frames.TerminalFramesError):
                        stream.poll()  # No frame may reenter during the ack.
                return self.accept(record, deadline=deadline, authorize=authorize)

            self.publish.side_effect = publish
            self.assertFalse(
                stream.resize(80, 24, revision=0)
            )  # No initial projection.
            self.assertTrue(stream.poll())
            for columns, rows, revision in (
                (0, 1, 0),
                (1, 161, 0),
                (401, 2, 0),
                (1, 2, True),
                (1, 2, 1),
                (1, 2, -1),
            ):
                self.assertFalse(stream.resize(columns, rows, revision=revision))
            self.pty.resize.assert_not_called()
            self.assertTrue(stream.resize(400, 160, revision=0))
            self.pty.resize.assert_called_once_with(400, 160)
            self.assertEqual(self.records[-1], frames.ResizeAck(1, 400, 160))
            self.assertEqual(len(self.records), 2)
            self.assertFalse(stream.resize(1, 1, revision=0))
            self.assertFalse(
                stream.resize(1, 1, revision=1)
            )  # Wait for the new projection.
            self.assertTrue(stream.poll())
            self.assertFalse(stream.resize(1, 1, revision=0))
            self.assertTrue(
                stream.resize(400, 160, revision=1)
            )  # Still a new local revision.
            self.assertTrue(stream.poll())
            self.assertFalse(stream.poll())
        first, ack, second, same_ack, third = self.records
        self.assertEqual((first.sequence, first.revision), (1, 0))
        self.assertEqual(ack, frames.ResizeAck(1, 400, 160))
        self.assertEqual((second.sequence, second.revision), (2, 1))
        self.assertEqual(same_ack, frames.ResizeAck(2, 400, 160))
        self.assertEqual((third.sequence, third.revision), (3, 2))
        for record in (second, third):
            saved = json.loads(record.snapshot)
            self.assertEqual((saved["columns"], saved["rows"]), (400, 160))
            self.assertEqual(len(saved["cells"]), 160)
            self.assertTrue(all(len(line) == 400 for line in saved["cells"]))

    def test_revoke_after_serializing_drops_snapshot_before_transport(self):
        original = view.encode_viewport

        def encode(*args):
            data = original(*args)
            self.access.revoke(self.grant)
            return data

        with (
            self.stream() as stream,
            patch.object(view, "encode_viewport", side_effect=encode),
        ):
            self.assertFalse(stream.poll())
            self.assertEqual(stream.status.reason, "authorization-lost")
            self.assertIs(stream.status.local_cleanup_confirmed, True)
        self.publish.assert_not_called()
        self.release.assert_called_once()

    def test_target_replacement_within_grant_observation_refuses_publication(self):
        with self.stream() as stream:
            original = view.encode_viewport

            def encode(*args):
                def replace_target(browser):
                    self.observe_target.return_value = replace(self.target)
                    return browser

                data = original(*args)
                self.observe_browser.side_effect = replace_target
                return data

            with patch.object(view, "encode_viewport", side_effect=encode):
                self.assertFalse(stream.poll())
            self.assertEqual(stream.status.reason, "authorization-lost")
        self.publish.assert_not_called()

    def test_full_pipe_rechecks_before_any_late_write_and_clears_on_worker(self):
        read_fd, write_fd = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
        self.addCleanup(os.close, read_fd)
        self.addCleanup(os.close, write_fd)
        fill = b"f" * os.fpathconf(write_fd, "PC_PIPE_BUF")
        with self.assertRaises(BlockingIOError):
            while True:
                os.write(write_fd, fill)
        with self.stream() as stream:
            worker = current_thread()
            threads = []
            self.release.side_effect = lambda: threads.append(
                ("cleanup", current_thread())
            )

            def blocked(record, *, deadline, authorize):
                self.assertTrue(authorize())
                with self.assertRaises(BlockingIOError):
                    os.write(write_fd, record.snapshot)

                def lose():
                    try:
                        stream.close()
                    except frames.TerminalFramesError:
                        threads.append(("refused", current_thread()))
                    stream.revoke()

                thread = Thread(target=lose)
                thread.start()
                thread.join(2)
                self.assertFalse(thread.is_alive())
                self.assertGreaterEqual(deadline, self.clock())
                return authorize()

            self.publish.side_effect = blocked
            self.assertFalse(stream.poll())
            self.assertEqual(stream.failure, "terminal-delivery-unverified")
            self.assertEqual(
                stream.status,
                terminal.TerminalStatus("retired", "authorization-lost", True),
            )
            self.assertFalse(stream.poll())
        self.assertEqual([kind for kind, _ in threads], ["refused", "cleanup"])
        self.assertIsNot(threads[0][1], worker)
        self.assertIs(threads[1][1], worker)
        self.assertEqual(set(os.read(read_fd, len(fill))), {ord("f")})
        self.publish.assert_called_once()

    def test_lost_authority_after_handoff_cannot_recall_or_retry_and_reports_real_cleanup(
        self,
    ):
        self.release.side_effect = RuntimeError("PRIVATE cleanup detail")

        def sent(record, *, deadline, authorize):
            self.accept(record, deadline=deadline, authorize=authorize)
            self.owner.return_value = replace(self.scope)
            return True

        self.publish.side_effect = sent
        with self.stream() as stream:
            self.assertFalse(stream.poll())
            self.assertEqual(
                len(self.records), 1
            )  # Already disclosed; do not attempt a replay.
            self.assertEqual(stream.failure, "terminal-delivery-unverified")
            self.assertEqual(
                stream.status,
                terminal.TerminalStatus("retired", "authorization-lost", False),
            )
            self.assertFalse(stream.poll())
            self.assertFalse(stream.resize(2, 2, revision=0))
        self.publish.assert_called_once()
        self.release.assert_called_once()

    def test_transport_timeout_refusal_and_missing_final_check_each_fence_attempt(self):
        for failure in ("timeout", "refused", "omitted", "exception"):
            with self.subTest(failure=failure):
                retained = []

                def publish(_, *, deadline, authorize):
                    retained.append(authorize)
                    if failure != "omitted":
                        self.assertTrue(authorize())
                    if failure == "timeout":
                        self.clock.return_value = deadline
                    if failure == "exception":
                        raise RuntimeError("PRIVATE /host/path")
                    return 1 if failure == "refused" else True

                with self.stream(publish=publish) as stream:
                    self.assertFalse(stream.poll())
                    self.assertEqual(stream.failure, "terminal-delivery-unverified")
                    self.assertIs(stream.status.local_cleanup_confirmed, True)
                    self.assertFalse(stream.poll())
                    self.assertEqual(len(retained), 1)
                    self.assertFalse(
                        retained[0]()
                    )  # No detached authorization callback.

    def test_failed_or_revoked_resize_never_publishes_new_geometry(self):
        with self.stream() as stream:
            self.assertTrue(stream.poll())
            self.publish.side_effect = lambda *a, **k: False
            self.assertFalse(stream.resize(2, 2, revision=0))
            self.assertIsInstance(self.publish.call_args.args[0], frames.ResizeAck)
            self.assertEqual(stream.failure, "terminal-delivery-unverified")
            self.assertFalse(stream.poll())
        self.assertEqual(len(self.records), 1)

        self.publish.reset_mock(side_effect=True)
        self.publish.side_effect = self.accept
        with self.stream() as stream:
            self.assertTrue(stream.poll())
            self.pty.resize.side_effect = lambda *_: self.access.revoke(self.grant)
            self.assertFalse(stream.resize(3, 3, revision=0))
            self.assertEqual(stream.status.reason, "authorization-lost")
            self.assertFalse(stream.poll())
        self.publish.assert_called_once()  # No acknowledgment either.

    def test_wait_is_capped_by_the_grant_and_refusal_still_rechecks_it(self):
        with self.stream() as stream:
            self.clock.return_value = self.grant.expires_at - 0.1

            def timeout(_, *, deadline, authorize):
                self.assertEqual(deadline, self.grant.expires_at)
                self.assertTrue(authorize())
                self.clock.return_value = deadline
                return False

            self.publish.side_effect = timeout
            self.assertFalse(stream.poll())
            self.assertEqual(
                stream.status,
                terminal.TerminalStatus("retired", "authorization-lost", True),
            )
            self.assertEqual(stream.failure, "terminal-delivery-unverified")
        self.assertEqual(self.records, [])
        self.release.assert_called_once()

    def test_malformed_output_never_crosses_sink_even_after_valid_frame(self):
        row = (" ",) * 80
        expected = view.TerminalViewport(
            80, 24, view.ViewportCursor(0, 0, True), (row,) * 24
        )
        for bad in (
            "\x1b]52;c;PRIVATE",
            replace(expected, cursor=view.ViewportCursor(True, 0, True)),
            replace(expected, cells=[row] * 24),
            replace(expected, cells=(("\x1bPRIVATE",) + row[1:],) * 24),
            replace(expected, cells=(("x" * 17,) + row[1:],) * 24),
            replace(expected, cells=(("",) + row[1:],) * 24),
            replace(expected, cells=(("\ud800",) + row[1:],) * 24),
        ):
            with self.stream() as stream:
                self.assertTrue(stream.poll())
                with patch.object(view.ManagerTerminalView, "poll", return_value=bad):
                    self.assertFalse(stream.poll())
                self.assertEqual(stream.failure, "viewport-output-unavailable")
                self.assertTrue(stream.status.local_cleanup_confirmed)
                self.assertFalse(stream.poll())
        self.assertEqual(len(self.records), 7)
        self.assertTrue(
            all(b"PRIVATE" not in record.snapshot for record in self.records)
        )
        self.pty.send.assert_not_called()

    def test_old_geometry_after_ack_fences_without_sending_or_rewriting_frame(self):
        with self.stream() as stream:
            self.assertTrue(stream.poll())
            old = view.TerminalViewport(
                80, 24, view.ViewportCursor(0, 0, True), ((" ",) * 80,) * 24
            )
            self.assertTrue(stream.resize(2, 2, revision=0))
            with patch.object(view.ManagerTerminalView, "poll", return_value=old):
                self.assertFalse(stream.poll())
            self.assertEqual(stream.failure, "viewport-output-unavailable")
        self.assertEqual(len(self.records), 2)
        self.assertEqual(self.records[-1], frames.ResizeAck(1, 2, 2))

    def test_counters_never_wrap_or_emit_non_exact_browser_integers(self):
        with self.stream() as stream:
            stream._sequence = frames._MAX_COUNTER - 1
            self.assertTrue(stream.poll())
            self.assertEqual(self.records[-1].sequence, frames._MAX_COUNTER)
            self.assertFalse(stream.poll())
            self.assertEqual(stream.failure, "terminal-counter-exhausted")
        with self.stream() as stream:
            self.assertTrue(stream.poll())
            stream._revision = frames._MAX_COUNTER
            self.assertFalse(stream.resize(2, 2, revision=frames._MAX_COUNTER))
            self.assertEqual(stream.failure, "terminal-counter-exhausted")
        self.pty.resize.assert_not_called()

    def test_idle_grant_end_and_interrupt_cleanup_without_transport_receipt(self):
        with self.stream() as stream:
            self.assertTrue(stream.poll())
            self.clock.return_value = self.grant.expires_at
            self.assertFalse(stream.poll())
            self.assertEqual(
                stream.status,
                terminal.TerminalStatus("retired", "authorization-lost", True),
            )
        self.publish.assert_called_once()
        self.clock.return_value = 100.0
        # An ended grant cannot be reused.
        self.access, self.grant = self.approve(manager.Capability.TERMINAL_CONTROL)
        stream = self.stream()
        self.publish.side_effect = KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt), stream:
            stream.poll()
        self.assertEqual(
            stream.status,
            terminal.TerminalStatus("retired", "authorization-lost", True),
        )
        self.assertEqual(self.release.call_count, 2)


@unittest.skipIf(
    tui_terminal.TerminalEmulator is None, "optional pyte unavailable offline"
)
class PytePublisherTests(PublisherFixture):
    def test_actual_projection_serializes_only_literal_typed_screen_and_cursor(self):
        with self.stream() as stream:
            self.pty.read.return_value = (
                b"\x1b]52;c;PRIVATE\x07\x1b]8;;PRIVATE-LINK\x1b\\"
                + "中<&".encode()
                + b"\x1b[6n\x1b[c"
            )
            self.assertTrue(stream.poll())
            record = self.records[-1]
            snapshot = json.loads(record.snapshot.decode("utf-8"))
            self.assertEqual(snapshot["cells"][0][:4], ["中", "", "<", "&"])
            self.assertEqual(
                snapshot["cursor"], {"column": 4, "row": 0, "visible": True}
            )
            self.assertNotIn(b"PRIVATE", record.snapshot)
            self.assertNotIn(b"\\u001b", record.snapshot)
            self.assertLessEqual(len(record.snapshot), view.MAX_VIEWPORT_JSON_BYTES)
        self.pty.send.assert_not_called()


if __name__ == "__main__":
    unittest.main()
