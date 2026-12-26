"""Closed terminal command contract on a synthetic, already-approved worker."""

from dataclasses import replace
import os
import socket
from threading import Thread
import unittest
from unittest.mock import patch

from oc_box import tui_terminal, web_manager_access as manager
from oc_box import web_manager_terminal as terminal
from oc_box import web_manager_terminal_commands as commands
from oc_box import web_manager_terminal_frames as frames
from test_web_manager_terminal_frames import FixtureEmulator, PublisherFixture


def packet(op, serial=1, revision=0, body=b"", *, magic=b"OMT\x01", length=None):
    return (
        commands._HEADER.pack(
            magic, op, serial, revision, len(body) if length is None else length
        )
        + body
    )


def typed_input(body=b"x", *, serial=1, revision=0):
    return packet(commands.Operation.INPUT, serial, revision, body)


def resize(columns, rows, *, serial=1, revision=0):
    return packet(
        commands.Operation.RESIZE, serial, revision, commands._SIZE.pack(columns, rows)
    )


def detach(serial=1):
    return packet(commands.Operation.DETACH, serial)


class CommandCodecTests(unittest.TestCase):
    def test_header_bounds_and_exact_record(self):
        bound = terminal.MAX_INPUT
        blob = b"\xff" * bound
        data = typed_input(
            blob, serial=frames._MAX_COUNTER, revision=frames._MAX_COUNTER
        )
        self.assertEqual(len(data), commands.MAX_COMMAND_BYTES)
        self.assertEqual(
            commands.command_size(data[: commands.COMMAND_HEADER_BYTES]), len(data)
        )
        record = commands._decode(data)
        self.assertEqual(record.body, blob)
        self.assertNotIn(r"\xff", repr(record))
        self.assertEqual(
            commands._decode(detach()).operation, commands.Operation.DETACH
        )
        self.assertEqual(commands.command_size(detach()), commands.COMMAND_HEADER_BYTES)

    def test_closed_header_before_body_read(self):
        for value in (
            b"",
            detach() + b"x",
            bytearray(detach()),
            packet(1, body=b"", length=0),
            packet(1, length=terminal.MAX_INPUT + 1),
            packet(1, length=0xFFFFFFFF),
            packet(1, serial=0, length=1),
            packet(1, serial=frames._MAX_COUNTER + 1, length=1),
            packet(1, revision=frames._MAX_COUNTER + 1, length=1),
            packet(2, length=3),
            packet(2, length=5),
            packet(3, revision=1),
            packet(3, length=1),
            packet(0),
            packet(4),
            packet(1, length=1, magic=b"OMT\x02"),
        ):
            with self.assertRaisesRegex(
                commands.TerminalCommandError, "^Terminal command protocol refused\\.$"
            ):
                commands.command_size(value)

    def test_decode_refuses_nonliteral_truncated_trailing_and_bad_geometry(self):
        good = typed_input(b"\x00\x03\xff")
        for value in (
            "input",
            None,
            memoryview(good),
            bytearray(good),
            b'{"api":"shell","command":"not-a-record"}',
            good[:-1],
            good + detach(),
            good + b"x" * commands.MAX_COMMAND_BYTES,
            typed_input(b"x" * (terminal.MAX_INPUT + 1)),
            resize(0, 1),
            resize(1, 0),
            resize(401, 2),
            resize(2, 161),
        ):
            with self.assertRaises(commands.TerminalCommandError):
                commands._decode(value)


class CommandWorkerTests(PublisherFixture):
    def setUp(self):
        super().setUp()
        self.pty.send.return_value = True
        self.enter_context(
            patch.object(tui_terminal, "TerminalEmulator", FixtureEmulator)
        )

    def bind(self, attempt=None):
        attempt = self.stream() if attempt is None else attempt
        binding = commands.TerminalCommandBinding(object(), object(), attempt)
        adapter = commands.ManagerTerminalCommands(
            binding, observe_binding=lambda: self.observed
        )
        self.observed = binding
        return attempt, binding, adapter

    def test_local_socket_records_use_same_worker_and_one_ordered_publisher(self):
        attempt, binding, adapter = self.bind()
        self.assertFalse(adapter.dispatch(typed_input(), binding=binding))
        self.attach.assert_not_called()
        reader, writer = socket.socketpair(type=socket.SOCK_SEQPACKET)
        with reader, writer, attempt:
            reader.settimeout(1)
            writer.settimeout(1)

            def submit(data):
                self.assertEqual(writer.send(data), len(data))
                received = reader.recv(commands.MAX_COMMAND_BYTES + 1)
                return adapter.dispatch(received, binding=binding)

            self.assertTrue(attempt.poll())
            literal = b"\x00\x03\xff\x1b[19~\r"
            self.assertIs(submit(typed_input(literal)), True)
            self.pty.send.assert_called_once_with(literal)
            self.assertEqual(self.records[-1], frames.InputAck(1, 0))
            self.assertIs(submit(resize(10, 4, serial=2)), True)
            self.pty.resize.assert_called_once_with(10, 4)
            self.assertEqual(self.records[-1], frames.ResizeAck(1, 10, 4, command=2))
            self.assertTrue(attempt.poll())
            projected = self.records[-1]
            self.assertEqual((projected.sequence, projected.revision), (2, 1))
            self.assertIs(submit(typed_input(b"b", serial=3, revision=1)), True)
            self.assertEqual(self.records[-1], frames.InputAck(3, 1))
            self.assertEqual(
                submit(detach(4)),
                commands.DetachReceipt(
                    4, terminal.TerminalStatus("retired", "detached", True)
                ),
            )
            self.assertIs(submit(detach(4)), False)
            self.assertFalse(attempt.poll())
        self.assertEqual(
            [type(record) for record in self.records],
            [
                frames.ViewportFrame,
                frames.InputAck,
                frames.ResizeAck,
                frames.ViewportFrame,
                frames.InputAck,
            ],
        )
        self.assertEqual(self.pty.send.call_count, 2)
        self.pty.disconnect.assert_called_once()
        self.release.assert_called_once()
        self.attach.assert_called_once_with(
            self.scope.workspace_id, "ses_fixture", existing_only=True
        )

    def test_exact_binding_is_not_a_wire_credential_and_cannot_rebind_attempt(self):
        attempt, binding, adapter = self.bind()
        with self.assertRaisesRegex(
            frames.TerminalFramesError, "^terminal-command-binding-unavailable$"
        ):
            self.bind(attempt)
        with attempt:
            self.assertTrue(attempt.poll())
            for other in (
                None,
                replace(binding),
                replace(binding, stream=object()),
                replace(binding, window=object()),
            ):
                # The wrong binding cannot even send a protocol fault to this worker.
                self.assertFalse(adapter.dispatch(b"malformed", binding=other))
            self.pty.send.assert_not_called()
            self.release.assert_not_called()
            self.assertEqual(attempt.status.state, "local-client")
            self.assertFalse(
                attempt.resize(2, 2, revision=0)
            )  # No alternate unbound resize.
            self.assertTrue(adapter.dispatch(typed_input(), binding=binding))
            self.pty.send.assert_called_once_with(b"x")
            self.observed = replace(binding, window=object())
            self.assertFalse(attempt.poll())  # Binding loss is observed even when idle.
            self.assertEqual(attempt.status.reason, "authorization-lost")
            self.assertFalse(adapter.dispatch(typed_input(serial=2), binding=binding))
        self.release.assert_called_once()

    def test_binding_loss_before_entry_never_attaches(self):
        attempt, binding, adapter = self.bind()
        self.observed = replace(binding)
        with attempt:
            self.assertFalse(adapter.dispatch(detach(), binding=binding))
            self.assertEqual(attempt.status.reason, "authorization-lost")
        self.attach.assert_not_called()
        self.pty.send.assert_not_called()
        self.publish.assert_not_called()

    def test_command_binding_does_not_replace_explicit_terminal_approval(self):
        access, grant = self.approve(manager.Capability.STATUS)
        attempt, binding, adapter = self.bind(
            self.stream(
                access=access,
                grant=grant,
                approval=frames.TerminalApproval(grant, self.target),
            )
        )
        with attempt:
            self.assertFalse(adapter.dispatch(typed_input(), binding=binding))
            self.assertEqual(attempt.status.reason, "authorization-lost")
        self.attach.assert_not_called()
        self.publish.assert_not_called()

    def test_stale_geometry_or_missing_projection_never_admits_input(self):
        for mode in ("first-frame", "post-resize", "stale"):
            with self.subTest(mode=mode):
                self.pty.reset_mock()
                attempt, binding, adapter = self.bind()
                with attempt:
                    serial, revision = 1, 0
                    if mode != "first-frame":
                        self.assertTrue(attempt.poll())
                        self.assertTrue(adapter.dispatch(resize(2, 2), binding=binding))
                        serial = 2
                        if mode == "post-resize":
                            revision = 1
                        else:
                            self.assertTrue(attempt.poll())
                    self.assertFalse(
                        adapter.dispatch(
                            typed_input(serial=serial, revision=revision),
                            binding=binding,
                        )
                    )
                    self.assertEqual(attempt.status.state, "retired")
                    self.pty.send.assert_not_called()

    def test_replay_gap_or_malformed_record_fences_without_retry(self):
        for invalid in (typed_input(serial=1), typed_input(serial=3), detach(2) + b"x"):
            with self.subTest(invalid=invalid[: commands.COMMAND_HEADER_BYTES]):
                self.pty.send.reset_mock()
                attempt, binding, adapter = self.bind()
                with attempt:
                    self.assertTrue(attempt.poll())
                    self.assertTrue(adapter.dispatch(typed_input(), binding=binding))
                    with self.assertRaisesRegex(
                        commands.TerminalCommandError,
                        "^Terminal command protocol refused\\.$",
                    ):
                        adapter.dispatch(invalid, binding=binding)
                    self.assertFalse(
                        adapter.dispatch(typed_input(serial=2), binding=binding)
                    )
                    self.assertEqual(attempt.status.reason, "authorization-lost")
                self.pty.send.assert_called_once_with(b"x")

    def test_scope_revocation_during_local_write_or_ack_cannot_authorize_replay(self):
        for when in ("write", "ack"):
            with self.subTest(when=when):
                self.publish.reset_mock(side_effect=True)
                self.publish.side_effect = self.accept
                self.pty.send.reset_mock(side_effect=True)
                attempt, binding, adapter = self.bind()
                with attempt:
                    self.assertTrue(attempt.poll())

                    def lose():
                        self.observed = replace(binding, stream=object())

                    if when == "write":

                        def write(_):
                            lose()
                            return True

                        self.pty.send.side_effect = write
                    else:

                        def send_ack(record, *, deadline, authorize):
                            self.assertIs(type(record), frames.InputAck)
                            self.assertTrue(authorize())
                            lose()  # In-flight authority is lost during a backpressure wait.
                            self.assertFalse(authorize())
                            return False

                        self.publish.side_effect = send_ack
                    self.assertFalse(adapter.dispatch(typed_input(), binding=binding))
                    self.assertFalse(adapter.dispatch(typed_input(), binding=binding))
                    self.assertEqual(attempt.status.reason, "authorization-lost")
                    self.assertTrue(attempt.status.local_cleanup_confirmed)
                self.pty.send.assert_called_once_with(b"x")
                self.assertEqual(self.publish.call_count, 1 if when == "write" else 2)

    def test_detach_while_resize_has_no_frame_preserves_cleanup_uncertainty(self):
        self.release.side_effect = RuntimeError("PRIVATE cleanup error")
        attempt, binding, adapter = self.bind()
        with attempt:
            self.assertTrue(attempt.poll())
            self.assertTrue(adapter.dispatch(resize(2, 2), binding=binding))
            receipt = adapter.dispatch(detach(2), binding=binding)
            self.assertEqual(
                receipt,
                commands.DetachReceipt(
                    2, terminal.TerminalStatus("retired", "detached", False)
                ),
            )
            self.assertNotIn("PRIVATE", repr(receipt))
            self.assertFalse(attempt.poll())
        self.pty.send.assert_not_called()
        self.release.assert_called_once()
        self.assertEqual(len(self.records), 2)

    def test_lost_authority_cannot_turn_into_a_detach_receipt(self):
        attempt, binding, adapter = self.bind()
        with attempt:
            self.assertTrue(attempt.poll())
            self.observed = replace(binding, stream=object())
            self.assertFalse(adapter.dispatch(detach(), binding=binding))
            self.assertEqual(attempt.status.reason, "authorization-lost")
            self.assertTrue(attempt.status.local_cleanup_confirmed)
        self.pty.send.assert_not_called()
        self.release.assert_called_once()

    def test_unverified_pty_write_retires_without_input_ack(self):
        self.pty.send.return_value = False
        attempt, binding, adapter = self.bind()
        with attempt:
            self.assertTrue(attempt.poll())
            self.assertFalse(adapter.dispatch(typed_input(), binding=binding))
            self.assertFalse(adapter.dispatch(typed_input(), binding=binding))
            self.assertEqual(attempt.failure, "terminal-input-unverified")
        self.pty.send.assert_called_once_with(b"x")
        self.assertEqual(len(self.records), 1)

    def test_cross_thread_and_reentrancy_do_not_spend_a_command(self):
        attempt, binding, adapter = self.bind()
        replies = []
        with attempt:
            self.assertTrue(attempt.poll())

            def cross_thread():
                try:
                    replies.append(adapter.dispatch(typed_input(), binding=binding))
                except frames.TerminalFramesError:
                    replies.append("worker-refused")

            background = Thread(target=cross_thread)
            background.start()
            background.join(2)
            self.assertFalse(background.is_alive())
            self.assertEqual(replies, ["worker-refused"])

            def publish(record, *, deadline, authorize):
                with self.assertRaisesRegex(
                    frames.TerminalFramesError, "^terminal-frame-worker-required$"
                ):
                    adapter.dispatch(detach(2), binding=binding)
                return self.accept(record, deadline=deadline, authorize=authorize)

            self.publish.side_effect = publish
            self.assertTrue(adapter.dispatch(typed_input(), binding=binding))
            self.assertIsInstance(
                adapter.dispatch(detach(2), binding=binding), commands.DetachReceipt
            )
        self.pty.send.assert_called_once_with(b"x")
        self.release.assert_called_once()

    def test_paste_is_stripped_of_controls_and_bracketed_only_when_asked_for(self):
        attempt, binding, adapter = self.bind()
        with attempt:
            self.assertTrue(attempt.poll())
            text = b"one\r\ntwo\x1b[201~\x03\x1d\xc2\x9b\tend"
            paste = packet(commands.Operation.PASTE, 1, 0, text)
            self.assertIs(adapter.dispatch(paste, binding=binding), True)
            self.pty.send.assert_called_once_with(b"one\rtwo[201~\tend")
            self.assertEqual(self.records[-1], frames.InputAck(1, 0))
            self.pty.send.reset_mock()
            attempt._view._emulator.bracketed_paste = True
            paste = packet(commands.Operation.PASTE, 2, 0, b"a\nb")
            self.assertIs(adapter.dispatch(paste, binding=binding), True)
            self.pty.send.assert_called_once_with(b"\x1b[200~a\rb\x1b[201~")
            self.pty.send.reset_mock()
            # Nothing left to write is still acknowledged.
            paste = packet(commands.Operation.PASTE, 3, 0, b"\x1b\x00")
            self.assertIs(adapter.dispatch(paste, binding=binding), True)
            self.pty.send.assert_not_called()
            self.assertEqual(self.records[-1], frames.InputAck(3, 0))


class LocalWriteTests(unittest.TestCase):
    def test_manager_pty_partial_pipe_write_stays_unqueued(self):
        read_fd, write_fd = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
        self.addCleanup(os.close, read_fd)
        pty = terminal._BoundedPTY()
        pty.fd = write_fd
        pty.state = "connected"
        self.addCleanup(pty.disconnect)
        fill = b"f" * os.fpathconf(write_fd, "PC_PIPE_BUF")
        with self.assertRaises(BlockingIOError):
            while True:
                os.write(write_fd, fill)
        self.assertFalse(pty.send(b"z"))  # No room, no retained byte.
        self.assertEqual(os.read(read_fd, len(fill)), fill)
        self.assertFalse(
            pty.send(b"x" * (2 * len(fill)))
        )  # A prefix can reach the kernel.
        drained = b""
        with self.assertRaises(BlockingIOError):
            while True:
                drained += os.read(read_fd, len(fill))
        self.assertEqual(drained[-len(fill) :], b"x" * len(fill))
        self.assertNotIn(b"z", drained)
        self.assertEqual(pty._pending, b"")
        self.assertTrue(pty.send(b"\x03"))
        self.assertEqual(os.read(read_fd, 1), b"\x03")

    def test_a_write_taken_in_pieces_completes_while_output_is_drained(self):
        read_fd, write_fd = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
        self.addCleanup(os.close, read_fd)
        pty = terminal._BoundedPTY()
        pty.fd = write_fd
        pty.state = "connected"
        self.addCleanup(pty.disconnect)
        received = bytearray()

        def drain():
            try:
                received.extend(os.read(read_fd, 4096))
            except BlockingIOError:
                pass

        pty.drain = drain
        data = bytes(range(256)) * 1024  # Far more than the pipe holds.
        data = data[: terminal.MAX_WRITE]
        self.assertTrue(pty.send(data))
        while len(received) < len(data):
            drain()
        self.assertEqual(bytes(received), data)
        self.assertFalse(pty.send(data + b"x"))


if __name__ == "__main__":
    unittest.main()
