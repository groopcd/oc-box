"""Unserved command records for one already approved terminal worker."""

from dataclasses import dataclass, field
from enum import IntEnum
import struct

if __package__:
    from . import web_manager_terminal as terminal
    from . import web_manager_terminal_frames as frames
    from .web_manager_terminal_view import valid_viewport_size
else:
    import web_manager_terminal as terminal
    import web_manager_terminal_frames as frames
    from web_manager_terminal_view import valid_viewport_size


_VERSION = b"OMT\x01"
_HEADER = struct.Struct("!4sBQQI")  # version, opcode, serial, revision, body length
_SIZE = struct.Struct("!HH")  # columns, rows
COMMAND_HEADER_BYTES = _HEADER.size
MAX_COMMAND_BYTES = COMMAND_HEADER_BYTES + terminal.MAX_INPUT


class Operation(IntEnum):
    INPUT = 1
    RESIZE = 2
    DETACH = 3
    PASTE = 4


class TerminalCommandError(ValueError):
    def __init__(self):
        super().__init__("Terminal command protocol refused.")


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class TerminalCommandBinding:
    """Private, exact observation of the original stream and manager document.

    Neither field is a browser claim or a wire credential. The popup does not
    get a stream; all traffic comes from the original manager document.
    """

    stream: object
    window: object
    attempt: frames.ManagerTerminalFrames


@dataclass(frozen=True, slots=True)
class DetachReceipt:
    """Local only: no proof of receipt delivery, native exit or controller release."""

    command: int
    status: terminal.TerminalStatus


@dataclass(frozen=True, slots=True)
class _Command:
    operation: Operation
    serial: int
    revision: int
    body: bytes = field(repr=False)


def _header(header):
    if type(header) is not bytes or len(header) != COMMAND_HEADER_BYTES:
        raise TerminalCommandError()
    version, op, serial, revision, length = _HEADER.unpack(header)
    if (
        version != _VERSION
        or not 1 <= serial <= frames._MAX_COUNTER
        or revision > frames._MAX_COUNTER
    ):
        raise TerminalCommandError()
    if op in (Operation.INPUT, Operation.PASTE) and 0 < length <= terminal.MAX_INPUT:
        return Operation(op), serial, revision, length
    if op == Operation.RESIZE and length == _SIZE.size:
        return Operation.RESIZE, serial, revision, length
    if op == Operation.DETACH and length == revision == 0:
        return Operation.DETACH, serial, revision, length
    raise TerminalCommandError()


def command_size(header):
    """Check a fixed header before a transport allocates or reads its body."""
    return COMMAND_HEADER_BYTES + _header(header)[3]


def _decode(record):
    if (
        type(record) is not bytes
        or not COMMAND_HEADER_BYTES <= len(record) <= MAX_COMMAND_BYTES
    ):
        raise TerminalCommandError()
    op, serial, revision, length = _header(record[:COMMAND_HEADER_BYTES])
    if len(record) != COMMAND_HEADER_BYTES + length:
        raise TerminalCommandError()
    body = record[COMMAND_HEADER_BYTES:]
    if op is Operation.RESIZE and not valid_viewport_size(*_SIZE.unpack(body)):
        raise TerminalCommandError()
    return _Command(op, serial, revision, body)


class ManagerTerminalCommands:
    """Spend one private binding before entering the exact frame publisher.

    All operations run synchronously on that worker. The supervisor passes
    each complete, already bounded binary record with its independently
    authenticated binding and keeps at most one command in flight.
    ``observe_binding()`` must be a fast, non-reentrant, current observation
    of the exact original manager document and stream. It must not mint a
    replacement; the worker also checks its original approval, target and
    owner. A packet carries no identity or process-launch arguments.

    InputAck and ResizeAck use the same publisher as viewport frames.
    ``dispatch`` returns True only for an acknowledged local update, False
    for refusal/uncertainty, or the exact DetachReceipt for the supervisor.
    False does not mean no bytes reached the PTY. The supervisor must
    independently authorize routing a final receipt; it is not display
    authority or native cleanup. No queue, replay, or implicit attach.
    The supervisor owns idle checks and final cleanup on the worker.
    """

    def __init__(self, binding, *, observe_binding):
        if (
            type(binding) is not TerminalCommandBinding
            or type(binding.attempt) is not frames.ManagerTerminalFrames
            or binding.stream is None
            or binding.window is None
            or not callable(observe_binding)
        ):
            raise TerminalCommandError()
        self._binding = binding
        self._attempt = binding.attempt
        self._serial = 0
        self._finished = False
        self._attempt._bind_commands(lambda: observe_binding() is binding)

    def _fence(self):
        self._finished = True
        self._attempt.revoke()
        self._attempt.close()
        return False

    def dispatch(self, record, *, binding):
        # Also rejects cross-thread and publication-callback reentrancy.
        status = self._attempt.status
        if (
            binding is not self._binding
            or self._finished
            or status.state != "local-client"
        ):
            return False
        try:
            command = _decode(record)
            if command.serial != self._serial + 1:
                raise TerminalCommandError()
        except TerminalCommandError:
            self._fence()
            raise

        self._serial = command.serial
        if command.operation is Operation.DETACH:
            self._finished = True
            status = self._attempt._detach_command()
            return (
                DetachReceipt(command.serial, status)
                if status is not None
                else self._fence()
            )
        if command.operation in (Operation.INPUT, Operation.PASTE):
            hand_over = (
                self._attempt.paste
                if command.operation is Operation.PASTE
                else self._attempt.input
            )
            accepted = hand_over(
                command.body, revision=command.revision, command=command.serial
            )
        else:
            accepted = self._attempt.resize(
                *_SIZE.unpack(command.body),
                revision=command.revision,
                command=command.serial,
            )
        return accepted is True or self._fence()
