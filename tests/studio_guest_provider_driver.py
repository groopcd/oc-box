"""Fixture-only receipt driver for one already-spawned Studio provider child."""

import io
import json
import os
import select
import signal
import stat
import subprocess
from threading import current_thread
from time import monotonic

from oc_box.opencode_v2_io import _wait_exact_child
from studio_fixture_provider import GUEST_PORT, _FINISH, _PROTOCOL


_CANCEL_SECONDS = 2


def _wire(event, **fields):
    return (
        json.dumps(
            {"protocol": _PROTOCOL, "event": event, **fields}, separators=(",", ":")
        )
        + "\n"
    ).encode("ascii")


_READY = _wire("ready", port=GUEST_PORT)
_COMPLETE = _wire("result", status="complete", requests=1, completed=1)


class ProviderReceiptError(ValueError):
    """Fixed fixture errors only; never interpolate process data."""


def _require(condition):
    if not condition:
        raise ProviderReceiptError("Studio guest provider receipt was not verified.")


def _remaining(deadline):
    remaining = deadline - monotonic()
    _require(remaining > 0)
    return remaining


def _pipe_stamp(stream):
    _require(type(stream) is io.FileIO and not stream.closed)
    fd = stream.fileno()
    info = os.fstat(fd)
    _require(stat.S_ISFIFO(info.st_mode) and not os.get_inheritable(fd))
    return fd, info.st_dev, info.st_ino


class GuestProviderDriver:
    """Take exclusive I/O and reap ownership of one injected direct child.

    The producer must supply the original private, unbuffered Popen pipes
    with stderr separately discarded. Do not poll, read, write, or reap them
    elsewhere. Trusted callbacks take the absolute deadline: current must
    check the same live fixture scope; verify_send must independently verify
    the exact settled native turn. Neither result may come from browser or
    provider frames. This driver does not spawn or attest a guest process.
    """

    def __init__(self, child, *, deadline, current, verify_send):
        now = monotonic()
        try:
            _require(
                type(child) is subprocess.Popen
                and type(child.pid) is int
                and child.pid > 0
                and child.returncode is None
                and child.stderr is None
                and signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL
                and type(deadline) in (int, float)
                and now < deadline <= now + 90
                and callable(current)
                and callable(verify_send)
            )
            pipes = (child.stdin, child.stdout)
            stamps = tuple(_pipe_stamp(stream) for stream in pipes)
            _require(
                pipes[0].writable()
                and pipes[1].readable()
                and stamps[0][1:] != stamps[1][1:]
            )
            for fd, _, _ in stamps:
                os.set_blocking(fd, False)
        except (OSError, ValueError):
            raise ProviderReceiptError(
                "Studio guest provider handoff was refused."
            ) from None
        self._child, self._pid = child, child.pid
        self._pipes, self._stamps = pipes, stamps
        self._deadline, self._current, self._verify_send = (
            deadline,
            current,
            verify_send,
        )
        self._thread = current_thread()
        self._phase = "new"
        self._closed = [False, False]
        self._reaped = self._cleanup_attempted = self._cleanup_confirmed = False

    @property
    def cleanup_confirmed(self):
        """Local direct-child reap and original pipe closure only."""
        return self._cleanup_confirmed

    def _thread_check(self):
        _require(current_thread() is self._thread)

    def __enter__(self):
        self._thread_check()
        _require(self._phase == "new")
        self._phase = "entered"
        return self

    def __exit__(self, kind, *_):
        if self._phase == "complete":
            return
        cleaned = self.cancel()
        if kind is None:
            raise ProviderReceiptError(
                "Studio guest provider receipt was not verified."
                if cleaned
                else "Studio guest provider cleanup could not be verified."
            )

    def _child_check(self):
        _require(
            self._child.pid == self._pid
            and self._child.returncode is None
            and signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL
        )

    def _fd(self, index):
        stream = self._pipes[index]
        same = self._child.stdout if index else self._child.stdin
        _require(same is stream and _pipe_stamp(stream) == self._stamps[index])
        fd = self._stamps[index][0]
        _require(not os.get_blocking(fd))
        return fd

    def _close_pipe(self, index):
        if not self._closed[index]:
            self._fd(index)
            self._pipes[index].close()
            _require(self._pipes[index].closed)
            self._closed[index] = True

    def _live(self, deadline):
        _remaining(deadline)
        _require(self._current(deadline) is True)
        _remaining(deadline)
        _require(self._phase in ("opening", "finishing"))
        if not self._reaped:
            self._child_check()

    def _read(self, size, deadline):
        while True:
            self._live(deadline)
            fd = self._fd(1)
            readable, _, _ = select.select([fd], [], [], _remaining(deadline))
            _require(bool(readable))
            self._live(deadline)
            try:
                return os.read(self._fd(1), size)
            except BlockingIOError:
                continue

    def _expect(self, frame, deadline):
        while frame:
            chunk = self._read(len(frame), deadline)
            _require(chunk and frame.startswith(chunk))
            frame = frame[len(chunk) :]

    def _quiet(self, deadline):
        self._live(deadline)
        # A buffered duplicate, early result, or EOF is not an idle provider.
        try:
            os.read(self._fd(1), 1)
        except BlockingIOError:
            _require(
                os.waitid(os.P_PID, self._pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                is None
            )
            return
        _require(False)

    def _reap(self, deadline):
        if not self._reaped:
            self._child_check()
            _wait_exact_child(self._child, _remaining(deadline))
            self._reaped = True

    def ready(self):
        return self._ready(_READY)

    def _ready(self, frame):
        self._thread_check()
        _require(self._phase == "entered")
        self._phase = "opening"
        deadline = min(self._deadline, monotonic() + 15)
        try:
            self._expect(frame, deadline)
            self._quiet(deadline)
        except (Exception, KeyboardInterrupt) as error:
            self._phase = "failed"
            if isinstance(error, KeyboardInterrupt):
                raise
            raise ProviderReceiptError(
                "Studio guest provider readiness was not verified."
            ) from None
        self._phase = "ready"
        return GUEST_PORT

    def finish(self):
        """Verify the trusted turn, spend FINISH once, then require EOF and reap."""
        self._finish(lambda deadline: self._expect(_COMPLETE, deadline))

    def _finish(self, read_result):
        self._thread_check()
        _require(self._phase == "ready")
        self._phase = "finishing"  # Consume this attempt before the verifier or write.
        deadline = min(self._deadline, monotonic() + 20)
        try:
            self._quiet(deadline)
            _require(self._verify_send(deadline) is True)
            self._quiet(deadline)
            # One nonblocking atomic pipe write, no replay after any error.
            _remaining(deadline)
            _require(os.write(self._fd(0), _FINISH) == len(_FINISH))
            self._close_pipe(0)
            result = read_result(deadline)
            _require(self._read(1, deadline) == b"")
            self._reap(deadline)
            _require(self._child.returncode == 0)
            self._live(deadline)
            self._close_pipe(1)
            _remaining(deadline)
        except (Exception, KeyboardInterrupt) as error:
            self._phase = "failed"
            if isinstance(error, KeyboardInterrupt):
                raise
            raise ProviderReceiptError(
                "Studio guest provider completion was not verified."
            ) from None
        self._phase = "complete"
        self._cleanup_confirmed = True
        return result

    def cancel(self):
        """Close the original control without more bytes; never signal or replay."""
        self._thread_check()
        if self._phase == "complete" or self._cleanup_attempted:
            return self._cleanup_confirmed
        self._cleanup_attempted = True
        self._phase = "canceled"
        deadline = monotonic() + _CANCEL_SECONDS
        try:
            for index in (0, 1):
                try:
                    self._close_pipe(index)
                except (OSError, ValueError):
                    pass
            self._reap(deadline)
        except (OSError, ValueError, subprocess.SubprocessError, KeyboardInterrupt):
            return False
        self._cleanup_confirmed = all(self._closed) and monotonic() < deadline
        return self._cleanup_confirmed
