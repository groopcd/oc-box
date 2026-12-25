"""The controlling host terminal that Studio and its offers read from."""

from contextlib import contextmanager
import os
import select
import termios
from time import monotonic


_SLICE = 0.1


class _Terminal:
    def __init__(self, fd):
        self.fd = fd

    def check(self):
        if not os.isatty(self.fd) or os.tcgetpgrp(self.fd) != os.getpgrp():
            raise OSError()
        flags = termios.tcgetattr(self.fd)[3]
        if not (flags & termios.ICANON and flags & termios.ISIG):
            raise OSError()

    def write(self, text, *, deadline):
        data = memoryview(text.encode("ascii"))
        while data:
            self.check()
            remaining = deadline - monotonic()
            if remaining <= 0:
                raise TimeoutError()
            if select.select([], [self.fd], [], min(remaining, _SLICE))[1]:
                try:
                    count = os.write(self.fd, data)
                except BlockingIOError:
                    continue
                if not count:
                    raise OSError()
                data = data[count:]

    def line(self, *, deadline, cancelled):
        while not cancelled() and monotonic() < deadline:
            self.check()
            if not select.select(
                [self.fd], [], [], min(_SLICE, max(0, deadline - monotonic()))
            )[0]:
                continue
            self.check()
            if monotonic() >= deadline or cancelled():
                return None
            try:
                value = os.read(self.fd, 32)
            except BlockingIOError:
                continue
            if not value:
                raise EOFError()
            return value  # No decoding, echoing, logging, or second prompt.
        return None

    def discard_typeahead(self):
        self.check()
        termios.tcflush(self.fd, termios.TCIFLUSH)


@contextmanager
def _terminal():
    fd = os.open("/dev/tty", os.O_RDWR | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOCTTY)
    try:
        terminal = _Terminal(fd)
        terminal.check()
        yield terminal
    finally:
        os.close(fd)
