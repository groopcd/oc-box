"""Kernel process-start identity checks for pinned Linux /proc entries."""

from contextlib import ExitStack, contextmanager
import os
import re

if __package__:
    from . import file_preview_io as linux
else:
    import file_preview_io as linux


_DIRECTORY = os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC


class ProcessIdentityError(ValueError):
    """Fixed refusal when a process start tick cannot be verified."""


@contextmanager
def _fixed_errors():
    try:
        yield
    except ProcessIdentityError:
        raise
    except (OSError, ValueError):
        raise ProcessIdentityError("process-binding-unverified") from None


def _process_start(proc, expected_pid):
    data = linux._proc_read(proc, b"stat", 8192)
    # comm can contain spaces and parentheses. The trailing fields cannot.
    prefix, end, tail = data.rpartition(b") ")
    fields = tail.split()
    if (
        not end
        or not prefix.startswith(str(expected_pid).encode() + b" (")
        or len(fields) <= 19
        or fields[0] in (b"Z", b"X", b"x")
        or not re.fullmatch(rb"[0-9]{1,20}", fields[19])
        or int(fields[19]) == 0
    ):
        raise ProcessIdentityError("process-binding-unverified")
    return int(fields[19])


def observe_process_start(pid):
    """Sample an externally selected PID; caller still verifies its resource."""
    if type(pid) is not int or not 1 <= pid < 2**31:
        raise ProcessIdentityError("process-binding-unverified")
    with _fixed_errors(), ExitStack() as stack:
        proc = linux._keep(stack, os.open("/proc", _DIRECTORY | os.O_NOFOLLOW))
        if (
            not linux._procfs(proc)
            or os.readlink(b"self", dir_fd=proc) != str(os.getpid()).encode()
        ):
            raise ProcessIdentityError("process-binding-unverified")
        target = linux._keep(stack, linux._openat2(proc, str(pid).encode(), _DIRECTORY))
        return _process_start(target, pid)
