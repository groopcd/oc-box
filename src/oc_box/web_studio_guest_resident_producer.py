"""Keep one local Podman executable pinned for the conversion offer."""

from contextlib import contextmanager
from dataclasses import dataclass
import os
from pathlib import Path
import shutil
import stat
from typing import Callable

if __package__:
    from . import runtime_safeguard
    from .web_studio_guest_owner import GuestOwnerError
else:
    import runtime_safeguard
    from web_studio_guest_owner import GuestOwnerError


def _require(ok):
    if not ok:
        raise GuestOwnerError()


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _EnginePin:
    environment: tuple[tuple[str, str], ...]
    _prefix: Callable[[], tuple[str, str]]

    def __call__(self):
        return self._prefix()


@contextmanager
def _pin_engine(environment):
    """Keep the original local Podman executable for the carrier and its borrows."""
    environment = tuple(sorted(dict(environment).items()))
    found = shutil.which("podman", path=dict(environment).get("PATH", os.defpath))
    _require(found is not None)
    path = Path(found).resolve(strict=True)
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    held = True
    try:
        info = os.fstat(fd)
        stamp = runtime_safeguard._signature(info)
        pid = os.getpid()
        _require(
            stat.S_ISREG(info.st_mode)
            and not info.st_mode & (stat.S_ISUID | stat.S_ISGID | 0o022)
            and info.st_mode & 0o111
            and os.pread(fd, 4, 0) == b"\x7fELF"
        )

        def prefix():
            _require(
                held
                and os.getpid() == pid
                and runtime_safeguard._signature(os.fstat(fd)) == stamp
            )
            return (f"/proc/{pid}/fd/{fd}", "--remote=false")

        yield _EnginePin(environment, prefix)
    finally:
        held = False
        os.close(fd)
