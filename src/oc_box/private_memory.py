"""Linux anonymous-memory files and immutable descriptor seals.

Never substitute a disk-backed temporary file. The libc compatibility path is
only for Python builds without the native binding, not failed native calls.
"""

import errno
import os
import stat
import sys


def create(name: str, *, allow_sealing: bool = False) -> int:
    """Return a new anonymous regular-file descriptor with atomic CLOEXEC."""
    if sys.platform != "linux":
        raise OSError(errno.ENOSYS, "Linux anonymous-memory files are unavailable.")
    flags = getattr(os, "MFD_CLOEXEC", 1)
    if allow_sealing:
        flags |= getattr(os, "MFD_ALLOW_SEALING", 2)
    native = getattr(os, "memfd_create", None)
    if native is not None:
        return native(name, flags)

    encoded_name = os.fsencode(name)
    if b"\0" in encoded_name:
        raise OSError(errno.EINVAL, "Invalid anonymous-memory file name.")
    try:
        # Some standalone Python builds omit os.memfd_create even though their
        # host libc/kernel support it. Do not load ctypes on the native path.
        import ctypes

        libc = ctypes.CDLL(None, use_errno=True)
        memfd_create = libc.memfd_create
        memfd_create.argtypes = [ctypes.c_char_p, ctypes.c_uint]
        memfd_create.restype = ctypes.c_int
        ctypes.set_errno(0)
        fd = memfd_create(encoded_name, flags)
        failure_errno = ctypes.get_errno() if fd < 0 else 0
    except Exception:
        # Loader/symbol/FFI failures are capability failures, not diagnostics
        # containing loader paths or implementation-specific exception text.
        raise OSError(
            errno.ENOSYS, "Linux anonymous-memory files are unavailable."
        ) from None
    if fd < 0:
        code = failure_errno or errno.EIO
        raise OSError(code, os.strerror(code))
    return fd


# These commands and masks are fixed by the Linux UAPI (linux/fcntl.h).
# Some Python builds provide fcntl() without exporting the seal names.
_F_ADD_SEALS = 1024 + 9
_F_GET_SEALS = 1024 + 10
_RESIZE_SEALS = 0x0002 | 0x0004  # F_SEAL_SHRINK | F_SEAL_GROW
_IMMUTABLE_SEALS = _RESIZE_SEALS | 0x0001 | 0x0008  # plus F_SEAL_SEAL | F_SEAL_WRITE


def _seal_fcntl(fd: int, command: int, argument: int = 0) -> int:
    if sys.platform != "linux":
        raise OSError(errno.ENOSYS, "Linux file sealing is unavailable.")
    import fcntl

    return fcntl.fcntl(fd, command, argument)


def seal(fd: int) -> None:
    """Prevent writes, resizing and further seal changes; propagate kernel errors."""
    _seal_fcntl(fd, _F_ADD_SEALS, _IMMUTABLE_SEALS)


def seal_size(fd: int) -> None:
    """Prevent resizing while still allowing writes within the existing size."""
    _seal_fcntl(fd, _F_ADD_SEALS, _RESIZE_SEALS)


def is_sealed(fd: int, *, exact: bool = False) -> bool:
    """Check all four required seals, optionally rejecting any extra seals."""
    seals = _seal_fcntl(fd, _F_GET_SEALS)
    if exact:
        return seals == _IMMUTABLE_SEALS
    return seals & _IMMUTABLE_SEALS == _IMMUTABLE_SEALS


def check() -> None:
    """Probe creation and required descriptor properties without retaining it."""
    fd = create("oc-box-private-output-probe")
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode) or os.get_inheritable(fd):
            raise OSError(
                errno.ENOSYS,
                "Linux anonymous-memory files lack required descriptor support.",
            )
    finally:
        os.close(fd)


def error_message() -> str:
    """Explain a private-memory capability failure without exposing raw errors."""
    return (
        "Linux memfd anonymous-memory file support is unavailable with the current "
        f"Python {sys.executable!r}. It is required for private OpenCode "
        "credential capture. "
        "--no-vault still copies native saved/OAuth auth. "
        "Run 'oc-box doctor --feature private-output' and use a compatible host "
        "Python, for example reinstall with "
        "'uv tool install --force --python /usr/bin/python3 oc-box'."
    )
