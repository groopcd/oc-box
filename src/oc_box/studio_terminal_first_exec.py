"""Unserved ELF byte-custody prerequisite for the original owner's Terminal.

The inventory is the reviewed Bash ELF graph from one x86-64 Bookworm OCI
manifest. Checking the exact bytes also binds its reviewed PT_INTERP and
DT_NEEDED declarations; this is neither an ELF parser nor a loader resolver.
The inventory is base-image evidence, not evidence about the effective
workspace root. This module accepts no scripts, Python runtime, other Bash
builds, or inventories derived from the files under review.

The caller still needs an independent pre-exec proof that the original
workspace will consume these very inodes. That proof must cover the actual
exec and its interpreter alias, loader search (including preload, cache,
hwcaps and environment), and Bash's startup inputs. Neither a read-only mount
nor a path/metadata recheck excludes writes through another alias. This
module only holds sealed bytes, and never opens workspace paths, provisions a
loader view, or admits a process.
"""

from contextlib import contextmanager, ExitStack
import fcntl
from hashlib import sha256
import os
import stat
import sys
from time import monotonic
from typing import NamedTuple

if __package__:
    from . import private_memory
else:
    import private_memory


class BashELFFds(NamedTuple):
    bash: int
    loader: int
    libtinfo: int
    libc: int


# OCI manifest sha256:1284ed9f6807edb3fb05db99bce501971395b964ea445bc6d19d4eb5712ffeb6
# Offline program-header and dynamic-table review (never ldd):
#   bash: PT_INTERP /lib64/ld-linux-x86-64.so.2; NEEDED libtinfo.so.6, libc.so.6
#   loader: SONAME ld-linux-x86-64.so.2; no PT_INTERP or NEEDED
#   libtinfo: SONAME libtinfo.so.6; NEEDED libc.so.6; no PT_INTERP
#   libc: SONAME libc.so.6; NEEDED ld-linux-x86-64.so.2; same PT_INTERP as bash
# None has RPATH, RUNPATH, filter, auxiliary or audit tags. libc's PT_INTERP
# is not a second kernel exec when loaded as a library.
#
# Sizes also bound total reads to under 4 MiB. Modes describe private sealed
# pins, not the modes of the original archive members.
_REVIEWED = (
    (
        1265648,
        0o500,
        "55b89ab22bee4792a210f493a53fb066accd5d30b69837c28d98be5ff863efcf",
    ),
    (215000, 0o500, "02bcda52c1a5dfc236f94d9e5255b4a0e26347d8a372a5223b650e31f291ce3c"),
    (204088, 0o400, "5c19747909b3815b996ac20b94bccb1faf1c6ff1ad240b05792ee4feab733a88"),
    (
        1926232,
        0o400,
        "6b4a45352fd0c540a9c7c718f35ce8c8e46a4e482f9d3885a910c32d1a0e1421",
    ),
)


class FirstExecArtifactError(ValueError):
    def __init__(self):
        super().__init__(
            "The reviewed terminal ELF artifact inventory could not be verified."
        )


def _require(ok):
    if not ok:
        raise FirstExecArtifactError()


def _budget(deadline):
    now = monotonic()
    _require(type(deadline) in (float, int) and now < deadline <= now + 30)


def _stamp(fd, size, mode):
    info = os.fstat(fd)
    _require(
        stat.S_ISREG(info.st_mode)
        and info.st_nlink == 0
        and info.st_uid == os.geteuid()
        and stat.S_IMODE(info.st_mode) == mode
        and info.st_size == size
        and (fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE) == os.O_RDONLY
        and not os.get_inheritable(fd)
        and private_memory.is_sealed(fd)
    )
    return (info.st_dev, info.st_ino, info.st_gid, info.st_ctime_ns, info.st_mtime_ns)


def _check_digest(fd, size, expected, deadline):
    digest = sha256()
    offset = 0
    while offset < size:
        _budget(deadline)
        chunk = os.pread(fd, min(256 * 1024, size - offset), offset)
        _require(chunk)
        digest.update(chunk)
        offset += len(chunk)
    _require(digest.hexdigest() == expected)


class _PinnedBashELFs:
    def __init__(self, fds, stamps):
        self._owner = os.getpid()
        self._fds = fds
        self._stamps = stamps

    def recheck(self, *, deadline):
        """Return the same borrowed pins while this context is current."""
        try:
            _budget(deadline)
            _require(os.getpid() == self._owner and self._fds is not None)
            for fd, (size, mode, _), stamp in zip(
                self._fds, _REVIEWED, self._stamps, strict=True
            ):
                # The seals hold the measured bytes. The stamp is only for
                # descriptor identity and metadata, including chmod changes.
                _require(_stamp(fd, size, mode) == stamp)
            _budget(deadline)
        except (OSError, FirstExecArtifactError):
            self._fds = None
            raise FirstExecArtifactError() from None
        return self._fds


@contextmanager
def pin_bash_elfs(sources: BashELFFds, *, deadline):
    """Borrow read-only, already sealed descriptors; retain private duplicates.

    The caller owns the source FDs and keeps them stable until they have been
    duplicated. The returned holder owns its CLOEXEC pins until context exit.
    No independent review is conferred on the source paths or transport.
    """
    _budget(deadline)
    _require(sys.platform == "linux" and os.uname().machine == "x86_64")
    _require(
        type(sources) is BashELFFds
        and all(type(fd) is int and fd >= 3 for fd in sources)
    )
    with ExitStack() as held:
        fds = []
        stamps = []
        try:
            for source, (size, mode, expected) in zip(sources, _REVIEWED, strict=True):
                _budget(deadline)
                fd = os.dup(source)
                held.callback(os.close, fd)
                fds.append(fd)
                stamps.append(_stamp(fd, size, mode))
                _check_digest(fd, size, expected, deadline)
        except OSError:
            raise FirstExecArtifactError() from None
        closure = _PinnedBashELFs(BashELFFds(*fds), tuple(stamps))
        closure.recheck(deadline=deadline)
        try:
            yield closure
        finally:
            closure._fds = None
