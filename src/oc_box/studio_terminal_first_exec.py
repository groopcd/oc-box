"""ELF byte custody for the original owner's Terminal.

The inventories are the reviewed x86-64 Bookworm Bash graph and its union
with stock OpenCode 2.4.1 and the embedded PTY daemon. Checking exact bytes
also binds their reviewed PT_INTERP and DT_NEEDED declarations; this is
neither an ELF parser nor a loader resolver.
The inventory is base-image evidence, not evidence about the effective
workspace root. This module accepts no scripts, Python runtime, other Bash
builds, or inventories derived from the files under review.

The caller still needs an independent pre-exec proof that the original
workspace consumes an immutable view of these exact bytes. That proof must
cover the actual executable and its interpreter alias, loader search
(including preload, cache, hwcaps and environment), and Bash startup inputs.
This module holds sealed bytes; it never opens workspace paths or admits exec.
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


class SharedELFFds(NamedTuple):
    bash: int
    loader: int
    libtinfo: int
    libc: int
    libpthread: int
    libdl: int
    libm: int
    librt: int
    libutil: int
    native: int
    daemon: int


# OCI manifest sha256:1284ed9f6807edb3fb05db99bce501971395b964ea445bc6d19d4eb5712ffeb6
# Offline program-header and dynamic-table review (never ldd):
#   bash: PT_INTERP /lib64/ld-linux-x86-64.so.2; NEEDED libtinfo.so.6, libc.so.6
#   loader: SONAME ld-linux-x86-64.so.2; no PT_INTERP or NEEDED
#   libtinfo: SONAME libtinfo.so.6; NEEDED libc.so.6; no PT_INTERP
#   libc: SONAME libc.so.6; NEEDED ld-linux-x86-64.so.2; same PT_INTERP as bash
# None has RPATH, RUNPATH, filter, auxiliary or audit tags. libc's PT_INTERP
# is not a second kernel exec when loaded as a library.
#
# The members also match the packages authenticated by Debian's Bookworm
# Release: bash 5.2.15-2+b13, libc6 2.36-9+deb12u14, libtinfo6 6.4-4.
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

# The libc objects below are also byte-identical to members of Debian's
# signed Bookworm libc6 2.36-9+deb12u14 (amd64). Native's DT_NEEDED adds
# libpthread, libdl and libm; its embedded daemon adds libpthread, libdl,
# librt and libutil. These objects need libc, and libm needs the same ld.so.
# All three programs use /lib64/ld-linux-x86-64.so.2. None uses dynamic
# search overrides or audit/filter tags. This is the initial ELF load
# graph; it neither approves native startup inputs nor measures later dlopen.
_SHARED_LIBRARIES = (
    (14480, 0o400, "b93a680da8a05b939b235c1533572e7a2f6d3d8808bf70209997edc64ea5fedc"),
    (14480, 0o400, "95d521b2c39fd0333271b6fdcdddff878ae82001a304313a837b8e728ebe3cb1"),
    (911904, 0o400, "7f2ca87f652f56b094462474b076749e90e689d0ecb9cb63c7679820b271b4e7"),
    (14640, 0o400, "41c72def458b8cfb6aab96a7dbada7454dd216d89aac65fb085eb52bead51def"),
    (14480, 0o400, "bc5d8f67c3b3c6eea14e9d9f389cd4bc6034e4db9314849d7d5a5d756df0a9ca"),
)
_SHARED_PROGRAMS = (
    # Exact npm-registry-signed @opencode/cli-linux-x64 2.4.1 package member.
    (
        275163312,
        0o500,
        "ec93043f18f8a6b4d8e71ec9260e292ba6f91b66b142782135d40f0b58b0c152",
    ),
    # The unchanged ELF member of that exact vendor executable.
    (
        3649208,
        0o500,
        "3a781ac5ff8bc189d229149f73a9555c82d4bc8a27c7642240859411cc5f0049",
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
    def __init__(self, fds, stamps, inventory):
        self._owner = os.getpid()
        self._fds = fds
        self._stamps = stamps
        self._inventory = inventory

    def recheck(self, *, deadline):
        """Return the same borrowed pins while this context is current."""
        try:
            _budget(deadline)
            _require(os.getpid() == self._owner and self._fds is not None)
            for fd, (size, mode, _), stamp in zip(
                self._fds, self._inventory, self._stamps, strict=True
            ):
                # The seals hold the measured bytes. The stamp is only for
                # descriptor identity and metadata, including chmod changes.
                _require(_stamp(fd, size, mode) == stamp)
            _budget(deadline)
        except (OSError, FirstExecArtifactError):
            self._fds = None
            raise FirstExecArtifactError() from None
        return self._fds


class _PinnedSharedELFs(_PinnedBashELFs):
    pass


@contextmanager
def _pin_elfs(sources, inventory, holder, deadline):
    _budget(deadline)
    _require(sys.platform == "linux" and os.uname().machine == "x86_64")
    _require(all(type(fd) is int and fd >= 3 for fd in sources))
    with ExitStack() as held:
        fds = []
        stamps = []
        try:
            for source, (size, mode, expected) in zip(sources, inventory, strict=True):
                _budget(deadline)
                fd = os.dup(source)
                held.callback(os.close, fd)
                fds.append(fd)
                stamps.append(_stamp(fd, size, mode))
                _check_digest(fd, size, expected, deadline)
        except OSError:
            raise FirstExecArtifactError() from None
        closure = holder(type(sources)(*fds), tuple(stamps), inventory)
        closure.recheck(deadline=deadline)
        try:
            yield closure
        finally:
            closure._fds = None


@contextmanager
def pin_bash_elfs(sources: BashELFFds, *, deadline):
    """Retain private duplicates of the exact sealed Bash inventory."""
    _require(type(sources) is BashELFFds)
    with _pin_elfs(sources, _REVIEWED, _PinnedBashELFs, deadline) as closure:
        yield closure


@contextmanager
def pin_shared_elfs(sources: SharedELFFds, *, deadline, programs=None):
    """Retain sealed Bash, native and daemon descriptors in the caller's scope.

    The caller supplies stable read-only CLOEXEC descriptors. It must
    independently bind the eventually executed native and daemon to these
    bytes. This API never copies them to a workspace or invokes them.
    """
    _require(type(sources) is SharedELFFds)
    if programs is None:
        selected_programs = _SHARED_PROGRAMS
    else:
        _require(
            type(programs) is tuple
            and len(programs) == 2
            and all(
                type(item) is tuple
                and len(item) == 3
                and type(item[0]) is int
                and item[0] > 0
                and item[1] == 0o500
                and type(item[2]) is str
                and len(item[2]) == 64
                for item in programs
            )
        )
        selected_programs = programs
    inventory = _REVIEWED + _SHARED_LIBRARIES + selected_programs
    with _pin_elfs(sources, inventory, _PinnedSharedELFs, deadline) as closure:
        yield closure
