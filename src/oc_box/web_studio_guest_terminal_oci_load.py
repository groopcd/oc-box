"""Apply a measured original OCI filter in one parked, authority-free child.

Only an empty inherited seccomp chain is supported by the original-runtime
scope. An inherited chain's nonzero length cannot identify its programs. The
caller still owns the signed tool/runtime measurements, exact original engine
admission, direct-child custody, and the gated handoff before any native exec.
"""

from contextlib import ExitStack, contextmanager
import ctypes
from dataclasses import dataclass
import errno
import fcntl
import json
import mmap
import os
from pathlib import PurePosixPath
import re
import select
import stat
from struct import Struct
from threading import Lock
from time import monotonic

if __package__:
    from . import file_preview_io as linux
    from . import web_studio_guest_terminal_oci as oci
else:
    import file_preview_io as linux
    import web_studio_guest_terminal_oci as oci


_PATH_DIR = os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC
_READ = os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC
_SECURITYFS = 0x73636673
_SYSFS = 0x62656572
_ELF_NOTE = Struct("<III")
_SUPPORTED_LSMS = frozenset(("capability", "lockdown", "yama", "apparmor"))
_CHILD_RECORD = Struct(">QQ")
_PUBLISHED = b"\x01"
_WITHDRAWN = b"\x02"
_MFD_NOEXEC_SEAL = 0x0008
_F_SEAL_FUTURE_WRITE = 0x0010
_F_SEAL_EXEC = 0x0020
_SECCOMP_SET_MODE_FILTER = 1
_SPEC_ALLOW = 4
_PR_GET_SPECULATION_CTRL = 52
_SPECULATION_FIELDS = (b"Speculation_Store_Bypass", b"SpeculationIndirectBranch")
# Reviewed Linux 7.3.4 x86 prctl results and their procfs encodings.
_SPECULATION_LABELS = (
    {
        0: b"not vulnerable",
        2: b"vulnerable",
        4: b"globally mitigated",
        3: b"thread vulnerable",
        5: b"thread mitigated",
        9: b"thread force mitigated",
        # PR_SPEC_PRCTL | PR_SPEC_DISABLE_NOEXEC also prints "vulnerable".
        17: b"vulnerable",
    },
    {
        0: b"not affected",
        2: b"always enabled",
        4: b"always disabled",
        3: b"conditional enabled",
        5: b"conditional disabled",
        9: b"conditional force disabled",
    },
)
_SUPPORTED_KERNEL_RELEASE = b"7.3.4+deb13-amd64"
_KERNEL_IMAGE_SHA256 = (
    "954e792b6f3772e3e73ce4b91dd1ef322cbbc0f330249c79c831ae0c8ce0a6b0"
)
_KERNEL_BUILD_ID = bytes.fromhex("b3997c9bf954efcafed82ed219434f03b715f8df")
_SELECTION_SEALS = (
    fcntl.F_SEAL_GROW
    | fcntl.F_SEAL_SHRINK
    | fcntl.F_SEAL_SEAL
    | _F_SEAL_FUTURE_WRITE
    | _F_SEAL_EXEC
)
# The audited Debian package executables and dynamic libseccomp object,
# in Podman, crun, libseccomp, catatonit order.
_NATIVE_DIGESTS = (
    "6e4993e061eb88205003892252e2e13bbf49c12a6f67f519881b9b3c94e980e6",
    "8c6226f9ef4f0607e3e81bcb8ba7156df93400f434b38ecd63eb38920ff3cb6b",
    "c851a2378b4ef3a42ada5f8ff1604ad38f6bbcafa2aeea3f6680160d628c2f27",
    "32ab6262b8735f567bfc42515218905e40dc8306aa2d763ffbffeb3956a20a96",
)
_require = oci._require


@dataclass(frozen=True, slots=True, repr=False)
class CrunSeccompCall:
    """Normalized syscall result from the trusted creation-time observer."""

    operation: int
    flags: int
    result: int


@dataclass(frozen=True, slots=True, repr=False)
class ObservedCrunSeccompInstall:
    """Exact successful syscall and its provenance, supplied out of band.

    If reporting fallback, the observer must have seen the immediately
    preceding call for the same task and filter. Results are normalized to
    syscall return values (negative errno on failure).
    """

    container_id: str
    boot_id: bytes
    task_pid: int
    task_start_ticks: int
    crun_sha256: str
    kernel_image_sha256: str
    filter_sha256: str
    successful: CrunSeccompCall
    preceding_rejection: CrunSeccompCall | None = None


@dataclass(frozen=True, slots=True, repr=False)
class MeasuredCrunRuntime:
    """Private trusted observation, never populated from workspace input.

    The observer must measure the actually installed original program, the
    successful install's flags and the loaded native objects, not infer any
    of them from the state file or version text.
    Runtime overrides covers OCI runtime flags, alternate config routes,
    seccomp listeners/receivers, and any unverified host policy/config inputs.
    """

    container_id: str
    boot_id: bytes
    init_pid: int
    init_start_ticks: int
    bundle: str
    cgroup: str
    profile_sha256: str
    installed_filter: ObservedCrunSeccompInstall
    native_digests: tuple
    active_lsms: tuple
    privileged: bool
    runtime_overrides: tuple


@dataclass(frozen=True, slots=True)
class ParkedOCIInstallAck:
    """Correlation fields from the selected child, not authentication by themselves."""

    pid: int
    start_ticks: int
    scope_nonce: bytes


def _valid_number(value):
    return type(value) is int and 0 < value < 2**64


def _path(value):
    return (
        type(value) is str
        and 1 < len(value) <= 4096
        and "\0" not in value
        and value.startswith("/")
        and not value.startswith("//")
        and str(PurePosixPath(value)) == value
        and ".." not in PurePosixPath(value).parts
    )


def _scope_install_flags(measurement):
    observed = measurement.installed_filter
    _require(
        type(observed) is ObservedCrunSeccompInstall
        and type(observed.container_id) is str
        and observed.container_id == measurement.container_id
        and type(observed.boot_id) is bytes
        and observed.boot_id == measurement.boot_id
        and _valid_number(observed.task_pid)
        and observed.task_pid == measurement.init_pid
        and _valid_number(observed.task_start_ticks)
        and observed.task_start_ticks == measurement.init_start_ticks
        and type(observed.crun_sha256) is str
        and observed.crun_sha256 == _NATIVE_DIGESTS[1]
        and type(observed.kernel_image_sha256) is str
        and observed.kernel_image_sha256 == _KERNEL_IMAGE_SHA256
        and type(observed.filter_sha256) is str
        and re.fullmatch(r"[0-9a-f]{64}", observed.filter_sha256)
    )
    outcome = observed.successful
    _require(
        type(outcome) is CrunSeccompCall
        and type(outcome.operation) is int
        and outcome.operation == _SECCOMP_SET_MODE_FILTER
        and type(outcome.flags) is int
        and outcome.flags in (0, _SPEC_ALLOW)
        and type(outcome.result) is int
        and outcome.result == 0
    )
    prior = observed.preceding_rejection
    if prior is not None:
        _require(
            outcome.flags == 0
            and type(prior) is CrunSeccompCall
            and all(
                type(value) is int
                for value in (prior.operation, prior.flags, prior.result)
            )
            and prior
            == CrunSeccompCall(_SECCOMP_SET_MODE_FILTER, _SPEC_ALLOW, -errno.EINVAL)
        )
    return outcome.flags


def _validate_measurement(measurement):
    _require(
        os.uname().machine == "x86_64"
        and type(measurement) is MeasuredCrunRuntime
        and type(measurement.container_id) is str
        and re.fullmatch(r"[0-9a-f]{64}", measurement.container_id)
        and type(measurement.boot_id) is bytes
        and len(measurement.boot_id) == 16
        and _valid_number(measurement.init_pid)
        and measurement.init_pid > 1
        and _valid_number(measurement.init_start_ticks)
        and _path(measurement.bundle)
        and _path(measurement.cgroup)
        and type(measurement.profile_sha256) is str
        and re.fullmatch(r"[0-9a-f]{64}", measurement.profile_sha256)
        and type(measurement.native_digests) is tuple
        and all(type(digest) is str for digest in measurement.native_digests)
        and measurement.native_digests == _NATIVE_DIGESTS
        and measurement.privileged is False
        and type(measurement.runtime_overrides) is tuple
        and measurement.runtime_overrides == ()
    )
    _require_supported_lsms(measurement.active_lsms)
    return _scope_install_flags(measurement)


def _require_supported_lsms(names):
    _require(
        type(names) is tuple
        and all(type(name) is str and name in _SUPPORTED_LSMS for name in names)
        and len(names) == len(set(names))
        and "capability" in names
    )


def _budget(deadline):
    _require(type(deadline) in (int, float) and 0 < deadline - monotonic() <= 30)


def _borrow(stack, fd):
    _require(type(fd) is int and fd >= 3 and not os.get_inheritable(fd))
    return linux._keep(stack, os.dup(fd))


def _kernel_attr(directory, name, limit):
    """Read an exact file on the caller's already pinned kernel filesystem."""
    with os.fdopen(linux._openat2(directory, name, _READ), "rb") as stream:
        _require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode))
        value = stream.read(limit + 1)
    _require(len(value) <= limit)
    return value


def _fs_type(fd):
    buf = (ctypes.c_long * 64)()
    fstatfs = ctypes.CDLL(None, use_errno=True).fstatfs
    _require(fstatfs(fd, ctypes.byref(buf)) == 0)
    return buf[0]


def _kernel_build_id(notes):
    # /sys/kernel/notes is the running kernel's native ELF note stream. Match
    # its one GNU build ID to the same signed image independently observed.
    position = 0
    found = None
    while position < len(notes):
        _require(len(notes) - position >= _ELF_NOTE.size)
        name_size, desc_size, kind = _ELF_NOTE.unpack_from(notes, position)
        name_at = position + _ELF_NOTE.size
        desc_at = name_at + ((name_size + 3) & ~3)
        position = desc_at + ((desc_size + 3) & ~3)
        _require(position <= len(notes))
        if kind == 3 and notes[name_at : name_at + name_size] == b"GNU\x00":
            _require(found is None and desc_size == len(_KERNEL_BUILD_ID))
            found = notes[desc_at : desc_at + desc_size]
    return found


def _check_kernel_build(sysfs):
    _require(
        _fs_type(sysfs) == _SYSFS
        and _kernel_build_id(_kernel_attr(sysfs, b"kernel/notes", 4096))
        == _KERNEL_BUILD_ID
    )


def _lsm_names(securityfs):
    _require(_fs_type(securityfs) == _SECURITYFS)
    raw = _kernel_attr(securityfs, b"lsm", 256)
    names = tuple(raw.removesuffix(b"\n").decode("ascii").split(","))
    _require_supported_lsms(names)
    return names


def _lsm_task(task, names):
    if "apparmor" in names:
        # Read both the effective and pending transition attributes. An
        # unobservable pending label isn't evidence that no transition exists.
        _require(
            _kernel_attr(task, b"attr/apparmor/current", 128) == b"unconfined\n"
            and _kernel_attr(task, b"attr/apparmor/exec", 128) == b""
        )


def _boot(proc):
    raw = _kernel_attr(proc, b"sys/kernel/random/boot_id", 64)
    _require(re.fullmatch(rb"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\n", raw))
    return bytes.fromhex(raw.decode("ascii").replace("-", ""))


def _task_at(stack, proc, pid):
    return linux._keep(stack, linux._openat2(proc, str(pid).encode("ascii"), _PATH_DIR))


def _self_task(stack, proc):
    # "self" is the single kernel-provided link we intentionally resolve.
    task = linux._keep(stack, os.open("self", _PATH_DIR, dir_fd=proc))
    _require(
        linux._procfs(task) and oci.prepared._mount(task) == oci.prepared._mount(proc)
    )
    return task


def _task_start(task, pid):
    prefix, separator, tail = _kernel_attr(task, b"stat", 8192).rpartition(b") ")
    fields = tail.split()
    _require(
        separator
        and prefix.startswith(str(pid).encode("ascii") + b" (")
        and len(fields) > 19
        and fields[0] not in (b"Z", b"X", b"x")
        and re.fullmatch(rb"[1-9][0-9]{0,19}", fields[19])
    )
    return int(fields[19])


def _status(task):
    return _kernel_attr(task, b"status", 8192)


def _status_speculation(status):
    seen = oci._status_fields(status, _SPECULATION_FIELDS)
    controls = []
    for field, labels in zip(_SPECULATION_FIELDS, _SPECULATION_LABELS, strict=True):
        matches = [code for code, label in labels.items() if label == seen.get(field)]
        _require(len(matches) == 1)
        controls.append(matches[0])
    return tuple(controls)


def _self_speculation(libc, status):
    # Reject ambiguous text even if a GET could distinguish the local task:
    # the issuer must independently verify the same state over pinned procfs.
    expected = _status_speculation(status)
    current = tuple(
        libc.prctl(_PR_GET_SPECULATION_CTRL, control, 0, 0, 0)
        for control in (0, 1)  # PR_SPEC_STORE_BYPASS, PR_SPEC_INDIRECT_BRANCH
    )
    _require(current == expected)
    return current


def _pidfd_pid(task, fd):
    rows = re.findall(
        rb"^Pid:\t([1-9][0-9]{0,9})$",
        _kernel_attr(task, f"fdinfo/{fd}".encode("ascii"), 4096),
        re.M,
    )
    _require(len(rows) == 1)
    return int(rows[0])


def _check_chain(status, expected):
    mode = b"2" if expected else b"0"
    count = str(expected).encode("ascii")
    _require(
        oci._status_fields(status, (b"Seccomp", b"Seccomp_filters"))
        == {
            b"Seccomp": mode,
            b"Seccomp_filters": count,
        }
    )


def _require_single_thread(status):
    _require(oci._status_fields(status, (b"Threads",)) == {b"Threads": b"1"})


def _read_crun_status(directory, expected):
    with ExitStack() as stack:
        mount = oci.prepared._mount(directory)
        fd, info = oci._pin(stack, directory, "status", mount)
        _require(info.st_nlink == 1)
        raw = oci._read(fd, info, 16384)
        _, current = oci._pin(stack, directory, "status", mount)
        _require(oci._stamp(info) == oci._stamp(current))
    value = json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=oci._unique_object,
        parse_constant=oci._invalid_constant,
    )
    _require(
        type(value) is dict
        and type(value.get("pid")) is int
        and value["pid"] == expected.init_pid
        and type(value.get("process-start-time")) is int
        and value["process-start-time"] == expected.init_start_ticks
        and value.get("bundle") == expected.bundle
        and value.get("cgroup-path") == expected.cgroup
    )


class _SockFilter(ctypes.Structure):
    _fields_ = [
        ("code", ctypes.c_uint16),
        ("jt", ctypes.c_uint8),
        ("jf", ctypes.c_uint8),
        ("k", ctypes.c_uint32),
    ]


class _SockFprog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.POINTER(_SockFilter))]


def _check_child_cut(libc):
    _require(
        libc.prctl(3, 0, 0, 0, 0) == 0  # PR_GET_DUMPABLE
        and libc.prctl(39, 0, 0, 0, 0) == 1  # PR_GET_NO_NEW_PRIVS
    )


def _establish_child_cut(task):
    expected = {b"Threads": b"1", **dict.fromkeys(oci._CAP_FIELDS, b"0000000000000000")}
    _require(oci._status_fields(_status(task), expected) == expected)
    libc = ctypes.CDLL(None, use_errno=True)
    _require(
        libc.prctl(4, 0, 0, 0, 0) == 0  # PR_SET_DUMPABLE
        and libc.prctl(38, 1, 0, 0, 0) == 0  # PR_SET_NO_NEW_PRIVS
    )
    _check_child_cut(libc)


def _load_one(
    program, proc, inherited_filters, *, flags, speculation_before, speculation_after
):
    """Load against one known local baseline; equality to crun is a separate gate."""
    _require(
        os.uname().machine == "x86_64"
        and type(program) is bytes
        and 0 < len(program) <= oci._MAX_FILTER_BYTES
        and len(program) % ctypes.sizeof(_SockFilter) == 0
        and type(inherited_filters) is int
        and 0 <= inherited_filters < 4096
        and type(flags) is int
        and flags in (0, _SPEC_ALLOW)
    )
    with ExitStack() as stack:
        _require(linux._procfs(proc))
        task = _self_task(stack, proc)
        status = _status(task)
        _check_chain(status, inherited_filters)
        expected = {
            b"Threads": b"1",
            b"NoNewPrivs": b"1",
            **dict.fromkeys(oci._CAP_FIELDS, b"0000000000000000"),
        }
        nspid = oci._status_fields(status, (b"NSpid",)).get(b"NSpid", b"").split()
        _require(
            nspid
            and nspid[-1] == str(os.getpid()).encode("ascii")
            and oci._status_fields(status, expected) == expected
        )
        libc = ctypes.CDLL(None, use_errno=True)
        _check_child_cut(libc)
        _require(_self_speculation(libc, status) == speculation_before)
        # Target only this thread with the witnessed flags, with no fallback.
        length = len(program) // ctypes.sizeof(_SockFilter)
        instructions = (_SockFilter * length).from_buffer_copy(program)
        kernel_program = _SockFprog(length, instructions)
        result = libc.syscall(
            ctypes.c_long(317),
            ctypes.c_uint(_SECCOMP_SET_MODE_FILTER),
            ctypes.c_uint(flags),
            ctypes.byref(kernel_program),
        )
        _require(result == 0)
        status = _status(task)
        oci.verify_parked_status(status, inherited_filters=inherited_filters)
        _check_child_cut(libc)
        _require(_self_speculation(libc, status) == speculation_after)


class _ParkedChildSelection:
    """An issuer-only write mapping, and one kernel-bound child reader."""

    def __init__(self, stack, proc, issuer, issuer_pid, original_pid):
        self._stack, self._proc, self._issuer = stack, proc, issuer
        self._issuer_pid, self._original_pid = issuer_pid, original_pid
        self._selected = None
        self._selection_attempted = False
        self._confirm_attempted = False
        self._spent = False
        self._spend_lock = Lock()
        self._nonce = os.urandom(16)
        self._record = linux._keep(
            stack,
            os.memfd_create("studio-oci-child", os.MFD_CLOEXEC | _MFD_NOEXEC_SEAL),
        )
        size = _CHILD_RECORD.size + 1
        os.ftruncate(self._record, size)
        libc = ctypes.CDLL(None, use_errno=True)
        libc.mmap.restype = ctypes.c_void_p
        address = libc.mmap(
            None,
            ctypes.c_size_t(size),
            mmap.PROT_READ | mmap.PROT_WRITE,
            mmap.MAP_SHARED,
            self._record,
            ctypes.c_long(0),
        )
        _require(address not in (None, ctypes.c_void_p(-1).value))

        def unmap_issuer():
            if self.is_issuer():
                libc.munmap(ctypes.c_void_p(address), ctypes.c_size_t(size))

        stack.callback(unmap_issuer)
        # Don't inherit the only writable mapping. Seals prevent every
        # inherited fd from writing, changing length or mapping a new writer.
        _require(
            libc.madvise(
                ctypes.c_void_p(address), ctypes.c_size_t(size), mmap.MADV_DONTFORK
            )
            == 0
        )
        fcntl.fcntl(self._record, fcntl.F_ADD_SEALS, _SELECTION_SEALS)
        _require(
            fcntl.fcntl(self._record, fcntl.F_GET_SEALS) == _SELECTION_SEALS
            and not os.fstat(self._record).st_mode & 0o111
        )
        self._address = address

    def __reduce__(self):
        raise oci.TerminalOCIError()

    def is_issuer(self):
        return os.readlink("self", dir_fd=self._proc) == str(self._issuer_pid)

    def _check_task(self, task, pid, start):
        identifier = str(pid).encode("ascii")
        _require(
            _task_start(task, pid) == start
            and oci._status_fields(
                _status(task), (b"Pid", b"Tgid", b"PPid", b"Threads")
            )
            == {
                b"Pid": identifier,
                b"Tgid": identifier,
                b"PPid": str(self._issuer_pid).encode("ascii"),
                b"Threads": b"1",
            }
        )

    def _check_direct(self, pidfd, task, pid, start):
        _require(
            _pidfd_pid(self._issuer, pidfd) == pid
            and os.waitid(os.P_PIDFD, pidfd, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            is None
        )
        self._check_task(task, pid, start)

    def select(self, pidfd, start, inherited_filters):
        _require(self.is_issuer() and not self._selection_attempted)
        _require_single_thread(_status(self._issuer))
        self._selection_attempted = True
        _require(_valid_number(start))
        child_fd = _borrow(self._stack, pidfd)
        pid = _pidfd_pid(self._issuer, child_fd)
        _require(pid > 1 and pid not in (self._issuer_pid, self._original_pid))
        task = _task_at(self._stack, self._proc, pid)
        self._check_direct(child_fd, task, pid, start)
        _check_chain(_status(task), inherited_filters)
        self._selected = (child_fd, task, pid, start)
        # A single issuer publishes once. On the supported x86-64 ABI the
        # payload stores precede the single-byte ready store. Readers check
        # that byte first and never poll or read a partially published record.
        ctypes.memmove(
            self._address, _CHILD_RECORD.pack(pid, start), _CHILD_RECORD.size
        )
        ctypes.memmove(self._address + _CHILD_RECORD.size, _PUBLISHED, 1)

    def spend(self, task):
        _require(not self.is_issuer() and self._published())
        record = os.pread(self._record, _CHILD_RECORD.size, 0)
        _require(len(record) == _CHILD_RECORD.size)
        pid, start = _CHILD_RECORD.unpack(record)
        self._check_task(task, pid, start)
        # A child created with a shared VM, or one for which DONTFORK cannot
        # be positively observed, cannot consume the issuer's selection.
        libc = ctypes.CDLL(None, use_errno=True)
        page = ctypes.c_ubyte()
        ctypes.set_errno(0)
        _require(
            libc.mincore(
                ctypes.c_void_p(self._address), ctypes.c_size_t(1), ctypes.byref(page)
            )
            == -1
            and ctypes.get_errno() == errno.ENOMEM
        )
        with self._spend_lock:
            _require(not self._spent and self._published())
            self._spent = True
        return pid, start

    def _published(self):
        return os.pread(self._record, 1, _CHILD_RECORD.size) == _PUBLISHED

    def acknowledge(self, task, pid, start, *, speculation_after):
        _require(not self.is_issuer() and self._spent and self._published())
        self._check_task(task, pid, start)
        libc = ctypes.CDLL(None, use_errno=True)
        _check_child_cut(libc)
        _require(_self_speculation(libc, _status(task)) == speculation_after)
        return ParkedOCIInstallAck(pid, start, self._nonce)

    def confirm(self, ack, *, inherited_filters, active_lsms, speculation_after):
        _require(
            self.is_issuer()
            and not self._confirm_attempted
            and self._selected is not None
        )
        _require_single_thread(_status(self._issuer))
        self._confirm_attempted = True
        pidfd, task, pid, start = self._selected
        _require(
            type(ack) is ParkedOCIInstallAck
            and _valid_number(ack.pid)
            and _valid_number(ack.start_ticks)
            and type(ack.scope_nonce) is bytes
            and ack == ParkedOCIInstallAck(pid, start, self._nonce)
            and self._published()
        )
        self._check_direct(pidfd, task, pid, start)
        status = _status(task)
        oci.verify_parked_status(status, inherited_filters=inherited_filters)
        _require(_status_speculation(status) == speculation_after)
        _lsm_task(task, active_lsms)
        self._check_direct(pidfd, task, pid, start)

    def revoke(self):
        if self.is_issuer():
            ctypes.memmove(self._address + _CHILD_RECORD.size, _WITHDRAWN, 1)


class _OriginalRuntimeScope:
    def __init__(
        self,
        stack,
        measured,
        *,
        proc,
        sysfs,
        securityfs,
        crun_root,
        init_pidfd,
        deadline,
    ):
        _budget(deadline)
        self._install_flags = _validate_measurement(measured)
        self._measured = measured
        self._proc = _borrow(stack, proc)
        self._sysfs = _borrow(stack, sysfs)
        self._securityfs = _borrow(stack, securityfs)
        self._pidfd = _borrow(stack, init_pidfd)
        _require(
            linux._procfs(self._proc)
            and os.path.samestat(os.fstat(self._proc), os.stat("/proc"))
            and os.path.samestat(os.fstat(self._sysfs), os.stat("/sys"))
        )
        self._issuer_pid = os.getpid()
        self._issuer = _self_task(stack, self._proc)
        self._issuer_start = _task_start(self._issuer, self._issuer_pid)
        _require(self._issuer_pid != measured.init_pid)
        self._init = _task_at(stack, self._proc, measured.init_pid)
        self._crun_root = _borrow(stack, crun_root)
        info = os.fstat(self._crun_root)
        _require(
            stat.S_ISDIR(info.st_mode)
            and info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) == 0o700
        )
        self._directory = self._state_directory(stack)
        self._watch = select.poll()
        self._watch.register(self._pidfd, select.POLLIN)
        self._speculation_before = _self_speculation(
            ctypes.CDLL(None, use_errno=True), _status(self._issuer)
        )
        self._speculation_after = _status_speculation(_status(self._init))
        self._selection = _ParkedChildSelection(
            stack, self._proc, self._issuer, self._issuer_pid, measured.init_pid
        )
        self._live = True
        self._check_runtime(self._issuer, deadline)
        self._program = self._read_program()
        self._check_runtime(self._issuer, deadline)

    def _state_directory(self, stack):
        return linux._keep(
            stack,
            linux._openat2(
                self._crun_root, self._measured.container_id.encode("ascii"), _PATH_DIR
            ),
        )

    def _read_program(self):
        measured = self._measured
        return oci.read_original_seccomp(
            self._directory,
            profile_sha256=measured.profile_sha256,
            filter_sha256=measured.installed_filter.filter_sha256,
        )

    def _check_runtime(self, self_task, deadline):
        _budget(deadline)
        measured = self._measured
        names = measured.active_lsms
        _check_kernel_build(self._sysfs)
        _require(
            self._live
            and not self._watch.poll(0)
            and _boot(self._proc) == measured.boot_id
            and _kernel_attr(self._proc, b"sys/kernel/osrelease", 128)
            == _SUPPORTED_KERNEL_RELEASE + b"\n"
            and _lsm_names(self._securityfs) == names
        )
        _require(
            _pidfd_pid(self_task, self._pidfd) == measured.init_pid
            and _task_start(self._init, measured.init_pid) == measured.init_start_ticks
            and _task_start(self._issuer, self._issuer_pid) == self._issuer_start
            and _kernel_attr(self._init, b"cgroup", 8192)
            == b"0::" + os.fsencode(measured.cgroup) + b"\n"
        )
        with ExitStack() as stack:
            _require(
                os.path.samestat(
                    os.fstat(self._state_directory(stack)), os.fstat(self._directory)
                )
            )
        _read_crun_status(self._directory, measured)
        for task, count, speculation in (
            (self._init, 1, self._speculation_after),
            (self._issuer, 0, self._speculation_before),
        ):
            status = _status(task)
            _require_single_thread(status)
            _check_chain(status, count)
            _require(_status_speculation(status) == speculation)
            _lsm_task(task, names)
        _lsm_task(self_task, names)
        _require(not self._watch.poll(0))
        _budget(deadline)

    def select_child(self, pidfd, start_ticks, *, deadline):
        """Publish one exact child after the issuer has verified its park."""
        try:
            _require(self._live and self._selection.is_issuer())
            self._check_runtime(self._issuer, deadline)
            self._selection.select(pidfd, start_ticks, 0)
        except (OSError, ValueError, OverflowError, RecursionError):
            raise oci.TerminalOCIError() from None

    def install(self, *, deadline):
        """Establish the child-local cut and acknowledge one selected install."""
        try:
            _budget(deadline)
            _require(self._live)
            with ExitStack() as stack:
                task = _self_task(stack, self._proc)
                pid, start = self._selection.spend(task)
                _establish_child_cut(task)
                self._check_runtime(task, deadline)
                _require(self._read_program() == self._program)
                self._check_runtime(task, deadline)
                _load_one(
                    self._program,
                    self._proc,
                    0,
                    flags=self._install_flags,
                    speculation_before=self._speculation_before,
                    speculation_after=self._speculation_after,
                )
                self._check_runtime(task, deadline)
                return self._selection.acknowledge(
                    task, pid, start, speculation_after=self._speculation_after
                )
        except (OSError, ValueError, OverflowError, RecursionError):
            raise oci.TerminalOCIError() from None

    def confirm_installation(self, ack, *, deadline):
        """Check an authenticated ack and independently recheck the parked task.

        The caller must receive the ack from the trusted selected child while
        holding its independent exec gate closed. Linux only exposes exact
        PR_GET_DUMPABLE to the child itself; the ack witnesses that local
        readback, and the issuer checks the rest against the retained pidfd.
        This does not confer exec authority or assert post-exec dumpability.
        """
        try:
            _budget(deadline)
            _require(self._live)
            _require(self._selection.is_issuer())
            self._check_runtime(self._issuer, deadline)
            _require(self._read_program() == self._program)
            self._selection.confirm(
                ack,
                inherited_filters=0,
                active_lsms=self._measured.active_lsms,
                speculation_after=self._speculation_after,
            )
            self._check_runtime(self._issuer, deadline)
            _budget(deadline)
        except (OSError, ValueError, OverflowError, RecursionError):
            raise oci.TerminalOCIError() from None


@contextmanager
def pin_original_oci(
    measured, *, proc, sysfs, securityfs, crun_root, init_pidfd, deadline
):
    """Scope one original filter to one trusted issuer and its parked child.

    Use only in the approved engine view before forking. The caller pins the
    standard rootless runtime location and genuine kernel filesystem roots.
    It measures the exact bundle generation and running native identities,
    and obtains installed bytes and successful flags via a trusted observation.
    The measured object does not establish that provenance itself. The
    caller holds the parked direct child with its pidfd. The issuer selects
    once after forking; the selected child installs before waiting for
    independent issuer confirmation. Neither step grants native exec.
    """
    with ExitStack() as stack:
        try:
            scope = _OriginalRuntimeScope(
                stack,
                measured,
                proc=proc,
                sysfs=sysfs,
                securityfs=securityfs,
                crun_root=crun_root,
                init_pidfd=init_pidfd,
                deadline=deadline,
            )
        except (OSError, ValueError, OverflowError, RecursionError):
            raise oci.TerminalOCIError() from None
        try:
            yield scope
        finally:
            scope._live = False
            scope._selection.revoke()
