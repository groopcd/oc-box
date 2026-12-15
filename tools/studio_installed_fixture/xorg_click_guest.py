"""Boot and namespace pins for the privileged installed Studio trace role."""

from contextlib import ExitStack
import ctypes
import os
from pathlib import Path
import re
import stat
from subprocess import DEVNULL, SubprocessError, run
from time import monotonic_ns

from . import stock_window
from .x11_delivery import DeliveryUnverified, _require


_CATEGORY = "xorg-trace-guest-unverified"
_BOOT = re.compile(rb"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\n")
_DIR = os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
_FILE = os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOFOLLOW
_PROC_MAGIC, _SYSFS_MAGIC, _NSFS_MAGIC = 0x9FA0, 0x62656572, 0x6E736673
_INITIAL_PID, _INITIAL_USER, _INITIAL_TIME = 0xEFFFFFFC, 0xEFFFFFFD, 0xEFFFFFFA
_NAMESPACES = ("pid", "user", "time", "mnt", "net", "uts", "ipc", "cgroup")
_BOOT_ID = Path("/proc/sys/kernel/random/boot_id")
_PMU = Path("/sys/devices/uprobe/type")
_VIRT = Path("/usr/bin/systemd-detect-virt")
_WORKER_PACKAGE = "_studio_xorg_worker"


def _filesystem(fd):
    # Linux AMD64 struct statfs starts with a signed long. Read only f_type.
    buf = (ctypes.c_long * 64)()
    _require(
        ctypes.CDLL(None, use_errno=True).fstatfs(fd, ctypes.byref(buf)) == 0, _CATEGORY
    )
    return buf[0]


def _mount(fd):
    with open(f"/proc/thread-self/fdinfo/{fd}", "rb") as info:
        data = info.read(1025)
    ids = re.findall(rb"^mnt_id:\t([1-9][0-9]{0,15})$", data, re.M)
    _require(len(data) <= 1024 and len(ids) == 1, _CATEGORY)
    return ids[0]


def _hold(files, path, flags, magic):
    fd = os.open(path, flags)
    files.callback(os.close, fd)
    _require(_filesystem(fd) == magic, _CATEGORY)
    return fd


def require_disposable_vm(deadline):
    """Require the installed guest profile in addition to outer VM custody."""
    category = "xorg-trace-disposable-guest-unverified"
    try:
        stock_window._safe_system_file(_VIRT)
        for option, expected in (("--container", 1), ("--vm", 0)):
            remaining = (deadline - monotonic_ns()) / 1_000_000_000
            _require(remaining > 0, category)
            result = run(
                [str(_VIRT), option, "--quiet"],
                env={"LC_ALL": "C.UTF-8"},
                cwd="/",
                stdin=DEVNULL,
                stdout=DEVNULL,
                stderr=DEVNULL,
                timeout=min(remaining, 2),
                check=False,
            )
            _require(result.returncode == expected, category)
    except (OSError, SubprocessError, stock_window.WindowUnverified):
        raise DeliveryUnverified(category) from None


class GuestBoot:
    """Pin genuine procfs/sysfs, ordinary init namespaces and the admitted boot.

    The independently selected boot must come from disposable VM custody, not
    an ID read by a probe or supplied by the unprivileged browser actor.
    """

    def __init__(self, files: ExitStack, expected, deadline):
        _require(
            type(expected) is bytes
            and _BOOT.fullmatch(expected)
            and os.getuid() == os.geteuid() == 0
            and os.getgid() == os.getegid() == 0
            and os.uname().machine == "x86_64"
            and monotonic_ns() < deadline,
            _CATEGORY,
        )
        self._expected = expected
        self._proc = _hold(files, "/proc", _DIR, _PROC_MAGIC)
        self._sys = _hold(files, "/sys", _DIR, _SYSFS_MAGIC)
        self._boot = _hold(files, _BOOT_ID, _FILE, _PROC_MAGIC)
        self._pmu = _hold(files, _PMU, _FILE, _SYSFS_MAGIC)
        self._namespaces = {
            name: _hold(
                files, f"/proc/1/ns/{name}", os.O_RDONLY | os.O_CLOEXEC, _NSFS_MAGIC
            )
            for name in _NAMESPACES
        }
        _require(
            tuple(
                os.fstat(self._namespaces[name]).st_ino
                for name in ("pid", "user", "time")
            )
            == (_INITIAL_PID, _INITIAL_USER, _INITIAL_TIME),
            _CATEGORY,
        )
        self.current()

    def current(self, pid=None):
        _require(
            os.readlink("self", dir_fd=self._proc) == str(os.getpid())
            and os.path.samefile("/proc", self._proc)
            and os.path.samefile("/sys", self._sys),
            _CATEGORY,
        )
        for path, fd, directory in (
            (_BOOT_ID, self._boot, self._proc),
            (_PMU, self._pmu, self._sys),
        ):
            with ExitStack() as files:
                reopened = _hold(files, path, _FILE, _filesystem(directory))
                info = os.fstat(reopened)
                _require(
                    path.resolve(strict=True) == path
                    and os.path.samestat(info, os.fstat(fd))
                    and _mount(reopened) == _mount(fd) == _mount(directory)
                    and stat.S_ISREG(info.st_mode)
                    and info.st_uid == 0
                    and not info.st_mode & 0o022,
                    _CATEGORY,
                )
        for name, fd in self._namespaces.items():
            _require(
                os.path.samefile(f"/proc/1/ns/{name}", fd)
                and os.path.samefile(f"/proc/thread-self/ns/{name}", fd)
                and (pid is None or os.path.samefile(f"/proc/{pid}/ns/{name}", fd)),
                _CATEGORY,
            )
        for name in ("pid", "time"):
            _require(
                os.path.samefile(
                    f"/proc/thread-self/ns/{name}_for_children", self._namespaces[name]
                ),
                _CATEGORY,
            )
        _require(os.pread(self._boot, 64, 0) == self._expected, _CATEGORY)

    def pmu_type(self):
        value = os.pread(self._pmu, 16, 0)
        _require(re.fullmatch(rb"[1-9][0-9]{0,8}\n", value), _CATEGORY)
        return int(value)
