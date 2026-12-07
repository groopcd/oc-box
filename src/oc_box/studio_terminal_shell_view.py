"""Unserved descriptor-only staging of the original Terminal loader view."""

from contextlib import contextmanager, ExitStack
import ctypes
import fcntl
from hashlib import sha256
import os
import re
import stat
import sys
from threading import current_thread
from typing import NamedTuple

if __package__:
    from . import studio_terminal_first_exec as first_exec
    from . import web_studio_guest_prepared_profile as prepared
    from . import web_studio_guest_terminal_authority as authority
else:
    import studio_terminal_first_exec as first_exec
    import web_studio_guest_prepared_profile as prepared
    import web_studio_guest_terminal_authority as authority


# Linux x86-64 UAPI. The mount is detached until a separate, qualified
# carrier places its clones. Neither stage nor clone needs a workspace name.
_OPEN_TREE, _FSOPEN, _FSCONFIG, _FSMOUNT = 428, 430, 431, 432
_CLOSE_RANGE, _MOUNT_SETATTR = 436, 442
_FS_CLOEXEC = 1
_FSCONFIG_SET_STRING, _FSCONFIG_CMD_CREATE = 1, 6
_AT_EMPTY_PATH = 0x1000
_OPEN_TREE_CLONE = 1
_RDONLY, _NOSUID, _NODEV = 1, 2, 4
_NOEXEC = 8
_CLOSE_RANGE_FLAGS = (1 << 1) | (1 << 2)  # UNSHARE | CLOEXEC
_UINT_MAX = ctypes.c_uint(-1)
_PATH_DIR = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_RO_FLAGS = os.ST_RDONLY | os.ST_NOSUID | os.ST_NODEV
_SHELL_ARGV = (b"/usr/bin/bash", b"--noprofile", b"--norc", b"-i")
_MAX_EXEC_METADATA = 64 * 1024

_LIB = "usr/lib/x86_64-linux-gnu/"
_ELF = (
    "usr/bin/bash",
    _LIB + "ld-linux-x86-64.so.2",
    _LIB + "libtinfo.so.6.4",
    _LIB + "libc.so.6",
)
_SHARED_ELF = _ELF + tuple(
    _LIB + name
    for name in (
        "libpthread.so.0",
        "libdl.so.2",
        "libm.so.6",
        "librt.so.1",
        "libutil.so.1",
    )
)
_DAEMON = _LIB + "oc-box-opencode-pty"
_DIRS = ("etc", "usr", "usr/bin", "usr/lib", _LIB.rstrip("/"), "usr/lib64")
_CACHE = "etc/ld.so.cache"
_INPUTRC = "etc/inputrc"
_CONFIG_FILES = (_CACHE, _INPUTRC)
_MOUNT_PATHS = ("usr/bin/bash", _LIB.rstrip("/"), "usr/lib64", *_CONFIG_FILES)
_LINKS = {
    _LIB + "libtinfo.so.6": "libtinfo.so.6.4",
    "usr/lib64/ld-linux-x86-64.so.2": "../lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
}


class ShellViewError(ValueError):
    def __init__(self):
        super().__init__(
            "The original Studio Terminal shell view could not be prepared."
        )


class ShellMounts(NamedTuple):
    """Detached sources for Bash, loader trees, cache and empty Readline file."""

    bash: int
    lib: int
    lib64: int
    cache: int
    inputrc: int


def _require(ok):
    if not ok:
        raise ShellViewError()


def _kernel():
    _require(sys.platform == "linux" and os.uname().machine == "x86_64")
    syscall = ctypes.CDLL(None, use_errno=True).syscall
    syscall.restype = ctypes.c_long

    def call(number, *args):
        result = syscall(number, *args)
        if result < 0:
            code = ctypes.get_errno()
            raise OSError(code, os.strerror(code))
        return result

    return call


def _budget(deadline):
    try:
        first_exec._budget(deadline)
    except first_exec.FirstExecArtifactError:
        raise ShellViewError() from None


def _open(resources, name, flags, directory=None):
    fd = os.open(name, flags, dir_fd=directory)
    resources.callback(os.close, fd)
    return fd


def _readonly(fd, *, executable=True):
    flags = os.fstatvfs(fd).f_flag
    expected = _RO_FLAGS if executable else _RO_FLAGS | os.ST_NOEXEC
    _require(flags & (_RO_FLAGS | os.ST_NOEXEC) == expected)
    _require(not os.get_inheritable(fd))


def _detach_tmpfs(resources, call):
    context = call(_FSOPEN, b"tmpfs", _FS_CLOEXEC)
    try:
        for name, value in (
            (b"mode", b"0700"),
            (b"size", b"8m"),
            (b"nr_inodes", b"64"),
        ):
            call(_FSCONFIG, context, _FSCONFIG_SET_STRING, name, value, 0)
        call(_FSCONFIG, context, _FSCONFIG_CMD_CREATE, None, None, 0)
        view = call(_FSMOUNT, context, _FS_CLOEXEC, _NOSUID | _NODEV)
        resources.callback(os.close, view)
        return view
    finally:
        os.close(context)


def _copy_elf(root, path, source, reviewed, deadline):
    size, mode, expected = reviewed
    digest = sha256()
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(path, flags, 0o600, dir_fd=root)
    try:
        offset = 0
        while offset < size:
            _budget(deadline)
            data = os.pread(source, min(256 * 1024, size - offset), offset)
            _require(data)
            digest.update(data)
            pending = memoryview(data)
            while pending:
                _budget(deadline)
                count = os.write(fd, pending)
                _require(count > 0)
                pending = pending[count:]
            offset += len(data)
        _require(not os.pread(source, 1, size) and digest.hexdigest() == expected)
        os.fchmod(fd, mode)
    finally:
        os.close(fd)


class _PlacedSharedELFs(NamedTuple):
    native: int
    daemon_path: str


class _ShellView:
    def __init__(self, resources, sources, profile, deadline):
        _budget(deadline)
        _require(
            type(sources) in (first_exec._PinnedBashELFs, first_exec._PinnedSharedELFs)
            and type(profile) is prepared._Pins
            and profile._guest is True
        )
        self._profile = profile
        self._sources = sources
        self._call = _kernel()
        self._owner = os.getpid(), current_thread()
        self._namespaces = tuple(
            _open(resources, "/proc/thread-self/ns/" + name, os.O_RDONLY | os.O_CLOEXEC)
            for name in ("user", "mnt")
        )
        self._root = _open(resources, "/", _PATH_DIR)
        self._root_mount = prepared._mount(self._root)
        config_flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        self._etc = _open(resources, "etc", config_flags, self._root)
        self._system_config = self._check_config(self._etc)
        self._live = True
        self._check_scope(deadline)
        self._original_targets = self._read_targets(deadline)
        self._original_mounts(deadline)
        self._view = view = _detach_tmpfs(resources, self._call)
        for path in _DIRS:
            os.mkdir(path, 0o700, dir_fd=view)
        paths = _SHARED_ELF if type(sources) is first_exec._PinnedSharedELFs else _ELF
        members = len(paths)
        fds = sources.recheck(deadline=deadline)
        for target, fd, reviewed in zip(
            paths, fds[:members], sources._inventory[:members], strict=True
        ):
            _copy_elf(view, target, fd, reviewed, deadline)
        if type(sources) is first_exec._PinnedSharedELFs:
            # Keep the server in its large sealed descriptor, and put the
            # daemon in the same small readonly mount as its dependencies.
            _copy_elf(view, _DAEMON, fds.daemon, sources._inventory[-1], deadline)
        for name, target in _LINKS.items():
            os.symlink(target, name, dir_fd=view)
        # An empty cache is ignored by this audited loader; the sealed
        # architecture directory supplies every initial DT_NEEDED name.
        # Only the selected cache and Readline files are replaced.
        for path in _CONFIG_FILES:
            os.close(
                os.open(
                    path,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                    0o400,
                    dir_fd=view,
                )
            )
        # There are no writes outstanding, no pathname mounts, and no source
        # file aliases: these bytes were copied from the original sealed FDs.
        attrs = (ctypes.c_uint64 * 4)(_RDONLY | _NOSUID | _NODEV, 0, 0, 0)
        self._call(
            _MOUNT_SETATTR,
            view,
            b"",
            _AT_EMPTY_PATH,
            ctypes.byref(attrs),
            ctypes.sizeof(attrs),
        )
        _readonly(view)
        self._check_scope(deadline)
        sources.recheck(deadline=deadline)

    def _read_targets(self, deadline):
        stamps = []
        with ExitStack() as pins:
            for path in _MOUNT_PATHS:
                _budget(deadline)
                # A stock target must exist in the original root filesystem.
                # Do not create a mountpoint or hide a separately mounted
                # path, and never make an original noexec path executable.
                target = authority.linux._keep(
                    pins,
                    authority.linux._openat2(
                        self._root, os.fsencode(path), os.O_PATH | os.O_NOFOLLOW
                    ),
                )
                info = os.fstat(target)
                flags = os.fstatvfs(target).f_flag
                file = path in (*_CONFIG_FILES, "usr/bin/bash")
                _require(
                    (stat.S_ISREG(info.st_mode) if file else stat.S_ISDIR(info.st_mode))
                    and info.st_uid == 0
                    and not info.st_mode & (0o022 | stat.S_ISUID | stat.S_ISGID)
                    and (path in _CONFIG_FILES or not flags & os.ST_NOEXEC)
                    and prepared._mount(target) == self._root_mount
                    and (path != "usr/bin/bash" or info.st_mode & stat.S_IXUSR)
                )
                stamps.append(
                    (info.st_dev, info.st_ino, info.st_mode, info.st_ctime_ns, flags)
                )
        return tuple(stamps)

    def _original_mounts(self, deadline):
        _budget(deadline)
        with ExitStack() as pins:
            task = _open(
                pins, "/proc/thread-self", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC
            )
            _require(authority.linux._procfs(task))
            mounts = authority._mount_table(task)
            prefix = os.fsencode(os.readlink(f"/proc/self/fd/{self._root}"))
            _require(prefix.startswith(b"/") and not prefix.endswith(b" (deleted)"))
            for path in _MOUNT_PATHS:
                target = prefix.rstrip(b"/") + b"/" + os.fsencode(path)
                _require(
                    not any(
                        name == target or name.startswith(target + b"/")
                        for name in mounts
                    )
                )

    def _check_config(self, etc):
        info = os.fstat(etc)
        _require(
            info.st_uid in (0, os.geteuid())
            and not info.st_mode & 0o022
            and prepared._mount(etc) == self._root_mount
        )
        try:
            os.stat("ld.so.preload", dir_fd=etc, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise ShellViewError()  # Never hide an original preload decision.
        with ExitStack() as pins:
            flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
            try:
                config = _open(pins, "opencode", flags, etc)
            except FileNotFoundError:
                return None
            info = os.fstat(config)
            _require(
                info.st_uid == 0
                and not info.st_mode & 0o022
                and prepared._mount(config) == self._root_mount
            )
            with os.scandir(config) as rows:
                _require(next(rows, None) is None)
            return info.st_dev, info.st_ino, info.st_mode, info.st_ctime_ns

    def _check_scope(self, deadline):
        _budget(deadline)
        _require(self._live and self._owner == (os.getpid(), current_thread()))
        for pin, name in zip(self._namespaces, ("user", "mnt"), strict=True):
            _require(
                os.path.samestat(os.fstat(pin), os.stat("/proc/thread-self/ns/" + name))
            )
        with ExitStack() as current:
            root = _open(current, "/", _PATH_DIR)
            cwd = _open(current, ".", _PATH_DIR)
            etc = _open(
                current, "etc", os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, root
            )
            _require(
                os.path.samestat(os.fstat(self._root), os.fstat(root))
                and prepared._mount(self._root)
                == prepared._mount(root)
                == self._root_mount
                and os.path.samestat(os.fstat(self._profile.cwd), os.fstat(cwd))
                and prepared._mount(cwd) == self._profile._mounts[0]
                and os.path.samestat(os.fstat(self._etc), os.fstat(etc))
                and self._check_config(etc) == self._system_config
            )
        self._profile.check_roots(deadline)

    @contextmanager
    def clone_mounts(self, *, deadline):
        """Borrow exact read-only mount FDs; do not attach or choose targets.

        Placement must separately pin an isolated original mount namespace
        and exact target mountpoints. The caller owns any attachment and its
        retirement. Releasing a descriptor does not unmount an attached clone.
        """
        with ExitStack() as clones:
            try:
                self._check_scope(deadline)
                _require(self._read_targets(deadline) == self._original_targets)
                self._original_mounts(deadline)
                _readonly(self._view)
                fds = []
                for path in _MOUNT_PATHS:
                    _budget(deadline)
                    fd = self._call(
                        _OPEN_TREE,
                        self._view,
                        os.fsencode(path),
                        _OPEN_TREE_CLONE | os.O_CLOEXEC,
                    )
                    clones.callback(os.close, fd)
                    executable = path not in _CONFIG_FILES
                    if not executable:
                        attrs = (ctypes.c_uint64 * 4)(_NOEXEC, 0, 0, 0)
                        self._call(
                            _MOUNT_SETATTR,
                            fd,
                            b"",
                            _AT_EMPTY_PATH,
                            ctypes.byref(attrs),
                            ctypes.sizeof(attrs),
                        )
                    _readonly(fd, executable=executable)
                    _require(
                        os.path.samestat(
                            os.fstat(fd),
                            os.stat(path, dir_fd=self._view, follow_symlinks=False),
                        )
                    )
                    fds.append(fd)
                self._check_scope(deadline)
            except (OSError, ValueError, OverflowError):
                self._live = False
                raise ShellViewError() from None
            yield ShellMounts(*fds)

    def check_placed(self, *, deadline):
        """Read back the exact staged targets through the original sibling root."""
        try:
            self._check_scope(deadline)
            with ExitStack() as stack:
                task = _open(stack, "/proc/1", _PATH_DIR)
                mounts = authority._mount_table(task)
                for name in ("lib", "lib64"):
                    _require(os.readlink(name, dir_fd=self._root) == "usr/" + name)
                for path in _MOUNT_PATHS:
                    _budget(deadline)
                    target = b"/" + os.fsencode(path)
                    mount, parent, _ = authority.linux._exact_mount(mounts, target)
                    # The reviewed views replace only these targets
                    # on the original root. An overmount within the
                    # ELF/loader/Readline tree defeats that closure.
                    _require(
                        parent == self._root_mount
                        and not any(name.startswith(target + b"/") for name in mounts)
                    )
                    selected = authority.linux._keep(
                        stack,
                        authority.linux._openat2(
                            self._root,
                            os.fsencode(path),
                            os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC,
                            cross=True,
                        ),
                    )
                    _require(
                        prepared._mount(selected) == mount
                        and os.path.samestat(
                            os.fstat(selected),
                            os.stat(path, dir_fd=self._view, follow_symlinks=False),
                        )
                    )
                    _readonly(selected, executable=path not in _CONFIG_FILES)
            self._check_scope(deadline)
        except (OSError, ValueError, OverflowError):
            self._live = False
            raise ShellViewError() from None
        return self

    def shared_executables(self, *, deadline):
        """Return the sealed server and immutable daemon selection.

        The scalar path alone gives no launch authority. A future issuer
        must also enforce the same-root lookup, checked environment and
        stock OPENCODE_PTY_BIN selection; no environment is set here.
        """
        _require(type(self._sources) is first_exec._PinnedSharedELFs)
        self.check_placed(deadline=deadline)
        sources = self._sources.recheck(deadline=deadline)
        return _PlacedSharedELFs(sources.native, "/" + _DAEMON)


@contextmanager
def stage_shell_view(sources, profile, *, deadline):
    """Stage in the already qualified supervisor; change no live mount names.

    The carrier must retain its adopted project, private home and store pins,
    enter the original cwd, and protect its process and FDs from guest peers
    before staging. Placement must prove that stock launch is forced to use
    this closure and the exact startup environment. This does not admit exec.
    """
    with ExitStack() as resources:
        try:
            view = _ShellView(resources, sources, profile, deadline)
        except (OSError, ValueError, OverflowError):
            raise ShellViewError() from None
        try:
            yield view
        finally:
            view._live = False


def _seal_extra_fds():
    _require(all(os.get_inheritable(fd) for fd in (0, 1, 2)))
    _kernel()(_CLOSE_RANGE, 3, _UINT_MAX, _CLOSE_RANGE_FLAGS)


def seal_native_exec_fds(stderr):
    """In the fixed native child, keep only its protocol pipes and stderr.

    The prepared supervisor supplies the original private stderr descriptor
    and independently retains the exact child and pipe ends. Immediately
    exec the approved image after applying the cut.
    """
    try:
        _require(type(stderr) is int and stderr >= 3)
        # The supervisor has already validated its private stderr memfd.
        # Here its projected fd 2 is intentionally inheritable until exec.
        _require(os.path.samestat(os.fstat(stderr), os.fstat(2)))
        source, sink = os.fstat(0), os.fstat(1)
        _require(
            stat.S_ISFIFO(source.st_mode)
            and stat.S_ISFIFO(sink.st_mode)
            and not os.path.samestat(source, sink)
            and fcntl.fcntl(0, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY
            and fcntl.fcntl(1, fcntl.F_GETFL) & os.O_ACCMODE == os.O_WRONLY
        )
        _seal_extra_fds()
    except (OSError, ValueError, OverflowError):
        raise ShellViewError() from None


def seal_shell_exec_fds():
    """At the fixed trusted shell trampoline, immediately before its exec.

    The caller must own the exact approved PTY. Require a single controlling
    PTY on stdio and retain it across exec. All other
    FDs, including executable or mount pins still needed by execve, are
    close-on-exec in a private FD table. Do not call untrusted code afterward.
    This does not revoke descriptors that other processes already hold.
    """
    try:
        _require(os.getsid(0) == os.getpid() and os.tcgetpgrp(0) == os.getpgrp())
        tty = os.fstat(0)
        _require(stat.S_ISCHR(tty.st_mode))
        for fd in (0, 1, 2):
            _require(
                os.path.samestat(tty, os.fstat(fd))
                and os.isatty(fd)
                and fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDWR
            )
        _seal_extra_fds()
    except (OSError, ValueError, OverflowError):
        raise ShellViewError() from None


def _executable_mappings(raw):
    """Kernel device/inode tuples for every file-backed executable mapping."""
    _require(0 < len(raw) <= _MAX_EXEC_METADATA and raw.endswith(b"\n"))
    executable = set()
    for line in raw.splitlines():
        fields = line.split(maxsplit=5)
        _require(len(fields) in (5, 6))
        mode, device, inode = fields[1], fields[3], fields[4]
        if b"x" not in mode:
            continue
        if fields[5:] in ([b"[vdso]"], [b"[vsyscall]"]):
            continue
        _require(
            re.fullmatch(rb"[0-9a-f]+:[0-9a-f]+", device)
            and inode.isdigit()
            and int(inode)
        )
        major, minor = (int(part, 16) for part in device.split(b":"))
        executable.add((os.makedev(major, minor), int(inode)))
    return executable


def _shell_file(stack, task, name, maximum):
    fd = _open(
        stack, name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, task
    )
    with os.fdopen(os.dup(fd), "rb") as stream:
        raw = stream.read(maximum + 1)
    _require(0 < len(raw) <= maximum)
    return raw


def check_first_shell(shell, view, *, deadline):
    """Check what the exact first shell consumed before accepting its BIND.

    The child must already be pinned by the prepared owner's process witness.
    The detached view must have been staged and placed before native CREATE.
    This readback cannot make an earlier unqualified launch safe.
    """
    try:
        # Runtime import keeps the source-only helper outside the unchanged
        # prepared payload. The Terminal-specific carrier must supply it.
        if __package__:
            from .web_studio_guest_terminal_exit import _Process
        else:
            from web_studio_guest_terminal_exit import _Process
        _require(type(shell) is _Process and type(view) is _ShellView)
        _budget(deadline)
        view._check_scope(deadline)
        _check_shell_process(shell, view, deadline)
        view._check_scope(deadline)
    except (OSError, ValueError, OverflowError):
        raise ShellViewError() from None


def _check_shell_process(shell, view, deadline):
    """Check one exact child while the caller retains the original mount view."""
    try:
        shell.current()
        with ExitStack() as held:
            path = _open(
                held, shell._path, os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
            )
            argv = _shell_file(held, path, "cmdline", 2048)
            _require(argv == b"\0".join(_SHELL_ARGV) + b"\0")
            metadata = _shell_file(held, path, "environ", 8192)
            _require(metadata.endswith(b"\0"))
            seen = set()
            home = inputrc = None
            for item in metadata[:-1].split(b"\0"):
                name, separator, value = item.partition(b"=")
                _require(
                    separator
                    and re.fullmatch(rb"[A-Za-z_][A-Za-z0-9_]*", name)
                    and name not in seen
                    and not name.startswith(
                        (b"LD_", b"BASH_ENV", b"BASH_FUNC_", b"ENV")
                    )
                    and name
                    not in (
                        b"OPENCODE_PASSWORD",
                        b"PROMPT_COMMAND",
                        b"SHELLOPTS",
                        b"BASHOPTS",
                    )
                )
                seen.add(name)
                if name == b"HOME":
                    home = value
                if name == b"INPUTRC":
                    inputrc = value
            _require(
                home == os.fsencode(view._profile._paths[1])
                and inputrc == b"/etc/inputrc"
            )
            elf = tuple(
                os.stat(name, dir_fd=view._view, follow_symlinks=False) for name in _ELF
            )
            _require(os.path.samestat(elf[0], shell._exe))
            expected = {(info.st_dev, info.st_ino) for info in elf}
            _require(len(expected) == len(_ELF))
            maps = _shell_file(held, path, "maps", _MAX_EXEC_METADATA)
            _require(_executable_mappings(maps) == expected)
            cwd = _open(held, "cwd", _PATH_DIR & ~os.O_NOFOLLOW, path)
            root = _open(held, "root", _PATH_DIR & ~os.O_NOFOLLOW, path)
            _require(
                os.path.samestat(os.fstat(view._profile.cwd), os.fstat(cwd))
                and prepared._mount(cwd) == view._profile._mounts[0]
                and os.path.samestat(os.fstat(view._root), os.fstat(root))
                and prepared._mount(root) == view._root_mount
            )
            # Before attaching or accepting user input, the native shell
            # should have only stdio (and Bash's own saved terminal fd 255).
            descriptors = _open(held, "fd", prepared._DIR, path)

            def inventory():
                names = set()
                with os.scandir(descriptors) as rows:
                    for item in rows:
                        _budget(deadline)
                        names.add(item.name)
                        _require(len(names) <= 4)
                return names

            names = inventory()
            _require(names in ({"0", "1", "2"}, {"0", "1", "2", "255"}))
            tty = os.stat("0", dir_fd=descriptors)
            _require(stat.S_ISCHR(tty.st_mode) and tty.st_rdev != 0)
            _require(
                all(
                    os.path.samestat(tty, os.stat(name, dir_fd=descriptors))
                    for name in names
                )
                and re.fullmatch(
                    r"/dev/pts/[0-9]+", os.readlink("0", dir_fd=descriptors)
                )
            )
            _require(inventory() == names)
            _require(_shell_file(held, path, "cmdline", 2048) == argv)
        shell.current()
        _budget(deadline)
    except (OSError, ValueError, OverflowError):
        raise ShellViewError() from None
