"""Measured original-owner protected Terminal issuer and placed sibling runner.

Launches inside the pinned local rootless Podman engine's user namespace via
``podman --remote=false unshare``. Establishes continuous backing, OCI, and
creator exclusion before admitting the single native OpenCode spawn:

1. Pins the exact host-qualified passive init and delegated cgroup v2 root.
2. Verifies exclusive original cgroup membership (init + passive sleeper only)
   and original unmasked ``/etc/opencode`` policy.
3. Copies and cryptographically seals all 11 reviewed ELFs from the original
   container root (including extracting the embedded ``opencode-pty`` daemon).
4. Forks a direct sibling into the same cgroup with fresh private PID, NET,
   and MNT namespaces, recursive-private cloned mounts, and fresh ``/proc``.
5. Transitions the original container's ``/``, project, and home mounts from
   ``rw`` to ``ro`` in place via ``mount_setattr`` (failing on ``EBUSY`` if
   any live writer holds an open writable descriptor).
6. Installs the exact creation-time measured crun ``seccomp.bpf`` and flags
   in the parked child, authenticates ``OCI1``/``OCI2`` + sealed commit, and
   releases the exec gate only after issuer confirmation.
7. Runs ``_PlacedSupervisor`` and ``_PlacedPrepared`` inside the confined
   sibling with private ``/tmp``, ``/dev``, ``/dev/pts``, superblock-ro ELF
   and OpenTUI cache views, verified startup inputs, and ``OwnerSocketServer``
   loans strictly after acknowledged ``BIND``.
"""

from contextlib import ExitStack
import ctypes
from dataclasses import dataclass, replace
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import resource
import secrets
import select
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
from threading import current_thread, main_thread
from time import monotonic, sleep

if __package__:
    from . import file_preview_io as linux
    from . import private_memory
    from . import studio_terminal_first_exec as first_exec
    from . import studio_terminal_placement as placement_mod
    from . import studio_terminal_shell_view as shell_view
    from . import web_studio_compat as compat
    from . import web_studio_guest_live_history as history
    from . import web_studio_guest_passive_stop as passive
    from . import web_studio_guest_prepared_profile as prepared
    from . import web_studio_guest_prepared_supervisor as supervisor
    from . import web_studio_guest_prepared_terminal as placed_terminal
    from . import web_studio_guest_prepared_wire as prepared_wire
    from . import web_studio_guest_resident_supervisor as resident
    from . import web_studio_guest_startup_inputs as startup_inputs
    from . import web_studio_guest_terminal_authority as authority
    from . import web_studio_guest_terminal_carrier as terminal_carrier
    from . import web_studio_guest_terminal_loan as loan
    from . import web_studio_guest_terminal_oci as oci
    from . import web_studio_guest_terminal_oci_load as oci_load
    from . import web_studio_guest_terminal_sibling as terminal_sibling
    from . import workspace_control
else:
    import file_preview_io as linux
    import private_memory
    import studio_terminal_first_exec as first_exec
    import studio_terminal_placement as placement_mod
    import studio_terminal_shell_view as shell_view
    import web_studio_compat as compat
    import web_studio_guest_live_history as history
    import web_studio_guest_passive_stop as passive
    import web_studio_guest_prepared_profile as prepared
    import web_studio_guest_prepared_supervisor as supervisor
    import web_studio_guest_prepared_terminal as placed_terminal
    import web_studio_guest_prepared_wire as prepared_wire
    import web_studio_guest_resident_supervisor as resident
    import web_studio_guest_startup_inputs as startup_inputs
    import web_studio_guest_terminal_authority as authority
    import web_studio_guest_terminal_carrier as terminal_carrier
    import web_studio_guest_terminal_loan as loan
    import web_studio_guest_terminal_oci as oci
    import web_studio_guest_terminal_oci_load as oci_load
    import web_studio_guest_terminal_sibling as terminal_sibling
    import workspace_control


# Exact offset of the embedded opencode-pty ELF inside stock OpenCode 2.4.1.
_DAEMON_OFFSET = 0xD8AF9B7
_DAEMON_SIZE = 3649208

# Linux x86-64 UAPI constants for namespace/mount/clone3 placement.
_CLONE_NEWNS = 1 << 17
_CLONE_NEWPID = 1 << 29
_CLONE_NEWNET = 1 << 30
_CLONE_INTO_CGROUP = 1 << 33
_SYS_OPEN_TREE = 428
_SYS_MOVE_MOUNT = 429
_SYS_FSOPEN = 430
_SYS_FSCONFIG = 431
_SYS_FSMOUNT = 432
_SYS_CLONE3 = 435
_SYS_MOUNT_SETATTR = 442
_AT_EMPTY_PATH = 0x1000
_OPEN_TREE_CLONE = 1
_MOVE_MOUNT_F_EMPTY_PATH = 0x04
_MOVE_MOUNT_T_EMPTY_PATH = 0x40
_FS_CLOEXEC = 1
_FSCONFIG_SET_FLAG = 0
_FSCONFIG_SET_STRING = 1
_FSCONFIG_CMD_CREATE = 6
_MOUNT_ATTR_RDONLY = 1
_MOUNT_ATTR_NOSUID = 2
_MOUNT_ATTR_NODEV = 4
_MOUNT_ATTR_NOEXEC = 8
_MS_RDONLY = 1
_MS_NOSUID = 2
_MS_NODEV = 4
_MS_NOEXEC = 8
_MS_BIND = 4096
_MS_REC = 16384
_MS_PRIVATE = 1 << 18
_MNT_DETACH = 2
_SIOCGIFFLAGS = 0x8913
_SIOCSIFFLAGS = 0x8914
_IFF_UP = 1
_SO_PASSPIDFD = getattr(socket, "SO_PASSPIDFD", 76)
_SCM_PIDFD = getattr(socket, "SCM_PIDFD", 4)
_CRED = struct.Struct("=iII")
_FD_STRUCT = struct.Struct("=i")
_HANDOFF_LIMIT = 16384
_HANDOFF_FDS = 3
_DEV_NODES = ("null", "zero", "full", "random", "urandom", "tty")
_SHARED_CONTAINER_PATHS = (
    "usr/bin/bash",
    "usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
    "usr/lib/x86_64-linux-gnu/libtinfo.so.6.4",
    "usr/lib/x86_64-linux-gnu/libc.so.6",
    "usr/lib/x86_64-linux-gnu/libpthread.so.0",
    "usr/lib/x86_64-linux-gnu/libdl.so.2",
    "usr/lib/x86_64-linux-gnu/libm.so.6",
    "usr/lib/x86_64-linux-gnu/librt.so.1",
    "usr/lib/x86_64-linux-gnu/libutil.so.1",
)
_BOOTSTRAP = """\
import sys
sys.path.insert(0, sys.argv[1])
from importlib import import_module
sys.exit(import_module(sys.argv[2])._child(sys.argv[3:]))
"""


class TerminalIssuerError(ValueError):
    def __init__(self, reason="terminal-issuer-unverified"):
        self.reason = reason
        super().__init__(
            "The original protected Studio Terminal issuer could not be verified."
        )


def _require(ok, reason="terminal-issuer-unverified"):
    if not ok:
        raise TerminalIssuerError(reason)


def _libc():
    lib = ctypes.CDLL(None, use_errno=True)
    lib.syscall.restype = ctypes.c_long
    return lib


def _syscall(lib, number, *args):
    ctypes.set_errno(0)
    result = lib.syscall(number, *args)
    if result < 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))
    return result


def _primitive(fn, *args):
    ctypes.set_errno(0)
    result = fn(*args)
    if result < 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))
    return result


class _CloneArgs(ctypes.Structure):
    _fields_ = [
        ("flags", ctypes.c_uint64),
        ("pidfd", ctypes.c_uint64),
        ("child_tid", ctypes.c_uint64),
        ("parent_tid", ctypes.c_uint64),
        ("exit_signal", ctypes.c_uint64),
        ("stack", ctypes.c_uint64),
        ("stack_size", ctypes.c_uint64),
        ("tls", ctypes.c_uint64),
        ("set_tid", ctypes.c_uint64),
        ("set_tid_size", ctypes.c_uint64),
        ("cgroup", ctypes.c_uint64),
    ]


class _CapHeader(ctypes.Structure):
    _fields_ = [("version", ctypes.c_uint32), ("pid", ctypes.c_int)]


class _CapData(ctypes.Structure):
    _fields_ = [
        ("effective", ctypes.c_uint32),
        ("permitted", ctypes.c_uint32),
        ("inheritable", ctypes.c_uint32),
    ]


def _drop_all_capabilities(lib):
    for bit in range(64):
        ctypes.set_errno(0)
        rc = lib.prctl(24, bit, 0, 0, 0)  # PR_CAPBSET_DROP
        if rc != 0 and ctypes.get_errno() != errno.EINVAL:
            raise TerminalIssuerError("capbset_drop_failed")
    _primitive(lib.prctl, 47, 4, 0, 0, 0)  # PR_CAP_AMBIENT_CLEAR_ALL
    header = _CapHeader(0x20080522, 0)
    data = (_CapData * 2)()
    _primitive(lib.capset, ctypes.byref(header), ctypes.byref(data))


def _bring_up_loopback():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        buf = bytearray(40)
        buf[:2] = b"lo"
        fcntl.ioctl(sock, _SIOCGIFFLAGS, buf, True)
        buf[16] |= _IFF_UP
        fcntl.ioctl(sock, _SIOCSIFFLAGS, buf)
    _require(socket.if_nameindex() == [(1, "lo")], "loopback_not_isolated")


def _mount_setattr_ro(lib, fd):
    attrs = (ctypes.c_uint64 * 4)(_MOUNT_ATTR_RDONLY, 0, 0, 0)
    _syscall(
        lib,
        _SYS_MOUNT_SETATTR,
        fd,
        b"",
        _AT_EMPTY_PATH,
        ctypes.byref(attrs),
        ctypes.sizeof(attrs),
    )


def _create_tmpfs(resources, lib, *, mode, size, mount_attrs):
    ctx = _syscall(lib, _SYS_FSOPEN, b"tmpfs", _FS_CLOEXEC)
    try:
        for key, value in ((b"mode", mode), (b"size", size)):
            _syscall(lib, _SYS_FSCONFIG, ctx, _FSCONFIG_SET_STRING, key, value, 0)
        _syscall(lib, _SYS_FSCONFIG, ctx, _FSCONFIG_CMD_CREATE, None, None, 0)
        fd = _syscall(lib, _SYS_FSMOUNT, ctx, _FS_CLOEXEC, mount_attrs)
        resources.callback(os.close, fd)
        return fd
    finally:
        os.close(ctx)


def _create_devpts(resources, lib):
    ctx = _syscall(lib, _SYS_FSOPEN, b"devpts", _FS_CLOEXEC)
    try:
        _syscall(lib, _SYS_FSCONFIG, ctx, _FSCONFIG_SET_FLAG, b"newinstance", None, 0)
        for key, value in ((b"ptmxmode", b"0666"), (b"mode", b"0620")):
            _syscall(lib, _SYS_FSCONFIG, ctx, _FSCONFIG_SET_STRING, key, value, 0)
        _syscall(lib, _SYS_FSCONFIG, ctx, _FSCONFIG_CMD_CREATE, None, None, 0)
        fd = _syscall(
            lib, _SYS_FSMOUNT, ctx, _FS_CLOEXEC, _MOUNT_ATTR_NOSUID | _MOUNT_ATTR_NOEXEC
        )
        resources.callback(os.close, fd)
        return fd
    finally:
        os.close(ctx)


def _attach_mount(lib, src_fd, target_dir_fd, rel_path=b""):
    flags = _MOVE_MOUNT_F_EMPTY_PATH | (_MOVE_MOUNT_T_EMPTY_PATH if not rel_path else 0)
    _syscall(lib, _SYS_MOVE_MOUNT, src_fd, b"", target_dir_fd, rel_path, flags)


def _read_cgroup_pids(cgroup_fd):
    fd = os.open(
        "cgroup.procs",
        os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOFOLLOW,
        dir_fd=cgroup_fd,
    )
    with os.fdopen(fd, "rb") as stream:
        raw = stream.read(65537)
    _require(len(raw) <= 65536 and raw.endswith(b"\n"), "cgroup_procs_invalid")
    pids = set()
    for row in raw.splitlines():
        _require(
            re.fullmatch(rb"[1-9][0-9]{0,9}", row) is not None, "cgroup_pid_invalid"
        )
        pids.add(int(row))
    return pids


def _check_exclusive_original_cgroup(engine, extra_pids=()):
    """Verify only original passive init, optional passive sleeper, and extra_pids exist."""
    pids = _read_cgroup_pids(engine._cgroup)
    init_pid = engine._init._pid
    allowed = {init_pid, *extra_pids}
    _require(allowed <= pids, "expected_cgroup_member_missing")
    others = pids - allowed
    _require(len(others) <= 1, "competing_peer_in_original_cgroup")
    if others:
        (sleeper,) = others
        with ExitStack() as stack:
            task = authority._open(stack, f"/proc/{sleeper}", authority._DIR)
            cmdline = passive._read_proc(task, "cmdline")
            status = passive._read_proc(task, "status")
            ppid = re.findall(rb"^PPid:\s*([0-9]+)$", status, re.M)
            ns_pid = os.stat("ns/pid", dir_fd=task)
            _require(
                cmdline == b"/bin/sleep\0infinity\0"
                and ppid == [str(init_pid).encode("ascii")]
                and os.path.samestat(ns_pid, os.fstat(engine._namespaces["pid"])),
                "unexpected_task_in_original_cgroup",
            )
    return others


def _seal_copied_fd(stack, source_fd, *, name, mode, size, offset=0, deadline):
    writer = os.memfd_create(name, os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    try:
        copied = 0
        while copied < size:
            first_exec._budget(deadline)
            chunk = os.pread(
                source_fd, min(1024 * 1024, size - copied), offset + copied
            )
            _require(bool(chunk), "short_elf_read")
            view = memoryview(chunk)
            while view:
                written = os.write(writer, view)
                _require(written > 0, "short_elf_write")
                view = view[written:]
            copied += len(chunk)
        if offset == 0:
            _require(not os.pread(source_fd, 1, size), "unexpected_elf_tail")
        os.fchmod(writer, mode)
        private_memory.seal(writer)
        pin = os.open(f"/proc/self/fd/{writer}", os.O_RDONLY | os.O_CLOEXEC)
        stack.callback(os.close, pin)
        _require(
            os.fstat(pin).st_size == size and private_memory.is_sealed(pin, exact=True),
            "elf_seal_unverified",
        )
        return pin
    finally:
        os.close(writer)


def _open_container_native(stack, root_fd):
    """Open stock /opt/oc-box/runtime/bin/opencode inside engine._root safely."""
    bin_dir = linux._keep(
        stack, linux._openat2(root_fd, b"opt/oc-box/runtime/bin", authority._DIR)
    )
    alias = os.stat("opencode", dir_fd=bin_dir, follow_symlinks=False)
    if stat.S_ISLNK(alias.st_mode):
        link = os.readlink("opencode", dir_fd=bin_dir)
        allowed = (
            "../" + resident._NPM,
            resident._PREFIX + "/" + resident._NPM,
        )
        _require(link in allowed, "unexpected_native_symlink")
        rel = (resident._PREFIX.lstrip("/") + "/" + resident._NPM).encode("ascii")
        return linux._keep(
            stack,
            linux._openat2(root_fd, rel, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC),
        )
    return linux._keep(
        stack,
        linux._openat2(
            bin_dir, b"opencode", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
        ),
    )


def _seal_shared_elfs_from_root(stack, root_fd, *, deadline, version=None):
    """Copy and cryptographically seal all 11 reviewed ELFs from engine._root."""
    import hashlib

    inventory = first_exec._REVIEWED + first_exec._SHARED_LIBRARIES
    fds = []
    for rel_path, (size, mode, _digest) in zip(
        _SHARED_CONTAINER_PATHS, inventory, strict=True
    ):
        with ExitStack() as src_stack:
            src = linux._keep(
                src_stack,
                linux._openat2(
                    root_fd,
                    rel_path.encode("ascii"),
                    os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                ),
            )
            fds.append(
                _seal_copied_fd(
                    stack,
                    src,
                    name="oc-box-studio-elf",
                    mode=mode,
                    size=size,
                    deadline=deadline,
                )
            )
    expected_version = (
        version
        if version is not None
        else os.environ.get("OC_BOX_STUDIO_NATIVE_VERSION", compat.PINNED_241_VERSION)
    )
    pinned = compat.is_pinned_241(expected_version)
    with ExitStack() as src_stack:
        native_src = _open_container_native(src_stack, root_fd)
        if pinned:
            native_size, native_mode, _ = first_exec._SHARED_PROGRAMS[0]
        else:
            st = os.fstat(native_src)
            _require(0 < st.st_size <= resident._LIMIT, "native_size_invalid")
            native_size, native_mode = st.st_size, 0o500
        native_fd = _seal_copied_fd(
            stack,
            native_src,
            name="oc-box-resident-native",
            mode=native_mode,
            size=native_size,
            deadline=deadline,
        )
    if pinned:
        daemon_size, daemon_mode, _ = first_exec._SHARED_PROGRAMS[1]
        _require(daemon_size == _DAEMON_SIZE, "daemon_size_mismatch")
        daemon_offset = _DAEMON_OFFSET
        shared_programs = None
    else:
        h = hashlib.sha256()
        pos = 0
        while pos < native_size:
            chunk = os.pread(native_fd, min(1024 * 1024, native_size - pos), pos)
            _require(chunk, "native_read_failed")
            h.update(chunk)
            pos += len(chunk)
        native_sha = h.hexdigest()
        try:
            daemon_offset, daemon_size, daemon_sha = compat.locate_embedded_pty(
                native_fd, version=expected_version
            )
        except ValueError:
            raise TerminalIssuerError(
                compat.compat_warning("native-pty-binary", expected_version)
            ) from None
        daemon_mode = 0o500
        shared_programs = (
            (native_size, native_mode, native_sha),
            (daemon_size, daemon_mode, daemon_sha),
        )
    daemon_fd = _seal_copied_fd(
        stack,
        native_fd,
        name="oc-box-studio-pty",
        mode=daemon_mode,
        size=daemon_size,
        offset=daemon_offset,
        deadline=deadline,
    )
    fds.extend((native_fd, daemon_fd))
    raw_fds = first_exec.SharedELFFds(*fds)
    # Verify all 11 SHA-256 digests and seals on the issuer before forking; the
    # sibling child re-pins the same sealed descriptors under PID 1.
    with first_exec.pin_shared_elfs(
        raw_fds, deadline=deadline, programs=shared_programs
    ):
        pass
    return raw_fds, shared_programs


def _proc_mount_flags(mounts):
    """Extract the exact mount flags and submounts of original /proc."""
    proc_id, _, line = linux._exact_mount(mounts, b"/proc")
    fields = line.split(b" ")
    opts = set(fields[5].split(b","))
    flags = 0
    if b"ro" in opts:
        flags |= _MS_RDONLY
    if b"nosuid" in opts:
        flags |= _MS_NOSUID
    if b"nodev" in opts:
        flags |= _MS_NODEV
    if b"noexec" in opts:
        flags |= _MS_NOEXEC
    proc_subtrees = []
    other_masks = []
    for path, rows in sorted(mounts.items()):
        if not path.startswith(b"/proc/"):
            continue
        _require(len(rows) == 1, "stacked_proc_mask")
        _, parent, row = rows[0]
        _require(parent == proc_id, "nested_proc_mask")
        parts = row.split(b" ")
        fs = parts[parts.index(b"-", 6) + 1]
        if fs == b"proc":
            proc_subtrees.append(path)
        else:
            other_masks.append(path)
    return flags, tuple(proc_subtrees), tuple(other_masks)


def _remount_sibling_proc(lib, proc_flags, proc_subtrees, other_masks):
    """Switch the sibling's /proc to a fresh PID-rooted procfs keeping all masks."""
    with ExitStack() as held:
        clones = []
        for path in other_masks:
            clone_fd = _syscall(
                lib,
                _SYS_OPEN_TREE,
                -100,  # AT_FDCWD
                path,
                _OPEN_TREE_CLONE | os.O_CLOEXEC,
            )
            held.callback(os.close, clone_fd)
            clones.append((path, clone_fd))
        # Create the fresh PID-1 procfs mount WHILE the inherited /proc is still
        # visible so Linux's mnt_already_visible() check passes in userns.
        mount_attrs = 0
        if proc_flags & _MS_RDONLY:
            mount_attrs |= _MOUNT_ATTR_RDONLY
        if proc_flags & _MS_NOSUID:
            mount_attrs |= _MOUNT_ATTR_NOSUID
        if proc_flags & _MS_NODEV:
            mount_attrs |= _MOUNT_ATTR_NODEV
        if proc_flags & _MS_NOEXEC:
            mount_attrs |= _MOUNT_ATTR_NOEXEC
        ctx = _syscall(lib, _SYS_FSOPEN, b"proc", _FS_CLOEXEC)
        try:
            _syscall(
                lib, _SYS_FSCONFIG, ctx, _FSCONFIG_SET_STRING, b"source", b"proc", 0
            )
            _syscall(lib, _SYS_FSCONFIG, ctx, _FSCONFIG_CMD_CREATE, None, None, 0)
            fresh_proc = _syscall(lib, _SYS_FSMOUNT, ctx, _FS_CLOEXEC, mount_attrs)
            held.callback(os.close, fresh_proc)
        finally:
            os.close(ctx)
        # Match original /proc relatime flag (fsmount omits MNT_RELATIME unless
        # explicitly selected via mount_setattr with attr_clr=MOUNT_ATTR__ATIME).
        atime = (ctypes.c_uint64 * 4)(0, 0x70, 0, 0)
        _syscall(
            lib,
            _SYS_MOUNT_SETATTR,
            fresh_proc,
            b"",
            _AT_EMPTY_PATH,
            ctypes.byref(atime),
            ctypes.sizeof(atime),
        )
        _primitive(lib.umount2, b"/proc", _MNT_DETACH)
        _syscall(
            lib,
            _SYS_MOVE_MOUNT,
            fresh_proc,
            b"",
            -100,
            b"/proc",
            _MOVE_MOUNT_F_EMPTY_PATH,
        )
        for path in proc_subtrees:
            _primitive(lib.mount, path, path, None, _MS_BIND, None)
            target_fd = os.open(path, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                _mount_setattr_ro(lib, target_fd)
            finally:
                os.close(target_fd)
        for path, clone_fd in clones:
            _syscall(
                lib,
                _SYS_MOVE_MOUNT,
                clone_fd,
                b"",
                -100,
                path,
                _MOVE_MOUNT_F_EMPTY_PATH,
            )


def _stage_sibling_mounts(resources, lib, shared_elfs, profile, *, deadline):
    """Mount private /tmp, /dev, /dev/pts, shell view, and Bun cache inside sibling."""
    preserved_dev = []
    with ExitStack() as dev_clones:
        for name in _DEV_NODES:
            src = f"/dev/{name}".encode("ascii")
            try:
                clone_fd = _syscall(
                    lib, _SYS_OPEN_TREE, -100, src, _OPEN_TREE_CLONE | os.O_CLOEXEC
                )
            except OSError:
                continue
            dev_clones.callback(os.close, clone_fd)
            preserved_dev.append((name, clone_fd))

        # Detach any inherited /tmp or /dev mounts so mountinfo has exactly
        # one private entry per target mountpoint with no stacked underlay.
        with ExitStack() as probe_stack:
            self_task = authority._open(probe_stack, "/proc/1", authority._DIR)
            existing_mounts = authority._mount_table(self_task)
        for existing in (b"/tmp", b"/dev"):
            if existing in existing_mounts:
                _primitive(lib.umount2, existing, _MNT_DETACH)

        root_fd = authority._open(
            resources, "/", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC
        )
        tmp_fd = _create_tmpfs(
            resources,
            lib,
            mode=b"0700",
            size=b"128m",
            mount_attrs=_MOUNT_ATTR_NOSUID | _MOUNT_ATTR_NODEV | _MOUNT_ATTR_NOEXEC,
        )
        _attach_mount(lib, tmp_fd, root_fd, b"tmp")

        dev_fd = _create_tmpfs(
            resources,
            lib,
            mode=b"0755",
            size=b"1m",
            mount_attrs=_MOUNT_ATTR_NOSUID,
        )
        os.mkdir("pts", 0o755, dir_fd=dev_fd)
        os.symlink("pts/ptmx", "ptmx", dir_fd=dev_fd)
        for name, _ in preserved_dev:
            fd = os.open(
                name,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC,
                0o600,
                dir_fd=dev_fd,
            )
            os.close(fd)
        _attach_mount(lib, dev_fd, root_fd, b"dev")

        dev_attached = authority._open(
            resources, "/dev", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC
        )
        devpts_fd = _create_devpts(resources, lib)
        _attach_mount(lib, devpts_fd, dev_attached, b"pts")
        for name, clone_fd in preserved_dev:
            _attach_mount(lib, clone_fd, dev_attached, name.encode("ascii"))

    view = resources.enter_context(
        shell_view.stage_shell_view(shared_elfs, profile, deadline=deadline)
    )
    with view.clone_mounts(deadline=deadline) as clones:
        for rel_path, fd in zip(shell_view._MOUNT_PATHS, clones, strict=True):
            _attach_mount(lib, fd, root_fd, rel_path.encode("ascii"))

    os.makedirs(shell_view._BUN_CACHE_PATH, mode=0o700, exist_ok=True)
    bun_cache = resources.enter_context(
        shell_view.stage_bun_cache(shared_elfs, deadline=deadline)
    )
    _attach_mount(
        lib,
        bun_cache.mount_fd(deadline=deadline),
        root_fd,
        shell_view._BUN_CACHE_PATH.lstrip("/").encode("ascii"),
    )

    tmp_pin = authority._open(
        resources, "/tmp", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC
    )
    dev_pin = authority._open(
        resources, "/dev", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC
    )
    pts_pin = authority._open(
        resources, "/dev/pts", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC
    )
    local = resources.enter_context(
        terminal_sibling.pin_local_sibling(profile, deadline=deadline)
    )
    view.check_placed(deadline=deadline)
    bun_cache.check_placed(view, local, deadline=deadline)
    t_placement = resources.enter_context(
        placement_mod.observe_terminal_placement(
            view,
            placement_mod._IssuerTerminalMounts(local, tmp_pin, dev_pin, pts_pin),
            deadline=deadline,
        )
    )
    return local, view, bun_cache, t_placement


def _run_placed_supervisor(
    *,
    local,
    view,
    bun_cache,
    terminal_placement,
    confirmed_oci,
    native_fd,
    sibling_loan,
    host_pidfd,
    errors_fd,
    deadline,
):
    """Execute the placed Terminal owner on authority pipes 0/1 inside sibling."""
    _require(
        signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL
        and signal.getsignal(signal.SIGPIPE) == signal.SIG_IGN,
        "placed_signal_policy",
    )
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.umask(0o077)
    supervisor.entry.READY_PROTOCOL = prepared_wire.READY
    for fd in (0, 1):
        os.set_inheritable(fd, False)
    auth = prepared.GuestAuthority(
        os.fdopen(0, "rb", buffering=0, closefd=False),
        os.fdopen(1, "wb", buffering=0, closefd=False),
    )
    owner = placed_terminal._PlacedSupervisor(auth, None, fixture=False)
    signal.signal(signal.SIGINT, owner._interrupt)
    if not auth.begin(deadline=deadline):
        return 3
    scope = prepared_wire.receive(auth, deadline)
    owner._scope = scope
    _require(
        type(scope.terminal_intent) is prepared.TerminalIntent
        and type(scope.native_send_review) is prepared.NativeSendReview
        and scope.terminal_intent.root == scope.native_send_review.root,
        "placed_scope_intent_mismatch",
    )
    owner.native = native_fd
    native_errors = os.memfd_create("oc-box-prepared-errors", os.MFD_CLOEXEC)
    owner._pins.callback(os.close, native_errors)
    os.fchmod(native_errors, 0o600)
    owner.errors = native_errors
    profile = local._profile
    _require(
        profile._paths == (scope.cwd, scope.home)
        and profile.evidence == scope.evidence,
        "placed_profile_mismatch",
    )
    owner.profile = profile
    # Run the exact sequence-2 pre-spawn host grant handshake.
    claim = object()
    _require(auth.__dict__.setdefault("_prepared_claim", claim) is claim)
    _require(auth._sequence == 1 and auth._seal == scope.seal)
    _require(not auth._events(deadline))
    local.census(deadline=deadline)
    _require(auth.before_spawn(deadline=deadline))
    profile.check(deadline)
    local.census(deadline=deadline)
    owner._startup_sqlite = prepared._snapshot_sqlite(profile, deadline)
    os.fchdir(profile.cwd)
    _require(os.getcwd() == scope.cwd)
    password = secrets.token_urlsafe(32)
    env = {
        **supervisor._environment(scope, password, fixture=False),
        "BUN_TMPDIR": shell_view._BUN_CACHE_PATH,
        "OPENCODE_PTY_BIN": "/" + shell_view._DAEMON,
    }
    review = scope.native_send_review
    is_staged_send = (
        review.root,
        review.provider_id,
        review.model_id,
    ) == startup_inputs._SEND_REVIEW
    argv = (resident.NATIVE, *resident.startup._ARGS)
    with startup_inputs.pin_placed_startup_inputs(
        owner,
        view,
        bun_cache,
        local,
        env=env,
        password=password,
        deadline=deadline,
        staged_send=is_staged_send,
    ) as checked_inputs:
        checked_inputs.check_before_spawn(
            argv=argv,
            native_fd=native_fd,
            cwd=scope.cwd,
            home=scope.home,
            env=env,
            deadline=deadline,
        )
        _require(not auth._events(deadline))
        owner._attempted = True
        try:
            owner.child = subprocess.Popen(
                argv,
                executable=f"/proc/self/fd/{native_fd}",
                pass_fds=(native_fd,),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=native_errors,
                bufsize=0,
                env=env,
                start_new_session=True,
            )
        finally:
            env.clear()
    _require(not auth._events(deadline) and auth._held is None)
    placed = placed_terminal._PlacedPrepared(
        owner,
        local,
        view,
        bun_cache,
        deadline=deadline,
        confirmed_oci=confirmed_oci,
        terminal_placement=terminal_placement,
    )
    placed.observe_ready(password, deadline=deadline)
    del password
    server = loan.OwnerSocketServer(
        sibling_loan,
        placed._peer,
        host_pid=0,
        host_pidfd=host_pidfd,
        host_uid=0,
        host_gid=0,
        seal=scope.seal,
        deadline=monotonic() + loan._WINDOW,
    )
    return owner.finish_terminal_owner(server)


def _relay_pipes(
    host_in, host_out, child_in, child_out, parked, *, close_child_in=None
):
    """Forward exact authority pipe bytes between host and sibling until reap."""
    for fd in (host_in, host_out, child_in, child_out):
        os.set_blocking(fd, False)
    to_child = bytearray()
    to_host = bytearray()
    host_in_eof = False
    child_out_eof = False
    child_in_closed = False

    def _close_child_in():
        nonlocal child_in_closed
        if not child_in_closed:
            child_in_closed = True
            if close_child_in is not None:
                close_child_in()
            else:
                os.close(child_in)

    try:
        while not (child_out_eof and not to_host):
            poller = select.poll()
            if not host_in_eof and len(to_child) < 65536 and not child_in_closed:
                poller.register(host_in, select.POLLIN)
            if to_child and not child_in_closed:
                poller.register(child_in, select.POLLOUT)
            if not child_out_eof and len(to_host) < 65536:
                poller.register(child_out, select.POLLIN)
            if to_host:
                poller.register(host_out, select.POLLOUT)
            poller.register(parked._pidfd, select.POLLIN)
            events = dict(poller.poll(250))

            if events.get(host_in, 0) & (select.POLLIN | select.POLLHUP):
                try:
                    data = os.read(host_in, 65536)
                except BlockingIOError:
                    data = None
                if data == b"":
                    host_in_eof = True
                    if not to_child:
                        _close_child_in()
                elif data:
                    to_child.extend(data)

            if (
                to_child
                and not child_in_closed
                and events.get(child_in, 0) & select.POLLOUT
            ):
                try:
                    sent = os.write(child_in, to_child)
                except BrokenPipeError:
                    to_child.clear()
                    _close_child_in()
                except BlockingIOError:
                    sent = 0
                else:
                    del to_child[:sent]
                    if host_in_eof and not to_child:
                        _close_child_in()

            if events.get(child_out, 0) & (select.POLLIN | select.POLLHUP):
                try:
                    data = os.read(child_out, 65536)
                except BlockingIOError:
                    data = None
                if data == b"":
                    child_out_eof = True
                elif data:
                    to_host.extend(data)

            if to_host and events.get(host_out, 0) & select.POLLOUT:
                try:
                    sent = os.write(host_out, to_host)
                except BlockingIOError:
                    sent = 0
                else:
                    del to_host[:sent]

            if events.get(parked._pidfd, 0) & select.POLLIN:
                parked.observe_exit(deadline=monotonic() + 5)

        if parked._observed is None:
            end = monotonic() + 5
            while parked.observe_exit(deadline=end) is None:
                sleep(0.02)
        return parked.reap_after_eof(deadline=monotonic() + 5)
    finally:
        _close_child_in()


def _send_packet(sock, payload, fds=()):
    controls = (
        [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack(f"={len(fds)}i", *fds))]
        if fds
        else []
    )
    _require(sock.sendmsg([payload], controls) == len(payload), "handoff_send_failed")


def _recv_packet(sock, *, max_bytes, expected_fds, deadline):
    remaining = deadline - monotonic()
    _require(remaining > 0, "handoff_timeout")
    sock.settimeout(remaining)
    with ExitStack() as cleanup:
        body, controls, flags, _ = sock.recvmsg(
            max_bytes + 1,
            socket.CMSG_SPACE(_CRED.size)
            + socket.CMSG_SPACE(_FD_STRUCT.size * max(1, expected_fds + 1))
            + socket.CMSG_SPACE(_FD_STRUCT.size),
            socket.MSG_CMSG_CLOEXEC,
        )
        fds = []
        creds = []
        pidfds = []
        for level, kind, data in controls:
            if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                whole = len(data) // _FD_STRUCT.size * _FD_STRUCT.size
                for (fd,) in _FD_STRUCT.iter_unpack(data[:whole]):
                    cleanup.callback(os.close, fd)
                    fds.append(fd)
            elif level == socket.SOL_SOCKET and kind == _SCM_PIDFD:
                whole = len(data) // _FD_STRUCT.size * _FD_STRUCT.size
                for (fd,) in _FD_STRUCT.iter_unpack(data[:whole]):
                    cleanup.callback(os.close, fd)
                    pidfds.append(fd)
            elif (level, kind) == (socket.SOL_SOCKET, socket.SCM_CREDENTIALS):
                creds.append(_CRED.unpack(data))
        _require(
            0 < len(body) <= max_bytes
            and not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
            and len(fds) == expected_fds
            and len(creds) == 1
            and len(pidfds) == 1,
            "handoff_packet_invalid",
        )
        cleanup.pop_all()
        return body, tuple(fds), creds[0], pidfds[0]


def _serialize_measured(measured, approved_init, *, cwd, home, seal, crun_root=""):
    obs = measured.installed_filter
    return json.dumps(
        {
            "container_id": measured.container_id,
            "boot_id": measured.boot_id.hex(),
            "init_pid": measured.init_pid,
            "init_start_ticks": measured.init_start_ticks,
            "bundle": measured.bundle,
            "cgroup": measured.cgroup,
            "profile_sha256": measured.profile_sha256,
            "filter_sha256": obs.filter_sha256,
            "kernel_image_sha256": obs.kernel_image_sha256,
            "successful": [
                obs.successful.operation,
                obs.successful.flags,
                obs.successful.result,
            ],
            "preceding_rejection": (
                None
                if obs.preceding_rejection is None
                else [
                    obs.preceding_rejection.operation,
                    obs.preceding_rejection.flags,
                    obs.preceding_rejection.result,
                ]
            ),
            "native_digests": list(measured.native_digests),
            "active_lsms": list(measured.active_lsms),
            "approved_init": {
                "identity": list(approved_init.identity),
                "digest": approved_init.digest,
            },
            "cwd": cwd,
            "home": home,
            "seal": seal.hex(),
            "crun_root": str(crun_root),
        },
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("ascii")


def _deserialize_handoff(raw):
    doc = json.loads(raw.decode("ascii"))
    observed = oci_load.ObservedCrunSeccompInstall(
        container_id=doc["container_id"],
        boot_id=bytes.fromhex(doc["boot_id"]),
        task_pid=doc["init_pid"],
        task_start_ticks=doc["init_start_ticks"],
        crun_sha256=doc["native_digests"][1],
        kernel_image_sha256=doc["kernel_image_sha256"],
        filter_sha256=doc["filter_sha256"],
        successful=oci_load.CrunSeccompCall(*doc["successful"]),
        preceding_rejection=(
            None
            if doc["preceding_rejection"] is None
            else oci_load.CrunSeccompCall(*doc["preceding_rejection"])
        ),
    )
    measured = oci_load.MeasuredCrunRuntime(
        container_id=doc["container_id"],
        boot_id=bytes.fromhex(doc["boot_id"]),
        init_pid=doc["init_pid"],
        init_start_ticks=doc["init_start_ticks"],
        bundle=doc["bundle"],
        cgroup=doc["cgroup"],
        profile_sha256=doc["profile_sha256"],
        installed_filter=observed,
        native_digests=tuple(doc["native_digests"]),
        active_lsms=tuple(doc["active_lsms"]),
        privileged=False,
        runtime_overrides=(),
    )
    oci_load._validate_measurement(measured)
    approved = passive.CatatonitInit(
        tuple(doc["approved_init"]["identity"]), doc["approved_init"]["digest"]
    )
    return (
        measured,
        approved,
        doc["cwd"],
        doc["home"],
        bytes.fromhex(doc["seal"]),
        doc.get("crun_root", ""),
    )


def _child(argv):
    """Run inside ``podman --remote=false unshare`` as the protected Terminal issuer."""
    if len(argv) != 2:
        return 125
    sock_path, nonce_hex = argv
    if not re.fullmatch(r"[0-9a-f]{64}", nonce_hex):
        return 125
    signal.signal(signal.SIGPIPE, signal.SIG_IGN)
    signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    deadline = monotonic() + 25.0
    lib = _libc()
    with ExitStack() as issuer_stack:
        ctl = issuer_stack.enter_context(
            socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        )
        ctl.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        ctl.setsockopt(socket.SOL_SOCKET, _SO_PASSPIDFD, 1)
        ctl.connect(sock_path)
        _send_packet(ctl, bytes.fromhex(nonce_hex))
        body, fds, _creds, peer_pidfd = _recv_packet(
            ctl,
            max_bytes=_HANDOFF_LIMIT,
            expected_fds=_HANDOFF_FDS,
            deadline=deadline,
        )
        issuer_stack.callback(os.close, peer_pidfd)
        for fd in fds:
            issuer_stack.callback(os.close, fd)
        (
            init_pidfd,
            host_pidfd,
            sibling_loan_fd,
        ) = fds
        measured, approved_init, cwd, home, _seal, crun_root_path = (
            _deserialize_handoff(body)
        )
        # Open kernel filesystem roots and crun_root in the issuer's own mount
        # namespace so mount-ID comparisons against /proc/thread-self/mountinfo match.
        proc_fd = authority._open(issuer_stack, "/proc", oci_load._PATH_DIR)
        sysfs_fd = authority._open(issuer_stack, "/sys", oci_load._PATH_DIR)
        securityfs_fd = authority._open(
            issuer_stack, "/sys/kernel/security", oci_load._PATH_DIR
        )
        cgroup_root_fd = authority._open(
            issuer_stack, "/sys/fs/cgroup", oci_load._PATH_DIR
        )
        _require(oci_load._path(crun_root_path), "invalid_crun_root")
        crun_root_fd = authority._open(issuer_stack, crun_root_path, oci_load._PATH_DIR)
        engine = issuer_stack.enter_context(
            authority.pin_mapped_engine_placement(
                measured.init_pid,
                init_pidfd,
                approved_init,
                cgroup_root_fd,
                deadline=deadline,
            )
        )
        _check_exclusive_original_cgroup(engine)
        policy = issuer_stack.enter_context(
            terminal_carrier.pin_original_system_policy(engine, deadline=deadline)
        )
        raw_elf_fds, shared_programs = _seal_shared_elfs_from_root(
            issuer_stack, engine._root, deadline=deadline
        )
        oci_stack = ExitStack()
        issuer_stack.enter_context(oci_stack)
        oci_scope = oci_stack.enter_context(
            oci_load.pin_original_oci(
                measured,
                proc=proc_fd,
                sysfs=sysfs_fd,
                securityfs=securityfs_fd,
                crun_root=crun_root_fd,
                init_pidfd=init_pidfd,
                deadline=deadline,
            )
        )

        # Warm stdlib codecs before chrooting the child into the container root
        # (host Python 3.13 cannot lazily import stdlib modules from the Bookworm root).
        import encodings.ascii  # noqa: F401
        import encodings.idna  # noqa: F401
        import encodings.iso8859_1  # noqa: F401
        import encodings.latin_1  # noqa: F401
        import encodings.utf_8  # noqa: F401
        import stringprep  # noqa: F401

        proc_flags, proc_subtrees, other_masks = _proc_mount_flags(
            engine._original_mounts
        )
        in_r, in_w = os.pipe2(os.O_CLOEXEC)
        out_r, out_w = os.pipe2(os.O_CLOEXEC)
        gate_r, gate_w = os.pipe2(os.O_CLOEXEC)
        park_r, park_w = os.pipe2(os.O_CLOEXEC)
        park_ack_r, park_ack_w = os.pipe2(os.O_CLOEXEC)
        stderr_memfd = os.memfd_create("oc-box-placed-errors", os.MFD_CLOEXEC)
        os.fchmod(stderr_memfd, 0o600)
        in_w_open = [True]

        def close_in_w():
            if in_w_open[0]:
                in_w_open[0] = False
                os.close(in_w)

        issuer_stack.callback(close_in_w)
        for fd in (out_r, gate_w, park_r, park_ack_w, stderr_memfd):
            issuer_stack.callback(os.close, fd)

        # Temporarily enter the original container's MNT namespace (owned by
        # engine._user) so clone3 atomically clones it into the direct child
        # alongside fresh NET and PID namespaces and the exact cgroup,
        # leaving the parent issuer's NET and PID namespaces untouched.
        _primitive(lib.setns, engine._namespaces["mnt"], _CLONE_NEWNS)
        os.chdir("/")

        clone_args = _CloneArgs()
        clone_args.flags = (
            _CLONE_INTO_CGROUP | _CLONE_NEWNS | _CLONE_NEWNET | _CLONE_NEWPID
        )
        clone_args.exit_signal = signal.SIGCHLD
        clone_args.cgroup = engine._cgroup
        child_pid = _syscall(
            lib, _SYS_CLONE3, ctypes.byref(clone_args), ctypes.sizeof(clone_args)
        )
        if child_pid == 0:
            try:
                os.close(in_w)
                os.close(out_r)
                os.close(gate_w)
                os.close(park_r)
                os.close(park_ack_w)
                ctl.close()
                os.dup2(in_r, 0)
                os.dup2(out_w, 1)
                os.dup2(stderr_memfd, 2)
                os.close(in_r)
                os.close(out_w)
                _primitive(lib.mount, None, b"/", None, _MS_REC | _MS_PRIVATE, None)
                _bring_up_loopback()
                _primitive(lib.chroot, b".")
                os.chdir("/")
                _remount_sibling_proc(lib, proc_flags, proc_subtrees, other_masks)
                _require(os.getpid() == 1, "sibling_not_pid1")
                os.write(park_w, b"P")
                os.close(park_w)
                # PID 1 ignores self-sent SIGSTOP; block until parent issuer
                # stops us with SIGSTOP from the ancestor PID namespace and
                # then wakes us with SIGCONT + 'R'.
                _require(os.read(park_ack_r, 1) == b"R", "park_resume_failed")
                os.close(park_ack_r)

                # Resumed by issuer after readonly original mounts + select_child.
                with ExitStack() as child_stack:
                    shared_elfs = child_stack.enter_context(
                        first_exec.pin_shared_elfs(
                            raw_elf_fds,
                            deadline=monotonic() + 20,
                            programs=shared_programs,
                        )
                    )
                    os.chdir(cwd)
                    profile = child_stack.enter_context(
                        prepared.pin(cwd, home, deadline=monotonic() + 20, guest=True)
                    )
                    local, view, bun_cache, t_placement = _stage_sibling_mounts(
                        child_stack,
                        lib,
                        shared_elfs,
                        profile,
                        deadline=monotonic() + 20,
                    )
                    _drop_all_capabilities(lib)
                    oci_scope.install(deadline=monotonic() + 15)
                    confirmed_oci = oci_scope.take_confirmed_state()
                    # Close all issuer-only host descriptors before exec gate.
                    oci_stack.close()
                    for host_fd in (
                        init_pidfd,
                        crun_root_fd,
                        proc_fd,
                        sysfs_fd,
                        securityfs_fd,
                        cgroup_root_fd,
                    ):
                        try:
                            os.close(host_fd)
                        except OSError:
                            pass
                    _require(os.read(gate_r, 1) == b"G", "exec_gate_refused")
                    os.close(gate_r)
                    sibling_loan = socket.socket(fileno=sibling_loan_fd)
                    child_stack.enter_context(sibling_loan)
                    native_fd = shared_elfs.recheck(deadline=monotonic() + 15).native
                    status = _run_placed_supervisor(
                        local=local,
                        view=view,
                        bun_cache=bun_cache,
                        terminal_placement=t_placement,
                        confirmed_oci=confirmed_oci,
                        native_fd=native_fd,
                        sibling_loan=sibling_loan,
                        host_pidfd=host_pidfd,
                        errors_fd=stderr_memfd,
                        deadline=monotonic() + 20,
                    )
                    os._exit(
                        0 if status == 0 else (status if type(status) is int else 1)
                    )
            except BaseException:
                os._exit(125)

        # Parent issuer: immediately restore issuer's MNT namespace.
        os.close(in_r)
        os.close(out_w)
        os.close(gate_r)
        os.close(park_w)
        os.close(park_ack_r)
        child_pidfd = None
        child_reaped = False
        try:
            _primitive(lib.setns, engine._mnt, _CLONE_NEWNS)
            os.chdir("/")
            child_pidfd = os.pidfd_open(child_pid)
            issuer_stack.callback(os.close, child_pidfd)
            _require(
                bool(
                    select.select([park_r], [], [], max(0.1, deadline - monotonic()))[0]
                )
                and os.read(park_r, 1) == b"P",
                "sibling_failed_to_park",
            )
            signal.pidfd_send_signal(child_pidfd, signal.SIGSTOP)
            os.waitid(os.P_PIDFD, child_pidfd, os.WSTOPPED | os.WNOWAIT)
            _check_exclusive_original_cgroup(engine, extra_pids=(child_pid,))
            placement = issuer_stack.enter_context(
                authority.pin_sibling_placement(
                    engine, child_pid, child_pidfd, cwd, home, deadline=deadline
                )
            )
            in_w_stream = issuer_stack.enter_context(
                os.fdopen(in_w, "wb", buffering=0, closefd=False)
            )
            out_r_stream = issuer_stack.enter_context(
                os.fdopen(out_r, "rb", buffering=0, closefd=False)
            )
            parked = issuer_stack.enter_context(
                terminal_carrier.pin_parked_supervisor(
                    placement,
                    policy,
                    in_w_stream,
                    out_r_stream,
                    stderr_memfd,
                    deadline=deadline,
                )
            )
            ro_mounts = issuer_stack.enter_context(
                authority.pin_original_readonly_mounts(placement, deadline=deadline)
            )
            _primitive(lib.setns, engine._namespaces["mnt"], _CLONE_NEWNS)
            try:
                for orig_fd in ro_mounts._originals:
                    _mount_setattr_ro(lib, orig_fd)
            finally:
                _primitive(lib.setns, engine._mnt, _CLONE_NEWNS)
                os.chdir("/")
            ro_mounts.check(deadline=deadline)
            oci_scope.select_child(
                child_pidfd, parked._identity.start_ticks, deadline=deadline
            )
            _require(os.write(park_ack_w, b"R") == 1, "park_ack_write_failed")
            signal.pidfd_send_signal(child_pidfd, signal.SIGCONT)
            oci_scope.confirm_installation(deadline=deadline)
            # Final recheck: original mounts remain ro and no competing peer entered.
            _require(
                all(
                    bool(os.fstatvfs(fd).f_flag & os.ST_RDONLY)
                    for fd in ro_mounts._originals
                ),
                "original_ro_mount_lost",
            )
            _check_exclusive_original_cgroup(engine, extra_pids=(child_pid,))
            _send_packet(
                ctl,
                json.dumps({"sibling_pid": child_pid}, separators=(",", ":")).encode(
                    "ascii"
                ),
                fds=(child_pidfd,),
            )
            ctl.close()
            _require(os.write(gate_w, b"G") == 1, "exec_gate_write_failed")
            code = _relay_pipes(0, 1, in_w, out_r, parked, close_child_in=close_in_w)
            child_reaped = True
            return 0 if code == 0 else (code if type(code) is int and code > 0 else 1)
        finally:
            if not child_reaped:
                try:
                    if child_pidfd is not None:
                        signal.pidfd_send_signal(child_pidfd, signal.SIGKILL)
                    else:
                        os.kill(child_pid, signal.SIGKILL)
                except OSError:
                    pass
                try:
                    os.waitpid(child_pid, 0)
                except ChildProcessError:
                    pass


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class ProtectedCandidate:
    """Host-side launch artifact produced only by the verified protected issuer."""

    argv: tuple
    environment: tuple
    frame: bytes
    _fixture: object = None
    _protected: bool = True
    sibling_pid: int = 0
    sibling_pidfd: int = -1
    host_loan: socket.socket | None = None


def start_protected_issuer(
    *,
    engine_prefix,
    engine_env,
    scope,
    boot_init,
    measured_oci,
    approved_init,
    crun_root,
    resources,
    deadline,
    on_spawn=None,
):
    """Spawn the rootless protected Terminal issuer and complete OCI admission.

    Returns ``(Popen, ProtectedCandidate)`` only after the issuer has parked
    the sibling, transitioned original mounts ``rw -> ro``, confirmed the exact
    measured OCI seccomp install, and returned the authenticated sibling pidfd.
    """
    _require(
        current_thread() is main_thread()
        and type(scope) is prepared.PreparedScope
        and type(scope.terminal_intent) is prepared.TerminalIntent
        and type(boot_init) is passive._Init
        and type(measured_oci) is oci_load.MeasuredCrunRuntime
        and type(approved_init) is passive.CatatonitInit
        and type(resources) is ExitStack,
        "invalid_protected_issuer_inputs",
    )
    frame = prepared_wire.encode(scope)
    _require(
        frame.startswith(prepared_wire.TERMINAL_INTENT)
        and prepared_wire.decode(frame, scope.seal) == scope,
        "protected_scope_frame_invalid",
    )
    host_loan, sibling_loan = loan.private_pair()
    resources.enter_context(host_loan)
    with ExitStack() as handoff_fds:
        handoff_fds.enter_context(sibling_loan)
        init_pidfd = os.dup(boot_init._pidfd)
        handoff_fds.callback(os.close, init_pidfd)
        host_pidfd = os.pidfd_open(os.getpid())
        handoff_fds.callback(os.close, host_pidfd)

        nonce = secrets.token_bytes(32)
        sock_dir = handoff_fds.enter_context(
            tempfile.TemporaryDirectory(prefix="oc-box-issuer-")
        )
        os.chmod(sock_dir, 0o700)
        sock_path = os.path.join(sock_dir, "ctl.sock")
        listener = handoff_fds.enter_context(
            socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        )
        listener.bind(sock_path)
        os.chmod(sock_path, 0o600)
        listener.listen(1)

        module = Path(__file__).resolve()
        root = module.parent.parent if __package__ else module.parent
        argv = (
            *engine_prefix,
            "unshare",
            sys.executable,
            "-I",
            "-S",
            "-B",
            "-c",
            _BOOTSTRAP,
            str(root),
            __name__,
            sock_path,
            nonce.hex(),
        )
        child = subprocess.Popen(
            argv,
            env=dict(engine_env),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            bufsize=0,
            cwd="/",
        )
        if on_spawn is not None:
            on_spawn(child)
        remaining = deadline - monotonic()
        _require(remaining > 0, "issuer_accept_timeout")
        listener.settimeout(remaining)
        peer, _ = listener.accept()
        with peer:
            os.unlink(sock_path)
            peer.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            peer.setsockopt(socket.SOL_SOCKET, _SO_PASSPIDFD, 1)
            hello, _no_fds, creds, peer_pidfd = _recv_packet(
                peer, max_bytes=32, expected_fds=0, deadline=deadline
            )
            handoff_fds.callback(os.close, peer_pidfd)
            _require(
                hello == nonce and creds[1] == os.getuid() and creds[2] == os.getgid(),
                "issuer_peer_unverified",
            )
            payload = _serialize_measured(
                measured_oci,
                approved_init,
                cwd=scope.cwd,
                home=scope.home,
                seal=scope.seal,
                crun_root=crun_root,
            )
            _send_packet(
                peer,
                payload,
                fds=(
                    init_pidfd,
                    host_pidfd,
                    sibling_loan.fileno(),
                ),
            )
            reply_raw, (sibling_pidfd,), reply_creds, reply_pidfd = _recv_packet(
                peer, max_bytes=256, expected_fds=1, deadline=deadline
            )
            handoff_fds.callback(os.close, reply_pidfd)
            resources.callback(os.close, sibling_pidfd)
            _require(
                reply_creds == creds
                and os.path.samestat(os.fstat(reply_pidfd), os.fstat(peer_pidfd)),
                "issuer_reply_peer_mismatch",
            )
            reply = json.loads(reply_raw.decode("ascii"))
            sibling_pid = reply["sibling_pid"]
            _require(
                type(sibling_pid) is int and sibling_pid > 1,
                "invalid_sibling_pid",
            )
    candidate = ProtectedCandidate(
        argv=argv,
        environment=tuple(sorted(dict(engine_env).items())),
        frame=frame,
        _fixture=None,
        _protected=True,
        sibling_pid=sibling_pid,
        sibling_pidfd=sibling_pidfd,
        host_loan=host_loan,
    )
    return child, candidate
