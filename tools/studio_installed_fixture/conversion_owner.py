"""Private transport and readbacks for the installed Studio conversion offer.

The batch must first admit the installed launcher, stock engine, boot and
disposable store, and seed a stopped legacy workspace. The production approval
preflight and its egress belong to the batch. Native Quit dispatch, exact
kernel-native reap, and final workspace release are separate observations.
There is no case verdict or provider count here.
"""

from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
import errno
import fcntl
from hashlib import pbkdf2_hmac, sha256
from hmac import compare_digest
import json
import os
from pathlib import Path
import pty
import re
import secrets
import select
import shutil
import signal
import socket
import stat
import struct
import subprocess
import termios
from threading import active_count
from time import monotonic
import unicodedata

from oc_box import (
    entrypoint_migration as migration,
    history_recovery,
    studio_approval,
    ui_state,
)
from oc_box import history_overlap_remote as process
from oc_box import (
    web_named_native_profile as native,
    web_studio_guest_startup_inputs as startup_inputs,
    workspace_service,
)


_QUESTION = b"Convert now? [y/N] "
_RETIREMENT = (
    b"oc-box: Web Studio replacement boot, mount and TERM-only stop "
    b"checks passed; old container retired.\r\n"
)
_ID = re.compile(r"[0-9a-f]{64}")
_WORKSPACE = re.compile(r"[0-9a-f]{32}")
_ROOT = re.compile(r"ses[A-Za-z0-9_-]{1,125}")
_MAX_PATH = 4096
_MAX_WAIT = 720
_NATIVE_OBSERVATION_SECONDS = 12
_QUIT_SECONDS = 30
_REAP_ARM_SECONDS = 30
_REAP_SECONDS = 120
_REAP_REFUSED = "conversion-native-reap-unverified"
# Linux UAPI pidfd.h, version-3 prefix, on asm-generic ioctl ABIs. Unlike
# waitid, PIDFD_INFO_EXIT can read a non-child's retained raw wait status.
_PIDFD_INFO = struct.Struct("=QQ11IiIIIIQ")
_PIDFD_GET_INFO = 0xC058FF0B
_PIDFD_PID = 1 << 0
_PIDFD_EXIT = 1 << 3
_PIDFD_SUPPORTED = 1 << 5
_MAX_NATIVE_BYTES = 512 * 1024 * 1024
_MAX_WORKER_SOURCE = 128 * 1024
_ROWS, _COLUMNS = 32, 120
_SYNC_START, _SYNC_END = b"\x1b[?2026h", b"\x1b[?2026l"
_OSC_TITLE_PREFIXES = (b"\x1b]0;", b"\x1b]2;")
_OSC_TITLE_LIMIT = 256
_ANSI = re.compile(r"\x1b\[([?0-9;]{0,40})([Hhlm])")
_PALETTE_LIMIT = 256 * 1024
_QUIT_FILTER = b"Exit the ap"
# Placeholder foreground, text foreground, dialog background, active-row
# background. Observed on the pinned stock renderer with both color transports.
_DIALOG_STYLES = (
    ((128, 128, 128), (255, 255, 255), (20, 20, 20), (35, 52, 75)),
    (8, 15, 233, 237),
)
_PALETTE_REFUSED = "conversion-native-quit-palette-unverified"
# A buffered review must never be answered after the product's 45-second
# input window. Bound from *before* spawn, even if the PTY was not serviced.
_ANSWER_SECONDS = 40
_ENV_KEYS = frozenset(
    {
        "HOME",
        "PATH",
        "USER",
        "LOGNAME",
        "XDG_RUNTIME_DIR",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "XDG_STATE_HOME",
        "XDG_CACHE_HOME",
        "OC_BOX_STATE_HOME",
        "CONTAINERS_CONF",
        "CONTAINERS_STORAGE_CONF",
        "TMPDIR",
        "LANG",
        "TERM",
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_NOSYSTEM",
        "PYTHONDONTWRITEBYTECODE",
        "OC_BOX_CONTAINER",
        "OC_BOX_UPDATE_CHECKED",
        "OPENCODE_DISABLE_MODELS_FETCH",
        "OPENCODE_DISABLE_AUTOUPDATE",
    }
)
_PRIVATE_DIRS = (
    "HOME",
    "XDG_RUNTIME_DIR",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
    "XDG_CACHE_HOME",
    "OC_BOX_STATE_HOME",
    "TMPDIR",
)
_STORE_SELECTORS = ("CONTAINERS_CONF", "CONTAINERS_STORAGE_CONF")


class ConversionRefused(ValueError):
    """Fixed diagnostic; never contains PTY bytes, argv, or fixture paths."""


def _require(ok, category="conversion-binding-unverified"):
    if not ok:
        raise ConversionRefused(category)


def _identifier(pattern, value):
    return type(value) is str and pattern.fullmatch(value) is not None


def _image(value):
    _require(type(value) is str)
    ident = value.removeprefix("sha256:")
    _require(_identifier(_ID, ident))
    return ident


def _mounts(box, data, row, *, original):
    args = row["Config"]
    _require(
        len(row["Mounts"]) == 2
        and args["Labels"].get("io.oc-box.managed") == "true"
        and row["HostConfig"].get("Init", False) is (not original)
    )
    check = history_recovery.passive_workspace_mounts
    if original and args.get("Cmd") == ["-c", "exec sleep infinity"]:
        check = history_recovery.legacy_migration_mounts
    return check(box, data, row)


def _identity(data):
    return tuple(
        data[key] for key in ("id", "project", "container", "home", "home_volume")
    )


def _directory_stamps(mounts, *, uid=None):
    if uid is None:
        uid = os.getuid()
    stamps = []
    for path in (Path(mounts[0]), Path(mounts[2])):
        row = path.lstat()
        _require(
            stat.S_ISDIR(row.st_mode)
            and row.st_uid == uid
            and path.resolve(strict=True) == path
        )
        stamps.append((row.st_dev, row.st_ino))
    return tuple(stamps)


@dataclass(frozen=True, repr=False, slots=True)
class StoppedLegacy:
    """Bind the review to a pre-read exact container, never to terminal text."""

    identity: tuple[str, ...]
    original_id: str
    image: str
    mounts: tuple[str, ...]
    directory_stamps: tuple[tuple[int, int], ...]
    started_at: str
    finished_at: str

    @classmethod
    def bind(cls, box, data, row, *, uid=None):
        """Check the stopped fixture projection; full eligibility is product-owned."""
        try:
            ident, project, name, _, volume = _identity(data)
            _require(
                _identifier(_WORKSPACE, ident)
                and name == "oc-box-" + ident
                and volume == "oc-box-home-" + ident
                and type(project) is str
                and 1 < len(project) <= _MAX_PATH
                and Path(project).is_absolute()
                and str(Path(project)) == project
                and not project.startswith("//")
                and ".." not in Path(project).parts
                and all(ord(ch) >= 32 and ord(ch) != 127 for ch in project)
                and data.get("version") == 2
                and data.get("ready") is True
                and data.get("opencode_version") == "2.4.1"
                and data.get("distro") not in (None, "alpine")
                and not any(
                    data.get(key)
                    for key in ("devices", "podman_args", "restore_incomplete")
                )
                and not migration.durable_registry(data)
                and row["Name"] == name
                and _identifier(_ID, row["Id"])
                and migration._stopped(row, ("exited", "stopped"))
            )
            started = row["State"]["StartedAt"]
            finished = row["State"]["FinishedAt"]
            _require(migration._generation(started) <= migration._generation(finished))
            image = _image(row["Image"])
            _require(_image(data["image"]) == image)
            mounts = _mounts(box, data, row, original=True)
            return cls(
                _identity(data),
                row["Id"],
                image,
                mounts,
                _directory_stamps(mounts, uid=uid),
                started,
                finished,
            )
        except (
            AttributeError,
            LookupError,
            OSError,
            RuntimeError,
            TypeError,
            ValueError,
        ):
            raise ConversionRefused("conversion-source-unverified") from None

    @property
    def project(self):
        return self.identity[1]

    def _review(self):
        # Exact ASCII production review, with the controlling PTY's ONLCR.
        return (
            "\r\nThis workspace currently doesn't support the new Web Studio.\r\n"
            f"Workspace: {self.identity[0]!a}\r\n"
            f"Project (retain): {self.project!a}\r\n"
            f"Stopped container (park during verification): {self.original_id!a}\r\n"
            "The safeguard retains the private home and snapshots the installed OS. "
            "The replacement briefly starts and stops to verify graceful shutdown. "
            "This changes the container ID; it does not open Studio.\r\n"
        ).encode("ascii") + _QUESTION


@dataclass(frozen=True, slots=True)
class OwnerReadback:
    offer_matched: bool
    answer_written: bool
    duplicate_offer: bool
    retirement_reported_after_answer: bool
    exit_code: int | None
    pty_eof: bool
    interrupt_attempted: bool
    observation_lost: bool
    quit_dispatched: bool = False

    @property
    def ordinary_exit(self):
        """Only direct-child completion; this does not prove a native quit."""
        # The launcher turns a caught KeyboardInterrupt into status 130.
        return (
            self.answer_written
            and not self.duplicate_offer
            and not self.interrupt_attempted
            and not self.observation_lost
            and self.pty_eof
            and self.exit_code is not None
            and self.exit_code >= 0
            and self.exit_code != 130
        )


@dataclass(frozen=True, repr=False, slots=True)
class _ContainerGeneration:
    workspace: str
    container: str
    image: str
    started_at: str


@dataclass(frozen=True, repr=False, slots=True)
class NativeReady:
    """Same-owner observation; native route state says nothing about a menu."""

    container: _ContainerGeneration
    selected_root: str
    service_pid: int  # Authenticated `/api/info`, in the native PID namespace.
    lock_identity: tuple[int, int]
    runtime_identity: tuple[int, int]
    ui_identity: tuple[str, str]
    init_pid: int
    guarded_digest: str | None


@dataclass(frozen=True, repr=False, slots=True)
class NativeServiceReap:
    """Zero kernel wait status of the pinned server and its lease parent."""

    ready: NativeReady


def _pidfd_info(fd):
    _require(os.uname().machine in ("x86_64", "aarch64"), _REAP_REFUSED)
    raw = bytearray(_PIDFD_INFO.size)
    struct.pack_into("=Q", raw, 0, _PIDFD_EXIT | _PIDFD_SUPPORTED)
    fcntl.ioctl(fd, _PIDFD_GET_INFO, raw, True)
    fields = _PIDFD_INFO.unpack(raw)
    _require(fields[0] & _PIDFD_SUPPORTED and fields[-1] & _PIDFD_EXIT, _REAP_REFUSED)
    return fields[0], *fields[2:5], fields[13]


def require_native_reap_support():
    """Read-only pre-admission; require the kernel's real exit-status capability."""
    try:
        fd = os.pidfd_open(os.getpid())
        try:
            mask, pid, tgid, _, _ = _pidfd_info(fd)
            _require(
                mask & _PIDFD_PID
                and not (mask & _PIDFD_EXIT)
                and pid == tgid == os.getpid(),
                _REAP_REFUSED,
            )
        finally:
            os.close(fd)
    except (AttributeError, OSError, ValueError, struct.error):
        raise ConversionRefused("conversion-native-reap-kernel-unavailable") from None


def _live_info(task, snapshot):
    mask, pid, tgid, parent, _ = _pidfd_info(task.pidfd)
    _require(
        mask & _PIDFD_PID
        and not (mask & _PIDFD_EXIT)
        and pid == tgid == task.host_pid
        and parent == snapshot[0][0]
        and task.live() == snapshot,
        _REAP_REFUSED,
    )


def _clean_kernel_reap(fd):
    """HUP from the held pidfd is reap; POLLIN alone is merely exit."""
    poll = select.poll()
    poll.register(fd, select.POLLIN)
    _require(poll.poll(0) == [(fd, select.POLLIN | select.POLLHUP)], _REAP_REFUSED)
    mask, pid, tgid, parent, status = _pidfd_info(fd)
    _require(
        mask & _PIDFD_EXIT
        and not (mask & _PIDFD_PID)
        and (pid, tgid, parent) == (0, 0, 0)
        and status == 0,
        _REAP_REFUSED,
    )


def _exact_service_argv(worker, server, *, script, native_binary, guarded, worker_pid):
    # Guarded startup execs the same installed Python lease, substituting only
    # the fixed parent-fd name for the already-pinned native executable.
    prefix = b"/usr/bin/python3\0-I\0-S\0-B" if guarded else b"python3"
    argument = server.split(b"\0", 1)[0]
    _require(
        worker == b"\0".join((prefix, b"-c", script, b"lease", argument, b""))
        and server
        == b"\0".join((argument, b"serve", b"--stdio", b"--port", b"0", b"")),
        _REAP_REFUSED,
    )
    if not guarded:
        _require(argument == native_binary, _REAP_REFUSED)
        return None
    fd = re.fullmatch(
        rb"/proc/" + str(worker_pid).encode() + rb"/fd/([1-9][0-9]{0,9})", argument
    )
    _require(fd is not None, _REAP_REFUSED)
    return int(fd[1])


def _native_file_identity(fd):
    row = os.fstat(fd)
    _require(
        stat.S_ISREG(row.st_mode)
        and not row.st_mode & 0o6022
        and 4 <= row.st_size <= _MAX_NATIVE_BYTES,
        _REAP_REFUSED,
    )
    return (
        row.st_dev,
        row.st_ino,
        row.st_mode,
        row.st_size,
        row.st_mtime_ns,
        row.st_ctime_ns,
    )


def _pin_server_file(stack, server, worker, inherited_fd, expected, deadline):
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK
    # Follow the kernel exe link only inside the pidfd-bound proc directory.
    fd = os.open("exe", flags, dir_fd=server.directory)
    stack.callback(os.close, fd)
    stamp = _native_file_identity(fd)
    left = stamp[3]
    digest = sha256()
    while left:
        _remaining(deadline)
        part = os.read(fd, min(left, 1024 * 1024))
        _require(part, _REAP_REFUSED)
        if left == stamp[3]:
            _require(part.startswith(b"\x7fELF"), _REAP_REFUSED)
        digest.update(part)
        left -= len(part)
    _require(
        not os.read(fd, 1)
        and _native_file_identity(fd) == stamp
        and digest.hexdigest() == expected,
        _REAP_REFUSED,
    )
    if inherited_fd is not None:
        with os.fdopen(
            os.open(f"fd/{inherited_fd}", flags, dir_fd=worker.directory), "rb"
        ) as pinned:
            _require(_native_file_identity(pinned.fileno()) == stamp, _REAP_REFUSED)
    return fd, stamp


def _pin_native_lease(stack, box, ready, output, deadline):
    mapping = process._top(output)
    expected = startup_inputs._SEND_NATIVE_SHA256
    _require(
        mapping.get(1) == ready.init_pid
        and ready.service_pid in mapping
        and ready.service_pid != 1
        and ready.guarded_digest in (None, expected),
        _REAP_REFUSED,
    )
    proc = process._open_proc(stack)
    host = process._pin(stack, proc, os.getpid())
    init = process._pin(stack, proc, ready.init_pid)
    server = process._pin(stack, proc, mapping[ready.service_pid])
    host_live, init_live, server_live = (item.live() for item in (host, init, server))
    parent = server_live[0][0]
    namespaces = init_live[2]
    _require(
        host_live[1] == (os.getpid(),)
        and all(before != after for before, after in zip(host_live[2], namespaces))
        and len(init_live[1]) > 1
        and init_live[1][-1] == 1
        and process._pin_namespaces(stack, init) == namespaces
        and parent not in (0, ready.init_pid, server.host_pid)
        and parent in mapping.values(),
        _REAP_REFUSED,
    )
    worker = process._pin(stack, proc, parent)
    worker_live = worker.live()
    _require(
        worker_live[2] == server_live[2] == namespaces
        and len(worker_live[1]) == len(server_live[1]) == len(init_live[1])
        and server_live[1][-1] == ready.service_pid
        and worker_live[1][-1] != 1
        and mapping.get(worker_live[1][-1]) == parent,
        _REAP_REFUSED,
    )
    with (box.PACKAGE / "opencode_v2_io.py").open("rb") as installed:
        script = installed.read(_MAX_WORKER_SOURCE + 1)
    _require(0 < len(script) <= _MAX_WORKER_SOURCE, _REAP_REFUSED)
    inherited = _exact_service_argv(
        process._read_leaf(worker.directory, "cmdline", _MAX_WORKER_SOURCE + 1024),
        process._read_leaf(server.directory, "cmdline", 4096),
        script=script,
        native_binary=box.CONTAINER_OPENCODE.encode("ascii"),
        guarded=ready.guarded_digest is not None,
        worker_pid=worker_live[1][-1],
    )
    executable = _pin_server_file(stack, server, worker, inherited, expected, deadline)
    witness = _NativeReapWitness(
        ready,
        ((init, init_live), (worker, worker_live), (server, server_live)),
        executable,
    )
    witness.current()
    return witness


class _NativeReapWitness:
    def __init__(self, ready, bindings, executable):
        self.ready = ready
        self.bindings = bindings
        self.executable = executable
        self.attempted = False

    def current(self):
        for task, snapshot in self.bindings:
            _live_info(task, snapshot)
        server = self.bindings[2][0]
        fd, stamp = self.executable
        _require(_native_file_identity(fd) == stamp, _REAP_REFUSED)
        _require(
            os.path.samestat(os.stat("exe", dir_fd=server.directory), os.fstat(fd)),
            _REAP_REFUSED,
        )

    def collect(self, owner, deadline):
        ((init, init_snapshot), (worker, _), (server, _)) = self.bindings
        pending = {server.pidfd, worker.pidfd}
        poll = select.poll()
        poll.register(init.pidfd, select.POLLIN)
        poll.register(owner._master, select.POLLIN)
        for fd in pending:
            # Do not spin on an unreaped zombie's always-readable pidfd.
            poll.register(fd, 0)  # POLLHUP is reported regardless of the mask.
        while pending:
            _require(
                not (owner._interrupted or owner._lost or owner._eof), _REAP_REFUSED
            )
            events = dict(poll.poll(min(100, max(1, int(_remaining(deadline) * 1000)))))
            _require(init.pidfd not in events, _REAP_REFUSED)
            for fd in events.keys() & pending:
                _require(events[fd] == select.POLLHUP, _REAP_REFUSED)
                _clean_kernel_reap(fd)
                poll.unregister(fd)
                pending.remove(fd)
            if owner._master in events:
                owner._pump(deadline)
        # Completion is witnessed while the same passive generation is still
        # alive. Final container stop/owner exit/lock release remain separate.
        _live_info(init, init_snapshot)
        _require(not (owner._interrupted or owner._lost or owner._eof), _REAP_REFUSED)
        _remaining(deadline)
        return NativeServiceReap(self.ready)


class _QuitScreen:
    """The reviewed 2.4.1 OpenTUI dialog frames, not a general VT terminal.

    The pinned renderer paints an active dialog option with the focused action
    background. The default Commands dialog and its active row use different
    backgrounds, and the query and option occupy different cells. Unknown
    controls, geometry, styling, and incomplete frames cannot authorize Enter.
    """

    def __init__(self):
        self.pending = bytearray()
        self.cells = {}
        self.total = 0

    def feed(self, chunk):
        self.total += len(chunk)
        _require(self.total <= _PALETTE_LIMIT, _PALETTE_REFUSED)
        self.pending.extend(chunk)
        while self.pending:
            if any(prefix.startswith(self.pending) for prefix in _OSC_TITLE_PREFIXES):
                return
            if any(self.pending.startswith(prefix) for prefix in _OSC_TITLE_PREFIXES):
                bel = self.pending.find(b"\x07", 4)
                st = self.pending.find(b"\x1b\\", 4)
                if bel < 0 and st < 0:
                    _require(
                        len(self.pending) <= 4 + _OSC_TITLE_LIMIT + 1, _PALETTE_REFUSED
                    )
                    return
                if bel >= 0 and (st < 0 or bel < st):
                    end, step = bel, 1
                else:
                    end, step = st, 2
                title = bytes(self.pending[4:end])
                _require(
                    len(title) <= _OSC_TITLE_LIMIT
                    and all(byte >= 0x20 and byte != 0x7F for byte in title),
                    _PALETTE_REFUSED,
                )
                try:
                    title.decode("utf-8")
                except UnicodeDecodeError:
                    raise ConversionRefused(_PALETTE_REFUSED) from None
                del self.pending[: end + step]
                continue
            if len(self.pending) < len(_SYNC_START):
                _require(_SYNC_START.startswith(self.pending), _PALETTE_REFUSED)
                return
            _require(self.pending.startswith(_SYNC_START), _PALETTE_REFUSED)
            end = self.pending.find(_SYNC_END, len(_SYNC_START))
            if end < 0:
                return
            body = self.pending[len(_SYNC_START) : end].decode("utf-8")
            self._paint(body)
            del self.pending[: end + len(_SYNC_END)]

    def _paint(self, body):
        index = 0
        row = column = 0
        positioned = False
        fg = bg = None
        while index < len(body):
            char = body[index]
            index += 1
            if char == "\x1b":
                match = _ANSI.match(body, index - 1)
                _require(match is not None, _PALETTE_REFUSED)
                index = match.end()
                args, operation = match.groups()
                if operation == "H":
                    fields = args.split(";") if args else ["1", "1"]
                    _require(
                        len(fields) == 2 and all(value.isdecimal() for value in fields),
                        _PALETTE_REFUSED,
                    )
                    row, column = map(int, fields)
                    _require(
                        1 <= row <= _ROWS and 1 <= column <= _COLUMNS, _PALETTE_REFUSED
                    )
                    positioned = True
                elif operation == "m":
                    if args == "0":
                        fg = bg = None
                    elif args not in ("1", "2", "3", "4", "9", "22", "23", "24", "29"):
                        color = args.split(";")
                        _require(
                            len(color) >= 2
                            and color[0] in ("38", "48")
                            and (color[1], len(color)) in (("2", 5), ("5", 3))
                            and all(
                                value.isdecimal() and int(value) <= 255
                                for value in color[2:]
                            ),
                            _PALETTE_REFUSED,
                        )
                        value = (
                            tuple(map(int, color[2:]))
                            if color[1] == "2"
                            else int(color[2])
                        )
                        if color[0] == "38":
                            fg = value
                        else:
                            bg = value
                else:
                    _require(
                        args == "?25" and operation in ("h", "l"), _PALETTE_REFUSED
                    )
                continue
            # The stock reviewed frames use absolute positions and printable
            # cells. Unmodelled graphemes and line/wrap controls fail closed.
            _require(
                positioned
                and char.isprintable()
                and unicodedata.category(char) not in ("Mn", "Me")
                and not (0x1F1E6 <= ord(char) <= 0x1F1FF),
                _PALETTE_REFUSED,
            )
            width = 2 if unicodedata.east_asian_width(char) in ("W", "F") else 1
            _require(column + width - 1 <= _COLUMNS, _PALETTE_REFUSED)
            self.cells[row, column] = (char if char.isascii() else None, fg, bg)
            if width == 2:
                self.cells[row, column + 1] = (None, fg, bg)
            column += width

    def _labels(self, label, fg, bg):
        return [
            (row, column)
            for (row, column), cell in self.cells.items()
            if cell == (label[0], fg, bg)
            and all(
                self.cells.get((row, column + offset)) == (char, fg, bg)
                for offset, char in enumerate(label[1:], 1)
            )
            and self.cells.get((row, column + len(label)), (None, None, None))[0] == " "
        ]

    def palette(self):
        matches = [
            (row, column, style)
            for style in _DIALOG_STYLES
            for row, column in self._labels("Search commands", style[0], style[2])
        ]
        return matches[0] if not self.pending and len(matches) == 1 else None

    def selected_exit(self, position):
        if self.pending:
            return False
        row, column, style = position
        return (
            self._labels(_QUIT_FILTER.decode("ascii"), style[1], style[2])
            == [(row, column)]
            and self._labels("Exit the app", style[1], style[3]) == [(row + 2, column)]
            and all(
                self.cells.get((row + 2, prefix)) == (" ", style[1], style[3])
                for prefix in range(column - 3, column)
            )
        )


def _remaining(deadline):
    remaining = deadline - monotonic()
    _require(remaining > 0, "conversion-native-observation-expired")
    return remaining


def _native_paths(state, runtime, workspace):
    _private(state, state, directory=True)
    root = runtime / f"oc-box-live-{os.getuid()}"
    _private(runtime, root, directory=True)
    # Match the installed workspace_service.socket_path without reading the
    # exercise process's ambient XDG directory or creating any path.
    nick = sha256(f"{state}:{workspace}".encode()).hexdigest()[:24]
    return root / (nick + ".sock"), state / "workspaces" / workspace / "lock"


def _runtime_identity(address):
    row = _private(address.parent.parent, address.parent, directory=True)
    return row.st_dev, row.st_ino


def _controller_absent(address):
    try:
        address.lstat()
    except FileNotFoundError:
        return True
    return False


def _lock_identity(path, pinned):
    _private(path.parent, path, directory=False)
    _require(os.path.samestat(path.lstat(), pinned), "conversion-native-lock-changed")
    return pinned.st_dev, pinned.st_ino


def _owner_lock(path, pid, deadline):
    """Read the actual owner's fdinfo; a busy lock alone cannot establish this."""
    stamp = _lock_identity(path, path.lstat())
    device, inode = stamp
    record = [
        b"FLOCK",
        b"ADVISORY",
        b"WRITE",
        str(pid).encode(),
        f"{os.major(device):02x}:{os.minor(device):02x}:{inode}".encode(),
        b"0",
        b"EOF",
    ]
    with os.scandir(f"/proc/{pid}/fd") as files:
        for index, file in enumerate(files):
            _remaining(deadline)
            _require(index < 128, "conversion-native-lock-unverified")
            try:
                status = file.stat()
                if (status.st_dev, status.st_ino) != stamp:
                    continue
                with open(f"/proc/{pid}/fdinfo/{file.name}", "rb") as stream:
                    raw = stream.read(4097)
            except FileNotFoundError:
                continue
            if (
                len(raw) <= 4096
                and any(
                    line[:1] == [b"lock:"] and line[2:] == record
                    for line in (line.split() for line in raw.splitlines())
                )
                and _lock_identity(path, file.stat()) == stamp
            ):
                return stamp
    raise ConversionRefused("conversion-native-lock-unverified")


def _owner_info(path, workspace, pid, deadline):
    before = path.lstat()
    _require(
        path == path.resolve(strict=True)
        and len(os.fsencode(path)) < 108
        and stat.S_ISSOCK(before.st_mode)
        and before.st_uid == os.getuid()
        and stat.S_IMODE(before.st_mode) == 0o600,
        "conversion-native-controller-unverified",
    )
    with socket.socket(socket.AF_UNIX) as stream:
        stream.settimeout(_remaining(deadline))
        stream.connect(str(path))
        creds = struct.Struct("3i")
        peer, uid, _ = creds.unpack(
            stream.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, creds.size)
        )
        _require(
            peer == pid and uid == os.getuid(),
            "conversion-native-controller-unverified",
        )
        stream.settimeout(_remaining(deadline))
        stream.sendall(
            (json.dumps({"action": "info", "workspace": workspace}) + "\n").encode()
        )
        raw = bytearray()
        while True:
            stream.settimeout(_remaining(deadline))
            part = stream.recv(min(4096, workspace_service.MAX_CONTROL + 1 - len(raw)))
            if not part:
                break
            raw.extend(part)
            _require(
                len(raw) <= workspace_service.MAX_CONTROL,
                "conversion-native-controller-unverified",
            )
    _require(
        raw.endswith(b"\n")
        and raw.count(b"\n") == 1
        and os.path.samestat(before, path.lstat()),
        "conversion-native-controller-unverified",
    )
    row = native.named_native_json(raw)
    _require(
        type(row) is dict and row.get("workspace") == workspace and "error" not in row,
        "conversion-native-controller-unverified",
    )
    return workspace_service.validate_endpoint(row)


def _container_binding(box, target, data, row, *, approve):
    ident = row["Id"]
    _require(
        _identity(data) == target.identity
        and data.get("version") == 2
        and data.get("opencode_version") == "2.4.1"
        and data.get("ready") is True
        and not any(
            data.get(key) for key in ("restore_incomplete", "devices", "podman_args")
        )
        and _identifier(_ID, ident)
        and row["Name"] == target.identity[2]
        and row["Config"]["Labels"].get("io.oc-box.managed") == "true"
        and row["HostConfig"].get("Init", False) is approve
        and len(row["Mounts"]) == 2,
        "conversion-native-container-unverified",
    )
    image = _image(row["Image"])
    _require(_image(data["image"]) == image, "conversion-native-container-unverified")
    if approve:
        mounts = _mounts(box, data, row, original=False)
        _require(
            ident != target.original_id
            and image != target.image
            and not migration.in_progress(data)
            and migration.replacement_matches(data, row)
            and data[migration.RECEIPT]["bootstrap"] is False
            and migration.no_copy_binding(data, row)
            and migration.volume_matches(data, mounts[2]),
            "conversion-native-container-unverified",
        )
    else:
        mounts = (
            history_recovery.live_attachment_mounts(box, data, row)
            if row["State"]["Running"] is True
            else _mounts(box, data, row, original=True)
        )
        _require(
            ident == target.original_id
            and image == target.image
            and not migration.durable_registry(data),
            "conversion-native-container-unverified",
        )
    started = row["State"]["StartedAt"]
    _require(
        mounts == target.mounts
        and _directory_stamps(mounts) == target.directory_stamps
        and migration._generation(started) >= migration._generation(target.finished_at),
        "conversion-native-container-unverified",
    )
    return _ContainerGeneration(data["id"], ident, image, started)


def _running_binding(box, target, data, row, *, approve):
    _require(
        migration.running_replacement(row), "conversion-native-container-unverified"
    )
    return _container_binding(box, target, data, row, approve=approve), row["State"][
        "Pid"
    ]


def _controlling_terminal():
    # Same controlling-PTY setup as the installed read-only owner fixture.
    os.setsid()
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)
    os.tcsetpgrp(0, os.getpgrp())


def _bounded(deadline):
    now = monotonic()
    _require(
        type(deadline) in (float, int) and now < deadline <= now + _MAX_WAIT,
        "conversion-deadline-unavailable",
    )


class _OwnerPTY:
    def __init__(self, argv, env, target, *, approve, approval_fd=None):
        _require(active_count() == 1, "conversion-pty-not-single-threaded")
        self._review = target._review()
        self._answer = b"y\n" if approve else b"n\n"
        self._answer_until = monotonic() + _ANSWER_SECONDS
        self._tail = b""
        self._question_count = self._retirement_count = 0
        self._matched = self._written = self._eof = self._interrupted = self._lost = (
            False
        )
        self._answer_attempted = False
        self._exit = None
        self._native = None
        self._endpoint_verifier = None
        self._endpoint_salt = secrets.token_bytes(32)
        self._quit_attempted = self._quit_dispatched = False
        self._native_reap = None
        self._reap_armed = False
        self._target = target
        self._approve = approve
        self._state_root = env.get("OC_BOX_STATE_HOME")
        self._runtime = env.get("XDG_RUNTIME_DIR")
        master, slave = pty.openpty()
        try:
            self._slave = os.fstat(slave)
            os.set_blocking(master, False)
            if hasattr(termios, "tcsetwinsize"):
                termios.tcsetwinsize(slave, (_ROWS, _COLUMNS))
            else:
                fcntl.ioctl(
                    slave,
                    termios.TIOCSWINSZ,
                    struct.pack("HHHH", _ROWS, _COLUMNS, 0, 0),
                )
            self._child = subprocess.Popen(
                argv,
                env=env,
                cwd=target.project,
                stdin=slave,
                stdout=slave,
                stderr=slave,
                preexec_fn=_controlling_terminal,
                pass_fds=() if approval_fd is None else (approval_fd,),
            )
        except (OSError, subprocess.SubprocessError):
            os.close(master)
            raise ConversionRefused("conversion-owner-spawn-unverified") from None
        except BaseException:
            os.close(master)
            raise
        finally:
            os.close(slave)
        self._master = master

    def readback(self):
        return OwnerReadback(
            self._matched,
            self._written,
            self._question_count > 1,
            self._retirement_count == 1,
            self._exit,
            self._eof,
            self._interrupted,
            self._lost,
            self._quit_dispatched,
        )

    def _measure_exit(self):
        if self._exit is not None:
            return
        # As in the installed-owner donor, use kernel status for the exact
        # child before calling Popen.wait. Popen.poll can silently lose ECHILD.
        status = os.waitid(
            os.P_PID, self._child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT
        )
        if status is None:
            return
        _require(status.si_pid == self._child.pid, "conversion-child-status-unverified")
        if status.si_code == os.CLD_EXITED:
            expected = status.si_status
        else:
            _require(
                status.si_code in (os.CLD_KILLED, os.CLD_DUMPED),
                "conversion-child-status-unverified",
            )
            expected = -status.si_status
        _require(
            self._child.wait(timeout=1) == expected,
            "conversion-child-status-unverified",
        )
        self._exit = expected

    def _consume(self, part):
        window = self._tail + part
        self._question_count = min(
            2,
            self._question_count
            + window.count(_QUESTION)
            - self._tail.count(_QUESTION),
        )
        receipts = window.count(_RETIREMENT) - self._tail.count(_RETIREMENT)
        if self._written:
            self._retirement_count = min(2, self._retirement_count + receipts)
        current = self._question_count == 1 and window.endswith(self._review)
        self._matched |= current
        self._tail = window[-(max(len(self._review), len(_RETIREMENT)) - 1) :]
        return current and not receipts

    def _pump(self, until, *, answer=False, screen=None):
        self._measure_exit()
        wait = min(0.05, max(0, until - monotonic()))
        if self._eof:
            if self._exit is None:
                select.select([], [], [], wait)
            return
        if not select.select([self._master], [], [], wait)[0]:
            return
        try:
            part = os.read(self._master, 4096)
        except BlockingIOError:
            return
        except OSError as error:
            if error.errno != errno.EIO:
                raise
            part = b""
        if not part:
            self._eof = True
            self._tail = b""
            os.close(self._master)
            return
        if screen is not None:
            screen.feed(part)
        if self._consume(part) and answer and not self._written:
            self._measure_exit()
            if self._exit is None and monotonic() < until:
                flags = termios.tcgetattr(self._master)[3]
                _require(
                    os.tcgetpgrp(self._master) == self._child.pid
                    and flags & termios.ICANON
                    and flags & termios.ISIG,
                    "conversion-foreground-unverified",
                )
                if monotonic() >= until or select.select([self._master], [], [], 0)[0]:
                    return
                _require(
                    os.write(self._master, self._answer) == len(self._answer),
                    "conversion-answer-unverified",
                )
                self._written = True
                # Do not let a pre-answer fragment contribute to a receipt.
                self._tail = b""

    def _advance(self, deadline, *, answer):
        _bounded(deadline)
        until = min(deadline, self._answer_until) if answer else deadline
        try:
            while monotonic() < until:
                if (self._eof and self._exit is not None) or (
                    answer and self._question_count
                ):
                    break
                self._pump(until, answer=answer)
        except (ConversionRefused, OSError, subprocess.SubprocessError):
            self._lost = True
            self._tail = b""
        return self.readback()

    def answer_offer(self, *, deadline):
        """Drive only the full current production review, once, within its window."""
        _require(
            not (self._lost or self._interrupted or self._answer_attempted),
            "conversion-answer-unavailable",
        )
        self._answer_attempted = True
        return self._advance(deadline, answer=True)

    def wait(self, *, deadline):
        """Drain in bounded memory and report exit and EOF independently."""
        return self._advance(deadline, answer=False)

    def _raw_foreground(self):
        self._measure_exit()
        pid = self._child.pid
        _require(
            self._written
            and self._question_count == 1
            and not (self._eof or self._interrupted or self._lost)
            and self._exit is None
            and os.tcgetpgrp(self._master) == os.getsid(pid) == pid
            and all(
                os.path.samestat(os.stat(f"/proc/{pid}/fd/{fd}"), self._slave)
                for fd in (0, 1)
            ),
            "conversion-native-foreground-unverified",
        )
        inputs, _, _, local, *_ = termios.tcgetattr(self._master)
        _require(
            not local & (termios.ICANON | termios.ISIG | termios.ECHO | termios.IEXTEN)
            and not inputs & (termios.IXON | termios.ICRNL),
            "conversion-native-foreground-unverified",
        )

    def observe_native_ready(self, box, root, *, inspect, request, deadline):
        """Read the exact installed owner's current selected native root.

        ``inspect(deadline=...)`` must recheck the sealed private store and
        return fresh registry and canonical container-inspect rows.
        ``request(container, endpoint, method, route, body, deadline=...)``
        must use that exact immutable container and bounded private native
        transport without retaining the endpoint credential. No attach lease,
        writes to the TUI or native mutations are admitted here. The caller
        must continue servicing the PTY and may retry unobserved readiness
        within the case deadline; this receipt is never authority for Enter.
        """
        _bounded(deadline)
        _require(_identifier(_ROOT, root), "conversion-native-readiness-unverified")
        until = min(deadline, monotonic() + _NATIVE_OBSERVATION_SECONDS)
        try:
            self._raw_foreground()
            state = Path(self._state_root)
            address, lock = _native_paths(
                state, Path(self._runtime), self._target.identity[0]
            )
            runtime_identity = _runtime_identity(address)
            data, row = inspect(deadline=until)
            binding, init_pid = _running_binding(
                box, self._target, data, row, approve=self._approve
            )
            pid = self._child.pid
            stamp = _owner_lock(lock, pid, until)
            control = _owner_info(address, binding.workspace, pid, until)
            _require(
                control.get("session") == root
                and control.get("version") == "2.4.1"
                and (
                    control.get("_runtime_container") == binding.container
                    and _identifier(_ID, control.get("_runtime_digest"))
                    if self._approve
                    else not {"_runtime_container", "_runtime_digest"} & control.keys()
                ),
                "conversion-native-controller-unverified",
            )
            meta = ui_state._metadata(control)
            _require(meta is not None, "conversion-native-selection-unverified")
            endpoint = {key: control[key] for key in ("url", "password")}

            def read(method, route, body):
                _remaining(until)
                response = request(
                    binding.container, endpoint, method, route, body, deadline=until
                )
                _remaining(until)
                return response

            def read_info():
                return native.named_native_info(
                    read("GET", "/api/info", None), "2.4.1", endpoint["url"]
                )

            info = read_info()
            directory = box.container_project(data)
            snapshot = ui_state.verified_snapshot(
                {"metadata": meta, "directory": directory}, read
            )
            session = read("GET", "/api/session/" + root, None)["data"]
            _require(
                snapshot.status == "valid"
                and snapshot.source == "owner-tui"
                and snapshot.client == meta["ownerClient"]
                and snapshot.selected == root
                and snapshot.activeRoot in (None, root)
                and session["id"] == root
                and session.get("parentID") is None
                and session["location"]["directory"] == directory
                and read_info() == info,
                "conversion-native-selection-unverified",
            )
            data, row = inspect(deadline=until)
            self._raw_foreground()
            _require(
                _running_binding(box, self._target, data, row, approve=self._approve)
                == (binding, init_pid)
                and _owner_info(address, binding.workspace, pid, until) == control
                and _owner_lock(lock, pid, until) == stamp
                and _runtime_identity(address) == runtime_identity,
                "conversion-native-readiness-changed",
            )
            # This private verifier lives only with the held owner. Apply the
            # password KDF before comparing observations; never export its bytes.
            verifier = pbkdf2_hmac(
                "sha256",
                json.dumps((endpoint["url"], endpoint["password"])).encode("ascii"),
                b"studio-conversion-endpoint-v1\0" + self._endpoint_salt,
                600_000,
            )
            self._raw_foreground()
            _remaining(until)
        except ConversionRefused:
            raise
        except (
            AttributeError,
            LookupError,
            OSError,
            RuntimeError,
            TypeError,
            ValueError,
            subprocess.SubprocessError,
            box.BoxError,
        ):
            raise ConversionRefused("conversion-native-readiness-unverified") from None
        observed = NativeReady(
            binding,
            root,
            info["pid"],
            stamp,
            runtime_identity,
            (meta["generation"], meta["ownerClient"]),
            init_pid,
            control.get("_runtime_digest"),
        )
        if self._native is None:
            self._native = observed
            self._endpoint_verifier = verifier
        _require(
            observed == self._native
            and self._endpoint_verifier is not None
            and compare_digest(verifier, self._endpoint_verifier),
            "conversion-native-readiness-changed",
        )
        return self._native

    @contextmanager
    def arm_native_reap(self, box, ready, *, top, inspect, request, deadline):
        """Pin the server and exact lease worker before the one native Quit.

        ``top(container, deadline=..., maximum=...)`` must execute only the
        fresh ``podman top <immutable-id> pid hpid`` through the already
        admitted same local engine/boot and honor both bounds. The package,
        private guest and transports have the same prerequisites as
        ``observe_native_ready``. Closing this context only releases evidence
        descriptors; it does not signal, stop, or reap on the owner's behalf.
        """
        _bounded(deadline)
        _require(
            ready is not None
            and ready is self._native
            and not self._quit_attempted
            and not self._reap_armed,
            _REAP_REFUSED,
        )
        self._reap_armed = True
        until = min(deadline, monotonic() + _REAP_ARM_SECONDS)
        require_native_reap_support()
        with ExitStack() as stack:
            try:
                self.observe_native_ready(
                    box,
                    ready.selected_root,
                    inspect=inspect,
                    request=request,
                    deadline=until,
                )
                output = top(
                    ready.container.container,
                    deadline=until,
                    maximum=process.MAX_TOP_BYTES,
                )
                _remaining(until)
                witness = _pin_native_lease(stack, box, ready, output, until)
                self.observe_native_ready(
                    box,
                    ready.selected_root,
                    inspect=inspect,
                    request=request,
                    deadline=until,
                )
                witness.current()
                _remaining(until)
            except ConversionRefused:
                raise
            except (
                OSError,
                ValueError,
                RuntimeError,
                TypeError,
                LookupError,
                AttributeError,
                struct.error,
                subprocess.SubprocessError,
                box.BoxError,
            ):
                raise ConversionRefused(_REAP_REFUSED) from None
            self._native_reap = witness
            try:
                yield witness
            finally:
                self._native_reap = None

    def observe_native_reap(self, witness, *, deadline):
        """Read exact terminal statuses before the pinned passive init exits."""
        _bounded(deadline)
        _require(
            witness is not None
            and witness is self._native_reap
            and self._quit_dispatched
            and not witness.attempted,
            _REAP_REFUSED,
        )
        witness.attempted = True
        try:
            return witness.collect(self, min(deadline, monotonic() + _REAP_SECONDS))
        except ConversionRefused:
            raise
        except (
            OSError,
            ValueError,
            RuntimeError,
            AttributeError,
            struct.error,
            subprocess.SubprocessError,
        ):
            raise ConversionRefused(_REAP_REFUSED) from None

    def _quit_write(self, keys, deadline):
        self._raw_foreground()
        winsize = (
            termios.tcgetwinsize(self._master)
            if hasattr(termios, "tcgetwinsize")
            else struct.unpack(
                "HHHH", fcntl.ioctl(self._master, termios.TIOCGWINSZ, b"\0" * 8)
            )[:2]
        )
        _require(
            winsize == (_ROWS, _COLUMNS)
            and not select.select([self._master], [], [], 0)[0],
            _PALETTE_REFUSED,
        )
        _remaining(deadline)
        _require(
            os.write(self._master, keys) == len(keys),
            "conversion-native-quit-input-unverified",
        )

    def _wait_palette(self, screen, witness, deadline):
        while monotonic() < deadline and not (self._eof or self._exit is not None):
            self._pump(deadline, screen=screen)
            if not self._eof and not select.select([self._master], [], [], 0)[0]:
                if match := witness():
                    return match
        raise ConversionRefused(_PALETTE_REFUSED)

    def dispatch_native_quit(self, box, ready, *, inspect, request, deadline):
        """One reviewed Ctrl+P → filtered active option → Enter on this PTY.

        The caller holds the stock native fixture and the same bounded
        read-only transports used to establish readiness. A dispatch receipt
        proves only delivery of Enter after the observed highlighted option.
        No signal, retry, fallback gesture or shutdown result is supplied.
        The fixture must own all input on this PTY; the terminal protocol
        cannot atomically lock the native render/intent between read and key.
        """
        _bounded(deadline)
        _require(
            ready is not None and ready is self._native and not self._quit_attempted,
            "conversion-native-quit-unavailable",
        )
        self._quit_attempted = True
        until = min(deadline, monotonic() + _QUIT_SECONDS)

        def recheck():
            current = self.observe_native_ready(
                box,
                ready.selected_root,
                inspect=inspect,
                request=request,
                deadline=until,
            )
            _require(current is ready, "conversion-native-readiness-changed")
            if self._reap_armed:
                _require(self._native_reap is not None, _REAP_REFUSED)
                self._native_reap.current()

        try:
            recheck()
            # Discard output already in flight before opening Commands. Only
            # fresh synchronized frames after the key can witness the palette.
            while select.select([self._master], [], [], min(0.05, _remaining(until)))[
                0
            ]:
                self._pump(until)
                self._raw_foreground()
            opened = _QuitScreen()
            self._quit_write(b"\x10", until)  # Stock command.palette.show.
            where = self._wait_palette(opened, opened.palette, until)
            filtered = _QuitScreen()
            self._quit_write(_QUIT_FILTER, until)
            self._wait_palette(filtered, lambda: filtered.selected_exit(where), until)
            recheck()
            # A redraw while the independent native reads were in progress
            # may supersede the selected row. Consume only bounded complete
            # updates and then require the same current selection.
            while select.select([self._master], [], [], 0)[0]:
                _remaining(until)
                self._pump(until, screen=filtered)
                self._raw_foreground()
            _require(filtered.selected_exit(where), _PALETTE_REFUSED)
            if self._native_reap is not None:
                self._native_reap.current()
            self._quit_write(b"\r", until)  # Stock dialog.select.submit.
            self._quit_dispatched = True
        except ConversionRefused:
            raise
        except (
            OSError,
            ValueError,
            RuntimeError,
            struct.error,
            subprocess.SubprocessError,
        ):
            raise ConversionRefused("conversion-native-quit-unverified") from None

    def stopped_after_native(self, box, *, inspect, deadline):
        """Check release of the original foreground child and running generation.

        A normal-looking launcher exit does not prove which native action
        caused it or how the original native server was reaped. This readback
        makes neither claim. ``inspect`` has the same custody as for readiness.
        """
        _bounded(deadline)
        observed = self.readback()
        ready = self._native
        _require(
            ready is not None and observed.ordinary_exit,
            "conversion-native-completion-unobserved",
        )
        try:
            address, lock = _native_paths(
                Path(self._state_root), Path(self._runtime), ready.container.workspace
            )
            # Separate open description of the same regular lock, no creation
            # or replacement. Keep the newly acquired lock through readback.
            with os.fdopen(
                os.open(
                    lock, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
                ),
                "rb",
            ) as stream:
                _require(
                    _lock_identity(lock, os.fstat(stream.fileno()))
                    == ready.lock_identity,
                    "conversion-native-lock-changed",
                )
                fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
                data, row = inspect(deadline=deadline)
                _require(
                    migration._stopped(row, ("exited", "stopped"))
                    and _container_binding(
                        box, self._target, data, row, approve=self._approve
                    )
                    == ready.container
                    and migration._generation(row["State"]["FinishedAt"])
                    > migration._generation(ready.container.started_at)
                    and _runtime_identity(address) == ready.runtime_identity
                    and _controller_absent(address)
                    and _lock_identity(lock, os.fstat(stream.fileno()))
                    == ready.lock_identity,
                    "conversion-native-stop-unverified",
                )
                _remaining(deadline)
        except ConversionRefused:
            raise
        except (
            AttributeError,
            LookupError,
            OSError,
            RuntimeError,
            TypeError,
            ValueError,
            subprocess.SubprocessError,
            box.BoxError,
        ):
            raise ConversionRefused("conversion-native-stop-unverified") from None
        return observed

    def interrupt(self):
        """One cleanup request; retain custody if completion is unconfirmed."""
        if self._interrupted:
            return
        try:
            self._measure_exit()
            if self._exit is None:
                self._interrupted = True
                # No polling/reaping between the measurement and delivery; the
                # unreaped direct child's PID cannot have been reassigned.
                os.kill(self._child.pid, signal.SIGINT)
        except ProcessLookupError:
            pass
        except (ConversionRefused, OSError, subprocess.SubprocessError):
            self._lost = True


@dataclass(repr=False, slots=True)
class InstalledStart:
    """One-use input for a caller with exclusive custody of a private fixture.

    `recheck(deadline=...)` must revalidate the installed artifact and the
    private store/boot under that deadline and return a fresh StoppedLegacy
    for the same target. Keep the owner handle until both exact exit and EOF
    are observed; timeout cannot close the PTY.
    Native Quit requires its own live palette and same-owner readiness checks.
    """

    fixture_root: Path
    launcher: Path
    engine: Path
    environment: dict[str, str]
    target: StoppedLegacy
    approve: bool
    _used: bool = field(default=False, init=False)

    def launch(self, *, recheck, deadline, approval_wire=None):
        """Transfer only the supervised approval endpoint to the exact owner.

        The root supervisor must have closed its other copy of the owner's
        endpoint. A decline or ordinary start never receives an endpoint.
        """
        with ExitStack() as files:
            if type(approval_wire) is socket.socket:
                files.enter_context(approval_wire)
            return self._launch(recheck, deadline, approval_wire)

    def _launch(self, recheck, deadline, approval_wire):
        _require(not self._used, "conversion-launch-already-attempted")
        self._used = True
        _bounded(deadline)
        try:
            env = dict(self.environment)
            podman = shutil.which("podman", path=env["PATH"])
            _require(
                type(self.approve) is bool
                and type(self.target) is StoppedLegacy
                and env.keys() <= _ENV_KEYS
                and env.get("GIT_CONFIG_GLOBAL", "/dev/null") == "/dev/null"
                and env.get("OPENCODE_DISABLE_MODELS_FETCH") == "1"
                and env.get("OPENCODE_DISABLE_AUTOUPDATE") == "1"
                and env.get("OC_BOX_UPDATE_CHECKED") == "1"
                and self.launcher.name == "oc-box"
                and self.launcher.is_absolute()
                and self.launcher.resolve(strict=True) == self.launcher
                and self.engine.is_absolute()
                and podman is not None
                and Path(podman).resolve(strict=True) == self.engine
            )
            root = self.fixture_root
            _private(root, root, directory=True)
            for name in _PRIVATE_DIRS:
                _private(root, Path(env[name]), directory=True)
            for name in _STORE_SELECTORS:
                _private(root, Path(env[name]), directory=False)
            _require(
                Path(self.target.project).is_relative_to(root)
                and Path(self.target.mounts[2]).is_relative_to(root)
                and Path(env["HOME"]) != root
            )
            with self.engine.open("rb") as stream:
                _require(stream.read(4) == b"\x7fELF")
            _require(
                recheck(deadline=deadline) == self.target and monotonic() < deadline
            )
            if self.approve:
                _require(type(approval_wire) is socket.socket)
                studio_approval.root_peer(approval_wire)
                approval_fd = approval_wire.fileno()
                _require(approval_fd > 2)
                env[studio_approval.FD_ENV] = str(approval_fd)
            else:
                _require(approval_wire is None)
                approval_fd = None
        except (
            AttributeError,
            LookupError,
            OSError,
            RuntimeError,
            TypeError,
            ValueError,
        ):
            raise ConversionRefused("conversion-start-input-unverified") from None
        return _OwnerPTY(
            [self.launcher, "start", "--project", self.target.project, "--no-vault"],
            env,
            self.target,
            approve=self.approve,
            **({"approval_fd": approval_fd} if approval_fd is not None else {}),
        )


def _private(root, path, *, directory):
    row = path.lstat()
    _require(
        path.is_absolute()
        and path.is_relative_to(root)
        and path.resolve(strict=True) == path
        and row.st_uid == os.getuid()
        and not row.st_mode & 0o7077
        and (
            stat.S_ISDIR(row.st_mode)
            if directory
            else stat.S_ISREG(row.st_mode) and row.st_nlink == 1
        )
    )
    return row


@dataclass(frozen=True, slots=True)
class DeclineReadback:
    new_start_generation: bool


def stopped_decline_readback(
    box, target, data, original, *, containers, images, volumes
):
    """Verify final legacy identity/inventory, independently of PTY or exit."""
    current = StoppedLegacy.bind(box, data, original)
    _require(
        (current.identity, current.original_id, current.image, current.mounts)
        == (target.identity, target.original_id, target.image, target.mounts)
        and current.directory_stamps == target.directory_stamps
        and containers == {target.original_id}
        and images == {target.image}
        and volumes == {target.identity[4]},
        "conversion-decline-resources-unverified",
    )
    # A stopped readback is valid whether decline took the direct return or
    # the ordinary start path; expose a witnessed new generation separately.
    restarted = current.started_at != target.started_at
    _require(
        migration._generation(current.started_at)
        >= migration._generation(target.finished_at)
        if restarted
        else current.finished_at == target.finished_at,
        "conversion-decline-generation-unverified",
    )
    return DeclineReadback(new_start_generation=restarted)


def stopped_replacement_readback(
    box,
    target,
    data,
    current,
    *,
    containers,
    volumes,
    original_exists_exit,
):
    """Return the exact stopped replacement ID after independent readbacks.

    Selector absence is a positive `container exists` status, not inspect
    failure. None of these final facts stand in for staged timing, mount access,
    preserved OS/history content or native owner readiness and retirement.
    """
    try:
        ident = current["Id"]
        mounts = _mounts(box, data, current, original=False)
        _require(
            _identity(data) == target.identity
            and _identifier(_ID, ident)
            and ident != target.original_id
            and type(original_exists_exit) is int
            and original_exists_exit == 1
            and containers == {ident}
            and volumes == {target.identity[4]}
            and current["Name"] == target.identity[2]
            and _image(current["Image"]) == _image(data["image"]) != target.image
            and migration.FIELD not in data
            and migration.RETIRE not in data
            and migration.replacement_matches(data, current)
            and data[migration.RECEIPT]["bootstrap"] is False
            and migration._stopped(current, ("exited", "stopped"))
            and mounts == target.mounts
            and _directory_stamps(mounts) == target.directory_stamps
            and migration.volume_matches(data, mounts[2])
            and migration.no_copy_binding(data, current)
        )
        return ident
    except (AttributeError, LookupError, OSError, RuntimeError, TypeError, ValueError):
        raise ConversionRefused("conversion-replacement-resources-unverified") from None
