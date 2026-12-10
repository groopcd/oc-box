"""Guest-only custody handoff for the seated Original crop adapter.

The ordered launcher provides the fresh guest/disk boundary. This module has
no standalone entry point, desktop discovery, general supervisor callback, or
authority to start a service. The root endpoint sends once before the case
child starts; the exercise consumes the same loan after verifying its case.
"""

from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import ctypes
import fcntl
from hashlib import sha256
import os
from pathlib import Path
import pwd
import re
import select
import socket
import stat
import struct
import subprocess
import sys
from threading import current_thread, main_thread
from time import monotonic

from . import original_area_capture as area, stock_browser, stock_window
from . import x11_collect as x11
from .original_pipewire_peer import PipeWireAdmission, _ServingProcess


_REFUSED = "stock-original-desktop-admission-unverified"
_GUEST = b"7.3.4+deb13-amd64"
_ROLES = ("brave", "firefox")
_SESSION = re.compile(r"[A-Za-z0-9]{1,32}")
_DISPLAY = re.compile(r":(?:0|[1-9][0-9]{0,2})")
_HEX = re.compile(r"[0-9a-f]{64}")
_BOOT = re.compile(rb"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\n")
_CRED = struct.Struct("=iII")
_LOAN = struct.Struct("=i")
_FRAME = struct.Struct("!4sBII37s32s32s32s33s5sIIII")
_FILES = (
    "original_area_worker.c",
    "studio_area_snapshot.c",
    "studio_area_snapshot.h",
    "mutter_record_area.c",
    "mutter_record_area.h",
    "pipewire_area_consumer.c",
    "pipewire_area_consumer.h",
)
_MAX = 1024**2
_MAX_CASE_SECONDS = 4 * 60 * 60
_UID_MAP = [b"0", b"0", b"4294967295"]
_SHELL = (
    Path("/usr/bin/gnome-shell"),
    "9eee6be62162c9477a705aa07151669a64f117e45152441e131e7bb56dc20660",
)
_MUTTER = (
    Path("/usr/lib/x86_64-linux-gnu/libmutter-16.so.0.0.0"),
    "1a4c9a0559b182e8ebb9b0e306193f6a07086f34f52638b9b2b3af8bd588f19f",
)
_SYSTEMD = Path("/usr/lib/systemd/systemd")
_DBUS = "org.freedesktop.DBus"
_DBUS_DAEMON = Path("/usr/bin/dbus-daemon")
_DBUS_PATH = "/org/freedesktop/DBus"
_CAST = "org.gnome.Mutter.ScreenCast"
_DISPLAY_CONFIG = "org.gnome.Mutter.DisplayConfig"
_SD = "org.freedesktop.systemd1"
_PW_UNIT = "/org/freedesktop/systemd1/unit/pipewire_2eservice"
_DBUS_UNIT = "/org/freedesktop/systemd1/unit/dbus_2eservice"


def _require(ok):
    area._require(ok, _REFUSED)


@contextmanager
def _errors():
    try:
        yield
    except area.AreaUnverified:
        raise
    except Exception:
        raise area.AreaUnverified(_REFUSED) from None


def _deadline(deadline, limit=_MAX_CASE_SECONDS):
    now = monotonic()
    _require(type(deadline) in (float, int) and now < deadline <= now + limit)


def _read(name, maximum, *, proc=None):
    fd = os.open(
        name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=proc
    )
    try:
        data = bytearray()
        while len(data) <= maximum:
            part = os.read(fd, maximum + 1 - len(data))
            if not part:
                break
            data.extend(part)
        _require(0 < len(data) <= maximum)
        return bytes(data)
    finally:
        os.close(fd)


def _guest(boot, *, supervisor):
    _require(type(boot) is bytes and _BOOT.fullmatch(boot) is not None)
    boot_path = Path("/proc/sys/kernel/random/boot_id")
    fd = os.open(boot_path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        # The first fstatfs field is f_type on the fixed Linux amd64 ABI.
        storage = (ctypes.c_long * 32)()
        info = os.fstat(fd)
        _require(
            ctypes.CDLL(None).fstatfs(fd, ctypes.byref(storage)) == 0
            and storage[0] == 0x9FA0
            and stat.S_ISREG(info.st_mode)
            and info.st_uid == 0
            and os.path.samestat(info, boot_path.lstat())
            and os.read(fd, 64) == boot
        )
    finally:
        os.close(fd)
    release = dict(
        line.split(b"=", 1)
        for line in _read("/usr/lib/os-release", 4096).splitlines()
        if line and not line.startswith(b"#") and b"=" in line
    )
    _require(
        os.uname().machine == "x86_64"
        and os.fsencode(os.uname().release) == _GUEST
        and release.get(b"ID", b"").strip(b'"') == b"debian"
        and release.get(b"VERSION_ID", b"").strip(b'"') == b"13"
        and _read("/sys/devices/virtual/dmi/id/sys_vendor", 256).strip() == b"QEMU"
        and _read("/sys/devices/virtual/dmi/id/product_name", 256).startswith(
            (b"Standard PC (", b"KVM")
        )
        and not os.path.lexists("/.dockerenv")
        and not os.path.lexists("/run/.containerenv")
        and [name for _, name in socket.if_nameindex()] == ["lo"]
        and sys.flags.isolated
        and sys.flags.no_site
        and sys.dont_write_bytecode
        and all(
            _read(f"/proc/self/{kind}_map", 256).split() == _UID_MAP
            for kind in ("uid", "gid")
        )
    )
    if supervisor:
        _require(os.getuid() == os.geteuid() == os.getgid() == os.getegid() == 0)
        for name in ("pid", "user", "net", "mnt"):
            _require(
                os.path.samestat(
                    os.stat(f"/proc/self/ns/{name}"), os.stat(f"/proc/1/ns/{name}")
                )
            )


def _account(role, uid, gid):
    _require(
        role in _ROLES
        and type(uid) is type(gid) is int
        and 0 < uid < 2**32 - 1
        and 0 < gid < 2**32 - 1
    )
    account = pwd.getpwuid(uid)
    home = Path("/var/lib/oc-box-studio-fixture") / ("studio-" + role)
    _require(
        account.pw_name == home.name
        and account.pw_dir == str(home)
        and account.pw_gid == gid
    )
    for directory in (home, Path(f"/run/user/{uid}")):
        info = directory.lstat()
        _require(
            directory.resolve(strict=True) == directory
            and stat.S_ISDIR(info.st_mode)
            and info.st_uid == uid
            and stat.S_IMODE(info.st_mode) == 0o700
        )
    return home


def _root_directory(path):
    _require(
        isinstance(path, Path)
        and path.is_absolute()
        and path.resolve(strict=True) == path
    )
    for entry in (path, *path.parents):
        info = entry.lstat()
        _require(
            stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022
        )


def _file_bytes(fd, maximum, *, mode=None):
    info = os.fstat(fd)
    _require(
        stat.S_ISREG(info.st_mode)
        and info.st_uid == 0
        and info.st_nlink == 1
        and 0 < info.st_size <= maximum
        and not info.st_mode & 0o022
        and (mode is None or stat.S_IMODE(info.st_mode) == mode)
    )
    data = os.pread(fd, info.st_size + 1, 0)
    _require(
        len(data) == info.st_size
        and stock_window._file_stamp(os.fstat(fd)) == stock_window._file_stamp(info)
    )
    return data


def _sources(source):
    _root_directory(source)
    units = {}
    digest = sha256(b"studio-original-area/candidate-units/v1\0")
    for name in _FILES:
        item = source / name
        fd = os.open(item, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
        try:
            info = os.fstat(fd)
            _require(
                info.st_nlink == 1
                and not info.st_mode & 0o022
                and os.path.samestat(info, item.lstat())
            )
            data = _file_bytes(fd, _MAX)
        finally:
            os.close(fd)
        units[name] = data
        digest.update(name.encode("ascii") + b"\0" + sha256(data).digest())
    return units, digest.hexdigest()


@contextmanager
def build_worker(source, build, pins, *, role, boot, admission_sha256, deadline):
    """Compile only the pinned candidate units into a fresh guest-private dir."""
    with _errors():
        _deadline(deadline, 120)
        _guest(boot, supervisor=True)
        _require(
            role in _ROLES
            and type(admission_sha256) is str
            and _HEX.fullmatch(admission_sha256)
        )
        _root_directory(build.parent)
        _require(type(pins) is dict and pins.keys() == set(_FILES))
        units, sources = _sources(source)
        _require(
            all(sha256(data).hexdigest() == pins[name] for name, data in units.items())
        )
        build.mkdir(mode=0o700)
        for name, data in units.items():
            with (build / name).open("xb") as output:
                output.write(data)
        compiler = Path("/usr/bin/x86_64-linux-gnu-gcc-14")
        stock_window._safe_system_file(compiler)
        command = [
            compiler,
            "-std=gnu11",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-O2",
            "-I/usr/include/pipewire-0.3",
            "-I/usr/include/spa-0.2",
            "-o",
            "original-area-worker",
            *(name for name in _FILES if name.endswith(".c")),
            "-lsystemd",
            "-lpipewire-0.3",
        ]
        result = subprocess.run(
            command,
            cwd=build,
            env={"PATH": "/usr/bin", "LC_ALL": "C"},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=x11._remaining(deadline),
        )
        _require(result.returncode == 0)
        binary = build / "original-area-worker"
        binary.chmod(0o555)
        fd = os.open(binary, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
        try:
            data = _file_bytes(fd, _MAX, mode=0o555)
            _require(data.startswith(b"\x7fELF") and _sources(source)[1] == sources)
        except BaseException:
            os.close(fd)
            raise
    try:
        yield _BuiltWorker(
            fd, sources, sha256(data).hexdigest(), boot, role, admission_sha256
        )
    finally:
        os.close(fd)


class _BuiltWorker:
    def __init__(self, fd, sources, sha, boot, role, admission):
        self.fd, self.sources, self.sha, self.boot = fd, sources, sha, boot
        self.owner = os.getpid(), current_thread()
        self.spent = False
        self.role, self.admission = role, admission

    def check(self, boot):
        _require(
            self.owner == (os.getpid(), current_thread())
            and self.boot == boot
            and sha256(_file_bytes(self.fd, _MAX, mode=0o555)).hexdigest() == self.sha
        )


class _Bus:
    def __init__(self, path, uid, gid=None):
        self.path = path
        self.uid = uid
        self.gid = gid
        self.stamp = self._stamp(uid)

    def _stamp(self, uid):
        info = self.path.lstat()
        _require(
            self.path.resolve(strict=True) == self.path
            and stat.S_ISSOCK(info.st_mode)
            and info.st_uid == uid
        )
        return stock_window._file_stamp(info)

    def read(self, *args, deadline):
        stock_window._safe_system_file(stock_window._BUSCTL)
        creds = (
            {"user": self.uid, "group": self.gid}
            if os.getuid() == 0 and self.uid != 0
            else {}
        )
        return stock_window._output(
            [
                stock_window._BUSCTL,
                f"--address=unix:path={self.path}",
                "--auto-start=no",
                "--no-pager",
                "--timeout=650ms",
                *args,
            ],
            min(deadline, monotonic() + 0.65),
            **creds,
        )

    def credentials(self, deadline):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as wire:
            wire.settimeout(x11._remaining(deadline))
            wire.connect(str(self.path))
            return x11._peer(wire)

    def owner(self, name, deadline):
        reply = self.read(
            "call",
            _DBUS,
            _DBUS_PATH,
            _DBUS,
            "GetNameOwner",
            "s",
            name,
            deadline=deadline,
        )
        match = re.fullmatch(rb's "(:[1-9][0-9]{0,9}\.[0-9]{1,10})"', reply)
        _require(match is not None)
        return match[1].decode("ascii")

    def number(self, method, owner, deadline):
        reply = self.read(
            "call", _DBUS, _DBUS_PATH, _DBUS, method, "s", owner, deadline=deadline
        )
        _require(re.fullmatch(rb"u (?:0|[1-9][0-9]{0,9})", reply) is not None)
        return int(reply[2:])


def _graph_policy(home, uid):
    """Refuse local overrides in the fixed guest profile."""
    runtime = Path(f"/run/user/{uid}")
    for root in (home / ".config", Path("/etc")):
        _require(
            not any(
                os.path.lexists(root / name) for name in ("pipewire", "wireplumber")
            )
        )
    for root in (
        home / ".config/systemd/user",
        Path("/etc/systemd/user"),
        runtime / "systemd/user",
    ):
        _require(
            not any(
                os.path.lexists(root / name)
                for name in (
                    "pipewire.service",
                    "pipewire.service.d",
                    "pipewire.socket",
                    "pipewire.socket.d",
                    "wireplumber.service",
                    "wireplumber.service.d",
                )
            )
        )


class _Profile:
    """Fixed stock desktop metadata from read-only, exact native queries."""

    def __init__(self, role, uid, gid, session, display):
        self.home = _account(role, uid, gid)
        _require(
            type(session) is type(display) is str
            and _SESSION.fullmatch(session)
            and _DISPLAY.fullmatch(display)
        )
        self.uid, self.gid, self.session, self.display = uid, gid, session, display
        runtime = Path(f"/run/user/{uid}")
        authority = runtime / "gdm/Xauthority"
        info = authority.lstat()
        _require(
            authority.resolve(strict=True) == authority
            and (authority.parent.lstat().st_uid, info.st_uid) == (uid, uid)
            and stat.S_ISREG(info.st_mode)
            and not info.st_mode & 0o077
        )
        self.authority = authority, stock_window._file_stamp(info)
        self.environment = {
            "DISPLAY": display,
            "XAUTHORITY": str(authority),
            "XDG_CURRENT_DESKTOP": "GNOME",
            "XDG_SESSION_TYPE": "x11",
            "XDG_RUNTIME_DIR": str(runtime),
            "DBUS_SESSION_BUS_ADDRESS": f"unix:path={runtime}/bus",
        }
        self.directories = {
            directory: stock_window._identity(directory.lstat())
            for directory in (self.home, runtime)
        }
        self.login = _Bus(x11._SYSTEM_BUS, 0)
        self.session_bus = _Bus(runtime / "bus", uid, gid)
        self.pipewire = _Bus(runtime / "pipewire-0", uid, gid)

    def read(self, deadline):
        uid, gid = self.uid, self.gid
        self.check_paths()
        session_path = _session_path(self.login, self.session, deadline)
        login_fields = {
            "User": f'(uo) {uid} "{x11._MANAGER}/user/_{uid}"',
            "Type": 's "x11"',
            "Class": 's "user"',
            "Active": "b true",
            "Remote": "b false",
            "Seat": f'(so) "seat0" "{x11._MANAGER}/seat/seat0"',
            "Display": f's "{self.display}"',
        }
        for prop, expected in login_fields.items():
            actual = self.login.read(
                "get-property",
                x11._LOGIN,
                session_path,
                x11._LOGIN + ".Session",
                prop,
                deadline=deadline,
            )
            if prop == "Display":
                _require(actual in (expected.encode("ascii"), b's ""'))
            else:
                _require(actual == expected.encode("ascii"))
        listed = self.login.read(
            "get-property",
            x11._LOGIN,
            f"{x11._MANAGER}/user/_{uid}",
            x11._LOGIN + ".User",
            "Sessions",
            deadline=deadline,
        )
        session_pairs = re.findall(
            rb'"([A-Za-z0-9_]{1,64})" "(/org/freedesktop/login1/session/[A-Za-z0-9_]{1,98})"',
            listed,
        )
        _require(
            1 <= len(session_pairs) <= 2
            and listed
            == (
                f"a(so) {len(session_pairs)} "
                + " ".join(
                    f'"{sid.decode("ascii")}" "{spath.decode("ascii")}"'
                    for sid, spath in session_pairs
                )
            ).encode("ascii")
        )
        matched = [
            (sid.decode("ascii"), spath.decode("ascii"))
            for sid, spath in session_pairs
            if sid.decode("ascii") == self.session
            and spath.decode("ascii") == session_path
        ]
        _require(len(matched) == 1)
        for sid, spath in session_pairs:
            if sid.decode("ascii") != self.session:
                other_class = self.login.read(
                    "get-property",
                    x11._LOGIN,
                    spath.decode("ascii"),
                    x11._LOGIN + ".Session",
                    "Class",
                    deadline=deadline,
                )
                _require(other_class == b's "manager"')
        bus = self.session_bus
        caster, display, manager = (
            bus.owner(name, deadline) for name in (_CAST, _DISPLAY_CONFIG, _SD)
        )
        _require(caster == display and caster != manager)
        compositor, systemd = (
            bus.number("GetConnectionUnixProcessID", name, deadline)
            for name in (caster, manager)
        )
        for name in (caster, manager):
            _require(bus.number("GetConnectionUnixUser", name, deadline) == uid)
        for interface, prop, expected in (
            (_SD + ".Unit", "ActiveState", b's "active"'),
            (
                _SD + ".Unit",
                "FragmentPath",
                b's "/usr/lib/systemd/user/pipewire.service"',
            ),
            (_SD + ".Unit", "DropInPaths", b"as 0"),
            (_SD + ".Service", "ExecMainStatus", b"i 0"),
        ):
            _require(
                bus.read(
                    "get-property",
                    manager,
                    _PW_UNIT,
                    interface,
                    prop,
                    deadline=deadline,
                )
                == expected
            )
        pipewire = bus.read(
            "get-property",
            manager,
            _PW_UNIT,
            _SD + ".Service",
            "MainPID",
            deadline=deadline,
        )
        _require(re.fullmatch(rb"u [1-9][0-9]{0,9}", pipewire) is not None)
        pipewire = int(pipewire[2:])
        session_peer, listener = (
            endpoint.credentials(deadline) for endpoint in (bus, self.pipewire)
        )
        if session_peer == (systemd, uid, gid):
            for interface, prop, expected in (
                (_SD + ".Unit", "ActiveState", b's "active"'),
                (
                    _SD + ".Unit",
                    "FragmentPath",
                    b's "/usr/lib/systemd/user/dbus.service"',
                ),
                (_SD + ".Unit", "DropInPaths", b"as 0"),
                (_SD + ".Service", "ExecMainStatus", b"i 0"),
            ):
                _require(
                    bus.read(
                        "get-property",
                        manager,
                        _DBUS_UNIT,
                        interface,
                        prop,
                        deadline=deadline,
                    )
                    == expected
                )
            dbus_pid = bus.read(
                "get-property",
                manager,
                _DBUS_UNIT,
                _SD + ".Service",
                "MainPID",
                deadline=deadline,
            )
            _require(re.fullmatch(rb"u [1-9][0-9]{0,9}", dbus_pid) is not None)
            session_peer = (int(dbus_pid[2:]), uid, gid)
        _require(
            listener == (systemd, uid, gid)
            and session_peer[1:] == (uid, gid)
            and session_peer[0] != systemd  # Direct stock session dbus-daemon.
            and len({compositor, pipewire, systemd}) == 3
            and all(
                1 < pid < 2**31
                for pid in (compositor, pipewire, systemd, session_peer[0])
            )
        )
        self.check_paths()
        return (
            session_path,
            caster,
            manager,
            compositor,
            pipewire,
            session_peer,
            listener,
        )

    def check_paths(self):
        path, stamp = self.authority
        _require(
            path.resolve(strict=True) == path
            and stock_window._file_stamp(path.lstat()) == stamp
        )
        for directory, identity in self.directories.items():
            info = directory.lstat()
            _require(
                directory.resolve(strict=True) == directory
                and stat.S_ISDIR(info.st_mode)
                and info.st_uid == self.uid
                and stat.S_IMODE(info.st_mode) == 0o700
                and stock_window._identity(info) == identity
            )
        _graph_policy(self.home, self.uid)
        for bus, uid in (
            (self.login, 0),
            (self.session_bus, self.uid),
            (self.pipewire, self.uid),
        ):
            _require(bus._stamp(uid) == bus.stamp)


def _session_path(bus, session, deadline):
    reply = bus.read(
        "call",
        x11._LOGIN,
        x11._MANAGER,
        x11._LOGIN + ".Manager",
        "GetSession",
        "s",
        session,
        deadline=deadline,
    )
    match = re.fullmatch(
        rb'o "(/org/freedesktop/login1/session/[A-Za-z0-9_]{1,98})"', reply
    )
    _require(match is not None)
    return match[1].decode("ascii")


def reviewed_display(*, role, uid, gid, boot, session, deadline):
    """Read only the display of the ordered supervisor's existing GDM session."""
    with _errors():
        _deadline(deadline, 12)
        _guest(boot, supervisor=True)
        _account(role, uid, gid)
        _require(type(session) is str and _SESSION.fullmatch(session))
        bus = _Bus(x11._SYSTEM_BUS, 0)
        session_path = _session_path(bus, session, deadline)
        reply = bus.read(
            "get-property",
            x11._LOGIN,
            session_path,
            x11._LOGIN + ".Session",
            "Display",
            deadline=deadline,
        )
        match = re.fullmatch(rb's "(:[0-9]{1,3})"', reply)
        if match is not None:
            _require(bus._stamp(0) == bus.stamp)
            display = match[1].decode("ascii")
            _require(_DISPLAY.fullmatch(display))
            return display
        _require(reply == b's ""')
        # Debian 13.8 rootless gdm-x-session allocates the display via
        # -displayfd after pam_open_session; bind via exact Xorg peer PID.
        found = []
        for entry in sorted(os.scandir(x11._X_SOCKETS), key=lambda e: e.name):
            if not re.fullmatch(r"X[0-9]{1,3}", entry.name):
                continue
            sock_path = Path(entry.path)
            try:
                info = sock_path.lstat()
            except OSError:
                continue
            if not stat.S_ISSOCK(info.st_mode) or info.st_uid != uid:
                continue
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as wire:
                wire.settimeout(x11._remaining(deadline))
                wire.connect(str(sock_path))
                peer_pid, peer_uid, peer_gid = x11._peer(wire)
            if (peer_uid, peer_gid) != (uid, gid):
                continue
            owner = bus.read(
                "call",
                x11._LOGIN,
                x11._MANAGER,
                x11._LOGIN + ".Manager",
                "GetSessionByPID",
                "u",
                str(peer_pid),
                deadline=deadline,
            )
            if owner == f'o "{session_path}"'.encode("ascii"):
                found.append(":" + entry.name[1:])
        _require(len(found) == 1 and bus._stamp(0) == bus.stamp)
        display = found[0]
        _require(_DISPLAY.fullmatch(display))
        return display


def _image(path, digest, maximum, files):
    _root_directory(path.parent)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    files.callback(os.close, fd)
    info = os.fstat(fd)
    stamp = stock_window._file_stamp(info)
    _require(
        info.st_uid == 0
        and not info.st_mode & 0o7022
        and info.st_nlink == 1
        and os.path.samestat(info, path.lstat())
    )
    data = _file_bytes(fd, maximum)
    _require(data.startswith(b"\x7fELF") and sha256(data).hexdigest() == digest)
    return fd, stamp


def _pid_info(fd, pid):
    data = _read(f"/proc/self/fdinfo/{fd}", 512).splitlines()
    for field in (b"Pid", b"NSpid"):
        expect = field + b":\t" + str(pid).encode("ascii")
        _require([line for line in data if line.startswith(field + b":")] == [expect])


class _Process:
    def __init__(self, pid, pidfd, uid, gid, executable, stamp, files):
        self.pid, self.uid, self.gid = pid, uid, gid
        self.pidfd, self.executable, self.stamp = pidfd, executable, stamp
        self.watch = select.poll()
        self.watch.register(pidfd, select.POLLIN)
        proc = os.open(
            f"/proc/{pid}", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
        )
        files.callback(os.close, proc)
        self.proc = proc
        self.check()

    def check(self):
        _require(not self.watch.poll(0))
        _pid_info(self.pidfd, self.pid)
        status = _read("status", 4096, proc=self.proc).splitlines()
        for field, value in ((b"Uid", self.uid), (b"Gid", self.gid)):
            expected = field + b":" + (b"\t" + str(value).encode("ascii")) * 4
            _require(status.count(expected) == 1)
        nondumpable_systemd = os.geteuid() != 0 and self.executable == _SYSTEMD
        for namespace in ("pid", "net", "user"):
            try:
                peer_ns = os.stat("ns/" + namespace, dir_fd=self.proc)
            except PermissionError:
                _require(nondumpable_systemd)
                continue
            _require(
                os.path.samestat(
                    peer_ns,
                    os.stat("/proc/self/ns/" + namespace),
                )
            )
        try:
            exe_link = os.readlink("exe", dir_fd=self.proc)
            exe_stat = os.stat("exe", dir_fd=self.proc)
        except PermissionError:
            _require(nondumpable_systemd and status.count(b"Name:\tsystemd") == 1)
            _require(
                stock_window._file_stamp(self.executable.lstat()) == self.stamp
                and not self.watch.poll(0)
            )
        else:
            _require(
                exe_link == str(self.executable)
                and stock_window._file_stamp(exe_stat)
                == stock_window._file_stamp(self.executable.lstat())
                == self.stamp
                and not self.watch.poll(0)
            )


def _mapped_mutter(process):
    # The signed shell executable is insufficient if its libmutter was
    # replaced. Read only the map metadata of this exact pinned process.
    path, _ = _MUTTER
    info = path.lstat()
    major, minor = os.major(info.st_dev), os.minor(info.st_dev)
    maps = _read("maps", 512 * 1024, proc=process.proc)
    count = 0
    for line in maps.splitlines():
        if b"libmutter-16.so" not in line:
            continue
        _, perms, _, device, inode, name = line.split(None, 5)
        _require(
            name == os.fsencode(path)
            and int(inode) == info.st_ino
            and tuple(int(part, 16) for part in device.split(b":")) == (major, minor)
        )
        count += b"x" in perms
    _require(count == 1)


def _pidfd(pid, files):
    fd = os.pidfd_open(pid)
    files.callback(os.close, fd)
    return fd


def _system_process(pid, pidfd, uid, gid, image, files):
    stock_window._safe_system_file(image)
    return _Process(
        pid, pidfd, uid, gid, image, stock_window._file_stamp(image.lstat()), files
    )


def _profile_identity(profile, observed):
    record = (
        profile.session,
        profile.display,
        tuple(profile.directories.values()),
        profile.authority[1],
        observed,
        profile.login.stamp,
        profile.session_bus.stamp,
        profile.pipewire.stamp,
    )
    return sha256(
        b"studio-original-area/desktop/v1\0" + repr(record).encode("ascii")
    ).digest()


def _plan(role, uid, gid, boot, admission, session, display):
    _require(
        type(role) is str
        and role in _ROLES
        and type(uid) is type(gid) is int
        and 0 < uid < 2**32 - 1
        and 0 < gid < 2**32 - 1
        and type(boot) is bytes
        and _BOOT.fullmatch(boot)
        and type(admission) is str
        and _HEX.fullmatch(admission)
        and type(session) is type(display) is str
        and _SESSION.fullmatch(session)
        and _DISPLAY.fullmatch(display)
    )


def _channel(wire):
    _require(
        type(wire) is socket.socket
        and wire.family == socket.AF_UNIX
        and wire.type == socket.SOCK_SEQPACKET
        and not wire.getsockname()
        and not wire.getpeername()
    )


def _binding(admission, source_commit):
    _require(
        type(source_commit) is str and re.fullmatch(r"[0-9a-f]{40}", source_commit)
    )
    return sha256(
        b"studio-original-area/ordered-case/v1\0"
        + bytes.fromhex(admission)
        + bytes.fromhex(source_commit)
    ).digest()


@contextmanager
def queue_desktop(
    build,
    *,
    role,
    uid,
    gid,
    boot,
    admission_sha256,
    source_commit,
    session,
    display,
    deadline,
):
    """Hold one inherited case endpoint carrying a root-authenticated loan."""
    with ExitStack() as files:
        sender, receiver = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        files.enter_context(receiver)
        with sender:
            receiver.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            _queue(
                sender,
                build,
                role=role,
                uid=uid,
                gid=gid,
                boot=boot,
                admission_sha256=admission_sha256,
                source_commit=source_commit,
                session=session,
                display=display,
                deadline=deadline,
            )
        yield receiver


def _queue(
    wire,
    build,
    *,
    role,
    uid,
    gid,
    boot,
    admission_sha256,
    source_commit,
    session,
    display,
    deadline,
):
    with ExitStack() as files, _errors():
        _deadline(deadline, 30)
        _plan(role, uid, gid, boot, admission_sha256, session, display)
        _guest(boot, supervisor=True)
        _channel(wire)
        _require(
            x11._peer(wire) == (os.getpid(), 0, 0)
            and type(build) is _BuiltWorker
            and not build.spent
            and (build.role, build.admission) == (role, admission_sha256)
        )
        build.check(boot)
        build.spent = True
        profile = _Profile(role, uid, gid, session, display)
        observed = profile.read(deadline)
        _, _, _, compositor, pipewire, session_peer, listener = observed
        shell, shell_stamp = _image(*_SHELL, 8 * _MAX, files)
        mutter, mutter_stamp = _image(*_MUTTER, 32 * _MAX, files)
        cp, pp, sp, bp = (
            _pidfd(pid, files)
            for pid in (compositor, pipewire, listener[0], session_peer[0])
        )
        process = _Process(compositor, cp, uid, gid, _SHELL[0], shell_stamp, files)
        _system_process(listener[0], sp, uid, gid, _SYSTEMD, files)
        _system_process(session_peer[0], bp, uid, gid, _DBUS_DAEMON, files)
        _mapped_mutter(process)
        # Opening a procfs handle and inspecting it here happens before the
        # unprivileged crop lane. The same pidfd is rechecked there.
        from .original_pipewire_peer import _PIPEWIRE, _SHA256

        _, pipewire_stamp = _image(_PIPEWIRE, _SHA256, 4 * _MAX, files)
        pipewire_process = _Process(
            pipewire, pp, uid, gid, _PIPEWIRE, pipewire_stamp, files
        )
        pipewire_process.check()
        _require(
            stock_window._file_stamp(os.fstat(shell)) == shell_stamp
            and stock_window._file_stamp(os.fstat(mutter)) == mutter_stamp
            and observed == profile.read(deadline)
        )
        process.check()
        packet = _FRAME.pack(
            b"ORC1",
            _ROLES.index(role),
            uid,
            gid,
            boot,
            _binding(admission_sha256, source_commit),
            bytes.fromhex(build.sources),
            bytes.fromhex(build.sha),
            session.encode("ascii"),
            display.encode("ascii"),
            compositor,
            pipewire,
            session_peer[0],
            listener[0],
        ) + _profile_identity(profile, observed)
        wire.settimeout(x11._remaining(deadline))
        loans = struct.pack("=5i", cp, pp, sp, bp, build.fd)
        _require(
            wire.sendmsg([packet], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, loans)])
            == len(packet)
        )
        wire.shutdown(socket.SHUT_WR)


def _receive(wire, files, deadline):
    _channel(wire)
    _require(wire.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED) == 1)
    origin = x11._peer(wire)
    _require(origin[0] > 1 and origin[1:] == (0, 0))
    wire.settimeout(x11._remaining(deadline))
    raw, controls, flags, _ = wire.recvmsg(
        _FRAME.size + 32,
        socket.CMSG_SPACE(_CRED.size) + socket.CMSG_SPACE(5 * _LOAN.size),
        socket.MSG_CMSG_CLOEXEC,
    )
    loans = []
    for level, kind, value in controls:
        if (level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS):
            for offset in range(0, len(value) - _LOAN.size + 1, _LOAN.size):
                fd = _LOAN.unpack_from(value, offset)[0]
                files.callback(os.close, fd)
                loans.append(fd)
    _require(
        not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
        and len(raw) == _FRAME.size + 32
        and len(loans) == 5
        and len(controls) == 2
        and (socket.SOL_SOCKET, socket.SCM_CREDENTIALS, _CRED.pack(*origin)) in controls
        and all(fd >= 3 and not os.get_inheritable(fd) for fd in loans)
    )
    wire.settimeout(x11._remaining(deadline))
    # With SO_PASSCRED any extra packet (even empty) will be truncated here.
    trailing, _, flags, _ = wire.recvmsg(1)
    _require(not trailing and not flags)
    return raw, loans, origin[0]


def _decode(data, role, uid, gid, boot, admission, source_commit, source_digest):
    (
        magic,
        index,
        user,
        group,
        admitted_boot,
        admitted_case,
        sources,
        worker,
        raw_session,
        raw_display,
        compositor,
        pipewire,
        bus_pid,
        systemd,
    ) = _FRAME.unpack_from(data)
    session = raw_session.rstrip(b"\0").decode("ascii")
    display = raw_display.rstrip(b"\0").decode("ascii")
    _plan(role, uid, gid, boot, admission, session, display)
    _require(
        len(data) == _FRAME.size + 32
        and magic == b"ORC1"
        and index == _ROLES.index(role)
        and (user, group, admitted_boot) == (uid, gid, boot)
        and admitted_case == _binding(admission, source_commit)
        and sources.hex() == source_digest
        and all(1 < pid < 2**31 for pid in (compositor, pipewire, bus_pid, systemd))
        and len({compositor, pipewire, systemd}) == 3
    )
    return session, display, (compositor, pipewire, bus_pid, systemd), worker


@contextmanager
def receive_desktop(
    wire, *, role, boot, admission_sha256, source_commit, source, deadline
):
    """Receive the root loan in the verified ordered exercise, before UI work."""
    with ExitStack() as files:
        with _errors():
            _require(type(wire) is socket.socket)
            files.enter_context(wire)
            _deadline(deadline)
            _guest(boot, supervisor=False)
            _require(current_thread() is main_thread())
            uid, gid = os.getuid(), os.getgid()
            _require(uid == os.geteuid() and gid == os.getegid())
            _account(role, uid, gid)
            with wire:
                data, loans, supervisor = _receive(wire, files, deadline)
            session, display, pids, worker = _decode(
                data,
                role,
                uid,
                gid,
                boot,
                admission_sha256,
                source_commit,
                _sources(source)[1],
            )
            compositor, pipewire, bus_pid, systemd = pids
            cp, pp, sp, bp, image = loans
            binary = _file_bytes(image, _MAX, mode=0o555)
            _require(
                binary.startswith(b"\x7fELF")
                and fcntl.fcntl(image, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY
                and sha256(binary).digest() == worker
            )
            profile = _Profile(role, uid, gid, session, display)
            observed = profile.read(deadline)
            _, _, _, actual_shell, actual_pw, bus, listener = observed
            _require(
                data[_FRAME.size :] == _profile_identity(profile, observed)
                and (compositor, pipewire, bus_pid, systemd)
                == (actual_shell, actual_pw, bus[0], listener[0])
            )
            _, shell_stamp = _image(*_SHELL, 8 * _MAX, files)
            _, mutter_stamp = _image(*_MUTTER, 32 * _MAX, files)
            process = _Process(compositor, cp, uid, gid, _SHELL[0], shell_stamp, files)
            manager = _system_process(systemd, sp, uid, gid, _SYSTEMD, files)
            bus_process = _system_process(bus_pid, bp, uid, gid, _DBUS_DAEMON, files)
            pw_admission = PipeWireAdmission(pipewire, pp, boot)
            serving = _ServingProcess(pw_admission, files, deadline)
            rootfd = _pidfd(supervisor, files)
            root_watch = select.poll()
            root_watch.register(rootfd, select.POLLIN)
            lease = _Desktop(
                role,
                boot,
                deadline,
                profile,
                observed,
                process,
                manager,
                bus_process,
                root_watch,
                serving,
                pw_admission,
                image,
                worker.hex(),
                mutter_stamp,
            )
            lease.check(deadline, full=True)
        try:
            yield lease
        finally:
            lease.closed = True


class _Desktop:
    def __init__(
        self,
        role,
        boot,
        deadline,
        profile,
        observed,
        shell,
        manager,
        bus_process,
        root_watch,
        serving,
        pw_admission,
        image,
        worker_sha,
        mutter_stamp,
    ):
        self.role, self.boot, self.deadline = role, boot, deadline
        self.profile, self.observed = profile, observed
        self.shell, self.manager, self.serving = shell, manager, serving
        self.bus_process, self.root_watch = bus_process, root_watch
        self.pipewire_server = pw_admission
        self.worker_fd, self.worker_sha256, self.mutter_stamp = (
            image,
            worker_sha,
            mutter_stamp,
        )
        self.owner = os.getpid(), current_thread()
        self.closed = False
        self.active = None

    def browser_environment(self, *, deadline):
        """StockBrowser's fixed GDM login environment, with no ambient fields."""
        with _errors():
            self.check(deadline, full=True)
            return self.profile.home, self.profile.environment.copy()

    def check(self, deadline, *, full=False):
        _require(
            self.owner == (os.getpid(), current_thread())
            and monotonic() < deadline <= self.deadline
            and not self.closed
            and not self.root_watch.poll(0)
            and (os.getuid(), os.geteuid(), os.getgid(), os.getegid())
            == (self.profile.uid, self.profile.uid, self.profile.gid, self.profile.gid)
            and _read("/proc/sys/kernel/random/boot_id", 64) == self.boot
        )
        self.shell.check()
        self.manager.check()
        self.bus_process.check()
        self.serving.current(deadline)
        _require(stock_window._file_stamp(_MUTTER[0].lstat()) == self.mutter_stamp)
        _mapped_mutter(self.shell)
        self.profile.check_paths()
        if full:
            _require(
                self.profile.read(deadline) == self.observed
                and not self.root_watch.poll(0)
            )
        _require(monotonic() < deadline)

    @contextmanager
    def bind(self, browser, tab, *, window, deadline, owner_tab_sha256=None):
        """Bind the operator-reviewed XID to the same selected, enrolled tab."""
        with ExitStack() as files:
            with _errors():
                _require(
                    self.active is None
                    and (
                        owner_tab_sha256 is None
                        or (
                            type(owner_tab_sha256) is str
                            and _HEX.fullmatch(owner_tab_sha256)
                        )
                    )
                )
                self.active = False  # Failure leaves no usable projection.
                admission = self._bind(
                    browser, tab, window, owner_tab_sha256, deadline, files
                )
                self.active = admission
            try:
                yield admission
            except BaseException:
                self.active = False
                raise
            else:
                self.active = None if admission._spent else False

    def _bind(self, browser, tab, window, owner_tab_sha256, deadline, files):
        with _errors():
            from . import original_live_capture as live

            _require(
                type(browser) is stock_browser.StockBrowser
                and type(tab) is stock_window._ExistingTab
                and browser._browser == tab._browser == self.role
                and browser._home == self.profile.home
                and browser._desktop == self.profile.environment
                and browser._binding is tab
                and tab._armed
                and tab._spent
                and type(tab._manager) is stock_window._WindowBinding
                and type(tab._child) is stock_window._Owned
                and tab._manager._child is tab._child
                and type(window) is int
                and 0 < window < 2**32
            )
            self.check(deadline, full=True)
            placement = live._X11Window(
                browser,
                tab,
                self.profile.session,
                window,
                self.profile.display,
                files,
                deadline,
            )
            self.check(deadline)
            admission = DesktopAdmission(
                self.profile.session,
                window,
                (self.shell.pid, self.profile.uid, self.profile.gid),
                self.shell.pidfd,
                self.observed[-2],
                self.observed[-1],
                self.worker_fd,
                self.worker_sha256,
                self.pipewire_server,
                self,
                browser,
                tab,
                owner_tab_sha256,
                placement,
            )
            return admission


@dataclass(frozen=True, repr=False, eq=False, slots=True)
class DesktopAdmission:
    """Exact browser/window projection; never accepts a supplied check callback."""

    session: str
    window: int
    compositor: tuple
    compositor_pidfd: int
    bus_peer: tuple
    pipewire_peer: tuple
    worker_fd: int
    worker_sha256: str
    pipewire_server: PipeWireAdmission
    _lease: _Desktop
    _browser: stock_browser.StockBrowser
    _tab: stock_window._ExistingTab
    _owner_tab_sha256: str | None
    _window: object
    _spent: bool = False

    def claim(self, owner_tab_sha256, *, deadline):
        with _errors():
            _require(
                not self._spent
                and type(owner_tab_sha256) is str
                and _HEX.fullmatch(owner_tab_sha256)
                and self._owner_tab_sha256 in (None, owner_tab_sha256)
            )
            object.__setattr__(self, "_spent", True)
            self.current(deadline=deadline)

    def current(self, *, deadline):
        with _errors():
            _require(
                type(self._lease) is _Desktop
                and self._lease.active is self
                and self._browser._binding is self._tab
            )
            self._lease.check(deadline)
            return self
