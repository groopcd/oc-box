"""Synthetic original/sibling PID, network and mount qualification.

The engine fixture and every worker are disposable. Running this file as a
test never invokes Podman, writes cgroups, or uses a real workspace.
"""

from contextlib import closing, ExitStack
import ctypes
import errno
import fcntl
import json
import os
from pathlib import Path
import select
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
from time import monotonic
import unittest

from oc_box import web_studio_guest_terminal_authority as authority
from oc_box.web_studio_guest_prepared_profile import _mount
from test_web_studio_guest_terminal_authority import _drop_caps, _ns, _status


_THIS = str(Path(__file__).resolve())
_ENV = {"PATH": os.defpath, "PYTHONPATH": str(Path(authority.__file__).parents[1])}
_LIBC = ctypes.CDLL(None, use_errno=True)
_PID_IN_NS = 0x8004B708
_PRIVATE_REC = (1 << 18) | (1 << 14)
_MOUNT_FLAGS = 2 | 4
_NS = os.O_RDONLY | os.O_CLOEXEC
_DIR = os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC


def _wire(value):
    raw = json.dumps(value).encode() + b"\n"
    assert len(raw) < 2048
    assert os.write(1, raw) == len(raw)


def _read(fd, deadline):
    data = bytearray()
    while len(data) < 2048:
        left = deadline - monotonic()
        assert left > 0 and select.select([fd], [], [], left)[0]
        part = os.read(fd, 1)
        assert part
        if part == b"\n":
            return json.loads(data)
        data.extend(part)
    raise AssertionError("oversized synthetic child reply")


def _mount_call(source, target, kind, flags, data=None):
    return _status(_LIBC.mount, source, os.fsencode(target), kind, flags, data)


def _loopback():
    # Fixed SIOCSIFFLAGS on a fresh network namespace, no host networking.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as stream:
        info = bytearray(40)
        info[:2] = b"lo"
        fcntl.ioctl(stream, 0x8913, info, True)
        info[16] |= 1  # IFF_UP (Linux x86-64).
        fcntl.ioctl(stream, 0x8914, info)
    assert socket.if_nameindex() == [(1, "lo")]


def _stamp(path):
    fd = os.open(path, _DIR)
    try:
        info = os.fstat(fd)
        return [info.st_dev, info.st_ino, _mount(fd)]
    finally:
        os.close(fd)


def _errno(operation, *args):
    try:
        return operation(*args)
    except OSError as error:
        return -error.errno


def _connect(family, address, timeout=0.5):
    with socket.socket(family, socket.SOCK_STREAM) as stream:
        stream.settimeout(timeout)
        return _errno(stream.connect, address) or 0


def _socket_seen(fdpath, expected_socket):
    try:
        return os.readlink(fdpath) == expected_socket
    except OSError as error:
        assert error.errno in (errno.ENOENT, errno.EACCES)
        return False


def _original(proc):
    # The same process is PID 1 in the fixture's original namespace. Ask
    # for a *new* procfs rooted there; the inherited mount is not a substitute.
    status = _mount_call(b"proc", proc, b"proc", 2 | 4 | 8)
    assert status in (0, errno.EPERM, errno.EACCES), status
    _drop_caps()
    _drop_readback()
    _wire({"proc_mount_errno": status, "guest_euid": os.geteuid()})
    assert select.select([0], [], [], 8)[0]
    request = json.loads(sys.stdin.buffer.readline(2048))
    assert request["uid"] == os.geteuid()
    pid = str(request["helper_pid"])
    inherited = Path("/proc") / pid
    for relative in ("ns/pid", "environ", "root", f"fd/{request['fd']}"):
        flags = _NS if relative in ("ns/pid", "environ") else os.O_PATH | os.O_CLOEXEC
        os.close(os.open(inherited / relative, flags))
    assert os.readlink(inherited / "fd" / str(request["fd"])) == request["socket"]

    if status == 0:
        assert os.readlink(proc / "self") == "1"
        assert [name for name in os.listdir(proc) if name.isdecimal()] == ["1"]
        assert (
            _errno(
                os.chdir,
                proc / pid / "root" / Path(request["daemon"]).parent.relative_to("/"),
            )
            == -errno.ENOENT
        )
        # The actual socket inode distinguishes the helper from guest PID 1.
        for relative in ("root", "environ", "ns/pid", f"fd/{request['fd']}"):
            assert _errno(os.open, proc / pid / relative, _NS) == -errno.ENOENT
        assert not _socket_seen(
            proc / "1" / "fd" / str(request["fd"]), request["socket"]
        )

    # These syscalls always use the caller's active PID namespace, even if
    # its inherited procfs displays an engine-side PID.
    assert _errno(os.pidfd_open, int(pid)) == -errno.ESRCH
    assert _errno(os.kill, int(pid), 0) == -errno.ESRCH

    local = _connect(socket.AF_UNIX, request["daemon"])
    # Use a pinned cwd so arbitrary CI scratch prefixes don't exceed
    # sockaddr_un. This is deliberately the negative inherited-proc control.
    previous = os.open(".", _DIR)
    try:
        os.chdir(f"/proc/{pid}/root{Path(request['daemon']).parent}")
        through_proc = _connect(socket.AF_UNIX, "s")
    finally:
        os.fchdir(previous)
        os.close(previous)
    network = _connect(socket.AF_INET, ("127.0.0.1", request["port"]))
    _wire({"unix": local, "proc_alias": through_proc, "tcp": network})


def _placed_helper(task, daemon, project, home):
    _drop_caps()
    _drop_readback()
    with closing(
        sqlite3.connect(f"file:{home}/oc-box-v2.db?mode=ro", uri=True)
    ) as database:
        assert database.execute("SELECT id FROM quiet").fetchall() == [("ses_fixture",)]
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as http:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as ptyd:
            http.bind(("127.0.0.1", 0))
            http.listen(2)
            http.settimeout(8)
            ptyd.bind(daemon)
            ptyd.listen(2)
            socket_id = os.readlink(f"/proc/self/fd/{ptyd.fileno()}")
            _wire(
                {
                    "helper_pid": task,
                    "port": http.getsockname()[1],
                    "daemon": daemon,
                    "fd": ptyd.fileno(),
                    "socket": socket_id,
                    "uid": os.geteuid(),
                    "project": _stamp(project),
                    "home": _stamp(home),
                }
            )
            with http.accept()[0] as admitted:
                admitted.settimeout(2)
                assert admitted.recv(1) == b"P"
                admitted.sendall(b"Y")
            # Inherited procfs can still cross the private mount even though
            # the original peer could not look the name up in its own root.
            ptyd.settimeout(8)
            with ptyd.accept()[0]:
                pass
            assert select.select([0], [], [], 8)[0] and os.read(0, 1) == b"X"


def _init(entry, *args):
    # Re-exec first, then run the subject that retains only fixture pipes.
    # Deliberately leave it dumpable to distinguish PID-view isolation from
    # a transient prctl on its parent.
    with open("/proc/thread-self/status", "rb") as stream:
        status = stream.read(8192)
    task = int(
        next(row.split()[1] for row in status.splitlines() if row.startswith(b"Tgid:"))
    )
    assert int(status.split(b"NStgid:", 1)[1].splitlines()[0].split()[-1]) == 1
    if entry == "original":
        _original(Path(args[0]))
    else:
        assert entry == "helper"
        _placed_helper(task, *args)


def _spawn(resources, argv, *, prepare):
    child = resources.enter_context(
        subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            preexec_fn=prepare,
            bufsize=0,
            env=_ENV,
        )
    )

    def reap():
        child.stdin.close()
        try:
            child.wait(timeout=4)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait(timeout=2)

    resources.callback(reap)
    return child


def _pid_in(ns, pid):
    # NS_GET_PID_IN_PIDNS takes a pid in the caller's active namespace.
    return _errno(fcntl.ioctl, ns, _PID_IN_NS, pid)


def _drop_readback():
    with open("/proc/thread-self/status", "rb") as stream:
        raw = stream.read(8192)
    assert authority._caps(raw, b"CapEff") == authority._caps(raw, b"CapPrm") == 0


def _trusted_connector(held, namespace, port):
    # The fixture's broker uses a fixed endpoint selected by the retained
    # helper; no guest process receives a namespace fd or a proxy listener.
    home = _ns(held, "self", "net")
    assert _status(_LIBC.setns, namespace, authority._NET) == 0
    try:
        stream = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    finally:
        assert _status(_LIBC.setns, home, authority._NET) == 0
    with stream:
        stream.settimeout(2)
        stream.connect(("127.0.0.1", port))
        stream.sendall(b"P")
        assert stream.recv(1) == b"Y"


def _fixture(root, *, require_guest_proc=False):
    with ExitStack() as held:
        project, home, daemon, guest_proc = (
            root / name for name in ("project", "home", "d", "proc")
        )
        for path in (project, home, daemon, guest_proc):
            path.mkdir()
        database = home / "oc-box-v2.db"
        with closing(sqlite3.connect(database)) as connection, connection:
            connection.executescript(
                "CREATE TABLE quiet (id TEXT); INSERT INTO quiet VALUES ('ses_fixture');"
            )
        before = database.read_bytes()

        def original_place():
            flags = authority._MNT | authority._NET | authority._PID
            assert _status(_LIBC.unshare, flags) == 0
            assert _mount_call(None, "/", None, _PRIVATE_REC) == 0
            _loopback()
            for path in (project, home):
                assert _mount_call(os.fsencode(path), path, None, 4096) == 0

        # The outer wrappers retain exact direct children and close their
        # owned pipes before wait. --kill-child is for this disposable fixture.
        original = _spawn(
            held,
            (
                "unshare",
                "--fork",
                "--kill-child",
                sys.executable,
                "-B",
                _THIS,
                "init",
                "original",
                str(guest_proc),
            ),
            prepare=original_place,
        )
        deadline = monotonic() + 7
        first = _read(original.stdout.fileno(), deadline)
        if require_guest_proc:
            assert first["proc_mount_errno"] == 0, "guest-scoped procfs unavailable"
        original_pid = int(
            Path(f"/proc/{original.pid}/task/{original.pid}/children").read_text()
        )
        original_task = os.pidfd_open(original_pid)
        held.callback(os.close, original_task)
        assert not select.select([original_task], [], [], 0)[0]
        init_pid = _ns(held, original_pid, "pid")
        original_mount = _ns(held, original_pid, "mnt")
        engine_pid, engine_user = _ns(held, "self", "pid"), _ns(held, "self", "user")
        original_project, original_home = (
            _stamp(Path(f"/proc/{original_pid}/root") / path.relative_to("/"))
            for path in (project, home)
        )
        assert original_project[:2] == _stamp(project)[:2]
        assert original_home[:2] == _stamp(home)[:2]
        assert original_project[2] != _stamp(project)[2]
        assert original_home[2] != _stamp(home)[2]
        original_cgroup = Path(f"/proc/{original_pid}/cgroup").read_bytes()
        assert original_cgroup.startswith(b"0::")

        def helper_place():
            # Enter only the original's mount namespace; do NOT enter its
            # PID or net namespace. Clone those from the engine side.
            assert _status(_LIBC.setns, original_mount, authority._MNT) == 0
            flags = authority._MNT | authority._NET | authority._PID
            assert _status(_LIBC.unshare, flags) == 0
            assert _mount_call(None, "/", None, _PRIVATE_REC) == 0
            _loopback()
            assert (
                _mount_call(b"tmpfs", daemon, b"tmpfs", _MOUNT_FLAGS, b"mode=0700") == 0
            )

        helper = _spawn(
            held,
            (
                "unshare",
                "--fork",
                "--kill-child",
                sys.executable,
                "-B",
                _THIS,
                "init",
                "helper",
                str(daemon / "s"),
                str(project),
                str(home),
            ),
            prepare=helper_place,
        )
        response = _read(helper.stdout.fileno(), deadline)
        helper_pid = response["helper_pid"]
        assert Path(f"/proc/{helper_pid}/cgroup").read_bytes() == original_cgroup
        assert os.path.samestat(
            os.stat(f"/proc/{original_pid}/ns/cgroup"),
            os.stat(f"/proc/{helper_pid}/ns/cgroup"),
        )
        assert helper_pid == int(
            Path(f"/proc/{helper.pid}/task/{helper.pid}/children").read_text()
        )
        assert response["uid"] == first["guest_euid"]
        assert response["project"][:2] == original_project[:2]
        assert response["home"][:2] == original_home[:2]
        assert response["project"][2] != original_project[2]
        assert response["home"][2] != original_home[2]
        for name in ("pid", "net", "mnt"):
            subject = _ns(held, helper_pid, name)
            opposite = _ns(held, original_pid, name)
            assert not authority._same(subject, opposite)
            issuer = authority._namespace_fd(held, subject, authority._OWNER)
            assert authority._same(issuer, engine_user)
        for target in (original_pid, helper_pid):
            assert authority._same(_ns(held, target, "user"), engine_user)
        helper_ns = _ns(held, helper_pid, "pid")
        for subject in (init_pid, helper_ns):
            parent = authority._namespace_fd(
                held, subject, authority._PARENT, authority._PID
            )
            assert authority._same(parent, engine_pid)
        assert _pid_in(init_pid, original_pid) == _pid_in(helper_ns, helper_pid) == 1
        assert (
            _pid_in(init_pid, helper_pid)
            == _pid_in(helper_ns, original_pid)
            == -errno.ESRCH
        )
        helper_task = os.pidfd_open(helper_pid)
        held.callback(os.close, helper_task)
        tasks = [original_task, helper_task]
        assert not select.select(tasks, [], [], 0)[0]
        for pid in (original_pid, helper_pid):
            assert os.path.samestat(
                os.stat(f"/proc/{pid}/exe"), os.stat(sys.executable)
            )
        assert authority._same(original_mount, _ns(held, original_pid, "mnt"))
        for path, stamp in zip(
            (project, home), (original_project, original_home), strict=True
        ):
            assert (
                _stamp(Path(f"/proc/{original_pid}/root") / path.relative_to("/"))
                == stamp
            )

        _trusted_connector(held, _ns(held, helper_pid, "net"), response["port"])
        original.stdin.write(json.dumps(response).encode() + b"\n")
        outcome = _read(original.stdout.fileno(), deadline)
        assert outcome["tcp"] == -errno.ECONNREFUSED
        assert outcome["unix"] == -errno.ENOENT
        assert outcome["proc_alias"] == 0, outcome
        helper.stdin.write(b"X")
        assert original.wait(timeout=4) == helper.wait(timeout=4) == 0
        assert set(select.select(tasks, [], [], 0)[0]) == set(tasks)
        for target in (original_pid, helper_pid):
            assert not Path(f"/proc/{target}").exists()
        assert not (daemon / "s").exists()
        assert database.read_bytes() == before
        _wire(
            {
                "fresh_procfs": first["proc_mount_errno"],
                "same_uid": True,
                "inherited_proc_alias_connects": outcome["proc_alias"] == 0,
                "cgroup_move_tested": False,
            }
        )


class SiblingPlacementTests(unittest.TestCase):
    def test_sibling_pid_translation_and_private_network_mount_boundaries(self):
        tool = shutil.which("unshare")
        if tool is None:
            self.skipTest("disposable Linux namespaces unavailable")
        prefix = (
            tool,
            "--user",
            "--map-root-user",
            "--mount",
            "--net",
            "--propagation",
            "private",
        )
        check = subprocess.run((*prefix, "/bin/true"), capture_output=True, timeout=4)
        if check.returncode != 0:
            self.skipTest("disposable Linux namespaces unavailable")
        with tempfile.TemporaryDirectory(prefix="studio-pid-siblings-") as root:
            result = subprocess.run(
                (*prefix, sys.executable, "-B", _THIS, "fixture", root),
                env=_ENV,
                capture_output=True,
                timeout=25,
            )
            self.assertEqual(
                result.returncode, 0, result.stderr.decode(errors="replace")
            )
        self.assertIn(
            json.loads(result.stdout)["fresh_procfs"], (0, errno.EACCES, errno.EPERM)
        )


if __name__ == "__main__":
    if sys.argv[1:2] in (["fixture"], ["require-guest-proc"]):
        _fixture(
            Path(sys.argv[2]), require_guest_proc=sys.argv[1] == "require-guest-proc"
        )
    elif sys.argv[1:2] == ["init"]:
        _init(*sys.argv[2:])
    else:
        unittest.main()
