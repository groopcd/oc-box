"""Disposable engine/guest topology and exec protection; no Podman operations."""

from contextlib import ExitStack
import ctypes
import errno
from hashlib import sha256
import json
import os
from pathlib import Path
import select
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
from time import monotonic
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from oc_box import web_studio_guest_terminal_authority as authority


_HERE = str(Path(__file__).resolve())
_ENV = {"PATH": os.defpath, "PYTHONPATH": str(Path(authority.__file__).parents[1])}
_LIBC = ctypes.CDLL(None, use_errno=True)
_TOPOLOGY_NAMES = ("user", "mnt", "pid", "net", "cgroup")
_CLOEXEC = os.O_RDONLY | os.O_CLOEXEC


def _status(action, *args):
    ctypes.set_errno(0)
    value = action(*args)
    return ctypes.get_errno() if value < 0 else 0


def _drop_caps():
    assert _status(_LIBC.prctl, 38, 1, 0, 0, 0) == 0
    header = (ctypes.c_uint32 * 2)(0x20080522, 0)
    empty = (ctypes.c_uint32 * 6)()
    assert _status(_LIBC.capset, ctypes.byref(header), ctypes.byref(empty)) == 0


def _ns(resources, pid, name):
    return authority._open(resources, f"/proc/{pid}/ns/{name}", _CLOEXEC)


def _target(resources, *, nested):
    flags = "--mount", "--pid", "--fork", "--kill-child", "--net", "--cgroup"
    user = ("--user", "--map-root-user") if nested else ()
    child = resources.enter_context(
        subprocess.Popen(
            (
                shutil.which("unshare"),
                *user,
                *flags,
                sys.executable,
                "-I",
                "-S",
                "-B",
                "-c",
                "import sys; "
                "print(next(row.strip() for row in open('/proc/thread-self/status') "
                "if row.startswith('Tgid:')), flush=True); "
                "sys.stdin.read(1)",
            ),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env={},
        )
    )

    def reap():
        child.stdin.close()
        try:
            assert child.wait(timeout=4) == 0
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait(timeout=2)
            raise

    resources.callback(reap)
    # Use the ready process's host-visible Tgid, never the unshare wrapper.
    assert select.select([child.stdout], [], [], 4)[0]
    prefix, pid = child.stdout.readline(80).split()
    assert prefix == b"Tgid:" and int(pid) > 1
    pid = int(pid)
    return {name: _ns(resources, pid, name) for name in _TOPOLOGY_NAMES}


def _try_enter(subject, *, mode):
    # A forked, disposable observer. Deliberately give it the test handles:
    # the kernel must enforce namespace entry even if a descriptor leaks.
    read, write = os.pipe()
    child = os.fork()
    if child == 0:
        os.close(read)
        try:
            if mode == "sibling":
                assert _status(_LIBC.unshare, authority._USER) == 0
                with open("/proc/self/uid_map", "w") as mapping:
                    mapping.write("0 0 1\n")
                try:
                    with ExitStack() as resources:
                        engine = _ns(resources, "self", "user")
                        authority._topology(engine, subject, monotonic() + 3)
                except (PermissionError, authority.TerminalAuthorityError):
                    pass
                else:
                    raise AssertionError("the issuer accepted a sibling-owned target")
            elif mode == "ordinary":
                _drop_caps()
            actual = {
                name: _status(_LIBC.setns, subject[name], authority._NAMESPACES[name])
                for name in ("mnt", "net", "pid")
            }
            os.write(write, json.dumps(actual).encode())
            os._exit(0)
        except BaseException:
            os._exit(1)
    os.close(write)
    with os.fdopen(read, "rb") as stream:
        answer = stream.read(256)
    assert os.waitpid(child, 0) == (child, 0)
    return json.loads(answer)


def _readability(active):
    # The observer has the same UID and no effective caps. Yama can deny
    # ptrace attachment while ordinary procfs read-mode authorization succeeds.
    result = {}
    for extra, flags in (
        ("root", os.O_PATH),
        ("fd/0", os.O_PATH),
        ("environ", os.O_RDONLY),
        ("ns/mnt", os.O_RDONLY),
    ):
        try:
            descriptor = os.open(f"/proc/{active}/{extra}", flags | os.O_CLOEXEC)
        except OSError as error:
            result[extra] = error.errno
        else:
            os.close(descriptor)
            result[extra] = 0
    return result


def _dumpable_fixture():
    for execute in (False, True):
        ready, report = os.pipe()
        wait, release = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.close(ready)
            os.close(release)
            try:
                assert _status(_LIBC.prctl, 4, 0, 0, 0, 0) == 0
                _drop_caps()
                if execute:
                    os.set_inheritable(report, True)
                    os.set_inheritable(wait, True)
                    os.execve(
                        sys.executable,
                        (
                            sys.executable,
                            "-I",
                            "-S",
                            "-B",
                            "-c",
                            "import os,sys; os.write(int(sys.argv[1]),b'R'); "
                            "os.read(int(sys.argv[2]),1)",
                            str(report),
                            str(wait),
                        ),
                        {},
                    )
                os.write(report, b"R")
                os.read(wait, 1)
                os._exit(0)
            except BaseException:
                os._exit(1)
        os.close(report)
        os.close(wait)
        try:
            assert os.read(ready, 1) == b"R"
            r, w = os.pipe()
            observer = os.fork()
            if observer == 0:
                os.close(r)
                try:
                    _drop_caps()
                    os.write(w, json.dumps(_readability(pid)).encode())
                    os._exit(0)
                except BaseException:
                    os._exit(1)
            os.close(w)
            with os.fdopen(r, "rb") as evidence:
                opened = json.loads(evidence.read(256))
            assert os.waitpid(observer, 0) == (observer, 0)
            assert set(opened.values()) == {0 if execute else errno.EACCES}, opened
        finally:
            os.close(ready)
            os.write(release, b"X")
            os.close(release)
            assert os.waitpid(pid, 0) == (pid, 0)


def _kernel_fixture():
    with ExitStack() as resources:
        engine = _ns(resources, "self", "user")
        authority._engine_status()
        shared = _target(resources, nested=False)
        descendant = _target(resources, nested=True)
        deadline = monotonic() + 6
        fit = authority._topology(engine, shared, deadline)
        assert fit.guest_shares_engine and fit.original_mount_owned_by_engine
        fit = authority._topology(engine, descendant, deadline)
        assert not fit.guest_shares_engine and not fit.original_mount_owned_by_engine

        for subject in (shared, descendant):
            assert set(_try_enter(subject, mode="engine").values()) == {0}
            assert set(_try_enter(subject, mode="ordinary").values()) == {errno.EPERM}
        assert set(_try_enter(descendant, mode="sibling").values()) == {errno.EPERM}
        try:
            authority._topology(engine, {**shared, "pid": shared["net"]}, deadline)
        except authority.TerminalAuthorityError:
            pass
        else:
            raise AssertionError("mis-typed namespace descriptor accepted")
        _dumpable_fixture()


class TerminalAuthorityTests(unittest.TestCase):
    def test_engine_uid_view_rechecks_same_host_pinned_init_bytes(self):
        binary = Path("/bin/sh").resolve()
        info = binary.stat()
        if (
            info.st_uid != 0
            or not (4 <= info.st_size <= authority.passive._INIT_LIMIT)
            or info.st_mode & (0o022 | stat.S_ISUID | stat.S_ISGID)
        ):
            self.skipTest("requires a synthetic small root-owned ELF")
        approved = authority.passive.CatatonitInit(
            authority.passive._init_stamp(info), sha256(binary.read_bytes()).hexdigest()
        )
        with (
            subprocess.Popen(
                ("/bin/sh",), executable=binary, stdin=subprocess.PIPE
            ) as process,
            ExitStack() as resources,
        ):
            pid = process.pid
            pidfd = os.pidfd_open(pid)
            resources.callback(os.close, pidfd)
            mapped = SimpleNamespace(
                **{
                    name: getattr(info, name)
                    for name in (
                        "st_dev",
                        "st_ino",
                        "st_mode",
                        "st_size",
                        "st_mtime_ns",
                        "st_ctime_ns",
                    )
                },
                st_uid=65534,
            )
            actual = os.fstat

            def stat_view(fd):
                row = actual(fd)
                return mapped if os.path.samestat(row, info) else row

            def read_proc(_directory, name):
                return (
                    f"NSpid:\t{pid}\t1\n".encode()
                    if name == "status"
                    else authority.passive._INIT
                )

            try:
                with (
                    patch.object(authority.os, "fstat", side_effect=stat_view),
                    patch.object(authority.os, "stat", return_value=mapped),
                    patch.object(
                        authority.passive, "_read_proc", side_effect=read_proc
                    ),
                    patch.object(authority.passive, "_catatonit_signalfd"),
                    patch.object(
                        authority.passive, "_catatonit_mask", return_value=True
                    ),
                ):
                    init = authority._MappedInit(
                        resources, pid, pidfd, approved, monotonic() + 4
                    )
                    init.current(deadline=monotonic() + 4)
                    wrong = authority.passive.CatatonitInit(approved.identity, "a" * 64)
                    with self.assertRaises(authority.TerminalAuthorityError):
                        authority._MappedInit(
                            resources, pid, pidfd, wrong, monotonic() + 4
                        )
            finally:
                process.stdin.close()

    def test_mount_clone_keeps_backing_and_refuses_propagation(self):
        identities = ((10, 11, 12), (20, 21, 22))
        mounts = authority.linux._mounts
        valid = b"8 3 0:4 / /proc rw,nosuid,nodev,noexec - proc proc rw\n"
        with (
            patch.object(authority, "_same", side_effect=lambda a, b: b - a == 10),
            patch.object(authority.prepared, "_mount", side_effect=lambda fd: fd),
        ):
            authority._guarded_mounts(*identities, mounts(valid))
            for flag in (b"shared:9", b"master:9", b"propagate_from:9"):
                changed = valid.replace(b" - ", b" " + flag + b" - ")
                with (
                    self.subTest(flag=flag),
                    self.assertRaises(authority.TerminalAuthorityError),
                ):
                    authority._guarded_mounts(*identities, mounts(changed))
            with self.assertRaises(authority.TerminalAuthorityError):
                authority._guarded_mounts(identities[0], (20, 21, 23), mounts(valid))

    def test_mount_readback_preserves_project_nested_in_home_only_at_exact_parent(self):
        paths = tuple(map(Path, ("/home/project", "/home")))
        root = b"8 3 0:4 / / rw - overlay overlay rw\n"
        home = b"9 8 0:5 /volume /home rw,nodev - ext4 /dev/fixture rw\n"
        project = b"10 9 0:5 /project /home/project rw,nodev - ext4 /dev/fixture rw\n"
        mounts = authority.linux._mounts
        with (
            ExitStack() as resources,
            patch.object(authority.linux, "_keep", side_effect=lambda _, fd: fd),
            patch.object(authority.linux, "_openat2", side_effect=(10, 9) * 2),
            patch.object(authority.prepared, "_mount", side_effect=lambda fd: fd),
        ):
            fds, flags = authority._root_mounts(
                resources, 8, mounts(root + home + project), paths, monotonic() + 4
            )
            self.assertEqual(fds, (8, 10, 9))
            self.assertEqual(
                flags, (frozenset({b"rw"}),) + (frozenset({b"rw", b"nodev"}),) * 2
            )
            with self.assertRaises(authority.linux.Refused):
                authority._root_mounts(
                    resources,
                    8,
                    mounts(root + home + project.replace(b"10 9", b"10 8")),
                    paths,
                    monotonic() + 4,
                )

    def test_placed_clone_preserves_all_mounts_and_effective_proc_masks(self):
        old = (
            b"20 9 0:7 / / rw shared:7 - overlay overlay rw\n"
            b"21 20 0:8 / /proc rw,nosuid,nodev,noexec - proc proc rw\n"
            b"22 21 0:8 /sys /proc/sys ro,nosuid,nodev,noexec - proc proc rw\n"
            b"23 20 0:9 / /dev rw,nosuid - tmpfs tmpfs rw\n"
            b"24 23 0:10 / /dev/pts rw,nosuid,noexec - devpts devpts rw,ptmxmode=0666\n"
            b"25 21 0:9 /null /proc/kcore rw,nosuid - tmpfs tmpfs rw\n"
        )
        new = (
            b"30 8 0:7 / / rw - overlay overlay rw\n"
            b"31 30 0:81 / /proc noexec,rw,nosuid,nodev - proc proc rw\n"
            b"32 31 0:81 /sys /proc/sys ro,nosuid,nodev,noexec - proc proc rw\n"
            b"33 30 0:9 / /dev rw,nosuid - tmpfs tmpfs rw\n"
            b"34 33 0:10 / /dev/pts rw,nosuid,noexec - devpts devpts ptmxmode=0666,rw\n"
            b"35 31 0:9 /null /proc/kcore rw,nosuid - tmpfs tmpfs rw\n"
        )
        fds = {
            b".": 20,
            b"proc": 21,
            b"proc/sys": 22,
            b"dev": 23,
            b"dev/pts": 24,
            b"proc/kcore": 25,
        }

        def open_path(root, path, flags, *, cross):
            self.assertTrue(cross)
            self.assertEqual(flags, os.O_PATH)
            return fds[path] + (10 if root == 2 else 0)

        mounts = authority.linux._mounts
        with (
            patch.object(authority.linux, "_openat2", side_effect=open_path) as lookup,
            patch.object(authority.linux, "_keep", side_effect=lambda _, fd: fd),
            patch.object(authority.prepared, "_mount", side_effect=lambda fd: fd),
            patch.object(
                authority, "_same", side_effect=lambda a, b: b == a + 10
            ) as same,
        ):

            def check(candidate):
                authority._unchanged_mount_view(
                    1, 2, mounts(old), mounts(candidate), monotonic() + 3
                )

            check(new)
            self.assertEqual(same.call_count, 4)
            check(new.replace(b"30 8 0:7", b"30 30 0:7"))
            for candidate in (
                new + b"36 30 0:9 / /alias rw,nosuid - tmpfs tmpfs rw\n",
                new.replace(b"30 8 0:7", b"30 34 0:7"),
                new.replace(b"35 31", b"35 30"),
                new.replace(b"32 31", b"32 21"),
                new.replace(b"/null /proc/kcore", b"/other /proc/kcore"),
                new.replace(b"0:10 / /dev/pts", b"0:11 / /dev/pts"),
                new.replace(b"ptmxmode=0666,rw", b"ptmxmode=0000,rw"),
                new.replace(b"ro,nosuid,nodev,noexec", b"rw,nosuid,nodev,noexec"),
                b"\n".join(
                    row for row in new.split(b"\n") if b"/proc/kcore" not in row
                ),
            ):
                with self.subTest(candidate=candidate), self.assertRaises(ValueError):
                    check(candidate)
            same.side_effect = lambda a, b: b == a + 10 and a != 25
            with self.assertRaises(authority.TerminalAuthorityError):
                check(new)
            same.side_effect = lambda a, b: b == a + 10
            lookup.side_effect = lambda root, path, flags, *, cross: (
                31
                if root == 2 and path == b"proc/sys"
                else open_path(root, path, flags, cross=cross)
            )
            with self.assertRaises(authority.TerminalAuthorityError):
                check(new)

    def test_original_readonly_readback_keeps_the_writable_sibling_baseline(self):
        baseline = (
            b"8 3 0:4 / / rw - overlay overlay rw\n"
            b"9 8 0:5 /volume /home rw,nodev - ext4 /dev/fixture rw\n"
            b"10 9 0:5 /project /home/project rw,nodev - ext4 /dev/fixture rw\n"
            b"11 8 0:6 / /tmp rw,nosuid - tmpfs tmpfs rw\n"
            b"12 8 0:7 / /proc rw,nosuid,nodev,noexec - proc proc rw\n"
        )
        readonly = baseline.replace(b" rw - overlay", b" ro - overlay").replace(
            b" rw,nodev - ext4", b" ro,nodev - ext4"
        )
        sibling = (
            b"18 3 0:4 / / rw - overlay overlay rw\n"
            b"19 18 0:5 /volume /home rw,nodev - ext4 /dev/fixture rw\n"
            b"20 19 0:5 /project /home/project rw,nodev - ext4 /dev/fixture rw\n"
            b"21 18 0:6 / /tmp rw,nosuid - tmpfs tmpfs rw\n"
            b"22 18 0:17 / /proc rw,nosuid,nodev,noexec - proc proc rw\n"
        )
        originals = {b".": 8, b"home": 9, b"home/project": 10, b"tmp": 11, b"proc": 12}
        mounts = authority.linux._mounts
        for change in (
            "exact",
            "partial",
            "superblock",
            "mount-id",
            "parent",
            "new-mount",
            "flags",
            "sibling-flags",
            "sibling-backing",
            "resumed",
            "expired",
            "interrupt",
        ):
            with self.subTest(change=change), ExitStack() as patches:

                def mock(name, **kwargs):
                    return patches.enter_context(
                        patch.object(authority, name, **kwargs)
                    )

                def table(task):
                    return mounts(current if task == 40 else placed)

                def open_target(root, path, flags, *, cross):
                    self.assertTrue(cross)
                    return originals[path] + (10 if root == 18 else 0)

                def get_access(fd):
                    return SimpleNamespace(
                        f_flag=os.ST_RDONLY if fd in readonly_fds else 0
                    )

                def waitid(_kind, _pidfd, _options):
                    return SimpleNamespace(
                        si_pid=42, si_code=os.CLD_STOPPED, si_status=signal.SIGSTOP
                    )

                def check_engine(expected, *, deadline):
                    self.assertGreater(deadline, monotonic())
                    authority._require(expected == mounts(current))

                def budget(_deadline):
                    if expired:
                        raise authority.TerminalAuthorityError()

                def child_current():
                    if interrupted:
                        raise KeyboardInterrupt

                def child_status(*_):
                    nonlocal status_reads, expired
                    status_reads += 1
                    if change == "expired" and status_reads == 4:
                        expired = True  # The final parked check finished after cutoff.
                    return (
                        b"State:\tS (sleeping)\n"
                        if running
                        else b"State:\tT (stopped)\n"
                    )

                current, placed = baseline, sibling
                readonly_fds = set()
                running = expired = interrupted = False
                status_reads = 0
                engine = object.__new__(authority._EnginePlacement)
                engine._fit = authority.UserNamespaceFit(True, True)
                engine._root = 8
                engine._original_mounts = original = mounts(baseline)
                engine._init = SimpleNamespace(_directory=40, _pid=41)
                engine._namespaces = {"pid": 50}
                engine._group_path, engine._cgroup_root, engine._cgroup = (
                    "/fixture",
                    51,
                    52,
                )
                placement = object.__new__(authority._SiblingPlacement)
                placement._engine = engine
                placement._paths = tuple(map(Path, ("/home/project", "/home")))
                placement._task, placement._pid, placement._pidfd = 43, 42, 44
                engine._check_mounts = check_engine
                placement._child_current = child_current
                placement._live = True
                namespaces = {
                    name: i for i, name in enumerate(authority._NAMESPACES, 60)
                }
                placement._baseline = (namespaces, (18, 20, 19), 22, mounts(sibling))
                mock("_mount_table", side_effect=table)
                mock(
                    "_open",
                    side_effect=lambda _, name, *_args: (
                        18 if name == "root" else namespaces[name[3:]]
                    ),
                )
                mock("_kind")
                mock("_sibling_namespaces")
                mock("_group", return_value="/fixture")
                mock("_group_directory", return_value=52)
                mock("_private_proc", side_effect=lambda _, root, *_args: root + 4)
                mock("_excludes_pid")
                mock("_require_cgroup_members")
                mock("_budget", side_effect=budget)
                mock(
                    "_same",
                    side_effect=lambda a, b: a == b or (8 <= a <= 11 and b == a + 10),
                )
                patches.enter_context(
                    patch.object(authority.linux, "_openat2", side_effect=open_target)
                )
                patches.enter_context(
                    patch.object(authority.linux, "_keep", side_effect=lambda _, fd: fd)
                )
                patches.enter_context(
                    patch.object(
                        authority.prepared, "_mount", side_effect=lambda fd: fd
                    )
                )
                patches.enter_context(
                    patch.object(
                        authority.passive,
                        "_read_proc",
                        side_effect=child_status,
                    )
                )
                patches.enter_context(
                    patch.object(authority.os, "waitid", side_effect=waitid)
                )
                patches.enter_context(
                    patch.object(authority.os, "fstatvfs", side_effect=get_access)
                )

                with authority.pin_original_readonly_mounts(
                    placement, deadline=monotonic() + 5
                ) as evidence:
                    current = readonly
                    readonly_fds.update((8, 9, 10))
                    if change == "partial":
                        current = current.replace(
                            b"/home/project ro,", b"/home/project rw,"
                        )
                    elif change == "superblock":
                        current = current.replace(
                            b"/dev/fixture rw", b"/dev/fixture ro"
                        )
                    elif change == "mount-id":
                        current = current.replace(b"10 9 0:5", b"13 9 0:5")
                    elif change == "parent":
                        current = current.replace(b"10 9 0:5", b"10 8 0:5")
                    elif change == "new-mount":
                        current += b"13 9 0:5 / /home/alias rw - ext4 /dev/fixture rw\n"
                    elif change == "flags":
                        readonly_fds.remove(9)
                    elif change == "sibling-flags":
                        readonly_fds.add(19)
                    elif change == "sibling-backing":
                        placed = placed.replace(b"0:5 /volume", b"0:13 /volume")
                    elif change == "resumed":
                        running = True
                    elif change == "interrupt":
                        interrupted = True

                    if change == "exact":
                        self.assertIs(
                            evidence.check(deadline=monotonic() + 5), evidence
                        )
                        with self.assertRaises(authority.TerminalAuthorityError):
                            placement.check(deadline=monotonic() + 5)
                    else:
                        error = (
                            KeyboardInterrupt
                            if change == "interrupt"
                            else authority.TerminalAuthorityError
                        )
                        with self.assertRaises(error):
                            evidence.check(deadline=monotonic() + 5)
                        current = readonly
                        placed = sibling
                        readonly_fds = {8, 9, 10}
                        running = expired = interrupted = False
                        with self.assertRaises(authority.TerminalAuthorityError):
                            evidence.check(deadline=monotonic() + 5)
                    self.assertIs(engine._original_mounts, original)
                with self.assertRaises(authority.TerminalAuthorityError):
                    evidence.check(deadline=monotonic() + 5)
                current = baseline
                readonly_fds.clear()
                placement._live = True
                placement.check(deadline=monotonic() + 5)
                with self.assertRaises(authority.TerminalAuthorityError):
                    with authority.pin_original_readonly_mounts(
                        placement, deadline=monotonic() + 5
                    ):
                        self.fail("A second transition was admitted")

    def test_procfs_readback_refuses_ancestor_aliases_and_unexpected_subtrees(self):
        root = b"8 3 0:4 / /proc rw,nosuid,nodev,noexec - proc proc rw\n"
        masked = b"9 8 0:4 /sys /proc/sys ro,nosuid,nodev,noexec - proc proc rw\n"
        mounts = authority.linux._mounts
        self.assertEqual(authority._proc_mounts(mounts(root + masked)), 8)
        for raw in (
            root.replace(b"/ /proc", b"/1 /proc"),
            root.replace(b",noexec", b""),
            root + masked.replace(b"/proc/sys", b"/mnt/proc-alias"),
            root + masked.replace(b"/sys ", b"/1/environ "),
            root + masked.replace(b"0:4", b"0:7"),
            root + masked.replace(b" ro,", b" rw,"),
            root + b"9 8 0:7 / /proc rw,nosuid,nodev,noexec - proc proc rw\n",
            root + b"9 8 0:7 / /proc/1/ns ro - tmpfs tmpfs ro\n",
        ):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                authority._proc_mounts(mounts(raw))

    def test_process_namespace_not_a_pathname_or_numeric_pid(self):
        try:
            os.readlink("/proc/1/ns/pid")
        except PermissionError:
            self.skipTest("requires readable /proc/1/ns/pid")
        with ExitStack() as resources:
            root = authority._open(resources, "/", authority._DIR)
            process = authority._open(resources, "/proc/self", os.O_DIRECTORY)
            own = _ns(resources, "self", "pid")
            table = authority._mount_table(process)
            proc = authority._private_proc(resources, root, own, table)
            authority._excludes_pid(proc, os.getpid(), own)
            net = _ns(resources, "self", "net")
            with self.assertRaises(authority.TerminalAuthorityError):
                authority._private_proc(resources, root, net, table)
            with self.assertRaises(authority.TerminalAuthorityError):
                authority._excludes_pid(proc, os.getpid(), net)

    def test_pidfd_readback_rejects_a_different_live_direct_child(self):
        with (
            subprocess.Popen(("/bin/cat",), stdin=subprocess.PIPE) as first,
            subprocess.Popen(("/bin/cat",), stdin=subprocess.PIPE) as second,
            ExitStack() as resources,
        ):
            child = object.__new__(authority._SiblingPlacement)
            child._live = True
            child._watch = select.poll()
            child._owner = os.getpid(), authority.current_thread()
            child._pid = first.pid
            child._pidfd = os.pidfd_open(second.pid)
            resources.callback(os.close, child._pidfd)
            child._watch.register(child._pidfd, select.POLLIN)
            try:
                with self.assertRaises(authority.TerminalAuthorityError):
                    child._child_current()
                child._pid = second.pid
                child._child_current()
            finally:
                first.stdin.close()
                second.stdin.close()

    def test_cgroup_readback_proves_both_exact_members_and_refuses_other_files(self):
        with tempfile.TemporaryDirectory() as work, ExitStack() as resources:
            root = Path(work)
            directory = authority._open(resources, root, authority._DIR)
            procs = root / "cgroup.procs"
            for raw in (
                b"21\n123\n245\n",
                b"21\n123\n",
                b"21\n123\n245",
                b"21\n\n245\n",
            ):
                procs.write_bytes(raw)
                if raw == b"21\n123\n245\n":
                    authority._require_cgroup_members(directory, (123, 245))
                else:
                    with (
                        self.subTest(raw=raw),
                        self.assertRaises(authority.TerminalAuthorityError),
                    ):
                        authority._require_cgroup_members(directory, (123, 245))
            procs.rename(root / "other")
            procs.symlink_to("other")
            with self.assertRaises(OSError):
                authority._require_cgroup_members(directory, (123, 245))

    def test_kernel_engine_entry_and_procfs_cred_exposure(self):
        tool = shutil.which("unshare")
        if tool is None:
            self.skipTest("disposable user namespaces are unavailable")
        prefix = (
            tool,
            "--user",
            "--map-root-user",
            "--mount",
            "--propagation",
            "private",
        )
        probe = subprocess.run(
            (*prefix, sys.executable, "-I", "-S", "-B", "-c", "pass"),
            capture_output=True,
            timeout=5,
        )
        if probe.returncode != 0:
            self.skipTest("disposable user namespaces are unavailable")
        result = subprocess.run(
            (*prefix, sys.executable, "-B", _HERE, "kernel-fixture"),
            env=_ENV,
            capture_output=True,
            timeout=20,
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))

    def test_private_or_ambiguous_cgroup_paths_and_wrong_fs_refuse(self):
        with patch.object(
            authority.passive,
            "_read_proc",
            return_value=b"0::/user.slice/libpod-fixture.scope\n",
        ):
            self.assertEqual(
                authority._group(-1), Path("/user.slice/libpod-fixture.scope")
            )
        for data in (
            b"0::/\n",
            b"0::/workspace/../other\n",
            b"0:://workspace\n",
            b"0::/workspace\n1:cpu:/workspace\n",
            b"0::/workspace/../.\n",
        ):
            with (
                self.subTest(data=data),
                patch.object(authority.passive, "_read_proc", return_value=data),
            ):
                with self.assertRaises(authority.TerminalAuthorityError):
                    authority._group(-1)
        with tempfile.TemporaryDirectory() as unrelated:
            fd = os.open(unrelated, os.O_DIRECTORY | os.O_CLOEXEC)
            try:
                with self.assertRaises(authority.TerminalAuthorityError):
                    authority._cgroupfs(fd)
            finally:
                os.close(fd)

    def test_engine_placement_never_adopts_an_unpinned_init_or_plain_directory(self):
        with self.assertRaises(authority.TerminalAuthorityError):
            with authority.pin_engine_placement(object(), 3, deadline=monotonic() + 3):
                self.fail("unverified init was admitted")

        init = object.__new__(authority.passive._Init)
        init._approved_init = authority.passive.CatatonitInit((), "synthetic")
        with tempfile.TemporaryDirectory() as unrelated, ExitStack() as stack:
            fd = authority._open(stack, unrelated, os.O_DIRECTORY | os.O_CLOEXEC)
            init._directory = authority._open(stack, "/proc/self", os.O_DIRECTORY)
            for target, substitute in (
                (authority, "_engine_status"),
                (authority, "_topology"),
                (authority, "_group"),
                (authority.passive._Init, "current"),
            ):
                stack.enter_context(patch.object(target, substitute))
            with self.assertRaises(authority.TerminalAuthorityError):
                with authority.pin_engine_placement(init, fd, deadline=monotonic() + 3):
                    self.fail("a plain directory was adopted as the delegated cgroup")


if __name__ == "__main__":
    if sys.argv[1:] == ["kernel-fixture"]:
        _kernel_fixture()
    else:
        unittest.main()
