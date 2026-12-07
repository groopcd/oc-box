"""Disposable engine/guest topology and exec protection; no Podman operations."""

from contextlib import ExitStack
import ctypes
import errno
import json
import os
from pathlib import Path
import select
import shutil
import subprocess
import sys
import tempfile
from time import monotonic
import unittest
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
