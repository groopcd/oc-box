"""Kernel tests for unserved Studio shell mounts and the first-exec FD cut."""

from contextlib import closing, contextmanager, ExitStack
import ctypes
import errno
import fcntl
from hashlib import sha256
import os
from pathlib import Path
import resource
import select
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import termios
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from oc_box import private_memory, studio_terminal_first_exec as first_exec
from oc_box import studio_terminal_shell_view as view
from oc_box import web_studio_guest_prepared_profile as prepared


_THIS = str(Path(__file__).resolve())
_ENV = {"PATH": os.defpath, "PYTHONPATH": str(Path(view.__file__).parents[1])}
_TARGETS = (
    "usr/bin/bash",
    "usr/lib/x86_64-linux-gnu",
    "usr/lib64",
    "etc/ld.so.cache",
    "etc/inputrc",
)
_STORE = ".local/share/opencode"
_DB = _STORE + "/oc-box-v2.db"


@contextmanager
def _stage(contents, profile, *, stock, shared=False):
    with ExitStack() as stack:
        inventory = first_exec._REVIEWED
        sources_type, pin = first_exec.BashELFFds, first_exec.pin_bash_elfs
        if shared:
            inventory += first_exec._SHARED_LIBRARIES + first_exec._SHARED_PROGRAMS
            sources_type, pin = first_exec.SharedELFFds, first_exec.pin_shared_elfs
        if not stock:
            assert not shared
            inventory = tuple(
                (len(raw), mode, sha256(raw).hexdigest())
                for raw, (_, mode, _) in zip(contents, inventory, strict=True)
            )
            stack.enter_context(patch.object(first_exec, "_REVIEWED", inventory))
        descriptors = []
        for raw, (_, mode, _) in zip(contents, inventory, strict=True):
            writer = private_memory.create("studio-test-elf", allow_sealing=True)
            try:
                pending = memoryview(raw)
                while pending:
                    sent = os.write(writer, pending)
                    assert sent > 0
                    pending = pending[sent:]
                os.fchmod(writer, mode)
                private_memory.seal(writer)
                fd = os.open(f"/proc/self/fd/{writer}", os.O_RDONLY | os.O_CLOEXEC)
                stack.callback(os.close, fd)
                descriptors.append(fd)
            finally:
                os.close(writer)
        pinned = stack.enter_context(
            pin(sources_type(*descriptors), deadline=monotonic() + 10)
        )
        staged = stack.enter_context(
            view.stage_shell_view(pinned, profile, deadline=monotonic() + 10)
        )
        yield staged


def _mount_clone(call, source, target):
    target_fd = os.open(target, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        call(429, source, b"", target_fd, b"", 0x04 | 0x40)  # both empty paths
    finally:
        os.close(target_fd)
    assert os.path.samestat(os.fstat(source), target.stat())


def _unmount(target):
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.umount2(os.fsencode(target), 0) != 0:
        raise OSError(ctypes.get_errno(), "synthetic mount release failed")


def _mount_original(call, backing, destination):
    source = call(428, -100, os.fsencode(backing), 1 | os.O_CLOEXEC)
    try:
        _mount_clone(call, source, destination)
    finally:
        os.close(source)


def _maps(pid):
    with open(f"/proc/{pid}/maps", "rb") as stream:
        raw = stream.read(65537)
    assert len(raw) <= 65536
    mapped = set()
    for line in raw.splitlines():
        _, mode, _, device, inode, *label = line.split(maxsplit=5)
        if b"x" in mode and label not in ([b"[vdso]"], [b"[vsyscall]"]):
            major, minor = (int(part, 16) for part in device.split(b":"))
            mapped.add((os.makedev(major, minor), int(inode)))
    return mapped


def _seal_on_pty(control):
    os.setsid()
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)
    assert os.get_inheritable(control)
    view.seal_shell_exec_fds()
    assert not os.get_inheritable(control)


def _shell(root, staged):
    master, slave = os.openpty()
    inherited, unused = socket.socketpair()
    with inherited, unused:
        control = inherited.fileno()
        inode = os.fstat(control)

        def place():
            _seal_on_pty(control)
            os.chroot(root)
            os.chdir("/project")

        try:
            with subprocess.Popen(
                ("/usr/bin/bash", "--noprofile", "--norc", "-i"),
                stdin=slave,
                stdout=slave,
                stderr=slave,
                preexec_fn=place,
                pass_fds=(control,),
                env={
                    "HOME": "/home",
                    "INPUTRC": "/etc/inputrc",
                    "LANG": "C",
                    "PATH": "/usr/bin",
                    "PS1": "",
                    "PS2": "",
                    "TERM": "dumb",
                },
            ) as child:
                try:
                    os.write(master, b"printf 'STUDIO_READY\\n'; read -r input; exit\n")
                    data = bytearray()
                    deadline = monotonic() + 5
                    while b"STUDIO_READY\r\n" not in data:
                        left = deadline - monotonic()
                        assert 0 < left and select.select([master], [], [], left)[0]
                        data.extend(os.read(master, 1024))
                        assert len(data) <= 8192
                    assert b"STARTUP_CANARY_RAN" not in data
                    proc = Path(f"/proc/{child.pid}")
                    assert os.path.samestat((proc / "root").stat(), root.stat())
                    assert os.path.samestat(
                        (proc / "cwd").stat(), (root / "project").stat()
                    )
                    assert os.path.samestat(
                        (proc / "exe").stat(), (root / view._ELF[0]).stat()
                    )
                    identities = {
                        (info.st_dev, info.st_ino)
                        for info in ((root / name).stat() for name in view._ELF)
                    }
                    assert len(identities) == 4 and _maps(child.pid) == identities
                    assert all(
                        not os.path.samestat(item.stat(), inode)
                        for item in (proc / "fd").iterdir()
                    )
                    # The test supervises a chrooted synthetic PTY from
                    # outside that chroot. Run the exact process readback;
                    # production also requires the supervisor's root view.
                    from oc_box.web_studio_guest_terminal_exit import _Process

                    previous = staged._root, staged._root_mount, staged._profile
                    with ExitStack() as held:
                        shell = _Process(held, child.pid)
                        root_fd = view._open(held, root, view._PATH_DIR)
                        staged._root = root_fd
                        staged._root_mount = prepared._mount(root_fd)
                        original = staged._profile
                        staged._profile = SimpleNamespace(
                            cwd=original.cwd,
                            _mounts=original._mounts,
                            _paths=("/project", "/home"),
                        )
                        try:
                            view._check_shell_process(shell, staged, monotonic() + 4)
                        finally:
                            staged._root, staged._root_mount, staged._profile = previous
                    os.write(master, b"line\n")
                    assert child.wait(timeout=5) == 0
                finally:
                    if child.poll() is None:
                        child.kill()
                        child.wait(timeout=3)
        finally:
            os.close(slave)
            os.close(master)


def _shared_loads(root, staged):
    # The stock-artifact mode runs only in a disposable PID/net namespace.
    # Stock code gets the synthetic chroot, a clean env, stdio and no caps.
    assert os.getpid() == 1 and socket.if_nameindex() == [(1, "lo")]
    assert all(not (root / name).exists() for name in ("proc", "sys", "dev"))
    (root / "programs").mkdir()
    library = "/lib/x86_64-linux-gnu/"
    native = (
        "libc.so.6",
        "ld-linux-x86-64.so.2",
        "libpthread.so.0",
        "libdl.so.2",
        "libm.so.6",
    )
    daemon = native[:-1] + ("librt.so.1", "libutil.so.1")

    sources = staged._sources.recheck(deadline=monotonic() + 10)
    with ExitStack() as pins:
        target = view._open(pins, root, view._PATH_DIR)
        view._copy_elf(
            target,
            "programs/native",
            sources.native,
            first_exec._SHARED_PROGRAMS[0],
            monotonic() + 10,
        )
    daemon_path = "/" + view._DAEMON
    daemon_file = root / view._DAEMON
    assert daemon_file.read_bytes() == os.pread(
        sources.daemon, daemon_file.stat().st_size, 0
    )
    assert os.statvfs(daemon_file).f_flag & os.ST_RDONLY

    def confine():
        os.chroot(root)
        os.chdir("/project")
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        libc = ctypes.CDLL(None, use_errno=True)
        assert libc.prctl(38, 1, 0, 0, 0) == 0
        for bit in range(64):
            bound = libc.prctl(23, bit, 0, 0, 0)
            if bound == 1:
                assert libc.prctl(24, bit, 0, 0, 0) == 0
            else:
                assert bound == 0 or ctypes.get_errno() == errno.EINVAL
        header = (ctypes.c_uint32 * 2)(0x20080522, 0)
        caps = (ctypes.c_uint32 * 6)()
        assert libc.capset(ctypes.byref(header), ctypes.byref(caps)) == 0

    def run(*argv):
        result = subprocess.run(
            argv,
            preexec_fn=confine,
            capture_output=True,
            stdin=subprocess.DEVNULL,
            env={},
            timeout=7,
        )
        assert result.returncode == 0 and not result.stderr, (
            argv,
            result.returncode,
            result.stderr[:500],
        )
        assert len(result.stdout) <= 4096
        return result.stdout

    for binary, expected in (
        ("/usr/bin/bash", ("libc.so.6", "ld-linux-x86-64.so.2", "libtinfo.so.6")),
        ("/programs/native", native),
        (daemon_path, daemon),
    ):
        output = run("/lib64/ld-linux-x86-64.so.2", "--list", binary).decode("ascii")
        paths = {}
        for line in output.splitlines():
            name, sep, path = line.strip().partition(" => ")
            if sep:
                paths[name] = path.split()[0]
            elif name.startswith("/lib64/ld-linux-x86-64.so.2 "):
                paths["ld-linux-x86-64.so.2"] = name.split()[0]
            else:
                assert name.startswith("linux-vdso.so.1 "), name
        assert set(paths) == set(expected), paths
        for name, path in paths.items():
            allowed = (library + name, "/usr" + library + name)
            if name == "ld-linux-x86-64.so.2":
                allowed += ("/lib64/ld-linux-x86-64.so.2",)
            assert path in allowed, path
    # The loader's --list is the native check here. Bun's actual startup
    # aborted in this minimal root, which has no usable private procfs.
    assert run("/usr/bin/bash", "--version").startswith(b"GNU bash, version 5.2.15")
    assert run(daemon_path, "--version").startswith(b"opencode-pty ")


def _root_view(call, guest, contents, *, stock, shared=False):
    project, home = guest / "project", guest / "home"
    os.chdir(project)
    open_view = view._open

    def selected_root(resources, name, flags, directory=None):
        # The disposable coordinator keeps procfs available outside the
        # chroot. Stage only from the synthetic root which will be used
        # inside it; other descriptor reads use the real implementation.
        if name == "/" and directory is None:
            name = guest
        return open_view(resources, name, flags, directory)

    with (
        patch.object(view, "_open", selected_root),
        prepared.pin(
            str(project), str(home), guest=True, deadline=monotonic() + 10
        ) as profile,
    ):
        etc = (guest / "etc").stat()
        with (
            _stage(contents, profile, stock=stock, shared=shared) as staged,
        ):
            with (
                ExitStack() as placed,
                staged.clone_mounts(deadline=monotonic() + 10) as sources,
            ):
                for relative, source in zip(_TARGETS, sources, strict=True):
                    target = guest / relative
                    _mount_clone(call, source, target)
                    placed.callback(_unmount, target)
                    assert os.statvfs(target).f_flag & os.ST_RDONLY
                    assert not os.get_inheritable(source)
                profile.check(monotonic() + 5)
                paths = view._SHARED_ELF if shared else view._ELF
                for relative, expected in zip(
                    paths, contents[: len(paths)], strict=True
                ):
                    assert (guest / relative).read_bytes() == expected
                assert not (guest / "etc/ld.so.preload").exists()
                assert (guest / "etc/ld.so.cache").read_bytes() == b""
                assert os.statvfs(guest / "etc/ld.so.cache").f_flag & os.ST_NOEXEC
                assert os.path.samestat(etc, (guest / "etc").stat())
                assert (guest / "etc/original").read_bytes() == b"unchanged"
                assert (guest / "usr/lib/original").read_bytes() == b"unchanged"
                assert (guest / "etc/inputrc").read_bytes() == b""
                assert os.statvfs(guest / "etc/inputrc").f_flag & os.ST_NOEXEC
                for name in ("ld.so.preload", "opencode"):
                    canary = guest / "etc" / name
                    canary.symlink_to("missing")
                    with ExitStack() as pins:
                        target = view._open(pins, guest / "etc", view._PATH_DIR)
                        try:
                            staged._check_config(target)
                        except (OSError, view.ShellViewError):
                            pass
                        else:
                            raise AssertionError("original policy was masked")
                        finally:
                            canary.unlink()
                try:
                    writer = os.open(guest / view._ELF[0], os.O_WRONLY)
                except OSError as error:
                    assert error.errno == errno.EROFS
                else:
                    os.close(writer)
                    raise AssertionError("staged ELF remained writable")
                with closing(
                    sqlite3.connect(f"file:{home}/{_DB}?mode=ro", uri=True)
                ) as live:
                    assert live.execute("SELECT root FROM retained").fetchall() == [
                        ("ses_fixture",)
                    ]
                if shared:
                    _shared_loads(guest, staged)
                elif stock:
                    _shell(guest, staged)
            with ExitStack() as changed:
                beneath_library = guest / view._LIB / "foreign"
                beneath_library.mkdir()
                _mount_original(call, beneath_library, beneath_library)
                changed.callback(_unmount, beneath_library)
                try:
                    staged._original_mounts(monotonic() + 5)
                except view.ShellViewError:
                    pass
                else:
                    raise AssertionError("would have hidden an original library mount")
            # An alias of the same directory on another mount is not the
            # adopted home, even though it has identical data and inode.
            with ExitStack() as changed:
                destination = home
                _mount_original(call, destination, destination)
                changed.callback(_unmount, destination)
                assert os.path.samestat(destination.stat(), os.fstat(profile.home))
                try:
                    with staged.clone_mounts(deadline=monotonic() + 5):
                        raise AssertionError("replacement home mount was admitted")
                except view.ShellViewError:
                    pass
        profile.check(monotonic() + 5)


def _placement(root, artifacts):
    shared = len(artifacts) == len(first_exec.SharedELFFds._fields)
    contents = (
        tuple(Path(path).read_bytes() for path in artifacts)
        if artifacts
        else (b"bash", b"loader", b"libtinfo", b"libc")
    )
    root = Path(root)
    guest = root / "guest"
    backing = root / "backing"
    for path in (
        guest / "usr/bin",
        guest / "usr/lib/x86_64-linux-gnu",
        guest / "usr/lib64",
        guest / "etc",
        guest / "project",
        guest / "home",
        backing / "project",
        backing / "home",
    ):
        path.mkdir(parents=True, exist_ok=True)
    (guest / "lib").symlink_to("usr/lib")
    (guest / "lib64").symlink_to("usr/lib64")
    (guest / "usr/bin/bash").write_bytes(b"original-bash")
    (guest / "usr/bin/bash").chmod(0o755)
    (guest / "etc/ld.so.cache").write_bytes(b"unapproved-cache")
    (guest / "etc/inputrc").write_bytes(b"original-inputrc")
    (guest / "etc/original").write_bytes(b"unchanged")
    (guest / "usr/lib/original").write_bytes(b"unchanged")
    (guest / "usr/lib/x86_64-linux-gnu/libtinfo.so.6").write_bytes(
        b"unapproved-library"
    )
    for name in (".config/opencode", _STORE, ".local/state", ".cache"):
        (backing / "home" / name).mkdir(parents=True)
    (backing / "home/.config/opencode/oc-box-profile.json").write_text("{}")
    for name in (".bashrc", ".bash_profile", ".profile"):
        (backing / "home" / name).write_text("printf 'STARTUP_CANARY_RAN\\n'\n")
    stored = backing / "home" / _DB
    with closing(sqlite3.connect(stored)) as database, database:
        database.execute("CREATE TABLE retained (root TEXT)")
        database.execute("INSERT INTO retained VALUES ('ses_fixture')")
    before = stored.read_bytes()
    call = view._kernel()
    with ExitStack() as original:
        for name in ("home", "project"):
            _mount_original(call, backing / name, guest / name)
            original.callback(_unmount, guest / name)
        root_stamp = guest.stat()
        previous = os.open(".", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            _root_view(call, guest, contents, stock=bool(artifacts), shared=shared)
        finally:
            os.fchdir(previous)
            os.close(previous)
        assert os.path.samestat(guest.stat(), root_stamp)
        assert stored.read_bytes() == before
        assert (guest / "usr/bin/bash").read_bytes() == b"original-bash"
        assert not (guest / "etc/ld.so.preload").exists()
        assert (guest / "etc/ld.so.cache").read_bytes() == b"unapproved-cache"
        assert (guest / "etc/inputrc").read_bytes() == b"original-inputrc"
        assert (
            guest / "usr/lib/x86_64-linux-gnu/libtinfo.so.6"
        ).read_bytes() == b"unapproved-library"


class StudioShellViewTests(unittest.TestCase):
    def test_bun_cache_mount_requires_one_private_readonly_tmpfs_superblock(self):
        path = view._BUN_CACHE_PATH.encode()
        root = b"20 10 0:81 / / rw - tmpfs tmpfs rw\n"
        expected = b"41 20 0:82 / " + path + b" ro,nosuid,nodev - tmpfs tmpfs ro\n"
        parse = view.authority.linux._mounts
        self.assertEqual(
            view._private_bun_mount(parse(root + expected), root_mount=20), 41
        )
        alias = b"42 20 0:82 / /tmp/alias rw - tmpfs tmpfs ro\n"
        child = b"42 41 0:83 / " + path + b"/sub ro - tmpfs tmpfs ro\n"
        run = b"42 20 0:83 / /run rw - tmpfs tmpfs rw\n"
        for rows in (
            expected.replace(b"tmpfs tmpfs ro", b"tmpfs tmpfs rw"),
            expected.replace(b"nodev - ", b"nodev shared:5 - "),
            expected.replace(b"0:82 / ", b"0:82 /sub "),
            expected.replace(b"41 20 ", b"41 42 "),
            expected + alias,
            expected + child,
            expected + run,
        ):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                view._private_bun_mount(parse(root + rows), root_mount=20)

    def test_bun_cache_mapping_is_the_exact_inode_without_a_writable_code_mapping(self):
        cache = object.__new__(view._BunCache)
        cache._name = ".bun-fixture.so"
        cache._member = (os.makedev(0, 82), 40)
        cache._current = lambda deadline: None
        sibling = object.__new__(view.terminal_sibling._LocalSibling)
        with ExitStack() as held:
            root = Path(held.enter_context(tempfile.TemporaryDirectory()))
            (root / "10").mkdir()
            sibling._proc = view._open(held, root, view._PATH_DIR)
            path = f"{view._BUN_CACHE_PATH}/{cache._name}".encode()
            exact = b"1000-2000 r-xp 00000000 00:52 40 " + path + b"\n"
            deadline = monotonic() + 5
            for raw, allowed in (
                (exact, True),
                (exact.replace(b" 40 ", b" 41 "), False),
                (exact.replace(b"r-xp", b"rwxp"), False),
                (exact.replace(path, b"/other/library.so"), False),
            ):
                with (
                    self.subTest(raw=raw),
                    patch.object(view, "_shell_file", return_value=raw),
                ):
                    if allowed:
                        cache.check_loaded(10, sibling, deadline=deadline)
                    else:
                        with self.assertRaises(view.ShellViewError):
                            cache.check_loaded(10, sibling, deadline=deadline)

    def test_bun_cache_copies_the_exact_member_of_the_sealed_native_descriptor(self):
        tool = shutil.which("unshare")
        if tool is None:
            self.skipTest("unshare is unavailable")
        prefix = (
            tool,
            "--user",
            "--map-root-user",
            "--mount",
            "--propagation",
            "private",
        )
        check = subprocess.run((*prefix, "/bin/true"), capture_output=True, timeout=4)
        if check.returncode != 0:
            self.skipTest("disposable user/mount namespaces are unavailable")
        source = r"""
from contextlib import ExitStack
import errno
from hashlib import sha256
import os
from time import monotonic
from unittest.mock import Mock, patch
from oc_box import studio_terminal_shell_view as view

good = b"synthetic module"
offset = 3
member = (len(good), 0o400, sha256(good).hexdigest())
scope = object.__new__(view.first_exec._PinnedSharedELFs)
with ExitStack() as held:
    fd = os.memfd_create("test-pinned-native", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    held.callback(os.close, fd)
    assert os.write(fd, b"ELF" + good + b"padding") == offset + len(good) + 7
    view.first_exec.private_memory.seal(fd)
    sources = type("SyntheticSources", (), {"native": fd})()
    with (
        patch.object(view.first_exec._PinnedSharedELFs, "recheck", Mock(return_value=sources)),
        patch.object(view, "_OPENTUI_OFFSET", offset),
        patch.object(view, "_OPENTUI_MEMBER", member),
    ):
        deadline = monotonic() + 5
        with view.stage_bun_cache(scope, deadline=deadline) as cache:
            root = cache.mount_fd(deadline=deadline)
            with os.fdopen(os.open(cache._name, os.O_RDONLY | os.O_NOFOLLOW,
                                  dir_fd=root), "rb") as file:
                assert file.read() == good
            try:
                os.open("foreign", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=root)
            except OSError as error:
                assert error.errno == errno.EROFS
            else:
                raise AssertionError("writable staged cache")
        try:
            cache.mount_fd(deadline=deadline)
        except view.ShellViewError:
            pass
        else:
            raise AssertionError("stale cache pin")
        with patch.object(view, "_OPENTUI_OFFSET", offset + 1):
            try:
                with view.stage_bun_cache(scope, deadline=deadline):
                    raise AssertionError("wrong embedded member accepted")
            except view.ShellViewError:
                pass
"""
        result = subprocess.run(
            (*prefix, sys.executable, "-B", "-c", source),
            env=_ENV,
            capture_output=True,
            timeout=12,
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))

    def test_first_exec_mappings_reject_anonymous_or_unexpected_kernel_regions(self):
        raw = (
            b"01000-02000 r-xp 00000000 00:2a 41 /usr/bin/bash\n"
            b"03000-04000 r--p 00000000 00:2a 42 /non-executable\n"
            b"05000-06000 r-xp 00000000 00:2a 43 /usr/lib/loader\n"
            b"07000-08000 r-xp 00000000 00:00 0 [vdso]\n"
        )
        self.assertEqual(
            view._executable_mappings(raw),
            {(os.makedev(0, 42), 41), (os.makedev(0, 42), 43)},
        )
        for data in (
            raw[:-1],
            raw.replace(b"[vdso]", b"[stack]"),
            raw.replace(b"00:2a 43", b"00:2a 0"),
            raw.replace(b"00:2a 43", b"?? 43"),
        ):
            with self.subTest(data=data), self.assertRaises(view.ShellViewError):
                view._executable_mappings(data)

    def test_kernel_mounts_are_readonly_and_preserve_original_mounted_inputs(self):
        tool = shutil.which("unshare")
        if tool is None:
            self.skipTest("unshare is unavailable")
        prefix = (
            tool,
            "--user",
            "--map-root-user",
            "--mount",
            "--propagation",
            "private",
        )
        result = subprocess.run(
            (*prefix, sys.executable, "-B", "-c", "pass"),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=5,
        )
        if result.returncode != 0:
            self.skipTest("disposable user/mount namespaces are unavailable")
        with tempfile.TemporaryDirectory(prefix="studio-shell-view-") as scratch:
            result = subprocess.run(
                (*prefix, sys.executable, "-B", _THIS, "mount-check", scratch),
                env=_ENV,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=20,
            )
            self.assertEqual(
                result.returncode, 0, result.stderr.decode(errors="replace")
            )

    def test_regular_file_stdin_cannot_be_the_original_controlling_pty(self):
        source = """
from oc_box import studio_terminal_shell_view as view
try:
    view.seal_shell_exec_fds()
except view.ShellViewError:
    raise SystemExit(0)
raise SystemExit(1)
"""
        with tempfile.TemporaryFile() as ordinary:
            result = subprocess.run(
                (sys.executable, "-B", "-c", source),
                stdin=ordinary,
                env=_ENV,
                timeout=5,
            )
        self.assertEqual(result.returncode, 0)

    def test_exec_cut_preserves_pty_without_inherited_socket(self):
        source = """
import os, sys
assert all(os.isatty(fd) for fd in (0, 1, 2))
assert os.tcgetpgrp(0) == os.getpgrp()
source, expected = sys.argv[1:]
try:
    actual = os.readlink('/proc/self/fd/' + source)
except FileNotFoundError:
    actual = None
assert actual != expected
"""
        master, slave = os.openpty()
        inherited, unused = socket.socketpair()
        try:
            with inherited, unused:
                fd = inherited.fileno()
                identity = os.readlink(f"/proc/self/fd/{fd}")
                result = subprocess.run(
                    (sys.executable, "-I", "-B", "-c", source, str(fd), identity),
                    stdin=slave,
                    stdout=slave,
                    stderr=slave,
                    env={},
                    pass_fds=(fd,),
                    preexec_fn=lambda: _seal_on_pty(fd),
                    timeout=5,
                )
                self.assertEqual(result.returncode, 0)
        finally:
            os.close(slave)
            os.close(master)

    def test_native_exec_consumes_the_pinned_image_but_inherits_only_protocol_stdio(
        self,
    ):
        source = """
import os, stat, sys
assert all(stat.S_ISFIFO(os.fstat(fd).st_mode) for fd in (0, 1))
assert stat.S_ISREG(os.fstat(2).st_mode)
fd, expected = sys.argv[1:]
assert not os.path.exists('/proc/self/fd/' + fd)
assert all(os.readlink('/proc/self/fd/' + name) != expected or name == '2'
           for name in os.listdir('/proc/self/fd') if os.path.exists('/proc/self/fd/' + name))
sys.stdout.buffer.write(sys.stdin.buffer.read())
"""
        with ExitStack() as stack:
            image = os.open(sys.executable, os.O_PATH | os.O_CLOEXEC)
            stack.callback(os.close, image)
            stderr = private_memory.create("oc-box-prepared-errors")
            stack.callback(os.close, stderr)
            os.fchmod(stderr, 0o600)
            target = os.readlink(f"/proc/self/fd/{stderr}")

            def place():
                self.assertTrue(os.get_inheritable(image))
                view.seal_native_exec_fds(stderr)
                self.assertFalse(os.get_inheritable(image))

            result = subprocess.run(
                (sys.executable, "-I", "-B", "-c", source, str(image), target),
                executable=f"/proc/self/fd/{image}",
                pass_fds=(image, stderr),
                preexec_fn=place,
                input=b"prepared protocol probe",
                stdout=subprocess.PIPE,
                stderr=stderr,
                env={},
                timeout=5,
            )
            self.assertEqual(result.returncode, 0)
            self.assertEqual(result.stdout, b"prepared protocol probe")


if __name__ == "__main__":
    if sys.argv[1:2] == ["mount-check"]:
        _placement(sys.argv[2], sys.argv[3:])
    else:
        unittest.main()
