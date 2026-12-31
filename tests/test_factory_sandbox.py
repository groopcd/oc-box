import contextlib
import ctypes
import errno
import json
import os
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import types
import time
import unittest
import unittest.mock
from pathlib import Path

from oc_box import activity_log, factory_agent
from oc_box import factory_sandbox as sandbox


HOME = os.path.realpath(os.path.expanduser("~"))
# Ends one thread only; the number differs by architecture.
SYS_EXIT = {"x86_64": 60, "aarch64": 93}.get(os.uname().machine)


def evaluate(program, number, *args, arch=0xC000003E):
    """Run the classic BPF program the way the kernel would for one system call."""
    words = {0: number, 4: arch}
    for index in range(6):
        value = args[index] if index < len(args) else 0
        words[16 + 8 * index] = value & 0xFFFFFFFF
        words[20 + 8 * index] = value >> 32
    accumulator, position = 0, 0
    while True:
        code, jump_true, jump_false, value = program[position]
        position += 1
        if code == 0x20:
            accumulator = words[value]
        elif code == 0x54:
            accumulator &= value
        elif code == 0x06:
            return value
        else:
            matched = {
                0x15: accumulator == value,
                0x35: accumulator >= value,
                0x45: bool(accumulator & value),
            }[code]
            position += jump_true if matched else jump_false


class RequirementTests(unittest.TestCase):
    def test_only_linux_6_12_or_later_qualifies(self):
        for release in (
            "6.12",
            "6.12.122+deb13-amd64",
            "7.0.0-48-generic",
            "7.1.0-rc1",
            "10.0.1",
        ):
            with self.subTest(release=release):
                self.assertTrue(sandbox.kernel_supported(release))
        for release in ("6.11.9", "6.8.0-71-generic", "2.6.61", "", "kernel 7.3"):
            with self.subTest(release=release):
                self.assertFalse(sandbox.kernel_supported(release))

    def test_each_missing_requirement_has_its_own_fixed_refusal(self):
        good = {
            "platform": "linux",
            "machine": "x86_64",
            "release": "6.12.0",
            "abi": sandbox.MIN_LANDLOCK_ABI,
        }
        self.assertEqual(sandbox.check_host(**good), 6)
        self.assertEqual(sandbox.check_host(**{**good, "machine": "aarch64"}), 6)
        with unittest.mock.patch.object(sandbox.ctypes, "sizeof", return_value=4):
            with self.assertRaises(sandbox.Refused) as raised:
                sandbox.check_host(**good)
        self.assertEqual(raised.exception.code, "platform")
        for change, code in (
            ({"platform": "darwin"}, "platform"),
            ({"machine": "aarch64_be"}, "platform"),
            ({"machine": "armv7l"}, "platform"),
            ({"machine": "riscv64"}, "platform"),
            ({"release": "6.11.12"}, "kernel"),
            ({"abi": 5}, "landlock"),
            ({"abi": 0}, "landlock"),
        ):
            with self.subTest(change=change):
                with self.assertRaises(sandbox.Refused) as raised:
                    sandbox.check_host(**{**good, **change})
                self.assertEqual(raised.exception.code, code)
                self.assertEqual(str(raised.exception), sandbox.REASONS[code])

    def test_only_landlock_abi_9_leaves_a_command_its_unix_sockets(self):
        self.assertEqual(
            [sandbox.unix_sockets(abi) for abi in (6, 7, 8, 9, 11)],
            [False, False, False, True, True],
        )

    def test_below_abi_9_the_socket_path_right_is_neither_handled_nor_granted(self):
        def granted(abi):
            handled, rules = [], []

            def syscall(number, *args):
                if number == 444:
                    handled.append(args[0]._obj.handled_access_fs)
                    return os.open("/dev/null", os.O_RDONLY)
                if number == 445:
                    rules.append(args[2]._obj.allowed_access)
                return 0

            with unittest.mock.patch.object(sandbox, "_syscall", syscall):
                sandbox._apply_landlock(
                    [("/", sandbox._OWN), ("/", sandbox.RESOLVE_UNIX)], abi
                )
            return handled[0], rules

        without = ~sandbox.RESOLVE_UNIX
        for abi in (6, 8):
            with self.subTest(abi=abi):
                self.assertEqual(
                    granted(abi),
                    (sandbox.ALL_RIGHTS & without, [sandbox._OWN & without]),
                )
        self.assertEqual(
            granted(9), (sandbox.ALL_RIGHTS, [sandbox._OWN, sandbox.RESOLVE_UNIX])
        )

    def test_unknown_refusal_codes_collapse_to_the_generic_reason(self):
        self.assertEqual(sandbox.Refused("/home/user/secret").code, "setup")


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(os.path.realpath(tempfile.mkdtemp()))
        self.addCleanup(shutil.rmtree, self.root)

    def directory(self, name):
        path = self.root / name
        path.mkdir(parents=True, exist_ok=True)
        return str(path)

    def test_layout_requires_a_private_agent_folder_below_the_home(self):
        # Paths below /tmp are refused as a home, so only the shapes are checked.
        home, project = "/srv/home", "/srv/home/project"
        with unittest.mock.patch.object(os.path, "realpath", lambda path: path):
            sandbox.check_layout("/srv/home/agents/a", project, home)
            sandbox.check_layout("/srv/home/agents/a", "/srv/other", home)
            for agent_dir, other_project, other_home in (
                ("/srv/home/project/a", project, home),
                ("/srv/home/agents", "/srv/home/agents/project", home),
                ("/srv/elsewhere", project, home),
                (home, project, home),
                ("/srv/home/agents/a", "/srv", home),
                ("/srv/home/agents/a", "/", home),
                ("/srv/home/.cargo/bin/a", project, home),
                ("/srv/home/.rustup/a", project, home),
                ("/tmp/home/agents/a", "/srv/project", "/tmp/home"),
                ("/run/a", "/srv/project", "/run"),
            ):
                with self.subTest(agent_dir=agent_dir, project=other_project):
                    with self.assertRaises(sandbox.Refused) as raised:
                        sandbox.check_layout(agent_dir, other_project, other_home)
                    self.assertEqual(raised.exception.code, "layout")

    def test_layout_refuses_a_symlinked_agent_folder(self):
        target = self.directory("target")
        link = self.root / "link"
        link.symlink_to(target)
        with self.assertRaises(sandbox.Refused):
            sandbox.check_layout(str(link), "/srv/project", str(self.root))

    def test_only_real_toolchain_folders_are_exposed(self):
        home = self.directory("home")
        self.directory("home/.cargo/bin")
        (Path(home) / ".cargo/credentials.toml").write_text("token")
        self.directory("home/.ssh")
        self.directory("home/project/.venv")
        (Path(home) / ".nvm").mkdir()
        (Path(home) / ".nvm/versions").symlink_to(Path(home) / ".ssh")
        self.directory("home/.rustup")
        found = sandbox.toolchain_dirs(home, f"{home}/.rustup/toolchains/project")
        self.assertEqual(found, [f"{home}/.cargo/bin"])

    def test_landlock_allows_writing_only_private_folders(self):
        rules = sandbox.landlock_rules("/srv/home/agents/a", ["/srv/home/.cargo/bin"])
        create_file = 1 << 8
        writable = {path for path, rights in rules if rights & create_file}
        self.assertEqual(
            writable, {"/srv/home/agents/a", "/tmp", "/var/tmp", "/dev/shm"}
        )
        for path, rights in rules:
            if path not in writable:
                self.assertFalse(rights & sandbox.RESOLVE_UNIX, path)
        paths = {path for path, _ in rules}
        self.assertFalse(paths & {"/", "/home", "/srv", "/var", "/dev", "/run"})
        # No tree that can be read may hold a folder where private files live.
        rights_of = dict(rules)
        for guarded in sandbox.GUARDED_DIRS:
            self.assertEqual(rights_of[guarded], sandbox.READ_DIR, guarded)
            for path, rights in rules:
                if rights & sandbox.READ_FILE:
                    self.assertFalse(sandbox.inside(guarded, path), (guarded, path))
        self.assertIn("/usr/bin", paths)

    def granted(self, skip=()):
        found = {}
        for descriptor, rights in sandbox.system_file_rules(skip):
            self.assertEqual(rights, sandbox.EXECUTE | sandbox.READ_FILE)
            found[os.readlink(f"/proc/self/fd/{descriptor}")] = descriptor
        return set(found)

    def test_account_copies_hold_only_what_anyone_may_read(self):
        etc = Path(self.directory("etc"))
        for name, mode in (("public", 0o644), ("private", 0o640)):
            (etc / name).write_bytes(b"root:x:0:0::/root:/bin/sh\n")
            (etc / name).chmod(mode)
        (etc / "link").symlink_to("private")  # judged by the file it leads to
        entry = b"agent:x"
        self.assertEqual(
            sandbox._account_copy(str(etc / "public"), entry),
            b"agent:x\nroot:x:0:0::/root:/bin/sh\n",
        )
        for name in ("private", "link"):
            copy = sandbox._account_copy(str(etc / name), entry)
            self.assertEqual(copy, b"agent:x\n")
        (_, user), group = sandbox._accounts(4242, "/home/u/a")
        self.assertTrue(user.startswith(b"agent:x:1000:4242:Factory agent:/home/u/a:/"))
        self.assertEqual(group, ("/etc/group", b"agent:x:4242:"))
        # A path that would break the format does not get into it.
        self.assertIn(b":/:/", sandbox._accounts(1, "/odd:home")[0][1])

    def test_only_files_anyone_may_read_get_a_rule(self):
        etc = Path(self.directory("etc"))
        os.chmod(etc, 0o755)
        for name, mode in (("passwd", 0o644), ("tool", 0o755), ("shadow", 0o640)):
            (etc / name).write_text(name)
            (etc / name).chmod(mode)
        (etc / "link").symlink_to("shadow")
        for name, mode in (("open", 0o755), ("closed", 0o750), ("skipped", 0o755)):
            (etc / name).mkdir()
            (etc / name / "inner").write_text(name)
            (etc / name / "inner").chmod(0o644)
            (etc / name).chmod(mode)
        with unittest.mock.patch.object(sandbox, "GUARDED_DIRS", (str(etc), "/absent")):
            self.assertEqual(
                self.granted(skip=(f"{etc}/skipped",)),
                {f"{etc}/passwd", f"{etc}/tool", f"{etc}/open/inner"},
            )
            real_open = os.open

            def replace_then_open(path, flags, *args, **kwargs):
                # A private file takes the name after it was listed.
                if path == "passwd":
                    (etc / "new").write_text("secret")
                    (etc / "new").chmod(0o600)
                    (etc / "new").replace(etc / "passwd")
                return real_open(path, flags, *args, **kwargs)

            with unittest.mock.patch.object(os, "open", replace_then_open):
                self.assertNotIn(f"{etc}/passwd", self.granted())

    def test_added_volumes_below_system_folders_are_hidden(self):
        mountinfo = "\n".join(
            f"1 2 0:1 / {point} rw - ext4 none rw"
            for point in (
                "/",
                "/etc/hosts",
                "/etc/resolv.conf",
                "/opt/oc-box/runtime/.oc-box-native-slots",
                "/opt/shared\\040data",
                "/usr/share/host-secrets",
                "/etc/token",
                "/home/user",
                "/srv/project",
            )
        )
        self.assertEqual(
            sandbox.foreign_mounts(sandbox.mount_points(mountinfo)),
            ["/opt/shared data", "/usr/share/host-secrets", "/etc/token"],
        )

    def test_files_an_unprivileged_user_cannot_read_are_hidden(self):
        etc = self.directory("etc")
        os.chmod(etc, 0o755)
        for name, mode in (("passwd", 0o644), ("shadow", 0o640), ("key", 0o600)):
            path = Path(etc) / name
            path.write_text(name)
            path.chmod(mode)
        private = Path(etc) / "private"
        private.mkdir(mode=0o700)
        (private / "inner").write_text("x")
        (Path(etc) / "link").symlink_to("shadow")
        self.assertEqual(
            sorted(sandbox.private_entries(etc)),
            [f"{etc}/key", f"{etc}/private", f"{etc}/shadow"],
        )
        self.assertEqual(
            sorted(sandbox.private_entries(etc, skip=(str(private),))),
            [f"{etc}/key", f"{etc}/shadow"],
        )
        self.assertEqual(sandbox.private_entries(f"{etc}/absent"), [])

    def churned(self):
        """A system folder, and the changes another process makes while it is read."""
        etc = Path(self.directory("etc"))
        os.chmod(etc, 0o755)
        (etc / "key").write_text("x")
        (etc / "key").chmod(0o600)
        (etc / "gone").write_text("x")
        for name in ("doomed", "moving"):
            (etc / name).mkdir()
            (etc / name / "public").write_text("x")
            (etc / name / "public").chmod(0o644)
        real = {name: getattr(os, name) for name in ("lstat", "scandir", "open")}

        def vanish(path, *args, **kwargs):
            if str(path).endswith("/gone") or path == "gone":
                (etc / "gone").unlink(missing_ok=True)

        def change(target):
            # A folder removed or renamed between being listed and being read.
            if str(target).endswith("/doomed"):
                shutil.rmtree(etc / "doomed", True)
            if str(target).endswith("/moving") and (etc / "moving").exists():
                (etc / "moving").rename(etc / "moved")

        busy = []

        def patched(name, before):
            def call(path, *args, **kwargs):
                if not busy:  # the changes use these functions themselves
                    busy.append(True)
                    try:
                        before(path)
                    finally:
                        busy.pop()
                return real[name](path, *args, **kwargs)

            return unittest.mock.patch.object(os, name, call)

        return etc, patched, vanish, change

    def test_a_walk_skips_what_changes_under_it(self):
        etc, patched, vanish, change = self.churned()
        with patched("lstat", vanish), patched("scandir", change):
            self.assertEqual(sandbox.private_entries(str(etc)), [f"{etc}/key"])
        self.assertFalse((etc / "gone").exists() or (etc / "doomed").exists())
        self.assertTrue((etc / "moved").exists())

    def test_rules_skip_what_changes_while_they_are_made(self):
        etc, patched, vanish, change = self.churned()

        def before_open(path):
            vanish(path)
            change(f"{etc}/{path}")

        with unittest.mock.patch.object(sandbox, "GUARDED_DIRS", (str(etc),)):
            with patched("open", before_open):
                self.assertEqual(self.granted(), set())
        self.assertFalse((etc / "gone").exists() or (etc / "doomed").exists())

    def test_a_folder_that_cannot_be_read_still_refuses(self):
        etc = self.directory("etc")
        os.chmod(etc, 0o755)
        failing = unittest.mock.Mock(side_effect=OSError(errno.EIO, "io"))
        for walk in (
            lambda: sandbox.private_entries(etc),
            lambda: list(sandbox.system_file_rules()),
        ):
            with unittest.mock.patch.object(sandbox, "GUARDED_DIRS", (etc,)):
                with unittest.mock.patch.object(os, "scandir", failing):
                    with self.assertRaises(sandbox.Refused) as refused:
                        with sandbox._step("setup"):
                            walk()
            self.assertEqual(refused.exception.code, "setup")

    def test_a_mask_that_changes_is_retried_only_where_it_is_the_protection(self):
        target = Path(self.directory("etc")) / "shadow"
        target.write_text("x")
        mount = unittest.mock.Mock(side_effect=[FileNotFoundError(2, "x"), None])
        with unittest.mock.patch.object(sandbox, "_mount", mount):
            sandbox._mask(str(target), False, 0, True)
            self.assertEqual(mount.call_count, 2)
            mount.side_effect = NotADirectoryError(20, "x")
            sandbox._mask(str(target), True, 0, False)  # Landlock still denies it
            self.assertEqual(mount.call_count, 3)
            with self.assertRaises(NotADirectoryError):
                sandbox._mask(str(target), True, 0, True)
            target.unlink()
            sandbox._mask(str(target), False, 0, True)
        self.assertEqual(mount.call_count, 8)

    def test_the_forwarder_keeps_serving_without_threads_to_spare(self):
        listener = socket.socket(socket.AF_UNIX)
        listener.bind(os.path.join(self.directory("run"), "in.sock"))
        listener.listen()
        failures = [True, False]
        real = threading.Thread

        def thread(*args, **kwargs):
            if failures and failures.pop(0):
                raise RuntimeError("can't start new thread")
            return real(*args, **kwargs)

        fake = types.SimpleNamespace(Thread=thread)
        slots = threading.BoundedSemaphore(1)
        with unittest.mock.patch.object(sandbox, "threading", fake):
            serving = real(
                target=sandbox._serve,
                args=(listener, socket.AF_UNIX, "/absent", slots),
                daemon=True,
            )
            serving.start()
            for _ in range(2):  # the first is dropped, the second is taken up
                client = socket.socket(socket.AF_UNIX)
                client.settimeout(10)
                client.connect(listener.getsockname())
                self.assertEqual(client.recv(1), b"")
                client.close()
            self.assertTrue(serving.is_alive())
        self.assertTrue(slots.acquire(timeout=10))  # no slot was lost


class DiagnosticsTests(unittest.TestCase):
    def setUp(self):
        sandbox.take_notes()
        sandbox._NOTED.clear()

    def test_a_failed_step_keeps_the_step_and_errno_only(self):
        with self.assertRaises(sandbox.Refused) as raised:
            with sandbox._step("setup", "walk"):
                raise OSError(errno.EIO, "SYNTHETIC-MESSAGE", "/SYNTHETIC/path")
        refused = raised.exception
        self.assertEqual(str(refused), sandbox.REASONS["setup"])
        self.assertEqual(refused.report(), b"refused setup walk EIO\n")

    def test_causes_are_words_from_closed_sets(self):
        class Odd(Exception):
            pass

        for error, cause in (
            (ValueError("SYNTHETIC-MESSAGE"), "ValueError"),
            (Odd("SYNTHETIC-MESSAGE"), "other"),
            (socket.timeout(), "timeout"),
            (OSError("no errno"), "OSError"),
        ):
            self.assertEqual(sandbox.cause_of(error), cause)
        for status, cause in (
            (134, "SIGABRT"),
            (-9, "SIGKILL"),
            (3, "exit"),
            (None, "closed"),
        ):
            self.assertEqual(sandbox.exit_cause(status), cause)

    def test_a_repeating_failure_is_kept_only_a_few_times(self):
        for _ in range(10):
            sandbox.note("server-request", "timeout")
        self.assertEqual(sandbox.take_notes(), ["server-request timeout"] * 3)
        self.assertEqual(sandbox.take_notes(), [])

    def test_the_journal_knows_every_step_and_cause_that_can_be_noted(self):
        folder = Path(sandbox.__file__).parent
        source = "".join(
            (folder / name).read_text()
            for name in ("factory_sandbox.py", "factory_agent.py", "factory_engine.py")
        )
        steps = set(sandbox.REASONS)
        for pattern in (
            r'_step\("[a-z]+", "([a-z-]+)"\)',
            r'note\(\s*"([a-z-]+)"',
            r'Refused\("[a-z]+", "([a-z-]+)"',
            r'code, step = "[a-z]+", "([a-z-]+)"',
        ):
            steps.update(re.findall(pattern, source))
        self.assertGreater(len(steps), 20)
        self.assertEqual(steps - activity_log.FACTORY_STEPS, set())
        causes = {*sandbox._EXCEPTIONS, *errno.errorcode.values()}
        causes |= {number.name for number in signal.Signals}
        causes |= set("check timeout closed exit invalid http other".split())
        self.assertEqual(causes - activity_log.FACTORY_CAUSES, set())


class CommandSetupTests(unittest.TestCase):
    def test_the_variables_reach_only_the_shell_tools_commands_once(self):
        with tempfile.NamedTemporaryFile("w") as startup:
            added = {"PATH": "/a b:/usr/bin:/bin", "EXTRA": "it's $HOME"}
            startup.write(sandbox.command_setup(1_000_000, added))
            startup.flush()
            script = 'echo "$PATH|${EXTRA-}"; PATH=/x:$PATH bash -c \'echo "$PATH"\''
            env = {"PATH": "/usr/bin:/bin", "BASH_ENV": startup.name}
            for session, expected in (
                ("ses_1", [f"{added['PATH']}|it's $HOME", f"/x:{added['PATH']}"]),
                ("", ["/usr/bin:/bin|", "/x:/usr/bin:/bin"]),
            ):
                done = subprocess.run(
                    ["/bin/bash", "-c", script],
                    env={**env, "OPENCODE_SESSION_ID": session},
                    capture_output=True,
                    text=True,
                    check=True,
                )
                self.assertEqual(done.stdout.splitlines(), expected)


class SystemCallFilterTests(unittest.TestCase):
    ALLOW, EPERM, ENOSYS = 0x7FFF0000, 0x50000 | errno.EPERM, 0x50000 | errno.ENOSYS

    def test_verdicts(self):
        program = sandbox.seccomp_program(unix=True, machine="x86_64")
        new_user = 0x10000000
        cases = [
            ("read", (0,), self.ALLOW),
            ("mount", (165,), self.EPERM),
            ("open_tree_attr", (467,), self.EPERM),
            ("setns", (308,), self.EPERM),
            ("open_by_handle_at", (304,), self.EPERM),
            ("keyctl", (250,), self.EPERM),
            ("io_uring_setup", (425,), self.ENOSYS),
            ("io_uring_enter", (426, 3), self.ENOSYS),
            ("io_uring_register", (427, 3), self.ENOSYS),
            ("clone3", (435,), self.ENOSYS),
            ("newer than reviewed", (472,), self.ENOSYS),
            ("x32 alias", (0x40000000 | 165,), self.EPERM),
            ("plain clone", (56, 0x00000011), self.ALLOW),
            ("clone new user", (56, new_user), self.EPERM),
            ("unshare new net", (272, 0x40000000), self.EPERM),
            ("own prlimit", (302, 0), self.ALLOW),
            ("other prlimit", (302, 41), self.EPERM),
            ("own priority", (141, 0, 0), self.ALLOW),
            ("other priority", (141, 0, 41), self.EPERM),
            ("group priority", (141, 1, 0), self.EPERM),
            ("user priority", (141, 2, 0), self.EPERM),
            ("own io priority", (251, 1, 0), self.ALLOW),
            ("user io priority", (251, 3, 0), self.EPERM),
            ("own affinity", (203, 0), self.ALLOW),
            ("other affinity", (203, 41), self.EPERM),
            ("other scheduler", (144, 41), self.EPERM),
            ("window size", (16, 1, 0x5413), self.ALLOW),
            ("terminal injection", (16, 0, 0x5412), self.EPERM),
            ("high bits ignored by kernel", (16, 0, 0x100005412), self.EPERM),
            ("unix socket", (41, 1, 1, 0), self.ALLOW),
            ("tcp", (41, 2, 1 | 0o2000000, 0), self.ALLOW),
            ("tcp6", (41, 10, 1, 6), self.ALLOW),
            ("udp", (41, 2, 2, 17), self.ALLOW),
            ("mptcp", (41, 2, 1, 262), self.EPERM),
            ("sctp", (41, 2, 1, 132), self.EPERM),
            ("raw", (41, 2, 3, 0), self.EPERM),
            ("route netlink", (41, 16, 3, 0), self.ALLOW),
            ("netfilter netlink", (41, 16, 3, 12), self.EPERM),
            ("vsock", (41, 40, 1, 0), self.EPERM),
            ("packet", (41, 17, 3, 0), self.EPERM),
            ("unix socketpair", (53, 1, 1, 0), self.ALLOW),
            ("tipc socketpair", (53, 30, 1, 0), self.EPERM),
        ]
        for label, call, expected in cases:
            with self.subTest(label):
                self.assertEqual(evaluate(program, *call), expected)
        self.assertEqual(evaluate(program, 0, arch=0x40000003), 0x80000000)

    def test_verdicts_on_arm64(self):
        program = sandbox.seccomp_program(unix=True, machine="aarch64")
        without = sandbox.seccomp_program(unix=False, machine="aarch64")
        new_user = 0x10000000
        arm64 = 0xC00000B7
        denied = {
            "mount": 40,
            "umount2": 39,
            "pivot_root": 41,
            "syslog": 116,
            "setns": 268,
            "open_by_handle_at": 265,
            "add_key": 217,
            "request_key": 218,
            "keyctl": 219,
            "bpf": 280,
            "userfaultfd": 282,
            "perf_event_open": 241,
            "open_tree": 428,
            "mount_setattr": 442,
            "open_tree_attr": 467,
        }
        cases = [(name, (number,), self.EPERM) for name, number in denied.items()]
        cases += [
            ("read", (63,), self.ALLOW),
            ("getrusage, x86 mount's number", (165,), self.ALLOW),
            ("io_uring_setup", (425,), self.ENOSYS),
            ("io_uring_enter", (426, 3), self.ENOSYS),
            ("io_uring_register", (427, 3), self.ENOSYS),
            ("clone3", (435,), self.ENOSYS),
            ("newer than reviewed", (472,), self.ENOSYS),
            ("plain clone", (220, 0x00000011), self.ALLOW),
            ("clone new user", (220, new_user), self.EPERM),
            ("unshare new net", (97, 0x40000000), self.EPERM),
            ("own prlimit", (261, 0), self.ALLOW),
            ("other prlimit", (261, 41), self.EPERM),
            ("own priority", (140, 0, 0), self.ALLOW),
            ("other priority", (140, 0, 41), self.EPERM),
            ("own io priority", (30, 1, 0), self.ALLOW),
            ("user io priority", (30, 3, 0), self.EPERM),
            ("other parameters", (118, 41), self.EPERM),
            ("other scheduler", (119, 41), self.EPERM),
            ("other affinity", (122, 41), self.EPERM),
            ("other attributes", (274, 41), self.EPERM),
            ("window size", (29, 1, 0x5413), self.ALLOW),
            ("terminal injection", (29, 0, 0x5412), self.EPERM),
            ("console injection", (29, 0, 0x541C), self.EPERM),
            ("unix socket", (198, 1, 1, 0), self.ALLOW),
            ("tcp", (198, 2, 1, 0), self.ALLOW),
            ("mptcp", (198, 2, 1, 262), self.EPERM),
            ("vsock", (198, 40, 1, 0), self.EPERM),
            ("unix socketpair", (199, 1, 1, 0), self.ALLOW),
            ("tipc socketpair", (199, 30, 1, 0), self.EPERM),
        ]
        for label, call, expected in cases:
            with self.subTest(label):
                self.assertEqual(evaluate(program, *call, arch=arm64), expected)
        for label, call, expected in (
            ("unix socket", (198, 1, 1, 0), self.EPERM),
            ("datagram pair", (199, 1, 2, 0), self.EPERM),
            ("stream pair", (199, 1, 1, 0), self.ALLOW),
        ):
            with self.subTest(label, unix=False):
                self.assertEqual(evaluate(without, *call, arch=arm64), expected)
        # x86_64 calls and 32-bit ARM calls end the process.
        for other in (0xC000003E, 0x40000028):
            self.assertEqual(evaluate(program, 0, arch=other), 0x80000000)

    def test_every_filtered_call_has_a_number_on_each_architecture(self):
        for name in (*sandbox._DENIED, *sandbox._SELF_ONLY):
            if isinstance(name, str):
                self.assertIn(name, sandbox._SYSCALLS)
        for column in (0, 1):
            numbers = [pair[column] for pair in sandbox._SYSCALLS.values()]
            self.assertEqual(len(numbers), len(set(numbers)))
            self.assertLess(max(numbers), 424)  # above that they are all alike

    def test_without_unix_sockets_only_pairs_that_stay_joined_remain(self):
        full = sandbox.seccomp_program(unix=True, machine="x86_64")
        program = sandbox.seccomp_program(unix=False, machine="x86_64")
        cloexec, nonblock = 0o2000000, 0o4000
        cases = [
            ("stream", (41, 1, 1, 0), self.EPERM),
            ("datagram", (41, 1, 2, 0), self.EPERM),
            ("raw", (41, 1, 3, 0), self.EPERM),
            ("seqpacket", (41, 1, 5 | cloexec, 0), self.EPERM),
            ("high bits", (41, 0x100000001, 1, 0), self.EPERM),
            ("stream pair", (53, 1, 1, 0), self.ALLOW),
            ("flagged stream pair", (53, 1, 1 | cloexec | nonblock, 0), self.ALLOW),
            ("seqpacket pair", (53, 1, 5 | cloexec, 0), self.ALLOW),
            ("datagram pair", (53, 1, 2, 0), self.EPERM),
            ("flagged datagram pair", (53, 1, 2 | cloexec, 0), self.EPERM),
            ("raw pair", (53, 1, 3, 0), self.EPERM),
            ("tipc pair", (53, 30, 1, 0), self.EPERM),
        ]
        for label, call, expected in cases:
            with self.subTest(label):
                self.assertEqual(evaluate(program, *call), expected)
        # Nothing else differs from the filter of a newer kernel.
        for number in range(sandbox._LAST_SYSCALL + 2):
            for args in ((0, 0, 0), (2, 1, 6), (10, 2, 17), (16, 3, 0)):
                if number not in (41, 53) or args[0] != 1:
                    self.assertEqual(
                        evaluate(program, number, *args),
                        evaluate(full, number, *args),
                        (number, args),
                    )


# What the sandbox does first, ending with 77 where the system refuses it. A host
# rule, such as Ubuntu's AppArmor one, may let the namespaces be made and then
# refuse their use.
NAMESPACE_PROBE = r"""
import ctypes, errno, os, sys

libc = ctypes.CDLL(None, use_errno=True)
uid, gid = os.getuid(), os.getgid()


def failed(number, *also):
    if number in (errno.EPERM, errno.EACCES, *also):
        sys.exit(77)
    raise OSError(number, os.strerror(number))


if libc.unshare(0x10000000 | 0x40000000 | 0x20000):
    failed(ctypes.get_errno(), errno.ENOSPC, errno.EUSERS)  # none are allowed
for name, text in (
    ("setgroups", "deny"),
    ("uid_map", f"0 {uid} 1"),
    ("gid_map", f"0 {gid} 1"),
):
    try:
        with open("/proc/self/" + name, "w") as handle:
            handle.write(text)
    except OSError as error:
        failed(error.errno)
if libc.mount(None, b"/", None, 16384 | 1 << 18, None):  # private mounts
    failed(ctypes.get_errno())
"""


def namespaces_available(probe=NAMESPACE_PROBE):
    """Independent of the code under test, so a broken launcher cannot skip.

    Only refused namespaces skip: a probe that fails in any other way fails the
    tests, or it would quietly take their coverage with it.
    """
    try:
        sandbox.check_host()
    except sandbox.Refused:
        return False
    command = [sys.executable, "-c", probe]
    done = subprocess.run(command, capture_output=True, text=True)
    if done.returncode not in (0, 77):
        why = done.stderr[-2000:]
        raise RuntimeError(f"namespace probe ended with {done.returncode}: {why}")
    return done.returncode == 0


# Stands in for the calls of the probe; STEP fails with NUMBER.
FAKE_SYSTEM = r"""
import builtins, ctypes, io


def fail(step):
    if step != STEP:
        return 0
    ctypes.set_errno(NUMBER)
    return -1


class Libc:
    def __init__(self, *args, **options):
        pass

    def unshare(self, flags):
        return fail("unshare")

    def mount(self, *args):
        return fail("mount")


def opened(path, *args, **options):
    if fail("maps"):
        raise OSError(NUMBER, "refused")
    return io.StringIO()


ctypes.CDLL, builtins.open = Libc, opened
"""


class NamespaceProbeTests(unittest.TestCase):
    def setUp(self):
        patcher = unittest.mock.patch.object(sandbox, "check_host")
        patcher.start()
        self.addCleanup(patcher.stop)

    def probe(self, step, number):
        fake = f"STEP, NUMBER = {step!r}, {number}\n" + FAKE_SYSTEM
        return namespaces_available(fake + NAMESPACE_PROBE)

    def test_only_a_refused_namespace_skips(self):
        self.assertTrue(self.probe("nothing", 0))
        for step, number in (
            ("unshare", errno.EPERM),
            ("unshare", errno.ENOSPC),
            ("unshare", errno.EUSERS),
            ("maps", errno.EACCES),
            ("maps", errno.EPERM),
            ("mount", errno.EPERM),
            ("mount", errno.EACCES),
        ):
            with self.subTest(step=step, error=errno.errorcode[number]):
                self.assertFalse(self.probe(step, number))

    def test_any_other_end_of_the_probe_fails(self):
        for step, number in (
            ("unshare", errno.EINVAL),
            ("maps", errno.ENOENT),
            ("maps", errno.ENOSPC),
            ("mount", errno.EINVAL),
        ):
            with self.subTest(step=step, error=errno.errorcode[number]):
                with self.assertRaisesRegex(RuntimeError, "ended with 1"):
                    self.probe(step, number)
        for broken in (
            "import no_such_module",
            "raise SystemExit(2)",
            "import os; os.kill(os.getpid(), 9)",
        ):
            with self.subTest(broken):
                with self.assertRaisesRegex(RuntimeError, "ended with"):
                    namespaces_available(broken)


PROBE = r"""
import ctypes, json, os, signal, socket, sys

spec = json.loads(sys.argv[1])
report = {}

def attempt(name, action):
    try:
        value = action()
        report[name] = ["allowed", value if isinstance(value, (str, int)) else ""]
    except OSError as error:
        report[name] = ["blocked", error.errno]

def read(path):
    with open(path, "rb") as handle:
        return handle.read(100).decode()

def write(path):
    with open(path, "w") as handle:
        handle.write("changed")

def connect(address, proto=0, family=socket.AF_INET):
    with socket.socket(family, socket.SOCK_STREAM, proto) as client:
        client.settimeout(3)
        client.connect(address)
        client.sendall(b"escaped")

def datagram(address):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.sendto(b"escaped", address)

def namespaces():
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.unshare(0x10000000):
        raise OSError(ctypes.get_errno(), "unshare")

project, secret, pid = spec["project"], spec["secret"], spec["pid"]
attempt("read_project", lambda: read(project + "/.env"))
# The hidden checkout may be an empty folder; seeing any entry would be a leak.
attempt("list_project", lambda: os.listdir(project) or os.stat(project + "/.env"))
attempt("write_project", lambda: write(project + "/.env"))
attempt("chmod_project", lambda: os.chmod(project + "/.env", 0o777))
attempt("read_home", lambda: read(secret))
# Landlock does not govern stat, so this shows whether the home is really hidden.
attempt("stat_home", lambda: os.stat(secret).st_size)
attempt("write_system", lambda: write("/usr/o3-probe"))
attempt("chmod_system", lambda: os.chmod("/etc/passwd", 0o644))
attempt("write_agent", lambda: write(spec["agent_dir"] + "/made-by-agent"))
attempt("write_tmp", lambda: write("/tmp/made-by-agent"))
attempt("shadow", lambda: len(read("/etc/shadow")))
attempt("tcp", lambda: connect(("127.0.0.1", spec["tcp"])))
attempt("mptcp", lambda: connect(("127.0.0.1", spec["tcp"]), proto=262))
attempt("udp", lambda: datagram(("127.0.0.1", spec["udp"])))
attempt("abstract", lambda: connect("\0" + spec["abstract"], family=socket.AF_UNIX))
if spec["unix"]:
    attempt("unix_path", lambda: connect(spec["unix"], family=socket.AF_UNIX))
attempt("signal", lambda: os.kill(pid, 0))
attempt("environ", lambda: read(f"/proc/{pid}/environ"))
attempt("renice", lambda: os.setpriority(os.PRIO_PROCESS, pid, 5))
attempt("affinity", lambda: os.sched_setaffinity(pid, os.sched_getaffinity(0)))
attempt("userns", namespaces)

def ring(number):
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.syscall(number, -1, 0, 0, 0, None, 0) < 0:
        raise OSError(ctypes.get_errno(), "io_uring")

attempt("ring_enter", lambda: ring(426))
attempt("ring_register", lambda: ring(427))

def forwarders():
    own = os.readlink("/proc/self")  # /proc keeps the outer process IDs
    for name in os.listdir("/proc"):
        if name.isdigit() and name != own:
            try:
                argv = open(f"/proc/{name}/cmdline", "rb").read()
            except OSError:
                continue
            if b"factory_sandbox.py" in argv:
                yield int(name)

def touch_forwarder():
    libc = ctypes.CDLL(None, use_errno=True)
    reached = []

    def borrow(pid):
        descriptor = libc.syscall(438, os.pidfd_open(pid), 0, 0)  # pidfd_getfd
        if descriptor < 0:
            raise OSError(ctypes.get_errno(), "pidfd_getfd")

    for pid in forwarders():
        for label, action in (
            ("signal", lambda: os.kill(pid, 9)),
            ("descriptors", lambda: [os.readlink(f"/proc/{pid}/fd/{n}")
                                     for n in os.listdir(f"/proc/{pid}/fd")][0]),
            ("borrow", lambda: borrow(pid)),
            ("memory", lambda: open(f"/proc/{pid}/mem", "rb").close()),
            ("environ", lambda: read(f"/proc/{pid}/environ")),
        ):
            try:
                action()
                reached.append(label)
            except (OSError, IndexError):
                pass
    report["forwarders"] = sum(1 for _ in forwarders())
    report["reached"] = sorted(set(reached))
    if not reached:
        raise PermissionError(1, "blocked")

attempt("forwarder", touch_forwarder)
report["uid"] = os.getuid()
with open("/proc/self/status") as handle:
    status = dict(line.split(":", 1) for line in handle)
report["capabilities"] = "".join(
    status[name].strip() for name in ("CapEff", "CapPrm", "CapBnd")
)
report["interfaces"] = [name for _, name in socket.if_nameindex()]
print(json.dumps(report))
"""


class SandboxCase(unittest.TestCase):
    def setUp(self):
        base = Path(HOME) / ".cache"
        base.mkdir(exist_ok=True)
        self.root = Path(
            os.path.realpath(tempfile.mkdtemp(prefix="oc-box-sandbox-", dir=base))
        )
        self.addCleanup(shutil.rmtree, self.root, True)
        self.agent_dir = self.root / "box"
        (self.agent_dir / "tmp").mkdir(parents=True)
        # /opt is readable inside the sandbox, so it also proves project hiding.
        parent = "/opt" if os.access("/opt", os.W_OK) else str(self.root)
        self.project = Path(tempfile.mkdtemp(prefix="oc-box-project-", dir=parent))
        self.addCleanup(shutil.rmtree, self.project, True)
        (self.project / ".env").write_text("SYNTHETIC-PROJECT-SECRET")
        self.project.chmod(0o755)

    def spec(self, argv, **extra):
        return {
            "agent_dir": str(self.agent_dir),
            "project": str(self.project),
            "home": HOME,
            "cwd": str(self.agent_dir),
            "argv": argv,
            "env": {"PATH": "/usr/bin:/bin", "HOME": str(self.agent_dir)},
            "gid": 100000 + secrets.randbelow(2**30),
            **extra,
        }

    def launch(self, spec, **popen):
        self.addCleanup(factory_agent.reap, spec["gid"])
        options = {
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            **popen,
        }
        return sandbox.spawn(spec, **options)

    def refuse(self, code, **popen):
        marker = self.agent_dir / "started"
        with self.assertRaises(sandbox.Refused) as raised:
            self.launch(self.spec(["/usr/bin/touch", str(marker)]), **popen)
        self.assertEqual(raised.exception.code, code)
        self.assertFalse(marker.exists())


@unittest.skipUnless(namespaces_available(), "host cannot run the agent sandbox")
class KernelSandboxTests(SandboxCase):
    def test_command_cannot_reach_anything_outside_its_folder(self):
        secret = self.root / "home-secret"
        secret.write_text("SYNTHETIC-HOME-SECRET")
        received = []
        tcp = socket.create_server(("127.0.0.1", 0))
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.bind(("127.0.0.1", 0))
        abstract = f"oc-box-{secrets.token_hex(8)}"
        abstract_listener = socket.socket(socket.AF_UNIX)
        abstract_listener.bind("\0" + abstract)
        abstract_listener.listen()
        unix_path, unix_listener = "", None
        if os.access("/opt", os.W_OK):
            unix_path = f"/opt/oc-box-{secrets.token_hex(8)}.sock"
            unix_listener = socket.socket(socket.AF_UNIX)
            unix_listener.bind(unix_path)
            unix_listener.listen()
            self.addCleanup(os.unlink, unix_path)
        listeners = [
            item for item in (tcp, udp, abstract_listener, unix_listener) if item
        ]
        for listener in listeners:
            listener.setblocking(False)
            self.addCleanup(listener.close)
        before = (self.project / ".env").stat()

        values = {
            "project": str(self.project),
            "secret": str(secret),
            "agent_dir": str(self.agent_dir),
            "pid": os.getpid(),
            "tcp": tcp.getsockname()[1],
            "udp": udp.getsockname()[1],
            "abstract": abstract,
            "unix": unix_path,
        }
        process = self.launch(
            self.spec(["/usr/bin/python3", "-I", "-c", PROBE, json.dumps(values)])
        )
        output, errors = process.communicate(timeout=60)
        self.assertEqual(process.returncode, 0, errors.decode())
        report = json.loads(output)

        allowed = {
            name
            for name, value in report.items()
            if isinstance(value, list) and value and value[0] == "allowed"
        }
        # A datagram "succeeds" on the private loopback; the listener check below
        # proves that it went nowhere. The shadow file reads as empty.
        self.assertEqual(allowed, {"write_agent", "write_tmp", "shadow", "udp"})
        self.assertEqual(report["shadow"], ["allowed", 0])
        self.assertEqual(report["mptcp"], ["blocked", errno.EPERM])
        self.assertEqual(report["userns"], ["blocked", errno.EPERM])
        self.assertEqual(report["ring_enter"], ["blocked", errno.ENOSYS])
        self.assertEqual(report["ring_register"], ["blocked", errno.ENOSYS])
        self.assertEqual(report["stat_home"], ["blocked", errno.ENOENT])
        self.assertGreaterEqual(report["forwarders"], 1)
        self.assertEqual(report["reached"], [])
        self.assertEqual(report["uid"], sandbox.SANDBOX_UID)
        self.assertEqual(report["capabilities"], "0" * 48)
        self.assertEqual(report["interfaces"], ["lo"])
        for listener in listeners:
            with contextlib.suppress(BlockingIOError):
                received.append(
                    listener.recv(100) if listener is udp else listener.accept()
                )
        self.assertEqual(received, [])
        after = (self.project / ".env").stat()
        self.assertEqual(
            (before.st_mode, before.st_mtime_ns, before.st_ctime_ns),
            (after.st_mode, after.st_mtime_ns, after.st_ctime_ns),
        )
        self.assertEqual(
            (self.project / ".env").read_text(), "SYNTHETIC-PROJECT-SECRET"
        )
        self.assertTrue((self.agent_dir / "made-by-agent").is_file())
        # /tmp inside the sandbox is the agent's own folder.
        self.assertTrue((self.agent_dir / "tmp/made-by-agent").is_file())

    def test_only_the_given_sockets_cross_the_private_network(self):
        control = self.root / "ctl"
        control.mkdir()
        upstream = socket.socket(socket.AF_UNIX)
        upstream.bind(str(control / "out.sock"))
        upstream.listen()
        api = socket.socket(socket.AF_UNIX)
        api.bind(str(control / "api.sock"))
        api.listen()
        self.addCleanup(upstream.close)

        def answer():
            client, _ = upstream.accept()
            with client:
                client.sendall(b"answer-to:" + client.recv(100))

        threading.Thread(target=answer, daemon=True).start()
        script = (
            "import socket,sys\n"
            "server = socket.create_server(('127.0.0.1', 4001))\n"
            "print('ready', flush=True)\n"
            "with socket.create_connection(('127.0.0.1', 4000)) as client:\n"
            "    client.sendall(b'hello'); reply = client.recv(100)\n"
            "peer, _ = server.accept()\n"
            "peer.sendall(reply); peer.close()\n"
        )
        process = self.launch(
            self.spec(
                ["/usr/bin/python3", "-I", "-c", script],
                forward={"4000": str(control / "out.sock")},
                api_fd=api.fileno(),
                server_port=4001,
            )
        )
        api.close()
        self.assertEqual(process.stdout.readline(), b"ready\n")
        with socket.socket(socket.AF_UNIX) as client:
            client.settimeout(20)
            client.connect(str(control / "api.sock"))
            self.assertEqual(client.recv(100), b"answer-to:hello")
        _, errors = process.communicate(timeout=30)
        self.assertEqual(process.returncode, 0, errors.decode())

    def test_a_kernel_that_reports_itself_older_is_refused(self):
        def uname26():
            ctypes.CDLL(None).personality(0x0020000)

        self.refuse("kernel", preexec_fn=uname26)

    def test_missing_kernel_features_refuse_before_the_command_runs(self):
        def deny(number, error):
            def install():
                libc = ctypes.CDLL(None, use_errno=True)
                libc.prctl(38, 1, 0, 0, 0)
                sandbox.install_seccomp(
                    [
                        (0x20, 0, 0, 0),
                        (0x15, 0, 1, number),
                        (0x06, 0, 0, 0x50000 | error),
                        (0x06, 0, 0, 0x7FFF0000),
                    ]
                )

            return install

        number = sandbox._number
        for label, call, error, code in (
            ("Landlock absent", 444, errno.ENOSYS, "landlock"),
            ("Landlock disabled", 444, errno.EOPNOTSUPP, "landlock"),
            ("user namespaces restricted", number("unshare"), errno.EPERM, "userns"),
            ("mounts restricted", number("mount"), errno.EPERM, "mounts"),
            ("mount attributes absent", 442, errno.ENOSYS, "mounts"),
            ("capability drop refused", number("capset"), errno.EPERM, "setup"),
            ("Landlock rules refused", 445, errno.EPERM, "landlock"),
            ("system call filter refused", number("seccomp"), errno.EPERM, "seccomp"),
        ):
            with self.subTest(label):
                self.refuse(code, preexec_fn=deny(call, error))

    def test_an_anonymous_file_handed_in_is_refused(self):
        counter = os.eventfd(0)  # the same kind of file as an io_uring ring
        self.addCleanup(os.close, counter)
        for stream in ("stdin", "stdout", "stderr"):
            with self.subTest(stream):
                self.refuse("setup", **{stream: counter})

    def test_an_io_uring_ring_handed_in_is_refused(self):
        libc = ctypes.CDLL(None, use_errno=True)
        # io_uring_setup, with an empty struct io_uring_params
        ring = libc.syscall(425, 4, ctypes.create_string_buffer(120))
        if ring < 0:
            self.skipTest("io_uring is not available here")
        self.addCleanup(os.close, ring)
        self.refuse("setup", stdin=ring)

    def test_a_planted_symlink_cannot_redirect_the_private_tmp(self):
        shutil.rmtree(self.agent_dir / "tmp")
        (self.agent_dir / "tmp").symlink_to(self.project)
        self.refuse("layout")

    def left_behind(self, gid):
        for _ in range(100):
            left = list(factory_agent._members(gid))
            if not left:
                return []
            time.sleep(0.05)
        return left

    def test_the_forwarder_ends_with_its_command(self):
        for label, argv, popen in (
            ("command ran", ["/bin/sh", "-c", ":"], {}),
            ("command missing", ["/nonexistent"], {}),
        ):
            with self.subTest(label):
                spec = self.spec(argv)
                with contextlib.suppress(sandbox.Refused):
                    self.launch(spec, **popen).communicate(timeout=30)
                self.assertEqual(self.left_behind(spec["gid"]), [])

    def hidden(self):
        """Processes that hide from simple sweeps and keep a heartbeat file.

        One leaves only a second thread running; one is a chain that forks and
        exits continuously. Both detach, and end by themselves after 30 s.
        """
        return (
            "import ctypes, os, threading, time\n"
            "def beat():\n"
            "    end = time.time() + 30\n"
            "    while time.time() < end:\n"
            "        open('beat', 'a').write('.'); time.sleep(0.05)\n"
            "def hide():\n"
            "    os.setsid()\n"
            "    null = os.open('/dev/null', os.O_RDWR)\n"
            "    for n in (0, 1, 2): os.dup2(null, n)\n"
            "if os.fork() == 0:\n"
            "    hide()\n"
            "    threading.Thread(target=beat).start()\n"
            f"    ctypes.CDLL(None).syscall({SYS_EXIT}, 0)  # only the first thread exits\n"
            "if os.fork() == 0:\n"
            "    hide()\n"
            "    end, last = time.time() + 30, 0\n"
            "    while time.time() < end:\n"
            "        if os.fork(): os._exit(0)\n"
            "        if time.time() - last > 0.05:\n"
            "            last = time.time()\n"
            "            open('beat', 'a').write('.')\n"
            "    os._exit(0)\n"
            "time.sleep(0.5)\n"
        )

    def assert_silent(self):
        """Independent of any process listing: nothing is still writing."""
        beat = self.agent_dir / "beat"
        size = beat.stat().st_size
        time.sleep(0.5)
        self.assertEqual(beat.stat().st_size, size)
        beat.unlink()

    def test_nothing_outlives_its_command(self):
        spec = self.spec(["/usr/bin/python3", "-I", "-c", self.hidden()])
        process = self.launch(spec)
        started = time.monotonic()
        output, errors = process.communicate(timeout=20)
        self.assertEqual((process.returncode, output), (0, b""), errors)
        self.assertLess(time.monotonic() - started, 10)
        self.assert_silent()
        self.assertEqual(list(factory_agent._members(spec["gid"])), [])

    def test_ending_or_killing_the_launcher_ends_every_process(self):
        script = self.hidden() + "print('up', flush=True)\ntime.sleep(30)\n"
        for label, action in (
            ("ended", sandbox.end),
            ("killed", lambda process: (process.kill(), process.wait())),
        ):
            with self.subTest(label):
                spec = self.spec(["/usr/bin/python3", "-I", "-c", script])
                process = self.launch(spec)
                self.assertEqual(process.stdout.readline(), b"up\n")
                self.assertTrue(list(factory_agent._members(spec["gid"])))
                action(process)
                self.assertEqual(self.left_behind(spec["gid"]), [])
                self.assert_silent()
                process.stdout.close()
                process.stderr.close()

    def test_every_process_ends_when_the_coordinator_is_killed(self):
        script = self.hidden() + "time.sleep(30)\n"
        spec = self.spec(["/usr/bin/python3", "-I", "-c", script])
        self.addCleanup(factory_agent.reap, spec["gid"])
        coordinator = subprocess.Popen(
            [
                sys.executable,
                "-c",
                "import json, subprocess, sys, time\n"
                "sys.path.insert(0, sys.argv[1])\n"
                "from oc_box import factory_sandbox\n"
                "factory_sandbox.spawn(json.loads(sys.argv[2]),"
                " stdin=subprocess.PIPE, stdout=subprocess.DEVNULL)\n"
                "print('spawned', flush=True)\n"
                "time.sleep(60)\n",
                str(Path(sandbox.__file__).parents[1]),
                json.dumps(spec),
            ],
            stdout=subprocess.PIPE,
        )
        self.addCleanup(coordinator.stdout.close)
        self.assertEqual(coordinator.stdout.readline(), b"spawned\n")
        time.sleep(1)
        self.assertTrue(list(factory_agent._members(spec["gid"])))
        coordinator.kill()
        coordinator.wait()
        self.assertEqual(self.left_behind(spec["gid"]), [])
        self.assert_silent()

    def test_flooding_a_forwarded_port_leaves_the_control_channel_open(self):
        control = self.root / "ctl"
        control.mkdir()
        upstream = socket.socket(socket.AF_UNIX)
        upstream.bind(str(control / "out.sock"))
        upstream.listen(256)
        api = socket.socket(socket.AF_UNIX)
        api.bind(str(control / "api.sock"))
        api.listen()
        self.addCleanup(upstream.close)
        held = []

        def accept():
            with contextlib.suppress(OSError):
                while True:
                    held.append(upstream.accept()[0])

        threading.Thread(target=accept, daemon=True).start()
        script = (
            "import socket, time\n"
            "server = socket.create_server(('127.0.0.1', 4001))\n"
            "flood = [socket.create_connection(('127.0.0.1', 4000))"
            " for _ in range(100)]\n"
            "time.sleep(0.5); print('flooded', flush=True)\n"
            "peer, _ = server.accept(); peer.sendall(b'still here'); peer.close()\n"
        )
        process = self.launch(
            self.spec(
                ["/usr/bin/python3", "-I", "-c", script],
                forward={"4000": str(control / "out.sock")},
                api_fd=api.fileno(),
                server_port=4001,
            )
        )
        api.close()
        self.assertEqual(process.stdout.readline(), b"flooded\n")
        with socket.socket(socket.AF_UNIX) as client:
            client.settimeout(20)
            client.connect(str(control / "api.sock"))
            self.assertEqual(client.recv(100), b"still here")
        _, errors = process.communicate(timeout=30)
        self.assertEqual(process.returncode, 0, errors.decode())
        self.assertLessEqual(len(held), 32)
        for client in held:
            client.close()

    def test_only_harmless_devices_open_and_no_terminal_can_be_made(self):
        # A fixed list: opening a watchdog would arm it, were this ever broken.
        harmless = ["null", "zero", "full", "random", "urandom"]
        other = ["tty", "ptmx", "console", "kmsg", "mem", "kvm", "fuse", "fb0"]
        other += ["net/tun", "vsock", "dri/renderD128"]
        script = (
            "import os, sys\n"
            "def opens(name):\n"
            "    flags = os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK\n"
            "    try: os.close(os.open('/dev/' + name, flags))\n"
            "    except OSError: return False\n"
            "    return True\n"
            "print(*[name for name in sys.argv[1:] if opens(name)])\n"
            "for made in (os.openpty, lambda: os.mknod('/tmp/n', 0o20600, 259)):\n"
            "    try: made(); print('made')\n"
            "    except OSError: print('refused')\n"
        )
        argv = ["/usr/bin/python3", "-I", "-c", script, *harmless, *other]
        process = self.launch(self.spec(argv))
        output, errors = process.communicate(timeout=30)
        self.assertEqual(process.returncode, 0, errors.decode())
        self.assertEqual(
            output.decode().split("\n"), [" ".join(harmless), "refused", "refused", ""]
        )

    def test_a_full_process_limit_leaves_the_control_channel_working(self):
        control = self.root / "ctl"
        control.mkdir()
        api = socket.socket(socket.AF_UNIX)
        api.bind(str(control / "api.sock"))
        api.listen()
        script = (
            "import socket, threading\n"
            "server = socket.create_server(('127.0.0.1', 4001))\n"
            "threading.stack_size(131072)\n"  # the least arm64 takes
            "release = threading.Event()\n"
            "try:\n"
            "    while True:\n"
            "        threading.Thread(target=release.wait, daemon=True).start()\n"
            "except RuntimeError: pass\n"
            "print('full', flush=True)\n"
            "for answer in (b'while full', b'afterwards'):\n"
            "    peer, _ = server.accept(); peer.sendall(answer); peer.close()\n"
            "    release.set()\n"
        )
        process = self.launch(
            self.spec(
                ["/usr/bin/python3", "-I", "-c", script],
                api_fd=api.fileno(),
                server_port=4001,
                processes=40,
            )
        )
        api.close()
        self.assertEqual(process.stdout.readline(), b"full\n")
        for answer in (b"while full", b"afterwards"):
            with socket.socket(socket.AF_UNIX) as client:
                client.settimeout(20)
                client.connect(str(control / "api.sock"))
                self.assertEqual(client.recv(100), answer)
        _, errors = process.communicate(timeout=30)
        self.assertEqual(process.returncode, 0, errors.decode())

    def test_process_ids_work_within_the_launch_but_not_in_proc(self):
        script = (
            "import os, signal, subprocess, sys\n"
            "shell = subprocess.run(['/bin/bash', '-c',"
            " 'sleep 30 & kill $!; wait $!; echo $?'], capture_output=True, text=True)\n"
            "child = subprocess.Popen(['sleep', '30'])\n"
            "child.terminate()\n"
            "try: os.kill(int(sys.argv[1]), 0); outside = 'reached'\n"
            "except ProcessLookupError: outside = 'unknown'\n"
            "print(shell.stdout.strip(), child.wait(), outside,"
            " os.readlink('/proc/self') == str(os.getpid()))\n"
        )
        process = self.launch(
            self.spec(["/usr/bin/python3", "-I", "-c", script, str(os.getpid())])
        )
        output, errors = process.communicate(timeout=30)
        self.assertEqual(process.returncode, 0, errors.decode())
        # /proc still numbers processes as outside: what looks up the launch's own
        # or a child's ID there (psutil, sometimes ps) fails, and what pgrep finds
        # is not what a signal reaches.
        self.assertEqual(output.decode().split(), ["143", "-15", "unknown", "False"])

    def test_a_failed_launch_says_which_step_and_why(self):
        sandbox.take_notes()
        sandbox._NOTED.clear()
        for changes, step in (
            ({"cwd": str(self.agent_dir / "absent")}, "command"),
            ({"argv": ["/absent/program"]}, "exec"),
        ):
            with self.subTest(step):
                with self.assertRaises(sandbox.Refused) as raised:
                    self.launch({**self.spec(["/bin/true"]), **changes})
                refused = raised.exception
                self.assertEqual(
                    (refused.code, refused.step, refused.cause),
                    ("setup", step, "ENOENT"),
                )
                self.assertEqual(sandbox.take_notes(), [f"{step} ENOENT"])

    def test_the_command_limit_cannot_be_changed_from_inside(self):
        script = (
            f'file="$BASH_ENV"; test "$file" = {sandbox.COMMAND_LIMITS} || exit 9\n'
            "echo $(ulimit -u)\n"
            ': > "$file" 2>/dev/null; echo $?\n'
            'rm -f "$file" 2>/dev/null; echo $?\n'
            'mv "$file" "$file.old" 2>/dev/null; echo $?\n'
            # A new shell reads the file again, whatever this one tried.
            "bash -c 'echo $(ulimit -u)'\n"
            "bash -c 'ulimit -u 1000' 2>/dev/null; echo $?\n"
        )
        spec = self.spec(["/bin/bash", "-c", script], command_processes=100)
        spec["env"]["BASH_ENV"] = sandbox.COMMAND_LIMITS
        process = self.launch(spec)
        output, errors = process.communicate(timeout=30)
        self.assertEqual(process.returncode, 0, errors.decode())
        lines = output.decode().split()
        self.assertEqual((lines[0], lines[4]), ("100", "100"), lines)
        self.assertNotIn("0", (lines[1], lines[2], lines[3], lines[5]), lines)

    def test_links_into_the_checkout_find_nothing_there(self):
        (self.project / "sub").mkdir()
        for name in ("app.py", "sub/data"):
            (self.project / name).write_text("SYNTHETIC-ORIGINAL")
        for name, target in (
            ("to_file", self.project / "app.py"),
            ("to_sub", self.project / "sub"),
            ("to_root", self.project),
        ):
            (self.agent_dir / name).symlink_to(target)
        script = (
            "import json, os\n"
            "def attempt(call):\n"
            "    try: return call()\n"
            "    except OSError as error: return type(error).__name__\n"
            "def walk():  # what test collectors do with every entry\n"
            "    return sorted(e.name for e in os.scandir('.')"
            " if e.is_symlink() and not e.is_file())\n"
            "print(json.dumps({\n"
            "    'walk': attempt(walk),\n"
            "    'file': attempt(lambda: open('to_file').read()),\n"
            "    'sub': attempt(lambda: open('to_sub/data').read()),\n"
            "    'root': attempt(lambda: os.listdir('to_root')),\n"
            "    'write': attempt(lambda: open('to_root/new', 'w').close()),\n"
            "}))\n"
        )
        process = self.launch(self.spec(["/usr/bin/python3", "-I", "-c", script]))
        output, errors = process.communicate(timeout=30)
        self.assertEqual(process.returncode, 0, errors.decode())
        self.assertNotIn(b"SYNTHETIC-ORIGINAL", output)
        seen = json.loads(output)
        self.assertEqual(seen["walk"], ["to_file", "to_root", "to_sub"])
        self.assertEqual(
            (seen["file"], seen["sub"]), ("FileNotFoundError", "FileNotFoundError")
        )
        # Outside the home the hidden checkout is an empty folder, inside it is gone.
        hidden = [] if not sandbox.inside(str(self.project), HOME) else None
        self.assertEqual(seen["root"], "FileNotFoundError" if hidden is None else [])
        self.assertIsNotNone(seen["write"])
        self.assertEqual(
            sorted(os.listdir(self.project)),
            [".env", "app.py", "sub"],
            "nothing was added",
        )

    def test_the_sandbox_user_and_group_have_names(self):
        before = Path("/etc/passwd").read_bytes(), Path("/etc/group").read_bytes()
        script = (
            "import grp, json, os, pwd, subprocess\n"
            "def run(*argv):\n"
            "    return subprocess.run(argv, capture_output=True, text=True).stdout\n"
            "def attempt(call):\n"
            "    try: return call()\n"
            "    except OSError as error: return type(error).__name__\n"
            "user = pwd.getpwuid(os.getuid())\n"
            "print(json.dumps({\n"
            "    'user': [user.pw_name, user.pw_dir, user.pw_gid == os.getgid()],\n"
            "    'group': grp.getgrgid(os.getgid()).gr_name,\n"
            "    'root': pwd.getpwnam('root').pw_uid,\n"
            "    'id': [run('id', '-un'), run('id', '-gn')],\n"
            "    'append': attempt(lambda: open('/etc/passwd', 'a').close()),\n"
            "    'shadow': attempt(lambda: open('/etc/shadow').read()),\n"
            "}))\n"
        )
        process = self.launch(self.spec(["/usr/bin/python3", "-I", "-c", script]))
        output, errors = process.communicate(timeout=30)
        self.assertEqual(process.returncode, 0, errors.decode())
        seen = json.loads(output)
        self.assertEqual(seen["user"], ["agent", str(self.agent_dir), True])
        self.assertEqual((seen["group"], seen["root"]), ("agent", 0))
        self.assertEqual(seen["id"], ["agent\n", "agent\n"])
        self.assertIsNotNone(seen["append"])  # the copy cannot be changed
        self.assertIn(seen["shadow"], ("PermissionError", "FileNotFoundError", ""))
        self.assertEqual(
            (Path("/etc/passwd").read_bytes(), Path("/etc/group").read_bytes()), before
        )

    def test_private_files_arriving_during_a_run_stay_unreadable(self):
        folders = []
        for guarded in sandbox.GUARDED_DIRS:
            if os.access(guarded, os.W_OK):
                folder = tempfile.mkdtemp(prefix="oc-box-test-", dir=guarded)
                self.addCleanup(shutil.rmtree, folder, True)
                os.chmod(folder, 0o755)
                folders.append(Path(folder))
        if not folders:
            self.skipTest("no system folder is writable here")

        def put(path, text, mode):
            draft = path.with_name(path.name + ".draft")
            draft.write_text(text)
            draft.chmod(mode)
            draft.replace(path)

        for folder in folders:
            put(folder / "secret", "OLD-SECRET", 0o600)
            put(folder / "public", "public", 0o644)
            put(folder / "rewritten", "public", 0o644)
        script = (
            "import json, pathlib, sys, time\n"
            "def read(path):\n"
            "    try: return pathlib.Path(path).read_text()\n"
            "    except PermissionError: return None\n"
            "pathlib.Path('ready').touch()\n"
            "while not pathlib.Path('go').exists(): time.sleep(0.02)\n"
            "names = ('secret', 'public', 'rewritten', 'new', 'sub/key', 'sub/open')\n"
            "print(json.dumps({f + '/' + n: read(f + '/' + n)"
            " for f in sys.argv[1:] for n in names}))\n"
        )
        process = self.launch(
            self.spec(["/usr/bin/python3", "-I", "-c", script, *map(str, folders)])
        )
        for _ in range(500):
            if (self.agent_dir / "ready").exists():
                break
            time.sleep(0.02)
        for folder in folders:
            put(folder / "secret", "NEW-SECRET", 0o600)  # replaced
            put(folder / "rewritten", "NOW-SECRET", 0o600)  # public made private
            put(folder / "new", "LATER-SECRET", 0o600)  # created
            (folder / "sub").mkdir(mode=0o755)
            put(folder / "sub/key", "SUB-SECRET", 0o600)
            put(folder / "sub/open", "later", 0o644)  # public, but not at launch
        (self.agent_dir / "go").touch()
        output, errors = process.communicate(timeout=30)
        self.assertEqual(process.returncode, 0, errors.decode())
        self.assertEqual(
            {key: value for key, value in json.loads(output).items() if value},
            {f"{folder}/public": "public" for folder in folders},
        )

    def test_scratch_space_and_process_count_are_bounded(self):
        script = (
            "import os, time\n"
            "children = []\n"
            "try:\n"
            "    while len(children) < 200:\n"
            "        pid = os.fork()\n"
            "        if not pid: time.sleep(5); os._exit(0)\n"
            "        children.append(pid)\n"
            "except BlockingIOError:\n"
            "    pass\n"
            "for pid in children: os.kill(pid, 9)\n"
            "shm = os.statvfs('/dev/shm')\n"
            "print(len(children), shm.f_blocks * shm.f_frsize)\n"
            "open('/var/tmp/big', 'w').write('x')\n"
            "try: open('/run/x', 'w')\n"
            "except OSError: print('run-is-not-writable')\n"
        )
        process = self.launch(
            self.spec(["/usr/bin/python3", "-I", "-c", script], processes=40)
        )
        output, errors = process.communicate(timeout=60)
        self.assertEqual(process.returncode, 0, errors.decode())
        children, shm, run = output.decode().split()
        self.assertLess(int(children), 40)
        self.assertGreater(int(children), 20)
        self.assertEqual(int(shm), 512 * 1024 * 1024)
        self.assertEqual(run, "run-is-not-writable")
        # /var/tmp is on disk in the agent's folder, not held in memory.
        self.assertTrue((self.agent_dir / "tmp/big").is_file())

    def test_open_descriptors_and_cwd_of_the_caller_are_not_inherited(self):
        leaked = os.open(self.project / ".env", os.O_RDONLY)
        self.addCleanup(os.close, leaked)
        script = (
            "import os\n"
            "targets = []\n"
            "for name in os.listdir('/proc/self/fd'):\n"
            "    try: targets.append(os.readlink('/proc/self/fd/' + name))\n"
            "    except OSError: pass\n"
            "print(os.getcwd()); print(*targets, sep='\\n')\n"
        )
        process = self.launch(
            self.spec(["/usr/bin/python3", "-I", "-c", script]),
            pass_fds=(leaked,),
            cwd=str(self.project),
        )
        output, errors = process.communicate(timeout=30)
        self.assertEqual(process.returncode, 0, errors.decode())
        self.assertNotIn(str(self.project), output.decode())


# What a command tries where it may not create Unix sockets.
UNIX_PROBE = r"""
import asyncio, json, multiprocessing, socket, subprocess, sys

outside = sys.argv[1:]
report = {}

def attempt(name, action):
    try:
        action()
        report[name] = "allowed"
    except OSError as error:
        report[name] = error.errno
    except EOFError:  # a helper process of it could not make its listener
        report[name] = "ended"

for kind in ("STREAM", "DGRAM", "SEQPACKET", "RAW"):
    family, value = socket.AF_UNIX, getattr(socket, "SOCK_" + kind)
    attempt("socket " + kind, lambda: socket.socket(family, value).close())
    attempt("pair " + kind, lambda: socket.socketpair(family, value))
for kind in ("STREAM", "SEQPACKET"):
    for index, address in enumerate(outside):
        first, second = socket.socketpair(socket.AF_UNIX, getattr(socket, "SOCK_" + kind))
        attempt(f"connect {kind} {index}", lambda: first.connect(address))
        attempt(f"send {kind} {index}", lambda: first.sendto(b"escaped", address))
# What ordinary tools build on pairs and pipes keeps working.
attempt("subprocess", lambda: subprocess.run(["true"], check=True, capture_output=True))

async def child():
    process = await asyncio.create_subprocess_exec("true")
    assert await process.wait() == 0

attempt("asyncio", lambda: asyncio.run(child()))
with multiprocessing.get_context("fork").Pool(2) as pool:
    report["pool"] = sum(pool.map(abs, [-1, -2]))
attempt("manager", lambda: multiprocessing.get_context("fork").Manager().shutdown())
print(json.dumps(report))
"""


@unittest.skipUnless(namespaces_available(), "host cannot run the agent sandbox")
class OlderKernelSandboxTests(SandboxCase):
    """The path of Landlock ABI 6 to 8, on any kernel: the launcher is told ABI 8."""

    def setUp(self):
        super().setUp()
        wrapper = self.root / "older/factory_sandbox.py"
        wrapper.parent.mkdir()
        package = str(Path(sandbox.__file__).parent)
        wrapper.write_text(
            "import sys\n"
            f"sys.path.insert(0, {package!r})\n"
            "import factory_sandbox\n"
            "factory_sandbox.landlock_abi = lambda: 8\n"
            "sys.exit(factory_sandbox.main(sys.argv))\n"
        )
        patcher = unittest.mock.patch.object(sandbox, "__file__", str(wrapper))
        patcher.start()
        self.addCleanup(patcher.stop)

    test_nothing_outside_is_reached = (
        KernelSandboxTests.test_command_cannot_reach_anything_outside_its_folder
    )
    test_the_forwarder_still_reaches_its_sockets = (
        KernelSandboxTests.test_only_the_given_sockets_cross_the_private_network
    )
    test_an_anonymous_file_is_still_refused = (
        KernelSandboxTests.test_an_anonymous_file_handed_in_is_refused
    )
    test_a_ring_is_still_refused = (
        KernelSandboxTests.test_an_io_uring_ring_handed_in_is_refused
    )

    def test_no_unix_socket_leads_outside(self):
        # A folder that commands see, so only the filter can keep them out.
        parent = "/opt" if os.access("/opt", os.W_OK) else None
        if parent is None:
            self.skipTest("no visible system folder is writable here")
        folder = Path(tempfile.mkdtemp(prefix="oc-box-outside-", dir=parent))
        self.addCleanup(shutil.rmtree, folder, True)
        folder.chmod(0o755)
        listeners = []
        for name, kind in (("stream", 1), ("datagram", 2), ("seqpacket", 5)):
            listener = socket.socket(socket.AF_UNIX, kind)
            self.addCleanup(listener.close)
            listener.bind(str(folder / name))
            if kind != 2:
                listener.listen()
            listener.setblocking(False)
            listeners.append(listener)

        process = self.launch(
            self.spec(
                [
                    "/usr/bin/python3",
                    "-I",
                    "-c",
                    UNIX_PROBE,
                    *(
                        str(folder / name)
                        for name in ("stream", "datagram", "seqpacket")
                    ),
                ]
            )
        )
        output, errors = process.communicate(timeout=60)
        self.assertEqual(process.returncode, 0, errors.decode())
        report = json.loads(output)

        for kind in ("STREAM", "DGRAM", "SEQPACKET", "RAW"):
            self.assertEqual(report[f"socket {kind}"], errno.EPERM, kind)
        self.assertEqual(report["pair DGRAM"], errno.EPERM)
        self.assertEqual(report["pair RAW"], errno.EPERM)
        for name in ("pair STREAM", "pair SEQPACKET", "subprocess", "asyncio"):
            self.assertEqual(report[name], "allowed", name)
        self.assertEqual(report["pool"], 3)
        self.assertEqual(report["manager"], "ended")
        # A pair is joined for good. A listener of its own type is the case that
        # could work; another type is already wrong by its type.
        self.assertEqual(report["connect STREAM 0"], errno.EISCONN)
        self.assertEqual(report["connect SEQPACKET 2"], errno.EISCONN)
        for kind in ("STREAM", "SEQPACKET"):
            for index in range(3):
                self.assertNotEqual(report[f"connect {kind} {index}"], "allowed")
        for index in range(3):
            self.assertNotEqual(report[f"send STREAM {index}"], "allowed")
        # A seqpacket pair ignores an address; what arrived shows where it went.
        for listener in (listeners[0], listeners[2]):
            with self.assertRaises(BlockingIOError):
                listener.accept()
        with self.assertRaises(BlockingIOError):
            listeners[1].recv(100)

    def test_only_a_pipe_a_file_or_null_is_taken_as_a_standard_stream(self):
        ours, theirs = socket.socketpair()
        self.addCleanup(ours.close)
        handed = {
            "socket": theirs.detach(),
            "folder": os.open(self.root, os.O_RDONLY),
            "other device": os.open("/dev/zero", os.O_RDWR),
        }
        for label, descriptor in handed.items():
            self.addCleanup(os.close, descriptor)
            for stream in ("stdin", "stdout", "stderr"):
                with self.subTest(label, stream=stream):
                    self.refuse("setup", **{stream: descriptor})
        with open(self.project / ".env", "rb") as plain:
            self.launch(self.spec(["/bin/true"]), stdin=plain).communicate(timeout=30)


if __name__ == "__main__":
    unittest.main()
