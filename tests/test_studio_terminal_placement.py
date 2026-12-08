"""Closed synthetic mount-table and daemon pathname checks."""

from contextlib import ExitStack
import os
from pathlib import Path
import socket
import stat
from tempfile import TemporaryDirectory
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from oc_box import studio_terminal_placement as terminal


_HOME = b"/work/home"
_RUN = b"c084bc61-fdfc-4c1d-9350-0b7e8d90a329"
_ROWS = (
    b"12 1 0:10 / / rw - overlay overlay rw\n"
    b"13 12 0:11 / /work/home rw - ext4 /dev/sda rw\n"
    b"14 12 0:12 / /tmp rw,nosuid,nodev,noexec - tmpfs tmpfs rw\n"
    b"15 12 0:13 / /dev rw,nosuid - tmpfs tmpfs rw\n"
    b"16 15 0:14 / /dev/pts rw,nosuid,noexec - devpts devpts rw,ptmxmode=666\n"
    b"17 12 0:15 / /proc ro,nosuid,nodev,noexec - proc proc ro\n"
)


class StockTerminalPlacementTests(unittest.TestCase):
    def test_exact_private_mount_table_does_not_authorize_a_home_submount(self):
        parse = terminal.authority.linux._mounts
        self.assertEqual(terminal._mounts(parse(_ROWS), 12, _HOME, 13), (14, 15, 16))
        for name, rows in (
            ("inherited-tmp", _ROWS.replace(b"14 12", b"14 1")),
            ("devpts-alias", _ROWS + b"18 12 0:14 / /alias rw - devpts devpts rw\n"),
            ("ptmx-alias", _ROWS + b"18 15 0:15 / /dev/ptmx rw - tmpfs tmpfs rw\n"),
            ("pty-overmount", _ROWS + b"18 16 0:15 / /dev/pts/0 rw - tmpfs tmpfs rw\n"),
            ("socket-overmount", _ROWS + b"18 14 0:15 / /tmp/d rw - tmpfs tmpfs rw\n"),
            (
                "registration-overmount",
                _ROWS
                + b"18 13 0:15 / /work/home/.local/state/opencode/pty rw - tmpfs tmpfs rw\n",
            ),
            (
                "shared-tmp",
                _ROWS.replace(
                    b"nodev,noexec - tmpfs", b"nodev,noexec shared:2 - tmpfs"
                ),
            ),
            (
                "readonly-devpts",
                _ROWS.replace(b"devpts rw,ptmxmode", b"devpts ro,ptmxmode"),
            ),
            (
                "inert-devpts",
                _ROWS.replace(
                    b"rw,nosuid,noexec - devpts", b"rw,nosuid,nodev,noexec - devpts"
                ),
            ),
            ("root-of-devpts", _ROWS.replace(b"0:14 / ", b"0:14 /alias ")),
        ):
            with self.subTest(case=name), self.assertRaises(ValueError):
                terminal._mounts(parse(rows), 12, _HOME, 13)

    def test_only_exact_stock_daemon_argv_supplies_the_runtime_leaf(self):
        binary = os.fsencode("/" + terminal.shell_view._DAEMON)
        argv = b"\0".join(
            (
                binary,
                b"daemon",
                b"--runtime-dir",
                _HOME + b"/.local/state/opencode/pty",
                b"--name",
                _RUN,
                b"",
            )
        )
        self.assertEqual(terminal._daemon_run(argv, _HOME), _RUN)
        self.assertEqual(
            terminal._socket_name(_HOME, _RUN),
            b"8dc8375eb8775764f510ee8a95092115.sock",
        )
        for raw in (
            argv[:-1],
            argv.replace(_RUN, b"../" + _RUN),
            argv.replace(_HOME, b"/other"),
            argv.replace(binary, b"/other/daemon"),
            argv + b"--alternate",
        ):
            with (
                self.subTest(argv=raw),
                self.assertRaises(terminal.TerminalPlacementError),
            ):
                terminal._daemon_run(raw, _HOME)

    def test_daemon_name_metadata_accepts_only_the_exact_nofollow_inode_type(self):
        with TemporaryDirectory(prefix="studio-placement-") as scratch:
            root = Path(scratch)
            path = root / "socket"
            with socket.socket(socket.AF_UNIX) as stream:
                stream.bind(str(path))
                path.chmod(0o600)
                with ExitStack() as held:
                    directory = terminal.authority._open(held, root, terminal._DIR)
                    selected = terminal._path(
                        held, directory, b"socket", flags=terminal._PATH
                    )
                    self.assertEqual(
                        terminal._mode(
                            selected, stat.S_ISSOCK, 0o600, os.geteuid()
                        ).st_ino,
                        path.stat().st_ino,
                    )
                    (root / "alias").symlink_to(path)
                    with self.assertRaises(ValueError):
                        alias = terminal._path(
                            held, directory, b"alias", flags=terminal._PATH
                        )
                        terminal._mode(alias, stat.S_ISSOCK, 0o600, os.geteuid())

    def test_daemon_listener_must_own_the_pinned_live_path(self):
        with (
            TemporaryDirectory(prefix="studio-listener-", dir="/tmp") as scratch,
            ExitStack() as held,
        ):
            path = Path(scratch) / "socket"
            address = os.fsencode(path)
            task = terminal.authority._open(held, f"/proc/{os.getpid()}", terminal._DIR)
            original = held.enter_context(socket.socket(socket.AF_UNIX))
            original.bind(address)
            original_path = terminal.authority._open(held, path, terminal._PATH)
            deadline = monotonic() + 5
            with self.assertRaises(terminal.TerminalPlacementError):
                terminal._daemon_listener(task, address, original_path, deadline)

            original.listen()
            identity = terminal._daemon_listener(task, address, original_path, deadline)
            self.assertEqual(identity[0], os.fstat(original.fileno()).st_ino)
            self.assertEqual(
                terminal._daemon_listener(task, address, original_path, deadline),
                identity,
            )

            # The old listener still advertises the same pathname in procfs.
            # Its filesystem inode is no longer the one a caller resolves.
            path.unlink()
            replacement = held.enter_context(socket.socket(socket.AF_UNIX))
            replacement.bind(address)
            new_path = terminal.authority._open(held, path, terminal._PATH)
            with self.assertRaises(terminal.TerminalPlacementError):
                terminal._daemon_listener(task, address, new_path, deadline)
            replacement.listen()
            with self.assertRaises(terminal.TerminalPlacementError):
                terminal._daemon_listener(task, address, new_path, deadline)

    def test_held_registration_and_socket_names_cannot_reselect_a_replacement(self):
        with (
            TemporaryDirectory(prefix="studio-placement-") as scratch,
            ExitStack() as held,
        ):
            root = Path(scratch)
            home = root / "home"
            daemon_dir = home / ".local/state/opencode/pty" / _RUN.decode()
            daemon_dir.mkdir(mode=0o700, parents=True)
            registration = daemon_dir / "service.json"
            registration.write_bytes(b"synthetic-metadata")
            registration.chmod(0o600)
            tmp = root / "tmp"
            tmp.mkdir()
            sockets = tmp / f"opencode-pty-{os.geteuid()}"
            sockets.mkdir(mode=0o700)
            endpoint = sockets / terminal._socket_name(_HOME, _RUN).decode()
            stream = held.enter_context(socket.socket(socket.AF_UNIX))
            stream.bind(str(endpoint))
            endpoint.chmod(0o600)
            observer = object.__new__(terminal._TerminalPlacement)
            observer._pins, observer._home = held, _HOME
            observer._live = True
            observer._daemon = observer._observed = observer._listener = None
            observer._devices = (terminal.authority._open(held, tmp, terminal._DIR),)
            observer._local = SimpleNamespace(
                _proc=terminal.authority._open(held, "/proc", terminal._DIR),
                _profile=SimpleNamespace(
                    home=terminal.authority._open(held, home, terminal._DIR)
                ),
            )
            observer._view = Mock()
            observer.check = Mock(return_value=observer)
            daemon = object.__new__(terminal.terminal._Process)
            daemon.pid = os.getpid()
            daemon._exe = os.stat(f"/proc/{daemon.pid}/exe")
            daemon.current = Mock()
            argv = b"\0".join(
                (
                    os.fsencode("/" + terminal.shell_view._DAEMON),
                    b"daemon",
                    b"--runtime-dir",
                    _HOME + b"/.local/state/opencode/pty",
                    b"--name",
                    _RUN,
                    b"",
                )
            )
            payload = {b"cmdline": argv, b"environ": b""}
            with (
                patch.object(
                    terminal.authority.linux,
                    "_proc_read",
                    side_effect=lambda fd, name, cap: payload[name],
                ),
                patch.object(terminal, "_daemon_listener", return_value=(9, (10, 11))),
            ):
                deadline = monotonic() + 5
                self.assertIs(
                    observer.check_daemon(daemon, deadline=deadline), observer
                )
                _directory_pin, registration_pin, *_ = observer._observed
                self.assertTrue(
                    os.path.samestat(os.fstat(registration_pin), registration.stat())
                )
                replacement = daemon_dir / "replacement"
                replacement.write_bytes(b"synthetic-metadata")
                replacement.chmod(0o600)
                replacement.replace(registration)
                with self.assertRaises(terminal.TerminalPlacementError):
                    observer.check_daemon(daemon, deadline=deadline)
                self.assertFalse(observer._live)
