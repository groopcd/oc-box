"""Synthetic offer/PTY and readback tests; no installed run or Podman."""

from contextlib import ExitStack
from copy import deepcopy
import json
from pathlib import Path
import os
import select
import signal
import stat
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
from textwrap import indent
from time import monotonic, sleep
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from oc_box import entrypoint_migration as migration, history_recovery, ui_state
from tools.studio_installed_fixture import conversion_owner as conversion


_STARTED = "2026-01-01T00:00:00Z"
_STOPPED = "2026-01-01T00:00:01Z"


def _frame(*paints, end=True):
    return (
        conversion._SYNC_START
        + b"".join(paints)
        + (conversion._SYNC_END if end else b"")
    )


def _row(line, column, fg, bg, text):
    def color(channel, value):
        if isinstance(value, tuple):
            return f"\x1b[{channel};2;" + ";".join(map(str, value)) + "m"
        return f"\x1b[{channel};5;{value}m"

    return (f"\x1b[{line};{column}H" + color(38, fg) + color(48, bg) + text).encode()


class QuitScreenTest(unittest.TestCase):
    def test_exact_focused_option_and_query_are_two_complete_rendered_rows(self):
        for style in conversion._DIALOG_STYLES:
            muted, white, dialog, focused = style
            with self.subTest(style=style):
                palette = conversion._QuitScreen()
                for byte in _frame(_row(10, 35, muted, dialog, "Search commands ")):
                    palette.feed(bytes((byte,)))
                position = palette.palette()
                self.assertEqual(position, (10, 35, style))
                query = _row(10, 35, white, dialog, "Exit the ap ")
                result = _row(12, 32, white, focused, "   Exit the app ")
                filtered = conversion._QuitScreen()
                filtered.feed(_frame(query, result, end=False))
                self.assertFalse(filtered.selected_exit(position))
                filtered.feed(conversion._SYNC_END)
                self.assertTrue(filtered.selected_exit(position))
                filtered.feed(
                    b"\x1b]0;OC | Synthetic Studio browser fixture\x07"
                    + _frame(_row(1, 2, muted, dialog, "•"))
                )
                self.assertTrue(filtered.selected_exit(position))
                filtered.feed(_frame(_row(12, 32, white, dialog, "   Exit the app ")))
                self.assertFalse(filtered.selected_exit(position))

    def test_refuses_echo_unfocused_mispositioned_duplicate_and_control_string(self):
        style = conversion._DIALOG_STYLES[1]
        _, white, dialog, focused = style
        query = _row(10, 35, white, dialog, "Exit the ap ")
        for rendering in (
            _frame(_row(10, 35, white, dialog, "Exit the app ")),
            _frame(query, _row(12, 35, white, dialog, "Exit the app ")),
            _frame(query, _row(13, 35, white, focused, "Exit the app ")),
            _frame(query, _row(12, 35, white, focused, "Exit the apps ")),
            _frame(
                query,
                _row(12, 32, white, focused, "No Exit the app "),
                _row(14, 35, white, focused, "Exit the app "),
            ),
        ):
            with self.subTest(length=len(rendering)):
                screen = conversion._QuitScreen()
                screen.feed(rendering)
                self.assertFalse(screen.selected_exit((10, 35, style)))
        screen = conversion._QuitScreen()
        with self.assertRaises(conversion.ConversionRefused):
            screen.feed(_frame(b"\x1b]title", query, b"\x07"))
        with self.assertRaises(conversion.ConversionRefused):
            conversion._QuitScreen().feed(b"x" * (conversion._PALETTE_LIMIT + 1))


class KernelReapTest(unittest.TestCase):
    def require_kernel(self):
        try:
            conversion.require_native_reap_support()
        except conversion.ConversionRefused:
            self.skipTest("kernel does not expose the reviewed PIDFD_GET_INFO exit ABI")

    def test_requires_positive_kernel_exit_capability(self):
        def masked(fd, command, raw, mutate):
            self.assertEqual(command, conversion._PIDFD_GET_INFO)
            self.assertTrue(mutate)
            struct.pack_into("=Q", raw, 0, conversion._PIDFD_PID)

        with patch.object(conversion.fcntl, "ioctl", side_effect=masked):
            with self.assertRaisesRegex(
                conversion.ConversionRefused, "kernel-unavailable"
            ):
                conversion.require_native_reap_support()

    def test_zombie_not_yet_reaped_is_not_completion(self):
        self.require_kernel()
        with subprocess.Popen(
            [sys.executable, "-IBS", "-c", "import os; os.read(0, 1); os._exit(0)"],
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ) as child:
            fd = os.pidfd_open(child.pid)
            try:
                child.stdin.close()
                poll = select.poll()
                poll.register(fd, select.POLLIN)
                self.assertEqual(poll.poll(2000), [(fd, select.POLLIN)])
                with self.assertRaises(conversion.ConversionRefused):
                    conversion._clean_kernel_reap(fd)
                self.assertEqual(child.wait(timeout=2), 0)
                conversion._clean_kernel_reap(fd)
            finally:
                os.close(fd)

    def test_real_nonchild_reap_status_cannot_be_substituted_by_clean_worker(self):
        self.require_kernel()
        # A local synthetic server is the worker's child, never test Python's
        # child. A clean worker imitates the stock ordinary lease's masking.
        worker_code = """
import os, signal, sys
read_end, write_end = os.pipe()
child = os.fork()
if child == 0:
    os.close(write_end)
    os.read(read_end, 1)
    if sys.argv[1] == "signal":
        os.kill(os.getpid(), signal.SIGKILL)
    os._exit(int(sys.argv[1]))
os.close(read_end)
print(child, flush=True)
os.read(0, 1)
os.close(write_end)
assert os.waitpid(child, 0)[0] == child
"""
        for result in ("0", "19", "signal"):
            with self.subTest(result=result), ExitStack() as stack:
                init = stack.enter_context(
                    subprocess.Popen(
                        [sys.executable, "-IBS", "-c", "import os; os.read(0, 1)"],
                        stdin=subprocess.PIPE,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                )
                stack.callback(init.stdin.close)
                worker = stack.enter_context(
                    subprocess.Popen(
                        [sys.executable, "-IBS", "-c", worker_code, result],
                        stdin=subprocess.PIPE,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.DEVNULL,
                    )
                )
                stack.callback(worker.stdin.close)
                self.assertTrue(select.select([worker.stdout], [], [], 2)[0])
                server_pid = int(worker.stdout.readline(32))
                proc = conversion.process._open_proc(stack)
                tasks = [
                    conversion.process._pin(stack, proc, pid)
                    for pid in (init.pid, worker.pid, server_pid)
                ]
                bindings = tuple((task, task.live()) for task in tasks)
                for task, snap in bindings:
                    conversion._live_info(task, snap)
                read_end, write_end = os.pipe()
                stack.callback(os.close, read_end)
                stack.callback(os.close, write_end)
                owner = SimpleNamespace(
                    _master=read_end, _interrupted=False, _lost=False, _eof=False
                )
                ready = object()
                witness = conversion._NativeReapWitness(ready, bindings, None)
                worker.stdin.close()
                # The actual lease worker's output/exit cannot tell these
                # cases apart. Reap only the direct synthetic worker here.
                self.assertEqual(worker.wait(timeout=2), 0)
                if result == "0":
                    receipt = witness.collect(owner, monotonic() + 2)
                    self.assertIs(receipt.ready, ready)
                else:
                    with self.assertRaises(conversion.ConversionRefused):
                        witness.collect(owner, monotonic() + 2)
                with self.assertRaises(ChildProcessError):
                    os.waitid(os.P_PIDFD, tasks[-1].pidfd, os.WEXITED | os.WNOHANG)

    def test_exact_lease_argv_guarded_and_ordinary(self):
        def native_argv(arg):
            return b"\0".join((arg, b"serve", b"--stdio", b"--port", b"0", b""))

        for guarded, argument, prefix, expected in (
            (False, b"/native", b"python3", None),
            (True, b"/proc/4/fd/13", b"/usr/bin/python3\0-I\0-S\0-B", 13),
        ):
            worker = b"\0".join((prefix, b"-c", b"script", b"lease", argument, b""))
            options = dict(
                script=b"script",
                native_binary=b"/native",
                guarded=guarded,
                worker_pid=4,
            )
            with self.subTest(guarded=guarded):
                self.assertEqual(
                    conversion._exact_service_argv(
                        worker, native_argv(argument), **options
                    ),
                    expected,
                )
                for wrong, server in (
                    (
                        worker.replace(b"lease\0", b"guest-proof-lease\0"),
                        native_argv(argument),
                    ),
                    (worker, native_argv(argument).replace(b"--stdio\0", b"--help\0")),
                ):
                    with self.assertRaises(conversion.ConversionRefused):
                        conversion._exact_service_argv(wrong, server, **options)
                if guarded:
                    with self.assertRaises(conversion.ConversionRefused):
                        conversion._exact_service_argv(
                            worker,
                            native_argv(argument),
                            **(options | {"worker_pid": 5}),
                        )

    def test_native_reap_cannot_be_credited_when_init_has_already_exited(self):
        tasks = [SimpleNamespace(pidfd=fd) for fd in (10, 11, 12)]
        witness = conversion._NativeReapWitness(
            object(), tuple((task, ()) for task in tasks), None
        )
        owner = SimpleNamespace(_master=13, _interrupted=False, _lost=False, _eof=False)
        poll = Mock()
        poll.poll.return_value = [
            (11, select.POLLHUP),
            (12, select.POLLHUP),
            (10, select.POLLIN),
        ]
        with (
            patch.object(conversion.select, "poll", return_value=poll),
            patch.object(conversion, "_clean_kernel_reap") as read,
        ):
            with self.assertRaises(conversion.ConversionRefused):
                witness.collect(owner, monotonic() + 1)
            read.assert_not_called()

    def test_authenticated_native_pid_is_bound_to_exact_lease_parent_and_namespace(
        self,
    ):
        with TemporaryDirectory() as root:
            package = Path(root)
            (package / "opencode_v2_io.py").write_bytes(b"fixture")
            box = SimpleNamespace(PACKAGE=package, CONTAINER_OPENCODE="/native")
            ready = SimpleNamespace(init_pid=11, service_pid=42, guarded_digest=None)
            other, inside = (101, 102), (201, 202)

            def pinned(hpid, snapshot):
                return Mock(
                    host_pid=hpid, directory=hpid, **{"live.return_value": snapshot}
                )

            available = {
                os.getpid(): pinned(os.getpid(), ((1, 120), (os.getpid(),), other)),
                11: pinned(11, ((1, 121), (11, 1), inside)),
                12: pinned(12, ((11, 122), (12, 3), inside)),
                13: pinned(13, ((12, 123), (13, 42), inside)),
            }
            argv = {
                12: b"python3\0-c\0fixture\0lease\0/native\0",
                13: b"/native\0serve\0--stdio\0--port\0" + b"0\0",
            }
            top = b" PID HPID\n 1 11\n 3 12\n 42 13\n"
            with (
                patch.object(conversion.process, "_open_proc", return_value=7),
                patch.object(
                    conversion.process,
                    "_pin",
                    side_effect=lambda stack, proc, pid: available[pid],
                ),
                patch.object(
                    conversion.process, "_pin_namespaces", return_value=inside
                ),
                patch.object(
                    conversion.process,
                    "_read_leaf",
                    side_effect=lambda fd, name, maximum: argv[fd],
                ),
                patch.object(conversion, "_pin_server_file", return_value=(17, ())),
                patch.object(conversion._NativeReapWitness, "current"),
                ExitStack() as stack,
            ):
                witness = conversion._pin_native_lease(
                    stack, box, ready, top, monotonic() + 1
                )
                self.assertIs(witness.ready, ready)
                self.assertEqual(
                    [task.host_pid for task, _ in witness.bindings], [11, 12, 13]
                )
                with self.assertRaises(conversion.ConversionRefused):
                    conversion._pin_native_lease(
                        stack,
                        box,
                        ready,
                        b" PID HPID\n 1 11\n 42 13\n",
                        monotonic() + 1,
                    )
                available[12].live.return_value = ((11, 122), (12, 3), other)
                with self.assertRaises(conversion.ConversionRefused):
                    conversion._pin_native_lease(
                        stack, box, ready, top, monotonic() + 1
                    )


class FixtureCase(unittest.TestCase):
    def setUp(self):
        private = TemporaryDirectory()
        self.addCleanup(private.cleanup)
        self.root = Path(private.name).resolve()
        self.project = self.root / "project"
        self.project.mkdir()
        self.volume = self.root / "volume"
        self.volume.mkdir()
        wid = "a" * 32
        self.box = SimpleNamespace(
            LABEL="io.oc-box.workspace",
            container_project=lambda data: data["project"],
            BoxError=RuntimeError,
        )
        self.data = {
            "id": wid,
            "project": str(self.project),
            "container": "oc-box-" + wid,
            "home": "/root",
            "home_volume": "oc-box-home-" + wid,
            "image": "b" * 64,
            "distro": "tumbleweed",
            "version": 2,
            "ready": True,
            "opencode_version": "2.4.1",
        }
        self.row = {
            "Name": self.data["container"],
            "Id": "c" * 64,
            "Image": self.data["image"],
            "Config": {
                "Labels": {self.box.LABEL: wid, "io.oc-box.managed": "true"},
                "Entrypoint": ["/bin/sh"],
                "Cmd": ["-c", "exec sleep infinity"],
                "Env": ["PATH=" + history_recovery.history_reader.PATH],
            },
            "HostConfig": {"Init": False, "PidMode": "private"},
            "Mounts": [
                {
                    "Type": "bind",
                    "Source": str(self.project),
                    "Destination": str(self.project),
                },
                {
                    "Type": "volume",
                    "Source": str(self.volume),
                    "Name": self.data["home_volume"],
                    "Destination": self.data["home"],
                },
            ],
            "State": {
                "Running": False,
                "Paused": False,
                "Restarting": False,
                "Pid": 0,
                "Status": "exited",
                "StartedAt": _STARTED,
                "FinishedAt": _STOPPED,
            },
        }
        self.target = conversion.StoppedLegacy.bind(self.box, self.data, self.row)

    def owner(self, script, *, approve=False, env=None):
        # This is a local subprocess using the production prompt function in
        # isolation. It never enters the launcher or invokes any native code.
        source = Path(__file__).resolve().parents[1] / "src"
        argv = [
            sys.executable,
            "-IBS",
            "-c",
            f"import sys; sys.path.insert(0, {str(source)!r})\n" + script,
        ]
        child = conversion._OwnerPTY(
            argv, {"PATH": os.defpath, **(env or {})}, self.target, approve=approve
        )
        self.addCleanup(self.reap, child)
        return child

    def reap(self, child):
        child.interrupt()
        result = child.wait(deadline=monotonic() + 3)
        self.assertIsNotNone(result.exit_code)
        self.assertTrue(result.pty_eof)


class OwnerPTYTest(FixtureCase):
    def test_exact_current_prompt_both_answers_and_real_exit(self):
        for approve, code in ((False, 37), (True, 0)):
            with self.subTest(approve=approve):
                answer = b"y\n" if approve else b"n\n"
                receipt = conversion._RETIREMENT.replace(b"\r\n", b"\n")
                child = self.owner(
                    f"""
from types import SimpleNamespace
from time import monotonic
from oc_box import studio_init_offer
import os

os.write(1, b'fixture noise\\n' * 32768)
view = SimpleNamespace(
    workspace_id={self.data["id"]!r},
    project={self.data["project"]!r},
    container_id={self.row["Id"]!r},
)
with studio_init_offer.terminal() as terminal:
    assert terminal is not None
    read = terminal.line
    def line(**options):
        answer = read(**options)
        assert answer == {answer!r}
        return answer
    terminal.line = line
    approved = studio_init_offer.confirm(
        terminal, view, deadline=monotonic() + 4, cancelled=lambda: False
    )
    assert approved is {approve!r}
if approved:
    os.write(1, {receipt!r})
raise SystemExit({code})
""",
                    approve=approve,
                )
                offered = child.answer_offer(deadline=monotonic() + 3)
                self.assertTrue(offered.offer_matched)
                self.assertTrue(offered.answer_written)
                self.assertIsNone(offered.exit_code)
                self.assertLess(len(child._tail), len(self.target._review()))
                with self.assertRaises(conversion.ConversionRefused):
                    child.answer_offer(deadline=monotonic() + 1)
                result = child.wait(deadline=monotonic() + 3)
                self.assertEqual(result.exit_code, code)
                self.assertTrue(result.ordinary_exit)
                self.assertEqual(result.retirement_reported_after_answer, approve)
                self.assertEqual(child._tail, b"")

    def test_wrong_extra_duplicate_and_expired_offers_get_no_answer(self):
        review = self.target._review().replace(b"\r\n", b"\n")
        for output, expired, duplicate in (
            (b"Convert now? [y/N] ", False, False),
            (review.replace(self.target.original_id.encode(), b"e" * 64), False, False),
            (review + b"unrelated prompt ", False, False),
            (review * 2, False, True),
            (review, True, False),
        ):
            with self.subTest(expired=expired, duplicate=duplicate, length=len(output)):
                child = self.owner(
                    f"import os, select; os.write(1, {output!r}); "
                    "raise SystemExit(99 if select.select([0], [], [], 0.25)[0] else 7)",
                    approve=True,
                )
                if expired:
                    child._answer_until = monotonic() - 1
                self.assertFalse(
                    child.answer_offer(deadline=monotonic() + 1).answer_written
                )
                result = child.wait(deadline=monotonic() + 2)
                self.assertEqual(result.exit_code, 7)
                self.assertEqual(result.duplicate_offer, duplicate)
                self.assertFalse(result.ordinary_exit)

    def test_post_answer_duplicate_keeps_status_but_refuses_ordinary_exit(self):
        review = self.target._review().replace(b"\r\n", b"\n")
        child = self.owner(
            f"import os; os.write(1, {review!r}); assert os.read(0, 8) == b'n\\n'; "
            f"os.write(1, {review!r})"
        )
        self.assertTrue(child.answer_offer(deadline=monotonic() + 1).answer_written)
        result = child.wait(deadline=monotonic() + 2)
        self.assertFalse(result.ordinary_exit)
        self.assertEqual(result.exit_code, 0)
        self.assertTrue(result.duplicate_offer)

    def test_timeout_keeps_owner_and_delivers_one_interrupt(self):
        review = self.target._review().replace(b"\r\n", b"\n")
        child = self.owner(
            f"""
import os, signal
signal.signal(signal.SIGINT, lambda *_: os._exit(7))
os.write(1, {review!r})
assert os.read(0, 8) == b'n\\n'
signal.pause()
"""
        )
        self.assertTrue(child.answer_offer(deadline=monotonic() + 1).answer_written)
        interim = child.wait(deadline=monotonic() + 0.1)
        self.assertIsNone(interim.exit_code)
        self.assertFalse(interim.pty_eof)
        with patch.object(conversion.os, "kill", wraps=os.kill) as send:
            child.interrupt()
            child.interrupt()
            send.assert_called_once_with(child._child.pid, signal.SIGINT)
        result = child.wait(deadline=monotonic() + 2)
        self.assertEqual(result.exit_code, 7)
        self.assertTrue(result.pty_eof)
        self.assertFalse(result.ordinary_exit)

    def test_exact_child_signal_is_measured_but_not_ordinary(self):
        review = self.target._review().replace(b"\r\n", b"\n")
        child = self.owner(
            f"import os, signal; os.write(1, {review!r}); "
            "assert os.read(0, 8) == b'n\\n'; os.kill(os.getpid(), signal.SIGTERM)"
        )
        self.assertTrue(child.answer_offer(deadline=monotonic() + 1).answer_written)
        result = child.wait(deadline=monotonic() + 2)
        self.assertEqual(result.exit_code, -signal.SIGTERM)
        self.assertFalse(result.ordinary_exit)

    def test_exact_exit_does_not_infer_pty_eof_from_a_live_descendant(self):
        release = self.root / "release-pty"
        review = self.target._review().replace(b"\r\n", b"\n")
        child = self.owner(
            f"""
import os, signal
from pathlib import Path
from time import monotonic, sleep
signal.signal(signal.SIGHUP, signal.SIG_IGN)
os.write(1, {review!r})
assert os.read(0, 8) == b'n\\n'
if os.fork() == 0:
    limit = monotonic() + 4
    while monotonic() < limit and not Path({str(release)!r}).exists():
        sleep(0.01)
    os._exit(0)
os._exit(19)
"""
        )
        try:
            self.assertTrue(child.answer_offer(deadline=monotonic() + 1).answer_written)
            interim = child.wait(deadline=monotonic() + 0.5)
            self.assertEqual(interim.exit_code, 19)
            self.assertFalse(interim.pty_eof)
            self.assertFalse(interim.ordinary_exit)
        finally:
            release.touch()
        final = child.wait(deadline=monotonic() + 1)
        self.assertTrue(final.pty_eof)
        self.assertEqual(final.exit_code, 19)


class NativeReadbackTest(FixtureCase):
    def setUp(self):
        super().setUp()
        self.state = self.root / "registry"
        self.runtime = self.root / "runtime"
        self.state.mkdir(mode=0o700)
        (self.runtime / f"oc-box-live-{os.getuid()}").mkdir(mode=0o700, parents=True)
        self.env = {
            "OC_BOX_STATE_HOME": str(self.state),
            "XDG_RUNTIME_DIR": str(self.runtime),
        }
        self.address, self.lock = conversion._native_paths(
            self.state, self.runtime, self.data["id"]
        )
        self.lock.parent.mkdir(mode=0o700, parents=True)
        self.lock.touch(mode=0o600)
        self.release = self.root / "release"
        self.selected = "ses_expected"
        self.control = {
            "url": "http://127.0.0.1:8888",
            "password": "c" * 43,
            "workspace": self.data["id"],
            "version": "2.4.1",
            "session": self.selected,
            "ui_state": {
                "available": True,
                "generation": "d" * 32,
                "ownerClient": "e" * 32,
            },
        }
        self.report = {
            "protocol": 1,
            "status": "valid",
            "epoch": "epoch",
            "generation": "d" * 32,
            "client": "e" * 32,
            "seq": 1,
            "routeType": "session",
            "selected": self.selected,
            "tabsEnabled": True,
            "tabs": [self.selected],
            "activeRoot": self.selected,
            "focus": "focused",
            "source": "owner-tui",
        }
        self.live = deepcopy(self.row)
        self.live["State"].update(
            Running=True,
            Status="running",
            Pid=123,
            StartedAt="2026-01-01T00:00:02Z",
        )
        self.after = deepcopy(self.live)
        self.after["State"].update(
            Running=False,
            Status="exited",
            Pid=0,
            FinishedAt="2026-01-01T00:00:03Z",
        )

    def controlled_owner(self, *, approve=False, raw=True, interaction=None):
        review = self.target._review().replace(b"\r\n", b"\n")
        expected = b"y\n" if approve else b"n\n"
        interaction = (
            interaction
            or f"""
limit = monotonic() + 6
while monotonic() < limit and not Path({str(self.release)!r}).exists():
    assert not select.select([0], [], [], 0.02)[0], 'unexpected TUI input'
"""
        )
        child = self.owner(
            f"""
import fcntl, os, select, tty
from pathlib import Path
from time import monotonic
with open({str(self.lock)!r}, 'a+') as lock:
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    os.write(1, {review!r})
    assert os.read(0, 8) == {expected!r}
    if {raw!r}:
        tty.setraw(0)
    Path({str(self.root / "raw-checked")!r}).touch()
{indent(interaction, "    ")}
""",
            env=self.env,
            approve=approve,
        )
        self.assertTrue(child.answer_offer(deadline=monotonic() + 1).answer_written)
        deadline = monotonic() + 1
        while not (self.root / "raw-checked").exists() and monotonic() < deadline:
            child.wait(deadline=monotonic() + 0.05)
        self.assertTrue((self.root / "raw-checked").exists())
        return child

    def request(self, container, endpoint, method, route, body, *, deadline):
        self.assertEqual(container, self.live["Id"])
        self.assertEqual(endpoint["url"], self.control["url"])
        self.assertLess(monotonic(), deadline)
        if route == "/api/info":
            self.assertEqual((method, body), ("GET", None))
            return {
                "version": "2.4.1",
                "pid": 42,
                "hostname": "fixture",
                "urls": [self.control["url"]],
                "paths": {"tmp": "/tmp/opencode"},
                "capabilities": {"persistentPty": True},
            }
        if route == ui_state._target("snapshot", str(self.project)):
            self.assertEqual(method, "POST")
            return {"output": self.report}
        self.assertEqual(
            (method, route, body), ("GET", "/api/session/" + self.selected, None)
        )
        return {
            "data": {
                "id": self.selected,
                "projectID": "fixture",
                "location": {"directory": str(self.project)},
            }
        }

    def observe(self, child, inspect=None, request=None):
        with patch.object(conversion, "_owner_info", return_value=self.control) as info:
            ready = child.observe_native_ready(
                self.box,
                self.selected,
                inspect=inspect or (lambda **_: (self.data, self.live)),
                request=request or self.request,
                deadline=monotonic() + 2,
            )
        self.assertEqual(info.call_count, 2)
        self.assertEqual(
            info.call_args.args[:3], (self.address, self.data["id"], child._child.pid)
        )
        return ready

    def palette_owner(self, result, *, expect_enter=False, redraw=b""):
        palette = _frame(_row(10, 35, 8, 233, "Search commands "))
        redraw_path = str(self.root / "redraw")
        drawn_path = str(self.root / "redrawn")
        interaction = f"""
def consume(expected):
    data = b''
    assert select.select([0], [], [], 4)[0]
    while len(data) < len(expected):
        assert select.select([0], [], [], 1)[0]
        data += os.read(0, len(expected) - len(data))
    assert data == expected

consume(b'\\x10')
os.write(1, {palette!r})
consume(b'Exit the ap')
os.write(1, {result!r})
if {expect_enter!r}:
    consume(b'\\r')
    assert not select.select([0], [], [], 0.05)[0]
else:
    limit = monotonic() + 5
    while monotonic() < limit and not Path({str(self.release)!r}).exists():
        if {bool(redraw)!r} and Path({redraw_path!r}).exists() and not Path({drawn_path!r}).exists():
            os.write(1, {redraw!r})
            Path({drawn_path!r}).touch()
        assert not select.select([0], [], [], 0.01)[0], 'unverified Enter delivered'
"""
        return self.controlled_owner(interaction=interaction)

    def dispatch(self, child, ready, *, request=None, seconds=2):
        with patch.object(conversion, "_owner_info", return_value=self.control):
            child.dispatch_native_quit(
                self.box,
                ready,
                inspect=lambda **_: (self.data, self.live),
                request=request or self.request,
                deadline=monotonic() + seconds,
            )

    def test_one_exact_native_quit_dispatch_and_different_owner_refusal(self):
        rendered = _frame(
            _row(10, 35, 15, 233, "Exit the ap "),
            _row(12, 32, 15, 237, "   Exit the app "),
        )
        child = self.palette_owner(rendered, expect_enter=True)
        ready = self.observe(child)
        with self.assertRaisesRegex(conversion.ConversionRefused, "quit-unavailable"):
            self.dispatch(child, deepcopy(ready))
        self.dispatch(child, ready)
        with self.assertRaisesRegex(conversion.ConversionRefused, "quit-unavailable"):
            self.dispatch(child, ready)
        end = child.wait(deadline=monotonic() + 2)
        self.assertTrue(end.quit_dispatched)
        self.assertTrue(end.ordinary_exit)
        self.assertEqual(end.exit_code, 0)

    def test_native_reap_custody_is_armed_before_quit_and_consumed_once(self):
        rendered = _frame(
            _row(10, 35, 15, 233, "Exit the ap "),
            _row(12, 32, 15, 237, "   Exit the app "),
        )
        child = self.palette_owner(rendered, expect_enter=True)
        ready = self.observe(child)
        witness = Mock(ready=ready, attempted=False)
        witness.collect.return_value = conversion.NativeServiceReap(ready)
        raw = b" PID HPID\n 1 123\n 42 345\n"
        top = Mock(return_value=raw)
        with (
            patch.object(conversion, "_owner_info", return_value=self.control),
            patch.object(conversion, "require_native_reap_support"),
            patch.object(conversion, "_pin_native_lease", return_value=witness) as pin,
            child.arm_native_reap(
                self.box,
                ready,
                top=top,
                inspect=lambda **_: (self.data, self.live),
                request=self.request,
                deadline=monotonic() + 2,
            ) as held,
        ):
            self.assertIs(held, witness)
            self.assertEqual(top.call_args.args, (self.live["Id"],))
            self.assertEqual(
                top.call_args.kwargs["maximum"], conversion.process.MAX_TOP_BYTES
            )
            self.assertEqual(pin.call_args.args[1:4], (self.box, ready, raw))
            with self.assertRaises(conversion.ConversionRefused):
                child.observe_native_reap(held, deadline=monotonic() + 2)
            self.dispatch(child, ready)
            self.assertGreaterEqual(witness.current.call_count, 4)
            receipt = child.observe_native_reap(held, deadline=monotonic() + 2)
            self.assertIs(receipt.ready, ready)
            with self.assertRaises(conversion.ConversionRefused):
                child.observe_native_reap(held, deadline=monotonic() + 2)
            witness.collect.assert_called_once()
        self.assertIsNone(child._native_reap)
        self.assertTrue(child.wait(deadline=monotonic() + 2).quit_dispatched)

    def test_unavailable_kernel_witness_never_falls_through_to_quit(self):
        child = self.controlled_owner()
        ready = self.observe(child)
        with patch.object(
            conversion,
            "require_native_reap_support",
            side_effect=conversion.ConversionRefused(
                "conversion-native-reap-kernel-unavailable"
            ),
        ):
            with self.assertRaisesRegex(
                conversion.ConversionRefused, "kernel-unavailable"
            ):
                with child.arm_native_reap(
                    self.box,
                    ready,
                    top=Mock(),
                    inspect=Mock(),
                    request=Mock(),
                    deadline=monotonic() + 2,
                ):
                    self.fail("unsupported kernel armed a native reap")
        with self.assertRaisesRegex(
            conversion.ConversionRefused, "native-reap-unverified"
        ):
            self.dispatch(child, ready)
        self.release.touch()
        end = child.wait(deadline=monotonic() + 2)
        self.assertEqual(end.exit_code, 0)
        self.assertFalse(end.quit_dispatched)

    def test_inactive_or_superseded_option_never_sends_enter(self):
        query = _row(10, 35, 15, 233, "Exit the ap ")
        inactive = _row(12, 32, 15, 233, "   Exit the app ")
        active = _row(12, 32, 15, 237, "   Exit the app ")
        for selected in (False, True):
            with self.subTest(initially_selected=selected):
                child = self.palette_owner(
                    _frame(query, active if selected else inactive),
                    redraw=_frame(inactive) if selected else b"",
                )
                ready = self.observe(child)
                calls = 0

                def recheck(*args, deadline):
                    nonlocal calls
                    if args[3] == "/api/info":
                        calls += 1
                    if selected and calls == 3 and args[3] == "/api/info":
                        (self.root / "redraw").touch()
                        while not (self.root / "redrawn").exists():
                            self.assertLess(monotonic(), deadline)
                            sleep(0.01)
                    return self.request(*args, deadline=deadline)

                with self.assertRaisesRegex(
                    conversion.ConversionRefused, "palette-unverified"
                ):
                    self.dispatch(child, ready, request=recheck, seconds=1)
                with self.assertRaisesRegex(
                    conversion.ConversionRefused, "quit-unavailable"
                ):
                    self.dispatch(child, ready)
                self.release.touch()
                end = child.wait(deadline=monotonic() + 2)
                self.assertEqual(end.exit_code, 0)
                self.assertFalse(end.quit_dispatched)
                self.release.unlink()
                (self.root / "raw-checked").unlink()

    def test_selected_owner_and_same_generation_released_without_claiming_native_quit(
        self,
    ):
        child = self.controlled_owner()
        ready = self.observe(child)
        self.assertEqual((ready.selected_root, ready.service_pid), (self.selected, 42))
        with self.assertRaisesRegex(
            conversion.ConversionRefused, "completion-unobserved"
        ):
            child.stopped_after_native(
                self.box, inspect=Mock(), deadline=monotonic() + 1
            )
        self.release.touch()
        result = child.wait(deadline=monotonic() + 2)
        self.assertEqual(result.exit_code, 0)
        self.assertTrue(result.pty_eof)
        substitute = deepcopy(self.after)
        substitute["State"]["StartedAt"] = _STOPPED
        with self.assertRaisesRegex(conversion.ConversionRefused, "stop-unverified"):
            child.stopped_after_native(
                self.box,
                inspect=lambda **_: (self.data, substitute),
                deadline=monotonic() + 1,
            )
        self.address.touch(mode=0o600)
        with self.assertRaisesRegex(conversion.ConversionRefused, "stop-unverified"):
            child.stopped_after_native(
                self.box,
                inspect=lambda **_: (self.data, self.after),
                deadline=monotonic() + 1,
            )
        self.address.unlink()
        self.assertEqual(
            child.stopped_after_native(
                self.box,
                inspect=lambda **_: (self.data, self.after),
                deadline=monotonic() + 1,
            ),
            result,
        )
        self.lock.rename(self.lock.with_suffix(".parked"))
        self.lock.touch(mode=0o600)
        with self.assertRaisesRegex(conversion.ConversionRefused, "lock-changed"):
            child.stopped_after_native(
                self.box,
                inspect=Mock(),
                deadline=monotonic() + 1,
            )

    def test_no_readiness_from_canonical_pty_or_different_native_client(self):
        child = self.controlled_owner(raw=False)
        request = Mock()
        with self.assertRaisesRegex(
            conversion.ConversionRefused, "foreground-unverified"
        ):
            child.observe_native_ready(
                self.box,
                self.selected,
                inspect=Mock(),
                request=request,
                deadline=monotonic() + 1,
            )
        request.assert_not_called()
        self.release.touch()
        self.assertEqual(child.wait(deadline=monotonic() + 2).exit_code, 0)
        self.release.unlink()
        (self.root / "raw-checked").unlink()
        child = self.controlled_owner()
        self.report.update(source="single-tui", client="f" * 32)
        with self.assertRaisesRegex(
            conversion.ConversionRefused, "selection-unverified"
        ):
            self.observe(child)
        self.release.touch()
        self.assertEqual(child.wait(deadline=monotonic() + 2).exit_code, 0)

    def test_approval_readiness_pins_replacement_and_rechecks_running_identity(self):
        self.live["Id"] = "f" * 64
        self.live["Image"] = self.data["image"] = "2" * 64
        self.data[migration.RECEIPT] = {
            "id": self.live["Id"],
            "bootstrap": False,
            "volume": migration.volume_stamp(self.volume),
        }
        self.live["HostConfig"]["Init"] = True
        self.live["Config"].update(
            Cmd=["-c", history_recovery.PASSIVE_COMMAND],
            CreateCommand=["--volume", f"{self.data['home_volume']}:/root:rw,nocopy"],
        )
        self.control["_runtime_container"] = self.live["Id"]
        self.control["_runtime_digest"] = "1" * 64
        child = self.controlled_owner(approve=True)
        changed = deepcopy(self.live)
        changed["State"]["Pid"] += 1
        inspect = Mock(side_effect=[(self.data, self.live), (self.data, changed)])
        with self.assertRaisesRegex(conversion.ConversionRefused, "readiness-changed"):
            self.observe(child, inspect)
        self.assertEqual(self.observe(child).container.container, self.live["Id"])
        self.release.touch()
        self.assertEqual(child.wait(deadline=monotonic() + 2).exit_code, 0)

    def test_native_readiness_refuses_credential_drift_between_observations(self):
        child = self.controlled_owner()
        original = self.observe(child)
        self.assertIs(self.observe(child), original)
        self.control["password"] = "f" * 43
        with self.assertRaisesRegex(conversion.ConversionRefused, "readiness-changed"):
            self.observe(child)
        self.assertIs(child._native, original)
        self.release.touch()
        self.assertEqual(child.wait(deadline=monotonic() + 2).exit_code, 0)

    def test_native_service_change_during_selection_does_not_seal_readiness(self):
        child = self.controlled_owner()
        pids = iter((42, 43))

        def rebind(container, endpoint, method, route, body, *, deadline):
            value = self.request(
                container, endpoint, method, route, body, deadline=deadline
            )
            if route == "/api/info":
                value["pid"] = next(pids)
            return value

        with self.assertRaisesRegex(
            conversion.ConversionRefused, "selection-unverified"
        ):
            self.observe(child, request=rebind)
        self.assertIsNone(child._native)
        self.release.touch()
        self.assertEqual(child.wait(deadline=monotonic() + 2).exit_code, 0)

    def test_controller_demands_exact_kernel_peer_and_single_complete_info_frame(self):
        self.address.touch(mode=0o600)
        physical = self.address.lstat()
        sock = os.stat_result((stat.S_IFSOCK | 0o600, *physical[1:]))
        for peer, frame in (
            (34, b""),
            (33, b'{"sentinel": true}\n{}\n'),
            (33, json.dumps(self.control).encode() + b"\n"),
        ):
            with self.subTest(peer=peer, framed=frame.endswith(b"\n")):
                stream = Mock()
                stream.__enter__ = Mock(return_value=stream)
                stream.__exit__ = Mock(return_value=None)
                stream.getsockopt.return_value = struct.pack(
                    "3i", peer, os.getuid(), os.getgid()
                )
                stream.recv.side_effect = [frame, b""]
                with (
                    patch.object(Path, "lstat", return_value=sock),
                    patch.object(conversion.socket, "socket", return_value=stream),
                ):
                    if peer == 33 and frame.count(b"\n") == 1:
                        self.assertEqual(
                            conversion._owner_info(
                                self.address,
                                self.data["id"],
                                33,
                                monotonic() + 1,
                            ),
                            self.control,
                        )
                    else:
                        with self.assertRaises(conversion.ConversionRefused):
                            conversion._owner_info(
                                self.address, self.data["id"], 33, monotonic() + 1
                            )
                if peer == 34:
                    stream.sendall.assert_not_called()
                else:
                    stream.sendall.assert_called_once_with(
                        (
                            json.dumps({"action": "info", "workspace": self.data["id"]})
                            + "\n"
                        ).encode()
                    )


class InstalledInputTest(FixtureCase):
    def setUp(self):
        super().setUp()
        launcher = self.root / "oc-box"
        launcher.touch()
        self.podman = self.root / "podman"
        binary = Path(sys.executable).resolve()
        self.podman.symlink_to(binary)
        self.env = {
            "PATH": str(self.root),
            "OPENCODE_DISABLE_MODELS_FETCH": "1",
            "OPENCODE_DISABLE_AUTOUPDATE": "1",
            "OC_BOX_UPDATE_CHECKED": "1",
        }
        for key in conversion._PRIVATE_DIRS:
            directory = self.root / key.lower()
            directory.mkdir(mode=0o700)
            self.env[key] = str(directory)
        for key in conversion._STORE_SELECTORS:
            selector = self.root / key.lower()
            selector.touch(mode=0o600)
            self.env[key] = str(selector)
        self.plan = conversion.InstalledStart(
            self.root, launcher, binary, self.env, self.target, False
        )

    def test_one_fixed_installed_start_after_recheck(self):
        deadline = monotonic() + 2
        read_deadlines = []

        def recheck(*, deadline):
            read_deadlines.append(deadline)
            return self.target

        with patch.object(conversion, "_OwnerPTY") as spawn:
            self.assertIs(
                self.plan.launch(recheck=recheck, deadline=deadline), spawn.return_value
            )
            self.assertEqual(read_deadlines, [deadline])
            spawn.assert_called_once_with(
                [
                    self.plan.launcher,
                    "start",
                    "--project",
                    str(self.project),
                    "--no-vault",
                ],
                self.env,
                self.target,
                approve=False,
            )
            with self.assertRaises(conversion.ConversionRefused):
                self.plan.launch(recheck=recheck, deadline=deadline)

    def test_recheck_wrong_engine_and_non_allowlisted_environment_prevent_spawn(self):
        wrapper = self.root / "engine-wrapper"
        wrapper.write_text("#!/bin/sh\nexit 1\n")
        wrapper.chmod(0o700)
        self.podman.unlink()
        self.podman.symlink_to(wrapper)
        for engine, extra, result in (
            (self.plan.engine, {}, self.target),
            (wrapper, {}, self.target),
            (self.plan.engine, {"OPENAI_API_KEY": "synthetic"}, self.target),
            (self.plan.engine, {"HOME": str(self.root)}, self.target),
            (self.plan.engine, {"CONTAINERS_CONF": str(self.podman)}, self.target),
            (self.plan.engine, {}, None),
        ):
            with self.subTest(
                engine=engine.name, secret=bool(extra), rechecked=result is not None
            ):
                plan = conversion.InstalledStart(
                    self.root,
                    self.plan.launcher,
                    engine,
                    {**self.env, **extra},
                    self.target,
                    True,
                )
                with patch.object(conversion, "_OwnerPTY") as spawn:
                    with self.assertRaisesRegex(
                        conversion.ConversionRefused,
                        "^conversion-start-input-unverified$",
                    ):
                        plan.launch(
                            recheck=lambda **_: result, deadline=monotonic() + 2
                        )
                    spawn.assert_not_called()
                if engine == wrapper:
                    self.podman.unlink()
                    self.podman.symlink_to(self.plan.engine)

    def test_expired_recheck_does_not_dispatch(self):
        with (
            patch.object(conversion, "monotonic", side_effect=[100.0, 102.0]),
            patch.object(conversion, "_OwnerPTY") as spawn,
        ):
            with self.assertRaises(conversion.ConversionRefused):
                self.plan.launch(recheck=lambda **_: self.target, deadline=101.0)
            spawn.assert_not_called()


class ContainerReadbackTest(FixtureCase):
    def decline(self, row, **inventory):
        expected = {
            "containers": {self.row["Id"]},
            "images": {self.data["image"]},
            "volumes": {self.data["home_volume"]},
        }
        return conversion.stopped_decline_readback(
            self.box, self.target, self.data, row, **(expected | inventory)
        )

    def test_decline_reads_unchanged_or_ordinarily_restarted_exact_legacy(self):
        self.assertFalse(self.decline(self.row).new_start_generation)
        after = deepcopy(self.row)
        after["State"].update(StartedAt=_STOPPED, FinishedAt="2026-01-01T00:00:02Z")
        self.assertTrue(self.decline(after).new_start_generation)
        with self.assertRaises(conversion.ConversionRefused):
            self.decline(after, images={self.data["image"], "d" * 64})
        with self.assertRaises(conversion.ConversionRefused):
            self.decline(after, containers={"e" * 64})
        after["State"]["Pid"] = 123
        with self.assertRaises(conversion.ConversionRefused):
            self.decline(after)
        self.volume.rename(self.root / "parked-volume")
        self.volume.mkdir()
        with self.assertRaises(conversion.ConversionRefused):
            self.decline(self.row)

    def test_replacement_requires_exact_absence_receipt_and_nocopy_stopped_mounts(self):
        data, current = deepcopy(self.data), deepcopy(self.row)
        data["image"] = current["Image"] = "d" * 64
        current["Id"] = "e" * 64
        data[migration.RECEIPT] = {
            "id": current["Id"],
            "bootstrap": False,
            "volume": migration.volume_stamp(self.volume),
        }
        current["HostConfig"]["Init"] = True
        current["Config"].update(
            Cmd=["-c", history_recovery.PASSIVE_COMMAND],
            CreateCommand=["--volume", f"{data['home_volume']}:/root:rw,nocopy"],
        )

        def verify(exists):
            return conversion.stopped_replacement_readback(
                self.box,
                self.target,
                data,
                current,
                containers={current["Id"]},
                volumes={data["home_volume"]},
                original_exists_exit=exists,
            )

        self.assertEqual(verify(1), current["Id"])
        for unknown in (None, True, 0, 125):
            with (
                self.subTest(unknown=unknown),
                self.assertRaises(conversion.ConversionRefused),
            ):
                verify(unknown)
        data[migration.RETIRE] = {}
        with self.assertRaises(conversion.ConversionRefused):
            verify(1)
        del data[migration.RETIRE]
        current["Config"]["CreateCommand"][1] = f"{data['home_volume']}:/root:rw"
        with self.assertRaises(conversion.ConversionRefused):
            verify(1)


if __name__ == "__main__":
    unittest.main()
