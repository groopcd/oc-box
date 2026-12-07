"""Offline tests for the root-to-stock-case crop handoff."""

from contextlib import ExitStack, nullcontext
from dataclasses import replace
from hashlib import sha256
import os
from pathlib import Path
import socket
import struct
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from tools.studio_installed_fixture import original_capture_admission as gate
from tools.studio_installed_fixture import original_live_capture as live


_BOOT = b"c2d1a987-1437-4dab-912e-94323a32fb17\n"
_ADMISSION = "1c" * 32
_COMMIT = "45" * 20
_SOURCE = "7d" * 32
_WORKER = "2e" * 32
_PLAN = ("brave", 1012, 1013, _BOOT, _ADMISSION, _COMMIT, _SOURCE)
_PACKET = (
    gate._FRAME.pack(
        b"ORC1",
        0,
        1012,
        1013,
        _BOOT,
        gate._binding(_ADMISSION, _COMMIT),
        bytes.fromhex(_SOURCE),
        bytes.fromhex(_WORKER),
        b"c12",
        b":1",
        1731,
        1732,
        1733,
        1734,
    )
    + b"Z" * 32
)


class OriginalCaptureAdmissionTests(unittest.TestCase):
    def test_exact_role_boot_account_source_and_case_binding(self):
        self.assertEqual(
            gate._decode(_PACKET, *_PLAN),
            ("c12", ":1", (1731, 1732, 1733, 1734), bytes.fromhex(_WORKER)),
        )
        for field, wrong in enumerate(
            (
                "firefox",
                1021,
                1022,
                _BOOT.replace(b"c", b"e"),
                "e7" * 32,
                "42" * 20,
                "f0" * 32,
            )
        ):
            values = list(_PLAN)
            values[field] = wrong
            with self.subTest(field=field), self.assertRaises(gate.area.AreaUnverified):
                gate._decode(_PACKET, *values)
        with self.assertRaises(gate.area.AreaUnverified):
            gate._decode(_PACKET + b"\0", *_PLAN)

    def test_missing_guest_refuses_before_build_or_desktop_reads(self):
        with (
            patch.object(
                gate, "_guest", side_effect=gate.area.AreaUnverified(gate._REFUSED)
            ),
            patch.object(gate, "_sources") as sources,
            patch.object(gate, "_Profile") as profile,
        ):
            with (
                self.assertRaises(gate.area.AreaUnverified),
                gate.build_worker(
                    Path("/unused"),
                    Path("/unused/build"),
                    {},
                    role="brave",
                    boot=_BOOT,
                    admission_sha256=_ADMISSION,
                    deadline=monotonic() + 1,
                ),
            ):
                self.fail("unqualified build")
            sender, receiver = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            with (
                sender,
                self.assertRaises(gate.area.AreaUnverified),
                gate.receive_desktop(
                    receiver,
                    role="brave",
                    boot=_BOOT,
                    admission_sha256=_ADMISSION,
                    source_commit=_COMMIT,
                    source=Path("/unused"),
                    deadline=monotonic() + 1,
                ),
            ):
                self.fail("unqualified desktop")
            self.assertEqual(receiver.fileno(), -1)
            sources.assert_not_called()
            profile.assert_not_called()

    def test_build_reads_only_candidate_files_and_rejects_changed_bytes(self):
        with TemporaryDirectory(prefix="studio-area-build-") as temp:
            root = Path(temp)
            source, build = root / "candidate", root / "out"
            source.mkdir()
            for name in gate._FILES:
                (source / name).write_bytes(f"/* fixture {name} */\n".encode())
            pins = {
                name: sha256((source / name).read_bytes()).hexdigest()
                for name in gate._FILES
            }
            scope = dict(
                role="brave",
                boot=_BOOT,
                admission_sha256=_ADMISSION,
                deadline=monotonic() + 2,
            )

            def compile_worker(command, *, cwd, env, **_):
                self.assertEqual(command[0], Path("/usr/bin/x86_64-linux-gnu-gcc-14"))
                self.assertEqual(
                    {unit for unit in command if str(unit).endswith(".c")},
                    {name for name in gate._FILES if name.endswith(".c")},
                )
                self.assertEqual(env, {"PATH": "/usr/bin", "LC_ALL": "C"})
                self.assertEqual(
                    {entry.name for entry in cwd.iterdir()}, set(gate._FILES)
                )
                (cwd / "original-area-worker").write_bytes(b"\x7fELFsynthetic")
                return SimpleNamespace(returncode=0)

            if os.getuid() != 0:
                self.skipTest(
                    "fixed build-file checks require a root-owned synthetic tree"
                )
            with (
                patch.object(gate, "_guest"),
                patch.object(
                    gate, "_root_directory"
                ),  # TemporaryDirectory's parent is sticky.
                patch.object(gate.stock_window, "_safe_system_file"),
                patch.object(subprocess, "run", side_effect=compile_worker) as compiler,
            ):
                altered = dict(pins, **{gate._FILES[0]: "bc" * 32})
                with (
                    self.assertRaises(gate.area.AreaUnverified),
                    gate.build_worker(source, build, altered, **scope),
                ):
                    self.fail("unbound source")
                compiler.assert_not_called()
                with gate.build_worker(source, build, pins, **scope) as worker:
                    worker.check(_BOOT)
                    self.assertEqual(
                        worker.sha, sha256(b"\x7fELFsynthetic").hexdigest()
                    )
                    self.assertEqual(worker.admission, _ADMISSION)
                    original = worker.fd
                with self.assertRaises(OSError):
                    os.fstat(original)
                compiler.assert_called_once()

    def test_one_private_packet_credentials_and_descriptor_count(self):
        if os.getuid() != 0 or os.getgid() != 0:
            self.skipTest("positive synthetic SCM root sender needs uid/gid zero")
        for scenario in ("exact", "fewer-fds", "extra", "foreign-sender"):
            with self.subTest(scenario=scenario), ExitStack() as files:
                left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
                for end in (left, right):
                    files.enter_context(end)
                right.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
                pidfd = os.pidfd_open(os.getpid())
                files.callback(os.close, pidfd)
                count = 4 if scenario == "fewer-fds" else 5
                loans = [
                    (
                        socket.SOL_SOCKET,
                        socket.SCM_RIGHTS,
                        struct.pack(f"={count}i", *([pidfd] * count)),
                    )
                ]
                child = None
                if scenario == "foreign-sender":
                    child = os.fork()
                    if child == 0:
                        try:
                            left.sendmsg([_PACKET], loans)
                            left.shutdown(socket.SHUT_WR)
                        finally:
                            os._exit(0)
                    self.assertEqual(os.waitpid(child, 0), (child, 0))
                else:
                    left.sendmsg([_PACKET], loans)
                    if scenario == "extra":
                        self.assertEqual(left.send(b""), 0)
                    left.shutdown(socket.SHUT_WR)
                if scenario == "exact":
                    packet, received, root = gate._receive(
                        right, files, monotonic() + 2
                    )
                    self.assertEqual((packet, root), (_PACKET, os.getpid()))
                    self.assertEqual(len(set(received)), 5)
                    for fd in received:
                        gate._pid_info(fd, os.getpid())
                else:
                    with self.assertRaises(gate.area.AreaUnverified):
                        gate._receive(right, files, monotonic() + 2)

    def test_projection_checks_exact_object_and_single_use(self):
        lease = object.__new__(gate._Desktop)
        lease.check = Mock()
        browser, tab = SimpleNamespace(), object()
        browser._binding = tab
        value = gate.DesktopAdmission(
            "c12",
            79,
            (1731, 1012, 1013),
            15,
            (1733, 1012, 1013),
            (1734, 1012, 1013),
            16,
            _WORKER,
            gate.PipeWireAdmission(1732, 17, _BOOT),
            lease,
            browser,
            tab,
            _ADMISSION,
            object(),
        )
        with patch.object(lease, "_bind", return_value=value):
            lease.active = None
            deadline = monotonic() + 4
            with lease.bind(
                browser, tab, window=79, owner_tab_sha256=_ADMISSION, deadline=deadline
            ) as approved:
                with self.assertRaises(gate.area.AreaUnverified):
                    replace(approved).current(deadline=deadline)
                with self.assertRaises(gate.area.AreaUnverified):
                    approved.claim("bc" * 32, deadline=deadline)
                approved.claim(_ADMISSION, deadline=deadline)
                self.assertIs(approved.current(deadline=deadline), approved)
                with self.assertRaises(gate.area.AreaUnverified):
                    approved.claim(_ADMISSION, deadline=deadline)
            self.assertIsNone(lease.active)
            with self.assertRaises(gate.area.AreaUnverified):
                approved.current(deadline=deadline)

    def test_reviewed_xid_must_be_focused_viewable_and_owned_by_exact_browser(self):
        for failure in ("none", "focus", "recipient", "document"):
            with self.subTest(failure=failure), ExitStack() as stack:
                browser = object.__new__(gate.stock_browser.StockBrowser)
                tab = object.__new__(gate.stock_window._ExistingTab)
                browser._home, browser._desktop, browser._binding = (
                    Path("/synthetic"),
                    {},
                    tab,
                )
                browser.check_current = Mock(return_value=900)
                turn = Mock()
                manager = Mock()
                manager._child, manager._anchors.document = (
                    turn,
                    ("application", "document"),
                )
                manager._observation.return_value = nullcontext(Mock())
                tab._child, tab._manager = turn, manager
                turn.pid = 900
                wire = Mock()
                wire.root = 1
                reply = bytearray(32)
                struct.pack_into("<HH", reply, 8, 1, 2)
                wire.exchange.return_value = SimpleNamespace(reply=reply)
                expected = dict(
                    DISPLAY=":1",
                    XDG_CURRENT_DESKTOP="GNOME",
                    XDG_SESSION_TYPE="x11",
                    XAUTHORITY="/synthetic/authority",
                )
                recipient = Mock(return_value=27)
                if failure == "recipient":
                    recipient.side_effect = live.x11.delivery.DeliveryUnverified(
                        "scope"
                    )
                stack.enter_context(
                    patch.object(
                        live.stock_browser, "_environment", return_value=expected
                    )
                )
                for name, value in (
                    ("_connect", object()),
                    ("_Server", Mock(peer=(802, 1012, 1013))),
                    ("_login_session", ("login", "vt", "socket")),
                    ("_authority", (b"cookie", object())),
                    ("_authority_current", None),
                    ("_Wire", wire),
                    ("_extension", 162),
                    ("_focus", 78 if failure == "focus" else 79),
                ):
                    stack.enter_context(
                        patch.object(live.x11, name, return_value=value)
                    )
                stack.enter_context(patch.object(live.x11, "_recipient", recipient))
                stack.enter_context(
                    patch.object(live, "_geometry", return_value=(0, 0, 1280, 800, 0))
                )
                stack.enter_context(
                    patch.object(live, "_attributes", return_value=(1, 2))
                )
                stack.enter_context(
                    patch.object(
                        live,
                        "_window_rect",
                        return_value=live.pair._Rect(30, 30, 500, 400),
                    )
                )
                document = live.pair._Rect(
                    20 if failure == "document" else 34, 50, 350, 300
                )
                stack.enter_context(
                    patch.object(live.pair, "_rect", return_value=document)
                )
                if failure != "none":
                    stack.enter_context(
                        self.assertRaises(
                            (
                                gate.area.AreaUnverified,
                                live.x11.delivery.DeliveryUnverified,
                            )
                        )
                    )
                actual = live._X11Window(
                    browser, tab, "c12", 79, ":1", stack, monotonic() + 1
                )
                self.assertEqual(
                    (actual.window, actual.base, actual.pid), (79, 27, 900)
                )
                self.assertIs(actual.tab, tab)
