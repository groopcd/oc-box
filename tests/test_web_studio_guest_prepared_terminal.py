from contextlib import ExitStack
import os
from pathlib import Path
import select
from tempfile import TemporaryDirectory
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from oc_box import web_studio_guest_prepared_terminal as placed


class PlacedAdmissionTests(unittest.TestCase):
    def test_absent_issuer_confirmation_refuses_before_touching_native_state(self):
        with self.assertRaises(placed.oci.TerminalOCIError):
            placed._PlacedPrepared(
                object(), object(), object(), object(), deadline=monotonic() + 3
            )


class PlacedPreparedTerminalTests(unittest.TestCase):
    def setUp(self):
        self.deadline = monotonic() + 3
        self.lane = lane = object.__new__(placed._PlacedPrepared)
        lane.root = "sesFixture"
        lane._scope = SimpleNamespace(cwd="/fixture/project", home="/fixture/home")
        lane._quiet_endpoint = {"url": "http://127.0.0.1:12345"}
        self.identity = placed.history.startup.NativeIdentity(
            lane._quiet_endpoint["url"], 17, "2.4.1"
        )
        lane._ready = Mock(return_value=self.identity)
        lane._grant = Mock()
        lane._socket_census = Mock(return_value="original listener")
        lane._listener = "original listener"
        lane._created = lane._project = None
        lane._create_attempted = lane._bind_attempted = False
        lane._bound = None
        lane._shell = Mock(spec=placed.shell_view._ShellView)
        lane._terminal = Mock(
            _daemon=SimpleNamespace(pid=21), _shell=SimpleNamespace(pid=22)
        )
        lane._requests = self.request
        self.pid = 22
        self.posts = 0
        self.shell = self.enterContext(
            patch.object(placed.shell_view, "check_first_shell")
        )
        self.enterContext(patch.object(placed.history, "_exact_native"))
        self.enterContext(
            patch.object(placed.history, "observe_quiet", side_effect=self.quiet)
        )

    def quiet(self, identity, endpoint, store, *, fenced, deadline, during, _retain):
        self.assertIs(fenced(identity, deadline), self.identity)
        during(self.request)
        db = Mock()
        db.execute.return_value.fetchone.return_value = (1,)
        return placed.history._DataVersion(db)

    def request(self, method, route, *, deadline, max_body=8192):
        self.assertEqual(deadline, self.deadline)
        session = f"/api/session/{self.lane.root}"
        listing = self.lane._route
        row = {
            "id": "ptyOriginal",
            "pid": self.pid,
            "sessionID": self.lane.root,
            "cwd": self.lane._scope.cwd,
            "status": "running",
        }
        if method == "POST":
            self.assertEqual(route, listing)
            self.posts += 1
            return {"data": row}
        if route == session:
            return {
                "data": {
                    "id": self.lane.root,
                    "projectID": "projectOriginal",
                    "location": {"directory": self.lane._scope.cwd},
                    "time": {"created": 1, "updated": 2},
                }
            }
        return {
            "data": {
                "/api/session/active": {},
                "/api/experimental/job": [],
                session + "/inbox": [],
                listing: [row] if self.posts else [],
                listing + "/read": None,
                "/api/experimental/persistent-pty/ptyOriginal": row,
            }[route]
        }

    def test_create_and_bind_hold_one_exact_shell_and_native_owner(self):
        lane = self.lane
        record = lane.create(deadline=self.deadline)
        self.assertEqual(record, placed.wire.TerminalBind("ptyOriginal", 22))
        lane._terminal.capture.assert_called_once_with(22, deadline=self.deadline)
        self.assertIs(lane.bind(record, deadline=self.deadline), lane._terminal)
        self.assertIsNone(lane._bound)
        self.assertEqual(lane._grant.call_count, 2)
        self.assertEqual(self.shell.call_count, 2)
        self.assertEqual(lane._shell.check_selected_daemon.call_count, 2)
        for repeat in (
            lambda: lane.create(deadline=self.deadline),
            lambda: lane.bind(record, deadline=self.deadline),
        ):
            with self.assertRaises(placed.prepared.PreparedProfileError):
                repeat()
        self.assertEqual(self.posts, 1)

    def test_original_quiet_witness_is_current_at_post_dispatch(self):
        lane = self.lane
        request = lane._requests

        def check(method, route, **options):
            if method == "POST":
                lane._before_create_dispatch(options["deadline"])
            return request(method, route, **options)

        lane._requests = check
        lane.create(deadline=self.deadline)
        self.assertEqual(self.posts, 1)
        with self.assertRaises(placed.prepared.PreparedProfileError):
            lane._before_create_dispatch(self.deadline)

    def test_a_replaced_listener_cannot_dispatch_create_or_retry(self):
        self.lane._socket_census.return_value = "different listener"
        for _ in range(2):
            with self.assertRaises(placed.prepared.PreparedProfileError):
                self.lane.create(deadline=self.deadline)
        self.assertEqual(self.posts, 0)
        self.lane._terminal.capture.assert_not_called()

    def test_post_dispatch_binding_drift_spends_the_only_bind(self):
        record = self.lane.create(deadline=self.deadline)
        self.pid = 23
        with self.assertRaises(placed.prepared.PreparedProfileError):
            self.lane.bind(record, deadline=self.deadline)
        self.pid = 22
        with self.assertRaises(placed.prepared.PreparedProfileError):
            self.lane.bind(record, deadline=self.deadline)
        self.assertFalse(self.lane._bound)
        self.assertEqual(self.posts, 1)

    def test_loss_of_original_owner_at_bind_ack_sends_no_receipt(self):
        lane = self.lane
        seal = b"s" * 16
        frame = placed.wire.terminal_frame(
            placed.wire.TerminalBind("ptyOriginal", 22), seal, 4
        )
        entry = object.__new__(placed._PlacedEntry)
        entry._placed = lane
        with ExitStack() as pins:
            reader, writer = os.pipe()
            pins.callback(os.close, reader)
            pins.callback(os.close, writer)
            authority = SimpleNamespace(
                _held=entry,
                _seal=seal,
                _sequence=3,
                _read=Mock(return_value=frame[1:]),
                _events=Mock(return_value=False),
                _tx=(writer,),
            )
            lane.owner = SimpleNamespace(
                authority=authority,
                entry=entry,
                _final_ready=False,
                _history_witness=None,
            )
            lane.bind = Mock(return_value=lane._terminal)
            lane._ready.side_effect = placed.prepared.PreparedProfileError
            with self.assertRaises(placed.prepared.PreparedProfileError):
                lane.serve_terminal_frame(frame[:1], deadline=self.deadline)
            lane.bind.assert_called_once()
            lane._ready.assert_called_once_with(21, 22, deadline=self.deadline)
            self.assertFalse(select.select([reader], [], [], 0)[0])
            self.assertIsNone(lane._bound)

    def test_parsed_binding_is_published_only_after_the_complete_ack(self):
        for lost_ack in (False, True):
            with self.subTest(lost_ack=lost_ack), ExitStack() as files:
                lane = self.lane
                self.posts = 0
                lane._create_attempted = lane._bind_attempted = False
                lane._bound = None
                created = lane.create(deadline=self.deadline)
                seal = b"s" * placed.wire.SEAL_SIZE
                frame = placed.wire.terminal_frame(created, seal, 4)
                reader, writer = os.pipe()
                files.callback(os.close, writer)
                read_end = files.enter_context(os.fdopen(reader, "rb"))
                entry = object.__new__(placed._PlacedEntry)
                entry._placed = lane
                authority = SimpleNamespace(
                    _held=entry,
                    _seal=seal,
                    _sequence=3,
                    _read=Mock(return_value=frame[1:]),
                    _events=Mock(return_value=False),
                    _tx=(writer,),
                )
                lane.owner = SimpleNamespace(
                    authority=authority,
                    entry=entry,
                    _final_ready=False,
                    _history_witness=None,
                )
                lane._grant.side_effect = lambda _: setattr(authority, "_sequence", 4)
                if lost_ack:
                    read_end.close()
                    with self.assertRaises(BrokenPipeError):
                        lane.serve_terminal_frame(frame[:1], deadline=self.deadline)
                    self.assertIsNone(lane._bound)
                    with self.assertRaises(placed.prepared.PreparedProfileError):
                        lane.observe_exit(
                            placed.wire.TerminalExit(created.pty, created.pid),
                            deadline=self.deadline,
                        )
                else:
                    self.assertIsNone(
                        lane.serve_terminal_frame(frame[:1], deadline=self.deadline)
                    )
                    ack = placed.wire.terminal_ack(seal, frame)
                    self.assertEqual(read_end.read(len(ack)), ack)
                    self.assertEqual(lane._bound, created)
                    self.assertIsNot(lane._bound, created)

    def test_loss_of_selected_daemon_at_bind_ack_sends_no_receipt(self):
        lane = self.lane
        seal = b"s" * 16
        frame = placed.wire.terminal_frame(
            placed.wire.TerminalBind("ptyOriginal", 22), seal, 4
        )
        entry = object.__new__(placed._PlacedEntry)
        entry._placed = lane
        authority = SimpleNamespace(
            _held=entry,
            _seal=seal,
            _sequence=3,
            _read=Mock(return_value=frame[1:]),
            _events=Mock(return_value=False),
        )
        lane.owner = SimpleNamespace(
            authority=authority, entry=entry, _final_ready=False, _history_witness=None
        )
        lane.bind = Mock(return_value=lane._terminal)
        lane._shell.check_selected_daemon.side_effect = placed.shell_view.ShellViewError
        with self.assertRaises(placed.shell_view.ShellViewError):
            lane.serve_terminal_frame(frame[:1], deadline=self.deadline)
        lane.bind.assert_called_once()
        lane._ready.assert_not_called()

    def test_replaced_daemon_after_create_cannot_bind_or_retry(self):
        lane = self.lane
        record = lane.create(deadline=self.deadline)
        lane._shell.check_selected_daemon.side_effect = placed.shell_view.ShellViewError
        with self.assertRaises(placed.shell_view.ShellViewError):
            lane.bind(record, deadline=self.deadline)
        lane._shell.check_selected_daemon.side_effect = None
        with self.assertRaises(placed.prepared.PreparedProfileError):
            lane.bind(record, deadline=self.deadline)
        self.assertFalse(lane._bound)
        self.assertEqual(self.posts, 1)

    def test_native_startup_requires_the_exact_embedded_cache_and_daemon_environment(
        self,
    ):
        lane = self.lane
        with TemporaryDirectory() as directory, ExitStack() as held:
            native = placed.prepared._open(
                held, directory, os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC
            )
            lane.owner = SimpleNamespace(native=native)
            lane._bun_cache = Mock(spec=placed.shell_view._BunCache)
            lane._sibling = object()
            daemon = "/usr/lib/x86_64-linux-gnu/oc-box-opencode-pty"
            lane._shell.shared_executables.return_value = SimpleNamespace(
                native=native, daemon_path=daemon
            )
            cache = b"BUN_TMPDIR=" + placed.shell_view._BUN_CACHE_PATH.encode()
            binary = b"OPENCODE_PTY_BIN=" + daemon.encode()
            for entries, expected in (
                ((cache, binary), True),
                ((binary,), False),
                ((cache, binary, binary), False),
                ((cache, binary + b"/other"), False),
            ):
                with (
                    self.subTest(entries=entries),
                    patch.object(
                        placed.prepared,
                        "_read_proc",
                        return_value=b"\0".join(entries) + b"\0",
                    ),
                ):
                    if expected:
                        lane._native_selection(self.identity, self.deadline)
                    else:
                        with self.assertRaises(placed.prepared.PreparedProfileError):
                            lane._native_selection(self.identity, self.deadline)
            lane._bun_cache.check_loaded.assert_called_once_with(
                self.identity.pid, lane._sibling, deadline=self.deadline
            )


class LivePreparedFileTests(unittest.TestCase):
    def test_cannot_reselect_same_named_history_file_or_native_owner(self):
        with ExitStack() as pins:
            home = Path(pins.enter_context(TemporaryDirectory()))
            store = home / ".local/share/opencode"
            store.mkdir(parents=True)
            sqlite = []
            for name in placed.prepared._SQLITE:
                path = store / name
                path.write_bytes(b"fixture")
                sqlite.append(pins.enter_context(path.open("rb")).fileno())
            held = SimpleNamespace(
                sqlite=tuple(sqlite),
                store=placed.prepared._open(pins, store, placed.prepared._DIR),
                check_roots=Mock(),
            )
            reader, writer = os.pipe()
            pins.callback(os.close, reader)
            pins.callback(os.close, writer)
            entry = SimpleNamespace(_startup=SimpleNamespace(_rx=(reader,)))
            identity = placed.history.startup.NativeIdentity(
                "http://127.0.0.1:32100", 17, "2.4.1"
            )
            original = object()
            owner = SimpleNamespace(
                _scope=SimpleNamespace(home=str(home)),
                entry=entry,
                child=original,
                native=31,
                ready_profile=held,
                authority=SimpleNamespace(_identity=identity, _held=entry),
            )
            fence = placed._LivePreparedFiles(owner, identity)
            with patch.object(placed.supervisor, "_native_files") as native:
                deadline = monotonic() + 2
                self.assertIs(fence.check(identity, deadline), fence)
                owner.child = object()
                with self.assertRaises(placed.prepared.PreparedProfileError):
                    fence.check(identity, deadline)
                owner.child = original
                main = store / placed.prepared._SQLITE[0]
                main.rename(store / "retained-original")
                main.write_bytes(b"fixture")
                with self.assertRaises(placed.prepared.PreparedProfileError):
                    fence.check(identity, deadline)
                native.assert_called_once()
