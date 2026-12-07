"""Offline decline composition checks; no guest or Podman is invoked."""

from contextlib import ExitStack, closing
from copy import deepcopy
from dataclasses import replace
import errno
import json
import os
from pathlib import Path
import socket
import sqlite3
from tempfile import TemporaryDirectory
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from tools.studio_installed_fixture import conversion_decline as decline
from tools.studio_installed_fixture import conversion_owner as transport

from test_studio_conversion_owner import FixtureCase
from test_web_studio_guest_restore_delta import ROOT, SCHEMA, _sequence, _session


class OwnerExit(FixtureCase):
    def drive(self, owner):
        return decline._drive(
            owner,
            self.target,
            ROOT,
            Mock(),
            inspect=Mock(),
            request=Mock(),
            top=Mock(),
            deadline=monotonic() + 3,
        )

    def test_decline_retains_the_exact_terminal_until_eof_and_measures_exit(self):
        review = self.target._review().replace(b"\r\n", b"\n")
        child = self.owner(
            f"""
import os, signal, time
signal.signal(signal.SIGHUP, signal.SIG_IGN)
os.write(1, {review!r})
assert os.read(0, 8) == b'n\\n'
if os.fork() == 0:
    time.sleep(0.35)
    os._exit(0)
os._exit(37)
"""
        )
        result, ready = self.drive(child)
        self.assertIsNone(ready)
        self.assertTrue(
            result.offer_matched and result.answer_written and result.pty_eof
        )
        self.assertEqual(result.exit_code, 37)
        self.assertFalse(result.quit_dispatched)

    def test_later_duplicate_and_signal_never_supply_ordinary_completion(self):
        review = self.target._review().replace(b"\r\n", b"\n")
        for suffix in (
            f"os.write(1, {review!r})",
            "os.kill(os.getpid(), signal.SIGTERM)",
        ):
            with self.subTest(suffix=suffix):
                child = self.owner(
                    "import os, signal\n"
                    f"os.write(1, {review!r}); assert os.read(0, 8) == b'n\\n'\n"
                    + suffix
                )
                with self.assertRaises(decline.DeclineRefused):
                    self.drive(child)

    def test_finish_refuses_unwitnessed_or_different_ordinary_generation(self):
        catalog = {
            "containers": {self.target.original_id},
            "volumes": {self.data["home_volume"]},
            "images": {self.target.image},
        }
        state = self.row["State"]

        def finish(row, ready=None):
            with patch.object(decline, "box", self.box):
                return decline._final_transition(
                    self.target, self.data, row, state, ready, **catalog
                )

        self.assertIs(finish(self.row).new_start_generation, False)
        changed = deepcopy(self.row)
        changed["State"].update(
            StartedAt="2026-01-01T00:00:02Z", FinishedAt="2026-01-01T00:00:03Z"
        )
        with self.assertRaisesRegex(decline.DeclineRefused, "unobserved-transition"):
            finish(changed)
        generation = transport._ContainerGeneration(
            self.data["id"],
            self.target.original_id,
            self.target.image,
            changed["State"]["StartedAt"],
        )
        ready = transport.NativeReady(
            generation, ROOT, 21, (1, 2), (1, 3), ("", "", ""), 22, None
        )
        self.assertIs(finish(changed, ready).new_start_generation, True)
        with self.assertRaisesRegex(decline.DeclineRefused, "unobserved-transition"):
            finish(
                changed,
                replace(
                    ready,
                    container=replace(generation, started_at=self.target.started_at),
                ),
            )
        with self.assertRaisesRegex(decline.DeclineRefused, "unobserved-transition"):
            finish(changed, SimpleNamespace(container=generation))

    def test_exit_projection_requires_exact_integer_and_actual_eof(self):
        result = transport.OwnerReadback(
            True, True, False, False, 1, True, False, False
        )
        self.assertTrue(decline._ordinary(result, quit_dispatched=False))
        for changed in (
            replace(result, exit_code=True),
            replace(result, exit_code=130),
            replace(result, pty_eof=1),
            replace(result, quit_dispatched=True),
        ):
            with self.subTest(changed=changed):
                self.assertFalse(decline._ordinary(changed, quit_dispatched=False))


class IndependentReadbacks(unittest.TestCase):
    def test_refuses_checkout_entry_before_the_engine(self):
        with patch.object(decline, "_Engine") as engine:
            with self.assertRaises(decline.DeclineRefused):
                decline.run(
                    SimpleNamespace(), disk_mount=Mock(), deadline=monotonic() + 30
                )
            engine.assert_not_called()

    def test_native_read_is_scoped_and_only_private_stdin_carries_the_peer_secret(self):
        store = Mock()
        peer = {"url": "http://127.0.0.1:1234", "password": "synthetic-peer-secret"}
        directory = "/project/decline"
        route = transport.ui_state._target("snapshot", directory)
        body = {"input": {"generation": "synthetic-review", "ownerClient": "owner"}}
        deadline = monotonic() + 4

        def capture(container, cutoff, *argv, stdin):
            self.assertEqual((container, cutoff), ("a" * 64, deadline))
            self.assertNotIn(peer["password"], " ".join(argv))
            self.assertEqual(json.load(stdin)[:4], [peer, "POST", route, body])
            return b'{"data":{}}'

        store._exec.side_effect = capture
        request = (store, "a" * 64, ROOT, directory, peer)
        self.assertEqual(
            decline._native_request(*request, "POST", route, body, deadline=deadline),
            {"data": {}},
        )
        with self.assertRaisesRegex(decline.DeclineRefused, "native-read-route"):
            decline._native_request(
                *request, "POST", "/api/session", body, deadline=deadline
            )
        self.assertEqual(store._exec.call_count, 1)

    def test_loopback_inventory_and_both_positive_route_denials_are_required(self):
        boot = b"x" * 16
        with ExitStack() as stack:
            fd = os.open("/proc/self/ns/net", os.O_RDONLY | os.O_CLOEXEC)
            stack.callback(os.close, fd)
            witness = decline._Isolation(fd, boot)
            interfaces = stack.enter_context(
                patch.object(decline.socket, "if_nameindex", return_value=[(1, "lo")])
            )
            stack.enter_context(
                patch.object(
                    decline.studio_approval, "boot_identity", return_value=boot
                )
            )
            endpoints = {
                family: Mock(connect_ex=Mock(return_value=errno.ENETUNREACH))
                for family in (socket.AF_INET, socket.AF_INET6)
            }

            def probe(family, kind):
                self.assertEqual(kind, socket.SOCK_DGRAM)
                return closing(endpoints[family])

            stack.enter_context(
                patch.object(decline.socket, "socket", side_effect=probe)
            )
            witness.check(os.getpid())
            endpoints[socket.AF_INET].connect_ex.assert_called_once_with(
                ("192.0.2.1", 443)
            )
            endpoints[socket.AF_INET6].connect_ex.assert_called_once_with(
                ("2001:db8::1", 443)
            )
            endpoints[socket.AF_INET6].connect_ex.return_value = 0
            with self.assertRaisesRegex(
                decline.DeclineRefused, "external-route-present"
            ):
                witness.check()
            interfaces.return_value += [(2, "other")]
            with self.assertRaisesRegex(decline.DeclineRefused, "namespace-unverified"):
                witness.check()

    def test_readonly_native_history_detects_content_changes_and_refuses_live_wal(self):
        with TemporaryDirectory() as temp, ExitStack() as stack:
            root = Path(temp).resolve(strict=True)
            stamp = decline._pin(stack, root, directory=True)
            path = root / "database"
            with closing(sqlite3.connect(path)) as writer, writer:
                writer.executescript(SCHEMA)
                _session(writer, ROOT)
                _sequence(writer, ROOT, 2)
                writer.executemany(
                    "INSERT INTO session_message VALUES (?, ?, ?, ?, 1, 1, '{}')",
                    [
                        ("msg_studio_seed_user", ROOT, "user", 1),
                        ("msg_studio_seed_idle", ROOT, "idle", 2),
                    ],
                )
            path.chmod(0o600)

            def read():
                # The stock durable-job schema is tested in the existing native
                # history coverage. This test exercises the closed row projection.
                with patch.object(decline.history.live, "_durable_quiet"):
                    return decline._history_snapshot(path, ROOT, stamp, monotonic() + 2)

            baseline = read()
            self.assertEqual(read(), baseline)
            with closing(sqlite3.connect(path)) as writer, writer:
                writer.execute(
                    'UPDATE session_message SET data = \'{"text":"changed"}\' WHERE seq = 1'
                )
            self.assertNotEqual(read(), baseline)
            (root / "database-wal").write_bytes(b"not checkpointed")
            with self.assertRaisesRegex(
                decline.DeclineRefused, "history-not-checkpointed"
            ):
                read()
