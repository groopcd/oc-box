"""Post-restore checked reads on an original synthetic WAL reader."""

from contextlib import closing, contextmanager, ExitStack
from dataclasses import replace
import os
from pathlib import Path
import sqlite3
import tempfile
from time import monotonic
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

from oc_box import web_studio_guest_live_history as live
from oc_box import web_studio_guest_restore_apply as restore
from test_history_reader import AUTOMATION_SCHEMA, JOB_SCHEMA, KV_SCHEMA
from test_session_backups import Native, page, transcript
from test_web_native_pair import native_info
from test_web_studio_guest_prepared_work import _INBOX, _MACHINE
from test_web_studio_guest_restore_delta import (
    APPROVED,
    CHILD,
    DIRECTORY,
    PROJECT,
    ROOT,
    SCHEMA,
    _restore,
)


class SyntheticSource:
    def __init__(self, path, writer, held):
        self.store = path.parent
        self.writer = writer
        self.config = path.parent.parent / "config"
        self.config.write_bytes(b"synthetic config")
        self.endpoint = {"url": "http://127.0.0.1:14141", "password": "x" * 42 + "A"}
        self.identity = live.startup.NativeIdentity(
            self.endpoint["url"], os.getpid(), "2.4.1"
        )
        self.native = Native(
            transcript(ROOT, directory=DIRECTORY),
            transcript(CHILD, parent=ROOT, directory=DIRECTORY),
        )
        self.routes, self.exports = [], []
        self.on_read = None
        self.original_fence = True
        with patch.object(live.native, "endpoint_request", return_value=self.request):
            self.quiet = live.observe_quiet(
                self.identity,
                self.endpoint,
                self.store,
                fenced=self.fenced,
                deadline=monotonic() + 2,
                _retain=held,
            )
        self.reader = self.quiet._db
        self.routes.clear()

    def fenced(self, identity, deadline):
        if self.original_fence and identity is self.identity:
            return identity
        return None

    def config_pins(self, identity, deadline):
        if self.config.read_bytes() == b"synthetic config":
            return identity
        return None

    def request(self, method, route, *, deadline, max_body):
        assert method == "GET" and monotonic() < deadline and max_body > 0
        self.routes.append(route)
        if self.on_read is not None:
            self.on_read(route)
        if route == "/api/info":
            ident = self.identity
            return native_info(ident.url, ident.version, ident.pid)
        if urlsplit(route).path == "/api/session":
            return page([item["info"] for item in self.native.values.values()])
        return self.native(method, route)

    def delta(self, quiet):
        return restore.delta.RestoreDelta(
            quiet,
            binding=self.identity,
            project=PROJECT,
            directory=DIRECTORY,
            sessions=APPROVED,
            deadline=monotonic() + 2,
        )

    def accepted(self, quiet, *, claim=False):
        delta = self.delta(quiet)
        _restore(self.writer)
        if claim:
            self.writer.execute(
                "UPDATE session_v2 SET time_suspended=3, resume_attempts=1 WHERE id=?",
                (ROOT,),
            )
        self.writer.commit()
        deadline = monotonic() + 2
        delta.verify(self.identity, deadline)
        return restore._VerifiedSource(self.identity, quiet, delta).take(
            self.identity, quiet, deadline
        )

    def observe(self, verified, *, identity=None, deadline=None, during=None):
        deadline = monotonic() + 2 if deadline is None else deadline

        def collect(read):
            def bounded(method, route):
                return read(method, route, deadline=deadline)

            rows = live.native.session_inventory(bounded, DIRECTORY)
            self.exports.extend(
                live.native.checked_export(bounded, row["id"]) for row in rows
            )

        return live.observe_restored_quiet(
            self.identity if identity is None else identity,
            self.quiet,
            verified,
            fenced=self.config_pins,
            deadline=deadline,
            during=collect if during is None else during,
        )


@contextmanager
def _source():
    with tempfile.TemporaryDirectory() as directory:
        store = Path(directory) / "store"
        store.mkdir(mode=0o700)
        path = store / "oc-box-v2.db"
        path.touch(mode=0o600)
        with closing(sqlite3.connect(path)) as writer, ExitStack() as held:
            writer.executescript(
                ";\n".join(
                    sql.strip().rstrip(";")
                    for sql in (
                        SCHEMA,
                        AUTOMATION_SCHEMA,
                        JOB_SCHEMA,
                        KV_SCHEMA,
                        _INBOX,
                        _MACHINE,
                    )
                )
            )
            yield SyntheticSource(path, writer, held)


class RestoredQuietTests(unittest.TestCase):
    def test_reads_checked_history_on_the_exact_original_reader_without_rebasing(self):
        with _source() as source:
            quiet = source.quiet
            original = quiet._version
            verified = source.accepted(quiet)
            accepted = verified._stamp
            self.assertNotEqual(original, accepted[0])
            with self.assertRaises(ValueError):
                quiet(monotonic() + 2)

            statements = []
            source.reader.set_trace_callback(statements.append)
            with (
                patch.object(live.sqlite3, "connect") as connect,
                patch.object(live.native, "endpoint_request") as endpoint,
            ):
                self.assertIs(source.observe(verified), source.identity)
            connect.assert_not_called()
            endpoint.assert_not_called()
            self.assertIs(quiet._db, source.reader)
            self.assertIs(verified._db, source.reader)
            self.assertEqual(quiet._version, original)
            self.assertEqual(verified._stamp, accepted)
            self.assertFalse(source.reader.in_transaction)
            self.assertTrue(any("FROM session_inbox" in sql for sql in statements))
            self.assertIn("PRAGMA main.data_version", statements)
            self.assertTrue(
                all(
                    sql.split()[0] in {"PRAGMA", "SELECT", "BEGIN", "ROLLBACK"}
                    for sql in statements
                )
            )
            self.assertEqual(
                source.routes[:3],
                ["/api/info", "/api/session/active", "/api/experimental/job"],
            )
            self.assertEqual(
                source.routes[-3:],
                ["/api/session/active", "/api/experimental/job", "/api/info"],
            )
            self.assertEqual(source.exports, list(source.native.values.values()))

    def test_refuses_unverified_delta_even_before_native_requests(self):
        with _source() as source:
            self.assertIsNone(source.observe(source.delta(source.quiet)))
            self.assertEqual(source.routes, [])

    def test_refuses_substitute_witness_with_original_connection_and_fence(self):
        with _source() as source:
            substitute = live._DataVersion(source.reader)
            substitute._retained = source.quiet._retained
            verified = source.accepted(substitute)
            visited = []
            self.assertIsNone(
                live.observe_restored_quiet(
                    source.identity,
                    substitute,
                    verified,
                    fenced=source.config_pins,
                    deadline=monotonic() + 2,
                    during=visited.append,
                )
            )
            self.assertEqual(visited, [])
            self.assertEqual(source.routes, [])

    def test_refuses_forged_bindings_and_stale_original_pins(self):
        for fault in (
            "equal identity",
            "other reader of the same store",
            "other witness on the same connection",
            "original fence",
            "profile pin",
            "store path",
            "preexisting drift",
            "durable claim",
            "expired",
        ):
            with self.subTest(fault=fault), _source() as source, ExitStack() as stack:
                quiet = source.quiet
                if fault == "other reader of the same store":
                    path = source.store / "oc-box-v2.db"
                    foreign = stack.enter_context(
                        closing(
                            sqlite3.connect(
                                path.as_uri() + "?mode=ro", uri=True, timeout=0
                            )
                        )
                    )
                    foreign.execute("PRAGMA query_only=ON")
                    foreign.execute("PRAGMA trusted_schema=OFF")
                    quiet = live._DataVersion(foreign)
                elif fault == "other witness on the same connection":
                    quiet = live._DataVersion(source.reader)
                verified = source.accepted(quiet, claim=fault == "durable claim")

                if fault == "original fence":
                    source.original_fence = False
                elif fault == "profile pin":
                    source.config.write_bytes(b"changed")
                elif fault == "store path":
                    source.store.rename(source.store.with_name("original"))
                    source.store.mkdir(mode=0o700)
                elif fault == "preexisting drift":
                    source.writer.execute("UPDATE unrelated SET counter=1")
                    source.writer.commit()
                if quiet is not source.quiet:
                    statements = []
                    quiet._db.set_trace_callback(statements.append)

                self.assertIsNone(
                    source.observe(
                        verified,
                        identity=replace(source.identity)
                        if fault == "equal identity"
                        else None,
                        deadline=monotonic() - 1 if fault == "expired" else None,
                    )
                )
                if quiet is not source.quiet:
                    self.assertEqual(statements, [])
                self.assertEqual(source.routes, [])

    def test_checked_export_is_bracketed_by_the_delta_pins_and_deadline(self):
        for fault in ("commit", "profile pin", "timeout"):
            with self.subTest(fault=fault), _source() as source:
                verified = source.accepted(source.quiet)
                expired = False
                deadline = monotonic() + 2

                def on_read(route):
                    nonlocal expired
                    if route.endswith("/export"):
                        if fault == "commit":
                            source.writer.execute("UPDATE unrelated SET counter=1")
                            source.writer.commit()
                        elif fault == "profile pin":
                            source.config.write_bytes(b"changed")
                        else:
                            expired = True

                source.on_read = on_read
                with patch.object(
                    live,
                    "monotonic",
                    side_effect=lambda: deadline if expired else monotonic(),
                ):
                    self.assertIsNone(source.observe(verified, deadline=deadline))
                self.assertTrue(source.routes[-1].endswith("/export"))
                self.assertEqual(source.exports, [])

    def test_continuation_does_not_dispatch_other_native_routes(self):
        with _source() as source:
            verified = source.accepted(source.quiet)
            for method, route in (
                ("POST", "/api/session/active"),
                ("GET", "/api/location"),
            ):
                with self.subTest(method=method, route=route):
                    deadline = monotonic() + 2
                    self.assertIsNone(
                        source.observe(
                            verified,
                            deadline=deadline,
                            during=lambda request: request(
                                method, route, deadline=deadline
                            ),
                        )
                    )
            self.assertEqual(
                source.routes,
                ["/api/info", "/api/session/active", "/api/experimental/job"] * 2,
            )
