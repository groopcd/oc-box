from contextlib import closing, contextmanager
from pathlib import Path
import sqlite3
import tempfile
from time import monotonic
import unittest
from unittest.mock import patch

from oc_box import web_studio_guest_live_history as live
from oc_box import web_studio_guest_restore_delta as delta


# The four table definitions are derived from stock 2.4.1 core's schema.gen.ts.
# Project and unrelated state are synthetic controls for the other-table check.
SCHEMA = """
PRAGMA journal_mode=WAL;
CREATE TABLE project (id text PRIMARY KEY);
CREATE TABLE unrelated (counter integer);
INSERT INTO unrelated VALUES (0);
CREATE TABLE session_v2 (
    id text PRIMARY KEY,
    project_id text NOT NULL,
    workspace_id text,
    parent_id text,
    fork_session_id text,
    fork_boundary text,
    slug text NOT NULL,
    directory text NOT NULL,
    path text,
    title text,
    version text NOT NULL,
    share_url text,
    summary_additions integer,
    summary_deletions integer,
    summary_files integer,
    summary_diffs text,
    metadata text,
    cost real DEFAULT 0 NOT NULL,
    tokens_input integer DEFAULT 0 NOT NULL,
    tokens_output integer DEFAULT 0 NOT NULL,
    tokens_reasoning integer DEFAULT 0 NOT NULL,
    tokens_cache_read integer DEFAULT 0 NOT NULL,
    tokens_cache_write integer DEFAULT 0 NOT NULL,
    revert text,
    permission text,
    agent text,
    model text,
    time_created integer NOT NULL,
    time_updated integer NOT NULL,
    time_busy integer,
    time_idle integer,
    time_viewed integer,
    idle_outcome text,
    time_compacting integer,
    time_archived integer,
    time_suspended integer,
    resume_attempts integer DEFAULT 0 NOT NULL,
    FOREIGN KEY (project_id) REFERENCES project (id) ON DELETE CASCADE
);
CREATE TABLE session_message (
    id text PRIMARY KEY,
    session_id text NOT NULL,
    type text NOT NULL,
    seq integer NOT NULL,
    time_created integer NOT NULL,
    time_updated integer NOT NULL,
    data text NOT NULL,
    FOREIGN KEY (session_id) REFERENCES session_v2 (id) ON DELETE CASCADE
);
CREATE TABLE session_part (
    message_id text NOT NULL,
    session_id text NOT NULL,
    ordinal integer NOT NULL,
    type text NOT NULL,
    call_id text,
    time_created integer NOT NULL,
    time_updated integer NOT NULL,
    data text NOT NULL,
    PRIMARY KEY (message_id, ordinal),
    FOREIGN KEY (message_id) REFERENCES session_message (id) ON DELETE CASCADE,
    FOREIGN KEY (session_id) REFERENCES session_v2 (id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX session_message_session_seq_idx ON session_message(session_id, seq);
CREATE TABLE event_sequence (
    aggregate_id text PRIMARY KEY,
    seq integer NOT NULL,
    owner_id text
);
"""

PROJECT = "synthetic-project"
DIRECTORY = "/project/example"
ROOT = "ses_" + "1" * 32
CHILD = "ses_" + "2" * 32
ROOT_MESSAGE = "msg_" + "1" * 32
CHILD_MESSAGE = "msg_" + "2" * 32
APPROVED = ((ROOT, None, (ROOT_MESSAGE,)), (CHILD, ROOT, (CHILD_MESSAGE,)))


def _session(db, ident, *, parent=None, path="", project=PROJECT, directory=DIRECTORY):
    db.execute(
        "INSERT INTO session_v2 "
        "(id, parent_id, project_id, directory, path, slug, version, title, time_created, time_updated) "
        "VALUES (?, ?, ?, ?, ?, 'example', '2.4.1', 'Synthetic private title', 1, 2)",
        (ident, parent, project, directory, path),
    )


def _message(db, ident, session, seq=1):
    db.execute(
        "INSERT INTO session_message VALUES (?, ?, 'assistant', ?, 1, 1, ?)",
        (ident, session, seq, '{"content":[],"synthetic":"private text"}'),
    )


def _part(db, ident, session):
    db.execute(
        "INSERT INTO session_part VALUES (?, ?, 0, 'text', NULL, 1, 1, ?)",
        (ident, session, '{"type":"text","text":"synthetic private part"}'),
    )


def _sequence(db, aggregate, seq, owner=None):
    db.execute("INSERT INTO event_sequence VALUES (?, ?, ?)", (aggregate, seq, owner))


def _restore(db):
    _session(db, ROOT)
    _session(db, CHILD, parent=ROOT)
    _message(db, ROOT_MESSAGE, ROOT)
    _message(db, CHILD_MESSAGE, CHILD)
    _sequence(db, ROOT, 1)
    _sequence(db, CHILD, 1)


@contextmanager
def _store(schema=SCHEMA):
    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp) / "oc-box-v2.db"
        with closing(sqlite3.connect(path)) as writer:
            writer.executescript(schema)
            # Keep fixture-side FK violations possible for negative probes.
            _session(writer, "ses_old", path=None)
            _message(writer, "msg_old", "ses_old")
            _part(writer, "msg_old", "ses_old")
            _sequence(writer, "ses_old", 1, "synthetic-owner")
            writer.commit()
            with closing(
                sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=0)
            ) as reader:
                reader.execute("PRAGMA query_only=ON")
                reader.execute("PRAGMA trusted_schema=OFF")
                yield reader, writer


def _deadline():
    return monotonic() + 2


class RestoreDeltaTests(unittest.TestCase):
    def setUp(self):
        self.binding = object()

    def capture(self, reader, *, quiet=None, sessions=APPROVED, deadline=None):
        return delta.RestoreDelta(
            live._DataVersion(reader) if quiet is None else quiet,
            binding=self.binding,
            project=PROJECT,
            directory=DIRECTORY,
            sessions=sessions,
            deadline=_deadline() if deadline is None else deadline,
        )

    def test_exact_delta_on_original_wal_reader(self):
        with _store() as (reader, writer):
            statements = []
            reader.set_trace_callback(statements.append)
            has_limit = hasattr(reader, "getlimit") and hasattr(
                sqlite3, "SQLITE_LIMIT_LENGTH"
            )
            original_limit = (
                reader.getlimit(sqlite3.SQLITE_LIMIT_LENGTH) if has_limit else None
            )
            witness = self.capture(reader)
            self.assertFalse(reader.in_transaction)
            self.assertNotIn("private", repr(witness._before))
            witness.check(self.binding, _deadline())
            _restore(writer)
            writer.commit()
            witness.verify(self.binding, _deadline())
            witness.check(self.binding, _deadline())
            self.assertFalse(reader.in_transaction)
            if has_limit:
                self.assertEqual(
                    reader.getlimit(sqlite3.SQLITE_LIMIT_LENGTH), original_limit
                )
            self.assertTrue(
                all(
                    sql.split()[0] in {"PRAGMA", "SELECT", "BEGIN", "ROLLBACK"}
                    for sql in statements
                )
            )
            self.assertNotIn("private", repr(vars(witness)))
            with self.assertRaises(delta.RestoreDeltaError):
                witness.verify(self.binding, _deadline())

    def test_exact_history_delta_cannot_hide_other_table_changes(self):
        for statement in (
            "INSERT INTO project VALUES ('another-project')",
            "UPDATE unrelated SET counter=1",
            "INSERT INTO unrelated VALUES (0)",
        ):
            with self.subTest(statement=statement), _store() as (reader, writer):
                witness = self.capture(reader)
                witness.check(self.binding, _deadline())
                _restore(writer)
                writer.execute(statement)
                writer.commit()
                with self.assertRaises(delta.RestoreDeltaError):
                    witness.verify(self.binding, _deadline())
                self.assertFalse(reader.in_transaction)
                with self.assertRaises(delta.RestoreDeltaError):
                    witness.check(self.binding, _deadline())

    def test_other_table_scope_is_bounded_and_refuses_a_view(self):
        with _store(
            SCHEMA + "CREATE VIEW extra_view AS SELECT counter FROM unrelated;"
        ) as (reader, _):
            with self.assertRaises(delta.RestoreDeltaError):
                self.capture(reader)
        with _store() as (reader, _), patch.object(delta, "_OTHER_ROWS", 0):
            with self.assertRaises(delta.RestoreDeltaError):
                self.capture(reader)

    def test_existing_rows_are_compared_as_raw_typed_values(self):
        changes = (
            "UPDATE session_v2 SET path='' WHERE id='ses_old'",
            """UPDATE session_message SET data='{"content":[], "synthetic":"private text"}'
               WHERE id='msg_old'""",
            """UPDATE session_part SET data='{"type":"text","text":"changed"}'""",
            "DELETE FROM session_part",
        )
        for change in changes:
            with self.subTest(change=change), _store() as (reader, writer):
                witness = self.capture(reader)
                _restore(writer)
                writer.execute(change)
                writer.commit()
                with self.assertRaises(delta.RestoreDeltaError):
                    witness.verify(self.binding, _deadline())
                with self.assertRaises(delta.RestoreDeltaError):
                    witness.check(self.binding, _deadline())

    def test_fresh_scope_owners_and_unexpected_rows(self):
        changes = (
            ("UPDATE session_v2 SET path=NULL WHERE id=?", (ROOT,)),
            ("UPDATE session_v2 SET workspace_id='unexpected' WHERE id=?", (ROOT,)),
            ("UPDATE session_v2 SET project_id='wrong' WHERE id=?", (ROOT,)),
            ("UPDATE session_v2 SET directory='/foreign' WHERE id=?", (ROOT,)),
            ("UPDATE session_v2 SET parent_id='ses_old' WHERE id=?", (CHILD,)),
            (
                "UPDATE session_message SET session_id='ses_old', seq=2 WHERE id=?",
                (ROOT_MESSAGE,),
            ),
            ("UPDATE session_message SET seq=2 WHERE id=?", (ROOT_MESSAGE,)),
            ("DELETE FROM session_message WHERE id=?", (ROOT_MESSAGE,)),
            ("UPDATE session_message SET data='{}x' WHERE id=?", (ROOT_MESSAGE,)),
            (
                "UPDATE session_message SET data=cast('{}' AS BLOB) WHERE id=?",
                (ROOT_MESSAGE,),
            ),
            (
                "INSERT INTO session_part VALUES (?, ?, 0, 'text', NULL, 1, 1, '{}')",
                (ROOT_MESSAGE, ROOT),
            ),
            (
                "INSERT INTO session_message VALUES ('msg_extra', ?, 'assistant', 2, 1, 1, '{}')",
                (ROOT,),
            ),
        )
        for sql, params in changes:
            with self.subTest(sql=sql), _store() as (reader, writer):
                witness = self.capture(reader)
                _restore(writer)
                writer.execute(sql, params)
                writer.commit()
                with self.assertRaises(delta.RestoreDeltaError) as refusal:
                    witness.verify(self.binding, _deadline())
                self.assertIsNone(refusal.exception.__context__)

    def test_event_sequence_matches_message_counts_including_zero(self):
        sessions = ((ROOT, None, (ROOT_MESSAGE, CHILD_MESSAGE)), (CHILD, ROOT, ()))
        with _store() as (reader, writer):
            _session(writer, "ses_migrated_empty")
            _sequence(writer, "ses_migrated_empty", -1)
            writer.commit()
            witness = self.capture(reader, sessions=sessions)
            witness.check(self.binding, _deadline())
            _session(writer, ROOT)
            _session(writer, CHILD, parent=ROOT)
            _message(writer, ROOT_MESSAGE, ROOT)
            _message(writer, CHILD_MESSAGE, ROOT, seq=2)
            _sequence(writer, ROOT, 2)
            _sequence(writer, CHILD, 0)
            writer.commit()
            witness.verify(self.binding, _deadline())

    def test_event_sequence_rejects_missing_reowned_or_unexpected_delta(self):
        changes = (
            ("DELETE FROM event_sequence WHERE aggregate_id=?", (ROOT,)),
            ("UPDATE event_sequence SET seq=0 WHERE aggregate_id=?", (ROOT,)),
            ("UPDATE event_sequence SET seq='malformed' WHERE aggregate_id=?", (ROOT,)),
            ("UPDATE event_sequence SET owner_id='' WHERE aggregate_id=?", (ROOT,)),
            (
                "UPDATE event_sequence SET aggregate_id=? WHERE aggregate_id=?",
                (ROOT_MESSAGE, ROOT),
            ),
            ("UPDATE event_sequence SET seq=2 WHERE aggregate_id='ses_old'", ()),
            (
                "UPDATE event_sequence SET owner_id=NULL WHERE aggregate_id='ses_old'",
                (),
            ),
            ("DELETE FROM event_sequence WHERE aggregate_id='ses_old'", ()),
            ("INSERT INTO event_sequence VALUES ('unknown', 0, NULL)", ()),
        )
        for sql, params in changes:
            with self.subTest(sql=sql), _store() as (reader, writer):
                witness = self.capture(reader)
                _restore(writer)
                writer.execute(sql, params)
                writer.commit()
                with self.assertRaises(delta.RestoreDeltaError):
                    witness.verify(self.binding, _deadline())
                with self.assertRaises(delta.RestoreDeltaError):
                    witness.check(self.binding, _deadline())

    def test_existing_collision_or_orphan_is_a_preflight_refusal(self):
        for mutate in (
            lambda db: _session(db, ROOT),
            lambda db: _message(db, ROOT_MESSAGE, "ses_old", seq=2),
            lambda db: _sequence(db, ROOT, 0),
            lambda db: _sequence(db, None, 0),
            lambda db: _session(db, "ses_orphan", parent="ses_missing"),
            lambda db: _part(db, "msg_missing", "ses_old"),
            lambda db: _message(db, "msg_orphan", "ses_missing"),
            lambda db: db.execute("UPDATE session_v2 SET id=NULL"),
        ):
            with self.subTest(mutate=mutate), _store() as (reader, writer):
                mutate(writer)
                writer.commit()
                with self.assertRaises(delta.RestoreDeltaError):
                    self.capture(reader)

    def test_wrong_schema_or_primary_key_refuses(self):
        variants = (
            SCHEMA.replace(
                "resume_attempts integer", "extra text, resume_attempts integer"
            ),
            SCHEMA.replace(
                "PRIMARY KEY (message_id, ordinal)", "PRIMARY KEY (ordinal, message_id)"
            ),
            SCHEMA.replace(
                "message_id text NOT NULL", "message_id text COLLATE NOCASE NOT NULL"
            ),
            SCHEMA.replace("aggregate_id text PRIMARY KEY", "aggregate_id text UNIQUE"),
        )
        for index, schema in enumerate(variants):
            with self.subTest(variant=index), _store(schema) as (reader, _):
                with self.assertRaises(delta.RestoreDeltaError):
                    self.capture(reader)

    def test_cannot_rebase_stale_witness_or_reuse_different_binding(self):
        with _store() as (reader, writer):
            quiet = live._DataVersion(reader)
            writer.execute("UPDATE unrelated SET counter=1")
            writer.commit()
            with self.assertRaises(delta.RestoreDeltaError):
                self.capture(reader, quiet=quiet)
            witness = self.capture(reader)
            _restore(writer)
            writer.commit()
            with self.assertRaises(delta.RestoreDeltaError):
                witness.verify(object(), _deadline())
            with self.assertRaises(delta.RestoreDeltaError):
                witness.verify(self.binding, _deadline())

    def test_detects_drift_during_sample_and_after_verified_delta(self):
        for when in ("during", "after"):
            with self.subTest(when=when), _store() as (reader, writer):
                witness = self.capture(reader)
                _restore(writer)
                writer.commit()
                if when == "during":
                    real_read = delta._read

                    def racing_read(*args, **kwargs):
                        result = real_read(*args, **kwargs)
                        writer.execute("UPDATE unrelated SET counter=1")
                        writer.commit()
                        return result

                    with patch.object(delta, "_read", side_effect=racing_read):
                        with self.assertRaises(delta.RestoreDeltaError):
                            witness.verify(self.binding, _deadline())
                else:
                    witness.verify(self.binding, _deadline())
                    writer.execute("UPDATE unrelated SET counter=1")
                    writer.commit()
                    with self.assertRaises(delta.RestoreDeltaError):
                        witness.check(self.binding, _deadline())
                self.assertFalse(reader.in_transaction)
                with self.assertRaises(delta.RestoreDeltaError):
                    witness.check(self.binding, _deadline())

    def test_check_refusal_spends_before_snapshot(self):
        with _store() as (reader, writer):
            witness = self.capture(reader)
            writer.execute("UPDATE unrelated SET counter=1")
            writer.commit()
            with self.assertRaises(delta.RestoreDeltaError):
                witness.check(self.binding, _deadline())
            _restore(writer)
            writer.commit()
            with self.assertRaises(delta.RestoreDeltaError):
                witness.verify(self.binding, _deadline())

    def test_bounds_and_expired_scan_cleanup(self):
        with _store() as (reader, writer):
            with self.assertRaises(delta.RestoreDeltaError):
                self.capture(reader, deadline=monotonic() - 1)
            witness = self.capture(reader)
            _restore(writer)
            writer.commit()
            # The restored history tables fit in seven rows; the aggregate
            # rows must also count toward the same snapshot limit.
            with patch.object(delta, "_ROW_LIMIT", 7):
                with self.assertRaises(delta.RestoreDeltaError):
                    witness.verify(self.binding, _deadline())
            witness = self.capture(reader, sessions=(("ses_" + "3" * 32, None, ()),))
            deadline, real_rows = _deadline(), delta._rows

            def expired_rows(*args, **kwargs):
                with patch.object(delta, "monotonic", return_value=deadline + 1):
                    yield from real_rows(*args, **kwargs)

            with patch.object(delta, "_rows", side_effect=expired_rows):
                with self.assertRaises(delta.RestoreDeltaError):
                    witness.verify(self.binding, deadline)
            self.assertFalse(reader.in_transaction)
            with patch.object(delta, "_TOTAL_BYTES", 100):
                with self.assertRaises(delta.RestoreDeltaError):
                    self.capture(reader, sessions=(("ses_" + "3" * 32, None, ()),))
        with _store() as (reader, writer):
            writer.execute(
                "UPDATE session_v2 SET title=? WHERE id='ses_old'", ("x" * 4096,)
            )
            writer.commit()
            has_limit = hasattr(reader, "getlimit") and hasattr(
                sqlite3, "SQLITE_LIMIT_LENGTH"
            )
            original = (
                reader.getlimit(sqlite3.SQLITE_LIMIT_LENGTH) if has_limit else None
            )
            with patch.object(delta, "_ROW_BYTES", 2048):
                with self.assertRaises(delta.RestoreDeltaError):
                    self.capture(reader)
            self.assertFalse(reader.in_transaction)
            if has_limit:
                self.assertEqual(reader.getlimit(sqlite3.SQLITE_LIMIT_LENGTH), original)
