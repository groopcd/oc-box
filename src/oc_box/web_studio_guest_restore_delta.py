"""One read-only endpoint delta for stock 2.4.1 on an already pinned store."""

from collections import Counter
from contextlib import contextmanager
import hashlib
import math
import os
import re
import sqlite3
import struct
from time import monotonic

if __package__:
    from . import purge_projection, session_backups
    from . import web_studio_guest_live_history as live
    from . import web_studio_guest_prepared_wire as wire
else:
    import purge_projection
    import session_backups
    import web_studio_guest_live_history as live
    import web_studio_guest_prepared_wire as wire


_LAYOUTS = {
    "session_v2": tuple(
        (name, kind, int(bool(required)), int(primary))
        for name, (kind, required, primary) in live._SESSION_LAYOUT.items()
    ),
    **purge_projection._LAYOUTS,
    # Stock schema.gen.ts and the event migrations omit explicit NOT NULL on
    # the rowid-table text PK. _digest still refuses a SQL NULL key.
    "event_sequence": (
        ("aggregate_id", "TEXT", 0, 1),
        ("seq", "INTEGER", 1, 0),
        ("owner_id", "TEXT", 0, 0),
    ),
}
_PROJECT = re.compile(r"[A-Za-z0-9_-]{1,128}")
_SESSION = re.compile(r"ses[A-Za-z0-9_-]{1,125}")
_MESSAGE = re.compile(r"msg[A-Za-z0-9_-]{1,253}")
_FRESH_SESSION = re.compile(r"ses_[0-9a-f]{32}")
_FRESH_MESSAGE = re.compile(r"msg_[0-9a-f]{32}")
_SQL_NAME = re.compile(r"[a-z_][a-z0-9_]{0,127}")
_MESSAGE_TYPES = frozenset(
    "agent-switched model-switched location-switched user synthetic system skill "
    "shell assistant compaction idle".split()
)
_ROW_LIMIT = 40_000  # Across all four tables, including the approved additions.
_ROW_BYTES = 2 * 1024 * 1024
_TOTAL_BYTES = 64 * 1024 * 1024
_OTHER_ROWS = 12_000
_OTHER_BYTES = 32 * 1024 * 1024


class RestoreDeltaError(ValueError):
    def __init__(self):
        super().__init__(
            "The native Studio restore history delta could not be verified."
        )


def _require(condition):
    if not condition:
        raise RestoreDeltaError()


def _budget(deadline):
    now = monotonic()
    _require(
        type(deadline) in (int, float) and now < deadline <= now + live._MAX_SECONDS
    )


def _matches(pattern, value):
    return type(value) is str and pattern.fullmatch(value) is not None


def _check_parents(parents, deadline):
    """Validate all edges and cycles; a store can contain multiple roots."""
    checked = {None}
    for session in parents:
        chain = set()
        while session not in checked:
            _budget(deadline)
            _require(session in parents and session not in chain)
            chain.add(session)
            session = parents[session]
        checked.update(chain)


def _approved(project, directory, sessions, deadline):
    _budget(deadline)
    _require(
        _matches(_PROJECT, project)
        and project != "global"
        and type(directory) is str
        and len(directory) <= 4096
        and session_backups._directory(directory)
        and type(sessions) is tuple
        and 1 <= len(sessions) <= wire.TREE_LIMIT
    )
    parents, messages, aggregates = {}, {}, {}
    for row in sessions:
        _budget(deadline)
        _require(type(row) is tuple and len(row) == 3)
        session, parent, ids = row
        _require(
            _matches(_FRESH_SESSION, session)
            and session not in parents
            and (parent is None or _matches(_FRESH_SESSION, parent))
            and type(ids) is tuple
            and 2 * (len(parents) + 1) + len(messages) + len(ids) <= _ROW_LIMIT
        )
        parents[session] = parent
        aggregates[session] = len(ids)
        for seq, ident in enumerate(ids, 1):
            _budget(deadline)
            _require(_matches(_FRESH_MESSAGE, ident) and ident not in messages)
            messages[ident] = (session, seq)
    _require(tuple(parents.values()).count(None) == 1)
    _check_parents(parents, deadline)
    return parents, messages, aggregates


def _stamp(db, deadline):
    _budget(deadline)
    data = db.execute("PRAGMA main.data_version").fetchone()
    schema = db.execute("PRAGMA main.schema_version").fetchone()
    _require(
        data is not None
        and type(data[0]) is int
        and schema is not None
        and type(schema[0]) is int
    )
    return data, schema


@contextmanager
def _bounded(db, deadline):
    """Borrow the exclusive read-only connection; never wait on a busy writer."""
    _budget(deadline)
    try:
        _require(
            not db.in_transaction
            and db.row_factory is None
            and db.text_factory is str
            and db.execute("PRAGMA busy_timeout").fetchone() == (0,)
            and db.execute("PRAGMA query_only").fetchone() == (1,)
            and db.execute("PRAGMA trusted_schema").fetchone() == (0,)
        )
        has_limit = (
            hasattr(db, "getlimit")
            and hasattr(db, "setlimit")
            and hasattr(sqlite3, "SQLITE_LIMIT_LENGTH")
        )
        limit = db.getlimit(sqlite3.SQLITE_LIMIT_LENGTH) if has_limit else None
        try:
            if has_limit:
                db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, min(limit, _ROW_BYTES))
            db.set_progress_handler(lambda: int(monotonic() >= deadline), 1000)
            yield
            _budget(deadline)
        finally:
            db.set_progress_handler(None, 0)
            if has_limit:
                db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, limit)
    except (sqlite3.Error, AttributeError, UnicodeError, OverflowError):
        raise RestoreDeltaError() from None


def _check_schema(db):
    _require(db.execute("PRAGMA main.encoding").fetchone() == ("UTF-8",))
    for table, layout in _LAYOUTS.items():
        _require(
            db.execute(f"PRAGMA main.table_list('{table}')").fetchmany(2)
            == [("main", table, "table", len(layout), 0, 0)]
        )
        columns = db.execute(f"PRAGMA main.table_xinfo('{table}')").fetchmany(
            len(layout) + 1
        )
        _require(
            len(columns) == len(layout)
            and {(row[1], row[2].upper(), row[3], row[5], row[6]) for row in columns}
            == {(*field, 0) for field in layout}
        )
        # Check the ordered BINARY primary key; the reads below use the base
        # tables independently of this index and of all secondary indexes.
        index = f"sqlite_autoindex_{table}_1"
        indices = db.execute(f"PRAGMA main.index_list('{table}')").fetchmany(33)
        _require(
            len(indices) <= 32
            and [row[1:] for row in indices if row[3] == "pk"] == [(index, 1, "pk", 0)]
        )
        keys = db.execute(f"PRAGMA main.index_xinfo('{index}')").fetchmany(5)
        expected = sorted(
            (primary - 1, col, 0, "BINARY") for col, _, _, primary in layout if primary
        )
        _require(
            len(keys) == len(expected) + 1
            and [(row[0], row[2], row[3], row[4]) for row in keys if row[5]] == expected
        )


def _storage_value(value):
    if value is None:
        return b"N", b""
    if type(value) is str:
        return b"T", value.encode("utf-8")
    if type(value) is int:
        return b"I", struct.pack("!q", value)
    if type(value) is float and math.isfinite(value):
        return b"R", struct.pack("!d", value)
    if type(value) is bytes:
        return b"B", value
    raise RestoreDeltaError()


def _digest(values, layout, key):
    digest, size = hashlib.blake2b(key=key, digest_size=32), 0
    if layout is not None:
        kinds = {"TEXT": str, "INTEGER": int, "REAL": float}
        for value, (_, kind, required, primary) in zip(values, layout, strict=True):
            _require(
                (value is None and not (required or primary))
                or type(value) is kinds.get(kind)
            )
    for value in values:
        tag, raw = _storage_value(value)
        _require(len(raw) <= _ROW_BYTES)
        digest.update(tag)
        digest.update(struct.pack("!I", len(raw)))
        digest.update(raw)
        size += 5 + len(raw)
    return digest.digest(), size


def _check_row_bytes(db, table, col_names):
    """On Python 3.10 without sqlite3.setlimit, enforce _ROW_BYTES inside SQLite first."""
    if hasattr(db, "setlimit") and hasattr(sqlite3, "SQLITE_LIMIT_LENGTH"):
        return
    if not col_names:
        return
    predicates = " OR ".join(f'length(CAST("{col}" AS BLOB)) > ?' for col in col_names)
    _require(
        db.execute(
            f'SELECT 1 FROM main."{table}" NOT INDEXED WHERE {predicates} LIMIT 1',
            (_ROW_BYTES,) * len(col_names),
        ).fetchone()
        is None
    )


def _rows(db, key, deadline):
    count = size = 0
    for table, layout in _LAYOUTS.items():
        _check_row_bytes(db, table, tuple(col for col, *_ in layout))
        # Unary + avoids declared-type converters without changing the value.
        columns = ", ".join(f'+"{col}"' for col, *_ in layout)
        json_kind = (
            ", CASE WHEN json_valid(data) THEN json_type(data) END"
            if table in ("session_message", "session_part")
            else ""
        )
        query = f'SELECT {columns}{json_kind} FROM main."{table}" NOT INDEXED LIMIT ?'
        for row in db.execute(query, (_ROW_LIMIT - count + 1,)):
            _budget(deadline)
            count += 1
            _require(count <= _ROW_LIMIT)
            if json_kind:
                _require(row[-1] == "object")
                row = row[:-1]
            digest, length = _digest(row, layout, key)
            size += length
            _require(size <= _TOTAL_BYTES)
            yield (
                table,
                dict(zip((col for col, *_ in layout), row, strict=True)),
                digest,
            )


def _other_tables(db, key, deadline):
    """Compare every other ordinary table without retaining its raw rows."""
    catalog = db.execute("PRAGMA main.table_list").fetchmany(129)
    _require(len(catalog) <= 128)
    snapshots = {}
    count = size = 0
    for schema, name, kind, columns, _, _ in catalog:
        _budget(deadline)
        if name == "sqlite_schema" or name in _LAYOUTS:
            continue
        _require(
            schema == "main"
            and _matches(_SQL_NAME, name)
            and name not in snapshots
            and kind == "table"
            and type(columns) is int
            and 1 <= columns <= 128
        )
        layout = db.execute(f'PRAGMA main.table_xinfo("{name}")').fetchmany(columns + 1)
        _require(len(layout) == columns and all(row[6] == 0 for row in layout))
        _check_row_bytes(
            db,
            name,
            tuple(row[1] for row in layout if _matches(_SQL_NAME, str(row[1]))),
        )
        hashes = Counter()
        snapshots[name] = hashes
        for values in db.execute(
            f'SELECT * FROM main."{name}" NOT INDEXED LIMIT ?',
            (_OTHER_ROWS - count + 1,),
        ):
            _budget(deadline)
            count += 1
            _require(count <= _OTHER_ROWS and len(values) == columns)
            digest, length = _digest(values, None, key)
            size += length
            _require(size <= _OTHER_BYTES)
            hashes[digest] += 1
    return snapshots


def _read(db, approval, key, deadline, *, after):
    project, directory, approved_parents, approved_messages, approved_aggregates = (
        approval
    )
    parents, owners, sequences, parts, aggregates = {}, {}, set(), set(), set()
    original = {table: set() for table in _LAYOUTS}
    for table, row, digest in _rows(db, key, deadline):
        if table == "session_v2":
            ident, parent = row["id"], row["parent_id"]
            _require(
                _matches(_SESSION, ident)
                and ident not in parents
                and (parent is None or _matches(_SESSION, parent))
                and _matches(_PROJECT, row["project_id"])
                and session_backups._directory(row["directory"])
            )
            parents[ident] = parent
            if ident in approved_parents:
                _require(
                    after
                    and parent == approved_parents[ident]
                    and row["project_id"] == project
                    and row["directory"] == directory
                    and row["path"] == ""
                    and row["workspace_id"] is None
                )
                continue
        elif table == "session_message":
            ident, owner, seq, kind = (
                row["id"],
                row["session_id"],
                row["seq"],
                row["type"],
            )
            _require(
                _matches(_MESSAGE, ident)
                and ident not in owners
                and owner in parents
                and seq >= 0
                and kind in _MESSAGE_TYPES
                and (owner, seq) not in sequences
            )
            owners[ident] = (owner, kind)
            sequences.add((owner, seq))
            if ident in approved_messages:
                _require(after and (owner, seq) == approved_messages[ident])
                continue
        elif table == "session_part":
            ident, ordinal = row["message_id"], row["ordinal"]
            kind, call = row["type"], row["call_id"]
            _require(
                owners.get(ident) == (row["session_id"], "assistant")
                and ordinal >= 0
                and (ident, ordinal) not in parts
                and (
                    kind == "tool"
                    and bool(call)
                    or kind in ("text", "reasoning")
                    and call is None
                )
            )
            # SessionTransfer.import inserts inline messages, never part rows.
            parts.add((ident, ordinal))
        else:
            ident, seq = row["aggregate_id"], row["seq"]
            _require(ident and ident not in aggregates and seq >= -1)
            aggregates.add(ident)
            if ident in approved_aggregates:
                # Created starts at sequence 0 on a fresh aggregate;
                # reserveSequence advances by the imported message count.
                _require(
                    after
                    and seq == approved_aggregates[ident]
                    and row["owner_id"] is None
                )
                continue
        original[table].add(digest)
    _check_parents(parents, deadline)
    if after:
        _require(
            approved_parents.keys() <= parents.keys()
            and approved_messages.keys() <= owners.keys()
            and approved_aggregates.keys() <= aggregates
        )
    return original


def _sample(db, approval, key, deadline, *, after):
    try:
        with _bounded(db, deadline):
            stamp = _stamp(db, deadline)
            db.execute("BEGIN")
            try:
                _require(db.execute("PRAGMA main.journal_mode").fetchone() == ("wal",))
                _check_schema(db)
                _require(_stamp(db, deadline) == stamp)
                rows = (
                    _read(db, approval, key, deadline, after=after),
                    _other_tables(db, key, deadline),
                )
                _require(_stamp(db, deadline) == stamp)
            finally:
                # Leave the read transaction even when the deadline has expired.
                db.set_progress_handler(None, 0)
                if db.in_transaction:
                    db.execute("ROLLBACK")
            _require(_stamp(db, deadline) == stamp)
        return stamp, rows
    except RestoreDeltaError:
        pass
    # Do not keep scan exceptions (and their raw-row locals) in the traceback.
    raise RestoreDeltaError()


class RestoreDelta:
    """Compare two snapshots without rebasing the caller's original quiet witness.

    The caller owns the same exclusively borrowed, pinned read-only connection
    and independent store and writer fences throughout. The progress handler
    is local to each sample. The original, opaque operation ``binding`` must
    be passed by identity throughout. ``sessions`` is one reviewed tree of
    (fresh ID, fresh parent or None, ordered fresh message IDs) tuples.

    Call ``check`` immediately before dispatch and after native readback. A
    successful ``verify`` permits the one data-version transition only across
    the approved interval, with the exact four-table endpoint delta and
    identical endpoint rows in other ordinary tables. It neither attributes
    every commit in that interval nor proves no transient writes, native
    transcript, readiness or writer admission.
    """

    def __init__(self, quiet, *, binding, project, directory, sessions, deadline):
        _require(type(quiet) is live._DataVersion and binding is not None)
        self._quiet = quiet
        self._db = quiet._db
        self._binding = binding
        self._approval = (
            project,
            directory,
            *_approved(project, directory, sessions, deadline),
        )
        self._key = os.urandom(32)
        self._stamp, self._before = _sample(
            self._db, self._approval, self._key, deadline, after=False
        )
        _require(self._stamp[0] == quiet._version)

    def check(self, binding, deadline):
        """Check the current accepted stamp; a refusal permanently spends it."""
        expected, self._stamp = self._stamp, None
        try:
            _require(binding is self._binding and expected is not None)
            with _bounded(self._db, deadline):
                _require(_stamp(self._db, deadline) == expected)
            self._stamp = expected
        finally:
            if self._stamp is None:
                self._before = None

    def check_verified(self, binding, quiet, deadline):
        """Only the verified post-restore stamp on the exact original reader."""
        # A spent baseline can keep a stamp only when verify() accepted it.
        _require(
            self._before is None and quiet is self._quiet and self._db is quiet._db
        )
        self.check(binding, deadline)

    def verify(self, binding, deadline):
        """Spend the before snapshot once and accept only the complete delta."""
        before, self._before = self._before, None
        expected, self._stamp = self._stamp, None
        _require(
            binding is self._binding and before is not None and expected is not None
        )
        observed, original = _sample(
            self._db, self._approval, self._key, deadline, after=True
        )
        _require(
            observed[0] != expected[0]
            and observed[1] == expected[1]
            and original == before
        )
        with _bounded(self._db, deadline):
            _require(_stamp(self._db, deadline) == observed)
        self._stamp = observed
