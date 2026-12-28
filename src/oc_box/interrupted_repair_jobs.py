"""Capability-based stopped-container orphaned background job cleanup for OpenCode 2.x.

This module serves two roles:
1. Host-side verification, locking, and interactive review for stopped workspaces
   during ``oc-box sync --repair-interrupted``.
2. Standalone pure-stdlib SQLite worker executed inside ``podman unshare`` via
   ``/usr/bin/env -i PATH=/usr/bin:/bin python3 -I -S -B -c <source>`` with
   settings passed exclusively on stdin JSON (never argv or environment).

Stopped-container cleanup never starts the container and never modifies
``session_v2``, ``session_message``, ``session_part``, or any user conversation.
"""

import contextlib
import errno
import json
import os
from pathlib import Path
import re
import selectors
import shlex
import signal
import stat
import subprocess
import sys
import time
from typing import NamedTuple


_DB_REL = (".local", "share", "opencode")
_DB_NAME = "oc-box-v2.db"
_SIDECARS = ("-wal", "-shm", "-journal")
_MAX_INPUT = 65536
_MAX_PATH = 4095
_MAX_COMPONENTS = 64
_MAX_DB_BYTES = 64 * 1024 * 1024 * 1024
_MAX_SQL_VALUE = 32 * 1024 * 1024
_MAX_SCHEMA_COLUMNS = 256
_MAX_ROWS = 256
_MAX_SCAN_ROWS = 1024
_MAX_ID_LEN = 256
_MAX_TITLE_LEN = 120
_MAX_DIR_LEN = 1024
_MAX_NATIVE_TIME = 2**53 - 1
_WORKER_DEADLINE = 15
WORKER_LIMIT = 128 * 1024

_CONTAINER_ID = re.compile(r"[a-f0-9]{64}")
_ID_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}")
_SESSION_ID_PREFIX = re.compile(r"ses[A-Za-z0-9_-]{1,125}")
_VALID_KINDS = ("shell", "subagent")
_VALID_STATES = ("stopped", "settled", "missing-child")

_REQUIRED_JOB_COLUMNS = {
    "notification_id": "TEXT",
    "id": "TEXT",
    "session_id": "TEXT",
    "kind": "TEXT",
    "status": "TEXT",
    "time_created": "INTEGER",
}
_OPTIONAL_JOB_COLUMNS = {
    "child_session_id": "TEXT",
    "title": "TEXT",
    "recovery": "TEXT",
}
_REQUIRED_SESSION_V2_COLUMNS = {
    "id": "TEXT",
}
_OPTIONAL_SESSION_V2_COLUMNS = {
    "directory": "TEXT",
    "title": "TEXT",
    "parent_id": "TEXT",
    "agent": "TEXT",
    "time_archived": "INTEGER",
    "revert": "TEXT",
}
_REQUIRED_SESSION_MESSAGE_COLUMNS = {
    "session_id": "TEXT",
    "type": "TEXT",
    "seq": "INTEGER",
    "data": "TEXT",
}

_REFUSAL_MESSAGES = {
    "request": "The stopped-container job request could not be validated.",
    "unsafe-path": (
        "Refused to access the workspace database because a path component "
        "was a symlink, hardlink, or non-regular file."
    ),
    "db-missing": "The stopped workspace OpenCode database was not found.",
    "db-size": "The stopped workspace OpenCode database exceeded the safe inspection size limit.",
    "job-schema": "The workspace database job schema is incompatible with stopped-container repair.",
    "job-unsupported": "This OpenCode version does not use a persistent job table.",
    "job-limit": "Too many running job rows were found in the workspace database to inspect safely.",
    "job-metadata": "The workspace database contained invalid or unverifiable job metadata.",
    "targets-changed": "Selected job rows changed before deletion; no rows were deleted.",
    "delete-mismatch": "Selected job row deletion could not be verified; no rows were deleted.",
    "db-busy": "The workspace database was locked or busy; ensure no process is using it.",
    "deadline": "The stopped-container job inspection timed out.",
    "sqlite-error": "The stopped workspace database could not be safely read or updated.",
}


class _Refusal(Exception):
    """Closed diagnostic category from the isolated worker; never raw DB/OS data."""


class JobsError(ValueError):
    """Fixed host-side refusal for stopped-container job cleanup."""


class StoppedBinding(NamedTuple):
    container_id: str
    mountpoint: str
    stop_token: str
    directory: str


def _require(condition, category):
    if not condition:
        raise _Refusal(category)


def _unique_pairs(pairs):
    record = dict(pairs)
    _require(len(record) == len(pairs), "request")
    return record


def _validate_abs_path(value, category="request"):
    _require(type(value) is str and value.startswith("/"), category)
    raw = value.encode("utf-8")
    parts = raw[1:].split(b"/")
    _require(
        len(raw) <= _MAX_PATH
        and len(parts) <= _MAX_COMPONENTS
        and all(part not in (b"", b".", b"..") and len(part) <= 255 for part in parts)
        and all(byte >= 32 and byte != 127 for byte in raw),
        category,
    )
    return Path(value)


def _valid_id(value):
    return (
        type(value) is str
        and 1 <= len(value) <= _MAX_ID_LEN
        and _ID_PATTERN.fullmatch(value) is not None
    )


def _sanitize_text(value, limit, *, collapse_ws=True):
    if type(value) is not str:
        return None
    cleaned = []
    for ch in value:
        code = ord(ch)
        if ch in ("\r", "\n", "\t"):
            cleaned.append(" ")
        elif code < 0x20 or code == 0x7F or 0x80 <= code <= 0x9F:
            continue
        else:
            cleaned.append(ch)
    text = "".join(cleaned)
    if collapse_ws:
        text = " ".join(text.split())
    else:
        text = text.strip()
    if not text:
        return None
    if len(text) > limit:
        return text[: max(1, limit - 1)] + "\u2026"
    return text


def _open_no_follow(stack, path, flags, *, dir_fd=None, missing_category="db-missing"):
    try:
        fd = os.open(path, flags | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=dir_fd)
    except OSError as exc:
        if exc.errno == errno.ENOENT:
            raise _Refusal(missing_category) from None
        if exc.errno in (errno.ELOOP, errno.ENOTDIR, errno.EISDIR):
            raise _Refusal("unsafe-path") from None
        raise _Refusal("unsafe-path") from None
    stack.callback(os.close, fd)
    return fd


def _pin_db_path(stack, mountpoint, *, max_db_bytes=_MAX_DB_BYTES):
    """Walk <mountpoint>/.local/share/opencode/oc-box-v2.db without following symlinks."""
    root_path = _validate_abs_path(mountpoint, "request")
    dir_flags = os.O_RDONLY | os.O_DIRECTORY
    current = _open_no_follow(
        stack, str(root_path), dir_flags, missing_category="db-missing"
    )
    root_info = os.fstat(current)
    _require(stat.S_ISDIR(root_info.st_mode), "unsafe-path")
    for part in _DB_REL:
        current = _open_no_follow(
            stack, part, dir_flags, dir_fd=current, missing_category="db-missing"
        )
        step_info = os.fstat(current)
        _require(
            stat.S_ISDIR(step_info.st_mode) and step_info.st_dev == root_info.st_dev,
            "unsafe-path",
        )
    parent_fd = current
    parent_info = os.fstat(parent_fd)
    _require(
        stat.S_ISDIR(parent_info.st_mode) and parent_info.st_dev == root_info.st_dev,
        "unsafe-path",
    )

    db_fd = _open_no_follow(
        stack, _DB_NAME, os.O_PATH, dir_fd=parent_fd, missing_category="db-missing"
    )
    db_info = os.fstat(db_fd)
    _require(
        stat.S_ISREG(db_info.st_mode)
        and db_info.st_nlink == 1
        and db_info.st_dev == parent_info.st_dev,
        "unsafe-path",
    )
    _require(0 <= db_info.st_size <= max_db_bytes, "db-size")

    sidecars = {}
    for suffix in _SIDECARS:
        name = _DB_NAME + suffix
        try:
            st = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        except FileNotFoundError:
            sidecars[suffix] = None
            continue
        except OSError:
            raise _Refusal("unsafe-path") from None
        _require(
            stat.S_ISREG(st.st_mode)
            and st.st_nlink == 1
            and st.st_dev == parent_info.st_dev,
            "unsafe-path",
        )
        _require(0 <= st.st_size <= max_db_bytes, "db-size")
        sidecars[suffix] = st.st_size

    db_path = root_path.joinpath(*_DB_REL, _DB_NAME)
    try:
        resolved_db = os.readlink(f"/proc/self/fd/{db_fd}")
    except OSError:
        resolved_db = os.path.realpath(str(db_path))
    _require(
        isinstance(resolved_db, str)
        and resolved_db.startswith("/")
        and not resolved_db.endswith(" (deleted)"),
        "unsafe-path",
    )
    try:
        resolved_info = os.stat(resolved_db, follow_symlinks=False)
    except OSError:
        raise _Refusal("unsafe-path") from None
    _require(
        stat.S_ISREG(resolved_info.st_mode)
        and resolved_info.st_nlink == 1
        and (resolved_info.st_dev, resolved_info.st_ino)
        == (db_info.st_dev, db_info.st_ino),
        "unsafe-path",
    )
    identity = (
        (parent_info.st_dev, parent_info.st_ino),
        (db_info.st_dev, db_info.st_ino),
    )
    return Path(resolved_db), parent_fd, db_fd, identity, sidecars


def _recheck_pinned_db(mountpoint, expected_identity):
    with contextlib.ExitStack() as stack:
        _, _, _, current_identity, _ = _pin_db_path(stack, mountpoint)
        _require(current_identity == expected_identity, "unsafe-path")


def _make_authorizer(sqlite, *, allow_delete_job=False):
    allowed_tables = (
        "sqlite_master",
        "sqlite_schema",
        "job",
        "session_v2",
        "session_message",
    )
    allowed_pragmas = (
        (
            "busy_timeout",
            "trusted_schema",
            "foreign_keys",
            "database_list",
            "table_info",
        )
        if allow_delete_job
        else ("query_only", "trusted_schema", "database_list", "table_info")
    )

    def authorize(action, target, arg, database, trigger):
        if trigger is not None:
            return sqlite.SQLITE_DENY
        if action == sqlite.SQLITE_SELECT:
            return sqlite.SQLITE_OK
        if (
            action == sqlite.SQLITE_READ
            and database == "main"
            and target in allowed_tables
        ):
            return sqlite.SQLITE_OK
        if (
            allow_delete_job
            and action == sqlite.SQLITE_DELETE
            and database == "main"
            and target == "job"
        ):
            return sqlite.SQLITE_OK
        if (
            allow_delete_job
            and action == sqlite.SQLITE_TRANSACTION
            and target in ("BEGIN", "COMMIT", "ROLLBACK")
        ):
            return sqlite.SQLITE_OK
        if action == sqlite.SQLITE_FUNCTION and arg in (
            "count",
            "max",
            "typeof",
            "length",
            "json_valid",
            "json_type",
            "json_extract",
        ):
            return sqlite.SQLITE_OK
        if action == sqlite.SQLITE_PRAGMA and target in allowed_pragmas:
            return sqlite.SQLITE_OK
        return sqlite.SQLITE_DENY

    return authorize


def _probe_table_columns(connection, table, required, optional, *, primary=None):
    rows = connection.execute(
        "SELECT type, sql FROM main.sqlite_master "
        "WHERE type IN ('table', 'view') AND name = ?",
        (table,),
    ).fetchall()
    if not rows:
        return None
    _require(
        len(rows) == 1
        and rows[0][0] == "table"
        and isinstance(rows[0][1], str)
        and not rows[0][1].lstrip().upper().startswith("CREATE VIRTUAL TABLE"),
        "job-schema",
    )
    columns = connection.execute(f"PRAGMA main.table_info('{table}')").fetchall()
    _require(len(required) <= len(columns) <= _MAX_SCHEMA_COLUMNS, "job-schema")
    by_name = {}
    for row in columns:
        name = row[1]
        col_type = (row[2] or "").strip().upper()
        pk = row[5]
        _require(isinstance(name, str) and name not in by_name, "job-schema")
        by_name[name] = (col_type, pk)
    for col_name, expected_type in required.items():
        _require(
            col_name in by_name and by_name[col_name][0] == expected_type,
            "job-schema",
        )
    if primary is not None:
        _require(
            primary in by_name
            and by_name[primary][1] == 1
            and all(pk == int(name == primary) for name, (_, pk) in by_name.items()),
            "job-schema",
        )
    for col_name, expected_type in optional.items():
        if col_name in by_name:
            _require(by_name[col_name][0] == expected_type, "job-schema")
    return by_name


def _probe_job_schema(connection, *, check_triggers=False):
    job_cols = _probe_table_columns(
        connection,
        "job",
        _REQUIRED_JOB_COLUMNS,
        _OPTIONAL_JOB_COLUMNS,
        primary="notification_id",
    )
    if job_cols is None:
        return None
    if check_triggers:
        triggers = connection.execute(
            "SELECT 1 FROM main.sqlite_master "
            "WHERE type = 'trigger' AND tbl_name COLLATE NOCASE = 'job' LIMIT 1"
        ).fetchone()
        _require(triggers is None, "job-schema")
    session_cols = _probe_table_columns(
        connection,
        "session_v2",
        _REQUIRED_SESSION_V2_COLUMNS,
        _OPTIONAL_SESSION_V2_COLUMNS,
        primary="id",
    )
    message_cols = _probe_table_columns(
        connection,
        "session_message",
        _REQUIRED_SESSION_MESSAGE_COLUMNS,
        {},
    )
    return {
        "has_child_session_id": "child_session_id" in job_cols,
        "has_title": "title" in job_cols,
        "has_recovery": "recovery" in job_cols,
        "has_session_v2": session_cols is not None,
        "has_session_directory": (
            session_cols is not None and "directory" in session_cols
        ),
        "has_session_title": (session_cols is not None and "title" in session_cols),
        "has_session_parent_id": (
            session_cols is not None and "parent_id" in session_cols
        ),
        "has_session_agent": (session_cols is not None and "agent" in session_cols),
        "has_session_archived": (
            session_cols is not None and "time_archived" in session_cols
        ),
        "has_session_revert": (session_cols is not None and "revert" in session_cols),
        "has_session_message": message_cols is not None,
    }


def _classify_subagent_child(connection, schema, child_id):
    """Classify a running subagent's child session state without mutating anything.

    Returns one of:
      - ``missing-child``: child session does not exist in ``session_v2``
      - ``settled``: child exists and has no unfinished assistant tail
      - ``unfinished-tail``: child exists with an unfinished assistant tail
      - ``unverifiable``: ``session_v2`` or ``session_message`` unavailable
    """
    if not schema["has_session_v2"]:
        return "unverifiable"
    if not child_id or type(child_id) is not str:
        return "unverifiable"
    exists = connection.execute(
        "SELECT 1 FROM main.session_v2 WHERE id = ? LIMIT 1", (child_id,)
    ).fetchone()
    if exists is None:
        return "missing-child"
    if not schema["has_session_message"]:
        return "unverifiable"
    tail = connection.execute(
        "SELECT seq, type, "
        "CASE WHEN typeof(data) = 'text' AND json_valid(data) "
        "  AND json_type(data, '$.time.completed') = 'integer' "
        "THEN json_extract(data, '$.time.completed') END "
        "FROM main.session_message "
        "WHERE session_id = ? ORDER BY seq DESC LIMIT 2",
        (child_id,),
    ).fetchall()
    if not tail:
        return "settled"
    seq, msg_type, completed = tail[0]
    if type(seq) is not int or (len(tail) > 1 and tail[1][0] == seq):
        return "unfinished-tail"
    if msg_type != "assistant":
        return "settled"
    if type(completed) is int and 0 <= completed <= _MAX_NATIVE_TIME:
        return "settled"
    return "unfinished-tail"


def _effective_child_id(child_session_id, job_id, recovery_child=None):
    if not (type(recovery_child) is str and recovery_child):
        recovery_child = None
    if type(child_session_id) is str and child_session_id:
        if recovery_child is not None and recovery_child != child_session_id:
            return None, True
        return child_session_id, False
    if recovery_child is not None:
        return recovery_child, False
    if type(job_id) is str and _SESSION_ID_PREFIX.fullmatch(job_id) is not None:
        return job_id, False
    return None, False


def _lookup_session_meta(connection, schema, session_id):
    if not schema["has_session_v2"] or not session_id:
        return None, None
    dir_col = "directory" if schema["has_session_directory"] else "NULL"
    title_col = "title" if schema["has_session_title"] else "NULL"
    row = connection.execute(
        f"SELECT {dir_col}, {title_col} FROM main.session_v2 WHERE id = ? LIMIT 1",
        (session_id,),
    ).fetchone()
    if row is None:
        return None, None
    directory = _sanitize_text(row[0], _MAX_DIR_LEN, collapse_ws=False)
    parent_title = _sanitize_text(row[1], _MAX_TITLE_LEN, collapse_ws=True)
    return directory, parent_title


def _count_jobless_unfinished_subagents(
    connection, schema, container_project, *, limit
):
    if (
        limit <= 0
        or not schema["has_session_v2"]
        or not schema["has_session_message"]
        or not schema["has_session_parent_id"]
    ):
        return 0
    where = [
        "s.id != p.id",
        "(p.parent_id IS NULL OR (g.id IS NOT NULL AND g.parent_id IS NULL "
        "AND g.id != p.id AND g.id != s.id))",
        "m.type = 'assistant'",
        "CASE WHEN typeof(m.data) = 'text' AND json_valid(m.data) "
        "AND json_type(m.data) = 'object' "
        "THEN json_type(m.data, '$.time.completed') IS NULL ELSE 0 END",
        "NOT EXISTS (SELECT 1 FROM main.session_v2 AS child WHERE child.parent_id = s.id)",
    ]
    params = []
    if container_project is not None and schema["has_session_directory"]:
        where.append("s.directory = ? AND p.directory = ?")
        params.extend((container_project, container_project))
        where.append("(g.id IS NULL OR g.directory = s.directory)")
    if schema["has_session_archived"]:
        where.append(
            "s.time_archived IS NULL AND p.time_archived IS NULL AND g.time_archived IS NULL"
        )
    if schema["has_session_revert"]:
        where.append("s.revert IS NULL AND p.revert IS NULL AND g.revert IS NULL")
    if schema["has_session_agent"]:
        where.append("typeof(s.agent) = 'text' AND length(s.agent) BETWEEN 1 AND 64")
    job_terms = ["j.session_id = s.id", "j.id = s.id"]
    if schema["has_child_session_id"]:
        job_terms.append("j.child_session_id = s.id")
    if schema["has_recovery"]:
        job_terms.append(
            "(typeof(j.recovery) = 'text' AND json_valid(j.recovery) "
            "AND json_extract(j.recovery, '$.childSessionID') = s.id)"
        )
    job_match = " OR ".join(job_terms)
    where.append(f"NOT EXISTS (SELECT 1 FROM main.job AS j WHERE {job_match})")
    params.append(limit)
    sql = (
        "SELECT count(*) FROM ("
        "  SELECT DISTINCT s.id "
        "  FROM main.session_v2 AS s "
        "  JOIN main.session_v2 AS p ON p.id = s.parent_id "
        "  LEFT JOIN main.session_v2 AS g ON g.id = p.parent_id "
        "  JOIN main.session_message AS m ON m.session_id = s.id AND m.seq = ("
        "    SELECT max(tail.seq) FROM main.session_message AS tail WHERE tail.session_id = s.id"
        "  ) "
        f"  WHERE {' AND '.join(where)} "
        "  LIMIT ?"
        ")"
    )
    row = connection.execute(sql, params).fetchone()
    return row[0] if row and type(row[0]) is int and row[0] >= 0 else 0


def _inspect_db_connection(connection, container_project):
    schema = _probe_job_schema(connection)
    if schema is None:
        return {"supported": False, "rows": [], "unfinished_subagents": 0}
    child_expr = "child_session_id" if schema["has_child_session_id"] else "NULL"
    title_expr = "title" if schema["has_title"] else "NULL"
    recovery_expr = (
        "CASE WHEN kind = 'subagent' AND typeof(recovery) = 'text' "
        "  AND json_valid(recovery) "
        "  AND json_type(recovery, '$.childSessionID') = 'text' "
        f"  AND length(json_extract(recovery, '$.childSessionID')) BETWEEN 1 AND {_MAX_ID_LEN} "
        "THEN json_extract(recovery, '$.childSessionID') END"
        if schema["has_recovery"]
        else "NULL"
    )
    raw_rows = connection.execute(
        f"SELECT notification_id, id, session_id, {child_expr}, kind, status, "
        f"time_created, {title_expr}, {recovery_expr} "
        "FROM main.job WHERE status = 'running' "
        "ORDER BY time_created ASC, notification_id ASC "
        "LIMIT ?",
        (_MAX_SCAN_ROWS + 1,),
    ).fetchall()
    _require(len(raw_rows) <= _MAX_SCAN_ROWS, "job-limit")

    candidates = []
    unfinished_subagents = 0
    for row in raw_rows:
        (
            notification_id,
            job_id,
            session_id,
            child_session_id,
            kind,
            status,
            time_created,
            title,
            recovery,
        ) = row
        _require(
            _valid_id(notification_id)
            and _valid_id(job_id)
            and _valid_id(session_id)
            and status == "running",
            "job-metadata",
        )
        if child_session_id is not None:
            _require(_valid_id(child_session_id), "job-metadata")
        created = (
            time_created
            if type(time_created) is int and 0 <= time_created <= _MAX_NATIVE_TIME
            else None
        )
        clean_title = _sanitize_text(title, _MAX_TITLE_LEN, collapse_ws=True)

        if kind == "shell":
            state = "stopped"
            effective_child = None
        elif kind == "subagent":
            effective_child, mismatch = _effective_child_id(
                child_session_id, job_id, recovery
            )
            if mismatch:
                unfinished_subagents += 1
                continue
            if effective_child is not None:
                _require(_valid_id(effective_child), "job-metadata")
            child_state = _classify_subagent_child(connection, schema, effective_child)
            if child_state in ("missing-child", "settled"):
                state = child_state
            else:
                unfinished_subagents += 1
                continue
        else:
            continue

        directory, parent_title = _lookup_session_meta(connection, schema, session_id)
        if directory is None and effective_child is not None:
            directory, _ = _lookup_session_meta(connection, schema, effective_child)
        other_worktree = (
            directory is not None
            and container_project is not None
            and directory != container_project
        )

        candidates.append(
            {
                "notification_id": notification_id,
                "id": job_id,
                "session_id": session_id,
                "child_session_id": effective_child,
                "kind": kind,
                "state": state,
                "time_created": created,
                "directory": directory,
                "other_worktree": other_worktree,
                "parent_title": parent_title,
                "title": clean_title,
            }
        )
        _require(len(candidates) <= _MAX_ROWS, "job-limit")

    jobless_limit = max(0, _MAX_SCAN_ROWS - unfinished_subagents)
    unfinished_subagents += _count_jobless_unfinished_subagents(
        connection, schema, container_project, limit=jobless_limit
    )

    return {
        "supported": True,
        "rows": candidates,
        "unfinished_subagents": unfinished_subagents,
    }


def _delete_db_connection(connection, targets):
    _require(
        type(targets) is list and 1 <= len(targets) <= _MAX_ROWS,
        "request",
    )
    seen = set()
    validated = []
    for target in targets:
        _require(
            type(target) is dict
            and set(target) == {"notification_id", "id", "kind"}
            and _valid_id(target["notification_id"])
            and _valid_id(target["id"])
            and target["kind"] in _VALID_KINDS
            and target["notification_id"] not in seen,
            "request",
        )
        seen.add(target["notification_id"])
        validated.append(target)

    connection.execute("BEGIN IMMEDIATE")
    try:
        schema = _probe_job_schema(connection, check_triggers=True)
        _require(schema is not None, "job-unsupported")
        child_expr = "child_session_id" if schema["has_child_session_id"] else "NULL"
        recovery_expr = (
            "CASE WHEN kind = 'subagent' AND typeof(recovery) = 'text' "
            "  AND json_valid(recovery) "
            "  AND json_type(recovery, '$.childSessionID') = 'text' "
            f"  AND length(json_extract(recovery, '$.childSessionID')) BETWEEN 1 AND {_MAX_ID_LEN} "
            "THEN json_extract(recovery, '$.childSessionID') END"
            if schema["has_recovery"]
            else "NULL"
        )
        for target in validated:
            row = connection.execute(
                f"SELECT id, kind, status, {child_expr}, {recovery_expr} FROM main.job "
                "WHERE notification_id = ?",
                (target["notification_id"],),
            ).fetchone()
            if (
                row is None
                or row[0] != target["id"]
                or row[1] != target["kind"]
                or row[2] != "running"
            ):
                raise _Refusal("targets-changed")
            if target["kind"] == "subagent":
                effective_child, mismatch = _effective_child_id(row[3], row[0], row[4])
                if mismatch:
                    raise _Refusal("targets-changed")
                child_state = _classify_subagent_child(
                    connection, schema, effective_child
                )
                if child_state not in ("missing-child", "settled"):
                    raise _Refusal("targets-changed")

        deleted = []
        for target in validated:
            cursor = connection.execute(
                "DELETE FROM main.job "
                "WHERE notification_id = ? AND id = ? AND kind = ? AND status = 'running'",
                (target["notification_id"], target["id"], target["kind"]),
            )
            if cursor.rowcount != 1:
                raise _Refusal("delete-mismatch")
            deleted.append(
                {"notification_id": target["notification_id"], "id": target["id"]}
            )
        connection.execute("COMMIT")
        return {"deleted": deleted, "deleted_count": len(deleted)}
    except BaseException:
        if connection.in_transaction:
            try:
                connection.execute("ROLLBACK")
            except Exception:
                pass
        raise


def _readonly_uri(db_path, sidecars):
    has_wal = sidecars["-wal"] is not None and sidecars["-wal"] > 0
    has_shm = sidecars["-shm"] is not None
    has_journal = sidecars["-journal"] is not None
    if not has_wal and not has_journal:
        return db_path.as_uri() + "?mode=ro&immutable=1"
    if has_wal and has_shm and not has_journal:
        return db_path.as_uri() + "?mode=ro&vfs=unix&readonly_shm=1"
    return db_path.as_uri() + "?mode=ro"


def _map_sqlite_error(exc):
    message = str(exc).lower()
    if "locked" in message or "busy" in message:
        return _Refusal("db-busy")
    return _Refusal("sqlite-error")


def _worker_inspect(
    mountpoint, container_project, deadline, *, max_db_bytes=_MAX_DB_BYTES
):
    import sqlite3

    with contextlib.ExitStack() as stack:
        db_path, _, _, identity, sidecars = _pin_db_path(
            stack, mountpoint, max_db_bytes=max_db_bytes
        )
        uri = _readonly_uri(db_path, sidecars)
        try:
            with contextlib.closing(
                sqlite3.connect(
                    uri,
                    uri=True,
                    timeout=0.5,
                    isolation_level=None,
                    cached_statements=0,
                )
            ) as connection:
                if hasattr(connection, "setlimit") and hasattr(
                    sqlite3, "SQLITE_LIMIT_LENGTH"
                ):
                    connection.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, _MAX_SQL_VALUE)
                connection.set_progress_handler(
                    lambda: int(time.monotonic() >= deadline), 256
                )
                connection.set_authorizer(
                    _make_authorizer(sqlite3, allow_delete_job=False)
                )
                connection.execute("PRAGMA query_only=ON")
                connection.execute("PRAGMA trusted_schema=OFF")
                _require(
                    connection.execute("PRAGMA database_list").fetchall()
                    == [(0, "main", str(db_path))],
                    "sqlite-error",
                )
                result = _inspect_db_connection(connection, container_project)
        except _Refusal:
            raise
        except sqlite3.Error as exc:
            raise _map_sqlite_error(exc) from None
        _recheck_pinned_db(mountpoint, identity)
        return result


def _worker_delete(
    mountpoint, container_project, targets, deadline, *, max_db_bytes=_MAX_DB_BYTES
):
    import sqlite3

    del container_project
    with contextlib.ExitStack() as stack:
        db_path, _, _, identity, _ = _pin_db_path(
            stack, mountpoint, max_db_bytes=max_db_bytes
        )
        uri = db_path.as_uri() + "?mode=rw"
        try:
            with contextlib.closing(
                sqlite3.connect(
                    uri,
                    uri=True,
                    timeout=2.0,
                    isolation_level=None,
                    cached_statements=0,
                )
            ) as connection:
                if hasattr(connection, "setlimit") and hasattr(
                    sqlite3, "SQLITE_LIMIT_LENGTH"
                ):
                    connection.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, _MAX_SQL_VALUE)
                connection.set_progress_handler(
                    lambda: int(time.monotonic() >= deadline), 256
                )
                connection.set_authorizer(
                    _make_authorizer(sqlite3, allow_delete_job=True)
                )
                connection.execute("PRAGMA busy_timeout=2000")
                connection.execute("PRAGMA trusted_schema=OFF")
                connection.execute("PRAGMA foreign_keys=OFF")
                _require(
                    connection.execute("PRAGMA database_list").fetchall()
                    == [(0, "main", str(db_path))],
                    "sqlite-error",
                )
                result = _delete_db_connection(connection, targets)
        except _Refusal:
            raise
        except sqlite3.Error as exc:
            raise _map_sqlite_error(exc) from None
        _recheck_pinned_db(mountpoint, identity)
        return result


def _parse_worker_request():
    raw = sys.stdin.buffer.read(_MAX_INPUT + 1)
    _require(len(raw) <= _MAX_INPUT, "request")
    try:
        request = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_pairs)
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise _Refusal("request") from None
    _require(type(request) is dict, "request")
    action = request.get("action")
    _require(action in ("inspect", "delete"), "request")
    expected_keys = (
        {"action", "mountpoint", "directory"}
        if action == "inspect"
        else {"action", "mountpoint", "directory", "targets"}
    )
    _require(request.keys() == expected_keys, "request")
    mountpoint = str(_validate_abs_path(request["mountpoint"], "request"))
    directory = request["directory"]
    if directory is not None:
        directory = str(_validate_abs_path(directory, "request"))
    targets = request.get("targets") if action == "delete" else None
    return action, mountpoint, directory, targets


def _expired(_signum, _frame):
    raise _Refusal("deadline")


def _worker_main():
    os.umask(0o077)
    deadline = time.monotonic() + _WORKER_DEADLINE
    try:
        signal.signal(signal.SIGALRM, _expired)
        signal.setitimer(signal.ITIMER_REAL, _WORKER_DEADLINE)
        action, mountpoint, directory, targets = _parse_worker_request()
        if action == "inspect":
            result = _worker_inspect(mountpoint, directory, deadline)
        else:
            result = _worker_delete(mountpoint, directory, targets, deadline)
        _require(time.monotonic() < deadline, "deadline")
        print(json.dumps(result, separators=(",", ":")), flush=True)
        return 0
    except _Refusal as error:
        reason = error.args[0]
    except Exception:
        reason = "deadline" if time.monotonic() >= deadline else "sqlite-error"
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
    try:
        print(json.dumps({"refused": reason}, separators=(",", ":")), flush=True)
    except OSError:
        pass
    return 1


# ---------------------------------------------------------------------------
# Host-side verification, locking, worker orchestration, and interactive UI
# ---------------------------------------------------------------------------


def _host_imports():
    if __package__:
        from . import workspace_control, workspace_service
    else:
        import workspace_control
        import workspace_service
    return workspace_control, workspace_service


def _worker_reply(command, settings, environment):
    """Bound stdin/stdout/stderr for the isolated podman unshare helper."""
    deadline = time.monotonic() + 22
    outgoing = memoryview(json.dumps(settings, separators=(",", ":")).encode("utf-8"))
    process = subprocess.Popen(
        command,
        env=environment,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    payload = bytearray()
    errors = 0
    try:
        with selectors.DefaultSelector() as io:
            for pipe in (process.stdin, process.stdout, process.stderr):
                os.set_blocking(pipe.fileno(), False)
                io.register(
                    pipe,
                    selectors.EVENT_WRITE
                    if pipe is process.stdin
                    else selectors.EVENT_READ,
                )
            while io.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not (ready := io.select(remaining)):
                    raise JobsError("The stopped-container job check timed out.")
                for key, event in ready:
                    pipe = key.fileobj
                    if event & selectors.EVENT_WRITE:
                        try:
                            written = os.write(pipe.fileno(), outgoing)
                        except BlockingIOError:
                            continue
                        except BrokenPipeError:
                            outgoing = outgoing[len(outgoing) :]
                        else:
                            outgoing = outgoing[written:]
                        if outgoing:
                            continue
                    else:
                        try:
                            chunk = os.read(pipe.fileno(), 8192)
                        except BlockingIOError:
                            continue
                        if chunk:
                            if pipe is process.stdout:
                                payload.extend(chunk)
                            else:
                                errors += len(chunk)
                            if len(payload) > WORKER_LIMIT or errors > WORKER_LIMIT:
                                raise JobsError(
                                    "The stopped-container job reply was too large."
                                )
                            continue
                    io.unregister(pipe)
                    pipe.close()
        try:
            rc = process.wait(timeout=max(0.0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            raise JobsError("The stopped-container job check timed out.") from None
    finally:
        for pipe in (process.stdin, process.stdout, process.stderr):
            pipe.close()
        if process.poll() is None:
            process.kill()
            process.wait(timeout=3)

    parsed = None
    if payload:
        try:
            parsed = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            parsed = None
    if rc != 0:
        category = (
            parsed.get("refused")
            if isinstance(parsed, dict) and isinstance(parsed.get("refused"), str)
            else None
        )
        raise JobsError(
            _REFUSAL_MESSAGES.get(
                category, "The stopped-container job check did not complete."
            )
        )
    if not isinstance(parsed, dict):
        raise JobsError("The stopped-container job check returned invalid metadata.")
    return parsed


def _run_unshare_worker(box, settings, environment):
    try:
        script = (box.PACKAGE / "interrupted_repair_jobs.py").read_text(
            encoding="utf-8"
        )
        command = [
            "podman",
            "--remote=false",
            "unshare",
            "/usr/bin/env",
            "-i",
            "PATH=/usr/bin:/bin",
            "python3",
            "-I",
            "-S",
            "-B",
            "-c",
            script,
        ]
        return _worker_reply(command, settings, environment)
    except JobsError:
        raise
    except (OSError, ValueError, subprocess.SubprocessError):
        raise JobsError("The stopped-container job check did not complete.") from None


def _validate_inspect_reply(reply):
    if (
        type(reply) is not dict
        or not (
            {"supported", "rows"}
            <= set(reply)
            <= {"supported", "rows", "unfinished_subagents"}
        )
        or type(reply["supported"]) is not bool
        or type(reply["rows"]) is not list
        or len(reply["rows"]) > _MAX_ROWS
    ):
        raise JobsError("Invalid stopped-container job metadata.")
    unfinished = reply.get("unfinished_subagents", 0)
    if type(unfinished) is not int or not 0 <= unfinished <= _MAX_SCAN_ROWS:
        raise JobsError("Invalid stopped-container job metadata.")
    if not reply["supported"]:
        if reply["rows"] or unfinished != 0:
            raise JobsError("Invalid stopped-container job metadata.")
        return {"supported": False, "rows": [], "unfinished_subagents": 0}

    rows = []
    seen = set()
    for item in reply["rows"]:
        if (
            type(item) is not dict
            or not _valid_id(item.get("notification_id"))
            or item["notification_id"] in seen
            or not _valid_id(item.get("id"))
            or not _valid_id(item.get("session_id"))
            or item.get("kind") not in _VALID_KINDS
            or item.get("state") not in _VALID_STATES
            or (
                item.get("child_session_id") is not None
                and not _valid_id(item.get("child_session_id"))
            )
            or (
                item.get("time_created") is not None
                and (
                    type(item["time_created"]) is not int
                    or not 0 <= item["time_created"] <= _MAX_NATIVE_TIME
                )
            )
            or (
                item.get("directory") is not None
                and type(item.get("directory")) is not str
            )
            or type(item.get("other_worktree", False)) is not bool
            or (
                item.get("parent_title") is not None
                and type(item.get("parent_title")) is not str
            )
            or (item.get("title") is not None and type(item.get("title")) is not str)
        ):
            raise JobsError("Invalid stopped-container job metadata.")
        seen.add(item["notification_id"])
        rows.append(
            {
                "notification_id": item["notification_id"],
                "id": item["id"],
                "session_id": item["session_id"],
                "child_session_id": item.get("child_session_id"),
                "kind": item["kind"],
                "state": item["state"],
                "time_created": item.get("time_created"),
                "directory": _sanitize_text(
                    item.get("directory"), _MAX_DIR_LEN, collapse_ws=False
                ),
                "other_worktree": item.get("other_worktree", False),
                "parent_title": _sanitize_text(
                    item.get("parent_title"), _MAX_TITLE_LEN, collapse_ws=True
                ),
                "title": _sanitize_text(
                    item.get("title"), _MAX_TITLE_LEN, collapse_ws=True
                ),
            }
        )
    return {
        "supported": True,
        "rows": rows,
        "unfinished_subagents": unfinished,
    }


def _validate_delete_reply(reply, expected_targets):
    if (
        type(reply) is not dict
        or set(reply) != {"deleted", "deleted_count"}
        or type(reply["deleted"]) is not list
        or type(reply["deleted_count"]) is not int
        or reply["deleted_count"] != len(reply["deleted"])
        or reply["deleted_count"] != len(expected_targets)
    ):
        raise JobsError("Job deletion confirmation metadata could not be verified.")
    expected_pairs = [
        (target["notification_id"], target["id"]) for target in expected_targets
    ]
    actual_pairs = []
    for item in reply["deleted"]:
        if (
            type(item) is not dict
            or set(item) != {"notification_id", "id"}
            or not _valid_id(item["notification_id"])
            or not _valid_id(item["id"])
        ):
            raise JobsError("Job deletion confirmation metadata could not be verified.")
        actual_pairs.append((item["notification_id"], item["id"]))
    if actual_pairs != expected_pairs:
        raise JobsError("Deleted job rows did not match the confirmed selection.")
    return reply


def _home_mount_source(data, info):
    norm_home = os.path.normpath(data["home"])
    home_volume = data["home_volume"]
    matches = []
    for item in info.get("Mounts") or ():
        if not isinstance(item, dict):
            continue
        dest = item.get("Destination")
        if (
            isinstance(dest, str)
            and dest.startswith("/")
            and os.path.normpath(dest) == norm_home
            and item.get("Type") == "volume"
            and item.get("Name") == home_volume
        ):
            source = item.get("Source")
            if isinstance(source, str) and source.startswith("/"):
                matches.append(source)
    if len(matches) != 1:
        raise JobsError(
            "The workspace container home volume mount could not be verified."
        )
    return matches[0]


def _resolve_engine_env(box, engine_env):
    if engine_env is not None:
        return engine_env.copy()
    return box.maintenance_host_env()


@contextlib.contextmanager
def _verify_held_lifecycle_lock(path, workspace_service):
    held = workspace_service.LIFECYCLE_LOCK.get()
    if (
        not isinstance(held, tuple)
        or len(held) != 2
        or held[0] != path
        or getattr(held[1], "closed", True)
        or not workspace_service._original_lifecycle_context()
    ):
        raise JobsError(
            "The workspace lifecycle lock was not held for post-stop job cleanup."
        )
    yield


def _lifecycle_lock(box, path, workspace_service, *, lock_held=False):
    if lock_held:
        return _verify_held_lifecycle_lock(path, workspace_service)
    lock_fn = getattr(workspace_service, "lifecycle_lock", None)
    if callable(lock_fn):
        return lock_fn(box, path)
    return box.workspace_lock(path)


def _verify_stopped_state(
    box,
    path,
    data,
    *,
    environment,
    expected_container=None,
    expected_stop_token=None,
    expected_mountpoint=None,
):
    """Positively verify stopped container, mounts, volume ownership, and stop token."""
    workspace_control, workspace_service = _host_imports()

    if (
        not isinstance(data, dict)
        or not isinstance(data.get("id"), str)
        or not isinstance(data.get("home"), str)
        or not isinstance(data.get("home_volume"), str)
        or not data["home_volume"]
        or not isinstance(data.get("container"), str)
        or not data["container"]
    ):
        raise JobsError("The workspace registration metadata is incomplete.")

    try:
        current_path, selected = box.find_workspace(None, data["id"])
    except (box.BoxError, OSError, ValueError):
        raise JobsError(
            "The selected workspace registration could not be verified."
        ) from None
    if current_path != path or selected != data:
        raise JobsError("The selected workspace registration changed.")

    if box._stop_guard_binding(path, data) != ((), None) or data.get("slot_volume"):
        raise JobsError(
            "Guided repair is unavailable while a runtime-safeguard or "
            "legacy-conversion guard is active on this workspace."
        )

    if workspace_service.controller_running(box, data, create_runtime=False):
        raise JobsError(
            "The workspace controller is running. Quit the workspace before "
            "clearing stopped-container job rows."
        )

    try:
        stop_token, uncertain = workspace_control.disposal_observation(path)
    except workspace_control.ControlError:
        raise JobsError(
            "The original workspace shutdown state could not be verified."
        ) from None
    if uncertain:
        raise JobsError("The original workspace shutdown state could not be verified.")
    if expected_stop_token is not None:
        try:
            if stop_token != expected_stop_token or not workspace_control.unchanged(
                path, expected_stop_token
            ):
                raise JobsError("The workspace stop state changed during review.")
        except workspace_control.ControlError:
            raise JobsError("The workspace stop state changed during review.") from None

    try:
        info = box.inspect_owned(
            data, local_only=True, env=environment, private=True, timeout=5
        )
    except (box.BoxError, OSError, ValueError, subprocess.SubprocessError):
        raise JobsError(
            "The selected workspace container could not be inspected."
        ) from None
    if info is None:
        raise JobsError(
            "The workspace container does not exist or could not be verified stopped."
        )
    if (
        not isinstance(info, dict)
        or _CONTAINER_ID.fullmatch(info.get("Id", "")) is None
    ):
        raise JobsError("The workspace container identity could not be verified.")
    if not box.history_recovery.verified_container_state(info, running=False):
        if box.history_recovery.verified_container_state(info, running=True):
            raise JobsError(
                "The workspace container is running without a verified private owner. "
                "Stop the workspace before running guided repair."
            )
        raise JobsError("The workspace container was not positively verified stopped.")
    if expected_container is not None and info["Id"] != expected_container:
        raise JobsError("The workspace container identity changed during review.")
    if not box._workspace_mounts_verified(data, info):
        raise JobsError(
            "The workspace container was not verified with its registered mounts."
        )
    home_mount_source = _home_mount_source(data, info)

    try:
        vol_result = box.podman(
            "--remote=false",
            "volume",
            "inspect",
            "--",
            data["home_volume"],
            capture=True,
            check=False,
            env=environment,
            private=True,
            timeout=5,
        )
    except (box.BoxError, OSError, ValueError, subprocess.SubprocessError):
        raise JobsError(
            "The workspace private home volume could not be inspected."
        ) from None
    if vol_result.returncode != 0:
        raise JobsError("The workspace private home volume could not be inspected.")
    try:
        volumes = json.loads(vol_result.stdout)
    except ValueError:
        raise JobsError(
            "The workspace private home volume metadata could not be verified."
        ) from None
    if (
        not isinstance(volumes, list)
        or len(volumes) != 1
        or not isinstance(volumes[0], dict)
        or volumes[0].get("Name") != data["home_volume"]
        or not isinstance(volumes[0].get("Labels"), dict)
        or volumes[0]["Labels"].get(box.LABEL) != data["id"]
        or not isinstance(volumes[0].get("Mountpoint"), str)
        or not volumes[0]["Mountpoint"].startswith("/")
        or volumes[0]["Mountpoint"] != home_mount_source
        or volumes[0].get("Driver") not in (None, "local")
        or volumes[0].get("Options") not in (None, {})
    ):
        raise JobsError(
            "The workspace private home volume ownership or mountpoint could not be verified."
        )
    mountpoint = volumes[0]["Mountpoint"]
    if expected_mountpoint is not None and mountpoint != expected_mountpoint:
        raise JobsError(
            "The workspace private home volume mountpoint changed during review."
        )

    return StoppedBinding(
        container_id=info["Id"],
        mountpoint=mountpoint,
        stop_token=stop_token,
        directory=box.container_project(data),
    )


def inspect_stopped_jobs(box, path, data, *, engine_env=None, lock_held=False):
    """Run a verified read-only stopped-container job scan under workspace lock."""
    _, workspace_service = _host_imports()
    environment = _resolve_engine_env(box, engine_env)
    with _lifecycle_lock(box, path, workspace_service, lock_held=lock_held):
        binding = _verify_stopped_state(box, path, data, environment=environment)
        reply = _run_unshare_worker(
            box,
            {
                "action": "inspect",
                "mountpoint": binding.mountpoint,
                "directory": binding.directory,
            },
            environment,
        )
        result = _validate_inspect_reply(reply)
        _verify_stopped_state(
            box,
            path,
            data,
            environment=environment,
            expected_container=binding.container_id,
            expected_stop_token=binding.stop_token,
            expected_mountpoint=binding.mountpoint,
        )
    return binding, result


def delete_stopped_jobs(
    box, path, data, binding, selected, *, engine_env=None, lock_held=False
):
    """Delete confirmed dead job rows under exclusive workspace + admission locks."""
    workspace_control, workspace_service = _host_imports()
    environment = _resolve_engine_env(box, engine_env)
    targets = [
        {
            "notification_id": row["notification_id"],
            "id": row["id"],
            "kind": row["kind"],
        }
        for row in selected
    ]
    with _lifecycle_lock(box, path, workspace_service, lock_held=lock_held):
        try:
            with workspace_control.admission(path, timeout=5):
                rechecked = _verify_stopped_state(
                    box,
                    path,
                    data,
                    environment=environment,
                    expected_container=binding.container_id,
                    expected_stop_token=binding.stop_token,
                    expected_mountpoint=binding.mountpoint,
                )
                reply = _run_unshare_worker(
                    box,
                    {
                        "action": "delete",
                        "mountpoint": rechecked.mountpoint,
                        "directory": rechecked.directory,
                        "targets": targets,
                    },
                    environment,
                )
                validated = _validate_delete_reply(reply, targets)
                _verify_stopped_state(
                    box,
                    path,
                    data,
                    environment=environment,
                    expected_container=binding.container_id,
                    expected_stop_token=binding.stop_token,
                    expected_mountpoint=binding.mountpoint,
                )
                return validated
        except workspace_control.ControlError:
            raise JobsError(
                "The workspace shutdown or admission state could not be verified."
            ) from None


def _format_age(created_at, *, now_ms=None):
    if created_at is None:
        return "?"
    now = int(time.time() * 1000) if now_ms is None else now_ms
    delta = (now - created_at) // 1000
    if delta < 60:
        return "now"
    if delta < 3600:
        return f"{delta // 60}m"
    if delta < 86400:
        return f"{delta // 3600}h"
    return f"{delta // 86400}d"


def _format_state(row):
    # "settled" only means there is no half-written reply.
    state = "no partial reply" if row["state"] == "settled" else row["state"]
    if row.get("other_worktree"):
        return f"{state} (other worktree)"
    return state


def _format_job_table(rows, *, now_ms=None):
    now = int(time.time() * 1000) if now_ms is None else now_ms
    formatted = [
        (
            str(index),
            row["kind"],
            row["id"],
            row["session_id"],
            _format_state(row),
            _format_age(row.get("time_created"), now_ms=now),
        )
        for index, row in enumerate(rows, 1)
    ]
    num_w = max(1, *(len(item[0]) for item in formatted))
    kind_w = max(len("Kind"), *(len(item[1]) for item in formatted))
    job_w = max(len("Job ID"), *(len(item[2]) for item in formatted))
    sess_w = max(len("Session"), *(len(item[3]) for item in formatted))
    state_w = max(len("State"), *(len(item[4]) for item in formatted))
    lines = [
        f"\nOrphaned background job rows in stopped workspace ({len(rows)}):",
        (
            f"  {'#':>{num_w}}  {'Kind':<{kind_w}}  {'Job ID':<{job_w}}  "
            f"{'Session':<{sess_w}}  {'State':<{state_w}}  Age"
        ),
    ]
    for number, kind, job_id, session_id, state, age in formatted:
        lines.append(
            f"  {number:>{num_w}}  {kind:<{kind_w}}  {job_id:<{job_w}}  "
            f"{session_id:<{sess_w}}  {state:<{state_w}}  {age}"
        )
    if any(row.get("state") == "settled" for row in rows):
        lines.append(
            "'no partial reply': the subagent finished, or was cut off before or between "
            "replies. Clearing removes only its job row, not the conversation."
        )
    return "\n".join(lines)


def _parse_selection(spec, count):
    spec = spec.strip()
    if not spec or count <= 0:
        return None
    if spec == "all":
        return list(range(count))
    indices = []
    seen = set()
    for raw in spec.split(","):
        token = raw.strip()
        if re.fullmatch(r"[1-9][0-9]*", token) is None:
            return None
        number = int(token)
        if not 1 <= number <= count or number in seen:
            return None
        seen.add(number)
        indices.append(number - 1)
    return indices


def _parse_stopped_command(text, count):
    text = text.strip()
    if not text or text == "quit":
        return "quit", []
    if text == "clear":
        return (
            "invalid",
            f"Specify what to clear: clear all, clear <N>, or clear 1,3 (1..{count}).",
        )
    if text.startswith("clear "):
        rest = text[len("clear ") :].strip()
        indices = _parse_selection(rest, count)
        if indices is None:
            return (
                "invalid",
                f"Specify 'all', a number 1..{count}, or comma-separated numbers (e.g. 1,3).",
            )
        return "clear", indices
    return (
        "invalid",
        "Unknown action. Use 'clear <all|N|N,M,...>' or 'quit'.",
    )


def _require_foreground():
    try:
        if (
            sys.stdin.isatty()
            and sys.stdout.isatty()
            and os.tcgetpgrp(sys.stdin.fileno()) == os.getpgrp()
        ):
            return
    except OSError:
        pass
    raise JobsError("Guided repair requires the foreground host terminal.")


def _prompt_stopped(message):
    _require_foreground()
    print(message, end="", flush=True)
    answer = input()
    _require_foreground()
    return answer


@contextlib.contextmanager
def _close_on_suspend():
    def stopped(_signal, _frame):
        raise KeyboardInterrupt

    previous = signal.signal(signal.SIGTSTP, stopped)
    try:
        yield
    finally:
        signal.signal(signal.SIGTSTP, previous)


def _format_selected_row(row):
    detail = (
        f"  [{row['kind']}]  job={row['id']}  notification={row['notification_id']}  "
        f"session={row['session_id']}  state={_format_state(row)}"
    )
    if row.get("other_worktree") and row.get("directory"):
        detail += f"  dir={row['directory']}"
    if row.get("parent_title"):
        detail += f"  title={row['parent_title']!r}"
    return detail


def _review_stopped_jobs(
    box,
    path,
    data,
    binding,
    rows,
    unfinished,
    *,
    engine_env=None,
    now_ms=None,
):
    remaining = list(rows)
    total_cleared = 0
    show_table = True
    while remaining:
        if show_table:
            print(_format_job_table(remaining, now_ms=now_ms))
            if unfinished > 0:
                print(
                    f"Note: Also found {unfinished} unfinished subagent session(s). "
                    "Start the workspace normally and re-run 'oc-box sync --repair-interrupted' "
                    "afterward to review or discard them."
                )
            print("Actions: clear <all|N|N,M,...> | quit (or Enter)")
            show_table = False
        answer = _prompt_stopped("Action: ")
        action, payload = _parse_stopped_command(answer, len(remaining))
        if action == "quit":
            break
        if action == "invalid":
            print(payload)
            continue
        selected = [remaining[index] for index in payload]
        count = len(selected)
        print(f"\nSelected orphaned background job row(s) to clear ({count}):")
        for row in selected:
            print(_format_selected_row(row))
        print(
            "Warning: Clearing removes only these dead background job rows from "
            "the stopped workspace database. All conversations and messages remain intact."
        )
        expected = f"clear {count}"
        confirm = _prompt_stopped(
            f"Type '{expected}' to clear {count} orphaned job row(s), "
            "or press Enter to cancel: "
        )
        if confirm != expected:
            print("Clear cancelled. No job rows were deleted.")
            continue
        reply = delete_stopped_jobs(
            box, path, data, binding, selected, engine_env=engine_env
        )
        deleted_ids = {item["notification_id"] for item in reply["deleted"]}
        remaining = [
            row for row in remaining if row["notification_id"] not in deleted_ids
        ]
        total_cleared += reply["deleted_count"]
        print(f"Cleared {reply['deleted_count']} orphaned job row(s).")
        show_table = True
    return not remaining, total_cleared, len(remaining)


def _auto_clear_host_eligible():
    return (
        sys.platform == "linux"
        and os.geteuid() != 0
        and os.environ.get("OC_BOX_CONTAINER") != "1"
        and not os.path.lexists("/.dockerenv")
        and not os.path.lexists("/run/.containerenv")
        and not any(
            name.startswith(("CONTAINER_", "CONTAINERS_", "PODMAN_", "STORAGE_"))
            or name == "DOCKER_HOST"
            for name in os.environ
        )
    )


def auto_clear_stopped_orphaned_jobs(
    box, path, data, *, engine_env=None, lock_held=False
):
    """Best-effort fail-closed cleanup of verified dead main.job rows after stop.

    Only deletes positively verified dead ``shell`` or ``missing-child`` /
    ``settled`` ``subagent`` rows in ``main.job`` while the workspace is
    positively stopped. Never modifies ``session_v2``, ``session_message``,
    ``session_part``, or any unfinished subagent session, and never raises.
    """
    skipped = {
        "attempted": False,
        "cleared": 0,
        "remaining_orphans": None,
        "unfinished_subagents": None,
        "ok": False,
    }
    if not _auto_clear_host_eligible():
        return skipped
    if (
        not isinstance(data, dict)
        or data.get("ready") is not True
        or data.get("restore_incomplete")
        or data.get("slot_volume")
        or re.fullmatch(
            r"2\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)",
            str(data.get("opencode_version") or ""),
        )
        is None
    ):
        return skipped
    try:
        if box._stop_guard_binding(path, data) != ((), None):
            return skipped
        binding, result = inspect_stopped_jobs(
            box, path, data, engine_env=engine_env, lock_held=lock_held
        )
        if not result["supported"]:
            return {
                "attempted": True,
                "cleared": 0,
                "remaining_orphans": 0,
                "unfinished_subagents": 0,
                "ok": True,
            }
        rows = result["rows"]
        unfinished = result["unfinished_subagents"]
        if not rows:
            return {
                "attempted": True,
                "cleared": 0,
                "remaining_orphans": 0,
                "unfinished_subagents": unfinished,
                "ok": True,
            }
        eligible = [
            row
            for row in rows
            if (row["kind"] == "shell" and row["state"] == "stopped")
            or (
                row["kind"] == "subagent"
                and row["state"] in ("missing-child", "settled")
            )
        ]
        if not eligible:
            return {
                "attempted": True,
                "cleared": 0,
                "remaining_orphans": len(rows),
                "unfinished_subagents": unfinished,
                "ok": True,
            }
        reply = delete_stopped_jobs(
            box,
            path,
            data,
            binding,
            eligible,
            engine_env=engine_env,
            lock_held=lock_held,
        )
        cleared = reply["deleted_count"]
        return {
            "attempted": True,
            "cleared": cleared,
            "remaining_orphans": max(0, len(rows) - cleared),
            "unfinished_subagents": unfinished,
            "ok": True,
        }
    except (JobsError, box.BoxError, OSError, ValueError, subprocess.SubprocessError):
        return {
            "attempted": True,
            "cleared": 0,
            "remaining_orphans": None,
            "unfinished_subagents": None,
            "ok": False,
        }


def guide_stopped(box, path, data, *, engine_env=None, now_ms=None):
    """Inspect and interactively clear orphaned job rows on a positively stopped workspace."""
    binding, result = inspect_stopped_jobs(box, path, data, engine_env=engine_env)
    if not result["supported"]:
        print(
            "This OpenCode version does not use a persistent job table. No changes were made."
        )
        return 0
    rows = result["rows"]
    unfinished = result["unfinished_subagents"]
    if not rows:
        if unfinished > 0:
            print(
                "No orphaned shell or settled-subagent job rows were found. "
                f"Found {unfinished} unfinished subagent session(s): start the workspace normally "
                "and re-run 'oc-box sync --repair-interrupted' to review or discard them with 'guide' or 'discard'."
            )
            return 0
        print(
            "No orphaned background job rows were verified while stopped. No changes were made."
        )
        return 0

    with _close_on_suspend():
        all_cleared, cleared, left = _review_stopped_jobs(
            box,
            path,
            data,
            binding,
            rows,
            unfinished,
            engine_env=engine_env,
            now_ms=now_ms,
        )

    command = shlex.join(("oc-box", "sync", "--workspace", data["id"]))
    if all_cleared:
        if unfinished > 0:
            print(
                f"Cleared {cleared} orphaned background job row(s). "
                f"Found {unfinished} unfinished subagent session(s): start the workspace normally "
                "and re-run 'oc-box sync --repair-interrupted' to review or discard them with 'guide' or 'discard'."
            )
        else:
            print(
                f"Cleared {cleared} orphaned background job row(s). "
                f"Start the workspace normally or run '{command}' to synchronize history."
            )
        return 0

    if cleared > 0:
        print(
            f"Cleared {cleared} orphaned background job row(s); "
            f"{left} remain pending. No sync was run."
        )
    else:
        print("Guided repair review ended. No job rows were deleted.")
    return 1


if __name__ == "__main__":
    raise SystemExit(_worker_main())
