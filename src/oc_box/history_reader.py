"""Non-executing V2 history lease, only after a verified full container stop.

The caller proves stop/restart identity, holds the lifecycle lock, supplies one
relative-budget callback, and always stops the container afterwards. This module
does not elect a service, prepare credentials, or certify live-owner quiescence.
It is also copied verbatim to ``python -c``; keep module imports stdlib-only.
"""

import contextlib
import contextvars
import errno
import fcntl
import functools
import grp
import hashlib
import itertools
import json
import math
import os
from pathlib import Path
import pwd
import re
import select
import shutil
import signal
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time

CURRENT = contextvars.ContextVar("oc_box_history_reader", default=None)
EXPORTS = contextvars.ContextVar("oc_box_history_exports", default=None)
# The profiles select storage guards, never bypass them. The subagent profiles
# are ONLY for unregistered serve --stdio, not managed-service restart continuity.
# No profile waives live readiness or establishes whole-container acceptance.
SNAPSHOT_24 = "2.4"
SNAPSHOT_25 = "2.5"
SNAPSHOT_2X = "2.x"
SNAPSHOT_24_PLUS = frozenset((SNAPSHOT_24, SNAPSHOT_25, "2.x"))
SUBAGENT_SNAPSHOT_PROFILES = frozenset(("2.3", SNAPSHOT_24, SNAPSHOT_25, "2.x"))
_SHELL_SUBAGENT = frozenset(("shell", "subagent"))
SNAPSHOT_JOB_KINDS = {
    "2.2": frozenset(("shell",)),
    "2.3": _SHELL_SUBAGENT,
    SNAPSHOT_24: _SHELL_SUBAGENT,
    SNAPSHOT_25: _SHELL_SUBAGENT,
    SNAPSHOT_2X: _SHELL_SUBAGENT,
}
MAX_JOB_ROWS = 10000
MAX_DONE_AUTOMATIONS = 10000
MAX_JOB_RECOVERY_BYTES = 65536
MAX_JOB_METADATA_BYTES = 8 * 1024 * 1024
MAX_BLOB_ENTRIES = 10000
MAX_SERVICE_ENTRIES = 4096
# The audited 2.4 releases sweep blob_* using a seven-day retention clock.
# Leave an hour of headroom beyond all Reader/cleanup deadlines.
BLOB_MAX_AGE = 7 * 24 * 3600 - 3600
MAX_CONTROL = 16384
MAX_PAYLOAD = 131072
MAX_PEER_CONTROLLERS = 128
PATH = "/opt/oc-box/runtime/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
MARKER = "oc-box-history-reader: "
# Unbuffered os.read(0, ...) loader delivering history_reader.py over private
# stdin so container helper argv never approaches Linux's 128 KiB MAX_ARG_STRLEN.
_STDIN_BOOTSTRAP = (
    "import os\n"
    "h = bytearray()\n"
    "while len(h) < 16:\n"
    "    b = os.read(0, 1)\n"
    "    if not b:\n"
    "        raise EOFError()\n"
    "    if b == b'\\n':\n"
    "        break\n"
    "    h.extend(b)\n"
    "else:\n"
    "    raise ValueError('header')\n"
    "n = int(h)\n"
    "if not (0 < n <= 1048576):\n"
    "    raise ValueError('size')\n"
    "buf = bytearray()\n"
    "while len(buf) < n:\n"
    "    c = os.read(0, n - len(buf))\n"
    "    if not c:\n"
    "        raise EOFError()\n"
    "    buf.extend(c)\n"
    "exec(compile(bytes(buf), '<oc-box-helper>', 'exec'), {'__name__': '__main__'})\n"
)


def _encode_bootstrap_script(raw_bytes):
    raw = raw_bytes.encode("utf-8") if isinstance(raw_bytes, str) else bytes(raw_bytes)
    if not (0 < len(raw) <= 1048576):
        raise ValueError("Helper script size out of bounds")
    return f"{len(raw)}\n".encode("ascii") + raw


GUARD_CATEGORIES = frozenset(
    (
        "database-missing",
        "database-unsafe",
        "database-invalid",
        "database-schema",
        "copy-space",
        "copy-failed",
        "schedule-schema",
        "schedule-present",
        "job-schema",
        "job-metadata",
        "job-kind",
        "job-limit",
        "legacy-jobs",
        "video-state",
        "push-state",
        "workspace-state",
        "project-state",
        "migration-state",
        "space-schema",
        "space-state",
        "machine-schema",
        "machine-state",
        "inbox-schema",
        "blob-schema",
        "blob-state",
        "host-service-state",
        "deadline",
        "system-config",
        "unsupported-version",
        "runtime-executable-unverified",
        "cleanup-failed",
    )
)
CATEGORIES = GUARD_CATEGORIES | frozenset(
    (
        "deadline",
        "unsupported-version",
        "host-database-path",
        "host-database-probe",
        "host-legacy-auth",
        "startup-payload",
        "startup-timeout",
        "startup-failed",
        "startup-response",
        "reader-ended",
        "client-command",
        "reader-reuse",
        "active-response",
        "foreground-active",
        "active-query",
        "reader-source",
        "history-command",
        "history-response",
        "history-cleanup",
    )
)


class Refusal(ValueError):
    """Fixed-category errors only; never include SQLite/native diagnostics."""

    def __init__(self, category):
        self.category = (
            category
            if isinstance(category, str) and category in CATEGORIES
            else "startup-failed"
        )
        super().__init__(f"History reader refused ({self.category}).")


def _json(raw, cat):
    try:
        return json.loads(raw)
    except (ValueError, RecursionError):
        raise Refusal(cat) from None


def _boxed(box, category):
    refusal = Refusal(category)
    error = box.BoxError(str(refusal))
    error.history_reader_category = refusal.category
    return error


def _boxed_after(box, category, error):
    """A refusal that keeps "local cleanup is unverified" from its cause."""
    if __package__:
        from . import history_recovery
    else:
        import history_recovery

    failure = _boxed(box, category)
    if history_recovery.local_cleanup_unverified(error):
        failure.history_local_cleanup_failed = True
    return failure


def current():
    return CURRENT.get()


def snapshot_profile(version):
    """Select a guarded storage contract, not an assurance of native acceptance.

    Only canonical stable versions qualify; prereleases, build suffixes and
    unknown minor/major series must not inherit an audited contract.
    """
    if type(version) is not str:
        return None
    if re.fullmatch(r"2\.3\.(?:0|[1-9][0-9]*)", version):
        return "2.3"
    if version in ("2.2.6", "2.2.7"):
        return "2.2"
    if re.fullmatch(r"2\.4\.(?:0|[1-9][0-9]*)", version):
        return SNAPSHOT_24
    if re.fullmatch(r"2\.5\.(?:0|[1-9][0-9]*)", version):
        return SNAPSHOT_25
    match = re.fullmatch(r"2\.(0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})", version)
    if match is not None and int(match[1]) >= 6:
        return SNAPSHOT_2X
    return None


def _is_history_source_2x(version):
    if type(version) is not str:
        return False
    match = re.fullmatch(r"2\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})", version)
    return match is not None and int(match[1]) >= 4


def _check_version(output, expected, *, capability_2x=False):
    match = re.fullmatch(
        r"(?:opencode\s+)?v?([12]\.(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8}))",
        output.strip(),
    )
    supported = (
        _is_history_source_2x(expected)
        if capability_2x
        else snapshot_profile(expected) is not None
    )
    if not match or match[1] != expected or not supported:
        raise Refusal("unsupported-version")


def _check_capability_version(output, expected):
    _check_version(output, expected, capability_2x=True)


def _budget(remaining, maximum):
    value = remaining()
    if not isinstance(value, (int, float)) or not math.isfinite(value) or value <= 0:
        raise Refusal("deadline")
    return min(value, maximum)


def _columns(
    *,
    text="",
    integers="",
    nullable_text="",
    nullable_integers="",
    blobs="",
    primary="",
    primary_not_null="",
):
    return {
        name: definition
        for names, definition in (
            (text, ("TEXT", True, False)),
            (integers, ("INTEGER", True, False)),
            (nullable_text, ("TEXT", False, False)),
            (nullable_integers, ("INTEGER", False, False)),
            (blobs, ("BLOB", True, False)),
            (primary, ("TEXT", None, True)),
            (primary_not_null, ("TEXT", True, True)),
        )
        for name in names.split()
    }


def _table_schema(connection, name, expected, category):
    """Recognize a complete audited layout, never a view or unknown extension."""
    if connection.execute(
        "SELECT type FROM sqlite_master WHERE name = ?", (name,)
    ).fetchall() != [("table",)]:
        raise Refusal(category)
    columns = {
        row[1]: row for row in connection.execute("PRAGMA table_xinfo('" + name + "')")
    }
    if set(columns) != set(expected) or any(
        columns[key][2].upper() != kind
        or bool(columns[key][5]) != primary
        or (required is not None and bool(columns[key][3]) != required)
        or columns[key][6] != 0
        for key, (kind, required, primary) in expected.items()
    ):
        raise Refusal(category)


def _history_source_24_queue_known(connection):
    # Only the audited persisted user/queue envelope can opt out to standalone
    # sync. Refuse orphaned, unknown, oversized, or malformed rows instead.
    # Validate in SQLite without returning or logging any payload.
    wake = (
        "OR typeof(i.wake_on_restart) != 'integer' OR i.wake_on_restart NOT IN (0, 1) "
        if any(
            row[1] == "wake_on_restart"
            for row in connection.execute("PRAGMA table_xinfo('session_inbox')")
        )
        else ""
    )
    return (
        connection.execute(
            "SELECT 1 FROM session_inbox AS i LEFT JOIN session_v2 AS s "
            "ON s.id=i.session_id WHERE s.id IS NULL "
            "OR i.type != 'user' OR i.delivery != 'queue' "
            + wake
            + "OR typeof(i.id) != 'text' OR typeof(i.session_id) != 'text' "
            "OR substr(i.id,1,3) != 'msg' OR length(i.id) NOT BETWEEN 4 AND 256 "
            "OR i.id GLOB '*[^A-Za-z0-9_-]*' "
            "OR substr(i.session_id,1,3) != 'ses' "
            "OR length(i.session_id) NOT BETWEEN 4 AND 256 "
            "OR i.session_id GLOB '*[^A-Za-z0-9_-]*' "
            "OR typeof(i.enqueued_seq) != 'integer' OR i.enqueued_seq < 0 "
            "OR typeof(i.time_created) != 'integer' OR i.time_created < 0 "
            "OR CASE WHEN typeof(i.payload) = 'text' "
            "AND length(CAST(i.payload AS BLOB)) <= 1048576 AND json_valid(i.payload) "
            "THEN json_type(i.payload,'$.text') IS NOT 'text' "
            "OR (SELECT count(*) FROM json_each(i.payload)) != 1 ELSE 1 END LIMIT 1"
        ).fetchone()
        is None
    )


_AUDITED_2X_TABLES = frozenset(
    (
        "account",
        "account_state",
        "artifact",
        "automation",
        "blob",
        "blob_ref",
        "blob_ref_v2",
        "blob_v2",
        "codemode_repl_blob",
        "codemode_repl_blob_ref",
        "codemode_repl_session",
        "control_account",
        "credential",
        "env_secret",
        "event",
        "event_sequence",
        "instruction_blob",
        "instruction_entry",
        "instruction_state",
        "job",
        "kv",
        "machine",
        "migration",
        "permission",
        "project",
        "project_directory",
        "schedule",
        "session_asset",
        "session_inbox",
        "session_message",
        "session_part",
        "session_v2",
        "space",
        "tool_blob",
        "tool_state",
        "workspace",
        "worktree",
    )
)
# Exact audited Linux x64 stock builds and sorted SQL inventories for automatic
# disconnect recovery. Later releases can change startup behavior without
# changing the minor profile.
_DISCONNECT_READER_243_DIGEST = (
    "a96b460eb050b92ae49ab6598d6652790870c8e211c325ad907f89ebd54ea184"
)
_DISCONNECT_READER_243_MIGRATIONS = (
    "e332ba68457f4ae457792da15d2bab29b917fcf182411e264f3a4836b1644fd0"
)
_DISCONNECT_READER_250_DIGEST = (
    "ad7ec72fd40aa52e8d0e08061b1084f2eb3416a4eeb505078ec402c6f47e6bb5"
)
_DISCONNECT_READER_250_MIGRATIONS = (
    "6838293d171c27b3ea3b82caa4fb086d022e87a5532a0316187da97b9350feb9"
)
_AUDITED_COMMAND_VERSIONS = {
    "--audited-2.4.3": "2.4.3",
    "--audited-2.5.0": "2.5.0",
}


def audited_disconnect(version):
    """Return exact (digest, migration_count, migration_digest, marker) or None."""
    if version == "2.4.3":
        return (
            _DISCONNECT_READER_243_DIGEST,
            65,
            _DISCONNECT_READER_243_MIGRATIONS,
            "--audited-2.4.3",
        )
    if version == "2.5.0":
        return (
            _DISCONNECT_READER_250_DIGEST,
            74,
            _DISCONNECT_READER_250_MIGRATIONS,
            "--audited-2.5.0",
        )
    return None


_CODEMODE_REPL_TABLES = frozenset(
    ("codemode_repl_session", "codemode_repl_blob", "codemode_repl_blob_ref")
)
# Which tool definitions each conversation's model was offered. Native export
# carries none of it, import creates none, and the row goes with its session.
_TOOL_STATE_TABLES = frozenset(("tool_blob", "tool_state"))
_LEGACY_TABLES = frozenset(("session", "message", "part", "session_share", "todo"))
_LEGACY_DRIZZLE_TABLE = "__drizzle_migrations"
_LEGACY_DRIZZLE_COLUMN_TYPES = {
    "id": frozenset(("INTEGER", "SERIAL", "INT")),
    "hash": frozenset(("TEXT",)),
    "created_at": frozenset(("NUMERIC", "INTEGER", "INT")),
    "name": frozenset(("TEXT",)),
    "applied_at": frozenset(("TEXT",)),
}
_SQLITE_INTERNAL_TABLES = frozenset(
    (
        "sqlite_sequence",
        "sqlite_stat1",
        "sqlite_stat2",
        "sqlite_stat3",
        "sqlite_stat4",
    )
)
_SQLITE_LISTED_INTERNALS = _SQLITE_INTERNAL_TABLES | frozenset(
    ("sqlite_schema", "sqlite_master")
)
_MAX_MIGRATIONS = 1024
_FTS_SHADOW_TABLES = frozenset(
    (
        "session_search_config",
        "session_search_data",
        "session_search_docsize",
        "session_search_idx",
    )
)
_FTS_TABLE_NAMES = _FTS_SHADOW_TABLES | frozenset(
    ("session_search", "session_search_document")
)
_FTS_SHADOW_META = {
    "compact": {
        "session_search_config": (2, 1),
        "session_search_data": (2, 0),
        "session_search_idx": (3, 1),
        "session_search_docsize": (3, 0),
    },
    "text": {
        "session_search_config": (2, 1),
        "session_search_data": (2, 0),
        "session_search_idx": (3, 1),
        "session_search_docsize": (2, 0),
    },
}
_FTS_SHADOW_COLUMNS = {
    "compact": {
        "session_search_config": ("k", "v"),
        "session_search_data": ("id", "block"),
        "session_search_docsize": ("id", "sz", "origin"),
        "session_search_idx": ("segid", "term", "pgno"),
    },
    "text": {
        "session_search_config": ("k", "v"),
        "session_search_data": ("id", "block"),
        "session_search_docsize": ("id", "sz"),
        "session_search_idx": ("segid", "term", "pgno"),
    },
}
_FTS_DOCUMENT_SCHEMAS = {
    "compact": {
        "id": ("INTEGER", None, True),
        "source_id": ("TEXT", True, False),
        "session_id": ("TEXT", True, False),
    },
    "text": {
        "id": ("INTEGER", None, True),
        "source_id": ("TEXT", True, False),
        "session_id": ("TEXT", True, False),
        "title": ("", False, False),
        "summary": ("", False, False),
        "user_text": ("", False, False),
        "assistant_text": ("", False, False),
    },
}
_FTS_VIRTUAL_TABLE_SHA256 = {
    "compact": "403ed50a1e74c9911c6923cc2e33009cb08dbeea2e13810d291cac2a8a4629ae",
    "text": "d84fbb4e71a2f5f1d7b1bef7ba2ba74d392825019cee4817429772286cab4048",
}
_FTS_VIEW_SHA256 = "b3b3f87a26a1ef9251be423bc9245c172b94845ea38cf2ed735ec277de578499"
_FTS_TRIGGER_SHA256 = {
    "compact": {
        "session_search_message_insert": (
            "session_message",
            "d4c85f91e8212b228ceb1e7b9506588778a544a25d22113d2b3b622b7536f2a1",
        ),
        "session_search_message_update": (
            "session_message",
            "b5ff1ea7bf60e7a0c501c1f200100b325caf76876ed5b65308e93da9e8ad109c",
        ),
        "session_search_message_delete": (
            "session_message",
            "888993cfdf60de00ff7d7c4b3bbf64ae297bed64a878d414db4bfa708f8fc50a",
        ),
        "session_search_part_insert": (
            "session_part",
            "89d3290085f6625bc4ef1ddfaeadfd6ecb84bbac8730c1087c3f9892dcaf2ce0",
        ),
        "session_search_part_update": (
            "session_part",
            "e2d944e7f6db2d679b0ac34419b98c0eda38f8be5843370bbd59a78ef17fa057",
        ),
        "session_search_part_delete": (
            "session_part",
            "e1837887641e77528da7707689e38cba4f8ed3d185ee4415e989138112e803e9",
        ),
        "session_search_session_insert": (
            "session_v2",
            "53e74ec7371d8988a88a2e009e2bddd68f4594b33f7b48aaaacf4d6b3ebe51ec",
        ),
        "session_search_session_update": (
            "session_v2",
            "b2b4dfe2a303e7224fe0979531e9a96baca63896fa433a449f2465e98679bdc5",
        ),
        "session_search_session_delete": (
            "session_v2",
            "f70bb35898f4358f058bca281ddfbecb9966b1d582ffa8b34971c87cea53580c",
        ),
    },
    "text": {
        "session_search_message_insert": (
            "session_message",
            "d06008838d19cd05e16afce4ffa5ab34d9c0bf6d0c1ce9cb82e90533f1a52d26",
        ),
        "session_search_message_update": (
            "session_message",
            "9b712555c7ddee571a4cd906bbb39c5ba6f69b084c968da9aa7a4cec862e3712",
        ),
        "session_search_message_delete": (
            "session_message",
            "304fdd38dbf66e8e3447b94e1deccd30c76dad603e841a6d4c0d126cd0158380",
        ),
        "session_search_part_insert": (
            "session_part",
            "8dc8dad9e801bc51f7e0efcf00ba63b34f5aafdc634b7fc51e94ad787f849c89",
        ),
        "session_search_part_update": (
            "session_part",
            "521ae79d8a5438630c03ef9e33cb6cbef07f1e44a800908acf17a89c7af1c5b3",
        ),
        "session_search_part_delete": (
            "session_part",
            "b068e07bd6b1242576950009aa9e635072e79161e121d25365b7b08a56e7a5cf",
        ),
        "session_search_session_insert": (
            "session_v2",
            "8236e038858ba6c38652132ae1cb552c95279ffe51050ce69edb68c242ed2cc4",
        ),
        "session_search_session_update": (
            "session_v2",
            "b5b5e99b7086a290d46f968d602b062e019e8bfeb60f5a10d543ae27df4e3558",
        ),
        "session_search_session_delete": (
            "session_v2",
            "17a26acb97b1e1e6dc2e123063d30ae1b34fb91699152c374c676124e3fdc198",
        ),
        "session_search_document_insert": (
            "session_search_document",
            "035cc5d9d90ef66a2b5bf3d6df080441b28b24bfe3d0f5dbf353fe84da8f349f",
        ),
        "session_search_document_delete": (
            "session_search_document",
            "c518c9c181649fb7a8ec4989284252c29a7a87919d3377dbaeb7e5683d0e81d2",
        ),
    },
}


def _norm_sql(sql):
    if type(sql) is not str or "\x00" in sql or "--" in sql or "/*" in sql:
        raise Refusal("database-schema")
    return re.sub(r"[ \t\n\r\f]+", " ", sql.strip(" \t\n\r\f"))


def _sql_sha256(sql):
    return hashlib.sha256(_norm_sql(sql).encode("utf-8")).hexdigest()


_FTS_KV_MAX_BYTES = 1024
_BLOB_V2_MIGRATIONS = (
    "20261130201611_blob_catalog",
    "20261202041631_blob_hash",
    "20261202051500_blob_hash_cleanup",
)
_INBOX_WAKE_MIGRATION = "20261201211559_inbox_wake_on_restart"
_PRE_25_INBOX_SCHEMA = {
    "id": ("TEXT", None, True),
    "session_id": ("TEXT", True, False),
    "type": ("TEXT", True, False),
    "payload": ("TEXT", True, False),
    "delivery": ("TEXT", True, False),
    "enqueued_seq": ("INTEGER", True, False),
    "time_created": ("INTEGER", True, False),
}
_INBOX_25_SCHEMA = {
    **_PRE_25_INBOX_SCHEMA,
    "wake_on_restart": ("INTEGER", True, False),
}


def _json_object_no_dups(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def _reject_json_constant(_value):
    raise ValueError("non-finite json constant")


def _check_2x_capability_tables(connection):
    """Fail closed on unrecognized tables/objects, push state, space, FTS, or blob_v2 drift."""
    if connection.execute(
        "SELECT 1 FROM main.sqlite_master WHERE "
        "typeof(type) != 'text' OR type NOT IN ('table', 'index', 'view', 'trigger') "
        "OR typeof(name) != 'text' OR typeof(tbl_name) != 'text' LIMIT 1"
    ).fetchone():
        raise Refusal("database-schema")
    tables = connection.execute(
        "SELECT name, sql FROM main.sqlite_master WHERE type = 'table' LIMIT 129"
    ).fetchall()
    if len(tables) > 128:
        raise Refusal("database-schema")
    names = set()
    fts_layout = None
    for name, sql in tables:
        if type(name) is not str:
            raise Refusal("database-schema")
        if name in _SQLITE_INTERNAL_TABLES:
            continue
        if name in names:
            raise Refusal("database-schema")
        if name == "session_search":
            # Verify exact stock virtual-table DDL digest before any PRAGMA connects the vtab.
            digest = _sql_sha256(sql)
            if digest == _FTS_VIRTUAL_TABLE_SHA256["compact"]:
                fts_layout = "compact"
            elif digest == _FTS_VIRTUAL_TABLE_SHA256["text"]:
                fts_layout = "text"
            else:
                raise Refusal("database-schema")
            names.add(name)
            continue
        if (
            type(sql) is not str
            or re.match(r"CREATE\s+TABLE\s+", sql, re.IGNORECASE) is None
        ):
            raise Refusal("database-schema")
        names.add(name)
    base_tables = _AUDITED_2X_TABLES | _LEGACY_TABLES | {_LEGACY_DRIZZLE_TABLE}
    if fts_layout is None:
        if not names <= base_tables:
            raise Refusal("database-schema")
    else:
        if not (_FTS_TABLE_NAMES <= names <= (base_tables | _FTS_TABLE_NAMES)):
            raise Refusal("database-schema")
    if names & _LEGACY_TABLES:
        marker = connection.execute(
            "SELECT CASE WHEN typeof(kv.value)='text' "
            "AND length(CAST(kv.value AS BLOB)) <= 256 "
            "AND json_valid(kv.value) THEN json_extract(kv.value,'$.phase')='completed' "
            "AND (SELECT count(*) FROM json_each(kv.value))=1 ELSE 0 END "
            "FROM kv WHERE key COLLATE BINARY='migration.v1-v2'"
        ).fetchone()
        if marker != (1,):
            raise Refusal("migration-state")
    listed = connection.execute("PRAGMA main.table_list").fetchall()
    if len(listed) > 128:
        raise Refusal("database-schema")
    listed_tables = set()
    listed_virtual = set()
    listed_shadow = {}
    listed_views = set()
    for row in listed:
        if (
            len(row) < 5
            or row[0] != "main"
            or type(row[1]) is not str
            or type(row[2]) is not str
        ):
            raise Refusal("database-schema")
        entry_name = row[1]
        entry_kind = row[2]
        if entry_kind == "table":
            if entry_name in _SQLITE_LISTED_INTERNALS:
                continue
            if entry_name in listed_tables:
                raise Refusal("database-schema")
            listed_tables.add(entry_name)
        elif entry_kind == "virtual":
            if entry_name in listed_virtual:
                raise Refusal("database-schema")
            listed_virtual.add(entry_name)
        elif entry_kind == "shadow":
            if (
                entry_name in listed_shadow
                or type(row[3]) is not int
                or type(row[4]) is not int
            ):
                raise Refusal("database-schema")
            listed_shadow[entry_name] = (row[3], row[4])
        elif entry_kind == "view":
            if entry_name in listed_views:
                raise Refusal("database-schema")
            listed_views.add(entry_name)
        else:
            raise Refusal("database-schema")
    if fts_layout is None:
        if listed_tables != names or listed_virtual or listed_shadow or listed_views:
            raise Refusal("database-schema")
    else:
        expected_tables = names - {"session_search"} - _FTS_SHADOW_TABLES
        if (
            listed_tables != expected_tables
            or listed_virtual != {"session_search"}
            or listed_shadow != _FTS_SHADOW_META[fts_layout]
            or listed_views != {"session_search_source"}
        ):
            raise Refusal("database-schema")
    fts_objects = connection.execute(
        "SELECT type, name, tbl_name, sql FROM main.sqlite_master "
        "WHERE type IN ('view', 'trigger') "
        "OR name GLOB 'session_search*' "
        "OR tbl_name GLOB 'session_search*' LIMIT 129"
    ).fetchall()
    if len(fts_objects) > 128:
        raise Refusal("database-schema")
    if fts_layout is None:
        if fts_objects:
            raise Refusal("database-schema")
    else:
        expected_triggers = _FTS_TRIGGER_SHA256[fts_layout]
        seen_fts_tables = set()
        seen_views = set()
        seen_triggers = set()
        seen_doc_autoindex = False
        for obj_type, obj_name, obj_tbl, obj_sql in fts_objects:
            if obj_type == "table":
                if (
                    obj_name not in _FTS_TABLE_NAMES
                    or obj_tbl != obj_name
                    or obj_name in seen_fts_tables
                ):
                    raise Refusal("database-schema")
                seen_fts_tables.add(obj_name)
            elif obj_type == "view":
                if (
                    obj_name != "session_search_source"
                    or obj_tbl != "session_search_source"
                    or obj_name in seen_views
                    or _sql_sha256(obj_sql) != _FTS_VIEW_SHA256
                ):
                    raise Refusal("database-schema")
                seen_views.add(obj_name)
            elif obj_type == "trigger":
                expected = expected_triggers.get(obj_name)
                if (
                    expected is None
                    or obj_name in seen_triggers
                    or obj_tbl != expected[0]
                    or _sql_sha256(obj_sql) != expected[1]
                ):
                    raise Refusal("database-schema")
                seen_triggers.add(obj_name)
            elif obj_type == "index":
                if (
                    obj_name.startswith("session_search")
                    or obj_tbl != "session_search_document"
                    or obj_sql is not None
                    or seen_doc_autoindex
                ):
                    raise Refusal("database-schema")
                seen_doc_autoindex = True
            else:
                raise Refusal("database-schema")
        if (
            seen_fts_tables != _FTS_TABLE_NAMES
            or seen_views != {"session_search_source"}
            or seen_triggers != set(expected_triggers)
            or not seen_doc_autoindex
        ):
            raise Refusal("database-schema")
        vtab_cols = [
            row[1]
            for row in connection.execute("PRAGMA main.table_xinfo('session_search')")
            if len(row) >= 7 and row[6] == 0
        ]
        if vtab_cols != ["title", "summary", "user_text", "assistant_text"]:
            raise Refusal("database-schema")
        _table_schema(
            connection,
            "session_search_document",
            _FTS_DOCUMENT_SCHEMAS[fts_layout],
            "database-schema",
        )
        doc_indexes = connection.execute(
            "PRAGMA main.index_list('session_search_document')"
        ).fetchall()
        if len(doc_indexes) != 1:
            raise Refusal("database-schema")
        idx = doc_indexes[0]
        if (
            len(idx) < 5
            or type(idx[1]) is not str
            or re.fullmatch(r"sqlite_autoindex_session_search_document_[0-9]+", idx[1])
            is None
            or idx[2] != 1
            or idx[3] != "u"
            or idx[4] != 0
        ):
            raise Refusal("database-schema")
        idx_info = connection.execute(f"PRAGMA main.index_info('{idx[1]}')").fetchall()
        if len(idx_info) != 1 or len(idx_info[0]) < 3 or idx_info[0][2] != "source_id":
            raise Refusal("database-schema")
        for shadow_name, expected_cols in _FTS_SHADOW_COLUMNS[fts_layout].items():
            xinfo = connection.execute(
                f"PRAGMA main.table_xinfo('{shadow_name}')"
            ).fetchall()
            if (
                len(xinfo) != len(expected_cols)
                or tuple(row[1] for row in xinfo) != expected_cols
                or any(len(row) < 7 or row[6] != 0 for row in xinfo)
            ):
                raise Refusal("database-schema")
    if _LEGACY_DRIZZLE_TABLE in names:
        # OpenCode 2.x seeds `migration` from legacy Drizzle `__drizzle_migrations`
        # only when `migration` is empty, and never drops `__drizzle_migrations`.
        # Admit the inert leftover table only when its columns/types match Drizzle's
        # migration journal and native `migration` already holds valid completed rows.
        drizzle_cols = {
            row[1]: row
            for row in connection.execute(
                "PRAGMA main.table_xinfo('__drizzle_migrations')"
            )
        }
        col_names = set(drizzle_cols)
        if (
            not col_names
            or not col_names <= set(_LEGACY_DRIZZLE_COLUMN_TYPES)
            or ("name" not in col_names and col_names != {"id", "hash", "created_at"})
            or (
                "name" in col_names
                and "created_at" not in col_names
                and not {"id", "hash"} <= col_names
            )
            or ("applied_at" in col_names and not {"id", "hash", "name"} <= col_names)
            or any(
                row[6] != 0
                or not isinstance(row[2], str)
                or row[2].upper() not in _LEGACY_DRIZZLE_COLUMN_TYPES[col_name]
                for col_name, row in drizzle_cols.items()
            )
        ):
            raise Refusal("database-schema")
        _table_schema(
            connection,
            "migration",
            {"id": ("TEXT", None, True), "time_completed": ("INTEGER", True, False)},
            "migration-state",
        )
        migrations = connection.execute(
            "SELECT CASE WHEN typeof(id)='text' AND typeof(time_completed)='integer' "
            "AND time_completed > 0 THEN substr(CAST(id AS BLOB),1,81) END "
            "FROM migration LIMIT ?",
            (_MAX_MIGRATIONS + 1,),
        ).fetchall()
        if not 1 <= len(migrations) <= _MAX_MIGRATIONS or any(
            type(ident) is not bytes
            or re.fullmatch(rb"[0-9]{14}_[a-z0-9_-]{1,65}", ident) is None
            for (ident,) in migrations
        ):
            raise Refusal("migration-state")
    # Native 2.x can start push watchers even for an unregistered stdio server.
    # Refuse persisted settings, devices, bells and sent records without
    # reading their values or opting out to standalone.
    if connection.execute(
        "SELECT 1 FROM kv WHERE key COLLATE BINARY >= 'push:' "
        "AND key COLLATE BINARY < 'push;' LIMIT 1"
    ).fetchone():
        raise Refusal("push-state")
    search_rows = connection.execute(
        "SELECT typeof(value), length(CAST(value AS BLOB)), "
        "CASE WHEN typeof(value) = 'text' AND length(CAST(value AS BLOB)) <= ? "
        "THEN value END "
        "FROM kv WHERE key COLLATE BINARY = 'session.search' LIMIT 2",
        (_FTS_KV_MAX_BYTES,),
    ).fetchall()
    if len(search_rows) > 1:
        raise Refusal("database-schema")
    if fts_layout is not None and not search_rows:
        raise Refusal("database-schema")
    if search_rows:
        kind, size, raw_value = search_rows[0]
        if (
            kind != "text"
            or type(size) is not int
            or not 1 <= size <= _FTS_KV_MAX_BYTES
            or type(raw_value) is not str
        ):
            raise Refusal("database-schema")
        try:
            search_state = json.loads(
                raw_value,
                object_pairs_hook=_json_object_no_dups,
                parse_constant=_reject_json_constant,
            )
        except (ValueError, RecursionError):
            raise Refusal("database-schema") from None
        if (
            type(search_state) is not dict
            or type(search_state.get("version")) is not int
            or search_state["version"] != 1
        ):
            raise Refusal("database-schema")
        if fts_layout is not None and (
            search_state.get("layout") != fts_layout
            or search_state.get("status") not in ("building", "done", "failed")
            or search_state.get("phase") not in ("titles", "messages")
        ):
            raise Refusal("database-schema")
    if "space" in names:
        _table_schema(
            connection,
            "space",
            _columns(
                primary_not_null="space key", nullable_text="value", integers="revision"
            ),
            "space-schema",
        )
        pks = {
            row[1]: row[5] for row in connection.execute("PRAGMA table_xinfo('space')")
        }
        if pks.get("space") != 1 or pks.get("key") != 2:
            raise Refusal("space-schema")
        if (
            connection.execute(
                "SELECT 1 FROM space WHERE NOT ("
                "typeof(space) = 'text' AND space COLLATE BINARY = '' "
                "AND typeof(key) = 'text' AND key COLLATE BINARY = 'epoch' "
                "AND typeof(value) = 'text' AND length(value) BETWEEN 1 AND 128 "
                "AND length(CAST(value AS BLOB)) = length(value) "
                "AND instr(CAST(value AS BLOB), X'00') = 0 "
                "AND value NOT GLOB '*[^A-Za-z0-9_-]*' "
                "AND typeof(revision) = 'integer' AND revision >= 0"
                ") LIMIT 1"
            ).fetchone()
            or len(connection.execute("SELECT 1 FROM space LIMIT 2").fetchall()) > 1
        ):
            raise Refusal("space-state")
    if "blob_v2" in names:
        _table_schema(
            connection,
            "blob_v2",
            _columns(
                primary="id",
                text="hash mime",
                integers="bytes time_created time_updated",
                nullable_text="session_id name metadata",
                nullable_integers="width height duration_ms",
            ),
            "blob-schema",
        )
        _table_schema(
            connection,
            "migration",
            _columns(primary="id", integers="time_completed"),
            "migration-state",
        )
        cleanup = connection.execute(
            "SELECT time_completed FROM migration WHERE typeof(id) = 'text' "
            "AND id COLLATE BINARY = '20261202051500_blob_hash_cleanup' LIMIT 2"
        ).fetchall()
        if len(cleanup) != 1 or type(cleanup[0][0]) is not int or cleanup[0][0] <= 0:
            raise Refusal("migration-state")
        if (
            connection.execute(
                "SELECT 1 FROM blob_v2 LIMIT 1 OFFSET ?",
                (MAX_BLOB_ENTRIES,),
            ).fetchone()
            is not None
            or connection.execute(
                "SELECT 1 FROM blob_v2 WHERE NOT ("
                "typeof(id) = 'text' AND length(id) = 31 "
                "AND length(CAST(id AS BLOB)) = 31 "
                "AND instr(CAST(id AS BLOB), X'00') = 0 "
                "AND substr(id, 1, 5) COLLATE BINARY = 'blob_' "
                "AND substr(id, 6, 12) NOT GLOB '*[^0-9a-f]*' "
                "AND substr(id, 18, 14) NOT GLOB '*[^0-9A-Za-z]*' "
                "AND typeof(hash) = 'text' AND length(hash) = 64 "
                "AND length(CAST(hash AS BLOB)) = 64 "
                "AND instr(CAST(hash AS BLOB), X'00') = 0 "
                "AND hash NOT GLOB '*[^0-9a-f]*' "
                "AND typeof(bytes) = 'integer' AND bytes >= 0 "
                "AND typeof(time_created) = 'integer' AND time_created >= 0 "
                "AND typeof(time_updated) = 'integer' AND time_updated >= 0"
                ") LIMIT 1"
            ).fetchone()
            is not None
        ):
            raise Refusal("blob-state")
    if "artifact" in names:
        _table_schema(
            connection,
            "artifact",
            _columns(
                primary="id",
                text="project_id directory provider title entry url manifest",
                nullable_text="session_id visibility destination receipt",
                integers="time_created time_updated",
            ),
            "database-schema",
        )
    if names & _CODEMODE_REPL_TABLES:
        if not _CODEMODE_REPL_TABLES <= names:
            raise Refusal("database-schema")
        _table_schema(
            connection,
            "codemode_repl_session",
            _columns(
                primary="session_id",
                integers="visible_seq bytes time_updated",
                blobs="root_blob",
                nullable_text="metadata",
            ),
            "database-schema",
        )
        _table_schema(
            connection,
            "codemode_repl_blob",
            _columns(primary="hash", integers="bytes", blobs="data"),
            "database-schema",
        )
        _table_schema(
            connection,
            "codemode_repl_blob_ref",
            _columns(primary_not_null="session_id hash"),
            "database-schema",
        )
        ref_pks = {
            row[1]: row[5]
            for row in connection.execute(
                "PRAGMA table_xinfo('codemode_repl_blob_ref')"
            )
        }
        if ref_pks.get("session_id") != 1 or ref_pks.get("hash") != 2:
            raise Refusal("database-schema")
    if names & _TOOL_STATE_TABLES:
        if not _TOOL_STATE_TABLES <= names:
            raise Refusal("database-schema")
        _table_schema(
            connection,
            "tool_blob",
            _columns(primary="hash", text="value"),
            "database-schema",
        )
        _table_schema(
            connection,
            "tool_state",
            _columns(
                primary="session_id",
                text="model baseline changes",
                integers="epoch_start",
            ),
            "database-schema",
        )
    if "env_secret" in names:
        _table_schema(
            connection,
            "env_secret",
            _columns(
                primary="id",
                text="name scope scope_key value",
                nullable_text="project_id",
                integers="time_created time_updated",
            ),
            "database-schema",
        )
    if "blob_ref_v2" in names:
        if "blob_v2" not in names:
            raise Refusal("database-schema")
        _table_schema(
            connection,
            "blob_ref_v2",
            _columns(primary_not_null="session_id message_id blob_id", integers="seq"),
            "database-schema",
        )
        blob_ref_pks = {
            row[1]: row[5]
            for row in connection.execute("PRAGMA table_xinfo('blob_ref_v2')")
        }
        if (
            blob_ref_pks.get("session_id") != 1
            or blob_ref_pks.get("message_id") != 2
            or blob_ref_pks.get("blob_id") != 3
        ):
            raise Refusal("database-schema")
    if "session_asset" in names:
        _table_schema(
            connection,
            "session_asset",
            _columns(
                primary="id",
                text="session_id message_id source type mime key",
                integers="seq position time_created time_updated",
                nullable_text="call_id name blob_id path environment_id text",
                nullable_integers="bytes width height duration_ms",
            ),
            "database-schema",
        )
    return names


def _history_source_2x_refusal(connection, project, config_project=None):
    """Return a lease-only refusal category using the stdin-supplied guards."""
    reason = _startup_state_refusal(connection, (project,), capability_tables=True)
    if reason == "project-state" and config_project is not None:
        # OpenCode may register the workspace's config folder as a project.
        # Look again admitting it; a home without one is judged as before.
        reason = _startup_state_refusal(
            connection, (project, config_project), capability_tables=True
        )
    return reason


def _startup_state_refusal(
    connection,
    projects,
    migration_count=None,
    migration_digest=None,
    *,
    deadline=None,
    peer_controller=None,
    capability_tables=False,
):
    names = None
    if capability_tables:
        try:
            names = _check_2x_capability_tables(connection)
        except Refusal as error:
            return error.category
    elif connection.execute(
        "SELECT 1 FROM kv WHERE key COLLATE BINARY >= 'push:' "
        "AND key COLLATE BINARY < 'push;' LIMIT 1"
    ).fetchone():
        return "push-state"
    try:
        _table_schema(
            connection,
            "migration",
            {"id": ("TEXT", None, True), "time_completed": ("INTEGER", True, False)},
            "migration-state",
        )
    except Refusal:
        return "migration-state"
    if migration_count is not None:
        migrations = connection.execute(
            "SELECT CASE WHEN typeof(id)='text' AND length(CAST(id AS BLOB)) <= 80 "
            "AND (?=0 OR (typeof(time_completed)='integer' AND time_completed>0)) "
            "THEN CAST(id AS BLOB) END "
            "FROM migration ORDER BY id COLLATE BINARY LIMIT ?",
            (deadline is not None, migration_count + 1),
        ).fetchall()
        if (
            len(migrations) != migration_count
            or any(
                type(ident) is not bytes
                or re.fullmatch(rb"[0-9]{14}_[a-z0-9_-]{1,65}", ident) is None
                for (ident,) in migrations
            )
            or hashlib.sha256(
                b"".join(ident + b"\n" for (ident,) in migrations)
            ).hexdigest()
            != migration_digest
        ):
            return "migration-state"
    else:
        migrations = connection.execute(
            "SELECT CASE WHEN typeof(id)='text' AND typeof(time_completed)='integer' "
            "AND time_completed > 0 THEN substr(CAST(id AS BLOB),1,81) END "
            "FROM migration LIMIT ?",
            (_MAX_MIGRATIONS + 1,),
        ).fetchall()
        if not 1 <= len(migrations) <= _MAX_MIGRATIONS or any(
            type(ident) is not bytes
            or re.fullmatch(rb"[0-9]{14}_[a-z0-9_-]{1,65}", ident) is None
            for (ident,) in migrations
        ):
            return "migration-state"
    has_legacy = (
        bool(names & _LEGACY_TABLES)
        if names is not None
        else connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' "
            "AND name IN ('session', 'message', 'part', 'session_share', 'todo') LIMIT 1"
        ).fetchone()
        is not None
    )
    marker = connection.execute(
        "SELECT CASE WHEN typeof(kv.value)='text' "
        "AND length(CAST(kv.value AS BLOB)) <= 256 "
        "AND json_valid(kv.value) THEN json_extract(kv.value,'$.phase')='completed' "
        "AND (SELECT count(*) FROM json_each(kv.value))=1 ELSE 0 END "
        "FROM kv WHERE key COLLATE BINARY='migration.v1-v2'"
    ).fetchone()
    if (has_legacy or (deadline is not None and marker is not None)) and marker != (1,):
        return "migration-state"
    try:
        _table_schema(
            connection,
            "project",
            _columns(
                primary="id",
                text="worktree sandboxes",
                nullable_text="vcs name icon_url icon_url_override icon_color commands",
                integers="time_created time_updated time_active",
                nullable_integers="time_initialized time_archived",
            ),
            "project-state",
        )
        _table_schema(
            connection,
            "worktree",
            _columns(
                primary_not_null="project_id directory",
                nullable_text="strategy",
                integers="time_created",
            ),
            "project-state",
        )
        if deadline is not None:
            # Sweep decodes every linked-worktree row, but a valid canonical
            # checkout makes the linked paths irrelevant to its decision.
            count = connection.execute(
                "SELECT count(*) FROM (SELECT 1 FROM worktree LIMIT 4097)"
            ).fetchone()[0]
            if (
                count > 4096
                or connection.execute(
                    "SELECT 1 FROM worktree WHERE typeof(project_id)!='text' "
                    "OR length(CAST(project_id AS BLOB)) NOT BETWEEN 1 AND 256 "
                    "OR typeof(directory)!='text' "
                    "OR length(CAST(directory AS BLOB)) NOT BETWEEN 1 AND 4096 "
                    "OR substr(directory,1,1)!='/' OR instr(directory,char(0)) "
                    "OR (strategy IS NOT NULL AND (typeof(strategy)!='text' "
                    "OR length(CAST(strategy AS BLOB))>256)) "
                    "OR typeof(time_created)!='integer' OR time_created<0 LIMIT 1"
                ).fetchone()
            ):
                return "project-state"
        # Every candidate path comes from the launcher, not from SQLite.
        for path in projects:
            if deadline is None:
                if path is None or not stat.S_ISDIR(
                    os.stat(path, follow_symlinks=False).st_mode
                ):
                    return "project-state"
            else:
                with _native_directory(Path(path), deadline, "project-state") as fd:
                    if fd is None:
                        return "project-state"
    except Refusal as error:
        return "deadline" if error.category == "deadline" else "project-state"
    except OSError:
        return "project-state"
    allowed = ",".join("?" for _ in projects)
    unrecognized = (
        "FROM project WHERE time_archived IS NULL AND ("
        "typeof(id) != 'text' OR (id COLLATE BINARY != 'global' AND "
        f"(typeof(worktree) != 'text' OR worktree COLLATE BINARY NOT IN ({allowed}))))"
    )
    if peer_controller is None:
        if connection.execute(
            "SELECT 1 " + unrecognized + " LIMIT 1", projects
        ).fetchone():
            return "project-state"
        return None
    # Host archives from other oc-box workspaces use their own controller
    # as a native project. Admit only names independently bound to the
    # active registry. Never follow arbitrary worktree paths from SQLite.
    peers = connection.execute(
        "SELECT DISTINCT CASE WHEN typeof(id)='text' AND typeof(worktree)='text' "
        "AND length(CAST(worktree AS BLOB)) BETWEEN 1 AND 4095 THEN worktree END "
        + unrecognized
        + " LIMIT ?",
        (*projects, MAX_PEER_CONTROLLERS + 1),
    ).fetchall()
    if len(peers) > MAX_PEER_CONTROLLERS:
        return "project-state"
    for (controller,) in peers:
        if time.monotonic() >= deadline:
            return "deadline"
        if not peer_controller(controller):
            return "project-state"


def _check_space_epoch(connection):
    _table_schema(
        connection,
        "space",
        {
            "space": ("TEXT", True, True),
            "key": ("TEXT", True, True),
            "value": ("TEXT", False, False),
            "revision": ("INTEGER", True, False),
        },
        "space-state",
    )
    primary = {
        row[1]: row[5] for row in connection.execute("PRAGMA table_xinfo('space')")
    }
    if (primary["space"], primary["key"]) != (1, 2) or connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type='trigger' "
        "AND tbl_name COLLATE NOCASE='space' LIMIT 1"
    ).fetchone():
        raise Refusal("space-state")
    rows = connection.execute(
        "SELECT CASE WHEN typeof(revision)='integer' AND revision=0 "
        "AND typeof(value)='text' AND length(CAST(value AS BLOB))=36 THEN value END "
        "FROM space WHERE space COLLATE BINARY='' AND key COLLATE BINARY='epoch' LIMIT 2"
    ).fetchall()
    if (
        len(rows) != 1
        or not isinstance(rows[0][0], str)
        or not re.fullmatch(
            r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}",
            rows[0][0],
        )
    ):
        raise Refusal("space-state")


def _check_scheduler(connection, profile):
    """Refuse before native's flag-independent scheduler/automation rewake."""
    table = "schedule"
    if profile in SUBAGENT_SNAPSHOT_PROFILES:
        layouts = connection.execute(
            "SELECT name, type FROM sqlite_master WHERE name IN ('schedule', 'automation')"
        ).fetchall()
        if len(layouts) != 1 or layouts[0][1] != "table":
            raise Refusal("schedule-schema")
        table = layouts[0][0]
        if profile in SNAPSHOT_24_PLUS and table != "automation":
            raise Refusal("schedule-schema")
        # 2.3.0's schedule and 2.3.1+'s automation are the two known contracts.
        # Empty old stores may migrate forward; missing/ambiguous/new shapes
        # never inherit a pass merely because the native version is 2.3.x.
        common = _columns(
            primary="id",
            text="action tz status",
            integers="run_count failures time_created time_updated",
            nullable_text="session_id last_message_id last_outcome state",
            nullable_integers="next_due_at retry_at",
        )
        common["name"] = ("TEXT", table == "automation", False)
        specific = (
            _columns(
                text="when",
                nullable_text="check",
                integers="checks",
                nullable_integers="ends_at remaining_runs last_fired_at",
            )
            if table == "schedule"
            else {
                **_columns(
                    text="project_id directory trigger",
                    nullable_text="last_output event_position",
                    nullable_integers="expires_at last_run_at",
                ),
                **(
                    {"timeout": ("TEXT", False, False)}
                    if any(
                        row[1] == "timeout"
                        for row in connection.execute(
                            "PRAGMA table_xinfo('automation')"
                        )
                    )
                    else {}
                ),
            }
        )
        _table_schema(connection, table, {**common, **specific}, "schedule-schema")
    else:
        if connection.execute(
            "SELECT type FROM sqlite_master WHERE name = 'schedule'"
        ).fetchall() != [("table",)]:
            raise Refusal("schedule-schema")
        columns = {
            row[1]: row for row in connection.execute("PRAGMA table_info('schedule')")
        }
        required = ("id", "session_id", "status", "last_message_id")
        if (
            any(
                name not in columns or columns[name][2].upper() != "TEXT"
                for name in required
            )
            or not columns["id"][5]
        ):
            raise Refusal("schedule-schema")
    if table == "automation":
        # OpenCode 2.3.1+ indexes active automations only; completed one-shot
        # and ended timers remain as inert historical status='done' rows.
        if (
            connection.execute(
                'SELECT 1 FROM "automation" LIMIT 1 OFFSET ?',
                (MAX_DONE_AUTOMATIONS,),
            ).fetchone()
            is not None
            or connection.execute(
                'SELECT 1 FROM "automation" WHERE NOT ('
                "typeof(status) = 'text' AND status COLLATE BINARY = 'done'"
                ") LIMIT 1"
            ).fetchone()
            is not None
        ):
            raise Refusal("schedule-present")
    elif (
        connection.execute('SELECT 1 FROM "' + table + '" LIMIT 1').fetchone()
        is not None
    ):
        raise Refusal("schedule-present")
    return table


def _check_job_tables(connection):
    _table_schema(
        connection,
        "job",
        _columns(
            primary="notification_id",
            text="id session_id kind status recovery",
            nullable_text="child_session_id title output error",
            integers="time_created time_updated",
        ),
        "job-schema",
    )
    _table_schema(
        connection,
        "kv",
        _columns(primary="key", text="value", integers="time_created time_updated"),
        "job-schema",
    )


def _check_jobs(connection, deadline):
    """Validate bounded shell/subagent metadata, never outputs or transcripts.

    All known statuses remain historical metadata, not proof of completion. The
    unregistered native profile must preserve these rows, including execution
    claims/inbox state; this guard never edits, acknowledges or resumes anything.
    """

    def budget():
        if time.monotonic() >= deadline:
            raise Refusal("deadline")

    budget()
    _check_job_tables(connection)
    if connection.execute(
        "SELECT 1 FROM kv WHERE key LIKE 'job.background/%' LIMIT 1"
    ).fetchone():
        raise Refusal("legacy-jobs")

    def identity(value, prefix):
        return (
            isinstance(value, str)
            and len(value) <= 256
            and re.fullmatch(prefix + r"[A-Za-z0-9_-]+", value) is not None
        )

    def pairs(items):
        value = {}
        for key, item in items:
            if key in value:
                raise Refusal("job-metadata")
            value[key] = item
        return value

    def outstanding(items):
        if not isinstance(items, list):
            raise Refusal("job-metadata")
        if len(items) > MAX_JOB_ROWS:
            raise Refusal("job-limit")
        for item in items:
            budget()
            if not isinstance(item, dict):
                raise Refusal("job-metadata")
            kind = item.get("kind")
            if not isinstance(kind, str) or kind not in _SHELL_SUBAGENT:
                raise Refusal("job-kind")
            keys = (
                {"kind", "sessionID", "shellID", "command"}
                if kind == "shell"
                else {"kind", "sessionID", "childSessionID", "agent", "description"}
            )
            if kind == "shell" and "persistent" in item:
                keys = keys | {"persistent"}
            if (
                set(item) != keys
                or any(
                    not isinstance(value, str)
                    for key, value in item.items()
                    if key != "persistent"
                )
                or ("persistent" in item and type(item["persistent"]) is not bool)
                or not identity(item["sessionID"], "ses")
            ):
                raise Refusal("job-metadata")
            if kind == "shell":
                valid = bool(item["shellID"]) and len(item["shellID"]) <= 256
            else:
                valid = (
                    identity(item["childSessionID"], "ses")
                    and item["childSessionID"] != item["sessionID"]
                )
            if not valid:
                raise Refusal("job-metadata")

    total = 0
    # Bound SQL result strings BEFORE passing recovery JSON into Python. Its
    # command/description are read only to validate their types; never select the
    # job's title/output/error or any message/part/credential data.
    identities = ", ".join(
        "CASE WHEN typeof(" + name + ") = 'text' AND "
        "length(CAST(" + name + " AS BLOB)) <= 256 THEN " + name + " END"
        for name in ("notification_id", "id", "session_id", "child_session_id")
    )
    rows = connection.execute(
        "SELECT " + identities + ", child_session_id IS NULL, "
        "CASE WHEN kind IN ('shell','subagent','image') THEN kind END, "
        "CASE WHEN status IN ('running','completed','error','cancelled') THEN status END, "
        "typeof(time_created) = 'integer' AND typeof(time_updated) = 'integer', "
        "length(CAST(recovery AS BLOB)), "
        "CASE WHEN typeof(recovery) = 'text' AND "
        "length(CAST(recovery AS BLOB)) <= ? THEN recovery ELSE NULL END "
        "FROM job LIMIT ?",
        (MAX_JOB_RECOVERY_BYTES, MAX_JOB_ROWS + 1),
    )
    for count, row in enumerate(rows, 1):
        budget()
        if count > MAX_JOB_ROWS:
            raise Refusal("job-limit")
        (
            notice,
            ident,
            session,
            child,
            child_null,
            kind,
            status,
            times_valid,
            size,
            encoded,
        ) = row
        if kind not in _SHELL_SUBAGENT:
            raise Refusal("job-kind")
        if (
            not identity(notice, "msg")
            or not isinstance(ident, str)
            or not ident
            or len(ident) > 256
            or not identity(session, "ses")
            or status not in ("running", "completed", "error", "cancelled")
            or times_valid != 1
        ):
            raise Refusal("job-metadata")
        if not isinstance(encoded, str):
            raise Refusal(
                "job-limit"
                if size and size > MAX_JOB_RECOVERY_BYTES
                else "job-metadata"
            )
        total += size
        if total > MAX_JOB_METADATA_BYTES:
            raise Refusal("job-limit")
        try:
            recovery = json.loads(encoded, object_pairs_hook=pairs)
        except (ValueError, RecursionError):
            raise Refusal("job-metadata") from None
        keys = (
            {"kind", "sessionID", "shellID", "command"}
            if kind == "shell"
            else {"kind", "parentSessionID", "childSessionID", "agent", "description"}
        )
        if kind == "shell" and isinstance(recovery, dict) and "persistent" in recovery:
            keys = keys | {"persistent"}
        if kind == "subagent" and isinstance(recovery, dict):
            if "outstanding" in recovery:
                keys = keys | {"outstanding"}
            if "afterSeq" in recovery:
                keys = keys | {"afterSeq"}
        if (
            not isinstance(recovery, dict)
            or set(recovery) != keys
            or any(
                not isinstance(value, str)
                for key, value in recovery.items()
                if key not in ("outstanding", "persistent", "afterSeq")
            )
            or ("persistent" in recovery and type(recovery["persistent"]) is not bool)
            or (
                "afterSeq" in recovery
                and (type(recovery["afterSeq"]) is not int or recovery["afterSeq"] < 0)
            )
            or recovery["kind"] != kind
        ):
            raise Refusal("job-metadata")
        if kind == "shell":
            valid = (
                child_null == 1
                and recovery["sessionID"] == session
                and recovery["shellID"] == ident
            )
        else:
            valid = (
                identity(child, "ses")
                and child != session
                and recovery["parentSessionID"] == session
                and recovery["childSessionID"] == child == ident
            )
        if not valid:
            raise Refusal("job-metadata")
        if kind == "subagent" and "outstanding" in recovery:
            outstanding(recovery["outstanding"])
    budget()


def _check_24_state(connection):
    """Refuse new startup work outside the native job/automation tables."""
    # An unregistered server also starts the video poller and workspace idle
    # suspension sweep. They can remove malformed/expired rows, acquire a
    # leader lease, write workspace/kv rows, or contact a provider.
    if (
        connection.execute(
            "SELECT 1 FROM kv WHERE key COLLATE BINARY = 'video-leader' OR "
            "(key COLLATE BINARY >= 'video:' AND key COLLATE BINARY < 'video;') LIMIT 1"
        ).fetchone()
        is not None
    ):
        raise Refusal("video-state")
    # Native 2.x can start push watchers even for an unregistered stdio server.
    if (
        connection.execute(
            "SELECT 1 FROM kv WHERE key COLLATE BINARY >= 'push:' "
            "AND key COLLATE BINARY < 'push;' LIMIT 1"
        ).fetchone()
        is not None
    ):
        raise Refusal("push-state")
    if (
        connection.execute(
            "SELECT 1 FROM kv WHERE key COLLATE BINARY >= 'workspace.idle:' "
            "AND key COLLATE BINARY < 'workspace.idle;' LIMIT 1"
        ).fetchone()
        is not None
    ):
        raise Refusal("workspace-state")
    _table_schema(
        connection,
        "machine",
        {
            "id": ("TEXT", None, True),
            "time_created": ("INTEGER", True, False),
            "key": ("TEXT", False, False),
        },
        "machine-schema",
    )
    if connection.execute("SELECT 1 FROM machine LIMIT 1").fetchone() is not None:
        raise Refusal("machine-state")
    if (
        connection.execute(
            "SELECT 1 FROM sqlite_master WHERE name = 'workspace' LIMIT 1"
        ).fetchone()
        is not None
    ):
        _table_schema(
            connection,
            "workspace",
            {
                "id": ("TEXT", None, True),
                "provider": ("TEXT", True, False),
                "binding": ("TEXT", False, False),
                "created_at": ("INTEGER", True, False),
                "last_used_at": ("INTEGER", True, False),
            },
            "database-schema",
        )
        if connection.execute("SELECT 1 FROM workspace LIMIT 1").fetchone() is not None:
            raise Refusal("workspace-state")


def _check_25_inbox(connection, *, allow_pre_25=False):
    if allow_pre_25:
        has_migration_table = connection.execute(
            "SELECT type FROM sqlite_master WHERE name = 'migration'"
        ).fetchall() == [("table",)]
        if has_migration_table:
            try:
                _table_schema(
                    connection,
                    "migration",
                    {
                        "id": ("TEXT", None, True),
                        "time_completed": ("INTEGER", True, False),
                    },
                    "inbox-schema",
                )
            except Refusal:
                has_wake_migration = True
            else:
                has_wake_migration = (
                    connection.execute(
                        "SELECT 1 FROM migration WHERE typeof(id) != 'text' "
                        "OR id COLLATE BINARY = ? LIMIT 1",
                        (_INBOX_WAKE_MIGRATION,),
                    ).fetchone()
                    is not None
                )
        else:
            has_wake_migration = True
        if not has_wake_migration:
            cols = {
                row[1]
                for row in connection.execute("PRAGMA table_xinfo('session_inbox')")
            }
            if "wake_on_restart" not in cols:
                _table_schema(
                    connection,
                    "session_inbox",
                    _PRE_25_INBOX_SCHEMA,
                    "inbox-schema",
                )
                return
    _table_schema(
        connection,
        "session_inbox",
        _INBOX_25_SCHEMA,
        "inbox-schema",
    )
    if (
        connection.execute(
            "SELECT 1 FROM session_inbox WHERE typeof(wake_on_restart) != 'integer' "
            "OR wake_on_restart NOT IN (0, 1) LIMIT 1"
        ).fetchone()
        is not None
    ):
        raise Refusal("inbox-schema")


def _check_pre_25_blob_admission(connection, db_dir, deadline, *, blobs_root=None):
    """Admit a pre-2.5 DB without blob_v2 only if no blob_v2 migration or legacy blob_* exists."""
    _table_schema(
        connection,
        "migration",
        {"id": ("TEXT", None, True), "time_completed": ("INTEGER", True, False)},
        "blob-schema",
    )
    if (
        connection.execute(
            "SELECT 1 FROM migration WHERE typeof(id) != 'text' "
            "OR id COLLATE BINARY IN (?, ?, ?) LIMIT 1",
            _BLOB_V2_MIGRATIONS,
        ).fetchone()
        is not None
    ):
        raise Refusal("blob-schema")
    _check_24_blobs(db_dir, deadline, allow_legacy=False)
    if blobs_root is not None:
        resolved_root = Path(blobs_root).absolute()
        if resolved_root != db_dir:
            _check_24_blobs(resolved_root, deadline, allow_legacy=False)


@contextlib.contextmanager
def _native_directory(root, deadline, category, *, owner=True):
    """Traverse native storage paths without following links; None is absent."""
    root = Path(root)
    if not root.is_absolute() or ".." in root.parts:
        raise Refusal(category)
    leaf_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    ancestor_flags = (
        getattr(os, "O_PATH", os.O_RDONLY)
        | os.O_DIRECTORY
        | os.O_NOFOLLOW
        | os.O_CLOEXEC
    )
    parts = root.parts[1:]
    try:
        fd = os.open(root.anchor, ancestor_flags if parts else leaf_flags)
        try:
            for index, part in enumerate(parts, 1):
                if time.monotonic() >= deadline:
                    raise Refusal("deadline")
                try:
                    child = os.open(
                        part,
                        leaf_flags if index == len(parts) else ancestor_flags,
                        dir_fd=fd,
                    )
                except FileNotFoundError:
                    yield None
                    return
                os.close(fd)
                fd = child
            if owner:
                _native_directory_identity(os.fstat(fd), category, fd)
            yield fd
        finally:
            os.close(fd)
    except OSError:
        raise Refusal(category) from None


# Name services whose every account and group member can be listed. A directory
# service can answer for people it never lists.
_LOCAL_NAME_SOURCES = frozenset(("files", "altfiles", "systemd"))
_NSSWITCH = "/etc/nsswitch.conf"
_SSSD_SOCKET = "/var/lib/sss/pipes/nss"


def _names_are_local():
    try:
        with open(_NSSWITCH, encoding="utf-8") as stream:
            text = stream.read(65536)
    except (OSError, UnicodeError):
        return False
    listed = set()
    for line in text.splitlines():
        database, _colon, sources = line.split("#", 1)[0].partition(":")
        database = database.strip()
        if database not in ("passwd", "group", "initgroups"):
            continue
        listed.add(database)
        for source in re.sub(r"\[[^\]]*\]", " ", sources).split():
            # Some systems list sss although no directory service runs.
            if source == "sss" and not os.path.exists(_SSSD_SOCKET):
                continue
            if source not in _LOCAL_NAME_SOURCES:
                return False
    return {"passwd", "group"} <= listed


@functools.lru_cache(maxsize=4)
def _group_is_own_at(gid, _tick):
    try:
        uid = os.getuid()
        account = pwd.getpwuid(uid)
        if gid != account.pw_gid or not _names_are_local():
            return False
        groups = [group for group in grp.getgrall() if group.gr_gid == gid]
        accounts = pwd.getpwall()
        return (
            bool(groups)
            # An empty or cut-off list must not look like a group of one.
            and any(other.pw_uid == uid for other in accounts)
            and all(
                member == account.pw_name
                for group in groups
                for member in group.gr_mem
            )
            and all(other.pw_uid == uid for other in accounts if other.pw_gid == gid)
        )
    except (KeyError, OSError):
        return False


def _group_is_own(gid):
    """Only this account can act as ``gid``; anything unsure is False."""
    # A blob store asks once per file; membership is re-read every few seconds.
    return _group_is_own_at(gid, int(time.monotonic() // 5))


def _has_access_list(target):
    # A descriptor may be path-only, which has no attribute call of its own.
    descriptor = isinstance(target, int)
    try:
        os.getxattr(
            f"/proc/self/fd/{target}" if descriptor else target,
            "system.posix_acl_access",
            follow_symlinks=descriptor,
        )
    except OSError as error:
        # Only "there is none" clears it. A network filesystem that cannot
        # answer may still grant others what its server's list says.
        return error.errno != errno.ENODATA
    return True


def _writable_by_others(info, target):
    """Whether someone besides this user can write what ``info`` describes.

    Ubuntu and others give each user a group of their own and let it write what
    the user creates, so group write alone need not mean anyone else can. An
    access list grants others through those same bits, so it still counts.
    ``target`` is the open descriptor, or the path, that ``info`` came from.
    """
    if info.st_mode & stat.S_IWOTH:
        return True
    if not info.st_mode & stat.S_IWGRP:
        return False
    # Group write is overlooked only on this user's or the system's own files.
    if info.st_uid not in (0, os.getuid()):
        return True
    return not _group_is_own(info.st_gid) or _has_access_list(target)


def _history_items(folder):
    """What history sync checks in a native folder, the folder itself first."""
    yield folder
    with contextlib.suppress(OSError):
        yield from folder.glob("*.db*")
    yield folder / "blobs"
    with contextlib.suppress(OSError):
        yield from itertools.islice((folder / "blobs").iterdir(), MAX_BLOB_ENTRIES)


def folders_writable_by_others():
    """The computer's OpenCode folders where permissions stop history sync."""
    found = []
    for variable, fallback in (
        ("XDG_STATE_HOME", ".local/state"),
        ("XDG_DATA_HOME", ".local/share"),
    ):
        folder = Path(os.environ.get(variable) or Path.home() / fallback) / "opencode"
        for item in _history_items(folder):
            try:
                info = item.lstat()
            except OSError:
                continue
            if (
                not stat.S_ISLNK(info.st_mode)
                and info.st_uid == os.getuid()
                and _writable_by_others(info, os.fspath(item))
            ):
                found.append(folder)
                break
    return found


def _native_directory_identity(info, category, target):
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.getuid()
        or _writable_by_others(info, target)
    ):
        raise Refusal(category)
    return (info.st_dev, info.st_ino, info.st_mtime_ns, info.st_ctime_ns)


def _check_24_blobs(root, deadline, *, allow_legacy=True):
    """Do not let native's automatic retention sweep clean up live data."""

    def check(info, target):
        return _native_directory_identity(info, "blob-state", target)

    def check_budget():
        if time.monotonic() >= deadline:
            raise Refusal("deadline")

    def recheck(identity):
        with _native_directory(root, deadline, "blob-state") as current_fd:
            current = (
                None
                if current_fd is None
                else check(os.fstat(current_fd), current_fd)
            )
            if current != identity:
                raise Refusal("blob-state")

    try:
        with contextlib.ExitStack() as stack:
            data_fd = stack.enter_context(
                _native_directory(root, deadline, "blob-state")
            )
            if data_fd is None:
                # A fresh host destination need not have a native data root.
                recheck(None)
                return
            data_identity = check(os.fstat(data_fd), data_fd)
            try:
                blob_fd = os.open(
                    "blobs",
                    os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                    dir_fd=data_fd,
                )
            except FileNotFoundError:
                recheck(data_identity)
                check_budget()
                return
            stack.callback(os.close, blob_fd)
            blob_identity = check(os.fstat(blob_fd), blob_fd)
            cutoff = time.time() - BLOB_MAX_AGE
            with os.scandir(blob_fd) as entries:
                for count, entry in enumerate(entries, 1):
                    check_budget()
                    if count > MAX_BLOB_ENTRIES:
                        raise Refusal("blob-state")
                    name = entry.name
                    legacy = re.fullmatch(r"blob_[A-Za-z0-9_-]+", name) is not None
                    if not legacy and re.fullmatch(r"[0-9a-f]{64}", name) is None:
                        raise Refusal("blob-state")
                    if legacy and not allow_legacy:
                        raise Refusal("blob-state")
                    info = entry.stat(follow_symlinks=False)
                    if (
                        not stat.S_ISREG(info.st_mode)
                        or info.st_uid != os.getuid()
                        or info.st_nlink != 1
                        or _writable_by_others(
                            info, f"/proc/self/fd/{blob_fd}/{name}"
                        )
                        or (legacy and info.st_mtime <= cutoff)
                    ):
                        raise Refusal("blob-state")
            check_budget()
            if (
                check(
                    os.stat("blobs", dir_fd=data_fd, follow_symlinks=False),
                    f"/proc/self/fd/{data_fd}/blobs",
                )
                != blob_identity
            ):
                raise Refusal("blob-state")
            recheck(data_identity)
    except OSError:
        raise Refusal("blob-state") from None


def host_service_registration_present(deadline, *, root=None):
    """Check registration names; raise if the directory cannot be verified."""
    if root is None:
        state = os.environ.get("XDG_STATE_HOME") or (Path.home() / ".local/state")
        root = Path(state) / "opencode"
    category = "host-service-state"
    with _native_directory(root, deadline, category) as fd:
        identity = (
            None
            if fd is None
            else _native_directory_identity(os.fstat(fd), category, fd)
        )
        if fd is not None:
            with os.scandir(fd) as entries:
                for count, entry in enumerate(entries, 1):
                    if time.monotonic() >= deadline:
                        raise Refusal("deadline")
                    if count > MAX_SERVICE_ENTRIES:
                        raise Refusal(category)
                    if re.fullmatch(r"service(?:-[A-Za-z0-9._-]+)?\.json", entry.name):
                        return True
    with _native_directory(root, deadline, category) as fd:
        current = (
            None
            if fd is None
            else _native_directory_identity(os.fstat(fd), category, fd)
        )
        if current != identity:
            raise Refusal(category)
    return False


def _check_24_host_service(deadline):
    """Best-effort refusal, not a DB lock. Never read the registration body."""
    if host_service_registration_present(deadline):
        raise Refusal("host-service-state")


def _require_completed_legacy_auth_import(connection):
    """Check only the native migration journal; do not read credentials."""
    tables = dict(
        connection.execute(
            "SELECT name, type FROM sqlite_master WHERE name IN ('session_v2', 'migration')"
        )
    )
    if tables != {"session_v2": "table", "migration": "table"}:
        raise Refusal("host-legacy-auth")
    try:
        rows = connection.execute(
            "SELECT time_completed FROM migration WHERE id = ? COLLATE BINARY LIMIT 2",
            ("20260805200742_import_legacy_credentials",),
        ).fetchall()
    except sqlite3.Error:
        raise Refusal("host-legacy-auth") from None
    if len(rows) != 1 or type(rows[0][0]) is not int or rows[0][0] <= 0:
        raise Refusal("host-legacy-auth")


def _check_database(
    path,
    *,
    allow_missing=False,
    timeout=1,
    version=None,
    require_completed_legacy_auth=False,
    startup_projects=None,
    startup_peer_controller=None,
    capability_2x=False,
    blobs_root=None,
):
    """Inspect scheduler and explicitly selected job metadata without mutation.

    Disabled schedules/automations flags do NOT disable native startup rewake.
    Legacy schedule rows of any status and non-done or unbounded automation
    rows therefore refuse service construction; only bounded strictly
    ``status = 'done'`` historical rows in the audited automation table are
    admitted. Missing schemas are not evidence of an empty scheduler. Never use
    immutable SQLite mode here: it can hide committed schedule rows in an
    existing WAL. The default remains scheduler-only for the independent
    quiet-source guard.
    """
    profile = snapshot_profile(version)
    if profile is None and capability_2x and _is_history_source_2x(version):
        profile = SNAPSHOT_24
    if version is not None and profile is None:
        raise Refusal("unsupported-version")
    strict = profile in SUBAGENT_SNAPSHOT_PROFILES
    deadline = time.monotonic() + timeout
    path = Path(path)
    try:
        before = path.lstat()
    except FileNotFoundError:
        if require_completed_legacy_auth:
            raise Refusal("host-legacy-auth") from None
        if allow_missing and startup_projects is None:
            return
        raise Refusal("database-missing") from None
    except OSError:
        raise Refusal("database-unsafe") from None
    uid = os.getuid()
    if (
        not stat.S_ISREG(before.st_mode)
        or before.st_uid != uid
        or before.st_nlink != 1
        or _writable_by_others(before, os.fspath(path))
    ):
        raise Refusal("database-unsafe")
    sp = startup_projects is not None
    if sp and (
        not path.is_absolute()
        or os.path.normpath(os.fspath(path)) != os.fspath(path)
        or stat.S_IMODE(before.st_mode) != 0o600
    ):
        raise Refusal("database-unsafe")
    try:
        with _native_directory(
            path.absolute().parent, deadline, "database-unsafe"
        ) as parent:
            if parent is None:
                raise Refusal("database-unsafe")
            for sfx in ("-wal", "-shm", "-journal"):
                try:
                    info = os.stat(
                        path.name + sfx, dir_fd=parent, follow_symlinks=False
                    )
                except FileNotFoundError:
                    continue
                if (
                    not stat.S_ISREG(info.st_mode)
                    or info.st_uid != uid
                    or info.st_nlink != 1
                    or _writable_by_others(
                        info, f"/proc/self/fd/{parent}/{path.name + sfx}"
                    )
                    or (
                        sp
                        and (sfx == "-journal" or stat.S_IMODE(info.st_mode) != 0o600)
                    )
                ):
                    raise Refusal("database-unsafe")
            descriptor = os.open(
                path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent
            )
        with contextlib.ExitStack() as stack:
            stack.callback(os.close, descriptor)
            opened = os.fstat(descriptor)
            if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
                raise Refusal("database-unsafe")
            if strict and any(
                getattr(opened, key) != getattr(before, key)
                for key in ("st_uid", "st_mode", "st_nlink")
            ):
                raise Refusal("database-unsafe")
            connection = stack.enter_context(
                contextlib.closing(
                    sqlite3.connect(
                        path.absolute().as_uri() + "?mode=ro", uri=True, timeout=timeout
                    )
                )
            )
            connection.set_progress_handler(
                lambda: int(time.monotonic() >= deadline), 1000
            )
            for p, v in (("trusted_schema=OFF", (0,)), ("query_only=ON", (1,))):
                connection.execute("PRAGMA " + p)
                if connection.execute("PRAGMA " + p.split("=")[0]).fetchone() != v:
                    raise Refusal("database-unsafe")
            connection.execute("BEGIN")
            scheduler = _check_scheduler(connection, profile)
            if version == "2.3.0" and scheduler == "automation":
                # This known older executable cannot consume the newer layout.
                # Forward migration of an empty schedule store is different from
                # silently admitting an in-place native downgrade.
                raise Refusal("schedule-schema")
            if strict:
                _check_jobs(connection, deadline)
            if profile in SNAPSHOT_24_PLUS:
                _check_24_state(connection)
            if capability_2x or profile in (SNAPSHOT_25, SNAPSHOT_2X):
                names = _check_2x_capability_tables(connection)
                if profile in (SNAPSHOT_25, SNAPSHOT_2X) and "blob_v2" not in names:
                    if startup_projects is not None:
                        raise Refusal("blob-schema")
                    _check_pre_25_blob_admission(
                        connection,
                        path.absolute().parent,
                        deadline,
                        blobs_root=blobs_root,
                    )
                if profile in (SNAPSHOT_25, SNAPSHOT_2X) and (
                    "session_inbox" in names or startup_projects is not None
                ):
                    _check_25_inbox(connection, allow_pre_25=startup_projects is None)
            if startup_projects is not None:
                audited = audited_disconnect(version)
                if audited is None:
                    raise Refusal("unsupported-version")
                if connection.execute("PRAGMA journal_mode").fetchone() != ("wal",):
                    raise Refusal("database-unsafe")
                reason = _startup_state_refusal(
                    connection,
                    startup_projects,
                    audited[1],
                    audited[2],
                    deadline=deadline,
                    peer_controller=startup_peer_controller,
                )
                if reason is not None:
                    raise Refusal(reason)
                _check_space_epoch(connection)
                if time.monotonic() >= deadline:
                    raise Refusal("deadline")
            if require_completed_legacy_auth:
                _require_completed_legacy_auth_import(connection)
            after = path.lstat()
            if strict and any(
                getattr(after, key) != getattr(before, key)
                for key in ("st_mode", "st_nlink")
            ):
                raise Refusal("database-unsafe")
            if (after.st_dev, after.st_ino, after.st_uid) != (
                before.st_dev,
                before.st_ino,
                before.st_uid,
            ) or not stat.S_ISREG(after.st_mode):
                raise Refusal("database-unsafe")
            # Optional callers can retain the ORIGINAL validated binding rather
            # than treating a later lstat/open as a new baseline. Existing
            # Reader callers deliberately ignore this return value.
            return before
    except (OSError, sqlite3.Error, ValueError) as error:
        if isinstance(error, Refusal):
            raise
        if time.monotonic() >= deadline:
            raise Refusal("deadline") from None
        raise Refusal("database-invalid") from None


def fence_environment(env, *, version=None):
    """New public-only environment; retain native store/record path selectors.

    The input is an already constructed private_host_env, not os.environ. In
    particular do not retain arbitrary OPENCODE_ settings or inline credentials.
    """
    names = (
        "HOME",
        "PATH",
        "USER",
        "LOGNAME",
        "LANG",
        "LC_ALL",
        "TMPDIR",
        "XDG_RUNTIME_DIR",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "XDG_STATE_HOME",
        "XDG_CACHE_HOME",
        "OPENCODE_TEST_HOME",
        "OPENCODE_CONFIG_DIR",
        "OPENCODE_DB",
        "OPENCODE_DISABLE_CHANNEL_DB",
    )
    result = {name: env[name] for name in names if name in env}
    result.update(
        {
            "OPENCODE_FLAGS": "-schedules",
            "OPENCODE_CONFIG_PROJECT_DISABLE": "1",
            "OPENCODE_DISABLE_PROJECT_CONFIG": "1",
            "OPENCODE_DISABLE_CLAUDE_CODE": "1",
            "OPENCODE_DISABLE_AUTOUPDATE": "1",
            "OPENCODE_DISABLE_MODELS_FETCH": "1",
            "OPENCODE_FILEWATCHER_DISABLE": "1",
            "OPENCODE_CONFIG_CONTENT": json.dumps(
                {
                    "$schema": "https://opencode.ai/config.json",
                    "snapshots": False,
                    "formatter": False,
                    "update": "disable",
                    "warming": False,
                    "policies": [
                        {"action": action, "resource": "*", "effect": "deny"}
                        for action in ("plugin.use", "provider.use", "tool.use")
                    ],
                }
            ),
        }
    )
    if snapshot_profile(version) in SNAPSHOT_24_PLUS or _is_history_source_2x(version):
        result["OPENCODE_FLAGS"] = (
            "-machines,-sqlite_fts,-full_codemode,-codemode_repl,"
            "-artifacts,-console_watches,-home_memory,-project_overlay,-env_secrets,"
            "-media_blob,-session_asset,-codemode_agents,-codemode_shell_timeout,"
            "-subagent_join,-compaction_jobs,-idle_compaction"
        )
        config = json.loads(result["OPENCODE_CONFIG_CONTENT"])
        config["automations"] = False
        config["experimental"] = {"all_flags": False}
        result["OPENCODE_CONFIG_CONTENT"] = json.dumps(config)
    return result


def _check_system_config():
    # Native system policy outranks inline policy and can allow integrations.
    # There is no supported CLI switch to suppress it: refuse, never rewrite or
    # weaken it. Recovery is Linux/rootless-Podman only.
    root = Path("/etc/opencode")
    try:
        info = root.lstat()
    except FileNotFoundError:
        return
    except OSError:
        raise Refusal("system-config") from None
    if not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o022:
        raise Refusal("system-config")
    try:
        if next(root.iterdir(), None) is not None:
            raise Refusal("system-config")
    except OSError:
        raise Refusal("system-config") from None


def _probe_host_version(
    box, executable, release, env, remaining, *, capability_2x=False
):
    version = box.run(
        [executable, "--version"],
        env=env,
        capture=True,
        private=True,
        timeout=_budget(remaining, 10),
    )
    _check_version(version.stdout, release, capability_2x=capability_2x)


def assert_host_safe(
    box,
    path,
    data,
    env,
    remaining,
    *,
    admission=None,
    purge_destination=False,
    audited_host=None,
):
    """Fence a destination before native projection; never query a host service.

    ``debug paths db`` in supported native versions uses Global/databasePath
    only, not service discovery or the database layer. Only the exact version
    of an admitted pinned binary may be reused, and only inside one export pass.
    """
    try:
        release = data.get("opencode_version")
        capability_2x = bool(purge_destination)
        profile = snapshot_profile(release)
        if profile is None and capability_2x and _is_history_source_2x(release):
            profile = SNAPSHOT_24
        if profile is None or (capability_2x and not _is_history_source_2x(release)):
            raise Refusal("unsupported-version")
        _check_system_config()
        result_env = fence_environment(env, version=release)
        if audited_host is None:
            audited_host = getattr(CURRENT.get(), "audited_host", None)
        audited_startup = audited_host is not None
        legacy_auth_input = False
        if profile in SNAPSHOT_24_PLUS:
            _check_24_host_service(time.monotonic() + _budget(remaining, 1))
            data_home = result_env.get("XDG_DATA_HOME")
            if not isinstance(data_home, str) or not Path(data_home).is_absolute():
                raise Refusal("blob-state")
            _check_24_blobs(
                Path(data_home) / "opencode", time.monotonic() + _budget(remaining, 1)
            )
            if purge_destination:
                # The native bootstrap can import auth.json even with provider
                # actions denied. Observe existence only, including symlinks.
                try:
                    (Path(data_home) / "opencode" / "auth.json").lstat()
                except FileNotFoundError:
                    pass
                except OSError:
                    raise Refusal("host-legacy-auth") from None
                else:
                    legacy_auth_input = True
        if audited_startup:
            audited = audited_disconnect(release)
            if audited is None or audited_host.digest != audited[0]:
                raise Refusal("runtime-executable-unverified")
            command = [audited_host.command(box), "debug", "paths", "db"]
        else:
            command = box.host_command(data, "debug", "paths", "db")
            stream = EXPORTS.get()
            if stream is None:
                _probe_host_version(
                    box,
                    command[0],
                    release,
                    result_env,
                    remaining,
                    capability_2x=capability_2x,
                )
            else:
                stream.check_host_version(
                    path, command[0], release, result_env, remaining, admission
                )
        result = box.run(
            command,
            env=result_env,
            capture=True,
            private=True,
            timeout=_budget(remaining, 15),
        )
        _budget(remaining, 15)
        # Remove the CLI's one line terminator, not filename whitespace.
        candidate = result.stdout.removesuffix("\n")
        if (
            not candidate.startswith("/")
            or "\n" in candidate
            or "\0" in candidate
            or len(candidate) > 4096
        ):
            raise Refusal("host-database-path")
        startup = {}
        if audited_startup:
            # Host-only import: the transmitted Reader never traverses other
            # workspace registrations, and the 2.4.2 source contract stays closed.
            if __package__:
                from .workspace_uninstall import verified_archive_controller
            else:
                from workspace_uninstall import verified_archive_controller
            if path.name != "workspace.json" or path.parent.parent.name != "workspaces":
                raise Refusal("project-state")
            state_root = path.parents[2]
            startup = {
                "startup_projects": (str(path.parent / "controller"), data["project"]),
                "startup_peer_controller": lambda directory: (
                    verified_archive_controller(state_root, directory)
                ),
            }
        _check_database(
            candidate,
            allow_missing=not legacy_auth_input and not audited_startup,
            timeout=_budget(remaining, 1),
            version=release,
            require_completed_legacy_auth=legacy_auth_input,
            capability_2x=capability_2x,
            blobs_root=(
                Path(data_home) / "opencode" if profile in SNAPSHOT_24_PLUS else None
            ),
            **startup,
        )
        return result_env
    except Refusal as error:
        raise _boxed(box, error.category) from None
    except (OSError, ValueError, subprocess.SubprocessError, box.BoxError) as error:
        raise _boxed_after(box, "host-database-probe", error) from None


# Held by the helper that owns a copy, so that no other helper removes it.
_COPY_LOCK = "copy.lock"


def _lock_copy(root, flags=0):
    """Lock a helper's copy, or raise OSError while another helper holds it."""
    descriptor = os.open(
        Path(root) / _COPY_LOCK, os.O_RDWR | os.O_NOFOLLOW | flags, 0o600
    )
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(descriptor)
        raise
    return descriptor


def _discard_stale_copies(parent):
    """Remove private history copies that a killed helper left behind.

    A copy can still hold credentials, if its helper died before clearing them.
    One that cannot be examined is left alone and does not stop the caller.
    """
    try:
        names = os.listdir(parent)
    except OSError:
        return
    for name in names:
        if not name.startswith("oc-box-history-"):
            continue
        stale = Path(parent) / name / "copy"
        # Anyone in the container can plant these names, so nothing found
        # under one may stop the read. Python 3.11 can raise either.
        with contextlib.suppress(OSError, RecursionError):
            # Only a folder that has a copy: a helper that is still starting
            # has not made one, and must be able to take its lock.
            stale.lstat()
            info = stale.parent.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
                continue
            # Copies made before the lock existed have none to hold.
            descriptor = _lock_copy(stale.parent, os.O_CREAT)
            try:
                # rmtree refuses a symlink and never follows one inside.
                shutil.rmtree(stale, ignore_errors=True)
            finally:
                os.close(descriptor)


@contextlib.contextmanager
def _remote_environment(home, *, version=None):
    """Private empty discovery roots, with only the real source data directory."""
    # Every read of history passes here, so a leftover copy does not wait for
    # the next one that needs a copy.
    _discard_stale_copies(tempfile.gettempdir())
    with tempfile.TemporaryDirectory(prefix="oc-box-history-") as temporary:
        root = Path(temporary)
        for name in ("home", "config", "state", "cache"):
            (root / name).mkdir(mode=0o700)
        env = fence_environment(
            {
                "HOME": str(root / "home"),
                "OPENCODE_TEST_HOME": str(root / "home"),
                "PATH": PATH,
                "LANG": "C.UTF-8",
                "TMPDIR": str(root),
                "XDG_CONFIG_HOME": str(root / "config"),
                "OPENCODE_CONFIG_DIR": str(root / "config" / "opencode"),
                "XDG_STATE_HOME": str(root / "state"),
                "XDG_CACHE_HOME": str(root / "cache"),
                "XDG_DATA_HOME": home + "/.local/share",
                "OPENCODE_DB": "oc-box-v2.db",
            },
            version=version,
        )
        yield root, env


# Rows a starting server would act on, and secrets that reading history needs
# none of. Removed from a copy only, never from the workspace's own store.
_COPY_CLEARED_TABLES = (
    "schedule",
    "automation",
    "job",
    "session_inbox",
    "machine",
    "workspace",
    "worktree",
    "project_directory",
    "credential",
    "account_state",
    "account",
    "control_account",
    "env_secret",
)
_COPY_CLEARED_KEYS = (
    "video-leader",
    "video:*",
    "push:*",
    "workspace.idle:*",
    "job.background/*",
)
_COPY_SPARE = 64 * 1024 * 1024


def copy_history_source(home, root, deadline):
    """Copy a history store that must not have a server started on it.

    The original is only read. Whatever a server does with the copy is thrown
    away with ``root``, and the work it could carry out is removed first.
    Returns the data home that holds the copy.
    """
    source = Path(home) / ".local/share/opencode"
    database = source / "oc-box-v2.db"
    data_home = Path(root) / "copy"
    target = data_home / "opencode"

    def budget(*_progress):
        if time.monotonic() >= deadline:
            raise Refusal("deadline")

    try:
        # An earlier refusal can choose this route before the store's files were
        # ever checked, so apply the same rules to them here.
        for folder, category in (
            (source, "database-unsafe"),
            (source / "blobs", "blob-state"),
        ):
            with _native_directory(folder, deadline, category):
                pass
        for suffix in ("", "-wal", "-shm", "-journal"):
            with contextlib.suppress(FileNotFoundError):
                info = database.with_name(database.name + suffix).lstat()
                if (
                    suffix == "-journal"
                    or not stat.S_ISREG(info.st_mode)
                    or info.st_uid != os.getuid()
                    or info.st_nlink != 1
                    or _writable_by_others(
                        info, os.fspath(database.with_name(database.name + suffix))
                    )
                ):
                    raise Refusal("database-unsafe")
        _discard_stale_copies(Path(root).parent)
        Path(root).mkdir(mode=0o700, parents=True, exist_ok=True)
        # Never closed: the lock lasts as long as this helper does.
        _lock_copy(root, os.O_CREAT)
        (target / "blobs").mkdir(mode=0o700, parents=True)
        blobs = []
        with contextlib.suppress(FileNotFoundError):
            with os.scandir(source / "blobs") as entries:
                blobs = list(entries)
        if not all(e.is_file(follow_symlinks=False) for e in blobs):
            # Copying only part of the attachments would lose some silently.
            raise Refusal("blob-state")
        needed = sum(e.stat(follow_symlinks=False).st_size for e in blobs)
        for path in (database, database.with_name(database.name + "-wal")):
            with contextlib.suppress(FileNotFoundError):
                needed += path.stat().st_size
        if shutil.disk_usage(root).free < needed + _COPY_SPARE:
            raise Refusal("copy-space")
        for entry in blobs:
            budget()
            # A new file time keeps native's age-based sweep away from the copy.
            shutil.copyfile(entry.path, target / "blobs" / entry.name)
        copy = target / database.name
        os.close(os.open(copy, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
        with (
            contextlib.closing(
                sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)
            ) as old,
            contextlib.closing(sqlite3.connect(copy)) as new,
        ):
            old.backup(new, pages=1024, progress=budget)
            new.execute("PRAGMA secure_delete = ON")
            tables = {
                row[0]
                for row in new.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table'"
                )
            }
            for table in _COPY_CLEARED_TABLES:
                if table in tables:
                    new.execute(f'DELETE FROM "{table}"')
            projects = {row[1] for row in new.execute("PRAGMA table_info(project)")}
            if "sandboxes" in projects:
                new.execute("UPDATE project SET sandboxes = '[]'")
            if "kv" in tables:
                for pattern in _COPY_CLEARED_KEYS:
                    new.execute("DELETE FROM kv WHERE key GLOB ?", (pattern,))
            columns = {row[1] for row in new.execute("PRAGMA table_info(session_v2)")}
            if {"time_busy", "time_idle"} <= columns:
                # Native hides an older idle time while a session is busy.
                new.execute(
                    "UPDATE session_v2 SET time_idle = NULL WHERE time_busy IS NOT NULL "
                    "AND (time_idle IS NULL OR time_busy > time_idle)"
                )
            claims = [
                f"{name} = NULL"
                for name in ("time_suspended", "time_compacting", "time_busy")
                if name in columns
            ]
            if "resume_attempts" in columns:
                claims.append("resume_attempts = 0")
            if claims:
                new.execute("UPDATE session_v2 SET " + ", ".join(claims))
            new.commit()
    except sqlite3.Error:
        raise Refusal("database-invalid") from None
    except OSError:
        raise Refusal("copy-failed") from None
    return data_home


@contextlib.contextmanager
def _stock_executable(binary, deadline, expected_digest):
    """Open the fixed private runtime and execute only its verified ELF."""
    prefix = Path("/opt/oc-box/runtime")
    if binary != str(prefix / "bin/opencode"):
        raise Refusal("runtime-executable-unverified")
    with contextlib.ExitStack() as stack:
        try:
            path = Path(binary).resolve(strict=True)
            if not path.is_relative_to(prefix):
                raise Refusal("runtime-executable-unverified")
            with _native_directory(
                path.parent, deadline, "runtime-executable-unverified", owner=False
            ) as parent:
                if parent is None:
                    raise Refusal("runtime-executable-unverified")
                fd = os.open(
                    path.name,
                    os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                    dir_fd=parent,
                )
                stack.callback(os.close, fd)
            before = os.fstat(fd)
            if (
                not stat.S_ISREG(before.st_mode)
                or not before.st_mode & 0o111
                or before.st_mode & (stat.S_ISUID | stat.S_ISGID | 0o022)
                or not 1 <= before.st_size <= 512 * 1024 * 1024
                or os.pread(fd, 4, 0) != b"\x7fELF"
            ):
                raise Refusal("runtime-executable-unverified")

            def stamp(info):
                return (
                    info.st_dev,
                    info.st_ino,
                    info.st_mode,
                    info.st_size,
                    info.st_mtime_ns,
                    info.st_ctime_ns,
                )

            digest = hashlib.sha256()
            remaining = before.st_size
            while remaining:
                if time.monotonic() >= deadline:
                    raise Refusal("deadline")
                part = os.read(fd, min(1024 * 1024, remaining))
                if not part:
                    raise Refusal("runtime-executable-unverified")
                remaining -= len(part)
                digest.update(part)
            if digest.hexdigest() != expected_digest or stamp(os.fstat(fd)) != stamp(
                before
            ):
                raise Refusal("runtime-executable-unverified")
        except (OSError, RuntimeError):
            raise Refusal("runtime-executable-unverified") from None

        def command():
            try:
                if stamp(os.fstat(fd)) == stamp(before):
                    return f"/proc/{os.getpid()}/fd/{fd}"
            except OSError:
                pass
            raise Refusal("runtime-executable-unverified")

        yield command


def _stock_243_executable(binary, deadline):
    return _stock_executable(binary, deadline, _DISCONNECT_READER_243_DIGEST)


def _remote(argv):
    action, home, *arguments = argv
    password = os.environ.get("OPENCODE_PASSWORD") if action == "command" else None
    # Clear create-time container secrets even from this helper's environment.
    os.environ.clear()
    os.environ.update({"PATH": PATH, "LANG": "C.UTF-8"})
    release = None
    audited_digest = None
    if action == "lease":
        payload = sys.stdin.buffer.readline(MAX_PAYLOAD + 1)
        if len(payload) > MAX_PAYLOAD or not payload.endswith(b"\n"):
            raise Refusal("startup-payload")
        settings = _json(payload, "startup-payload")
        if (
            not isinstance(settings, dict)
            or snapshot_profile(settings.get("version")) is None
        ):
            raise Refusal("unsupported-version")
        _check_system_config()
        release = settings["version"]
        audited_startup = settings.get("audited_startup") is True
        project = settings.get("project")
        audited = audited_disconnect(release) if audited_startup else None
        if audited_startup and (
            audited is None
            or not isinstance(project, str)
            or not os.path.isabs(project)
            or os.path.normpath(project) != project
            or "\0" in project
            or len(project) > 4096
        ):
            raise Refusal("startup-payload")
        if audited is not None:
            audited_digest = audited[0]
        if snapshot_profile(release) in SNAPSHOT_24_PLUS:
            _check_24_blobs(Path(home) / ".local/share/opencode", time.monotonic() + 1)
        if audited_startup:
            os.environ["XDG_STATE_HOME"] = home + "/.local/state"
            _check_24_host_service(time.monotonic() + 1)
        _check_database(
            Path(home) / ".local/share/opencode/oc-box-v2.db",
            version=settings["version"],
            **({"startup_projects": (project,)} if audited_startup else {}),
        )
    elif action == "command":
        if arguments[:1] and arguments[0] in _AUDITED_COMMAND_VERSIONS:
            release = _AUDITED_COMMAND_VERSIONS[arguments[0]]
            audited_digest = audited_disconnect(release)[0]
    else:
        raise Refusal("startup-payload")
    with _remote_environment(home, version=release) as (root, env):
        os.chdir(root)
        os.environ.clear()
        os.environ.update(env)
        if password is not None:
            os.environ["OPENCODE_PASSWORD"] = password
        if action == "command":
            if audited_digest is not None:
                arguments = arguments[1:]
                if arguments[:1] == ["/opt/oc-box/runtime/bin/opencode"]:
                    with _stock_executable(
                        arguments[0], time.monotonic() + 10, audited_digest
                    ) as command:
                        return subprocess.call(
                            [command(), *arguments[1:]], env=os.environ
                        )
            if arguments[:1] == ["python3"]:
                j = 1
                while j < len(arguments) and arguments[j] in ("-I", "-S", "-B"):
                    j += 1
                arguments = ["/usr/bin/python3", "-I", "-S", "-B", *arguments[j:]]
            return subprocess.call(arguments, env=os.environ)
        if snapshot_profile(settings.get("version")) is None:
            raise Refusal("unsupported-version")
        with (
            _stock_executable(arguments[0], time.monotonic() + 10, audited_digest)
            if audited_startup
            else contextlib.nullcontext(lambda: arguments[0])
        ) as command:
            version = subprocess.run(
                [command(), "--version"],
                env=(
                    {**env, "XDG_DATA_HOME": str(root / "home")}
                    if audited_startup
                    else env
                ),
                capture_output=True,
                text=True,
                timeout=10,
            )
            if version.returncode != 0:
                raise Refusal("unsupported-version")
            _check_version(version.stdout, settings["version"])
            namespace = {"__name__": "oc_box_history_bridge"}
            exec(settings["bridge"], namespace)
            # Reuse only its unregistered serve --stdio server; no managed-service
            # discovery/restart continuity, which can resume native 2.3.x subagents.
            exit_info = {}
            try:
                with namespace["server"](
                    command(),
                    exit_info=exit_info,
                    **({"exact_history_source": True} if audited_startup else {}),
                ) as request:
                    if audited_startup and not os.path.samestat(
                        os.stat(command()), os.stat(f"/proc/{request.child_pid}/exe")
                    ):
                        raise Refusal("runtime-executable-unverified")
                    print(json.dumps(request.endpoint), flush=True)
                    while request.alive():
                        if select.select([sys.stdin], [], [], 0.1)[0] and not os.read(
                            0, 4096
                        ):
                            break
            except ValueError as error:
                if (
                    audited_startup
                    and isinstance(error, namespace["HistorySourceError"])
                    and error.category == "cleanup-failed"
                ):
                    raise Refusal("cleanup-failed") from None
                raise
            if exit_info != {"code": 0, "forced": False}:
                raise Refusal("cleanup-failed")
    return 0


class _Exports:
    """One demand-driven export helper, scoped inside an existing Reader lease."""

    def __init__(self, box, reader, data):
        self.box, self.reader = box, reader
        self.workspace = data["id"]
        self.version = data["opencode_version"]
        self.directory = box.container_project(data)
        self.endpoint = {key: reader.connection[key] for key in ("url", "password")}
        self.child = self.errors = self.error_file = None
        self.buffer = bytearray()
        self.sequence = 0
        self.failed = False
        self._host_version_proof = None

    def check_host_version(self, path, executable, release, env, remaining, admission):
        proof = self._host_version_proof
        fence = self.box.history_recovery.FENCE.get()
        if admission is None or fence is None:
            if proof is not None:
                raise Refusal("host-database-probe")
            _probe_host_version(self.box, executable, release, env, remaining)
            return

        # Admission is supplied by the host launcher, not by the remote worker,
        # a binary pathname, or an earlier runtime enrollment version probe.
        safeguard = self.box.runtime_safeguard
        if (
            type(admission) is not safeguard.Admission
            or admission is not safeguard.current()
            or type(admission.host) is not safeguard.HostBinary
            or admission.path != path
            or fence[0] != path
            or CURRENT.get() is not self.reader
        ):
            raise Refusal("host-database-probe")
        if release != self.version or release != admission.record.version:
            raise Refusal("unsupported-version")
        host = admission.host
        if (
            host.digest != admission.record.digest
            or host.digest != fence[1].runtime_digest
            or host.digest != self.reader._runtime_digest
            or host.command(self.box) != executable
        ):
            raise Refusal("host-database-probe")
        selector = (host.fd, host.identity, host.digest)
        if proof is not None:
            _budget(remaining, 10)
            admitted, pinned, identity, version, fenced_env = proof
            if release != version:
                raise Refusal("unsupported-version")
            if (
                admission is not admitted
                or host is not pinned
                or selector != identity
                or env != fenced_env
            ):
                raise Refusal("host-database-probe")
            return
        _probe_host_version(self.box, executable, release, env, remaining)
        if host.command(self.box) != executable or admission.host is not host:
            raise Refusal("host-database-probe")
        self._host_version_proof = (admission, host, selector, release, dict(env))

    def fail(self, category):
        self.failed = True
        return _boxed(self.box, category)

    def deadline(self, maximum):
        return time.monotonic() + _budget(self.reader.remaining, maximum)

    def write(self, payload, deadline):
        descriptor = self.child.stdin.fileno()
        offset = 0
        while offset < len(payload):
            timeout = min(
                deadline - time.monotonic(), _budget(self.reader.remaining, 5)
            )
            if timeout <= 0:
                raise self.fail("deadline")
            if select.select([], [descriptor], [], min(0.1, timeout))[1]:
                try:
                    written = os.write(descriptor, payload[offset : offset + 4096])
                    if written <= 0:
                        raise self.fail("history-command")
                    offset += written
                except BlockingIOError:
                    continue

    def read(self, size, deadline, *, line=False):
        while True:
            timeout = min(
                deadline - time.monotonic(), _budget(self.reader.remaining, 180)
            )
            if timeout <= 0:
                raise self.fail("deadline")
            if line:
                end = self.buffer.find(b"\n")
                if end >= 0:
                    if end >= size:
                        raise self.fail("history-response")
                    value = bytes(self.buffer[:end])
                    del self.buffer[: end + 1]
                    return value
                if len(self.buffer) >= size:
                    raise self.fail("history-response")
            elif len(self.buffer) >= size:
                value = bytes(self.buffer[:size])
                del self.buffer[:size]
                return value
            if select.select([self.child.stdout], [], [], min(0.1, timeout))[0]:
                try:
                    chunk = os.read(
                        self.child.stdout.fileno(), min(65536, size - len(self.buffer))
                    )
                except BlockingIOError:
                    continue
                if not chunk:
                    raise self.fail("history-command")
                self.buffer.extend(chunk)

    def start(self):
        bridge = self.box.opencode_v2_io
        command = self.reader.command(
            [
                "python3",
                "-I",
                "-S",
                "-c",
                (self.box.PACKAGE / "opencode_v2_io.py").read_text(),
                "history-worker",
                self.box.CONTAINER_OPENCODE,
            ]
        )
        self.errors = self.box.captured_output(private=True)
        self.error_file = self.errors.__enter__()
        deadline = self.deadline(45)
        with self.box.history_recovery.admit():
            self.child = subprocess.Popen(
                command,
                env=command.environment,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=self.error_file,
                start_new_session=True,
                **getattr(command, "engine_spawn_options", {}),
            )
        os.set_blocking(self.child.stdin.fileno(), False)
        os.set_blocking(self.child.stdout.fileno(), False)
        payload = (
            json.dumps(
                {
                    "endpoint": self.endpoint,
                    "directory": self.directory,
                    "timeout": _budget(
                        self.reader.remaining, bridge.HISTORY_WORKER_TIMEOUT
                    ),
                }
            )
            + "\n"
        ).encode()
        if len(payload) > bridge.HISTORY_WORKER_CONTROL:
            raise self.fail("history-command")
        # Admission covers each bounded write, not the subsequent history read.
        wire = getattr(command, "stdin_prefix", b"") + payload
        with self.box.history_recovery.admit():
            self.write(wire, min(deadline, time.monotonic() + 10))
        if _json(self.read(4096, deadline, line=True), "history-response") != {
            "protocol": bridge.HISTORY_WORKER_PROTOCOL
        }:
            raise self.fail("history-response")

    def run(self, data, action, settings):
        bridge = self.box.opencode_v2_io
        live = self.box.workspace_service.live_connection()
        if (
            self.failed
            or CURRENT.get() is not self.reader
            or data.get("id") != self.workspace
            or data.get("opencode_version") != self.version
            or self.box.container_project(data) != self.directory
            or self.reader.child is None
            or self.reader.child.poll() is not None
            or live is None
            or live.get("workspace") != self.workspace
            or {key: live.get(key) for key in ("url", "password")} != self.endpoint
            or action not in ("sessions", "export")
            or set(settings)
            != (
                set()
                if action != "export"
                else {"session", "idle"}
                if settings.get("idle") is True
                else {"session"}
            )
        ):
            raise self.fail("reader-source")
        try:
            if self.child is None:
                self.start()
            if (
                self.buffer
                or self.child.poll() is not None
                or select.select([self.child.stdout], [], [], 0)[0]
            ):
                raise self.fail("history-response")
            self.sequence += 1
            packet = {"id": self.sequence, "action": action, **settings}
            payload = (json.dumps(packet) + "\n").encode()
            if len(payload) > bridge.HISTORY_WORKER_CONTROL:
                raise self.fail("history-command")
            deadline = self.deadline(bridge.HISTORY_WORKER_ACTION_TIMEOUT)
            with self.box.history_recovery.admit():
                self.write(payload, min(deadline, time.monotonic() + 5))
            response = _json(self.read(4096, deadline, line=True), "history-response")
            if (
                not isinstance(response, dict)
                or type(response.get("id")) is not int
                or response["id"] != self.sequence
            ):
                raise self.fail("history-response")
            if set(response) == {"id", "error"}:
                reason = response["error"]
                if not isinstance(reason, str) or reason not in bridge.FIXED_MESSAGES:
                    raise self.fail("history-response")
                self.failed = (
                    reason not in bridge.PENDING_MESSAGES and reason != bridge.OVERSIZED
                )
                return subprocess.CompletedProcess([], 2, "", bridge.MARKER + reason)
            limit = bridge.history_worker_payload_limit(action)
            if (
                set(response) != {"id", "size"}
                or type(response["size"]) is not int
                or not 0
                < response["size"]
                <= (
                    max(limit, bridge.HISTORY_WORKER_PAYLOAD)
                    if action == "export"
                    else limit
                )
            ):
                raise self.fail("history-response")
            if response["size"] > limit:
                # Read past the body in small pieces so the next reply lines up.
                left = response["size"]
                while left:
                    left -= len(self.read(min(65536, left), deadline))
                return subprocess.CompletedProcess(
                    [], 2, "", bridge.MARKER + bridge.OVERSIZED
                )
            value = self.read(response["size"], deadline).decode("utf-8")
            if time.monotonic() >= deadline:
                raise self.fail("deadline")
            _budget(self.reader.remaining, bridge.HISTORY_WORKER_ACTION_TIMEOUT)
            return subprocess.CompletedProcess([], 0, value, "")
        except Refusal as error:
            raise self.fail(error.category) from None
        except (
            self.box.history_recovery.RecoveryError,
            self.box.workspace_control.ControlError,
        ):
            self.failed = True
            raise
        except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
            raise self.fail("history-response") from None

    def close(self):
        failed, interruption = False, None

        def caught(error):
            nonlocal failed, interruption
            failed = True
            if interruption is None and isinstance(
                error, (KeyboardInterrupt, SystemExit)
            ):
                interruption = error

        if self.child is not None:
            try:
                failed = (
                    bool(self.buffer)
                    or self.child.poll() is not None
                    or bool(select.select([self.child.stdout], [], [], 0)[0])
                )
            except BaseException as error:
                caught(error)
            try:
                self.child.stdin.close()
            except OSError:
                pass
            except BaseException as error:
                caught(error)
            try:
                failed = self.child.wait(timeout=10) != 0 or failed
            except BaseException as error:
                caught(error)
                try:
                    os.killpg(self.child.pid, signal.SIGKILL)
                except OSError:
                    pass
                except BaseException as error:
                    caught(error)
                try:
                    self.child.wait(timeout=5)
                except BaseException as error:
                    caught(error)
            try:
                # Waiting can itself make delayed trailing output readable.
                # A reaped helper must leave exact EOF, not another reply.
                if self.buffer or os.read(self.child.stdout.fileno(), 1):
                    failed = True
            except BaseException as error:
                caught(error)
            try:
                self.child.stdout.close()
            except BaseException as error:
                caught(error)
            self.child = None
        if self.error_file is not None:
            try:
                self.errors.__exit__(None, None, None)
            except BaseException as error:
                caught(error)
            self.error_file = None
        if interruption is not None:
            if isinstance(interruption, SystemExit) and interruption.code in (None, 0):
                interruption.code = 1
            raise interruption
        if failed:
            raise self.fail("history-cleanup")


@contextlib.contextmanager
def export_pass(box, data):
    """Amortize transport only for the already fenced post-stop Reader."""
    reader = CURRENT.get()
    if reader is None:
        yield
        return
    if EXPORTS.get() is not None or data.get("id") != reader.data["id"]:
        raise _boxed(box, "reader-reuse")
    if reader.connection is None:
        raise _boxed(box, "reader-source")
    stream = _Exports(box, reader, data)
    token = EXPORTS.set(stream)
    original = None
    try:
        yield
    except BaseException as error:
        original = error
        raise
    finally:
        EXPORTS.reset(token)
        stream._host_version_proof = None
        try:
            stream.close()
        except BaseException as cleanup:
            if original is None:
                cleanup.history_source_cleanup_failed = True
                raise
            if isinstance(original, SystemExit) and original.code in (None, 0):
                original.code = 1
            if isinstance(cleanup, (KeyboardInterrupt, SystemExit)):
                cleanup.history_source_cleanup_failed = True
                if isinstance(cleanup, SystemExit) and cleanup.code in (None, 0):
                    cleanup.code = 1
                raise
            # Keep the original error/interruption authoritative, but never
            # silently turn uncertain helper cleanup into an apparent success.
            original.history_source_cleanup_failed = True
            if __package__:
                from . import lifecycle_output, startup_output
            else:
                import lifecycle_output
                import startup_output
            message = (
                "History export helper cleanup unverified. "
                "Container data retained; retry with 'oc-box sync'."
            )
            if lifecycle_output.concise():
                lifecycle_output.fixed_detail("warn", message)
            else:
                with contextlib.suppress(OSError, ValueError):
                    startup_output.line(f"oc-box: {message}", file=sys.stderr)
        else:
            if original is None and stream.failed:
                raise stream.fail("history-command")


class Reader:
    """One unregistered private native lease; never retry the same instance."""

    def __init__(
        self,
        box,
        data,
        *,
        remaining,
        runtime_digest=None,
        runtime_layout="npm-global",
        engine_env=None,
        audited_host=None,
    ):
        self.box, self.data, self.remaining = box, dict(data), remaining
        self._runtime_digest = runtime_digest
        self._runtime_layout = runtime_layout
        self._engine_env = None if engine_env is None else dict(engine_env)
        self.audited_startup = audited_host is not None
        self.audited_host = audited_host
        self.child = self.errors = self.error_file = None
        self.connection = None
        self.tokens = []
        self.started = False

    def command(self, arguments):
        if self.connection is None:
            raise _boxed(self.box, "reader-ended")
        args = list(arguments)
        if self.connection is not None:
            if args and args[0] == self.box.CONTAINER_OPENCODE:
                if any(
                    value in args for value in ("--standalone", "serve", "service")
                ) or any(value.startswith("--server=") for value in args):
                    raise _boxed(self.box, "client-command")
                if "--server" not in args:
                    args.extend(["--server", self.connection["url"]])
                elif args.count("--server") != 1 or args[
                    args.index("--server") + 1 : args.index("--server") + 2
                ] != [self.connection["url"]]:
                    raise _boxed(self.box, "client-command")
                if args not in (
                    [
                        self.box.CONTAINER_OPENCODE,
                        "api",
                        "get",
                        "/api/session/active",
                        "--server",
                        self.connection["url"],
                    ],
                    [
                        self.box.CONTAINER_OPENCODE,
                        "api",
                        "get",
                        "/api/experimental/job",
                        "--server",
                        self.connection["url"],
                    ],
                    [
                        self.box.CONTAINER_OPENCODE,
                        "session",
                        "list",
                        "--server",
                        self.connection["url"],
                    ],
                ):
                    raise _boxed(self.box, "client-command")
            elif not (
                (
                    len(args) == 5
                    and args[:2] == ["python3", "-c"]
                    and args[2] == (self.box.PACKAGE / "opencode_v2_io.py").read_text()
                    and args[3] in ("sessions", "export")
                    and args[4] == self.box.CONTAINER_OPENCODE
                )
                or (
                    len(args) == 7
                    and args[:4] == ["python3", "-I", "-S", "-c"]
                    and args[4] == (self.box.PACKAGE / "opencode_v2_io.py").read_text()
                    and args[5] == "history-worker"
                    and args[6] == self.box.CONTAINER_OPENCODE
                )
                or (
                    self.audited_host is None
                    and not self.audited_startup
                    and self._runtime_digest is None
                    and len(args) == 6
                    and args[:5] == ["python3", "-I", "-S", "-B", "-c"]
                    and args[5]
                    in (self._live_worker_bootstrap(), self._live_worker_script())
                )
            ):
                raise _boxed(self.box, "client-command")
        inner_prefix = b""
        if (
            len(args) == 6
            and args[:5] == ["python3", "-I", "-S", "-B", "-c"]
            and args[5] in (self._live_worker_bootstrap(), self._live_worker_script())
        ):
            args[-1] = self._live_worker_bootstrap()
            inner_prefix = _encode_bootstrap_script(self._live_worker_script())
        return self._helper_command("command", args, inner_stdin_prefix=inner_prefix)

    def _live_worker_script(self):
        if __package__:
            from . import live_history_sync
        else:
            import live_history_sync
        return live_history_sync.WORKER_SCRIPT

    def _live_worker_bootstrap(self):
        if __package__:
            from . import live_history_sync
        else:
            import live_history_sync
        return live_history_sync.STDIN_BOOTSTRAP

    def _container_command(self, arguments):
        # Lease and worker spawns bypass box.run, so build the same engine-bound
        # command here for those spawns and for the fenced one-shot clients.
        if self._engine_env is None:
            env = self.box.maintenance_host_env()
            command = ["podman"]
        else:
            env = self._engine_env.copy()
            command = ["podman", "--remote=false"]
        command.extend(["exec", "-i", "--workdir", "/"])
        if self.connection is not None:
            env = {**env, "OPENCODE_PASSWORD": self.connection["password"]}
            command.extend(["--env", "OPENCODE_PASSWORD"])
        # env -i removes create-time secrets; only our ephemeral control token
        # is reintroduced by name, never in argv or saved config.
        clean = ["/usr/bin/env", "-i", "PATH=" + PATH, "LANG=C.UTF-8"]
        if self.connection is not None:
            # Read the exec-injected token before resetting the environment,
            # with Python's environment/site hooks disabled, then pass it in memory.
            bootstrap = "import os,sys; p=os.environ['OPENCODE_PASSWORD']; e={'PATH':sys.argv[1],'LANG':'C.UTF-8','OPENCODE_PASSWORD':p}; os.execvpe(sys.argv[2],sys.argv[2:],e)"
            prefix = ["/usr/bin/python3", "-I", "-S", "-B", "-c", bootstrap, PATH]
        else:
            prefix = clean
        command.extend([self.data["container"], *prefix, *arguments])
        return self.box.ContainerCommand(command, env)

    def _helper_command(self, action, arguments, *, inner_stdin_prefix=b""):
        source_bytes = (self.box.PACKAGE / "history_reader.py").read_bytes()
        command = [
            "/usr/bin/python3",
            "-I",
            "-S",
            "-B",
            "-c",
            _STDIN_BOOTSTRAP,
            action,
            self.data["home"],
            *arguments,
        ]
        if self.audited_startup:
            audited = audited_disconnect(self.data.get("opencode_version"))
            if (
                audited is None
                or self.box.CONTAINER_OPENCODE != "/opt/oc-box/runtime/bin/opencode"
            ):
                raise Refusal("runtime-executable-unverified")
            # Ordinary npm may install a symlink without the guarded layout;
            # the remote lease hashes and executes the descriptor it opened.
            if action == "command":
                command.insert(len(command) - len(arguments), audited[3])
        elif self._runtime_digest is not None:
            # Host-only import. The unchanged, isolated guard replaces the
            # native path with its verified descriptor before the Reader can
            # execute a version probe, server, or subsequent export helper.
            if __package__:
                from . import runtime_safeguard
            else:
                import runtime_safeguard
            if (
                type(self._runtime_digest) is not str
                or re.fullmatch(r"[a-f0-9]{64}", self._runtime_digest) is None
                or self._runtime_layout not in ("npm-global", "digest-slot")
                or self.box.CONTAINER_OPENCODE
                != runtime_safeguard.PREFIX + "/bin/opencode"
                or self.box.CONTAINER_OPENCODE not in arguments
            ):
                raise Refusal("runtime-executable-unverified")
            # The command action may itself invoke a second launcher-authored
            # Python bridge. Pin both levels, not just the first interpreter.
            command[-len(arguments) :] = runtime_safeguard.private_python(arguments)
            command = runtime_safeguard.bound_command(
                command, self._runtime_digest, layout=self._runtime_layout
            )
        result = self._container_command(command)
        result.stdin_prefix = _encode_bootstrap_script(source_bytes) + bytes(
            inner_stdin_prefix or b""
        )
        return result

    def _startup_category(self):
        self.error_file.seek(0)
        lines = (
            self.error_file.read(MAX_CONTROL)
            .decode("utf-8", errors="replace")
            .splitlines()
        )
        return next(
            (
                line[len(MARKER) :]
                for line in reversed(lines)
                if line.startswith(MARKER) and line[len(MARKER) :] in GUARD_CATEGORIES
            ),
            "runtime-executable-unverified"
            if (self._runtime_digest is not None or self.audited_startup)
            and self.child.returncode == 126
            else "startup-failed",
        )

    def _closed_startup(self, deadline):
        # A guard can refuse before the Reader consumes its startup payload.
        # EOF and EPIPE can both precede the observable terminal status.
        timeout = min(_budget(self.remaining, 1), deadline - time.monotonic())
        if timeout <= 0:
            raise Refusal("startup-timeout")
        try:
            self.child.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            raise Refusal("startup-failed") from None
        raise Refusal(self._startup_category()) from None

    def _write_payload(self, payload, deadline):
        descriptor = self.child.stdin.fileno()
        os.set_blocking(descriptor, False)
        offset = 0
        while offset < len(payload):
            budget = min(_budget(self.remaining, 45), deadline - time.monotonic())
            if budget <= 0:
                raise Refusal("startup-timeout")
            if not select.select([], [descriptor], [], min(0.1, budget))[1]:
                continue
            try:
                written = os.write(descriptor, payload[offset : offset + 4096])
            except BrokenPipeError:
                self._closed_startup(deadline)
            except BlockingIOError:
                continue
            if written <= 0:
                raise Refusal("startup-failed")
            offset += written

    def __enter__(self):
        # Host-only imports must stay here: the remote __main__ is stdlib-only.
        if __package__:
            from . import workspace_service, history_recovery
        else:
            import workspace_service
            import history_recovery

        if self.started or CURRENT.get() is not None:
            raise _boxed(self.box, "reader-reuse")
        try:
            self.started = True
            if snapshot_profile(self.data.get("opencode_version")) is None:
                raise Refusal("unsupported-version")
            if (
                not isinstance(self.data.get("container"), str)
                or not re.fullmatch(r"[a-f0-9]{64}", self.data["container"])
                or not isinstance(self.data.get("home"), str)
                or not self.data["home"].startswith("/")
            ):
                raise Refusal("reader-source")
            bridge_source = (self.box.PACKAGE / "opencode_v2_io.py").read_text()
            if self.audited_startup:
                audited = audited_disconnect(self.data.get("opencode_version"))
                if (
                    audited is None
                    or getattr(self.audited_host, "digest", None) != audited[0]
                ):
                    raise Refusal("runtime-executable-unverified")
                if __package__:
                    from .web_named_native_profile import named_native_worker_source
                else:
                    from web_named_native_profile import named_native_worker_source
                bridge_source = named_native_worker_source(bridge_source)
            deadline = time.monotonic() + _budget(self.remaining, 45)
            command = self._helper_command("lease", [self.box.CONTAINER_OPENCODE])
            self.errors = self.box.captured_output(private=True)
            self.error_file = self.errors.__enter__()
            with history_recovery.admit():
                self.child = subprocess.Popen(
                    command,
                    env=command.environment,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=self.error_file,
                    start_new_session=True,
                    **getattr(command, "engine_spawn_options", {}),
                )
            payload = (
                json.dumps(
                    {
                        "bridge": bridge_source,
                        "version": self.data["opencode_version"],
                        **(
                            {
                                "audited_startup": True,
                                "project": self.box.container_project(self.data),
                            }
                            if self.audited_startup
                            else {}
                        ),
                    }
                ).encode()
                + b"\n"
            )
            if len(payload) > MAX_PAYLOAD:
                raise Refusal("startup-payload")
            self._write_payload(
                getattr(command, "stdin_prefix", b"") + payload, deadline
            )
            output = bytearray()
            while b"\n" not in output:
                budget = min(_budget(self.remaining, 45), deadline - time.monotonic())
                if budget <= 0:
                    raise Refusal("startup-timeout")
                if self.child.poll() is not None:
                    raise Refusal(self._startup_category())
                if select.select([self.child.stdout], [], [], min(0.1, budget))[0]:
                    chunk = os.read(
                        self.child.stdout.fileno(), MAX_CONTROL + 1 - len(output)
                    )
                    if not chunk:
                        self._closed_startup(deadline)
                    output.extend(chunk)
                if len(output) > MAX_CONTROL:
                    raise Refusal("startup-response")
            line, trailing = output.split(b"\n", 1)
            if trailing.strip():
                raise Refusal("startup-response")
            endpoint = workspace_service.validate_endpoint(
                _json(line, "startup-response")
            )
            self.connection = {
                "url": endpoint["url"],
                "password": endpoint["password"],
                "workspace": self.data["id"],
            }
            self.tokens.append(
                (
                    workspace_service.CONNECTION,
                    workspace_service.CONNECTION.set(self.connection),
                )
            )
            self.tokens.append((CURRENT, CURRENT.set(self)))
            self.assert_idle()
            return self
        except BaseException as error:
            with contextlib.suppress(self.box.BoxError):
                self.shutdown()
            if isinstance(
                error,
                (
                    KeyboardInterrupt,
                    SystemExit,
                    history_recovery.RecoveryError,
                    history_recovery.workspace_control.ControlError,
                ),
            ):
                raise
            category = (
                error.category if isinstance(error, Refusal) else "startup-failed"
            )
            raise _boxed_after(self.box, category, error) from None

    def assert_idle(self):
        """Explicit authenticated foreground query; never inspect historical jobs."""
        try:
            if self.connection is None or self.child.poll() is not None:
                raise Refusal("reader-ended")
            # The lease has exactly one control record and no streaming output.
            if select.select([self.child.stdout], [], [], 0)[0]:
                raise Refusal("startup-response")
            result = self.box.run(
                self.command(
                    [
                        self.box.CONTAINER_OPENCODE,
                        "api",
                        "get",
                        "/api/session/active",
                        "--server",
                        self.connection["url"],
                    ],
                ),
                capture=True,
                private=True,
                timeout=_budget(self.remaining, 15),
            )
            _budget(self.remaining, 15)
            response = _json(result.stdout, "active-query")
            if not isinstance(response, dict) or not isinstance(
                response.get("data"), dict
            ):
                raise Refusal("active-response")
            if response["data"]:
                raise Refusal("foreground-active")
        except Refusal as error:
            raise _boxed(self.box, error.category) from None
        except (
            OSError,
            ValueError,
            subprocess.SubprocessError,
            self.box.BoxError,
        ) as error:
            raise _boxed_after(self.box, "active-query", error) from None

    def shutdown(self):
        # Cleanup has its own finite allowance even after the caller's deadline.
        # Killing the wrapper is not proof of container stop; the caller owns it.
        try:
            if self.child is not None:
                try:
                    if self.child.stdin:
                        # A remote refusal can close its input before we do.
                        # A broken control pipe must not skip reaping.
                        with contextlib.suppress(OSError):
                            self.child.stdin.close()
                    try:
                        code = self.child.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        try:
                            os.killpg(self.child.pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                        self.child.wait(timeout=5)
                        raise _boxed(self.box, "cleanup-failed") from None
                    if code != 0:
                        raise _boxed(self.box, "cleanup-failed")
                    if self.audited_startup and (
                        not select.select([self.child.stdout], [], [], 0)[0]
                        or os.read(self.child.stdout.fileno(), 1) != b""
                    ):
                        raise _boxed(self.box, "cleanup-failed")
                finally:
                    if self.child.stdout:
                        self.child.stdout.close()
                    self.child = None
        except (OSError, subprocess.SubprocessError):
            raise _boxed(self.box, "cleanup-failed") from None
        finally:
            for variable, token in reversed(self.tokens):
                variable.reset(token)
            self.tokens.clear()
            self.connection = None
            if self.error_file is not None:
                self.errors.__exit__(None, None, None)
                self.error_file = None

    def __exit__(self, kind, value, traceback):
        if kind is not None:
            self._shutdown_preserving(value)
            return
        try:
            self.assert_idle()
        except BaseException as error:
            self._shutdown_preserving(error)
            raise
        self.shutdown()

    def _shutdown_preserving(self, original):
        try:
            self.shutdown()
        except self.box.BoxError:
            # Keep the original refusal or interrupt, but never present an
            # unacknowledged Reader shutdown as an ordinary pending export.
            original.history_source_cleanup_failed = True
        except BaseException as cleanup:
            cleanup.history_source_cleanup_failed = True
            raise


if __name__ == "__main__":
    try:
        sys.exit(_remote(sys.argv[1:]))
    except Refusal as error:
        category = (
            error.category if error.category in GUARD_CATEGORIES else "startup-failed"
        )
        print(MARKER + category, file=sys.stderr)
        sys.exit(2)
    except Exception:
        print(MARKER + "startup-failed", file=sys.stderr)
        sys.exit(1)
