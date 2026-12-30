"""Synthetic SQLite/pipe tests only; no native executables or container services."""

import ast
import contextlib
from dataclasses import replace
import io
import json
import os
from pathlib import Path
import signal
import shutil
import sqlite3
import subprocess
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from oc_box import history_reader as reader, oc_box as launcher
from oc_box import (
    history_recovery,
    native_runtime_guard,
    opencode_v2_io as bridge,
    runtime_safeguard,
    workspace_control,
    workspace_service,
)


SCHEMA = "CREATE TABLE schedule (id TEXT PRIMARY KEY, session_id TEXT, status TEXT, last_message_id TEXT)"
# Independent fixtures from native 2.3.0 schedule/sql.ts plus its migrations,
# and native 2.3.2 automation/sql.ts plus the event_position migration.
SCHEDULE_SCHEMA = """CREATE TABLE schedule (
id TEXT PRIMARY KEY, session_id TEXT, name TEXT, action TEXT NOT NULL,
"check" TEXT, "when" TEXT NOT NULL, tz TEXT NOT NULL,
status TEXT NOT NULL DEFAULT 'active', next_due_at INTEGER, ends_at INTEGER,
remaining_runs INTEGER, run_count INTEGER NOT NULL DEFAULT 0,
checks INTEGER NOT NULL DEFAULT 0, failures INTEGER NOT NULL DEFAULT 0,
last_fired_at INTEGER, last_message_id TEXT, last_outcome TEXT, retry_at INTEGER,
state TEXT, time_created INTEGER NOT NULL, time_updated INTEGER NOT NULL)"""
AUTOMATION_SCHEMA = """CREATE TABLE automation (
id TEXT PRIMARY KEY, project_id TEXT NOT NULL, session_id TEXT,
directory TEXT NOT NULL, name TEXT NOT NULL, "trigger" TEXT NOT NULL,
tz TEXT NOT NULL, action TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'active',
next_due_at INTEGER, expires_at INTEGER, run_count INTEGER NOT NULL DEFAULT 0,
failures INTEGER NOT NULL DEFAULT 0, last_run_at INTEGER, last_message_id TEXT,
last_outcome TEXT, last_output TEXT, retry_at INTEGER, state TEXT,
event_position TEXT, time_created INTEGER NOT NULL, time_updated INTEGER NOT NULL)"""
JOB_SCHEMA = """CREATE TABLE job (
notification_id TEXT PRIMARY KEY, id TEXT NOT NULL, session_id TEXT NOT NULL,
child_session_id TEXT, kind TEXT NOT NULL, title TEXT, status TEXT NOT NULL,
output TEXT, error TEXT, recovery TEXT NOT NULL,
time_created INTEGER NOT NULL, time_updated INTEGER NOT NULL)"""
KV_SCHEMA = """CREATE TABLE kv (
key TEXT PRIMARY KEY, value TEXT NOT NULL,
time_created INTEGER NOT NULL, time_updated INTEGER NOT NULL)"""
ENDPOINT = {"url": "http://127.0.0.1:23456", "password": "synthetic_" + "x" * 32}
STABLE_23_VERSIONS = ("2.3.0", "2.3.1", "2.3.2", "2.3.47", "2.3.9999")
STABLE_24_VERSIONS = ("2.4.0", "2.4.1", "2.4.2", "2.4.3", "2.4.9999")
STABLE_25_VERSIONS = ("2.5.0", "2.5.1", "2.5.9999")
STABLE_2X_VERSIONS = ("2.6.0", "2.6.1", "2.10.0", "2.99.9999")
FENCED_24_PLUS_FLAGS = (
    "-machines,-sqlite_fts,-full_codemode,-codemode_repl,"
    "-artifacts,-console_watches,-home_memory,-project_overlay,-env_secrets,"
    "-media_blob,-session_asset,-codemode_agents,-codemode_shell_timeout,"
    "-subagent_join,-compaction_jobs,-idle_compaction"
)
WORKSPACE_SCHEMA = """CREATE TABLE workspace (
id TEXT PRIMARY KEY, provider TEXT NOT NULL, binding TEXT,
created_at INTEGER NOT NULL, last_used_at INTEGER NOT NULL)"""
ARTIFACT_SCHEMA = """CREATE TABLE artifact (
id TEXT PRIMARY KEY, project_id TEXT NOT NULL, session_id TEXT,
directory TEXT NOT NULL, provider TEXT NOT NULL, title TEXT NOT NULL,
entry TEXT NOT NULL, url TEXT NOT NULL, visibility TEXT, destination TEXT,
manifest TEXT NOT NULL, receipt TEXT,
time_created INTEGER NOT NULL, time_updated INTEGER NOT NULL)"""
CODEMODE_REPL_SESSION_SCHEMA = """CREATE TABLE codemode_repl_session (
session_id TEXT PRIMARY KEY, visible_seq INTEGER NOT NULL,
root_blob BLOB NOT NULL, bytes INTEGER NOT NULL, metadata TEXT,
time_updated INTEGER NOT NULL)"""
CODEMODE_REPL_BLOB_SCHEMA = """CREATE TABLE codemode_repl_blob (
hash TEXT PRIMARY KEY, bytes INTEGER NOT NULL, data BLOB NOT NULL)"""
CODEMODE_REPL_BLOB_REF_SCHEMA = """CREATE TABLE codemode_repl_blob_ref (
session_id TEXT NOT NULL, hash TEXT NOT NULL,
PRIMARY KEY (session_id, hash))"""
# Native migration 20261228052453_tool_state.
TOOL_BLOB_SCHEMA = """CREATE TABLE `tool_blob` (
`hash` text PRIMARY KEY, `value` text NOT NULL)"""
TOOL_STATE_SCHEMA = """CREATE TABLE `tool_state` (
`session_id` text PRIMARY KEY, `model` text NOT NULL,
`epoch_start` integer NOT NULL, `baseline` text NOT NULL, `changes` text NOT NULL,
CONSTRAINT `fk_tool_state_session_id_session_v2_id_fk` FOREIGN KEY (`session_id`)
REFERENCES `session_v2`(`id`) ON DELETE CASCADE)"""
DATA = {
    "id": "synthetic-workspace",
    "container": "a" * 64,
    "home": "/home/example",
    "opencode_version": "2.2.6",
}


class BoxError(RuntimeError):
    pass


class ContainerCommand(list):
    def __init__(self, arguments, environment):
        super().__init__(arguments)
        self.environment = environment


class RecordingInput:
    def __init__(self):
        self.stream = tempfile.TemporaryFile()

    def fileno(self):
        return self.stream.fileno()

    @property
    def closed(self):
        return self.stream.closed

    def close(self):
        if self.closed:
            return
        self.stream.seek(0)
        self.saved = self.stream.read()
        self.stream.close()


class FakeChild:
    """Public readiness bytes through a real local pipe, not a native process."""

    def __init__(self, readiness=None, *, status=None, waits=()):
        incoming, outgoing = os.pipe()
        self.stdout = os.fdopen(incoming, "rb", buffering=0)
        self.outgoing = outgoing
        self.stdin = RecordingInput()
        self.pid = 987654
        self.status = status
        self.waits = list(waits)
        self.timeouts = []
        os.write(
            outgoing,
            readiness
            if readiness is not None
            else json.dumps(ENDPOINT).encode() + b"\n",
        )

    def poll(self):
        return self.status

    def wait(self, *, timeout):
        self.timeouts.append(timeout)
        value = 0
        if self.waits:
            value = self.waits.pop(0)
            if isinstance(value, BaseException):
                raise value
        self.status = value
        if self.outgoing is not None:
            os.close(self.outgoing)
            self.outgoing = None
        return value

    def dispose(self):
        if self.outgoing is not None:
            os.close(self.outgoing)
            self.outgoing = None
        if not self.stdout.closed:
            self.stdout.close()
        if not self.stdin.closed:
            self.stdin.close()


def fake_box():
    captures = []

    @contextlib.contextmanager
    def captured_output(*, private=False):
        captures.append(private)
        with io.BytesIO() as stream:
            yield stream

    result = SimpleNamespace(
        BoxError=BoxError,
        ContainerCommand=ContainerCommand,
        PACKAGE=Path(reader.__file__).parent,
        CONTAINER_OPENCODE="/opt/oc-box/runtime/bin/opencode",
        maintenance_host_env=Mock(
            return_value={"HOME": "/home/example", "PATH": "/usr/bin"}
        ),
        captured_output=captured_output,
        captures=captures,
        host_command=Mock(side_effect=lambda data, *args: ["opencode", *args]),
        run=Mock(return_value=SimpleNamespace(stdout='{"data": {}}')),
    )
    result.run.side_effect = lambda command, **_kwargs: (
        SimpleNamespace(stdout="opencode v2.2.6\n")
        if command[1:] == ["--version"]
        else result.run.return_value
    )
    return result


class SchedulerGuardTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="history-reader-test-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.database = self.root / "synthetic.db"

    def create(self, schema=SCHEMA):
        with (
            contextlib.closing(sqlite3.connect(self.database)) as connection,
            connection,
        ):
            connection.execute(schema)

    def refusal(self, category, **options):
        with self.assertRaises(reader.Refusal) as raised:
            reader._check_database(self.database, **options)
        self.assertEqual(raised.exception.category, category)
        self.assertEqual(str(raised.exception), f"History reader refused ({category}).")

    def test_empty_known_table_is_read_only_without_side_files_or_transcript_queries(
        self,
    ):
        self.create()
        before = self.database.read_bytes()
        connect = sqlite3.connect
        queries = []

        def observed(*args, **kwargs):
            self.assertTrue(args[0].endswith("?mode=ro"))
            self.assertTrue(kwargs["uri"])
            result = connect(*args, **kwargs)
            result.set_trace_callback(queries.append)
            return result

        with patch.object(reader.sqlite3, "connect", side_effect=observed):
            reader._check_database(self.database)
        self.assertEqual(self.database.read_bytes(), before)
        self.assertEqual(list(self.root.iterdir()), [self.database])
        self.assertIn("PRAGMA trusted_schema=OFF", queries)
        self.assertIn("PRAGMA query_only=ON", queries)
        self.assertTrue(any("SELECT 1" in query for query in queries))
        self.assertFalse(
            any(
                "session_v2" in query
                or "message" in query
                and "table_info" not in query
                for query in queries
            )
        )

    def test_every_status_and_nonempty_last_message_refuse_without_row_edits(self):
        self.create()
        for status in (
            "active",
            "paused",
            "done",
            "error",
            "cancelled",
            "unknown",
            None,
        ):
            with self.subTest(status=status):
                with (
                    contextlib.closing(sqlite3.connect(self.database)) as connection,
                    connection,
                ):
                    connection.execute("DELETE FROM schedule")
                    connection.execute(
                        "INSERT INTO schedule VALUES (?, ?, ?, ?)",
                        ("private-id", "private-session", status, "private-message"),
                    )
                before = self.database.read_bytes()
                self.refusal("schedule-present")
                self.assertEqual(self.database.read_bytes(), before)

    def test_committed_wal_rows_are_not_hidden_by_immutable_reading(self):
        self.create()
        connection = sqlite3.connect(self.database)
        self.addCleanup(connection.close)
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute(
            "INSERT INTO schedule (id, status) VALUES ('private-id', 'done')"
        )
        connection.commit()
        self.assertTrue(Path(str(self.database) + "-wal").is_file())
        self.refusal("schedule-present")

    def test_missing_source_refuses_and_missing_destination_never_creates_file(self):
        self.refusal("database-missing")
        reader._check_database(self.database, allow_missing=True)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_unknown_schema_view_columns_types_and_primary_key_refuse(self):
        cases = (
            "CREATE TABLE unrelated (id TEXT)",
            "CREATE VIEW schedule AS SELECT 'id' AS id, 'session' AS session_id, 'done' AS status, NULL AS last_message_id",
            "CREATE TABLE schedule (id TEXT PRIMARY KEY, session_id TEXT, status TEXT)",
            "CREATE TABLE schedule (id TEXT PRIMARY KEY, session_id INTEGER, status TEXT, last_message_id TEXT)",
            "CREATE TABLE schedule (id TEXT, session_id TEXT, status TEXT, last_message_id TEXT)",
        )
        for schema in cases:
            with self.subTest(schema=schema):
                self.database.unlink(missing_ok=True)
                self.create(schema)
                self.refusal("schedule-schema")

    def test_final_symlink_directory_fifo_and_foreign_owner_refuse(self):
        real = self.root / "target.db"
        real.write_bytes(b"not a database")
        self.database.symlink_to(real)
        self.refusal("database-unsafe", allow_missing=True)
        self.database.unlink()
        self.database.mkdir()
        self.refusal("database-unsafe")
        self.database.rmdir()
        os.mkfifo(self.database)
        self.refusal("database-unsafe")
        self.database.unlink()
        self.create()
        with patch.object(reader.os, "getuid", return_value=os.getuid() + 1):
            self.refusal("database-unsafe")

    def test_malformed_database_has_only_fixed_category(self):
        self.database.write_bytes(b"private-sentinel-not-sqlite")
        self.refusal("database-invalid")

    def test_hardlinked_or_other_writable_database_is_not_a_recovery_source(self):
        self.create()
        link = self.root / "linked.db"
        os.link(self.database, link)
        self.refusal("database-unsafe")
        link.unlink()
        self.database.chmod(0o666)
        self.refusal("database-unsafe")


class JobMetadataGuardTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="history-job-metadata-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.home = self.root / "home"
        self.database = self.home / ".local/share/opencode/oc-box-v2.db"
        self.database.parent.mkdir(parents=True)
        with self.connect() as connection:
            for schema in (SCHEDULE_SCHEMA, JOB_SCHEMA, KV_SCHEMA):
                connection.execute(schema)

    @contextlib.contextmanager
    def connect(self):
        with (
            contextlib.closing(sqlite3.connect(self.database)) as connection,
            connection,
        ):
            yield connection

    def job(self, kind="subagent", **changes):
        recovery = (
            {
                "kind": "shell",
                "sessionID": "ses_parent",
                "shellID": "sh_synthetic",
                "command": "private-sentinel",
            }
            if kind == "shell"
            else {
                "kind": kind,
                "parentSessionID": "ses_parent",
                "childSessionID": "ses_child",
                "agent": "private-sentinel",
                "description": "private-sentinel",
            }
        )
        return {
            "notification_id": "msg_synthetic",
            "id": "sh_synthetic" if kind == "shell" else "ses_child",
            "session_id": "ses_parent",
            "child_session_id": None if kind == "shell" else "ses_child",
            "kind": kind,
            "title": "private-sentinel",
            "status": "running",
            "output": "private-sentinel",
            "error": "private-sentinel",
            "recovery": json.dumps(recovery),
            "time_created": 1,
            "time_updated": 2,
            **changes,
        }

    def store(self, job):
        with self.connect() as connection:
            connection.execute("DELETE FROM job")
            connection.execute(
                "INSERT INTO job ("
                + ",".join(job)
                + ") VALUES ("
                + ",".join("?" for _ in job)
                + ")",
                tuple(job.values()),
            )

    def refusal(self, category, *, version="2.3.0"):
        before = self.database.read_bytes()
        with self.assertRaises(reader.Refusal) as raised:
            reader._check_database(self.database, version=version)
        self.assertEqual(str(raised.exception), f"History reader refused ({category}).")
        self.assertNotIn("private-sentinel", str(raised.exception))
        self.assertEqual(self.database.read_bytes(), before)

    def test_series_profiles_and_default_scheduler_only_compatibility(self):
        self.assertEqual(
            reader.SNAPSHOT_JOB_KINDS,
            {
                "2.2": {"shell"},
                "2.3": {"shell", "subagent"},
                "2.4": {"shell", "subagent"},
                "2.5": {"shell", "subagent"},
                "2.x": {"shell", "subagent"},
            },
        )
        self.store(self.job("image"))
        for version in (None, "2.2.6", "2.2.7"):
            with self.subTest(version=version):
                reader._check_database(self.database, version=version)
        for version in STABLE_23_VERSIONS:
            with self.subTest(version=version):
                self.refusal("job-kind", version=version)
        for version in (
            "2.2.8",
            "2.6.0-beta.1",
            "2.6.0-rc.1",
            "2.6.0+local",
            "2.6.0+custom",
            "2.06.0",
            "2.6.01",
            "2.5.0-rc1",
            "2.5.0+local",
            "2.5.01",
            "2.3.01",
            "2.3.0+unknown",
            "2.3.0-dev",
            "3.0.0",
        ):
            with self.subTest(version=version):
                with patch.object(reader.sqlite3, "connect") as native_store:
                    with self.assertRaisesRegex(reader.Refusal, "unsupported-version"):
                        reader._check_database(self.database, version=version)
                native_store.assert_not_called()

    def test_strict_scheduler_layouts_refuse_rows_and_unknown_shapes_before_native(
        self,
    ):
        def layout(*schemas):
            with self.connect() as connection:
                for table in ("schedule", "automation"):
                    found = connection.execute(
                        "SELECT type FROM sqlite_master WHERE name = ?", (table,)
                    ).fetchone()
                    if found:
                        connection.execute(
                            "DROP "
                            + ("VIEW" if found[0] == "view" else "TABLE")
                            + " "
                            + table
                        )
                for schema in schemas:
                    connection.execute(schema)

        for schema, versions in (
            (SCHEDULE_SCHEMA, ("2.3.0", "2.3.2", "2.3.9999")),
            (AUTOMATION_SCHEMA, ("2.3.1", "2.3.2", "2.3.9999")),
        ):
            layout(schema)
            for version in versions:
                with self.subTest(layout=schema.split("(")[0], version=version):
                    before = self.database.read_bytes()
                    reader._check_database(self.database, version=version)
                    self.assertEqual(self.database.read_bytes(), before)
            if schema == AUTOMATION_SCHEMA:
                self.assert_pre_native_refusal("schedule-schema", version="2.3.0")

        for table, schema in (
            ("schedule", SCHEDULE_SCHEMA),
            ("automation", AUTOMATION_SCHEMA),
        ):
            layout(schema)
            with contextlib.closing(sqlite3.connect(self.database)) as writer:
                writer.execute("PRAGMA journal_mode=WAL")
                writer.execute("PRAGMA wal_autocheckpoint=0")
                for index, status in enumerate(
                    (
                        "active",
                        "paused",
                        "done",
                        "completed",
                        "error",
                        "cancelled",
                        "expired",
                        "unknown",
                        "",
                        "DONE",
                        "Done",
                        "done ",
                        "done\0",
                        b"done",
                    )
                ):
                    with self.subTest(table=table, status=status):
                        row = {
                            "id": "synthetic-scheduler",
                            "session_id": "ses_parent",
                            "action": "private-sentinel",
                            "tz": "UTC",
                            "status": status,
                            "last_message_id": "msg_synthetic",
                            "time_created": 1,
                            "time_updated": 2,
                        }
                        row.update(
                            {"when": "private-sentinel"}
                            if table == "schedule"
                            else {
                                "project_id": "synthetic-project",
                                "directory": "/synthetic-project",
                                "name": "private-sentinel",
                                "trigger": "private-sentinel",
                            }
                        )
                        writer.execute("DELETE FROM " + table)
                        writer.execute(
                            "INSERT INTO "
                            + table
                            + " ("
                            + ",".join('"' + key + '"' for key in row)
                            + ") VALUES ("
                            + ",".join("?" for _ in row)
                            + ")",
                            tuple(row.values()),
                        )
                        writer.commit()
                        wal = Path(str(self.database) + "-wal")
                        self.assertTrue(wal.is_file())
                        before = (self.database.read_bytes(), wal.read_bytes())
                        version = (
                            "2.3.0"
                            if table == "schedule"
                            else ("2.3.2", "2.3.9999")[index % 2]
                        )
                        if table == "automation" and status == "done":
                            for admitted in ("2.3.1", "2.3.2", "2.3.9999"):
                                reader._check_database(self.database, version=admitted)
                            self.assert_pre_native_refusal(
                                "schedule-schema", version="2.3.0"
                            )
                        else:
                            self.refusal("schedule-present", version=version)
                            self.assert_pre_native_refusal(
                                "schedule-present", version=version
                            )
                        self.assertEqual(
                            (self.database.read_bytes(), wal.read_bytes()), before
                        )

        cases = [
            (),
            (SCHEMA,),
            ("CREATE VIEW schedule AS SELECT 1 AS id",),
            ("CREATE VIEW automation AS SELECT 1 AS id",),
            (SCHEDULE_SCHEMA, AUTOMATION_SCHEMA),
            (SCHEDULE_SCHEMA, "CREATE VIEW automation AS SELECT 1 AS id"),
            (AUTOMATION_SCHEMA.replace("event_position TEXT, ", ""),),
        ]
        for schema in (SCHEDULE_SCHEMA, AUTOMATION_SCHEMA):
            cases.extend(
                (changed,)
                for changed in (
                    schema.replace("state TEXT,", ""),
                    schema.replace("state TEXT", "state BLOB"),
                    schema.replace("action TEXT NOT NULL", "action TEXT"),
                    schema.replace("session_id TEXT,", "session_id TEXT NOT NULL,"),
                    schema.replace("id TEXT PRIMARY KEY", "id TEXT"),
                    schema.replace(
                        "time_updated INTEGER NOT NULL)",
                        "time_updated INTEGER NOT NULL, unknown TEXT)",
                    ),
                    schema.replace(
                        "state TEXT", "state TEXT GENERATED ALWAYS AS (status) VIRTUAL"
                    ),
                )
            )
        for index, schemas in enumerate(cases):
            with self.subTest(incompatible_layout=index):
                layout(*schemas)
                self.refusal("schedule-schema", version="2.3.9999")
                self.assert_pre_native_refusal("schedule-schema", version="2.3.9999")

    def test_automation_done_history_admission_mixed_types_and_bounds(self):
        self.assertEqual(reader.MAX_DONE_AUTOMATIONS, 10000)
        insert = (
            "INSERT INTO automation (id, project_id, session_id, directory, name, "
            '"trigger", tz, action, status, time_created, time_updated) '
            "VALUES (?, 'proj_1', 'ses_parent', '/p', 'done-history', '{}', 'UTC', "
            "'{}', ?, 1, 2)"
        )
        self.audited_250_database()
        with self.connect() as connection:
            connection.execute(insert, ("auto_done_main", "done"))
        with contextlib.closing(sqlite3.connect(self.database)) as writer:
            writer.execute("PRAGMA journal_mode=WAL")
            writer.execute("PRAGMA wal_autocheckpoint=0")
            writer.execute(insert, ("auto_done_wal", "done"))
            writer.commit()
            wal = Path(str(self.database) + "-wal")
            self.assertTrue(wal.is_file())
            before = (self.database.read_bytes(), wal.read_bytes())
            for version in (
                "2.3.1",
                "2.3.2",
                "2.3.9999",
                *STABLE_24_VERSIONS,
                *STABLE_25_VERSIONS,
            ):
                with self.subTest(admitted_version=version):
                    reader._check_database(self.database, version=version)
            reader._check_database(self.database, version="2.6.0", capability_2x=True)
            for version in ("2.4.1", "2.5.1"):
                box = fake_box()
                box.run.side_effect = lambda command, v=version, **_kw: SimpleNamespace(
                    stdout=v + "\n"
                    if command[1:] == ["--version"]
                    else str(self.database) + "\n"
                )
                with (
                    patch.object(reader, "_check_system_config"),
                    patch.dict(
                        os.environ, {"XDG_STATE_HOME": str(self.root / "host-state")}
                    ),
                ):
                    reader.assert_host_safe(
                        box,
                        None,
                        {**DATA, "opencode_version": version},
                        {"XDG_DATA_HOME": str(self.database.parent.parent)},
                        lambda: 5,
                    )
            self.assertEqual((self.database.read_bytes(), wal.read_bytes()), before)

            # Mixing any non-done row (including WAL-only) with done history refuses.
            for status in (
                "active",
                "paused",
                "cancelled",
                "unknown",
                "",
                "DONE",
                "Done",
                "done ",
                "done\0",
                b"done",
            ):
                with self.subTest(mixed_status=status):
                    writer.execute("DELETE FROM automation WHERE id = 'auto_mixed'")
                    writer.execute(insert, ("auto_mixed", status))
                    writer.commit()
                    snap = (self.database.read_bytes(), wal.read_bytes())
                    for version in ("2.3.2", "2.4.1", "2.5.1"):
                        self.refusal("schedule-present", version=version)
                    self.assert_pre_native_refusal("schedule-present", version="2.5.1")
                    self.assertEqual(
                        (self.database.read_bytes(), wal.read_bytes()), snap
                    )
            writer.execute("DELETE FROM automation WHERE id = 'auto_mixed'")
            writer.commit()
            reader._check_database(self.database, version="2.5.1")

        # Non-text storage classes (NULL, integer, real, blob) under the audited
        # TEXT NOT NULL schema refuse via typeof(status) = 'text'.
        for label, column_type, value in (
            ("null", "TEXT", None),
            ("integer", "INTEGER", 1),
            ("real", "REAL", 1.5),
            ("blob", "BLOB", b"done"),
        ):
            with self.subTest(crafted_type=label):
                self.database.unlink(missing_ok=True)
                for suffix in ("-wal", "-shm"):
                    self.database.with_name(self.database.name + suffix).unlink(
                        missing_ok=True
                    )
                with self.connect() as connection:
                    for schema in (SCHEDULE_SCHEMA, JOB_SCHEMA, KV_SCHEMA):
                        connection.execute(schema)
                self.audited_250_database()
                relaxed = AUTOMATION_SCHEMA.replace(
                    "status TEXT NOT NULL DEFAULT 'active'",
                    f"status {column_type}",
                )
                with self.connect() as connection:
                    connection.execute("DROP TABLE automation")
                    connection.execute(relaxed)
                    connection.execute(insert, ("auto_done", "done"))
                    connection.execute(insert, ("auto_bad", value))
                    connection.execute("PRAGMA writable_schema=ON")
                    connection.execute(
                        "UPDATE sqlite_master SET sql = ? WHERE type = 'table' AND name = 'automation'",
                        (AUTOMATION_SCHEMA,),
                    )
                with self.connect() as connection:
                    stored = connection.execute(
                        "SELECT typeof(status) FROM automation WHERE id = 'auto_bad'"
                    ).fetchone()
                    self.assertEqual(stored, (label,))
                for version in ("2.3.2", "2.4.1", "2.5.1"):
                    self.refusal("schedule-present", version=version)
                self.assert_pre_native_refusal("schedule-present", version="2.5.1")

        # Binary collation is enforced even if a column declares COLLATE NOCASE.
        with self.connect() as connection:
            connection.execute("DROP TABLE automation")
            connection.execute(
                AUTOMATION_SCHEMA.replace(
                    "status TEXT NOT NULL DEFAULT 'active'",
                    "status TEXT NOT NULL COLLATE NOCASE DEFAULT 'active'",
                )
            )
            connection.execute(insert, ("auto_nocase", "DONE"))
        self.refusal("schedule-present", version="2.5.1")
        self.assert_pre_native_refusal("schedule-present", version="2.5.1")

        # Historical done rows are bounded by MAX_DONE_AUTOMATIONS.
        with self.connect() as connection:
            connection.execute("DROP TABLE automation")
            connection.execute(AUTOMATION_SCHEMA)
            connection.executemany(
                insert,
                [(f"auto_{i}", "done") for i in range(reader.MAX_DONE_AUTOMATIONS)],
            )
        for version in ("2.3.2", "2.4.1", "2.5.1"):
            reader._check_database(self.database, version=version)
        with self.connect() as connection:
            connection.execute(insert, (f"auto_{reader.MAX_DONE_AUTOMATIONS}", "done"))
        for version in ("2.3.2", "2.4.1", "2.5.1"):
            self.refusal("schedule-present", version=version)
        self.assert_pre_native_refusal("schedule-present", version="2.5.1")

    def test_known_shell_subagent_statuses_are_read_only_not_execution_claim_waivers(
        self,
    ):
        with self.connect() as connection:
            connection.execute("CREATE TABLE session_inbox (private TEXT)")
            connection.execute("INSERT INTO session_inbox VALUES ('private-sentinel')")
            connection.execute("CREATE TABLE session_v2 (time_suspended INTEGER)")
            connection.execute("INSERT INTO session_v2 VALUES (1)")
        connect = sqlite3.connect
        queries = []

        def observed(*args, **kwargs):
            self.assertTrue(args[0].endswith("?mode=ro"))
            self.assertNotIn("immutable", args[0])
            result = connect(*args, **kwargs)
            result.set_trace_callback(queries.append)
            return result

        for kind in ("shell", "subagent"):
            for status in ("running", "completed", "error", "cancelled"):
                with self.subTest(kind=kind, status=status):
                    self.store(self.job(kind, status=status))
                    before = self.database.read_bytes()
                    with patch.object(reader.sqlite3, "connect", side_effect=observed):
                        reader._check_database(self.database, version="2.3.0")
                    self.assertEqual(self.database.read_bytes(), before)
        for query in queries:
            if query.startswith("SELECT"):
                self.assertNotIn("session_inbox", query)
                self.assertNotIn("session_v2", query)
                self.assertNotIn("session_message", query)
                self.assertNotIn("credential", query)
                if " FROM job " in query:
                    for column in ("title", "output", "error"):
                        self.assertNotIn(column + ",", query)
        self.assertFalse(
            any(query.startswith(("UPDATE", "DELETE", "INSERT")) for query in queries)
        )
        self.assertFalse(any("private-sentinel" in query for query in queries))

    def test_unknown_job_and_kv_schemas_refuse_even_when_empty(self):
        cases = (
            ("job", None),
            ("job", "CREATE VIEW job AS SELECT 1 AS id"),
            (
                "job",
                JOB_SCHEMA.replace("recovery TEXT NOT NULL", "recovery BLOB NOT NULL"),
            ),
            ("job", JOB_SCHEMA.replace("id TEXT NOT NULL,", "id TEXT,")),
            (
                "job",
                JOB_SCHEMA.replace(
                    "notification_id TEXT PRIMARY KEY", "notification_id TEXT"
                ),
            ),
            (
                "job",
                JOB_SCHEMA.replace(
                    "time_updated INTEGER NOT NULL",
                    "time_updated INTEGER NOT NULL, unknown TEXT",
                ),
            ),
            (
                "job",
                JOB_SCHEMA.replace(
                    "time_updated INTEGER NOT NULL",
                    "time_updated INTEGER NOT NULL, unknown TEXT GENERATED ALWAYS AS (kind) VIRTUAL",
                ),
            ),
            ("kv", KV_SCHEMA.replace("key TEXT PRIMARY KEY", "key TEXT")),
            ("kv", KV_SCHEMA.replace("value TEXT NOT NULL", "value BLOB NOT NULL")),
            ("kv", KV_SCHEMA.replace("value TEXT NOT NULL", "value TEXT")),
            ("kv", "CREATE TABLE kv (key TEXT PRIMARY KEY, value TEXT NOT NULL)"),
            (
                "kv",
                KV_SCHEMA.replace(
                    "time_updated INTEGER NOT NULL",
                    "time_updated INTEGER NOT NULL, unknown TEXT",
                ),
            ),
            (
                "kv",
                KV_SCHEMA.replace(
                    "time_updated INTEGER NOT NULL",
                    "time_updated INTEGER NOT NULL, unknown TEXT GENERATED ALWAYS AS (value) VIRTUAL",
                ),
            ),
        )
        for table, schema in cases:
            with self.subTest(table=table, schema=schema):
                with self.connect() as connection:
                    connection.execute("DROP TABLE " + table)
                    if schema:
                        connection.execute(schema)
                self.refusal("job-schema")
                self.assert_pre_native_refusal("job-schema", version="2.3.9999")
                with self.connect() as connection:
                    connection.execute(
                        "DROP VIEW IF EXISTS " + table
                    ) if schema and "VIEW" in schema else connection.execute(
                        "DROP TABLE IF EXISTS " + table
                    )
                    connection.execute(JOB_SCHEMA if table == "job" else KV_SCHEMA)

    def test_mixed_jobs_are_validated_individually_without_order_shortcuts(self):
        self.store(self.job("shell"))
        with self.connect() as connection:
            subagent = self.job("subagent", notification_id="msg_subagent")
            connection.execute(
                "INSERT INTO job VALUES (" + ",".join("?" for _ in subagent) + ")",
                tuple(subagent.values()),
            )
        before = self.database.read_bytes()
        for version in STABLE_23_VERSIONS:
            with self.subTest(version=version):
                reader._check_database(self.database, version=version)
                self.assertEqual(self.database.read_bytes(), before)
        with self.connect() as connection:
            connection.execute("UPDATE job SET status='unknown' WHERE kind='subagent'")
        self.refusal("job-metadata")

    def audited_241_database(self):
        with self.connect() as connection:
            connection.execute("DROP TABLE schedule")
            connection.execute(AUTOMATION_SCHEMA)
            connection.execute(
                "CREATE TABLE machine (id TEXT PRIMARY KEY, time_created INTEGER NOT NULL, key TEXT)"
            )

    def test_241_requires_the_audited_automation_and_machine_layouts(self):
        self.refusal("schedule-schema", version="2.4.1")
        self.audited_241_database()
        self.store(self.job("subagent"))
        for version in STABLE_24_VERSIONS:
            with self.subTest(version=version):
                reader._check_database(self.database, version=version)
        for kind in ("image", "video", "codemode", "unknown"):
            with self.subTest(kind=kind):
                self.store(self.job(kind))
                self.assert_pre_native_refusal("job-kind", version="2.4.1")
        self.store(self.job("shell"))
        with self.connect() as connection:
            connection.execute(
                "INSERT INTO machine VALUES ('synthetic', 1, 'private-sentinel')"
            )
        self.assert_pre_native_refusal("machine-state", version="2.4.1")
        with self.connect() as connection:
            connection.execute("ALTER TABLE machine ADD COLUMN unknown TEXT")
        self.assert_pre_native_refusal("machine-schema", version="2.4.1")

    def test_241_refuses_wal_video_records_even_without_a_job(self):
        self.audited_241_database()
        with self.connect() as writer:
            writer.execute("PRAGMA journal_mode=WAL")
            writer.execute("PRAGMA wal_autocheckpoint=0")
            for key, value in (
                ("video:fixture-a", '{"status":"running"}'),
                ("video:fixture-b", '{"status":"completed"}'),
                ("video:fixture-c", "private-sentinel-invalid-json"),
                ("video-leader", "private-sentinel"),
            ):
                with self.subTest(key=key):
                    writer.execute("INSERT INTO kv VALUES (?, ?, 0, 0)", (key, value))
                    writer.commit()
                    self.assertTrue(Path(str(self.database) + "-wal").stat().st_size)
                    self.assert_pre_native_refusal("video-state", version="2.4.1")
                    self.assertEqual(
                        writer.execute("SELECT key, value FROM kv").fetchall(),
                        [(key, value)],
                    )
                    writer.execute("DELETE FROM kv")
                    writer.commit()
            writer.execute("INSERT INTO kv VALUES ('videoother', '{}', 0, 0)")
        reader._check_database(self.database, version="2.4.1")

    def audited_250_database(self):
        self.audited_241_database()
        valid_blob_id = "blob_da4dcdc69ffeOmSJnC3uWTBXgS"
        valid_blob_hash = (
            "0e7604836e5da632f91e2a9c868028a5c486ff0aec71386b7b127df37fc70b23"
        )
        with self.connect() as connection:
            for statement in (
                WORKSPACE_SCHEMA,
                "CREATE TABLE migration (id TEXT PRIMARY KEY, time_completed INTEGER NOT NULL)",
                "INSERT INTO migration VALUES ('20261202051500_blob_hash_cleanup', 1)",
                "CREATE TABLE space (space TEXT NOT NULL, key TEXT NOT NULL, value TEXT, "
                "revision INTEGER NOT NULL, PRIMARY KEY (space, key))",
                "INSERT INTO space VALUES ('', 'epoch', '00000000-0000-0000-0000-000000000000', 0)",
                "CREATE TABLE blob_v2 (id TEXT PRIMARY KEY, session_id TEXT, hash TEXT NOT NULL, "
                "mime TEXT NOT NULL, bytes INTEGER NOT NULL, name TEXT, width INTEGER, "
                "height INTEGER, duration_ms INTEGER, metadata TEXT, "
                "time_created INTEGER NOT NULL, time_updated INTEGER NOT NULL)",
                f"INSERT INTO blob_v2 VALUES ('{valid_blob_id}', NULL, '{valid_blob_hash}', "
                "'text/plain', 20, 'test.txt', NULL, NULL, NULL, NULL, 10, 10)",
                ARTIFACT_SCHEMA,
                CODEMODE_REPL_SESSION_SCHEMA,
                CODEMODE_REPL_BLOB_SCHEMA,
                CODEMODE_REPL_BLOB_REF_SCHEMA,
            ):
                connection.execute(statement)

    def test_24_and_25_reader_refuse_push_and_workspace_state(self):
        for release in ("2.4.1", "2.5.0"):
            with self.subTest(release=release):
                self.database.unlink(missing_ok=True)
                with self.connect() as connection:
                    for schema in (SCHEDULE_SCHEMA, JOB_SCHEMA, KV_SCHEMA):
                        connection.execute(schema)
                if release == "2.5.0":
                    self.audited_250_database()
                else:
                    self.audited_241_database()
                    with self.connect() as connection:
                        connection.execute(WORKSPACE_SCHEMA)
                with self.connect() as connection:
                    connection.execute("INSERT INTO kv VALUES ('push;ok', '{}', 0, 0)")
                    connection.execute(
                        "INSERT INTO kv VALUES ('workspace.idle;ok', '{}', 0, 0)"
                    )
                reader._check_database(self.database, version=release)
                with self.connect() as writer:
                    writer.execute("PRAGMA journal_mode=WAL")
                    writer.execute("PRAGMA wal_autocheckpoint=0")
                    for key, category in (
                        ("push:device:1", "push-state"),
                        ("push:sent:abc", "push-state"),
                        ("workspace.idle:", "workspace-state"),
                        ("workspace.idle:ws_1", "workspace-state"),
                    ):
                        with self.subTest(release=release, key=key):
                            writer.execute(
                                "INSERT INTO kv VALUES (?, '{}', 0, 0)", (key,)
                            )
                            writer.commit()
                            self.assert_pre_native_refusal(category, version=release)
                            writer.execute("DELETE FROM kv WHERE key = ?", (key,))
                            writer.commit()
                    writer.execute(
                        "INSERT INTO workspace VALUES ('ws_1', 'local', NULL, 1, 2)"
                    )
                    writer.commit()
                    self.assert_pre_native_refusal("workspace-state", version=release)
                    writer.execute("DELETE FROM workspace")
                    writer.commit()
                with self.connect() as connection:
                    connection.execute("ALTER TABLE workspace ADD COLUMN extra TEXT")
                self.assert_pre_native_refusal("database-schema", version=release)

    def test_25_reader_enforces_closed_world_tables_blob_v2_artifact_and_codemode_repl(
        self,
    ):
        self.audited_250_database()
        self.store(self.job("subagent"))
        with self.connect() as connection:
            connection.execute(
                "INSERT INTO artifact VALUES ('art_1','proj_1','ses_1','/p','local',"
                "'title','index.html','http://127.0.0.1','private',NULL,'{}',NULL,1,1)"
            )
            connection.execute(
                "INSERT INTO codemode_repl_session VALUES ('ses_1', 1, X'00', 1, NULL, 1)"
            )
            connection.execute(
                "INSERT INTO codemode_repl_blob VALUES ('" + "a" * 64 + "', 1, X'00')"
            )
            connection.execute(
                "INSERT INTO codemode_repl_blob_ref VALUES ('ses_1', '"
                + "a" * 64
                + "')"
            )
        for version in STABLE_25_VERSIONS:
            with self.subTest(version=version):
                reader._check_database(self.database, version=version)
        for kind in ("image", "video", "codemode", "unknown"):
            with self.subTest(kind=kind):
                self.store(self.job(kind))
                self.assert_pre_native_refusal("job-kind", version="2.5.0")
        self.store(self.job("shell"))
        faults = (
            ("missing-blob-v2", "DROP TABLE blob_v2", "blob-schema"),
            (
                "unknown-table",
                "CREATE TABLE future_daemon (id TEXT PRIMARY KEY)",
                "database-schema",
            ),
            (
                "artifact-extra-col",
                "ALTER TABLE artifact ADD COLUMN extra TEXT",
                "database-schema",
            ),
            (
                "artifact-missing-col",
                "DROP TABLE artifact; CREATE TABLE artifact (id TEXT PRIMARY KEY, "
                "project_id TEXT NOT NULL, session_id TEXT, directory TEXT NOT NULL, "
                "provider TEXT NOT NULL, title TEXT NOT NULL, entry TEXT NOT NULL, "
                "url TEXT NOT NULL, visibility TEXT, destination TEXT, "
                "manifest TEXT NOT NULL, time_created INTEGER NOT NULL, "
                "time_updated INTEGER NOT NULL)",
                "database-schema",
            ),
            (
                "artifact-wrong-nullability",
                "DROP TABLE artifact; CREATE TABLE artifact (id TEXT PRIMARY KEY, "
                "project_id TEXT NOT NULL, session_id TEXT NOT NULL, directory TEXT NOT NULL, "
                "provider TEXT NOT NULL, title TEXT NOT NULL, entry TEXT NOT NULL, "
                "url TEXT NOT NULL, visibility TEXT, destination TEXT, "
                "manifest TEXT NOT NULL, receipt TEXT, time_created INTEGER NOT NULL, "
                "time_updated INTEGER NOT NULL)",
                "database-schema",
            ),
            (
                "repl-partial-missing-ref",
                "DROP TABLE codemode_repl_blob_ref",
                "database-schema",
            ),
            (
                "repl-partial-missing-blob",
                "DROP TABLE codemode_repl_blob",
                "database-schema",
            ),
            (
                "repl-partial-only-session",
                "DROP TABLE codemode_repl_blob; DROP TABLE codemode_repl_blob_ref",
                "database-schema",
            ),
            (
                "repl-partial-only-blob",
                "DROP TABLE codemode_repl_session; DROP TABLE codemode_repl_blob_ref",
                "database-schema",
            ),
            (
                "repl-partial-only-ref",
                "DROP TABLE codemode_repl_session; DROP TABLE codemode_repl_blob",
                "database-schema",
            ),
            (
                "repl-session-pre-metadata",
                "DROP TABLE codemode_repl_session; CREATE TABLE codemode_repl_session ("
                "session_id TEXT PRIMARY KEY, visible_seq INTEGER NOT NULL, "
                "root_blob BLOB NOT NULL, bytes INTEGER NOT NULL, "
                "time_updated INTEGER NOT NULL)",
                "database-schema",
            ),
            (
                "repl-session-mode-key",
                "DROP TABLE codemode_repl_session; CREATE TABLE codemode_repl_session ("
                "session_id TEXT PRIMARY KEY, visible_seq INTEGER NOT NULL, "
                "root_blob BLOB NOT NULL, bytes INTEGER NOT NULL, mode_key TEXT, "
                "time_updated INTEGER NOT NULL)",
                "database-schema",
            ),
            (
                "repl-blob-wrong-type",
                "DROP TABLE codemode_repl_blob; CREATE TABLE codemode_repl_blob ("
                "hash TEXT PRIMARY KEY, bytes INTEGER NOT NULL, data TEXT NOT NULL)",
                "database-schema",
            ),
            (
                "repl-ref-reversed-pk",
                "DROP TABLE codemode_repl_blob_ref; CREATE TABLE codemode_repl_blob_ref ("
                "session_id TEXT NOT NULL, hash TEXT NOT NULL, "
                "PRIMARY KEY (hash, session_id))",
                "database-schema",
            ),
        )
        for label, sql, category in faults:
            with self.subTest(fault=label):
                self.database.unlink(missing_ok=True)
                with self.connect() as connection:
                    for schema in (SCHEDULE_SCHEMA, JOB_SCHEMA, KV_SCHEMA):
                        connection.execute(schema)
                self.audited_250_database()
                with self.connect() as connection:
                    connection.executescript(sql)
                self.assert_pre_native_refusal(category, version="2.5.0")

    def test_27_reader_accepts_tool_state_tables_and_refuses_their_drift(self):
        def build(change=""):
            self.database.unlink(missing_ok=True)
            with self.connect() as connection:
                for schema in (SCHEDULE_SCHEMA, JOB_SCHEMA, KV_SCHEMA):
                    connection.execute(schema)
            self.audited_250_database()
            with self.connect() as connection:
                connection.execute(TOOL_BLOB_SCHEMA)
                connection.execute(TOOL_STATE_SCHEMA)
                connection.execute(
                    "INSERT INTO tool_blob VALUES ('" + "a" * 64 + "', '{}')"
                )
                connection.execute(
                    "INSERT INTO tool_state VALUES ('ses_1', 'fixture/model', 0, "
                    "'[]', '[]')"
                )
                connection.executescript(change)

        build()
        reader._check_database(self.database, version="2.7.0")
        faults = (
            ("state-without-blob", "DROP TABLE tool_blob"),
            ("blob-without-state", "DROP TABLE tool_state"),
            ("state-extra-column", "ALTER TABLE tool_state ADD COLUMN extra TEXT"),
            ("blob-extra-column", "ALTER TABLE tool_blob ADD COLUMN extra TEXT"),
            (
                "state-nullable-column",
                "DROP TABLE tool_state; CREATE TABLE tool_state (session_id text "
                "PRIMARY KEY, model text, epoch_start integer NOT NULL, "
                "baseline text NOT NULL, changes text NOT NULL)",
            ),
            (
                "blob-without-key",
                "DROP TABLE tool_blob; "
                "CREATE TABLE tool_blob (hash text NOT NULL, value text NOT NULL)",
            ),
        )
        for label, sql in faults:
            with self.subTest(fault=label):
                build(sql)
                self.assert_pre_native_refusal("database-schema", version="2.7.0")

    def test_241_checks_native_blob_retention_before_both_stores(self):
        self.audited_241_database()
        root = self.database.parent
        deadline = time.monotonic() + 4
        reader._check_24_blobs(root, deadline)
        blobs = root / "blobs"
        blobs.mkdir(mode=0o700)
        blob = blobs / "blob_synthetic"
        blob.write_bytes(b"not a transcript")
        reader._check_24_blobs(root, deadline)
        old = time.time() - 8 * 24 * 3600
        os.utime(blob, (old, old))
        self.assert_pre_native_refusal("blob-state", version="2.4.1", host_commands=0)
        self.assertEqual(blob.read_bytes(), b"not a transcript")
        blob.unlink()
        blob.symlink_to(self.database)
        self.assert_pre_native_refusal("blob-state", version="2.4.1", host_commands=0)
        blob.unlink()
        blobs.rmdir()
        blobs.symlink_to(self.root)
        self.assert_pre_native_refusal("blob-state", version="2.4.1", host_commands=0)
        alternate = self.root / "linked-data"
        alternate.symlink_to(root.parent, target_is_directory=True)
        with self.assertRaisesRegex(reader.Refusal, "blob-state"):
            reader._check_24_blobs(alternate / "opencode", deadline)

    def test_24_blobs_validates_all_entries_and_content_addressed_hashes(self):
        self.audited_241_database()
        root = self.database.parent
        blobs = root / "blobs"
        blobs.mkdir(mode=0o700)
        deadline = time.monotonic() + 4
        # Stock 2.4.5 content-addressed 64-hex files pass regardless of age.
        digest = "a" * 64
        hashed = blobs / digest
        hashed.write_bytes(b"synthetic-blob")
        old = time.time() - 30 * 24 * 3600
        os.utime(hashed, (old, old))
        reader._check_24_blobs(root, deadline)

        # Hardlink on a valid 64-hex blob must refuse.
        external = self.root / "linked-target"
        os.link(hashed, external)
        with self.assertRaisesRegex(reader.Refusal, "blob-state"):
            reader._check_24_blobs(root, deadline)
        external.unlink()
        reader._check_24_blobs(root, deadline)

        # Write for everyone, or for a group others are in, must refuse.
        for mode in (0o660, 0o602):
            with self.subTest(mode=oct(mode)):
                hashed.chmod(mode)
                with (
                    patch.object(reader, "_group_is_own", return_value=False),
                    self.assertRaisesRegex(reader.Refusal, "blob-state"),
                ):
                    reader._check_24_blobs(root, deadline)
        hashed.chmod(0o600)

        # Foreign-owned entry must refuse.
        real_stat = os.stat(hashed)
        foreign = os.stat_result(
            (
                real_stat.st_mode,
                real_stat.st_ino,
                real_stat.st_dev,
                real_stat.st_nlink,
                os.getuid() + 1,
                real_stat.st_gid,
                real_stat.st_size,
                real_stat.st_atime,
                real_stat.st_mtime,
                real_stat.st_ctime,
            )
        )
        real_scandir = reader.os.scandir

        class _ForeignEntry:
            def __init__(self, entry):
                self._entry = entry
                self.name = entry.name

            def stat(self, *, follow_symlinks=True):
                return foreign

        @contextlib.contextmanager
        def _foreign_scandir(fd):
            with real_scandir(fd) as entries:
                yield (_ForeignEntry(entry) for entry in entries)

        with (
            patch.object(reader.os, "scandir", side_effect=_foreign_scandir),
            self.assertRaisesRegex(reader.Refusal, "blob-state"),
        ):
            reader._check_24_blobs(root, deadline)
        hashed.unlink()

        # Unexpected filenames, uppercase hex, .part leftovers, subdirs, symlinks, FIFOs refuse.
        for label, setup in (
            ("unexpected-name", lambda: (blobs / "unexpected.txt").write_bytes(b"x")),
            (
                "part-temp-file",
                lambda: (blobs / "blob_0123456789ab0123456789ABCD.part").write_bytes(
                    b"x"
                ),
            ),
            ("uppercase-hash", lambda: (blobs / ("A" * 64)).write_bytes(b"x")),
            ("short-hash", lambda: (blobs / ("a" * 63)).write_bytes(b"x")),
            ("long-hash", lambda: (blobs / ("a" * 65)).write_bytes(b"x")),
            ("subdir-any", lambda: (blobs / "subdir").mkdir(mode=0o700)),
            ("subdir-hash", lambda: (blobs / ("b" * 64)).mkdir(mode=0o700)),
            (
                "symlink-hash",
                lambda: (blobs / ("c" * 64)).symlink_to(self.database),
            ),
            ("symlink-any", lambda: (blobs / "link").symlink_to(self.database)),
            ("fifo-hash", lambda: os.mkfifo(blobs / ("d" * 64), 0o600)),
        ):
            with self.subTest(entry=label):
                setup()
                with self.assertRaisesRegex(reader.Refusal, "blob-state"):
                    reader._check_24_blobs(root, deadline)
                for item in list(blobs.iterdir()):
                    if item.is_dir() and not item.is_symlink():
                        item.rmdir()
                    else:
                        item.unlink()

    def test_unknown_kind_status_invalid_ids_and_timestamp_types_are_fixed_refusals(
        self,
    ):
        cases = (
            ({"kind": "image"}, "job-kind"),
            ({"kind": "private-sentinel"}, "job-kind"),
            ({"status": "private-sentinel"}, "job-metadata"),
            ({"notification_id": "private-sentinel"}, "job-metadata"),
            ({"id": ""}, "job-metadata"),
            ({"session_id": "private-sentinel"}, "job-metadata"),
            ({"child_session_id": "private-sentinel"}, "job-metadata"),
            ({"id": "x" * 257}, "job-metadata"),
            ({"time_created": "private-sentinel"}, "job-metadata"),
        )
        for changes, category in cases:
            with self.subTest(changes=tuple(changes)):
                self.store(self.job(**changes))
                self.refusal(category)

    def test_recovery_json_discriminants_bindings_keys_and_types_are_validated(self):
        for kind in ("shell", "subagent"):
            valid = self.job(kind)
            decoded = json.loads(valid["recovery"])
            cases = [
                "{private-sentinel",
                "[]",
                "null",
                json.dumps("private-sentinel"),
                json.dumps({**decoded, "kind": "image"}),
                json.dumps({**decoded, "unknown": "private-sentinel"}),
                json.dumps(
                    {key: value for key, value in decoded.items() if key != "kind"}
                ),
                '{"kind":"image",' + valid["recovery"][1:],
                json.dumps(
                    {**decoded, "command" if kind == "shell" else "description": None}
                ),
                json.dumps(
                    {
                        **decoded,
                        "sessionID"
                        if kind == "shell"
                        else "parentSessionID": "ses_foreign",
                    }
                ),
                json.dumps(
                    {
                        **decoded,
                        "shellID"
                        if kind == "shell"
                        else "childSessionID": "ses_foreign",
                    }
                ),
            ]
            for encoded in cases:
                with self.subTest(kind=kind, case=cases.index(encoded)):
                    self.store({**valid, "recovery": encoded})
                    self.refusal("job-metadata")
        self.store(self.job("shell", child_session_id="ses_unexpected"))
        self.refusal("job-metadata")
        self.store(self.job("shell", child_session_id="x" * 257))
        self.refusal("job-metadata")

    def test_subagent_outstanding_forms_are_bounded_flat_read_only_metadata(self):
        job = self.job()
        recovery = json.loads(job["recovery"])
        shell = {
            "kind": "shell",
            "sessionID": "ses_child",
            "shellID": "sh_outstanding",
            "command": "private-sentinel",
        }
        subagent = {
            "kind": "subagent",
            "sessionID": "ses_child",
            "childSessionID": "ses_grandchild",
            "agent": "private-sentinel",
            "description": "private-sentinel",
        }

        def store(items):
            self.store(
                {**job, "recovery": json.dumps({**recovery, "outstanding": items})}
            )

        for version, items in (
            ("2.3.0", []),
            ("2.3.2", [shell]),
            ("2.3.2", [subagent]),
            ("2.3.9999", []),
            ("2.3.9999", [shell, subagent]),
            (
                "2.3.9999",
                [{**shell, "sessionID": "ses_" + "x" * 252, "shellID": "x" * 256}],
            ),
            ("2.3.9999", [{**subagent, "childSessionID": "ses_" + "x" * 252}]),
        ):
            with self.subTest(version=version, count=len(items)):
                store(items)
                before = self.database.read_bytes()
                reader._check_database(self.database, version=version)
                self.assertEqual(self.database.read_bytes(), before)

        cases = (
            (None, "job-metadata"),
            ({}, "job-metadata"),
            ("private-sentinel", "job-metadata"),
            (["private-sentinel"], "job-metadata"),
            ([[shell]], "job-metadata"),
            ([{}], "job-kind"),
            ([{**shell, "kind": "image"}], "job-kind"),
            ([{**shell, "kind": "codemode"}], "job-kind"),
            ([{**shell, "kind": "private-sentinel"}], "job-kind"),
            ([{**shell, "kind": None}], "job-kind"),
            ([shell, {**subagent, "kind": "image"}], "job-kind"),
            (
                [{key: value for key, value in shell.items() if key != "command"}],
                "job-metadata",
            ),
            ([{**shell, "command": None}], "job-metadata"),
            ([{**shell, "shellID": ""}], "job-metadata"),
            ([{**shell, "shellID": "x" * 257}], "job-metadata"),
            ([{**shell, "sessionID": ""}], "job-metadata"),
            ([{**shell, "sessionID": "private-sentinel"}], "job-metadata"),
            ([{**shell, "sessionID": "ses_" + "x" * 253}], "job-metadata"),
            ([{**shell, "unknown": "private-sentinel"}], "job-metadata"),
            ([{**subagent, "agent": []}], "job-metadata"),
            ([{**subagent, "description": 1}], "job-metadata"),
            ([shell, {**subagent, "description": None}], "job-metadata"),
            ([{**subagent, "childSessionID": "private-sentinel"}], "job-metadata"),
            ([{**subagent, "childSessionID": "ses_child"}], "job-metadata"),
            ([{**subagent, "childSessionID": "ses_" + "x" * 253}], "job-metadata"),
            ([{**subagent, "outstanding": []}], "job-metadata"),
            ([{**shell, "outstanding": [subagent]}], "job-metadata"),
        )
        for index, (items, category) in enumerate(cases):
            with self.subTest(invalid_outstanding=index):
                store(items)
                self.refusal(category, version="2.3.9999")
                self.assert_pre_native_refusal(category, version="2.3.9999")
        with patch.object(reader, "MAX_JOB_ROWS", 2):
            store([shell, subagent])
            before = self.database.read_bytes()
            reader._check_database(self.database, version="2.3.2")
            self.assertEqual(self.database.read_bytes(), before)
            store([shell, subagent, shell])
            self.refusal("job-limit", version="2.3.2")
            self.assert_pre_native_refusal("job-limit", version="2.3.2")
        shell_job = self.job("shell")
        self.store(
            {
                **shell_job,
                "recovery": json.dumps(
                    {**json.loads(shell_job["recovery"]), "outstanding": []}
                ),
            }
        )
        self.refusal("job-metadata", version="2.3.2")

    def test_legacy_rows_and_wal_job_refusals_are_not_hidden_or_deleted(self):
        with self.connect() as connection:
            connection.execute(
                "INSERT INTO kv VALUES ('job.background/private', 'private-sentinel', 0, 0)"
            )
        self.refusal("legacy-jobs")
        with self.connect() as connection:
            connection.execute("DELETE FROM kv")
        writer = sqlite3.connect(self.database)
        self.addCleanup(writer.close)
        writer.execute("PRAGMA journal_mode=WAL")
        writer.execute("PRAGMA wal_autocheckpoint=0")
        job = self.job("image")
        writer.execute(
            "INSERT INTO job VALUES (" + ",".join("?" for _ in job) + ")",
            tuple(job.values()),
        )
        writer.commit()
        self.assertTrue(Path(str(self.database) + "-wal").is_file())
        self.refusal("job-kind")
        self.assertEqual(
            writer.execute("SELECT kind FROM job").fetchall(), [("image",)]
        )
        self.assert_pre_native_refusal("job-kind")

    def test_new_profile_store_permissions_links_and_owner_refuse_before_native(self):
        self.database.chmod(0o666)
        self.assert_pre_native_refusal("database-unsafe")
        self.assert_pre_native_refusal("database-unsafe", version="2.3.47")
        self.database.chmod(0o600)
        link = self.root / "linked.db"
        os.link(self.database, link)
        self.assert_pre_native_refusal("database-unsafe")
        self.assert_pre_native_refusal("database-unsafe", version="2.3.47")
        link.unlink()
        with patch.object(reader.os, "getuid", return_value=os.getuid() + 1):
            self.assert_pre_native_refusal("database-unsafe")
            self.assert_pre_native_refusal("database-unsafe", version="2.3.47")

    def test_count_recovery_payload_total_and_deadline_limits_are_bounded(self):
        self.store(self.job())
        for constant, value in (
            ("MAX_JOB_ROWS", 0),
            ("MAX_JOB_RECOVERY_BYTES", 8),
            ("MAX_JOB_METADATA_BYTES", 8),
        ):
            with self.subTest(constant=constant), patch.object(reader, constant, value):
                self.refusal("job-limit")
                self.refusal("job-limit", version="2.3.47")
        for version in ("2.3.0", "2.3.47"):
            with (
                self.subTest(version=version),
                patch.object(reader.time, "monotonic", side_effect=[100, 102]),
            ):
                self.refusal("deadline", version=version)

    def test_source_refuses_before_native_and_destination_before_projection(self):
        for changes, category in (
            ({"kind": "image"}, "job-kind"),
            ({"kind": "private-sentinel"}, "job-kind"),
            ({"status": "private-sentinel"}, "job-metadata"),
            ({"recovery": "{private-sentinel"}, "job-metadata"),
            (
                {
                    "recovery": json.dumps(
                        {
                            **json.loads(self.job()["recovery"]),
                            "unknown": "private-sentinel",
                        }
                    )
                },
                "job-metadata",
            ),
        ):
            with self.subTest(category=category):
                self.store(self.job(**changes))
                self.assert_pre_native_refusal(category)
                self.assert_pre_native_refusal(category, version="2.3.47")
        with self.connect() as connection:
            connection.execute(
                "INSERT INTO kv VALUES ('job.background/private', 'private-sentinel', 0, 0)"
            )
        self.assert_pre_native_refusal("legacy-jobs")
        self.assert_pre_native_refusal("legacy-jobs", version="2.3.47")
        with self.connect() as connection:
            connection.execute("DELETE FROM kv")
            connection.execute("DROP TABLE job")
        self.assert_pre_native_refusal("job-schema")
        self.database.unlink()
        inputs = SimpleNamespace(
            buffer=io.BytesIO(b'{"bridge":"public","version":"2.3.0"}\n')
        )
        with (
            patch.dict(os.environ, {}, clear=True),
            patch.object(reader.sys, "stdin", inputs),
            patch.object(reader, "_check_system_config"),
            patch.object(reader.subprocess, "run") as native,
            self.assertRaisesRegex(reader.Refusal, "database-missing"),
        ):
            reader._remote(["lease", str(self.home), "synthetic-opencode"])
        native.assert_not_called()
        reader._check_database(self.database, allow_missing=True, version="2.3.0")
        self.assertFalse(self.database.exists())

    def assert_pre_native_refusal(self, category, *, version="2.3.0", host_commands=2):
        inputs = SimpleNamespace(
            buffer=io.BytesIO(
                json.dumps({"bridge": "public", "version": version}).encode() + b"\n"
            )
        )
        with (
            patch.dict(os.environ, {}, clear=True),
            patch.object(reader.sys, "stdin", inputs),
            patch.object(reader, "_check_system_config"),
            patch.object(reader.subprocess, "run") as native,
            patch.object(reader, "exec", create=True) as execute,
            self.assertRaisesRegex(reader.Refusal, category),
        ):
            reader._remote(["lease", str(self.home), "synthetic-opencode"])
        native.assert_not_called()
        execute.assert_not_called()
        box = fake_box()
        box.run.side_effect = lambda command, **_kw: SimpleNamespace(
            stdout=version + "\n"
            if command[1:] == ["--version"]
            else str(self.database) + "\n"
        )
        with (
            patch.object(reader, "_check_system_config"),
            patch.dict(os.environ, {"XDG_STATE_HOME": str(self.root / "host-state")}),
            self.assertRaisesRegex(BoxError, category),
        ):
            reader.assert_host_safe(
                box,
                None,
                {**DATA, "opencode_version": version},
                {"XDG_DATA_HOME": str(self.database.parent.parent)},
                lambda: 5,
            )
        self.assertEqual(
            [call.args[0][1:] for call in box.run.call_args_list],
            [["--version"], ["debug", "paths", "db"]][:host_commands],
        )


class SystemConfigGuardTests(unittest.TestCase):
    def test_absent_or_empty_system_directory_only_is_acceptable(self):
        with tempfile.TemporaryDirectory(prefix="history-system-config-") as temporary:
            root = Path(temporary) / "opencode"
            with patch.object(reader, "Path", return_value=root):
                reader._check_system_config()
                root.mkdir(mode=0o755)
                reader._check_system_config()
                managed = root / "opencode.json"
                managed.write_text('{"synthetic": true}')
                with self.assertRaisesRegex(reader.Refusal, "system-config"):
                    reader._check_system_config()
                managed.unlink()
                root.chmod(0o777)
                with self.assertRaisesRegex(reader.Refusal, "system-config"):
                    reader._check_system_config()
                root.chmod(0o755)
                root.rmdir()
                root.symlink_to(temporary)
                with self.assertRaisesRegex(reader.Refusal, "system-config"):
                    reader._check_system_config()


class EnvironmentTests(unittest.TestCase):
    def test_guarded_purge_does_not_authorize_new_database_with_legacy_auth(self):
        with tempfile.TemporaryDirectory() as temporary:
            data_home = Path(temporary)
            native = data_home / "opencode"
            native.mkdir()
            candidate = native / "missing.db"
            # A dangling symlink must also be treated as potential legacy auth.
            legacy = native / "auth.json"
            legacy.symlink_to(data_home / "never-read")
            box = fake_box()
            box.run.side_effect = [
                SimpleNamespace(stdout="2.4.1\n"),
                SimpleNamespace(stdout=str(candidate) + "\n"),
            ]
            with (
                patch.object(reader, "_check_system_config"),
                patch.object(reader, "_check_24_host_service"),
                patch.object(reader, "_check_24_blobs"),
                self.assertRaisesRegex(BoxError, "host-legacy-auth"),
            ):
                reader.assert_host_safe(
                    box,
                    None,
                    {**DATA, "opencode_version": "2.4.1"},
                    {"XDG_DATA_HOME": str(data_home)},
                    lambda: 5,
                    purge_destination=True,
                )
            self.assertTrue(legacy.is_symlink())
            self.assertFalse(candidate.exists())

    def test_guarded_purge_destination_admits_canonical_2x_capabilities_and_fails_closed(
        self,
    ):
        with tempfile.TemporaryDirectory() as temporary:
            data_home = Path(temporary)
            native = data_home / "opencode"
            native.mkdir()
            candidate = native / "opencode.db"

            valid_blob_id = "blob_da4dcdc69ffeOmSJnC3uWTBXgS"
            valid_blob_hash = (
                "0e7604836e5da632f91e2a9c868028a5c486ff0aec71386b7b127df37fc70b23"
            )

            def create_db(*extra_sql):
                candidate.unlink(missing_ok=True)
                with contextlib.closing(sqlite3.connect(candidate)) as con, con:
                    for schema in (
                        AUTOMATION_SCHEMA,
                        JOB_SCHEMA,
                        KV_SCHEMA,
                        "CREATE TABLE machine (id TEXT PRIMARY KEY, time_created INTEGER NOT NULL, key TEXT)",
                        "CREATE TABLE migration (id TEXT PRIMARY KEY, time_completed INTEGER NOT NULL)",
                        "INSERT INTO migration VALUES ('20261202051500_blob_hash_cleanup', 1)",
                        "CREATE TABLE space (space TEXT NOT NULL, key TEXT NOT NULL, value TEXT, "
                        "revision INTEGER NOT NULL, PRIMARY KEY (space, key))",
                        "INSERT INTO space VALUES ('', 'epoch', '00000000-0000-0000-0000-000000000000', 0)",
                        "CREATE TABLE blob_v2 (id TEXT PRIMARY KEY, session_id TEXT, hash TEXT NOT NULL, "
                        "mime TEXT NOT NULL, bytes INTEGER NOT NULL, name TEXT, width INTEGER, "
                        "height INTEGER, duration_ms INTEGER, metadata TEXT, "
                        "time_created INTEGER NOT NULL, time_updated INTEGER NOT NULL)",
                        f"INSERT INTO blob_v2 VALUES ('{valid_blob_id}', NULL, '{valid_blob_hash}', "
                        "'text/plain', 20, 'test.txt', NULL, NULL, NULL, NULL, 10, 10)",
                        "CREATE TABLE account_state (id INTEGER PRIMARY KEY AUTOINCREMENT, active_account_id TEXT)",
                        "ANALYZE",
                    ):
                        con.execute(schema)
                    for sql in extra_sql:
                        con.executescript(sql)

            create_db()
            for release in (
                "2.4.0",
                "2.4.1",
                "2.4.2",
                "2.4.3",
                "2.4.5",
                "2.5.0",
                "2.6.0",
            ):
                with self.subTest(release=release):
                    box = fake_box()
                    box.run.side_effect = [
                        SimpleNamespace(stdout=f"opencode v{release}\n"),
                        SimpleNamespace(stdout=str(candidate) + "\n"),
                    ]
                    fenced = reader.assert_host_safe(
                        box,
                        None,
                        {**DATA, "opencode_version": release},
                        {"XDG_DATA_HOME": str(data_home)},
                        lambda: 5,
                        purge_destination=True,
                    )
                    self.assertEqual(fenced["OPENCODE_FLAGS"], FENCED_24_PLUS_FLAGS)
                    parsed = json.loads(fenced["OPENCODE_CONFIG_CONTENT"])
                    self.assertIs(parsed["automations"], False)
                    self.assertEqual(parsed["experimental"], {"all_flags": False})
            # Reader profile admits audited 2.5.x and canonical 2.6+ via SNAPSHOT_2X,
            # while refusing prereleases, build suffixes, and 3.x without running native.
            self.assertEqual(reader.snapshot_profile("2.5.0"), reader.SNAPSHOT_25)
            self.assertEqual(reader.snapshot_profile("2.6.0"), reader.SNAPSHOT_2X)
            self.assertIn(reader.SNAPSHOT_2X, reader.SNAPSHOT_24_PLUS)
            self.assertIn(reader.SNAPSHOT_2X, reader.SUBAGENT_SNAPSHOT_PROFILES)
            self.assertIsNone(reader.audited_disconnect("2.6.0"))
            box = fake_box()
            box.run.side_effect = [
                SimpleNamespace(stdout="opencode v2.6.0\n"),
                SimpleNamespace(stdout=str(candidate) + "\n"),
            ]
            fenced_26 = reader.assert_host_safe(
                box,
                None,
                {**DATA, "opencode_version": "2.6.0"},
                {"XDG_DATA_HOME": str(data_home)},
                lambda: 5,
            )
            self.assertEqual(fenced_26["OPENCODE_FLAGS"], FENCED_24_PLUS_FLAGS)
            for rejected in ("2.6.0-beta.1", "2.6.0+local", "3.0.0"):
                with self.subTest(rejected=rejected):
                    self.assertIsNone(reader.snapshot_profile(rejected))
                    box = fake_box()
                    with self.assertRaisesRegex(BoxError, "unsupported-version"):
                        reader.assert_host_safe(
                            box,
                            None,
                            {**DATA, "opencode_version": rejected},
                            {"XDG_DATA_HOME": str(data_home)},
                            lambda: 5,
                        )
                    box.run.assert_not_called()

            for unsupported in (
                "1.19.5",
                "2.0.0",
                "2.2.6",
                "2.3.0",
                "2.3.2",
                "2.4.5-rc1",
                "2.5.0+local",
                "2.4.01",
                "3.0.0",
                None,
            ):
                with self.subTest(unsupported=unsupported):
                    box = fake_box()
                    with self.assertRaisesRegex(BoxError, "unsupported-version"):
                        reader.assert_host_safe(
                            box,
                            None,
                            {**DATA, "opencode_version": unsupported},
                            {"XDG_DATA_HOME": str(data_home)},
                            lambda: 5,
                            purge_destination=True,
                        )
                    box.run.assert_not_called()

            # Version output mismatch fails closed even on 2.5.0.
            box = fake_box()
            box.run.side_effect = [SimpleNamespace(stdout="opencode v2.4.5\n")]
            with self.assertRaisesRegex(BoxError, "unsupported-version"):
                reader.assert_host_safe(
                    box,
                    None,
                    {**DATA, "opencode_version": "2.5.0"},
                    {"XDG_DATA_HOME": str(data_home)},
                    lambda: 5,
                    purge_destination=True,
                )

            # Schema/state capability refusals fail closed on the host destination too.
            for label, sql, category in (
                (
                    "unknown-table",
                    "CREATE TABLE future_daemon (id TEXT PRIMARY KEY)",
                    "database-schema",
                ),
                (
                    "sqlite-like-wildcard-X",
                    "CREATE TABLE sqliteX (id TEXT PRIMARY KEY)",
                    "database-schema",
                ),
                (
                    "sqlite-like-wildcard-daemon",
                    "CREATE TABLE sqlite2_daemon (id TEXT PRIMARY KEY)",
                    "database-schema",
                ),
                (
                    "sqlite-like-wildcard-upper",
                    "CREATE TABLE SQLITE0_work (id TEXT PRIMARY KEY)",
                    "database-schema",
                ),
                (
                    "virtual-table-audited-name",
                    "CREATE VIRTUAL TABLE event USING fts5vocab(nonexistent, instance)",
                    "database-schema",
                ),
                (
                    "virtual-table-sqliteV",
                    "CREATE VIRTUAL TABLE sqliteV USING fts5(x)",
                    "database-schema",
                ),
                (
                    "unexpected-space-row",
                    "INSERT INTO space VALUES ('sync', 'cursor', 'v1', 1)",
                    "space-state",
                ),
                (
                    "space-value-nul",
                    "UPDATE space SET value = 'abc' || char(0) || 'def'",
                    "space-state",
                ),
                (
                    "space-value-whitespace",
                    "UPDATE space SET value = 'abc def'",
                    "space-state",
                ),
                (
                    "bad-space-schema",
                    "ALTER TABLE space ADD COLUMN extra TEXT",
                    "space-schema",
                ),
                (
                    "bad-blob-v2-schema",
                    "ALTER TABLE blob_v2 ADD COLUMN extra TEXT",
                    "blob-schema",
                ),
                (
                    "blob-v2-missing-cleanup-migration",
                    "DELETE FROM migration WHERE id = '20261202051500_blob_hash_cleanup'",
                    "migration-state",
                ),
                (
                    "blob-v2-zero-cleanup-migration",
                    "UPDATE migration SET time_completed = 0 WHERE id = '20261202051500_blob_hash_cleanup'",
                    "migration-state",
                ),
                (
                    "blob-v2-missing-migration-table",
                    "DROP TABLE migration",
                    "migration-state",
                ),
                (
                    "blob-v2-traversal-id",
                    f"UPDATE blob_v2 SET id = '../opencode.db' WHERE id = '{valid_blob_id}'",
                    "blob-state",
                ),
                (
                    "blob-v2-nul-id",
                    f"UPDATE blob_v2 SET id = '{valid_blob_id}' || char(0) || 'x' WHERE id = '{valid_blob_id}'",
                    "blob-state",
                ),
                (
                    "blob-v2-bad-hash",
                    f"UPDATE blob_v2 SET hash = '{'A' * 64}' WHERE id = '{valid_blob_id}'",
                    "blob-state",
                ),
                (
                    "blob-v2-negative-bytes",
                    f"UPDATE blob_v2 SET bytes = -1 WHERE id = '{valid_blob_id}'",
                    "blob-state",
                ),
                (
                    "blob-v2-negative-created",
                    f"UPDATE blob_v2 SET time_created = -1 WHERE id = '{valid_blob_id}'",
                    "blob-state",
                ),
                (
                    "blob-v2-negative-updated",
                    f"UPDATE blob_v2 SET time_updated = -1 WHERE id = '{valid_blob_id}'",
                    "blob-state",
                ),
                (
                    "push-state",
                    "INSERT INTO kv VALUES ('push:device:1', '{}', 1, 1)",
                    "push-state",
                ),
                (
                    "workspace-idle-kv",
                    "INSERT INTO kv VALUES ('workspace.idle:ws1', '{}', 1, 1)",
                    "workspace-state",
                ),
                (
                    "workspace-nonempty",
                    WORKSPACE_SCHEMA
                    + "; INSERT INTO workspace VALUES ('ws1', 'local', NULL, 1, 1)",
                    "workspace-state",
                ),
                (
                    "workspace-bad-schema",
                    "CREATE TABLE workspace (id TEXT PRIMARY KEY)",
                    "database-schema",
                ),
                (
                    "artifact-bad-schema",
                    "CREATE TABLE artifact (id TEXT PRIMARY KEY)",
                    "database-schema",
                ),
                (
                    "repl-partial",
                    CODEMODE_REPL_SESSION_SCHEMA,
                    "database-schema",
                ),
            ):
                with self.subTest(fault=label):
                    create_db(sql)
                    box = fake_box()
                    box.run.side_effect = [
                        SimpleNamespace(stdout="opencode v2.5.0\n"),
                        SimpleNamespace(stdout=str(candidate) + "\n"),
                    ]
                    with self.assertRaisesRegex(BoxError, category):
                        reader.assert_host_safe(
                            box,
                            None,
                            {**DATA, "opencode_version": "2.5.0"},
                            {"XDG_DATA_HOME": str(data_home)},
                            lambda: 5,
                            purge_destination=True,
                        )

    def test_2x_capability_tables_rejects_null_master_rows_virtual_shadow_and_limits(
        self,
    ):
        for label, mutation in (
            ("null-type", "UPDATE sqlite_master SET type = NULL WHERE name = 'extra'"),
            ("null-name", "UPDATE sqlite_master SET name = NULL WHERE name = 'extra'"),
            ("int-type", "UPDATE sqlite_master SET type = 123 WHERE name = 'extra'"),
            ("int-name", "UPDATE sqlite_master SET name = 123 WHERE name = 'extra'"),
        ):
            with (
                self.subTest(corruption=label),
                contextlib.closing(sqlite3.connect(":memory:")) as con,
            ):
                con.execute(KV_SCHEMA)
                con.execute("CREATE TABLE extra (id INT)")
                con.execute("PRAGMA writable_schema = ON")
                con.execute(mutation)
                with self.assertRaisesRegex(reader.Refusal, "database-schema"):
                    reader._check_2x_capability_tables(con)

        # Direct virtual-table checks via both sqlite_master sql and PRAGMA main.table_list.
        for label, ddl in (
            (
                "fts5vocab-audited-name",
                "CREATE VIRTUAL TABLE event USING fts5vocab(nonexistent, instance)",
            ),
            ("fts5-sqliteV", "CREATE VIRTUAL TABLE sqliteV USING fts5(x)"),
        ):
            with (
                self.subTest(virtual=label),
                contextlib.closing(sqlite3.connect(":memory:")) as con,
            ):
                con.execute(KV_SCHEMA)
                con.execute(ddl)
                with self.assertRaisesRegex(reader.Refusal, "database-schema"):
                    reader._check_2x_capability_tables(con)

        # PRAGMA main.table_list rejects virtual, shadow, excess rows (>128), and mismatches.
        class _FakeCursor:
            def __init__(self, rows):
                self._rows = rows

            def fetchone(self):
                return self._rows[0] if self._rows else None

            def fetchall(self):
                return list(self._rows)

        for label, listed_rows in (
            (
                "shadow-entry",
                [
                    ("main", "kv", "table", 4, 0, 0),
                    ("main", "event", "shadow", 2, 0, 0),
                ],
            ),
            ("virtual-entry", [("main", "kv", "virtual", 4, 0, 0)]),
            ("too-many-listed", [("main", "kv", "table", 4, 0, 0)] * 129),
            ("mismatched-set", [("main", "sqlite_schema", "table", 5, 0, 0)]),
        ):
            with self.subTest(table_list=label):

                class _Conn:
                    def execute(self, sql, params=()):
                        if "typeof(type)" in sql:
                            return _FakeCursor([])
                        if "SELECT name, sql FROM main.sqlite_master" in sql:
                            return _FakeCursor(
                                [("kv", "CREATE TABLE kv (key TEXT PRIMARY KEY)")]
                            )
                        if sql == "PRAGMA main.table_list":
                            return _FakeCursor(listed_rows)
                        raise AssertionError(sql)

                with self.assertRaisesRegex(reader.Refusal, "database-schema"):
                    reader._check_2x_capability_tables(_Conn())

        # Bounded blob_v2 row cap refuses when rows exceed MAX_BLOB_ENTRIES.
        with contextlib.closing(sqlite3.connect(":memory:")) as con:
            con.execute(KV_SCHEMA)
            con.execute(
                "CREATE TABLE migration (id TEXT PRIMARY KEY, time_completed INTEGER NOT NULL)"
            )
            con.execute(
                "INSERT INTO migration VALUES ('20261202051500_blob_hash_cleanup', 1)"
            )
            con.execute(
                "CREATE TABLE blob_v2 (id TEXT PRIMARY KEY, session_id TEXT, hash TEXT NOT NULL, "
                "mime TEXT NOT NULL, bytes INTEGER NOT NULL, name TEXT, width INTEGER, "
                "height INTEGER, duration_ms INTEGER, metadata TEXT, "
                "time_created INTEGER NOT NULL, time_updated INTEGER NOT NULL)"
            )
            for idx in range(3):
                con.execute(
                    "INSERT INTO blob_v2 VALUES (?, NULL, ?, 'text/plain', 1, NULL, NULL, NULL, NULL, NULL, 1, 1)",
                    (f"blob_{idx:012x}0123456789ABCD", f"{idx:064x}"),
                )
            reader._check_2x_capability_tables(con)
            with (
                patch.object(reader, "MAX_BLOB_ENTRIES", 2),
                self.assertRaisesRegex(reader.Refusal, "blob-state"),
            ):
                reader._check_2x_capability_tables(con)

    def test_2x_capability_tables_admits_v1_migrated_session_share_and_todo_and_refuses_unknown(
        self,
    ):
        with tempfile.TemporaryDirectory() as temporary:
            project_dir = Path(temporary) / "project"
            project_dir.mkdir()
            with contextlib.closing(sqlite3.connect(":memory:")) as con:
                for statement in (
                    AUTOMATION_SCHEMA,
                    JOB_SCHEMA,
                    KV_SCHEMA,
                    "CREATE TABLE machine (id TEXT PRIMARY KEY, time_created INTEGER NOT NULL, key TEXT)",
                    "CREATE TABLE migration (id TEXT PRIMARY KEY, time_completed INTEGER NOT NULL)",
                    "INSERT INTO migration VALUES ('20260127222353_familiar_lady_ursula', 1)",
                    "INSERT INTO migration VALUES ('20261202051500_blob_hash_cleanup', 2)",
                    "CREATE TABLE project (id TEXT PRIMARY KEY, worktree TEXT NOT NULL, vcs TEXT, "
                    "name TEXT, icon_url TEXT, icon_url_override TEXT, icon_color TEXT, "
                    "time_created INTEGER NOT NULL, time_updated INTEGER NOT NULL, "
                    "time_initialized INTEGER, time_active INTEGER NOT NULL, time_archived INTEGER, "
                    "sandboxes TEXT NOT NULL, commands TEXT)",
                    "CREATE TABLE worktree (project_id TEXT NOT NULL, directory TEXT NOT NULL, "
                    "strategy TEXT, time_created INTEGER NOT NULL, PRIMARY KEY (project_id, directory))",
                    "CREATE TABLE space (space TEXT NOT NULL, key TEXT NOT NULL, value TEXT, "
                    "revision INTEGER NOT NULL, PRIMARY KEY (space, key))",
                    "INSERT INTO space VALUES ('', 'epoch', '00000000-0000-0000-0000-000000000000', 0)",
                    "CREATE TABLE blob_v2 (id TEXT PRIMARY KEY, session_id TEXT, hash TEXT NOT NULL, "
                    "mime TEXT NOT NULL, bytes INTEGER NOT NULL, name TEXT, width INTEGER, "
                    "height INTEGER, duration_ms INTEGER, metadata TEXT, "
                    "time_created INTEGER NOT NULL, time_updated INTEGER NOT NULL)",
                    "CREATE TABLE session_v2 (id TEXT PRIMARY KEY)",
                    "CREATE TABLE session_message (id TEXT PRIMARY KEY)",
                    "CREATE TABLE session_part (id TEXT PRIMARY KEY)",
                    "CREATE TABLE session (id TEXT PRIMARY KEY)",
                    "CREATE TABLE message (id TEXT PRIMARY KEY)",
                    "CREATE TABLE part (id TEXT PRIMARY KEY)",
                    "CREATE TABLE session_share (session_id TEXT PRIMARY KEY, id TEXT NOT NULL, "
                    "secret TEXT NOT NULL, url TEXT NOT NULL, time_created INTEGER NOT NULL, "
                    "time_updated INTEGER NOT NULL)",
                    "CREATE TABLE todo (session_id TEXT NOT NULL, content TEXT NOT NULL, "
                    "status TEXT NOT NULL, priority TEXT NOT NULL, position INTEGER NOT NULL, "
                    "time_created INTEGER NOT NULL, time_updated INTEGER NOT NULL, "
                    "PRIMARY KEY (session_id, position))",
                    "INSERT INTO kv VALUES ('migration.v1-v2', '{\"phase\":\"completed\"}', 1, 1)",
                ):
                    con.execute(statement)
                names = reader._check_2x_capability_tables(con)
                self.assertTrue(
                    {"session", "message", "part", "session_share", "todo"} <= names
                )
                self.assertIsNone(
                    reader._history_source_2x_refusal(con, str(project_dir))
                )
                # Removing the completed v1-v2 marker refuses even if only session_share/todo remain.
                con.execute("DROP TABLE session")
                con.execute("DROP TABLE message")
                con.execute("DROP TABLE part")
                con.execute("DELETE FROM kv WHERE key = 'migration.v1-v2'")
                with self.assertRaisesRegex(reader.Refusal, "migration-state"):
                    reader._check_2x_capability_tables(con)
                self.assertEqual(
                    reader._history_source_2x_refusal(con, str(project_dir)),
                    "migration-state",
                )
                con.execute(
                    "INSERT INTO kv VALUES ('migration.v1-v2', '{\"phase\":\"completed\"}', 1, 1)"
                )
                self.assertIsNone(
                    reader._history_source_2x_refusal(con, str(project_dir))
                )
                # Audited v2.5.1 env_secret table is admitted with exact schema and
                # disabled via -env_secrets; wrong schema still fails closed.
                con.execute(
                    "CREATE TABLE env_secret ("
                    "id TEXT PRIMARY KEY, name TEXT NOT NULL, scope TEXT NOT NULL, "
                    "scope_key TEXT NOT NULL, project_id TEXT, value TEXT NOT NULL, "
                    "time_created INTEGER NOT NULL, time_updated INTEGER NOT NULL)"
                )
                self.assertIn("env_secret", reader._check_2x_capability_tables(con))
                self.assertIsNone(
                    reader._history_source_2x_refusal(con, str(project_dir))
                )
                con.execute("DROP TABLE env_secret")
                con.execute("CREATE TABLE env_secret (id TEXT PRIMARY KEY)")
                with self.assertRaisesRegex(reader.Refusal, "database-schema"):
                    reader._check_2x_capability_tables(con)
                con.execute("DROP TABLE env_secret")
                # Audited v2.6.x blob_ref_v2 and session_asset tables are admitted
                # with exact schemas/PKs; wrong schemas or missing blob_v2 fail closed.
                con.execute(
                    "CREATE TABLE blob_ref_v2 ("
                    "session_id TEXT NOT NULL, message_id TEXT NOT NULL, "
                    "blob_id TEXT NOT NULL, seq INTEGER NOT NULL, "
                    "PRIMARY KEY (session_id, message_id, blob_id))"
                )
                con.execute(
                    "CREATE TABLE session_asset ("
                    "id TEXT PRIMARY KEY, session_id TEXT NOT NULL, message_id TEXT NOT NULL, "
                    "seq INTEGER NOT NULL, position INTEGER NOT NULL, call_id TEXT, "
                    "source TEXT NOT NULL, type TEXT NOT NULL, mime TEXT NOT NULL, name TEXT, "
                    "key TEXT NOT NULL, blob_id TEXT, path TEXT, environment_id TEXT, "
                    "bytes INTEGER, width INTEGER, height INTEGER, duration_ms INTEGER, "
                    "text TEXT, time_created INTEGER NOT NULL, time_updated INTEGER NOT NULL)"
                )
                found = reader._check_2x_capability_tables(con)
                self.assertIn("blob_ref_v2", found)
                self.assertIn("session_asset", found)
                self.assertIsNone(
                    reader._history_source_2x_refusal(con, str(project_dir))
                )
                con.execute("DROP TABLE session_asset")
                con.execute("CREATE TABLE session_asset (id TEXT PRIMARY KEY)")
                with self.assertRaisesRegex(reader.Refusal, "database-schema"):
                    reader._check_2x_capability_tables(con)
                con.execute("DROP TABLE session_asset")
                con.execute("DROP TABLE blob_ref_v2")
                con.execute(
                    "CREATE TABLE blob_ref_v2 ("
                    "session_id TEXT NOT NULL, message_id TEXT NOT NULL, "
                    "blob_id TEXT NOT NULL, seq INTEGER NOT NULL, "
                    "PRIMARY KEY (blob_id, session_id, message_id))"
                )
                with self.assertRaisesRegex(reader.Refusal, "database-schema"):
                    reader._check_2x_capability_tables(con)
                con.execute("DROP TABLE blob_ref_v2")
                # Unknown tables still fail closed with database-schema.
                con.execute("CREATE TABLE future_legacy_extra (id TEXT PRIMARY KEY)")
                with self.assertRaisesRegex(reader.Refusal, "database-schema"):
                    reader._check_2x_capability_tables(con)
                self.assertEqual(
                    reader._history_source_2x_refusal(con, str(project_dir)),
                    "database-schema",
                )

    def test_26x_automation_timeout_and_job_recovery_extensions(self):
        # 2.6.x automation.timeout nullable TEXT column is admitted; wrong type refuses.
        with contextlib.closing(sqlite3.connect(":memory:")) as con:
            con.execute(
                AUTOMATION_SCHEMA.replace(
                    "last_output TEXT, ", "last_output TEXT, timeout TEXT, "
                )
            )
            self.assertEqual(
                reader._check_scheduler(con, reader.SNAPSHOT_2X), "automation"
            )
        with contextlib.closing(sqlite3.connect(":memory:")) as con:
            con.execute(
                AUTOMATION_SCHEMA.replace(
                    "last_output TEXT, ", "last_output TEXT, timeout INTEGER, "
                )
            )
            with self.assertRaisesRegex(reader.Refusal, "schedule-schema"):
                reader._check_scheduler(con, reader.SNAPSHOT_2X)
        with contextlib.closing(sqlite3.connect(":memory:")) as con:
            con.execute(
                AUTOMATION_SCHEMA.replace(
                    "last_output TEXT, ", "last_output TEXT, timeout TEXT NOT NULL, "
                )
            )
            with self.assertRaisesRegex(reader.Refusal, "schedule-schema"):
                reader._check_scheduler(con, reader.SNAPSHOT_2X)

        # 2.6.x shell.persistent (bool) and subagent.afterSeq (non-negative int) are
        # admitted; invalid types and non-shell/subagent kinds (video/codemode) refuse.
        def check_job(kind, ident, child, recovery):
            with contextlib.closing(sqlite3.connect(":memory:")) as con:
                con.execute(JOB_SCHEMA)
                con.execute(KV_SCHEMA)
                con.execute(
                    "INSERT INTO job VALUES ("
                    "'msg_1', ?, 'ses_parent', ?, ?, NULL, 'running', NULL, NULL, ?, 1, 1)",
                    (ident, child, kind, json.dumps(recovery)),
                )
                reader._check_jobs(con, time.monotonic() + 5)

        check_job(
            "shell",
            "sh_1",
            None,
            {
                "kind": "shell",
                "sessionID": "ses_parent",
                "shellID": "sh_1",
                "command": "echo hi",
                "persistent": True,
            },
        )
        check_job(
            "subagent",
            "ses_child",
            "ses_child",
            {
                "kind": "subagent",
                "parentSessionID": "ses_parent",
                "childSessionID": "ses_child",
                "agent": "explore",
                "description": "scan",
                "afterSeq": 4,
                "outstanding": [
                    {
                        "kind": "shell",
                        "sessionID": "ses_child",
                        "shellID": "sh_2",
                        "command": "pwd",
                        "persistent": False,
                    }
                ],
            },
        )
        for bad_kind, bad_ident, bad_child, bad_recovery, expected in (
            (
                "shell",
                "sh_1",
                None,
                {
                    "kind": "shell",
                    "sessionID": "ses_parent",
                    "shellID": "sh_1",
                    "command": "echo hi",
                    "persistent": 1,
                },
                "job-metadata",
            ),
            (
                "subagent",
                "ses_child",
                "ses_child",
                {
                    "kind": "subagent",
                    "parentSessionID": "ses_parent",
                    "childSessionID": "ses_child",
                    "agent": "explore",
                    "description": "scan",
                    "afterSeq": True,
                },
                "job-metadata",
            ),
            (
                "subagent",
                "ses_child",
                "ses_child",
                {
                    "kind": "subagent",
                    "parentSessionID": "ses_parent",
                    "childSessionID": "ses_child",
                    "agent": "explore",
                    "description": "scan",
                    "afterSeq": -1,
                },
                "job-metadata",
            ),
            (
                "video",
                "vid_1",
                None,
                {
                    "kind": "video",
                    "sessionID": "ses_parent",
                    "path": "a.mp4",
                    "videoID": "vid_1",
                },
                "job-kind",
            ),
            (
                "codemode",
                "cm_1",
                None,
                {"kind": "codemode", "sessionID": "ses_parent", "jobID": "cm_1"},
                "job-kind",
            ),
        ):
            with self.subTest(
                bad_kind=bad_kind, expected=expected, bad_recovery=bad_recovery
            ):
                with self.assertRaisesRegex(reader.Refusal, expected):
                    check_job(bad_kind, bad_ident, bad_child, bad_recovery)

    def test_2x_capability_tables_admit_inert_legacy_drizzle_migrations(self):
        with tempfile.TemporaryDirectory() as tmp:
            project_dir = Path(tmp) / "project"
            project_dir.mkdir()
            db_path = Path(tmp) / "host-v251.db"

            def seed_db(con):
                for statement in (
                    AUTOMATION_SCHEMA,
                    JOB_SCHEMA,
                    KV_SCHEMA,
                    "CREATE TABLE machine (id TEXT PRIMARY KEY, time_created INTEGER NOT NULL, key TEXT)",
                    "CREATE TABLE migration (id TEXT PRIMARY KEY, time_completed INTEGER NOT NULL)",
                    "INSERT INTO migration VALUES ('20261202051500_blob_hash_cleanup', 1)",
                    "INSERT INTO migration VALUES ('20261209143635_add_env_secret', 2)",
                    "CREATE TABLE project (id TEXT PRIMARY KEY, worktree TEXT NOT NULL, vcs TEXT, name TEXT, "
                    "icon_url TEXT, icon_url_override TEXT, icon_color TEXT, time_created INTEGER NOT NULL, "
                    "time_updated INTEGER NOT NULL, time_initialized INTEGER, time_active INTEGER NOT NULL, "
                    "time_archived INTEGER, sandboxes TEXT NOT NULL, commands TEXT)",
                    "CREATE TABLE worktree (project_id TEXT NOT NULL, directory TEXT NOT NULL, "
                    "strategy TEXT, time_created INTEGER NOT NULL, PRIMARY KEY (project_id, directory))",
                    "CREATE TABLE space (space TEXT NOT NULL, key TEXT NOT NULL, value TEXT, revision INTEGER NOT NULL, PRIMARY KEY (space, key))",
                    "INSERT INTO space VALUES ('', 'epoch', '00000000-0000-0000-0000-000000000000', 0)",
                    "CREATE TABLE blob_v2 (id TEXT PRIMARY KEY, session_id TEXT, hash TEXT NOT NULL, "
                    "mime TEXT NOT NULL, bytes INTEGER NOT NULL, name TEXT, width INTEGER, "
                    "height INTEGER, duration_ms INTEGER, metadata TEXT, "
                    "time_created INTEGER NOT NULL, time_updated INTEGER NOT NULL)",
                    "CREATE TABLE session_v2 (id TEXT PRIMARY KEY)",
                    "CREATE TABLE session_message (id TEXT PRIMARY KEY)",
                    "CREATE TABLE session_part (id TEXT PRIMARY KEY)",
                    "CREATE TABLE env_secret (id TEXT PRIMARY KEY, name TEXT NOT NULL, scope TEXT NOT NULL, "
                    "scope_key TEXT NOT NULL, project_id TEXT, value TEXT NOT NULL, "
                    "time_created INTEGER NOT NULL, time_updated INTEGER NOT NULL)",
                ):
                    con.execute(statement)

            # Classic Drizzle schema (with AUTOINCREMENT -> sqlite_sequence) on early-2.x upgraded host DB.
            with contextlib.closing(sqlite3.connect(db_path)) as con:
                seed_db(con)
                con.execute(
                    "CREATE TABLE __drizzle_migrations ("
                    "id INTEGER PRIMARY KEY AUTOINCREMENT, hash TEXT NOT NULL, created_at NUMERIC)"
                )
                con.execute(
                    "INSERT INTO __drizzle_migrations (hash, created_at) VALUES ('abc', 1770000000000)"
                )
                con.commit()
                self.assertIn(
                    "__drizzle_migrations", reader._check_2x_capability_tables(con)
                )
                self.assertIsNone(
                    reader._history_source_2x_refusal(con, str(project_dir))
                )
            db_path.chmod(0o600)
            reader._check_database(db_path, version="2.5.1", capability_2x=False)

            # Named Drizzle schema variant (with and without effect-drizzle-sqlite applied_at) is also admitted.
            for good_ddl in (
                "CREATE TABLE __drizzle_migrations ("
                "id INTEGER PRIMARY KEY, hash TEXT, created_at INTEGER, name TEXT)",
                "CREATE TABLE __drizzle_migrations ("
                "id INTEGER PRIMARY KEY, hash text NOT NULL, created_at numeric, name text, applied_at TEXT)",
                "CREATE TABLE __drizzle_migrations ("
                "id INTEGER PRIMARY KEY, hash text NOT NULL, name text, applied_at TEXT)",
            ):
                with self.subTest(ddl=good_ddl):
                    with contextlib.closing(sqlite3.connect(":memory:")) as con:
                        seed_db(con)
                        con.execute(good_ddl)
                        self.assertIn(
                            "__drizzle_migrations",
                            reader._check_2x_capability_tables(con),
                        )

            # Real OpenCode 1.2.24+ effect-drizzle-sqlite 5-column journal passes full _check_database.
            db_v1_path = Path(tmp) / "host-v251-effect-drizzle.db"
            with contextlib.closing(sqlite3.connect(db_v1_path)) as con:
                seed_db(con)
                con.execute(
                    'CREATE TABLE "__drizzle_migrations" ('
                    "id INTEGER PRIMARY KEY, hash text NOT NULL, "
                    "created_at numeric, name text, applied_at TEXT)"
                )
                con.execute(
                    "INSERT INTO __drizzle_migrations (hash, created_at, name, applied_at) "
                    "VALUES ('', 1769552633000, '20260127222353_familiar_lady_ursula', '2026-03-09T00:00:00.000Z')"
                )
                con.commit()
            db_v1_path.chmod(0o600)
            reader._check_database(db_v1_path, version="2.5.1", capability_2x=False)

            with contextlib.closing(sqlite3.connect(":memory:")) as con:
                seed_db(con)
                con.execute(
                    "CREATE TABLE __drizzle_migrations ("
                    "id INTEGER PRIMARY KEY, hash TEXT, created_at INTEGER, name TEXT, applied_at TEXT)"
                )
                self.assertIn(
                    "__drizzle_migrations", reader._check_2x_capability_tables(con)
                )

                # V1 tables alongside __drizzle_migrations still require completed v1-v2 marker.
                con.execute("CREATE TABLE session (id TEXT PRIMARY KEY)")
                with self.assertRaisesRegex(reader.Refusal, "migration-state"):
                    reader._check_2x_capability_tables(con)
                con.execute(
                    "INSERT INTO kv VALUES ('migration.v1-v2', '{\"phase\":\"completed\"}', 1, 1)"
                )
                self.assertIn(
                    "__drizzle_migrations", reader._check_2x_capability_tables(con)
                )

                # Empty, corrupt, or missing native migration table fails closed.
                con.execute("DELETE FROM migration")
                with self.assertRaisesRegex(reader.Refusal, "migration-state"):
                    reader._check_2x_capability_tables(con)
                con.execute(
                    "INSERT INTO migration VALUES ('20261202051500_blob_hash_cleanup', 0)"
                )
                with self.assertRaisesRegex(reader.Refusal, "migration-state"):
                    reader._check_2x_capability_tables(con)
                con.execute("DROP TABLE migration")
                with self.assertRaisesRegex(reader.Refusal, "migration-state"):
                    reader._check_2x_capability_tables(con)

            # Unexpected/non-Drizzle columns, wrong types, generated columns, views,
            # and triggers fail closed.
            for bad_ddl in (
                "CREATE TABLE __drizzle_migrations (id INTEGER PRIMARY KEY, hash TEXT, created_at NUMERIC, extra TEXT)",
                "CREATE TABLE __drizzle_migrations (id INTEGER PRIMARY KEY, hash TEXT, created_at NUMERIC, name TEXT, applied_at TEXT, extra TEXT)",
                "CREATE TABLE __drizzle_migrations (id INTEGER PRIMARY KEY, hash TEXT, created_at NUMERIC, applied_at TEXT)",
                "CREATE TABLE __drizzle_migrations (name TEXT, created_at NUMERIC, applied_at TEXT)",
                "CREATE TABLE __drizzle_migrations (applied_at TEXT)",
                "CREATE TABLE __drizzle_migrations (id INTEGER PRIMARY KEY, hash TEXT, created_at NUMERIC, name TEXT, applied_at INTEGER)",
                "CREATE TABLE __drizzle_migrations (id INTEGER PRIMARY KEY, hash TEXT, created_at NUMERIC, name TEXT, applied_at BLOB)",
                "CREATE TABLE __drizzle_migrations (id INTEGER PRIMARY KEY, hash TEXT, name TEXT, applied_at TEXT GENERATED ALWAYS AS (hash) STORED)",
                "CREATE TABLE __drizzle_migrations (id INTEGER PRIMARY KEY, hash TEXT, name TEXT, applied_at TEXT GENERATED ALWAYS AS (hash) VIRTUAL)",
                "CREATE TABLE __drizzle_migrations (id INTEGER PRIMARY KEY, hash TEXT)",
                "CREATE TABLE __drizzle_migrations (created_at NUMERIC)",
                "CREATE TABLE __drizzle_migrations (name TEXT)",
                "CREATE TABLE __drizzle_migrations (id TEXT, hash TEXT, created_at NUMERIC)",
                "CREATE TABLE __drizzle_migrations (id INTEGER PRIMARY KEY, hash BLOB, created_at NUMERIC)",
                "CREATE TABLE __drizzle_migrations (id INTEGER PRIMARY KEY, hash TEXT, created_at BLOB)",
                "CREATE TABLE __drizzle_migrations (id INTEGER PRIMARY KEY, hash TEXT, created_at NUMERIC, name INTEGER)",
                "CREATE TABLE __drizzle_migrations (id INTEGER PRIMARY KEY, hash TEXT, name TEXT GENERATED ALWAYS AS (hash) STORED)",
                "CREATE TABLE __drizzle_migrations (id INTEGER PRIMARY KEY, hash TEXT, name TEXT GENERATED ALWAYS AS (hash) VIRTUAL)",
                "CREATE VIEW __drizzle_migrations AS SELECT 1 AS created_at",
            ):
                with self.subTest(ddl=bad_ddl):
                    with contextlib.closing(sqlite3.connect(":memory:")) as con:
                        seed_db(con)
                        con.execute(bad_ddl)
                        with self.assertRaisesRegex(reader.Refusal, "database-schema"):
                            reader._check_2x_capability_tables(con)

            with contextlib.closing(sqlite3.connect(":memory:")) as con:
                seed_db(con)
                con.execute(
                    "CREATE TABLE __drizzle_migrations (id SERIAL PRIMARY KEY, hash TEXT NOT NULL, created_at NUMERIC)"
                )
                con.execute(
                    "CREATE TRIGGER trg_drizzle AFTER INSERT ON __drizzle_migrations BEGIN SELECT 1; END"
                )
                with self.assertRaisesRegex(reader.Refusal, "database-schema"):
                    reader._check_2x_capability_tables(con)

    def test_guarded_purge_requires_completed_legacy_auth_migration_evidence(self):
        with contextlib.closing(sqlite3.connect(":memory:")) as connection:
            connection.execute("CREATE TABLE session_v2(id TEXT PRIMARY KEY)")
            connection.execute(
                "CREATE TABLE migration(id TEXT PRIMARY KEY, time_completed)"
            )
            identity = "20260805200742_import_legacy_credentials"
            for value, completed in (
                (None, False),
                ("old", False),
                (0, False),
                (10, True),
            ):
                with self.subTest(completed=value):
                    connection.execute("DELETE FROM migration")
                    if value is not None:
                        connection.execute(
                            "INSERT INTO migration VALUES(?, ?)", (identity, value)
                        )
                    if completed:
                        reader._require_completed_legacy_auth_import(connection)
                    else:
                        with self.assertRaisesRegex(reader.Refusal, "host-legacy-auth"):
                            reader._require_completed_legacy_auth_import(connection)

    def setUp(self):
        system = patch.object(reader, "_check_system_config")
        system.start()
        self.addCleanup(system.stop)
        temporary = tempfile.TemporaryDirectory(prefix="history-host-state-")
        self.addCleanup(temporary.cleanup)
        state = patch.dict(os.environ, {"XDG_STATE_HOME": temporary.name})
        state.start()
        self.addCleanup(state.stop)

    def test_changed_host_native_version_refuses_before_path_or_store_projection(self):
        for expected, actual in (
            ("2.2.6", "2.2.7"),
            ("2.3.2", "2.3.47"),
            ("2.4.1", "2.4.2"),
        ):
            with self.subTest(expected=expected, actual=actual):
                box = fake_box()
                box.run.side_effect = None
                box.run.return_value.stdout = "opencode v" + actual + "\n"
                with patch.object(reader, "_check_database") as guard:
                    with self.assertRaisesRegex(BoxError, "unsupported-version"):
                        reader.assert_host_safe(
                            box,
                            Path("/synthetic/workspace.json"),
                            {**DATA, "opencode_version": expected},
                            {"XDG_DATA_HOME": "/synthetic/native-data"},
                            lambda: 3,
                        )
                guard.assert_not_called()
                self.assertEqual(box.run.call_count, 1)
                self.assertEqual(box.run.call_args.args[0], ["opencode", "--version"])

    def test_stable_series_profiles_require_exact_native_versions_and_fail_closed(self):
        profiles = {
            "2.2.6": "2.2",
            "2.2.7": "2.2",
            **dict.fromkeys(STABLE_23_VERSIONS, "2.3"),
            **dict.fromkeys(STABLE_24_VERSIONS, "2.4"),
            **dict.fromkeys(STABLE_25_VERSIONS, "2.5"),
            **dict.fromkeys(STABLE_2X_VERSIONS, reader.SNAPSHOT_2X),
        }
        supported = tuple(profiles)
        for release in supported:
            self.assertEqual(reader.snapshot_profile(release), profiles[release])
            for output in (release, "opencode v" + release + "\n", "v" + release):
                with self.subTest(release=release, output=output):
                    reader._check_version(output, release)
            for changed in (
                *(version for version in supported if version != release),
                "2.6.0-rc.1",
                "2.6.0+custom",
                "2.3.0+unknown",
                "2.3.0-dev",
                "2.5.0-rc1",
            ):
                with self.subTest(release=release, changed=changed):
                    with self.assertRaisesRegex(reader.Refusal, "unsupported-version"):
                        reader._check_version(changed, release)
        for unknown in (
            None,
            False,
            2.3,
            ["2.3.2"],
            {"version": "2.3.2"},
            "",
            "2.2.8",
            "2.6.0-beta.1",
            "2.6.0-rc.1",
            "2.6.0+local",
            "2.6.0+custom",
            "2.06.0",
            "2.6.01",
            "2.6.٢",
            "2.5.01",
            "2.5.00",
            "2.5.٢",
            "2.5.0+unreviewed",
            "2.5.0+local",
            "2.5.0-dev",
            "2.5.0-rc1",
            "2.4.01",
            "2.4.1+unreviewed",
            "2.4.1-dev",
            "3.0.0",
            "3.3.0",
            "2.3",
            "2.3.-1",
            "2.3.00",
            "2.3.01",
            "2.3.٠",
            "2.3.١",
            "2.3.1٢",
            "2.3.2\n",
            " 2.3.2",
            "v2.3.2",
            "2.3.0+unknown",
            "2.3.2+unknown",
            "2.3.2-dev",
        ):
            with self.subTest(unknown=unknown):
                self.assertIsNone(reader.snapshot_profile(unknown))
                box = fake_box()
                with self.assertRaisesRegex(BoxError, "unsupported-version"):
                    reader.assert_host_safe(
                        box, None, {**DATA, "opencode_version": unknown}, {}, lambda: 5
                    )
                box.run.assert_not_called()

    def test_230_destination_system_guard_precedes_all_native_commands(self):
        box = fake_box()
        with (
            patch.object(
                reader,
                "_check_system_config",
                side_effect=reader.Refusal("system-config"),
            ),
            self.assertRaisesRegex(BoxError, "system-config"),
        ):
            reader.assert_host_safe(
                box, None, {**DATA, "opencode_version": "2.3.0"}, {}, lambda: 5
            )
        box.run.assert_not_called()

    def test_24_observes_real_host_service_namespace_without_reading_markers(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            host_state = root / "host-state"
            directory = host_state / "opencode"
            directory.mkdir(parents=True)
            data = {**DATA, "opencode_version": "2.4.2"}
            env = {
                "XDG_DATA_HOME": str(root / "native-data"),
                "XDG_STATE_HOME": str(root / "fenced"),
            }
            with patch.dict(os.environ, {"XDG_STATE_HOME": str(host_state)}):
                for name in (
                    "service.json",
                    "service-preview.json",
                    "service-synthetic.json",
                ):
                    with self.subTest(name=name):
                        marker = directory / name
                        marker.symlink_to(root / "never-read")
                        box = fake_box()
                        with self.assertRaisesRegex(BoxError, "host-service-state"):
                            reader.assert_host_safe(box, None, data, env, lambda: 5)
                        box.run.assert_not_called()
                        self.assertTrue(marker.is_symlink())
                        marker.unlink()
                reader._check_24_host_service(time.monotonic() + 2)
                directory.chmod(0o777)
                with self.assertRaisesRegex(reader.Refusal, "host-service-state"):
                    reader._check_24_host_service(time.monotonic() + 2)

    def test_fence_keeps_public_store_selectors_but_no_credentials_or_execution_config(
        self,
    ):
        original = {
            "PATH": "/usr/bin",
            "HOME": "/home/example",
            "XDG_DATA_HOME": "/synthetic/data",
            "XDG_STATE_HOME": "/synthetic/state",
            "OPENCODE_DB": "target.db",
            "OPENCODE_CONFIG_DIR": "/synthetic/config",
            "OPENCODE_TEST_HOME": "/synthetic/empty",
            "OPENCODE_DISABLE_CHANNEL_DB": "1",
            "OPENCODE_FLAGS": "all",
            "OPENCODE_CONFIG": "/private/profile",
            "OPENCODE_CONFIG_CONTENT": "private-sentinel",
            "OPENCODE_AUTH_CONTENT": "private-sentinel",
            "OPENCODE_PASSWORD": "private-sentinel",
            "ANTHROPIC_API_KEY": "private-sentinel",
            "CUSTOM_SECRET": "private-sentinel",
            "NODE_OPTIONS": "private-sentinel",
            "PYTHONPATH": "private-sentinel",
        }
        copy = dict(original)
        result = reader.fence_environment(original)
        self.assertEqual(original, copy)
        self.assertNotIn("private-sentinel", repr(result))
        for name in (
            "HOME",
            "XDG_DATA_HOME",
            "XDG_STATE_HOME",
            "OPENCODE_DB",
            "OPENCODE_CONFIG_DIR",
            "OPENCODE_TEST_HOME",
            "OPENCODE_DISABLE_CHANNEL_DB",
        ):
            self.assertEqual(result[name], original[name])
        self.assertEqual(result["OPENCODE_FLAGS"], "-schedules")
        self.assertEqual(result["OPENCODE_CONFIG_PROJECT_DISABLE"], "1")
        settings = json.loads(result["OPENCODE_CONFIG_CONTENT"])
        for name in ("snapshots", "formatter", "warming"):
            self.assertIs(settings[name], False)
        self.assertEqual(settings["update"], "disable")
        self.assertEqual(
            settings["policies"],
            [
                {"action": action, "resource": "*", "effect": "deny"}
                for action in ("plugin.use", "provider.use", "tool.use")
            ],
        )
        for release in ("2.4.1", "2.5.0", "2.6.0"):
            with self.subTest(release=release):
                current = reader.fence_environment(original, version=release)
                current_settings = json.loads(current["OPENCODE_CONFIG_CONTENT"])
                self.assertEqual(current["OPENCODE_FLAGS"], FENCED_24_PLUS_FLAGS)
                self.assertEqual(
                    current_settings,
                    {
                        **settings,
                        "automations": False,
                        "experimental": {"all_flags": False},
                    },
                )
                self.assertNotIn("private-sentinel", repr(current))

    def test_host_destination_uses_native_path_handler_and_local_guard_only(self):
        box = fake_box()
        with tempfile.TemporaryDirectory(prefix="history-host-test-") as temporary:
            database = Path(temporary) / "absent.db"
            box.run.return_value.stdout = str(database) + "\n"
            result = reader.assert_host_safe(
                box,
                Path(temporary) / "workspace.json",
                DATA,
                {"OPENCODE_DB": "custom.db", "CUSTOM_SECRET": "private-sentinel"},
                lambda: 3,
            )
            self.assertFalse(database.exists())
            self.assertEqual(result["OPENCODE_DB"], "custom.db")
            box.host_command.assert_called_once_with(DATA, "debug", "paths", "db")
            call = box.run.call_args
            self.assertEqual(call.args[0], ["opencode", "debug", "paths", "db"])
            self.assertTrue(call.kwargs["private"])
            self.assertTrue(call.kwargs["capture"])
            self.assertEqual(call.kwargs["timeout"], 3)
            self.assertNotIn("private-sentinel", repr(call))
            with (
                contextlib.closing(sqlite3.connect(database)) as connection,
                connection,
            ):
                connection.execute(SCHEMA)
                connection.execute("INSERT INTO schedule (id) VALUES ('private-id')")
            with self.assertRaisesRegex(BoxError, "schedule-present"):
                reader.assert_host_safe(box, None, DATA, {}, lambda: 3)

    def test_host_probe_masks_errors_and_refuses_bad_paths_and_unknown_versions(self):
        for value in ("", ":memory:", "/tmp/a\n/tmp/b", "/tmp/\0bad", "/" + "x" * 4097):
            with self.subTest(value=value):
                box = fake_box()
                box.run.return_value.stdout = value
                with self.assertRaisesRegex(BoxError, "host-database-path"):
                    reader.assert_host_safe(box, None, DATA, {}, lambda: 5)
        box = fake_box()
        box.run.side_effect = BoxError("private-sentinel")
        with self.assertRaisesRegex(BoxError, "host-database-probe") as raised:
            reader.assert_host_safe(box, None, DATA, {}, lambda: 5)
        self.assertNotIn("private-sentinel", str(raised.exception))
        box.run.reset_mock()
        with self.assertRaisesRegex(BoxError, "unsupported-version"):
            reader.assert_host_safe(
                box, None, {**DATA, "opencode_version": "2.2.8"}, {}, lambda: 5
            )
        box.run.assert_not_called()

    def test_native_destination_filename_whitespace_is_not_stripped(self):
        box = fake_box()
        with tempfile.TemporaryDirectory(prefix="history-host-test-") as temporary:
            database = Path(temporary) / "store with trailing space "
            with (
                contextlib.closing(sqlite3.connect(database)) as connection,
                connection,
            ):
                connection.execute(SCHEMA)
                connection.execute("INSERT INTO schedule (id) VALUES ('private-id')")
            box.run.return_value.stdout = str(database) + "\n"
            with self.assertRaisesRegex(BoxError, "schedule-present"):
                reader.assert_host_safe(box, None, DATA, {}, lambda: 5)


class PinnedDestinationVersionTests(unittest.TestCase):
    """Real destination guards/admission; substitute only native process I/O."""

    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        stack.enter_context(
            patch.dict(
                os.environ,
                {
                    "HOME": str(self.root),
                    "PATH": os.defpath,
                    "XDG_DATA_HOME": str(self.root / "data"),
                    "XDG_STATE_HOME": str(self.root / "state"),
                },
                clear=True,
            )
        )
        self.path = self.root / "workspace.json"
        self.controller = self.root / "controller"
        self.controller.mkdir()
        self.data = {**DATA, "project": str(self.root / "project")}
        launcher.atomic_json(self.path, self.data)
        self.stop_token = workspace_control.capture(self.path)
        self.executable = self.root / "opencode"
        shutil.copyfile("/bin/sh", self.executable)
        self.executable.chmod(0o700)
        stack.enter_context(
            patch.object(
                runtime_safeguard.shutil, "which", return_value=self.executable
            )
        )
        self.host = stack.enter_context(runtime_safeguard.pinned_host(launcher))
        self.database = self.root / "native.db"
        self.version = self.data["opencode_version"]
        self.archives = {}
        self.calls, self.admissions = [], []
        self.system = stack.enter_context(patch.object(reader, "_check_system_config"))
        admit = workspace_control.admission

        @contextlib.contextmanager
        def observed_admission(*args, **kwargs):
            with admit(*args, **kwargs):
                self.admissions.append(len(self.calls))
                yield

        stack.enter_context(
            patch.object(workspace_control, "admission", observed_admission)
        )
        stack.enter_context(patch.object(subprocess, "Popen", side_effect=self.spawn))

    def spawn(self, command, **options):
        # A cache hit must not let the next Popen inherit another command's gate.
        self.assertIsNotNone(history_recovery.ADMITTED.get())
        self.assertEqual(self.admissions[-1], len(self.calls))
        args = tuple(command[1:])
        self.calls.append(args)
        if args == ("--version",):
            self.assertNotIn("OPENCODE_AUTH_CONTENT", options["env"])
            self.assertEqual(options["env"]["OPENCODE_FLAGS"], "-schedules")
            output = self.version + "\n"
        elif args == ("debug", "paths", "db"):
            output = str(self.database) + "\n"
        else:
            self.assertEqual(args[-1], "--standalone")
            if args[:2] == ("session", "import"):
                archived = launcher.read_json(args[2])
                archived["info"]["location"]["directory"] = str(self.controller)
                self.archives[archived["info"]["id"]] = archived
                output = ""
            elif args[:2] == ("api", "get"):
                output = '{"data":[],"cursor":{}}'
            elif args[:2] == ("session", "delete"):
                self.archives.pop(args[2])
                output = ""
            elif args[:2] == ("session", "export"):
                output = json.dumps(self.archives[args[2]])
            else:
                self.fail(f"unexpected synthetic destination command: {args!r}")
        options["stdout"].write(output.encode())
        return Mock(returncode=0, **{"communicate.return_value": (None, None)})

    @contextlib.contextmanager
    def scope(self, *, pinned=True):
        digest = self.host.digest if pinned else None
        source = history_recovery.Source(
            self.data["container"], self.stop_token, (), digest
        )
        admission = (
            runtime_safeguard.Admission(
                self.path,
                self.host,
                None,
                native_runtime_guard.Record(
                    self.data["container"],
                    "synthetic-volume",
                    self.version,
                    digest,
                    True,
                ),
                (),
                self.stop_token,
                False,
            )
            if pinned
            else None
        )
        lease = reader.Reader(
            launcher,
            self.data,
            remaining=history_recovery.remaining,
            runtime_digest=digest,
        )
        lease.connection = ENDPOINT
        with (
            history_recovery.budget(30),
            history_recovery.commands(self.path, source),
            contextlib.ExitStack() as context,
        ):
            for variable, value in (
                (runtime_safeguard._ACTIVE, admission),
                (reader.CURRENT, lease),
            ):
                context.callback(variable.reset, variable.set(value))
            yield admission

    def host_env(self):
        return launcher.private_host_env(self.path, self.data)

    @staticmethod
    def calls_for(*operations):
        return [
            call
            for operation in operations
            for call in (("debug", "paths", "db"), operation)
        ]

    def test_first_import_and_replacement_keep_separate_destination_admissions(self):
        first = {
            "info": {
                "id": "ses_first",
                "location": {"directory": self.data["project"]},
                "title": "first",
                "time": {"created": 1, "updated": 1},
            },
            "messages": [],
        }
        source_id = first["info"]["id"]
        host_id = launcher.archive_id(self.data["id"] + "-v2", source_id, "ses")
        archive = self.root / "history" / (host_id + ".json")
        import_call = ("session", "import", str(archive), "--standalone")
        export_call = ("session", "export", host_id, "--standalone")
        get_call = (
            "api",
            "get",
            f"/api/session?parentID={host_id}&limit=1",
            "--standalone",
        )
        delete_call = ("session", "delete", host_id, "--standalone")
        # A copy with a record is read before it is deleted.
        look_call = ("api", "get", "/api/session/" + host_id, "--standalone")
        with (
            self.scope(),
            patch.object(
                launcher, "list_container_sessions", return_value=[first["info"]]
            ),
            patch.object(launcher, "export_container_session", return_value=first),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            launcher.sync_sessions(self.path, self.data, announce=False)
            first["info"]["title"] = "changed"
            launcher.sync_sessions(self.path, self.data, announce=False)
        self.assertEqual(
            self.calls,
            [
                ("--version",),
                *self.calls_for(import_call, export_call),
                ("--version",),  # A separate pass on the same Reader probes again.
                *self.calls_for(
                    get_call,
                    look_call,
                    export_call,
                    delete_call,
                    import_call,
                    export_call,
                ),
            ],
        )
        # Every native call has its own admission. Each pass also admits its
        # inventory, private archive publication and verified checkpoint write.
        self.assertEqual(self.admissions, [0, 0, *range(5), 5, 5, 5, *range(5, 18), 18])
        self.assertEqual(self.system.call_count, 8)
        self.assertEqual(
            self.archives[host_id]["info"]["title"], "[oc-box project] changed"
        )
        self.assertEqual(
            launcher.session_state(self.path)["host_sessions"], {source_id: host_id}
        )

    def test_unpinned_pass_and_calls_outside_pass_probe_every_time(self):
        args = [("--version",), ("debug", "paths", "db")]
        with self.scope(pinned=False), reader.export_pass(launcher, self.data):
            self.host_env()
            self.host_env()
        with self.scope():
            self.host_env()
            self.host_env()
        self.assertEqual(self.calls, args * 4)

    def test_changed_descriptor_identity_patch_or_environment_refuses(self):
        for changed in ("descriptor", "digest", "patch", "environment"):
            with (
                self.subTest(changed=changed),
                self.scope() as admission,
                reader.export_pass(launcher, self.data),
                contextlib.ExitStack() as stack,
            ):
                self.calls.clear()
                self.host_env()
                if changed == "descriptor":
                    admission.host = stack.enter_context(
                        runtime_safeguard.pinned_host(launcher)
                    )
                elif changed == "digest":
                    admission.host = replace(self.host, digest="f" * 64)
                elif changed == "patch":
                    admission.record = replace(admission.record, version="2.2.7")
                    stack.enter_context(
                        patch.dict(self.data, {"opencode_version": "2.2.7"})
                    )
                else:
                    stack.enter_context(
                        patch.dict(
                            os.environ, {"XDG_DATA_HOME": str(self.root / "changed")}
                        )
                    )
                with self.assertRaisesRegex(
                    launcher.BoxError,
                    "unsupported-version"
                    if changed == "patch"
                    else "host-database-probe",
                ):
                    self.host_env()
                self.assertEqual(self.calls, [("--version",), ("debug", "paths", "db")])
        with self.scope(), reader.export_pass(launcher, self.data):
            self.host_env()
            # Keep the same descriptor open but change the underlying inode's mode.
            self.executable.chmod(0o500)
            before = list(self.calls)
            with self.assertRaisesRegex(launcher.BoxError, "host-database-probe"):
                self.host_env()
            self.assertEqual(self.calls, before)

    def test_failed_actual_version_probe_does_not_establish_a_proof(self):
        with self.scope(), reader.export_pass(launcher, self.data):
            self.version = "2.2.7"
            for _ in range(2):
                with self.assertRaisesRegex(launcher.BoxError, "unsupported-version"):
                    self.host_env()
            self.version = "2.2.6"
            self.host_env()
            self.host_env()
        self.assertEqual(
            self.calls, [("--version",)] * 3 + [("debug", "paths", "db")] * 2
        )

    def test_cached_version_still_checks_fresh_database_path_and_committed_wal(self):
        with (
            self.scope(),
            reader.export_pass(launcher, self.data),
            contextlib.closing(sqlite3.connect(self.root / "new.db")) as writer,
        ):
            self.host_env()
            self.database = self.root / "new.db"
            writer.execute(SCHEMA)
            writer.execute("PRAGMA journal_mode=WAL")
            writer.execute("INSERT INTO schedule (id, status) VALUES ('new', 'done')")
            writer.commit()
            wal = self.database.with_name(self.database.name + "-wal")
            before = self.database.read_bytes(), wal.read_bytes()
            with self.assertRaisesRegex(launcher.BoxError, "schedule-present"):
                self.host_env()
            self.assertEqual((self.database.read_bytes(), wal.read_bytes()), before)
            self.assertEqual(
                self.calls,
                [("--version",), ("debug", "paths", "db"), ("debug", "paths", "db")],
            )

    def test_stop_after_cached_preflight_prevents_destination_spawn(self):
        with self.scope(), reader.export_pass(launcher, self.data):
            self.host_env()
            version_checked_env = self.host_env()
            workspace_control.request_stop(self.path)
            with self.assertRaisesRegex(
                history_recovery.RecoveryError, "stop-requested"
            ):
                launcher.run(
                    launcher.host_command(
                        self.data, "session", "export", "ses_archive"
                    ),
                    env=version_checked_env,
                    cwd=self.controller,
                    capture=True,
                    private=True,
                    timeout=15,
                )
        self.assertEqual(
            self.calls,
            [("--version",), ("debug", "paths", "db"), ("debug", "paths", "db")],
        )
        self.assertEqual(self.admissions, [0, 1, 2, 3])

    def test_expired_budget_prevents_calls_after_the_version_was_verified(self):
        with self.scope(), reader.export_pass(launcher, self.data):
            self.host_env()
            deadline = history_recovery.DEADLINE.set(time.monotonic() - 1)
            try:
                with self.assertRaisesRegex(launcher.BoxError, "host-database-probe"):
                    self.host_env()
            finally:
                history_recovery.DEADLINE.reset(deadline)
        self.assertEqual(self.calls, [("--version",), ("debug", "paths", "db")])


class ReaderTests(unittest.TestCase):
    def test_guarded_exec_refusal_closing_stdin_preserves_fixed_category(self):
        lease = reader.Reader(
            fake_box(), DATA, remaining=lambda: 5, runtime_digest="a" * 64
        )
        lease.child = Mock(returncode=126)
        lease.child.stdin.fileno.return_value = 9
        lease.error_file = io.BytesIO()
        with (
            patch.object(reader.os, "set_blocking"),
            patch.object(reader.select, "select", return_value=([], [9], [])),
            patch.object(reader.os, "write", side_effect=BrokenPipeError),
            self.assertRaises(reader.Refusal) as failure,
        ):
            lease._write_payload(b"{}\n", reader.time.monotonic() + 2)
        lease.child.wait.assert_called_once()
        self.assertEqual(failure.exception.category, "runtime-executable-unverified")

    def setUp(self):
        self.box = fake_box()
        self.remaining = Mock(return_value=4)
        self.lease = reader.Reader(self.box, DATA, remaining=self.remaining)
        self.children = []
        self.addCleanup(self.dispose)

    def dispose(self):
        for child in self.children:
            child.dispose()

    def child(self, *args, **kwargs):
        value = FakeChild(*args, **kwargs)
        self.children.append(value)
        return value

    def test_23x_reader_keeps_one_endpoint_command_fences_and_foreground_refusal(self):
        for release in ("2.3.0", "2.3.2", "2.3.9999"):
            with self.subTest(release=release):
                lease = reader.Reader(
                    self.box, {**DATA, "opencode_version": release}, remaining=lambda: 4
                )
                child = self.child()
                with patch.object(
                    reader.subprocess, "Popen", return_value=child
                ) as popen:
                    with lease:
                        self.assertEqual(popen.call_count, 1)
                        for args in (
                            ["api", "post", "/api/session/private/prompt"],
                            ["api", "delete", "/api/experimental/job/private"],
                            ["api", "post", "/api/location/reload"],
                            ["run", "private"],
                            ["session", "list", "--standalone"],
                            [
                                "api",
                                "get",
                                "/api/session/active",
                                "--server",
                                "http://localhost:1",
                            ],
                        ):
                            with self.subTest(args=args):
                                with self.assertRaisesRegex(BoxError, "client-command"):
                                    lease.command([self.box.CONTAINER_OPENCODE, *args])
                        self.box.run.return_value.stdout = (
                            '{"data":{"private":"running"}}'
                        )
                        with self.assertRaisesRegex(BoxError, "foreground-active"):
                            lease.assert_idle()
                        self.box.run.return_value.stdout = '{"data":{}}'
                self.assertEqual(
                    self._decode_lease_stdin(child.stdin.saved)["version"], release
                )
                self.assertIsNone(reader.current())
                self.assertEqual(child.timeouts, [10])

    def _decode_lease_stdin(self, raw):
        header, rest = raw.split(b"\n", 1)
        size = int(header)
        source_bytes = (self.box.PACKAGE / "history_reader.py").read_bytes()
        self.assertEqual(size, len(source_bytes))
        self.assertEqual(rest[:size], source_bytes)
        return json.loads(rest[size:])

    def test_one_private_lease_scoped_connections_idle_boundaries_and_no_election(self):
        child = self.child()
        old = {"workspace": "previous-context"}
        token = workspace_service.CONNECTION.set(old)
        self.addCleanup(workspace_service.CONNECTION.reset, token)
        with patch.object(reader.subprocess, "Popen", return_value=child) as popen:
            with self.lease as entered:
                self.assertIs(entered, self.lease)
                self.assertIs(reader.CURRENT.get(), self.lease)
                self.assertIs(workspace_service.CONNECTION.get(), self.lease.connection)
                self.assertEqual(self.lease.connection["workspace"], DATA["id"])
                self.assertEqual(popen.call_count, 1)
                args = popen.call_args.args[0]
                self.assertEqual(
                    args[:6],
                    ["podman", "exec", "-i", "--workdir", "/", DATA["container"]],
                )
                self.assertIn("/usr/bin/env", args)
                self.assertIn("-i", args)
                self.assertEqual(
                    args[-3:], ["lease", DATA["home"], self.box.CONTAINER_OPENCODE]
                )
                self.assertTrue(popen.call_args.kwargs["start_new_session"])
                self.assertEqual(self.box.captures, [True])
            self.assertEqual(popen.call_count, 1)
        self.assertIsNone(reader.CURRENT.get())
        self.assertIs(workspace_service.CONNECTION.get(), old)
        self.assertTrue(child.stdin.closed)
        self.assertTrue(child.stdout.closed)
        self.assertEqual(child.timeouts, [10])
        payload = self._decode_lease_stdin(child.stdin.saved)
        self.assertEqual(set(payload), {"bridge", "version"})
        self.assertEqual(payload["version"], DATA["opencode_version"])
        self.assertEqual(
            payload["bridge"], (self.box.PACKAGE / "opencode_v2_io.py").read_text()
        )
        self.assertEqual(self.box.run.call_count, 2)
        for call in self.box.run.call_args_list:
            command = call.args[0]
            self.assertEqual(
                command[-6:],
                [
                    self.box.CONTAINER_OPENCODE,
                    "api",
                    "get",
                    "/api/session/active",
                    "--server",
                    ENDPOINT["url"],
                ],
            )
            self.assertEqual(
                command.environment["OPENCODE_PASSWORD"], ENDPOINT["password"]
            )
            self.assertNotIn(ENDPOINT["password"], " ".join(command))
            self.assertTrue(call.kwargs["private"])
            self.assertEqual(call.kwargs["timeout"], 4)

    def test_audited_reader_includes_exact_wire_profile_and_requires_eof(self):
        self.box.container_project = Mock(return_value="/example/project")
        for trailing in (b"", b"\n"):
            with self.subTest(trailing=bool(trailing)):
                lease = reader.Reader(
                    self.box,
                    {**DATA, "opencode_version": "2.4.3"},
                    remaining=self.remaining,
                    audited_host=SimpleNamespace(
                        digest=reader._DISCONNECT_READER_243_DIGEST
                    ),
                )
                child = self.child()

                def wait(*, timeout):
                    if trailing:
                        os.write(child.outgoing, trailing)
                    return FakeChild.wait(child, timeout=timeout)

                outcome = (
                    self.assertRaisesRegex(BoxError, "cleanup-failed")
                    if trailing
                    else contextlib.nullcontext()
                )
                with (
                    patch.object(reader.subprocess, "Popen", return_value=child),
                    patch.object(child, "wait", side_effect=wait),
                    outcome,
                    lease,
                ):
                    pass
                payload = self._decode_lease_stdin(child.stdin.saved)
                self.assertIs(payload["audited_startup"], True)
                self.assertEqual(payload["project"], "/example/project")
                namespace = {"__name__": "oc_box_history_bridge"}
                exec(payload["bridge"], namespace)
                self.assertEqual(namespace["named_native_port"](ENDPOINT["url"]), 23456)
                self.assertIsNone(reader.current())

    def test_source_command_clears_container_env_and_never_uses_host_provider_values(
        self,
    ):
        sentinel = {
            "CUSTOM_SECRET": "private-sentinel",
            "ANTHROPIC_API_KEY": "private-sentinel",
            "OPENCODE_AUTH_CONTENT": "private-sentinel",
        }
        with patch.dict(os.environ, sentinel):
            before = dict(os.environ)
            self.lease.connection = {**ENDPOINT, "workspace": DATA["id"]}
            command = self.lease.command(
                [self.box.CONTAINER_OPENCODE, "session", "list"]
            )
            self.assertEqual(dict(os.environ), before)
        self.assertNotIn("private-sentinel", repr(command))
        self.assertNotIn("private-sentinel", repr(command.environment))
        self.assertEqual(
            set(command.environment), {"HOME", "PATH", "OPENCODE_PASSWORD"}
        )
        self.assertIn("-I", command)
        self.assertEqual(
            command[-5:],
            [
                self.box.CONTAINER_OPENCODE,
                "session",
                "list",
                "--server",
                ENDPOINT["url"],
            ],
        )
        for args in (
            ["--standalone"],
            ["serve"],
            ["service", "status"],
            ["api", "get", "/", "--server=http://127.0.0.1:1"],
            ["api", "get", "/", "--server", "http://127.0.0.1:1"],
        ):
            with (
                self.subTest(args=args),
                self.assertRaisesRegex(BoxError, "client-command"),
            ):
                self.lease.command([self.box.CONTAINER_OPENCODE, *args])

    def test_foreground_or_malformed_idle_response_refuses_without_querying_jobs(self):
        for response, category in (
            (None, "active-response"),
            ({}, "active-response"),
            ({"data": []}, "active-response"),
            ({"data": {"private-session": {"type": "running"}}}, "foreground-active"),
        ):
            with self.subTest(category=category, response=response):
                lease = reader.Reader(self.box, DATA, remaining=lambda: 2)
                child = self.child()
                with patch.object(reader.subprocess, "Popen", return_value=child):
                    with lease:
                        self.box.run.return_value.stdout = json.dumps(response)
                        with self.assertRaisesRegex(BoxError, category) as raised:
                            lease.assert_idle()
                        self.assertNotIn("private-session", str(raised.exception))
                        self.box.run.return_value.stdout = '{"data": {}}'

    def test_before_and_after_activity_failures_cleanup_and_restore_context(self):
        for stage in ("before", "after"):
            with self.subTest(stage=stage):
                lease = reader.Reader(self.box, DATA, remaining=lambda: 2)
                child = self.child()
                busy = SimpleNamespace(
                    stdout='{"data": {"private-id": {"type": "running"}}}'
                )
                idle = SimpleNamespace(stdout='{"data": {}}')
                self.box.run.side_effect = [busy] if stage == "before" else [idle, busy]
                with patch.object(reader.subprocess, "Popen", return_value=child):
                    with self.assertRaises(BoxError) as raised:
                        with lease:
                            pass
                self.assertNotIn("private-id", str(raised.exception))
                self.assertIsNone(reader.CURRENT.get())
                self.assertIsNone(workspace_service.CONNECTION.get(None))
                self.assertTrue(child.stdin.closed)
                self.assertEqual(child.timeouts, [10])
                self.box.run.side_effect = None

    def test_reader_exit_keeps_primary_failure_and_marks_unverified_cleanup(self):
        lease = reader.Reader(self.box, DATA, remaining=lambda: 2)
        for error in (BoxError("synthetic pending"), KeyboardInterrupt()):
            with (
                self.subTest(error=type(error).__name__),
                patch.object(
                    lease, "shutdown", side_effect=BoxError("cleanup-failed")
                ) as close,
            ):
                self.assertIsNone(lease.__exit__(type(error), error, None))
            self.assertTrue(error.history_source_cleanup_failed)
            close.assert_called_once_with()

    def test_startup_error_whitelist_hides_all_private_native_output(self):
        for category in ("schedule-present", "schedule-schema", "private-sentinel"):
            with self.subTest(category=category):
                lease = reader.Reader(self.box, DATA, remaining=lambda: 2)
                child = self.child(status=2)

                def start(*args, category=category, child=child, **kwargs):
                    kwargs["stderr"].write(
                        (
                            "private-sentinel\n" + reader.MARKER + category + "\n"
                        ).encode()
                    )
                    return child

                with patch.object(reader.subprocess, "Popen", side_effect=start):
                    with self.assertRaises(BoxError) as raised:
                        lease.__enter__()
                expected = (
                    category
                    if category in reader.GUARD_CATEGORIES
                    else "startup-failed"
                )
                self.assertEqual(
                    str(raised.exception), f"History reader refused ({expected})."
                )
                self.assertTrue(child.stdin.closed)
                self.assertIsNone(reader.CURRENT.get())

    def test_invalid_or_duplicate_control_records_never_publish_a_connection(self):
        for payload in (
            b"private-sentinel\n",
            b"{}\n",
            json.dumps({**ENDPOINT, "url": "http://example.test:1"}).encode() + b"\n",
            json.dumps(ENDPOINT).encode() + b"\n{}\n",
            b"x" * 129,
        ):
            with self.subTest(payload=payload):
                lease = reader.Reader(self.box, DATA, remaining=lambda: 2)
                child = self.child(payload)
                with (
                    patch.object(reader, "MAX_CONTROL", 128),
                    patch.object(reader.subprocess, "Popen", return_value=child),
                ):
                    with self.assertRaises(BoxError) as raised:
                        lease.__enter__()
                self.assertNotIn("private-sentinel", str(raised.exception))
                self.assertIsNone(reader.CURRENT.get())
                self.assertIsNone(workspace_service.CONNECTION.get(None))

    def test_cleanup_deadline_is_independent_and_kills_only_owned_wrapper_group(self):
        child = self.child(waits=(subprocess.TimeoutExpired("private-sentinel", 10), 0))
        with (
            patch.object(reader.subprocess, "Popen", return_value=child),
            patch.object(reader.os, "killpg") as kill,
        ):
            with self.assertRaisesRegex(RuntimeError, "caller-failure"):
                with self.lease:
                    self.remaining.return_value = 0
                    raise RuntimeError("caller-failure")
            kill.assert_called_once_with(child.pid, signal.SIGKILL)
        self.assertEqual(child.timeouts, [10, 5])
        self.assertIsNone(reader.CURRENT.get())
        self.assertIsNone(workspace_service.CONNECTION.get(None))

    def test_cleanup_failure_still_resets_both_tokens(self):
        child = self.child(
            waits=(
                subprocess.TimeoutExpired("private", 10),
                subprocess.TimeoutExpired("private", 5),
            )
        )
        with (
            patch.object(reader.subprocess, "Popen", return_value=child),
            patch.object(reader.os, "killpg"),
        ):
            with self.assertRaisesRegex(BoxError, "cleanup-failed"):
                with self.lease:
                    pass
        self.assertIsNone(reader.CURRENT.get())
        self.assertIsNone(workspace_service.CONNECTION.get(None))
        self.assertEqual(self.lease.tokens, [])

    def test_forced_or_failed_shutdown_cannot_report_success(self):
        for waits in ((7,), (subprocess.TimeoutExpired("private", 10), 0)):
            with self.subTest(waits=tuple(type(value).__name__ for value in waits)):
                lease = reader.Reader(self.box, DATA, remaining=lambda: 2)
                child = self.child(waits=waits)
                with (
                    patch.object(reader.subprocess, "Popen", return_value=child),
                    patch.object(reader.os, "killpg"),
                    self.assertRaisesRegex(BoxError, "cleanup-failed"),
                ):
                    with lease:
                        pass
                self.assertIsNone(reader.CURRENT.get())
                self.assertIsNone(workspace_service.CONNECTION.get(None))

    def test_caller_exception_identity_survives_failed_shutdown(self):
        original = KeyboardInterrupt()
        child = self.child(waits=(7,))
        with patch.object(reader.subprocess, "Popen", return_value=child):
            with self.assertRaises(KeyboardInterrupt) as raised:
                with self.lease:
                    raise original
        self.assertIs(raised.exception, original)
        self.assertIsNone(reader.CURRENT.get())

    def test_readiness_timeout_is_capped_at_45_seconds_even_with_larger_budget(self):
        self.remaining.return_value = 1000
        child = self.child(b"")
        with (
            patch.object(reader.subprocess, "Popen", return_value=child),
            patch.object(reader.time, "monotonic", side_effect=[100, 100, 145]),
            patch.object(
                reader.select, "select", return_value=([], [], [])
            ) as select_call,
        ):
            with self.assertRaisesRegex(BoxError, "startup-timeout"):
                self.lease.__enter__()
        select_call.assert_called_once()
        self.assertEqual(select_call.call_args.args[3], 0.1)
        self.assertEqual(child.timeouts, [10])

    def test_guard_marker_is_preserved_when_stdout_eof_precedes_visible_exit(self):
        child = self.child(b"")
        os.close(child.outgoing)
        child.outgoing = None

        def spawn(*args, **kwargs):
            kwargs["stderr"].write(
                (reader.MARKER + "schedule-present\nprivate-sentinel\n").encode()
            )
            return child

        with patch.object(reader.subprocess, "Popen", side_effect=spawn):
            with self.assertRaisesRegex(BoxError, "schedule-present") as raised:
                self.lease.__enter__()
        self.assertNotIn("private-sentinel", str(raised.exception))
        self.assertIsNone(reader.current())

    def test_deadline_after_active_query_refuses_success_and_still_cleans_up(self):
        child = self.child()

        def request(*args, **kwargs):
            self.remaining.return_value = 0
            return SimpleNamespace(stdout='{"data": {}}')

        self.box.run.side_effect = request
        with patch.object(reader.subprocess, "Popen", return_value=child):
            with self.assertRaises(BoxError):
                self.lease.__enter__()
        self.assertEqual(self.box.run.call_count, 1)
        self.assertEqual(child.timeouts, [10])
        self.assertIsNone(reader.CURRENT.get())
        self.assertIsNone(workspace_service.CONNECTION.get(None))

    def test_delayed_second_control_record_and_nested_reader_are_refused(self):
        child = self.child()
        with patch.object(reader.subprocess, "Popen", return_value=child) as popen:
            with self.assertRaisesRegex(RuntimeError, "uncertain"):
                with self.lease:
                    with self.assertRaisesRegex(BoxError, "reader-reuse"):
                        reader.Reader(self.box, DATA, remaining=lambda: 2).__enter__()
                    self.assertIs(reader.CURRENT.get(), self.lease)
                    os.write(child.outgoing, b"{}\n")
                    with self.assertRaisesRegex(BoxError, "startup-response"):
                        self.lease.assert_idle()
                    # Propagate uncertainty so __exit__ only cleans up.
                    raise RuntimeError("uncertain")
            self.assertEqual(popen.call_count, 1)

    def test_invalid_versions_deadlines_and_reentry_never_start_another_service(self):
        with patch.object(reader.subprocess, "Popen") as popen:
            for release in (
                "1.19.5",
                "2.2.5",
                "2.2.8",
                "2.2.7+unknown",
                "2.6.0-rc.1",
                "2.6.0+custom",
                "2.06.0",
                "2.6.01",
                "3.0.0",
                "2.5.0-dev",
                "2.5.0-rc1",
                "2.5.0+local",
                "2.3.01",
                "2.3.٢",
                "2.3.2-dev",
                "2.3.0+unknown",
            ):
                with (
                    self.subTest(release=release),
                    self.assertRaisesRegex(BoxError, "unsupported-version"),
                ):
                    reader.Reader(
                        self.box,
                        {**DATA, "opencode_version": release},
                        remaining=lambda: 1,
                    ).__enter__()
            for value in (0, -1, float("nan"), float("inf")):
                with (
                    self.subTest(remaining=value),
                    self.assertRaisesRegex(BoxError, "deadline"),
                ):
                    reader.Reader(
                        self.box, DATA, remaining=lambda value=value: value
                    ).__enter__()
            popen.assert_not_called()
        child = self.child()
        with patch.object(reader.subprocess, "Popen", return_value=child) as popen:
            with self.lease:
                pass
            with self.assertRaisesRegex(BoxError, "reader-reuse"):
                self.lease.__enter__()
            self.assertEqual(popen.call_count, 1)


class RemoteHelperTests(unittest.TestCase):
    def setUp(self):
        system = patch.object(reader, "_check_system_config")
        system.start()
        self.addCleanup(system.stop)

    def test_changed_source_binary_version_refuses_before_native_service_or_bridge(
        self,
    ):
        for expected, actual in (("2.2.6", "2.2.7"), ("2.3.2", "2.3.47")):
            with self.subTest(expected=expected, actual=actual):
                inputs = SimpleNamespace(
                    buffer=io.BytesIO(
                        json.dumps({"bridge": "public", "version": expected}).encode()
                        + b"\n"
                    )
                )
                with (
                    patch.dict(os.environ, {}, clear=True),
                    patch.object(reader.sys, "stdin", inputs),
                    patch.object(reader.os, "chdir"),
                    patch.object(reader, "_check_database"),
                    patch.object(
                        reader.subprocess,
                        "run",
                        return_value=SimpleNamespace(
                            returncode=0, stdout="opencode v" + actual + "\n"
                        ),
                    ),
                    patch.object(reader, "exec", create=True) as execute,
                ):
                    with self.assertRaisesRegex(reader.Refusal, "unsupported-version"):
                        reader._remote(["lease", DATA["home"], "synthetic-opencode"])
                execute.assert_not_called()

    def test_remote_guard_precedes_single_bridge_and_empty_private_config_is_cleaned(
        self,
    ):
        events = []
        roots = []
        output = io.StringIO()
        inputs = SimpleNamespace(
            buffer=io.BytesIO(b'{"bridge":"public bridge source","version":"2.2.6"}\n')
        )

        @contextlib.contextmanager
        def server(binary, *, exit_info):
            events.append("server")
            self.assertEqual(binary, "synthetic-opencode")
            self.assertNotIn("CUSTOM_SECRET", os.environ)
            self.assertEqual(
                os.environ["XDG_DATA_HOME"], DATA["home"] + "/.local/share"
            )
            self.assertEqual(os.environ["OPENCODE_DB"], "oc-box-v2.db")
            self.assertEqual(os.environ["OPENCODE_FLAGS"], "-schedules")
            root = Path(os.environ["HOME"]).parent
            roots.append(root)
            self.assertEqual(list((root / "home").iterdir()), [])
            self.assertEqual(list((root / "config").iterdir()), [])
            try:
                yield SimpleNamespace(endpoint=ENDPOINT, alive=lambda: True)
            finally:
                events.append("reaped")
                exit_info.update(code=0, forced=False)

        def execute(source, namespace):
            self.assertEqual(source, "public bridge source")
            self.assertNotEqual(namespace["__name__"], "__main__")
            namespace["server"] = server
            events.append("bridge")

        def version(command, **_kwargs):
            self.assertEqual(command, ["synthetic-opencode", "--version"])
            events.append("version")
            return SimpleNamespace(stdout="opencode v2.2.6\n", returncode=0)

        with (
            patch.dict(os.environ, {"CUSTOM_SECRET": "private-sentinel"}, clear=True),
            patch.object(reader.sys, "stdin", inputs),
            patch.object(reader.sys, "stdout", output),
            patch.object(reader.os, "chdir"),
            patch.object(reader.os, "read", return_value=b""),
            patch.object(reader.select, "select", return_value=([inputs], [], [])),
            patch.object(
                reader,
                "_check_database",
                side_effect=lambda *args, **kwargs: events.append("guard"),
            ) as guard,
            patch.object(reader, "exec", side_effect=execute, create=True),
            patch.object(reader.subprocess, "run", side_effect=version),
        ):
            self.assertEqual(
                reader._remote(["lease", DATA["home"], "synthetic-opencode"]), 0
            )
        guard.assert_called_once_with(
            Path(DATA["home"]) / ".local/share/opencode/oc-box-v2.db",
            version="2.2.6",
        )
        self.assertEqual(events, ["guard", "version", "bridge", "server", "reaped"])
        self.assertEqual(json.loads(output.getvalue()), ENDPOINT)
        self.assertEqual(len(output.getvalue().splitlines()), 1)
        self.assertTrue(all(not root.exists() for root in roots))

    def test_guard_refusal_never_executes_bridge_or_native(self):
        inputs = SimpleNamespace(
            buffer=io.BytesIO(b'{"bridge":"public","version":"2.2.6"}\n')
        )
        with (
            patch.dict(os.environ, {}, clear=True),
            patch.object(reader.sys, "stdin", inputs),
            patch.object(
                reader,
                "_check_database",
                side_effect=reader.Refusal("schedule-present"),
            ),
            patch.object(reader, "exec", create=True) as execute,
            patch.object(reader.subprocess, "Popen") as popen,
        ):
            with self.assertRaisesRegex(reader.Refusal, "schedule-present"):
                reader._remote(["lease", DATA["home"], "synthetic-opencode"])
        execute.assert_not_called()
        popen.assert_not_called()

    def test_230_source_system_and_schedule_guards_precede_version_or_service(self):
        for category in ("system-config", "schedule-schema", "schedule-present"):
            with self.subTest(category=category):
                inputs = SimpleNamespace(
                    buffer=io.BytesIO(b'{"bridge":"public","version":"2.3.0"}\n')
                )
                with (
                    patch.dict(os.environ, {}, clear=True),
                    patch.object(reader.sys, "stdin", inputs),
                    patch.object(
                        reader,
                        "_check_system_config",
                        side_effect=reader.Refusal(category)
                        if category == "system-config"
                        else None,
                    ),
                    patch.object(
                        reader,
                        "_check_database",
                        side_effect=reader.Refusal(category)
                        if category != "system-config"
                        else None,
                    ),
                    patch.object(reader.subprocess, "run") as native,
                    patch.object(reader, "exec", create=True) as execute,
                    self.assertRaisesRegex(reader.Refusal, category),
                ):
                    reader._remote(["lease", DATA["home"], "synthetic-opencode"])
                native.assert_not_called()
                execute.assert_not_called()

    def test_remote_client_uses_only_ephemeral_token_and_owns_empty_config_lifetime(
        self,
    ):
        roots = []

        def run(arguments, *, env):
            self.assertEqual(
                arguments,
                [
                    "synthetic-opencode",
                    "api",
                    "get",
                    "/api/session/active",
                    "--server",
                    ENDPOINT["url"],
                ],
            )
            self.assertEqual(env["OPENCODE_PASSWORD"], ENDPOINT["password"])
            self.assertNotIn("CUSTOM_SECRET", env)
            self.assertNotIn("OPENCODE_AUTH_CONTENT", env)
            self.assertEqual(env["XDG_DATA_HOME"], DATA["home"] + "/.local/share")
            roots.append(Path(env["HOME"]).parent)
            self.assertTrue(roots[-1].is_dir())
            return 0

        with (
            patch.dict(
                os.environ,
                {
                    "OPENCODE_PASSWORD": ENDPOINT["password"],
                    "OPENCODE_AUTH_CONTENT": "private-sentinel",
                    "CUSTOM_SECRET": "private-sentinel",
                },
                clear=True,
            ),
            patch.object(reader.os, "chdir"),
            patch.object(reader.subprocess, "call", side_effect=run),
            patch.object(reader, "_check_database") as guard,
        ):
            self.assertEqual(
                reader._remote(
                    [
                        "command",
                        DATA["home"],
                        "synthetic-opencode",
                        "api",
                        "get",
                        "/api/session/active",
                        "--server",
                        ENDPOINT["url"],
                    ]
                ),
                0,
            )
        guard.assert_not_called()
        self.assertTrue(all(not root.exists() for root in roots))

    def test_history_worker_body_uses_fresh_action_deadline_within_pass(self):
        action_timeout, pass_timeout = 6, 24
        clock = [0]
        body_budgets = []

        def connection_for(*chunks):
            connection = Mock()
            response = Mock(status=200)
            response.isclosed.side_effect = [False] * len(chunks) + [True]
            timeline = iter(chunks)

            def read_chunk(_maximum):
                body_budgets.append(connection.sock.settimeout.call_args.args[0])
                clock[0], chunk = next(timeline)
                return chunk

            response.read1.side_effect = read_chunk
            connection.getresponse.return_value = contextlib.nullcontext(response)
            return connection

        first = connection_for((5, b'{"data":[],"cursor":{}}'))
        projects = connection_for((5, b"[]"))
        # The second action starts at 5. Its first chunk arrives past the
        # first deadline (6), and the final chunk arrives past its own (11).
        second = connection_for((8, b'{"data":[],'), (12, b'"cursor":{}}'))
        records = (
            {"endpoint": ENDPOINT, "directory": "/synthetic", "timeout": pass_timeout},
            {"id": 1, "action": "sessions"},
            {"id": 2, "action": "sessions"},
        )
        request_fd, send_fd = os.pipe()
        response_fd, reply_fd = os.pipe()
        with (
            os.fdopen(request_fd, "rb") as requests,
            os.fdopen(response_fd, "rb") as responses,
        ):
            with os.fdopen(send_fd, "wb") as sender:
                for record in records:
                    sender.write(json.dumps(record).encode() + b"\n")
            with (
                os.fdopen(reply_fd, "wb") as replies,
                patch.dict(os.environ, {}, clear=True),
                patch.object(bridge.sys, "stdin", requests),
                patch.object(bridge.sys, "stdout", replies),
                patch.object(
                    bridge, "time", SimpleNamespace(monotonic=lambda: clock[0])
                ),
                patch.object(bridge, "HISTORY_WORKER_ACTION_TIMEOUT", action_timeout),
                patch.object(bridge, "HISTORY_WORKER_TIMEOUT", pass_timeout),
                patch.object(
                    bridge, "HTTPConnection", side_effect=[first, projects, second]
                ),
                self.assertRaises(bridge.FixedError) as failure,
            ):
                bridge.history_worker()
            handshake, header, body = responses.read().split(b"\n", 2)

        self.assertEqual(str(failure.exception), bridge.NOT_READY)
        self.assertEqual(body_budgets, [6, 1, 6, 3])
        self.assertEqual(
            json.loads(handshake), {"protocol": bridge.HISTORY_WORKER_PROTOCOL}
        )
        self.assertEqual(json.loads(header), {"id": 1, "size": 2})
        self.assertEqual(body, b"[]")

    def test_25_profile_fences_workspace_idle_and_validates_inbox_wake_schema(self):
        with tempfile.TemporaryDirectory(prefix="history-25-") as root:
            database = Path(root) / "opencode.db"
            with contextlib.closing(sqlite3.connect(database)) as connection:
                connection.executescript(
                    AUTOMATION_SCHEMA
                    + ";\n"
                    + JOB_SCHEMA
                    + ";\n"
                    + KV_SCHEMA
                    + """;
                    CREATE TABLE machine (
                        id TEXT PRIMARY KEY,
                        time_created INTEGER NOT NULL,
                        key TEXT
                    );
                    CREATE TABLE migration (
                        id TEXT PRIMARY KEY,
                        time_completed INTEGER NOT NULL
                    );
                    INSERT INTO migration VALUES ('20261201211559_inbox_wake_on_restart', 1);
                    INSERT INTO migration VALUES ('20261202051500_blob_hash_cleanup', 1);
                    CREATE TABLE blob_v2 (
                        id TEXT PRIMARY KEY,
                        session_id TEXT,
                        hash TEXT NOT NULL,
                        mime TEXT NOT NULL,
                        bytes INTEGER NOT NULL,
                        name TEXT,
                        width INTEGER,
                        height INTEGER,
                        duration_ms INTEGER,
                        metadata TEXT,
                        time_created INTEGER NOT NULL,
                        time_updated INTEGER NOT NULL
                    );
                    CREATE TABLE session_inbox (
                        id TEXT PRIMARY KEY,
                        session_id TEXT NOT NULL,
                        type TEXT NOT NULL,
                        payload TEXT NOT NULL,
                        delivery TEXT NOT NULL,
                        wake_on_restart INTEGER NOT NULL DEFAULT 0,
                        enqueued_seq INTEGER NOT NULL,
                        time_created INTEGER NOT NULL
                    );
                    """
                )
                connection.execute(
                    "INSERT INTO session_inbox VALUES "
                    "('msg_one','ses_one','user','{\"text\":\"a\"}','queue',0,1,10),"
                    "('msg_two','ses_one','synthetic','{\"text\":\"b\"}','steer',1,2,11)"
                )
                connection.commit()

            # Valid 2.5.0 DB with both wake_on_restart 0 and 1 passes ordinary check.
            reader._check_database(database, version="2.5.0")
            reader._check_database(database, version="2.5.3")

            # Corrupt wake_on_restart values fail closed with inbox-schema.
            for bad_value in (2, -1, 0.5, "yes", b"\x00"):
                with self.subTest(wake_on_restart=bad_value):
                    with contextlib.closing(sqlite3.connect(database)) as connection:
                        connection.execute(
                            "UPDATE session_inbox SET wake_on_restart = ? WHERE id = 'msg_two'",
                            (bad_value,),
                        )
                        connection.commit()
                    with self.assertRaisesRegex(reader.Refusal, "inbox-schema"):
                        reader._check_database(database, version="2.5.0")
            with contextlib.closing(sqlite3.connect(database)) as connection:
                connection.execute(
                    "UPDATE session_inbox SET wake_on_restart = 1 WHERE id = 'msg_two'"
                )
                connection.commit()

            # workspace.idle:* KV rows refuse on both 2.4 and 2.5.
            with contextlib.closing(sqlite3.connect(database)) as connection:
                connection.execute(
                    "INSERT INTO kv VALUES ('workspace.idle:ws_1', '1', 1, 1)"
                )
                connection.commit()
            for release in ("2.4.3", "2.5.0"):
                with (
                    self.subTest(release=release),
                    self.assertRaisesRegex(reader.Refusal, "workspace-state"),
                ):
                    reader._check_database(database, version=release)
            with contextlib.closing(sqlite3.connect(database)) as connection:
                connection.execute("DELETE FROM kv")
                connection.execute("DROP TABLE session_inbox")
                connection.execute(
                    """CREATE TABLE session_inbox (
                        id TEXT PRIMARY KEY,
                        session_id TEXT NOT NULL,
                        type TEXT NOT NULL,
                        payload TEXT NOT NULL,
                        delivery TEXT NOT NULL,
                        enqueued_seq INTEGER NOT NULL,
                        time_created INTEGER NOT NULL
                    )"""
                )
                connection.commit()
            # 7-column 2.4 layout refuses under 2.5 profile once wake migration is recorded.
            with self.assertRaisesRegex(reader.Refusal, "inbox-schema"):
                reader._check_database(database, version="2.5.0")
            # 2.4 still accepts it.
            reader._check_database(database, version="2.4.3")
            # Removing the wake migration admits the exact 7-column pre-2.5 layout when
            # startup_projects is None.
            with contextlib.closing(sqlite3.connect(database)) as connection:
                connection.execute(
                    "DELETE FROM migration WHERE id = '20261201211559_inbox_wake_on_restart'"
                )
                connection.commit()
            reader._check_database(database, version="2.5.0")

    def test_25_environment_and_audited_disconnect_contract(self):
        env_24 = reader.fence_environment({"HOME": "/synthetic"}, version="2.4.3")
        env_25 = reader.fence_environment({"HOME": "/synthetic"}, version="2.5.0")
        self.assertEqual(env_24["OPENCODE_FLAGS"], FENCED_24_PLUS_FLAGS)
        self.assertEqual(env_25["OPENCODE_FLAGS"], FENCED_24_PLUS_FLAGS)
        config_25 = json.loads(env_25["OPENCODE_CONFIG_CONTENT"])
        self.assertIs(config_25["automations"], False)
        self.assertEqual(config_25["experimental"], {"all_flags": False})
        self.assertEqual(
            reader.audited_disconnect("2.5.0"),
            (
                reader._DISCONNECT_READER_250_DIGEST,
                74,
                reader._DISCONNECT_READER_250_MIGRATIONS,
                "--audited-2.5.0",
            ),
        )
        self.assertIsNone(reader.audited_disconnect("2.5.1"))
        self.assertIsNone(reader.audited_disconnect("2.6.0"))

        box = fake_box()
        box.container_project = Mock(return_value="/example/project")
        lease_250 = reader.Reader(
            box,
            {**DATA, "opencode_version": "2.5.0"},
            remaining=lambda: 5,
            audited_host=SimpleNamespace(digest=reader._DISCONNECT_READER_250_DIGEST),
        )
        helper_cmd = lease_250._helper_command(
            "command", [box.CONTAINER_OPENCODE, "api"]
        )
        self.assertIn("--audited-2.5.0", helper_cmd)
        self.assertNotIn("--audited-2.4.3", helper_cmd)

        wrong_digest = reader.Reader(
            box,
            {**DATA, "opencode_version": "2.5.0"},
            remaining=lambda: 5,
            audited_host=SimpleNamespace(digest=reader._DISCONNECT_READER_243_DIGEST),
        )
        with self.assertRaisesRegex(BoxError, "runtime-executable-unverified"):
            wrong_digest.__enter__()

    def test_public_module_top_level_imports_are_only_stdlib(self):
        tree = ast.parse(Path(reader.__file__).read_text())
        for statement in tree.body:
            if isinstance(statement, ast.Import):
                for alias in statement.names:
                    self.assertIn(
                        alias.name.split(".")[0], __import__("sys").stdlib_module_names
                    )
            elif isinstance(statement, ast.ImportFrom):
                self.assertEqual(statement.level, 0)
                self.assertIn(
                    statement.module.split(".")[0],
                    __import__("sys").stdlib_module_names,
                )


_STOCK_FTS_VIRTUAL_TABLE_SQL = {
    "compact": (
        "CREATE VIRTUAL TABLE session_search USING fts5("
        "title, summary, user_text, assistant_text, "
        "content='', contentless_delete=1, "
        "tokenize='porter unicode61 remove_diacritics 2')"
    ),
    "text": (
        "CREATE VIRTUAL TABLE session_search USING fts5("
        "title, summary, user_text, assistant_text, "
        "content='session_search_document', content_rowid='id', "
        "tokenize='porter unicode61 remove_diacritics 2')"
    ),
}
_STOCK_FTS_DIACRITIC_PAIRS = (
    ("\u0111", "d"),
    ("\u0110", "D"),
    ("\u00f0", "d"),
    ("\u00d0", "D"),
    ("\u0142", "l"),
    ("\u0141", "L"),
    ("\u00f8", "o"),
    ("\u00d8", "O"),
    ("\u0127", "h"),
    ("\u0126", "H"),
    ("\u0131", "i"),
    ("\u014b", "n"),
    ("\u014a", "N"),
    ("\u00df", "ss"),
    ("\u00e6", "ae"),
    ("\u00c6", "AE"),
    ("\u0153", "oe"),
    ("\u0152", "OE"),
    ("\u00fe", "th"),
    ("\u00de", "TH"),
)


def _stock_fts_fold_column(column):
    expr = column
    for src, dst in _STOCK_FTS_DIACRITIC_PAIRS:
        expr = f"replace({expr}, '{src}', '{dst}')"
    return f"{expr} AS {column}"


_STOCK_FTS_VIEW_SQL = reader._norm_sql(
    "CREATE VIEW session_search_source AS SELECT source_id, session_id, "
    + ", ".join(
        _stock_fts_fold_column(col)
        for col in ("title", "summary", "user_text", "assistant_text")
    )
    + " FROM ( SELECT id AS source_id, id AS session_id, "
    "substr(title, 1, 65536) AS title, NULL AS summary, "
    "NULL AS user_text, NULL AS assistant_text "
    "FROM session_v2 WHERE trim(coalesce(title, '')) <> '' "
    "UNION ALL SELECT m.id, m.session_id, NULL, "
    "CASE WHEN m.type = 'compaction' AND json_extract(m.data, '$.status') = 'completed' "
    "THEN nullif(substr(json_extract(m.data, '$.summary'), 1, 65536), '') END, "
    "CASE WHEN m.type = 'user' THEN nullif(substr(json_extract(m.data, '$.text'), 1, 65536), '') END, "
    "CASE WHEN m.type = 'assistant' AND json_extract(m.data, '$.time.completed') IS NOT NULL "
    "THEN substr(( SELECT group_concat(t, char(10) || char(10)) FROM ( "
    "SELECT 0 AS o, p.ordinal AS k, substr(json_extract(p.data, '$.text'), 1, 65536) AS t "
    "FROM session_part AS p WHERE p.message_id = m.id AND p.type = 'text' AND json_valid(p.data) "
    "UNION ALL SELECT 1, c.key, substr(json_extract(m.data, c.fullkey || '.text'), 1, 65536) "
    "FROM json_each(m.data, '$.content') AS c "
    "WHERE json_extract(m.data, c.fullkey || '.type') = 'text' "
    "ORDER BY 1, 2 ) WHERE trim(t) <> '' ), 1, 65536) END "
    "FROM session_message AS m "
    "WHERE m.type IN ('user', 'assistant', 'compaction') "
    "AND json_valid(m.data) AND json_type(m.data) = 'object' "
    ") WHERE coalesce(title, summary, user_text, assistant_text) IS NOT NULL"
)


def _stock_fts_triggers(layout):
    cols = "title, summary, user_text, assistant_text"
    types = "'user', 'assistant', 'compaction'"

    def msg_cond(row):
        return (
            f"({row}.type <> 'assistant' OR NOT json_valid({row}.data) "
            f"OR json_extract({row}.data, '$.time.completed') IS NOT NULL)"
        )

    def part_cond(row):
        return (
            f"EXISTS (SELECT 1 FROM session_message AS m "
            f"WHERE m.id = {row}.message_id AND m.type = 'assistant' "
            f"AND json_valid(m.data) "
            f"AND json_extract(m.data, '$.time.completed') IS NOT NULL)"
        )

    def delete_body(source_expr):
        if layout == "compact":
            return (
                f"DELETE FROM session_search WHERE rowid = "
                f"(SELECT id FROM session_search_document WHERE source_id = {source_expr}); "
                f"DELETE FROM session_search_document WHERE source_id = {source_expr};"
            )
        return f"DELETE FROM session_search_document WHERE source_id = {source_expr};"

    def upsert_body(source_expr, session_expr):
        if layout == "compact":
            return (
                f"{delete_body(source_expr)} "
                f"INSERT INTO session_search_document (source_id, session_id) "
                f"VALUES ({source_expr}, {session_expr}); "
                f"INSERT INTO session_search (rowid, {cols}) "
                f"SELECT document.id, source.title, source.summary, "
                f"source.user_text, source.assistant_text "
                f"FROM session_search_source AS source, session_search_document AS document "
                f"WHERE source.source_id = {source_expr} "
                f"AND document.source_id = {source_expr};"
            )
        return (
            f"DELETE FROM session_search_document WHERE source_id = {source_expr}; "
            f"INSERT INTO session_search_document (source_id, session_id, {cols}) "
            f"SELECT source_id, session_id, {cols} FROM session_search_source "
            f"WHERE source_id = {source_expr};"
        )

    triggers = {
        "session_search_message_insert": (
            "session_message",
            reader._norm_sql(
                f"CREATE TRIGGER session_search_message_insert AFTER INSERT ON session_message "
                f"WHEN NEW.type IN ({types}) AND {msg_cond('NEW')} "
                f"BEGIN {upsert_body('NEW.id', 'NEW.session_id')} END"
            ),
        ),
        "session_search_message_update": (
            "session_message",
            reader._norm_sql(
                f"CREATE TRIGGER session_search_message_update AFTER UPDATE OF type, data ON session_message "
                f"WHEN (NEW.type IN ({types}) AND {msg_cond('NEW')}) "
                f"OR (OLD.type IN ({types}) AND NEW.type NOT IN ({types})) "
                f"BEGIN {upsert_body('NEW.id', 'NEW.session_id')} END"
            ),
        ),
        "session_search_message_delete": (
            "session_message",
            reader._norm_sql(
                f"CREATE TRIGGER session_search_message_delete AFTER DELETE ON session_message "
                f"WHEN OLD.type IN ({types}) "
                f"BEGIN {delete_body('OLD.id')} END"
            ),
        ),
        "session_search_part_insert": (
            "session_part",
            reader._norm_sql(
                f"CREATE TRIGGER session_search_part_insert AFTER INSERT ON session_part "
                f"WHEN NEW.type = 'text' AND {part_cond('NEW')} "
                f"BEGIN {upsert_body('NEW.message_id', 'NEW.session_id')} END"
            ),
        ),
        "session_search_part_update": (
            "session_part",
            reader._norm_sql(
                f"CREATE TRIGGER session_search_part_update AFTER UPDATE OF type, data, ordinal ON session_part "
                f"WHEN (NEW.type = 'text' OR OLD.type = 'text') AND {part_cond('NEW')} "
                f"BEGIN {upsert_body('NEW.message_id', 'NEW.session_id')} END"
            ),
        ),
        "session_search_part_delete": (
            "session_part",
            reader._norm_sql(
                f"CREATE TRIGGER session_search_part_delete AFTER DELETE ON session_part "
                f"WHEN OLD.type = 'text' "
                f"AND EXISTS (SELECT 1 FROM session_v2 AS s WHERE s.id = OLD.session_id) "
                f"AND {part_cond('OLD')} "
                f"BEGIN {upsert_body('OLD.message_id', 'OLD.session_id')} END"
            ),
        ),
        "session_search_session_insert": (
            "session_v2",
            reader._norm_sql(
                f"CREATE TRIGGER session_search_session_insert AFTER INSERT ON session_v2 "
                f"WHEN trim(coalesce(NEW.title, '')) <> '' "
                f"BEGIN {upsert_body('NEW.id', 'NEW.id')} END"
            ),
        ),
        "session_search_session_update": (
            "session_v2",
            reader._norm_sql(
                f"CREATE TRIGGER session_search_session_update AFTER UPDATE OF title ON session_v2 "
                f"WHEN NEW.title IS NOT OLD.title "
                f"BEGIN {upsert_body('NEW.id', 'NEW.id')} END"
            ),
        ),
        "session_search_session_delete": (
            "session_v2",
            reader._norm_sql(
                f"CREATE TRIGGER session_search_session_delete AFTER DELETE ON session_v2 "
                f"BEGIN {delete_body('OLD.id')} END"
            ),
        ),
    }
    if layout == "text":
        triggers["session_search_document_insert"] = (
            "session_search_document",
            reader._norm_sql(
                f"CREATE TRIGGER session_search_document_insert AFTER INSERT ON session_search_document "
                f"BEGIN INSERT INTO session_search (rowid, {cols}) "
                f"VALUES (NEW.id, NEW.title, NEW.summary, NEW.user_text, NEW.assistant_text); END"
            ),
        )
        triggers["session_search_document_delete"] = (
            "session_search_document",
            reader._norm_sql(
                f"CREATE TRIGGER session_search_document_delete AFTER DELETE ON session_search_document "
                f"BEGIN INSERT INTO session_search (session_search, rowid, {cols}) "
                f"VALUES ('delete', OLD.id, OLD.title, OLD.summary, OLD.user_text, OLD.assistant_text); END"
            ),
        )
    return triggers


_STOCK_FTS_TRIGGERS = {
    "compact": _stock_fts_triggers("compact"),
    "text": _stock_fts_triggers("text"),
}


class SqliteFtsAndPre25HostAdmissionTests(unittest.TestCase):
    def test_python_c_inline_modules_stay_below_linux_max_arg_strlen(self):
        # Linux MAX_ARG_STRLEN is 131,072 bytes (128 KiB) for a single argv string.
        # history_reader.py and live_history_worker.py are delivered via tiny
        # stdin-bootstrap loaders (< 1 KiB argv) so argv never approaches E2BIG.
        from oc_box import live_history_sync, opencode_v2_io

        pkg = Path(reader.__file__).resolve().parent
        opencode_io_size = (pkg / "opencode_v2_io.py").stat().st_size
        self.assertLess(
            opencode_io_size,
            124 * 1024,
            f"opencode_v2_io.py ({opencode_io_size} B) approaches Linux 128 KiB MAX_ARG_STRLEN",
        )
        self.assertLess(
            (pkg / "history_reader.py").stat().st_size,
            opencode_v2_io.HISTORY_SOURCE_MAX_PAYLOAD,
        )
        self.assertLess(len(reader._STDIN_BOOTSTRAP.encode("utf-8")), 1024)
        self.assertLess(len(live_history_sync.STDIN_BOOTSTRAP.encode("utf-8")), 1024)
        self.assertEqual(
            live_history_sync.WORKER_SCRIPT,
            (pkg / "live_history_worker.py").read_text(encoding="utf-8"),
        )

    def test_nested_stdin_bootstrap_executes_history_reader_and_live_worker_with_tiny_argv(
        self,
    ):
        import sys
        from oc_box import live_history_sync, oc_box as box

        data = {
            "id": "e" * 32,
            "container": "c" * 64,
            "home": self.tmp.name,
            "opencode_version": "2.5.1",
            "project": self.tmp.name,
        }
        fake_box = SimpleNamespace(
            PACKAGE=box.PACKAGE,
            CONTAINER_OPENCODE=box.CONTAINER_OPENCODE,
            ContainerCommand=box.ContainerCommand,
            BoxError=box.BoxError,
            maintenance_host_env=lambda: {"PATH": "/usr/bin:/bin"},
        )
        lease = reader.Reader(fake_box, data, remaining=lambda: 60.0)
        lease.child = SimpleNamespace(poll=lambda: None)
        lease.connection = {
            "url": "http://127.0.0.1:4096",
            "password": "pw",
            "workspace": data["id"],
        }
        cmd = lease.command(
            [
                "python3",
                "-I",
                "-S",
                "-B",
                "-c",
                live_history_sync.STDIN_BOOTSTRAP,
            ]
        )
        # Every single argv element must be tiny (< 1 KiB), eliminating E2BIG.
        self.assertLess(max(len(str(a).encode("utf-8")) for a in cmd), 1024)
        self.assertTrue(cmd.stdin_prefix)

        # Execute the real outer history_reader._STDIN_BOOTSTRAP -> inner
        # live_history_sync.STDIN_BOOTSTRAP pipeline with a real LiveExportWorker
        # handshake over OS pipes to prove zero BufferedReader read-ahead loss.
        outer_cmd = [
            sys.executable,
            "-I",
            "-S",
            "-B",
            "-c",
            reader._STDIN_BOOTSTRAP,
            "command",
            self.tmp.name,
            sys.executable,
            "-I",
            "-S",
            "-B",
            "-c",
            live_history_sync.STDIN_BOOTSTRAP,
        ]
        wrapped = box.ContainerCommand(
            outer_cmd,
            {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"},
            stdin_prefix=cmd.stdin_prefix,
        )
        with live_history_sync.LiveExportWorker(
            {"url": "http://127.0.0.1:1", "password": "pw"},
            self.tmp.name,
            command=wrapped,
            command_env=wrapped.environment,
            version="2.5.1",
            startup_timeout=10.0,
        ) as worker:
            self.assertTrue(worker._alive())

    def setUp(self):
        system = patch.object(reader, "_check_system_config")
        system.start()
        self.addCleanup(system.stop)
        state_tmp = tempfile.TemporaryDirectory(prefix="history-fts-state-")
        self.addCleanup(state_tmp.cleanup)
        state = patch.dict(os.environ, {"XDG_STATE_HOME": state_tmp.name})
        state.start()
        self.addCleanup(state.stop)
        self.tmp = tempfile.TemporaryDirectory(prefix="history-fts-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def _seed_25_base(self, con, *, include_blob_v2=True, include_wake=True):
        con.executescript(
            AUTOMATION_SCHEMA
            + ";\n"
            + JOB_SCHEMA
            + ";\n"
            + KV_SCHEMA
            + ";\n"
            + WORKSPACE_SCHEMA
            + """;
            CREATE TABLE machine (
                id TEXT PRIMARY KEY,
                time_created INTEGER NOT NULL,
                key TEXT
            );
            CREATE TABLE migration (
                id TEXT PRIMARY KEY,
                time_completed INTEGER NOT NULL
            );
            INSERT INTO migration VALUES ('20260127222353_familiar_lady_ursula', 1);
            CREATE TABLE project (
                id TEXT PRIMARY KEY, worktree TEXT NOT NULL, vcs TEXT, name TEXT,
                icon_url TEXT, icon_url_override TEXT, icon_color TEXT,
                time_created INTEGER NOT NULL, time_updated INTEGER NOT NULL,
                time_initialized INTEGER, time_active INTEGER NOT NULL,
                time_archived INTEGER, sandboxes TEXT NOT NULL, commands TEXT
            );
            CREATE TABLE worktree (
                project_id TEXT NOT NULL, directory TEXT NOT NULL, strategy TEXT,
                time_created INTEGER NOT NULL, PRIMARY KEY (project_id, directory)
            );
            CREATE TABLE space (
                space TEXT NOT NULL, key TEXT NOT NULL, value TEXT,
                revision INTEGER NOT NULL, PRIMARY KEY (space, key)
            );
            INSERT INTO space VALUES ('', 'epoch', '00000000-0000-0000-0000-000000000000', 0);
            CREATE TABLE session_v2 (id TEXT PRIMARY KEY, title TEXT);
            CREATE TABLE session_message (
                id TEXT PRIMARY KEY, session_id TEXT NOT NULL,
                type TEXT NOT NULL, data TEXT NOT NULL
            );
            CREATE TABLE session_part (
                id TEXT PRIMARY KEY, message_id TEXT NOT NULL,
                session_id TEXT NOT NULL, type TEXT NOT NULL,
                data TEXT NOT NULL, ordinal INTEGER NOT NULL DEFAULT 0
            );
            """
        )
        if include_blob_v2:
            con.executescript(
                """
                INSERT INTO migration VALUES ('20261130201611_blob_catalog', 2);
                INSERT INTO migration VALUES ('20261202041631_blob_hash', 3);
                INSERT INTO migration VALUES ('20261202051500_blob_hash_cleanup', 4);
                CREATE TABLE blob_v2 (
                    id TEXT PRIMARY KEY, session_id TEXT, hash TEXT NOT NULL,
                    mime TEXT NOT NULL, bytes INTEGER NOT NULL, name TEXT,
                    width INTEGER, height INTEGER, duration_ms INTEGER,
                    metadata TEXT, time_created INTEGER NOT NULL,
                    time_updated INTEGER NOT NULL
                );
                """
            )
        if include_wake:
            con.executescript(
                """
                INSERT INTO migration VALUES ('20261201211559_inbox_wake_on_restart', 5);
                CREATE TABLE session_inbox (
                    id TEXT PRIMARY KEY, session_id TEXT NOT NULL,
                    type TEXT NOT NULL, payload TEXT NOT NULL,
                    delivery TEXT NOT NULL,
                    wake_on_restart INTEGER NOT NULL DEFAULT 0,
                    enqueued_seq INTEGER NOT NULL, time_created INTEGER NOT NULL
                );
                """
            )
        else:
            con.executescript(
                """
                CREATE TABLE session_inbox (
                    id TEXT PRIMARY KEY, session_id TEXT NOT NULL,
                    type TEXT NOT NULL, payload TEXT NOT NULL,
                    delivery TEXT NOT NULL,
                    enqueued_seq INTEGER NOT NULL, time_created INTEGER NOT NULL
                );
                """
            )

    def _install_stock_fts(
        self,
        con,
        layout="compact",
        *,
        status="done",
        phase="messages",
        insert_kv=True,
    ):
        if layout == "compact":
            con.execute(
                "CREATE TABLE session_search_document ("
                "id INTEGER PRIMARY KEY, source_id TEXT NOT NULL UNIQUE, "
                "session_id TEXT NOT NULL)"
            )
        else:
            con.execute(
                "CREATE TABLE session_search_document ("
                "id INTEGER PRIMARY KEY, source_id TEXT NOT NULL UNIQUE, "
                "session_id TEXT NOT NULL, title, summary, user_text, assistant_text)"
            )
        con.execute(_STOCK_FTS_VIRTUAL_TABLE_SQL[layout])
        con.execute(_STOCK_FTS_VIEW_SQL)
        for _tbl, trig_sql in _STOCK_FTS_TRIGGERS[layout].values():
            con.execute(trig_sql)
        if insert_kv:
            con.execute(
                "INSERT OR REPLACE INTO kv (key, value, time_created, time_updated) "
                "VALUES ('session.search', ?, 1, 1)",
                (
                    json.dumps(
                        {
                            "version": 1,
                            "layout": layout,
                            "status": status,
                            "phase": phase,
                            "processed": 0,
                            "total": 0,
                            "skipped": 0,
                        }
                    ),
                ),
            )

    def test_norm_sql_normalizes_whitespace_and_rejects_comments_nul_and_non_str(self):
        self.assertEqual(
            reader._norm_sql("  CREATE\n\tVIEW   foo\r\nAS SELECT  1  "),
            "CREATE VIEW foo AS SELECT 1",
        )
        for bad in (
            None,
            123,
            b"CREATE VIEW foo AS SELECT 1",
            "CREATE VIEW foo AS SELECT 1 -- comment",
            "CREATE VIEW foo /* comment */ AS SELECT 1",
            "CREATE VIEW foo\x00 AS SELECT 1",
        ):
            with (
                self.subTest(bad=bad),
                self.assertRaisesRegex(reader.Refusal, "database-schema"),
            ):
                reader._norm_sql(bad)

    def test_stock_fts_compact_and_text_layouts_admitted_across_valid_kv_states(self):
        project_dir = self.root / "project"
        project_dir.mkdir(mode=0o700)
        for layout, expected_master_count in (("compact", 17), ("text", 19)):
            for status in ("building", "done", "failed"):
                for phase in ("titles", "messages"):
                    with self.subTest(layout=layout, status=status, phase=phase):
                        db = self.root / f"{layout}-{status}-{phase}.db"
                        with contextlib.closing(sqlite3.connect(db)) as con:
                            self._seed_25_base(con)
                            self._install_stock_fts(
                                con, layout, status=status, phase=phase
                            )
                            con.commit()
                            count = con.execute(
                                "SELECT count(*) FROM main.sqlite_master "
                                "WHERE name LIKE 'session_search%' "
                                "OR tbl_name LIKE 'session_search%' "
                                "OR type IN ('view', 'trigger')"
                            ).fetchone()[0]
                            self.assertEqual(count, expected_master_count)
                            names = reader._check_2x_capability_tables(con)
                            self.assertTrue(reader._FTS_TABLE_NAMES <= names)
                            self.assertIsNone(
                                reader._history_source_2x_refusal(con, str(project_dir))
                            )
                        db.chmod(0o600)
                        reader._check_database(db, version="2.5.1")

        # Strict fences remain active when valid FTS is present.
        db_fenced = self.root / "fts-fenced.db"
        with contextlib.closing(sqlite3.connect(db_fenced)) as con:
            self._seed_25_base(con)
            self._install_stock_fts(con, "compact")
            con.execute("INSERT INTO kv VALUES ('push:dev1', '{}', 1, 1)")
            con.commit()
        db_fenced.chmod(0o600)
        with self.assertRaisesRegex(reader.Refusal, "push-state"):
            reader._check_database(db_fenced, version="2.5.1")

    def test_fts_absent_allows_valid_kv_version_1_and_refuses_invalid_kv(self):
        with contextlib.closing(sqlite3.connect(":memory:")) as con:
            self._seed_25_base(con)
            # Absent kv['session.search'] passes.
            reader._check_2x_capability_tables(con)
            # Present kv['session.search'] with version == 1 passes without FTS objects.
            for valid_val in (
                '{"version":1}',
                '{"version":1,"layout":"compact","status":"done","phase":"messages"}',
            ):
                with self.subTest(valid_val=valid_val):
                    con.execute(
                        "INSERT OR REPLACE INTO kv VALUES ('session.search', ?, 1, 1)",
                        (valid_val,),
                    )
                    reader._check_2x_capability_tables(con)
            # Corrupt, wrong-version, boolean-version, duplicate-key, NaN, BLOB, or >1024B refuse.
            for bad_val in (
                '{"version":2}',
                '{"version":0}',
                '{"version":true}',
                '{"version":"1"}',
                "{}",
                "[]",
                '"v1"',
                "not-json",
                '{"version":1,"version":1}',
                '{"version":1,"extra":NaN}',
                '{"version":1,"pad":"' + ("x" * 1020) + '"}',
                b'{"version":1}',
                1,
            ):
                with self.subTest(bad_val=bad_val):
                    con.execute(
                        "INSERT OR REPLACE INTO kv VALUES ('session.search', ?, 1, 1)",
                        (bad_val,),
                    )
                    with self.assertRaisesRegex(reader.Refusal, "database-schema"):
                        reader._check_2x_capability_tables(con)

    def test_fts_kv_validation_refuses_missing_mismatch_and_invalid_fields(self):
        for layout, other_layout in (("compact", "text"), ("text", "compact")):
            with self.subTest(layout=layout, case="missing-kv"):
                with contextlib.closing(sqlite3.connect(":memory:")) as con:
                    self._seed_25_base(con)
                    self._install_stock_fts(con, layout, insert_kv=False)
                    with self.assertRaisesRegex(reader.Refusal, "database-schema"):
                        reader._check_2x_capability_tables(con)
            for label, payload in (
                (
                    "layout-mismatch",
                    {
                        "version": 1,
                        "layout": other_layout,
                        "status": "done",
                        "phase": "messages",
                    },
                ),
                (
                    "bad-version",
                    {
                        "version": 2,
                        "layout": layout,
                        "status": "done",
                        "phase": "messages",
                    },
                ),
                (
                    "bool-version",
                    {
                        "version": True,
                        "layout": layout,
                        "status": "done",
                        "phase": "messages",
                    },
                ),
                (
                    "bad-status",
                    {
                        "version": 1,
                        "layout": layout,
                        "status": "rebuilding",
                        "phase": "messages",
                    },
                ),
                (
                    "bad-phase",
                    {
                        "version": 1,
                        "layout": layout,
                        "status": "done",
                        "phase": "parts",
                    },
                ),
                (
                    "oversized",
                    {
                        "version": 1,
                        "layout": layout,
                        "status": "done",
                        "phase": "messages",
                        "error": "e" * 1025,
                    },
                ),
            ):
                with self.subTest(layout=layout, case=label):
                    with contextlib.closing(sqlite3.connect(":memory:")) as con:
                        self._seed_25_base(con)
                        self._install_stock_fts(con, layout, insert_kv=False)
                        con.execute(
                            "INSERT INTO kv VALUES ('session.search', ?, 1, 1)",
                            (json.dumps(payload),),
                        )
                        with self.assertRaisesRegex(reader.Refusal, "database-schema"):
                            reader._check_2x_capability_tables(con)

    def test_fts_rejects_partial_mixed_probe_and_arbitrary_views_or_triggers(self):
        # Partial / leftover probe / rogue objects without complete FTS.
        for label, sql in (
            (
                "only-doc-table",
                "CREATE TABLE session_search_document ("
                "id INTEGER PRIMARY KEY, source_id TEXT NOT NULL UNIQUE, session_id TEXT NOT NULL)",
            ),
            (
                "only-probe-vtab",
                "CREATE VIRTUAL TABLE session_search_probe USING fts5(title)",
            ),
            (
                "only-probe-table",
                "CREATE TABLE session_search_probe (id INTEGER PRIMARY KEY)",
            ),
            (
                "only-view",
                _STOCK_FTS_VIEW_SQL,
            ),
            (
                "only-trigger",
                _STOCK_FTS_TRIGGERS["compact"]["session_search_session_delete"][1],
            ),
            (
                "arbitrary-view",
                "CREATE VIEW benign_view AS SELECT 1",
            ),
            (
                "arbitrary-trigger",
                "CREATE TRIGGER benign_trig AFTER DELETE ON session_v2 BEGIN SELECT 1; END",
            ),
            (
                "session-search-prefixed-index",
                "CREATE INDEX session_search_extra ON session_v2(id)",
            ),
        ):
            with (
                self.subTest(partial=label),
                contextlib.closing(sqlite3.connect(":memory:")) as con,
            ):
                self._seed_25_base(con)
                con.execute(sql)
                with self.assertRaisesRegex(reader.Refusal, "database-schema"):
                    reader._check_2x_capability_tables(con)

        # Tampering with an otherwise complete compact or text FTS schema refuses.
        tamper_cases = (
            ("compact", "missing-view", "DROP VIEW session_search_source"),
            (
                "compact",
                "missing-trigger",
                "DROP TRIGGER session_search_message_delete",
            ),
            (
                "text",
                "missing-doc-insert-trigger",
                "DROP TRIGGER session_search_document_insert",
            ),
            (
                "text",
                "missing-doc-delete-trigger",
                "DROP TRIGGER session_search_document_delete",
            ),
            (
                "compact",
                "extra-probe-table",
                "CREATE TABLE session_search_probe (id INTEGER PRIMARY KEY)",
            ),
            (
                "compact",
                "extra-arbitrary-view",
                "CREATE VIEW extra_view AS SELECT 1",
            ),
            (
                "compact",
                "extra-arbitrary-trigger",
                "CREATE TRIGGER extra_trig AFTER DELETE ON session_v2 BEGIN SELECT 1; END",
            ),
            (
                "compact",
                "extra-doc-index",
                "CREATE INDEX idx_extra_doc ON session_search_document(session_id)",
            ),
            (
                "compact",
                "extra-prefixed-index",
                "CREATE INDEX session_search_extra_idx ON session_v2(id)",
            ),
            (
                "compact",
                "tampered-view-ddl",
                "DROP VIEW session_search_source; "
                + _STOCK_FTS_VIEW_SQL.replace("65536", "65535", 1),
            ),
            (
                "compact",
                "tampered-trigger-ddl",
                "DROP TRIGGER session_search_session_delete; "
                "CREATE TRIGGER session_search_session_delete AFTER DELETE ON session_v2 "
                "BEGIN DELETE FROM session_search_document WHERE source_id = OLD.id; END",
            ),
            (
                "compact",
                "trigger-wrong-tbl-name",
                "DROP TRIGGER session_search_session_delete; "
                "CREATE TRIGGER session_search_session_delete AFTER DELETE ON session_message "
                "BEGIN DELETE FROM session_search WHERE rowid = "
                "(SELECT id FROM session_search_document WHERE source_id = OLD.id); "
                "DELETE FROM session_search_document WHERE source_id = OLD.id; END",
            ),
            (
                "compact",
                "doc-missing-unique",
                "DROP TABLE session_search_document; "
                "CREATE TABLE session_search_document ("
                "id INTEGER PRIMARY KEY, source_id TEXT NOT NULL, session_id TEXT NOT NULL)",
            ),
            (
                "compact",
                "doc-unique-wrong-col",
                "DROP TABLE session_search_document; "
                "CREATE TABLE session_search_document ("
                "id INTEGER PRIMARY KEY, source_id TEXT NOT NULL, session_id TEXT NOT NULL UNIQUE)",
            ),
            (
                "compact",
                "compact-vtab-with-text-doc",
                "DROP TABLE session_search_document; "
                "CREATE TABLE session_search_document ("
                "id INTEGER PRIMARY KEY, source_id TEXT NOT NULL UNIQUE, "
                "session_id TEXT NOT NULL, title, summary, user_text, assistant_text)",
            ),
            (
                "text",
                "text-vtab-with-typed-doc-cols",
                "DROP TRIGGER session_search_document_insert; "
                "DROP TRIGGER session_search_document_delete; "
                "DROP TABLE session_search_document; "
                "CREATE TABLE session_search_document ("
                "id INTEGER PRIMARY KEY, source_id TEXT NOT NULL UNIQUE, "
                "session_id TEXT NOT NULL, title TEXT, summary TEXT, "
                "user_text TEXT, assistant_text TEXT); "
                + _STOCK_FTS_TRIGGERS["text"]["session_search_document_insert"][1]
                + "; "
                + _STOCK_FTS_TRIGGERS["text"]["session_search_document_delete"][1],
            ),
            (
                "compact",
                "compact-vtab-with-extra-text-trigger",
                "CREATE TRIGGER session_search_document_insert AFTER INSERT ON session_search_document "
                "BEGIN SELECT 1; END",
            ),
        )
        for layout, label, mutation in tamper_cases:
            with (
                self.subTest(layout=layout, tamper=label),
                contextlib.closing(sqlite3.connect(":memory:")) as con,
            ):
                self._seed_25_base(con)
                self._install_stock_fts(con, layout)
                con.executescript(mutation)
                with self.assertRaisesRegex(reader.Refusal, "database-schema"):
                    reader._check_2x_capability_tables(con)

    def test_rogue_session_search_vtab_rejected_before_any_pragma_connect(self):
        # Spy wrapper verifies PRAGMA table_list and PRAGMA table_xinfo('session_search')
        # are NEVER invoked when session_search DDL does not match exact stock FTS5 DDL.
        class _SpyConn:
            def __init__(self, inner):
                self._inner = inner
                self.pragmas = []

            def execute(self, sql, params=()):
                if sql.strip().upper().startswith("PRAGMA"):
                    self.pragmas.append(sql)
                return self._inner.execute(sql, params)

        for label, bad_ddl in (
            (
                "fts5-wrong-tokenizer",
                "CREATE VIRTUAL TABLE session_search USING fts5("
                "title, summary, user_text, assistant_text, "
                "content='', contentless_delete=1, tokenize='unicode61')",
            ),
            (
                "fts5vocab-as-session-search",
                "CREATE VIRTUAL TABLE session_search USING fts5vocab(nonexistent, instance)",
            ),
            (
                "ordinary-table-as-session-search",
                "CREATE TABLE session_search (id INTEGER PRIMARY KEY)",
            ),
        ):
            with (
                self.subTest(rogue=label),
                contextlib.closing(sqlite3.connect(":memory:")) as con,
            ):
                self._seed_25_base(con)
                con.execute(bad_ddl)
                spy = _SpyConn(con)
                with self.assertRaisesRegex(reader.Refusal, "database-schema"):
                    reader._check_2x_capability_tables(spy)
                self.assertEqual(spy.pragmas, [])

        # SQL comment or NUL injected into session_search DDL via writable_schema refuses pre-PRAGMA.
        for label, suffix in (
            ("line-comment", " -- evil"),
            ("block-comment", " /* evil */"),
        ):
            with (
                self.subTest(injected=label),
                contextlib.closing(sqlite3.connect(":memory:")) as con,
            ):
                self._seed_25_base(con)
                self._install_stock_fts(con, "compact")
                con.execute("PRAGMA writable_schema = ON")
                con.execute(
                    "UPDATE main.sqlite_master SET sql = sql || ? WHERE name = 'session_search'",
                    (suffix,),
                )
                con.execute("PRAGMA writable_schema = OFF")
                spy = _SpyConn(con)
                with self.assertRaisesRegex(reader.Refusal, "database-schema"):
                    reader._check_2x_capability_tables(spy)
                self.assertEqual(spy.pragmas, [])

    def test_fts_shadow_table_tamper_rejected(self):
        # Shadow table metadata mismatch (e.g. docsize ncol/wr or shadow replaced by table).
        class _FakeCursor:
            def __init__(self, rows):
                self._rows = rows

            def fetchone(self):
                return self._rows[0] if self._rows else None

            def fetchall(self):
                return list(self._rows)

        with contextlib.closing(sqlite3.connect(":memory:")) as con:
            self._seed_25_base(con)
            self._install_stock_fts(con, "compact")
            real_table_list = con.execute("PRAGMA main.table_list").fetchall()

            def _swap_row(target_name, replacement):
                return [
                    replacement if r[1] == target_name else r for r in real_table_list
                ]

            bad_lists = (
                (
                    "docsize-text-ncol-on-compact",
                    _swap_row(
                        "session_search_docsize",
                        ("main", "session_search_docsize", "shadow", 2, 0, 0),
                    ),
                ),
                (
                    "config-wrong-wr",
                    _swap_row(
                        "session_search_config",
                        ("main", "session_search_config", "shadow", 2, 0, 0),
                    ),
                ),
                (
                    "shadow-as-regular-table",
                    _swap_row(
                        "session_search_data",
                        ("main", "session_search_data", "table", 2, 0, 0),
                    ),
                ),
                (
                    "non-main-schema",
                    _swap_row(
                        "session_search_data",
                        ("temp", "session_search_data", "shadow", 2, 0, 0),
                    ),
                ),
                (
                    "unknown-table-list-kind",
                    real_table_list + [("main", "weird", "other", 1, 0, 0)],
                ),
            )
            for label, fake_list in bad_lists:
                with self.subTest(shadow_case=label):

                    class _ProxyConn:
                        def execute(self, sql, params=()):
                            if sql == "PRAGMA main.table_list":
                                return _FakeCursor(fake_list)
                            return con.execute(sql, params)

                    with self.assertRaisesRegex(reader.Refusal, "database-schema"):
                        reader._check_2x_capability_tables(_ProxyConn())

            # Tampered shadow column name via PRAGMA main.table_xinfo refuses.
            class _BadShadowXinfoConn:
                def execute(self, sql, params=()):
                    if sql == "PRAGMA main.table_xinfo('session_search_docsize')":
                        return _FakeCursor(
                            [
                                (0, "id", "INTEGER", 0, None, 1, 0),
                                (1, "sz", "BLOB", 0, None, 0, 0),
                                (2, "tampered", "INTEGER", 0, None, 0, 0),
                            ]
                        )
                    return con.execute(sql, params)

            with self.assertRaisesRegex(reader.Refusal, "database-schema"):
                reader._check_2x_capability_tables(_BadShadowXinfoConn())

    def test_pre_25_host_db_admission_without_blob_v2_or_wake_on_restart(self):
        data_root = self.root / "data"
        opencode_dir = data_root / "opencode"
        opencode_dir.mkdir(parents=True, mode=0o700)
        db = opencode_dir / "opencode.db"
        with contextlib.closing(sqlite3.connect(db)) as con:
            self._seed_25_base(con, include_blob_v2=False, include_wake=False)
            con.execute(
                "INSERT INTO session_inbox VALUES "
                "('msg_one','ses_one','user','{\"text\":\"hi\"}','queue',1,10)"
            )
            con.commit()
        db.chmod(0o600)

        # Admitted on 2.5.x when startup_projects is None, no blob_v2 migrations, no legacy blobs.
        reader._check_database(db, version="2.5.1")

        # Empty blobs/ dir and 64-hex content-addressed files are admitted.
        blobs = opencode_dir / "blobs"
        blobs.mkdir(mode=0o700)
        reader._check_database(db, version="2.5.1")
        hashed = blobs / ("a" * 64)
        hashed.write_bytes(b"hashed-payload")
        hashed.chmod(0o600)
        reader._check_database(db, version="2.5.1")

        # Any legacy blob_* file in blobs/ refuses with blob-state (even fresh mtime!).
        legacy_blob = blobs / "blob_fresh123"
        legacy_blob.write_bytes(b"legacy-payload")
        legacy_blob.chmod(0o600)
        with self.assertRaisesRegex(reader.Refusal, "blob-state"):
            reader._check_database(db, version="2.5.1")
        legacy_blob.unlink()
        reader._check_database(db, version="2.5.1")

        # Audited startup (startup_projects is not None) ALWAYS refuses missing blob_v2.
        with contextlib.closing(sqlite3.connect(db)) as con:
            con.execute("PRAGMA journal_mode=WAL")
        with self.assertRaisesRegex(reader.Refusal, "blob-schema"):
            reader._check_database(
                db, version="2.5.0", startup_projects=(str(self.root),)
            )

        # Presence of ANY of the three 2.5 blob migrations without blob_v2 refuses blob-schema.
        for mig in (
            "20261130201611_blob_catalog",
            "20261202041631_blob_hash",
            "20261202051500_blob_hash_cleanup",
        ):
            for completed in (0, 1):
                with self.subTest(migration=mig, completed=completed):
                    with contextlib.closing(sqlite3.connect(db)) as con:
                        con.execute(
                            "INSERT INTO migration VALUES (?, ?)", (mig, completed)
                        )
                        con.commit()
                    with self.assertRaisesRegex(reader.Refusal, "blob-schema"):
                        reader._check_database(db, version="2.5.1")
                    with contextlib.closing(sqlite3.connect(db)) as con:
                        con.execute("DELETE FROM migration WHERE id = ?", (mig,))
                        con.commit()

        # Presence of inbox wake migration with 7-column session_inbox refuses inbox-schema.
        with contextlib.closing(sqlite3.connect(db)) as con:
            con.execute(
                "INSERT INTO migration VALUES ('20261201211559_inbox_wake_on_restart', 1)"
            )
            con.commit()
        with self.assertRaisesRegex(reader.Refusal, "inbox-schema"):
            reader._check_database(db, version="2.5.1")
        with contextlib.closing(sqlite3.connect(db)) as con:
            con.execute(
                "DELETE FROM migration WHERE id = '20261201211559_inbox_wake_on_restart'"
            )
            con.commit()
        reader._check_database(db, version="2.5.1")

        # Missing migration table when blob_v2 is absent refuses blob-schema.
        with contextlib.closing(sqlite3.connect(db)) as con:
            con.execute("DROP TABLE migration")
            con.commit()
        with self.assertRaisesRegex(reader.Refusal, "blob-schema"):
            reader._check_database(db, version="2.5.1")

    def test_assert_host_safe_checks_xdg_blobs_root_for_pre_25_host_db(self):
        data_home = self.root / "xdg-data"
        opencode_dir = data_home / "opencode"
        opencode_dir.mkdir(parents=True, mode=0o700)
        custom_db_dir = self.root / "custom-db"
        custom_db_dir.mkdir(mode=0o700)
        db = custom_db_dir / "opencode.db"
        with contextlib.closing(sqlite3.connect(db)) as con:
            self._seed_25_base(con, include_blob_v2=False, include_wake=False)
            con.commit()
        db.chmod(0o600)

        box = fake_box()
        box.run.side_effect = [
            SimpleNamespace(stdout="opencode v2.5.1\n"),
            SimpleNamespace(stdout=str(db) + "\n"),
        ]
        env = {"HOME": str(self.root), "XDG_DATA_HOME": str(data_home)}
        reader.assert_host_safe(
            box,
            self.root / "workspace.json",
            {**DATA, "opencode_version": "2.5.1"},
            env,
            lambda: 30,
        )

        # A legacy blob_* under XDG_DATA_HOME/opencode/blobs refuses even if DB is elsewhere.
        blobs = opencode_dir / "blobs"
        blobs.mkdir(mode=0o700)
        legacy = blobs / "blob_legacy_other_dir"
        legacy.write_bytes(b"legacy")
        legacy.chmod(0o600)
        box.run.side_effect = [
            SimpleNamespace(stdout="opencode v2.5.1\n"),
            SimpleNamespace(stdout=str(db) + "\n"),
        ]
        with self.assertRaisesRegex(BoxError, "blob-state"):
            reader.assert_host_safe(
                box,
                self.root / "workspace.json",
                {**DATA, "opencode_version": "2.5.1"},
                env,
                lambda: 30,
            )

    def test_snapshot_2x_generalizes_capability_checks_and_keeps_safety_fences(self):
        self.assertEqual(reader.SNAPSHOT_2X, "2.x")
        self.assertIn(reader.SNAPSHOT_2X, reader.SNAPSHOT_24_PLUS)
        self.assertIn(reader.SNAPSHOT_2X, reader.SUBAGENT_SNAPSHOT_PROFILES)
        self.assertEqual(
            reader.SNAPSHOT_JOB_KINDS[reader.SNAPSHOT_2X],
            frozenset(("shell", "subagent")),
        )
        for release in ("2.6.0", "2.6.1", "2.10.0", "2.99.9999"):
            with self.subTest(admitted=release):
                self.assertEqual(reader.snapshot_profile(release), reader.SNAPSHOT_2X)
                self.assertIsNone(reader.audited_disconnect(release))
        for rejected in (
            "2.6.0-beta.1",
            "2.6.0-rc.1",
            "2.6.0+local",
            "2.6.0+custom",
            "2.06.0",
            "2.6.01",
            "2.6.٢",
            "3.0.0",
            "1.19.5",
        ):
            with self.subTest(rejected=rejected):
                self.assertIsNone(reader.snapshot_profile(rejected))
                self.assertIsNone(reader.audited_disconnect(rejected))

        # Audited disconnect remains strictly pinned to 2.4.3 and 2.5.0.
        self.assertIsNotNone(reader.audited_disconnect("2.4.3"))
        self.assertIsNotNone(reader.audited_disconnect("2.5.0"))

        db = self.root / "v260.db"
        with contextlib.closing(sqlite3.connect(db)) as con:
            self._seed_25_base(con)
            con.commit()
        db.chmod(0o600)

        # Valid 2.x DB passes capability checks for 2.6.0 (both default and capability_2x=True).
        reader._check_database(db, version="2.6.0")
        reader._check_database(db, version="2.6.0", capability_2x=True)

        # Audited startup path still refuses 2.6.0 because audited_disconnect("2.6.0") is None.
        with contextlib.closing(sqlite3.connect(db)) as con:
            con.execute("PRAGMA journal_mode=WAL")
        with self.assertRaisesRegex(reader.Refusal, "unsupported-version"):
            reader._check_database(
                db, version="2.6.0", startup_projects=(str(self.root),)
            )

        # Unrecognized table fails closed with database-schema under 2.6.0.
        with contextlib.closing(sqlite3.connect(db)) as con:
            con.execute("CREATE TABLE future_daemon (id TEXT PRIMARY KEY)")
            con.commit()
        with self.assertRaisesRegex(reader.Refusal, "database-schema"):
            reader._check_database(db, version="2.6.0")
        with self.assertRaisesRegex(reader.Refusal, "database-schema"):
            reader._check_database(db, version="2.6.0", capability_2x=True)

        # Unrecognized view and trigger also fail closed under 2.6.0.
        with contextlib.closing(sqlite3.connect(db)) as con:
            con.execute("DROP TABLE future_daemon")
            con.execute("CREATE VIEW future_view AS SELECT 1")
            con.commit()
        with self.assertRaisesRegex(reader.Refusal, "database-schema"):
            reader._check_database(db, version="2.6.0")
        with contextlib.closing(sqlite3.connect(db)) as con:
            con.execute("DROP VIEW future_view")
            con.execute(
                "CREATE TRIGGER future_trig AFTER DELETE ON session_v2 BEGIN SELECT 1; END"
            )
            con.commit()
        with self.assertRaisesRegex(reader.Refusal, "database-schema"):
            reader._check_database(db, version="2.6.0")


class LeftoverCopyTests(unittest.TestCase):
    """A helper killed while it holds a copy must not leave it for good."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.tmp = Path(temporary.name).resolve()
        patcher = patch.object(tempfile, "tempdir", str(self.tmp))
        patcher.start()
        self.addCleanup(patcher.stop)

    def plant(self, name):
        store = self.tmp / name / "copy" / "opencode"
        store.mkdir(parents=True)
        (store / "oc-box-v2.db").write_bytes(b"synthetic credential")
        return self.tmp / name / "copy"

    def lease(self):
        with reader._remote_environment(str(self.tmp / "home")):
            pass

    def test_any_history_lease_removes_a_leftover_copy(self):
        leftover = self.plant("oc-box-history-dead")
        unrelated = self.plant("somebody-elses")
        self.lease()
        self.assertFalse(leftover.exists())
        self.assertTrue(unrelated.exists())

    def test_a_copy_a_live_helper_holds_is_kept(self):
        held = self.plant("oc-box-history-live")
        descriptor = reader._lock_copy(held.parent, os.O_CREAT)
        try:
            self.lease()
            self.assertTrue(held.exists())
        finally:
            os.close(descriptor)
        self.lease()
        self.assertFalse(held.exists())

    def test_a_copy_made_for_reading_is_held_while_its_helper_lives(self):
        source = self.tmp / "home" / ".local/share/opencode"
        source.mkdir(parents=True, mode=0o700)
        with contextlib.closing(sqlite3.connect(source / "oc-box-v2.db")) as db, db:
            db.execute("CREATE TABLE session_v2 (id TEXT)")
        (source / "oc-box-v2.db").chmod(0o600)
        root = self.tmp / "oc-box-history-mine"
        root.mkdir(mode=0o700)
        data_home = reader.copy_history_source(
            str(self.tmp / "home"), root, time.monotonic() + 30
        )
        self.lease()
        self.assertTrue((data_home / "opencode" / "oc-box-v2.db").exists())

    def test_nothing_planted_stops_a_history_read(self):
        # Python 3.11 raises while following the first and deleting the second.
        (self.tmp / "oc-box-history-long").symlink_to("x" * 300)
        deep = self.plant("oc-box-history-deep")
        leftover = self.plant("oc-box-history-dead")
        real = shutil.rmtree

        def too_deep(path, *args, **kwargs):
            if Path(path) == deep:
                raise RecursionError
            return real(path, *args, **kwargs)

        with patch.object(reader.shutil, "rmtree", side_effect=too_deep):
            self.lease()
        self.assertFalse(leftover.exists())

    def test_links_are_never_followed(self):
        outside = self.plant("somebody-elses")
        (self.tmp / "oc-box-history-link").symlink_to(outside.parent)
        (self.tmp / "oc-box-history-inner").mkdir()
        (self.tmp / "oc-box-history-inner" / "copy").symlink_to(outside)
        (self.tmp / "oc-box-history-lock").mkdir()
        (self.tmp / "oc-box-history-lock" / "copy").mkdir()
        (self.tmp / "oc-box-history-lock" / "copy.lock").symlink_to(
            self.tmp / "created-through-link"
        )
        self.lease()
        self.assertEqual(
            (outside / "opencode" / "oc-box-v2.db").read_bytes(),
            b"synthetic credential",
        )
        self.assertFalse((self.tmp / "created-through-link").exists())


class UnverifiedCleanupTests(unittest.TestCase):
    """A fixed refusal must not hide that a local command was not cleaned up."""

    def failure(self):
        cause = OSError("private")
        cause.history_local_cleanup_failed = True
        error = BoxError("private-sentinel")
        error.__cause__ = cause
        return error

    def assert_kept(self, raised, category):
        self.assertEqual(raised.exception.history_reader_category, category)
        self.assertTrue(raised.exception.history_local_cleanup_failed)
        self.assertNotIn("private-sentinel", str(raised.exception))

    def test_host_probe(self):
        box = fake_box()
        box.run.side_effect = self.failure()
        with self.assertRaises(BoxError) as raised:
            reader.assert_host_safe(box, None, DATA, {}, lambda: 5)
        self.assert_kept(raised, "host-database-probe")

    def test_idle_query(self):
        box = fake_box()
        box.run.side_effect = self.failure()
        read, write = os.pipe()
        self.addCleanup(os.close, write)
        with os.fdopen(read, "rb") as stdout:
            lease = SimpleNamespace(
                box=box,
                connection={"url": "http://127.0.0.1:1"},
                child=SimpleNamespace(poll=lambda: None, stdout=stdout),
                command=lambda arguments: arguments,
                remaining=lambda: 5,
            )
            with self.assertRaises(BoxError) as raised:
                reader.Reader.assert_idle(lease)
        self.assert_kept(raised, "active-query")

    def test_lease_start(self):
        box = fake_box()
        box.PACKAGE = Mock()
        box.PACKAGE.__truediv__ = Mock(side_effect=self.failure())
        data = {**DATA, "container": "a" * 64, "home": "/home/tester"}
        lease = reader.Reader(box, data, remaining=lambda: 5)
        with self.assertRaises(BoxError) as raised:
            lease.__enter__()
        self.assert_kept(raised, "startup-failed")


if __name__ == "__main__":
    unittest.main()
