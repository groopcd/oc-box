"""Metadata/pipe safety matrices for ordinary pass-local source reuse."""

import contextlib
from copy import deepcopy
import hashlib
import io
import json
import os
from pathlib import Path
import re
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from oc_box import guarded_discard, history_reader, history_recovery, oc_box
from oc_box import opencode_v2_io as bridge, workspace_service as service
from oc_box import runtime_safeguard, workspace_uninstall
from test_history_reader import (
    AUTOMATION_SCHEMA,
    BoxError,
    ENDPOINT,
    FakeChild,
    JOB_SCHEMA,
    KV_SCHEMA,
    SCHEMA,
    fake_box,
)


DATA = {
    "id": "b" * 32,
    "container": "c" * 64,
    "home": "/home/example",
    "opencode_version": "2.3.0",
}
SCHEMAS = (
    SCHEMA,
    "CREATE TABLE job (notification_id TEXT PRIMARY KEY, id TEXT, session_id TEXT, "
    "kind TEXT, status TEXT, recovery TEXT)",
    "CREATE TABLE kv (key TEXT PRIMARY KEY, value TEXT)",
    "CREATE TABLE session_inbox (id TEXT PRIMARY KEY, session_id TEXT, delivery TEXT)",
    "CREATE TABLE session_v2 (id TEXT PRIMARY KEY, time_suspended INTEGER, "
    "time_compacting INTEGER, time_busy INTEGER, time_idle INTEGER)",
)
SCHEMAS_24 = (
    AUTOMATION_SCHEMA,
    JOB_SCHEMA,
    KV_SCHEMA,
    "CREATE TABLE machine (id TEXT PRIMARY KEY, key TEXT, time_created INTEGER NOT NULL)",
    "CREATE TABLE session_inbox (id TEXT PRIMARY KEY, session_id TEXT NOT NULL, "
    "type TEXT NOT NULL, payload TEXT NOT NULL, delivery TEXT NOT NULL, "
    "enqueued_seq INTEGER NOT NULL, time_created INTEGER NOT NULL)",
    "CREATE TABLE session_v2 (id TEXT PRIMARY KEY, time_suspended INTEGER, "
    "time_compacting INTEGER, time_busy INTEGER, time_idle INTEGER, "
    "resume_attempts INTEGER NOT NULL DEFAULT 0)",
)
SCHEMAS_242 = (
    "CREATE TABLE migration (id TEXT PRIMARY KEY, time_completed INTEGER NOT NULL)",
    "CREATE TABLE project (id TEXT PRIMARY KEY, worktree TEXT NOT NULL, vcs TEXT, "
    "name TEXT, icon_url TEXT, icon_url_override TEXT, icon_color TEXT, "
    "time_created INTEGER NOT NULL, time_updated INTEGER NOT NULL, "
    "time_initialized INTEGER, time_active INTEGER NOT NULL DEFAULT 0, "
    "time_archived INTEGER, sandboxes TEXT NOT NULL, commands TEXT)",
    "CREATE TABLE worktree (project_id TEXT NOT NULL, directory TEXT NOT NULL, "
    "strategy TEXT, time_created INTEGER NOT NULL, PRIMARY KEY (project_id,directory))",
)
SYNTHETIC_MIGRATIONS = tuple(f"00000000000000_synthetic_{i:02}" for i in range(64))
SYNTHETIC_MIGRATION_243 = "00000000000000_synthetic_64"
SYNTHETIC_EPOCH = "12345678-1234-4234-8234-123456789abc"


EMPTY_METADATA = bridge._purge_metadata_signature(None)[0]
PURGE_SESSION_SCHEMA = "CREATE TABLE session_v2 (id TEXT PRIMARY KEY, directory TEXT, revert TEXT, metadata TEXT)"
PURGE_TRANSCRIPT_SCHEMAS = (
    "CREATE TABLE session_message (id TEXT PRIMARY KEY, session_id TEXT NOT NULL, "
    "type TEXT NOT NULL, seq INTEGER NOT NULL, time_created INTEGER NOT NULL, "
    "time_updated INTEGER NOT NULL, data TEXT NOT NULL)",
    "CREATE TABLE session_part (message_id TEXT NOT NULL, session_id TEXT NOT NULL, "
    "ordinal INTEGER NOT NULL, type TEXT NOT NULL, call_id TEXT, time_created INTEGER NOT NULL, "
    "time_updated INTEGER NOT NULL, data TEXT NOT NULL, PRIMARY KEY(message_id, ordinal))",
)


def empty_transcript(sid):
    return bridge._purge_transcript_signature(sid, [])


def list_empty_transcripts(request, project, ids, deadline):
    return bridge._purge_session_inventory(
        request,
        project,
        ids,
        deadline,
        transcripts={sid: empty_transcript(sid) for sid in ids},
    )


def export_empty_transcript(request, sid, expected, deadline):
    return bridge._purge_checked_export(
        request,
        sid,
        expected,
        deadline,
        transcript=empty_transcript(sid),
    )


@contextlib.contextmanager
def capture_projection_reads(db):
    statements = []
    db.set_trace_callback(statements.append)
    try:
        yield statements
    finally:
        db.set_trace_callback(None)


def assert_projection_base_scans(test, db, statements, tables):
    seen = set()
    plans = []
    for sql in statements:
        if not sql.startswith("SELECT ") or "FROM main.sqlite_master" in sql:
            continue
        names = re.findall(r'FROM main\."(\w+)" NOT INDEXED', sql)
        test.assertEqual(len(names), sql.count("FROM "), sql)
        plan = [row[3] for row in db.execute("EXPLAIN QUERY PLAN " + sql)]
        for name in names:
            test.assertTrue(
                any(re.search(rf"\bSCAN (?:main\.)?{name}\b", step) for step in plan),
                plan,
            )
        test.assertFalse(
            any("USING" in step and "INDEX" in step for step in plan), plan
        )
        seen.update(names)
        plans.extend(plan)
    test.assertEqual(seen, tables)
    return plans


class GuardedPurgeInventoryTests(unittest.TestCase):
    def test_native_unfiltered_pages_require_exact_sql_coverage_and_terminal_cursor(
        self,
    ):
        project = "/synthetic/project"
        root = {
            "id": "ses_parent",
            "location": {"directory": project},
            "time": {"updated": 1, "archived": 2},
        }
        child = {
            "id": "ses_child",
            "location": {"directory": project},
            "time": {"updated": 2},
            "parentID": root["id"],
        }
        page = {"data": [root], "cursor": {"next": "next/one", "previous": "prev"}}
        subsequent = {
            "data": [child],
            "cursor": {"next": "next/two", "previous": "prev"},
        }
        done = {"data": [], "cursor": {"next": None, "previous": None}}
        ids = dict.fromkeys((root["id"], child["id"]), EMPTY_METADATA)
        request = Mock(side_effect=[page, subsequent, done])
        deadline = time.monotonic() + 5
        self.assertEqual(
            list_empty_transcripts(request, project, ids, deadline),
            {
                "scope": bridge.PURGE_INVENTORY_SCOPE,
                "sessions": [
                    {
                        **value,
                        "metadataDigest": EMPTY_METADATA,
                        "transcriptDigest": empty_transcript(value["id"]),
                    }
                    for value in (root, child)
                ],
            },
        )
        self.assertEqual(
            [call.args for call in request.call_args_list],
            [
                ("GET", "/api/session?order=asc&limit=100"),
                ("GET", "/api/session?order=asc&limit=100&cursor=next%2Fone"),
                ("GET", "/api/session?order=asc&limit=100&cursor=next%2Ftwo"),
            ],
        )
        self.assertTrue(
            all(call.kwargs["deadline"] == deadline for call in request.call_args_list)
        )
        empty = Mock(return_value=done)
        self.assertEqual(
            list_empty_transcripts(empty, project, {}, deadline)["sessions"],
            [],
        )
        for reason, values, expected in (
            ("missing SQL ID", [page, done], ids),
            ("foreign SQL ID", [page], {child["id"]: EMPTY_METADATA}),
            ("early terminator", [{"data": [root], "cursor": done["cursor"]}], ids),
            ("wrong empty cursor", [{"data": [], "cursor": {}}], {}),
            ("duplicate", [page, {**subsequent, "data": [root]}], ids),
            ("cursor cycle", [page, {**subsequent, "cursor": page["cursor"]}], ids),
        ):
            with self.subTest(reason=reason):
                with self.assertRaisesRegex(
                    bridge.FixedError, "complete native history inventory"
                ):
                    list_empty_transcripts(
                        Mock(side_effect=values), project, expected, deadline
                    )

    def test_sql_corroboration_refuses_legacy_or_outside_native_rows(self):
        with contextlib.closing(sqlite3.connect(":memory:")) as database:
            project = "/synthetic/project"
            database.execute(PURGE_SESSION_SCHEMA)
            database.execute("CREATE TABLE session (id TEXT PRIMARY KEY)")
            self.assertEqual(bridge._purge_store_inventory(database, project), {})
            database.execute(
                "INSERT INTO session_v2 VALUES (?, ?, NULL, NULL)",
                ("ses_saved", project),
            )
            self.assertEqual(
                bridge._purge_store_inventory(database, project),
                {"ses_saved": EMPTY_METADATA},
            )
            database.execute(
                "INSERT INTO session_v2 VALUES ('ses_other', '/synthetic/other', NULL, NULL)"
            )
            with self.assertRaisesRegex(bridge.FixedError, "outside the workspace"):
                bridge._purge_store_inventory(database, project)
            database.execute("DELETE FROM session_v2 WHERE id = 'ses_other'")
            database.execute("INSERT INTO session VALUES ('ses_legacy')")
            with self.assertRaisesRegex(
                bridge.FixedError, "exactly one verified native history store"
            ):
                bridge._purge_store_inventory(database, project)

    def test_inventory_scans_main_tables_with_healthy_secondary_indices(self):
        project = "/synthetic/project"
        with contextlib.closing(sqlite3.connect(":memory:")) as db:
            db.execute(PURGE_SESSION_SCHEMA)
            for table in ("session", "message", "part"):
                db.execute(f'CREATE TABLE "{table}" (id TEXT PRIMARY KEY, extra TEXT)')
                db.execute(f'CREATE INDEX "healthy_{table}" ON "{table}" (extra)')
            db.executemany(
                "INSERT INTO session_v2 VALUES (?, ?, NULL, ?)",
                [
                    ("ses_saved", project, '{"value":true}'),
                    ("ses_empty", project, None),
                ],
            )
            expected = bridge._purge_store_inventory(db, project)
            db.execute("CREATE INDEX healthy_inventory ON session_v2(id, metadata)")
            db.execute("CREATE INDEX healthy_revert ON session_v2(revert)")
            ordinary = db.execute(
                "EXPLAIN QUERY PLAN SELECT id, CAST(metadata AS BLOB) FROM session_v2 LIMIT 100"
            ).fetchall()
            self.assertTrue(
                any("healthy_inventory" in row[3] for row in ordinary), ordinary
            )
            with capture_projection_reads(db) as reads:
                self.assertEqual(bridge._purge_store_inventory(db, project), expected)
            assert_projection_base_scans(
                self, db, reads, {"session_v2", "session", "message", "part"}
            )

    def test_inventory_refuses_without_rowid_session_or_legacy_table(self):
        for legacy, reason in (
            (False, bridge.PURGE_METADATA_SCHEMA),
            (True, bridge.PURGE_HOME_SCOPE),
        ):
            with (
                self.subTest(legacy=legacy),
                contextlib.closing(sqlite3.connect(":memory:")) as db,
            ):
                db.execute(PURGE_SESSION_SCHEMA + ("" if legacy else " WITHOUT ROWID"))
                if legacy:
                    db.execute(
                        "CREATE TABLE session (id TEXT PRIMARY KEY) WITHOUT ROWID"
                    )
                with self.assertRaises(bridge.FixedError) as error:
                    bridge._purge_store_inventory(db, "/synthetic/project")
                self.assertEqual(str(error.exception), reason)

    def test_staged_revert_is_refused_in_sql_inventory_and_raw_native_export(self):
        project, sid = "/synthetic/project", "ses_saved"
        # Stock Session.Info carries the revert object, including its boundary
        # and optionally files/patches. Those values must not enter a diagnostic.
        staged = {
            "messageID": "msg_boundary",
            "files": [
                {
                    "file": "synthetic-private-name",
                    "status": "modified",
                    "patch": "synthetic-private-patch",
                    "additions": 1,
                    "deletions": 0,
                }
            ],
        }
        with contextlib.closing(sqlite3.connect(":memory:")) as database:
            database.execute(PURGE_SESSION_SCHEMA)
            database.execute(
                "INSERT INTO session_v2 VALUES (?, ?, NULL, NULL)", (sid, project)
            )
            self.assertEqual(
                bridge._purge_store_inventory(database, project), {sid: EMPTY_METADATA}
            )
            for value in (json.dumps(staged), "null", "malformed-private-value"):
                with self.subTest(value=value):
                    database.execute("UPDATE session_v2 SET revert = ?", (value,))
                    with self.assertRaises(bridge.FixedError) as error:
                        bridge._purge_store_inventory(database, project)
                    self.assertEqual(str(error.exception), bridge.PURGE_REVERT)

        info = {
            "id": sid,
            "location": {"directory": project},
            "time": {"updated": 1},
            "revert": staged,
        }
        listing = Mock(
            return_value={
                "data": [info],
                "cursor": {"next": "next", "previous": "prev"},
            }
        )
        with self.assertRaises(bridge.FixedError) as error:
            list_empty_transcripts(
                listing, project, {sid: EMPTY_METADATA}, time.monotonic() + 5
            )
        self.assertEqual(str(error.exception), bridge.PURGE_REVERT)
        request = Mock(
            side_effect=[
                {"data": [], "cursor": {"next": None, "previous": None}},
                {"data": {"info": info, "messages": []}},
            ]
        )
        with self.assertRaises(bridge.FixedError) as error:
            export_empty_transcript(request, sid, EMPTY_METADATA, time.monotonic() + 5)
        self.assertEqual(str(error.exception), bridge.PURGE_REVERT)

    def test_persisted_metadata_must_match_native_list_and_the_exact_export_identity(
        self,
    ):
        project, sid = "/synthetic/project", "ses_saved"
        public = {
            "list": [True, 1, None, {"number": 0.125}],
            "text": "synthetic \u0394",
        }
        stored = {**public, "synthetic_hidden": {"state": "not for diagnostics"}}
        info = {"id": sid, "location": {"directory": project}, "time": {"updated": 1}}
        end = {"data": [], "cursor": {"next": None, "previous": None}}
        deadline = time.monotonic() + 5

        def listing(metadata):
            return Mock(
                side_effect=[
                    {
                        "data": [{**info, **metadata}],
                        "cursor": {"next": "n", "previous": "p"},
                    },
                    end,
                ]
            )

        def exporting(metadata, *, ident=sid):
            return Mock(
                side_effect=[
                    end,
                    {
                        "data": {
                            "info": {**info, **metadata, "id": ident},
                            "messages": [],
                        }
                    },
                ]
            )

        with contextlib.closing(sqlite3.connect(":memory:")) as database:
            database.execute(PURGE_SESSION_SCHEMA)
            database.execute(
                "INSERT INTO session_v2 VALUES (?, ?, NULL, ?)",
                (sid, project, json.dumps(stored)),
            )
            hidden = bridge._purge_store_inventory(database, project)
            for native in ({"metadata": public}, {}):
                with self.subTest(missing="metadata" not in native):
                    with self.assertRaises(bridge.FixedError) as error:
                        list_empty_transcripts(
                            listing(native), project, hidden, deadline
                        )
                    self.assertEqual(
                        str(error.exception), bridge.PURGE_METADATA_PROJECTION
                    )
                    with self.assertRaises(bridge.FixedError) as error:
                        export_empty_transcript(
                            exporting(native), sid, hidden[sid], deadline
                        )
                    self.assertEqual(
                        str(error.exception), bridge.PURGE_METADATA_PROJECTION
                    )
            database.execute(
                "UPDATE session_v2 SET metadata=?",
                (json.dumps(public, sort_keys=True),),
            )
            preserved = bridge._purge_store_inventory(database, project)
        wire = list_empty_transcripts(
            listing({"metadata": public}), project, preserved, deadline
        )
        self.assertEqual(
            wire["sessions"],
            [
                {
                    **info,
                    "metadataDigest": preserved[sid],
                    "transcriptDigest": empty_transcript(sid),
                }
            ],
        )
        self.assertNotIn("synthetic_hidden", json.dumps(wire))
        self.assertNotIn("synthetic \\u0394", json.dumps(wire))
        export = export_empty_transcript(
            exporting({"metadata": public}), sid, preserved[sid], deadline
        )
        self.assertEqual(
            export["info"]["metadata"], public
        )  # Only the private archive carries values.
        with self.assertRaisesRegex(
            bridge.FixedError, "complete native history inventory"
        ):
            export_empty_transcript(
                exporting({"metadata": public}, ident="ses_other"),
                sid,
                preserved[sid],
                deadline,
            )
        with self.assertRaises(bridge.FixedError) as error:
            list_empty_transcripts(
                listing({"metadata": None}), project, preserved, deadline
            )
        self.assertEqual(str(error.exception), bridge.PURGE_METADATA_SCHEMA)

    def test_metadata_preflight_refuses_invalid_or_unrepresentable_sql_before_projection(
        self,
    ):
        project = "/synthetic/project"
        for definition in (
            "",
            ", metadata BLOB",
            ", metadata TEXT GENERATED ALWAYS AS ('{}')",
        ):
            with (
                self.subTest(definition=definition),
                contextlib.closing(sqlite3.connect(":memory:")) as db,
            ):
                db.execute(
                    f"CREATE TABLE session_v2 (id TEXT PRIMARY KEY, directory TEXT, revert TEXT{definition})"
                )
                with self.assertRaises(bridge.FixedError) as error:
                    bridge._purge_store_inventory(db, project)
                self.assertEqual(str(error.exception), bridge.PURGE_METADATA_SCHEMA)
        with contextlib.closing(sqlite3.connect(":memory:")) as db:
            db.execute(PURGE_SESSION_SCHEMA)
            db.execute(
                "INSERT INTO session_v2 VALUES ('ses_saved', ?, NULL, NULL)", (project,)
            )
            for raw in (
                "null",
                "[]",
                "not-json",
                b"\xff",
                '{"duplicate":1,"duplicate":2}',
                '{"value":NaN}',
                '{"value":1.00000000000000000000001}',
                '{"value":-0}',
                '{"value":9007199254740992}',
                '{"value":"\\ud800"}',
            ):
                with self.subTest(raw=raw):
                    db.execute("UPDATE session_v2 SET metadata=?", (raw,))
                    with self.assertRaises(bridge.FixedError) as error:
                        bridge._purge_store_inventory(db, project)
                    self.assertEqual(str(error.exception), bridge.PURGE_METADATA_SCHEMA)
        with self.assertRaises(bridge.FixedError) as error:
            bridge._purge_decode_json(b'{"metadata":{"x":1,"x":2}}')
        self.assertEqual(str(error.exception), bridge.PURGE_METADATA_SCHEMA)
        sign = bridge._purge_metadata_signature
        self.assertNotEqual(sign({"value": True}), sign({"value": 1}))
        self.assertNotEqual(sign(None), sign({}))
        self.assertEqual(
            sign(bridge._purge_decode_json(b'{"value":1.00}')), sign({"value": 1})
        )

    def test_metadata_has_independent_row_aggregate_and_decode_bounds(self):
        project = "/synthetic/project"
        with contextlib.closing(sqlite3.connect(":memory:")) as db:
            db.execute(PURGE_SESSION_SCHEMA)
            db.executemany(
                "INSERT INTO session_v2 VALUES (?, ?, NULL, ?)",
                [
                    (sid, project, '{"value": "synthetic"}')
                    for sid in ("ses_one", "ses_two")
                ],
            )
            for name, limit in (
                ("_PURGE_METADATA_ROW_BYTES", 16),
                ("_PURGE_METADATA_TOTAL_BYTES", 30),
            ):
                with self.subTest(name=name), patch.object(bridge, name, limit):
                    with self.assertRaises(bridge.FixedError) as error:
                        bridge._purge_store_inventory(db, project)
                    self.assertEqual(str(error.exception), bridge.PURGE_METADATA_LIMIT)
        for name, limit, value in (
            ("_PURGE_METADATA_DEPTH", 2, {"nested": [[True]]}),
            ("_PURGE_METADATA_NODES", 3, {"a": [1, 2, 3]}),
            ("_PURGE_METADATA_ROW_BYTES", 11, {"a": "\u0394\u0394\u0394"}),
        ):
            with self.subTest(name=name), patch.object(bridge, name, limit):
                with self.assertRaises(bridge.FixedError) as error:
                    bridge._purge_metadata_signature(value)
                self.assertEqual(str(error.exception), bridge.PURGE_METADATA_LIMIT)

    def test_project_cover_proves_the_bare_subtree_independently_of_the_project(self):
        with tempfile.TemporaryDirectory() as name, contextlib.ExitStack() as stack:
            root = Path(name)
            parent = root / "volume"
            bare = parent / "_data"
            bare.mkdir(parents=True)
            project = root / "retained"
            project.mkdir()
            (project / "retained.sqlite").touch()
            engine = SimpleNamespace(stack=stack, check_namespace=Mock())
            reviewed = SimpleNamespace(
                scope=(None, None, (str(root),)),
                volume=(
                    "volume",
                    guarded_discard._identity(bare),
                    None,
                    guarded_discard._identity(parent),
                ),
            )
            parts = ("area", "project")

            def proof():
                return guarded_discard._ProjectCover(
                    engine, str(project), reviewed, parts
                )

            absent = proof()
            absent.recheck()
            hidden = bare.joinpath(*parts)
            hidden.mkdir(parents=True)
            with self.assertRaises(guarded_discard.Refused):
                absent.recheck()
            empty = proof()
            empty.recheck()
            data = {"home": "/home/example", "project": str(project)}
            for directory, expected in (
                ("/home/example/area/project", True),
                ("/home/example/area/other", False),
            ):
                self.assertEqual(
                    guarded_discard._project_cover_matches(
                        empty, engine, data, directory, reviewed.volume
                    ),
                    expected,
                )
            self.assertEqual(
                empty.binding,
                (
                    *guarded_discard._identity(bare)[:2],
                    *guarded_discard._identity(project)[:2],
                ),
            )
            engine.check_namespace.assert_called_with(
                ((str(parent), reviewed.volume[3]), (str(bare), empty.home.stamp))
            )
            hidden_store = hidden / "undisclosed"
            hidden_store.touch()
            with self.assertRaises(guarded_discard.Refused):
                empty.recheck()
            with self.assertRaises(guarded_discard.Refused):
                proof()
            hidden_store.unlink()
            hidden.rmdir()
            hidden.symlink_to(project, target_is_directory=True)
            with self.assertRaises(guarded_discard.Refused):
                proof()

    def test_home_scope_exempts_only_the_verified_retained_project_mount(self):
        with tempfile.TemporaryDirectory() as name:
            home = Path(name)
            project = home / "src" / "project with space"
            project.mkdir(parents=True)
            (project / "retain.sqlite").write_bytes(b"SQLite format 3\0")
            home_info, project_info = home.stat(), project.stat()
            home_pair = (home_info.st_dev, home_info.st_ino)
            project_pair = (project_info.st_dev, project_info.st_ino)
            home_mount = guarded_discard._identity(home)[2]
            project_mount = home_mount + 1000000
            project_name = str(project).replace(" ", r"\040")
            home_line = f"{home_mount} 1 1:1 / {home} rw - ext4 /dev/test rw\n"
            project_line = (
                f"{project_mount} {home_mount} 1:1 / {project_name} rw "
                "- ext4 /dev/test rw\n"
            )
            extra = ""
            real_open = open

            def kernel(path, *args, **kwargs):
                if path == "/proc/self/mountinfo":
                    return io.BytesIO((home_line + project_line + extra).encode())
                if isinstance(path, str) and path.startswith("/proc/self/fdinfo/"):
                    info = os.fstat(int(path.rsplit("/", 1)[1]))
                    if (info.st_dev, info.st_ino) == project_pair:
                        return io.StringIO(f"mnt_id:\t{project_mount}\n")
                return real_open(path, *args, **kwargs)

            def walk(target=project, binding=(*home_pair, *project_pair)):
                bridge._purge_home_scope(
                    home, time.monotonic() + 5, retained=(str(target), list(binding))
                )

            with patch("builtins.open", side_effect=kernel):
                with self.assertRaises(bridge.FixedError):
                    bridge._purge_home_scope(home, time.monotonic() + 5)
                walk()
                with self.assertRaises(bridge.FixedError):
                    walk(binding=(*home_pair, project_pair[0], project_pair[1] + 1))
                with self.assertRaises(bridge.FixedError):
                    walk(target=home / ".local" / "share")
                alias = home / "alias"
                alias.symlink_to("src/project with space")
                with self.assertRaises(bridge.FixedError):
                    walk()
                alias.unlink()
                extra = (
                    f"{project_mount + 1} {project_mount} 1:1 / {project_name}/extra "
                    "rw - ext4 /dev/test rw\n"
                )
                with self.assertRaises(bridge.FixedError):
                    walk()

    def test_whole_home_refuses_unknown_named_and_extensionless_stores_without_opening_them(
        self,
    ):
        with tempfile.TemporaryDirectory() as temporary:
            home = Path(temporary)
            canonical = home / ".local/share/opencode/oc-box-v2.db"
            canonical.parent.mkdir(parents=True)
            canonical.write_bytes(b"SQLite format 3\0")
            ordinary = home / "nested"
            ordinary.mkdir()
            (ordinary / "example").write_text("ordinary synthetic contents")
            bridge._purge_home_scope(home, time.monotonic() + 5)
            for name, signature in (
                (".local/share/opencode/opencode.db", b"legacy"),
                ("nested/custom-native-db-name", b"SQLite format 3\0"),
                ("nested/orphaned-custom-name", b"\x37\x7f\x06\x82" + b"\0" * 12),
                ("nested/other.sqlite-journal", b"unverifiable"),
            ):
                with self.subTest(name=name):
                    alternative = home / name
                    alternative.write_bytes(signature)
                    with self.assertRaisesRegex(
                        bridge.FixedError, "exactly one verified native history store"
                    ):
                        bridge._purge_home_scope(home, time.monotonic() + 5)
                    alternative.unlink()
            (ordinary / "storage/session").mkdir(parents=True)
            with self.assertRaisesRegex(
                bridge.FixedError, "exactly one verified native history store"
            ):
                bridge._purge_home_scope(home, time.monotonic() + 5)

    def test_home_scope_accepts_accounted_npm_and_other_in_home_links(self):
        with tempfile.TemporaryDirectory() as temporary:
            home = Path(temporary)
            node = home / "node_modules"
            program = node / ".store" / "tool" / "cli"
            program.parent.mkdir(parents=True)
            program.write_text("synthetic tool contents")
            (node / ".bin").mkdir()
            (node / "tool").symlink_to(".store/tool")
            (node / ".bin/tool").symlink_to("../tool/cli")
            (home / "absolute").symlink_to(program)
            (home / "nested").mkdir()
            (home / "nested" / "root").symlink_to("..")
            bridge._purge_home_scope(home, time.monotonic() + 5)

            # A second native store cannot be concealed by an otherwise valid
            # alias to its in-home directory.
            (program.parent / "custom-store").write_bytes(b"SQLite format 3\0")
            with self.assertRaisesRegex(bridge.FixedError, "exactly one verified"):
                bridge._purge_home_scope(home, time.monotonic() + 5)

    def test_home_scope_refuses_unaccounted_links_without_opening_targets(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            home, outside = root / "home", root / "home-layer"
            home.mkdir()
            outside.mkdir()
            hidden = outside / "secret-native-store"
            hidden.write_bytes(b"synthetic-private-prefix")
            (home / "ordinary").write_text("ordinary synthetic contents")
            alias = home / "alias"

            real_open = open

            def watched_open(path, *args, **kwargs):
                name = os.fspath(path)
                target = (
                    os.readlink(name) if name.startswith("/proc/self/fd/") else name
                )
                self.assertFalse(
                    target.startswith(str(outside)), "outside contents opened"
                )
                return real_open(path, *args, **kwargs)

            for target in (
                hidden,
                "../home-layer/secret-native-store",
                outside,
                "missing",
                "alias",
                "ordinary/subpath",
                "../home/ordinary",
            ):
                with (
                    self.subTest(target=target),
                    patch("builtins.open", side_effect=watched_open),
                ):
                    alias.symlink_to(target)
                    with self.assertRaises(bridge.FixedError) as error:
                        bridge._purge_home_scope(home, time.monotonic() + 5)
                    self.assertEqual(str(error.exception), bridge.PURGE_HOME_SCOPE)
                    alias.unlink()

            # Refuse even a home path whose final leaf is ordinary if an
            # ancestor would traverse a symlink.
            (outside / "pretend-home").mkdir()
            alias.symlink_to(outside)
            with patch("builtins.open", side_effect=watched_open):
                with self.assertRaises(bridge.FixedError):
                    bridge._purge_home_scope(
                        alias / "pretend-home", time.monotonic() + 5
                    )

    def test_home_scope_refuses_legacy_storage_alias_and_retargeted_link(self):
        with tempfile.TemporaryDirectory() as temporary:
            home = Path(temporary)
            data = home / "ordinary"
            data.mkdir()
            storage = home / "storage"
            storage.symlink_to("ordinary")
            bridge._purge_home_scope(home, time.monotonic() + 5)
            (data / "session").mkdir()
            with self.assertRaisesRegex(bridge.FixedError, "exactly one verified"):
                bridge._purge_home_scope(home, time.monotonic() + 5)
            (data / "session").rmdir()

            readlink = os.readlink

            def retarget(name, **kwargs):
                original = readlink(name, **kwargs)
                self.assertEqual(name, "")
                storage.unlink()
                storage.symlink_to("/synthetic/outside")
                return original

            with patch.object(bridge.os, "readlink", side_effect=retarget):
                with self.assertRaisesRegex(bridge.FixedError, "exactly one verified"):
                    bridge._purge_home_scope(home, time.monotonic() + 5)


class GuardedPurgeTranscriptTests(unittest.TestCase):
    sid = "ses_transcript"
    other = "ses_other"
    user = "msg_z_user"
    assistant = "msg_a_assistant"
    text = {"type": "text", "text": "synthetic content"}
    tool = {
        "type": "tool",
        "id": "call_fixture",
        "name": "synthetic",
        "time": {"created": 3, "completed": 4},
        "state": {
            "status": "completed",
            "input": {"value": True},
            "content": [{"type": "text", "text": "synthetic tool output"}],
        },
    }

    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        for schema in PURGE_TRANSCRIPT_SCHEMAS:
            self.db.execute(schema)
        self.user_data = {"time": {"created": 2}, "text": "synthetic input"}
        self.assistant_data = {
            "time": {"created": 3, "completed": 4},
            "agent": "build",
            "model": {"providerID": "fixture", "id": "fake"},
            "content": [{"type": "reasoning", "text": "synthetic tail"}],
        }
        self.db.executemany(
            "INSERT INTO session_message VALUES (?, ?, ?, ?, ?, ?, ?)",
            [
                (self.user, self.sid, "user", 3, 2, 2, json.dumps(self.user_data)),
                (
                    self.assistant,
                    self.sid,
                    "assistant",
                    7,
                    3,
                    4,
                    json.dumps(self.assistant_data),
                ),
            ],
        )
        self.db.executemany(
            "INSERT INTO session_part VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            [
                (
                    self.assistant,
                    self.sid,
                    2,
                    "text",
                    None,
                    3,
                    4,
                    json.dumps(self.text),
                ),
                (
                    self.assistant,
                    self.sid,
                    6,
                    "tool",
                    self.tool["id"],
                    3,
                    4,
                    json.dumps(self.tool),
                ),
            ],
        )
        self.expected = [
            {**self.user_data, "id": self.user, "type": "user"},
            {
                **self.assistant_data,
                "id": self.assistant,
                "type": "assistant",
                "content": [self.text, self.tool, *self.assistant_data["content"]],
            },
        ]
        self.ids = {self.sid, self.other}

    def transcript(self):
        return bridge._purge_store_transcripts(self.db, self.ids)[self.sid]

    def test_seq_order_and_split_prefix_inline_tail_project_to_same_typed_payload(self):
        result = bridge._purge_store_transcripts(self.db, self.ids)
        sig = bridge._purge_transcript_signature
        self.assertEqual(
            result,
            {self.sid: sig(self.sid, self.expected), self.other: sig(self.other, [])},
        )
        self.assertEqual(
            bridge._purge_store_transcripts(self.db, self.ids, selected=self.sid),
            {self.sid: result[self.sid]},
        )
        self.assertNotEqual(sig(self.sid, self.expected[::-1]), result[self.sid])
        self.assertNotEqual(sig(self.other, self.expected), result[self.sid])

    def test_transcript_scans_base_rows_and_ownership_subquery_without_logical_drift(
        self,
    ):
        expected = bridge._purge_store_transcripts(self.db, self.ids)
        self.db.execute(
            "CREATE INDEX healthy_message_scope ON session_message(session_id, seq, id, type, data)"
        )
        self.db.execute(
            "CREATE INDEX healthy_part_scope ON session_part(session_id, message_id, ordinal, type, call_id, data)"
        )
        ordinary = self.db.execute(
            "EXPLAIN QUERY PLAN SELECT id, CAST(data AS BLOB) "
            "FROM session_message WHERE session_id=? COLLATE BINARY ORDER BY seq, id LIMIT 100",
            (self.sid,),
        ).fetchall()
        self.assertTrue(
            any("healthy_message_scope" in row[3] for row in ordinary), ordinary
        )

        for layout in ("split", "inline"):
            with self.subTest(layout=layout):
                if layout == "inline":
                    data = {
                        **self.assistant_data,
                        "content": self.expected[1]["content"],
                    }
                    self.db.execute(
                        "UPDATE session_message SET data=? WHERE id=?",
                        (json.dumps(data), self.assistant),
                    )
                    self.db.execute("DELETE FROM session_part")
                with capture_projection_reads(self.db) as reads:
                    self.assertEqual(
                        bridge._purge_store_transcripts(self.db, self.ids), expected
                    )
                    self.assertEqual(
                        bridge._purge_store_transcripts(
                            self.db, self.ids, selected=self.sid
                        ),
                        {self.sid: expected[self.sid]},
                    )
                self.assertTrue(
                    any(
                        'IN (SELECT id FROM main."session_message" NOT INDEXED' in sql
                        for sql in reads
                    )
                )
                plan = assert_projection_base_scans(
                    self, self.db, reads, {"session_message", "session_part"}
                )
                self.assertIn("USE TEMP B-TREE FOR ORDER BY", plan)

    def test_transcript_refuses_without_rowid_parts_even_with_expected_columns(self):
        with contextlib.closing(sqlite3.connect(":memory:")) as db:
            messages, parts = PURGE_TRANSCRIPT_SCHEMAS
            db.execute(messages)
            db.execute(parts + " WITHOUT ROWID")
            db.execute(
                "CREATE INDEX healthy_part_scope ON session_part(session_id, message_id)"
            )
            with self.assertRaises(bridge.FixedError) as error:
                bridge._purge_store_transcripts(db, self.ids)
            self.assertEqual(str(error.exception), bridge.PURGE_TRANSCRIPT_SCHEMA)

    def test_independent_sql_proof_rejects_shared_omissions_and_export_only_changes(
        self,
    ):
        digest = self.transcript()
        finish = {"data": [], "cursor": {"next": None, "previous": None}}
        no_part = deepcopy(self.expected)
        del no_part[1]["content"][0]
        changed = deepcopy(self.expected)
        changed[1]["content"][1]["state"]["input"]["value"] = 1

        def verify(listed, exported):
            page = {"data": listed, "cursor": {"next": "n", "previous": "p"}}
            export = {"data": {"info": {"id": self.sid}, "messages": exported}}
            return bridge._purge_checked_export(
                Mock(side_effect=[page, finish, export]),
                self.sid,
                EMPTY_METADATA,
                time.monotonic() + 5,
                transcript=digest,
            )

        self.assertEqual(
            verify(self.expected, self.expected)["messages"], self.expected
        )
        for case, listed, exported in (
            ("shared missing message", self.expected[:1], self.expected[:1]),
            ("shared missing part", no_part, no_part),
            ("shared reordered IDs", self.expected[::-1], self.expected[::-1]),
            ("export missing part", self.expected, no_part),
            ("export changes boolean to number", self.expected, changed),
        ):
            with self.subTest(case=case):
                with self.assertRaises(bridge.FixedError) as error:
                    verify(listed, exported)
                self.assertEqual(
                    str(error.exception), bridge.PURGE_TRANSCRIPT_PROJECTION
                )

    def test_sql_refuses_ambiguous_malformed_or_unsupported_rows(self):
        for name, sql, args in (
            (
                "orphan",
                "UPDATE session_part SET message_id='msg_missing' WHERE ordinal=2",
                (),
            ),
            (
                "wrong scope",
                "UPDATE session_part SET session_id=? WHERE ordinal=2",
                (self.other,),
            ),
            (
                "user owns part",
                "UPDATE session_part SET message_id=? WHERE ordinal=2",
                (self.user,),
            ),
            (
                "mismatched type",
                "UPDATE session_part SET type='reasoning' WHERE ordinal=2",
                (),
            ),
            (
                "mismatched call",
                "UPDATE session_part SET call_id='different' WHERE ordinal=6",
                (),
            ),
            (
                "ambiguous call",
                "UPDATE session_message SET data=? WHERE id=?",
                (
                    json.dumps({**self.assistant_data, "content": [self.tool]}),
                    self.assistant,
                ),
            ),
            (
                "duplicate sequence",
                "UPDATE session_message SET seq=3 WHERE id=?",
                (self.assistant,),
            ),
            (
                "broken JSON",
                "UPDATE session_part SET data='not-json-private' WHERE ordinal=2",
                (),
            ),
            (
                "duplicate JSON key",
                "UPDATE session_part SET data=? WHERE ordinal=2",
                ('{"type":"text","text":"one","text":"two"}',),
            ),
            (
                "unfinished assistant",
                "UPDATE session_message SET data=? WHERE id=?",
                (
                    json.dumps({**self.assistant_data, "time": {"created": 3}}),
                    self.assistant,
                ),
            ),
            (
                "malformed snapshot",
                "UPDATE session_message SET data=? WHERE id=?",
                (json.dumps({**self.assistant_data, "snapshot": "x"}), self.assistant),
            ),
            (
                "unproved media",
                "UPDATE session_message SET data=? WHERE id=?",
                (json.dumps({**self.user_data, "files": [{}]}), self.user),
            ),
            ("unknown schema", "ALTER TABLE session_part ADD extra TEXT", ()),
        ):
            with self.subTest(name=name):
                self.db.execute("SAVEPOINT change")
                try:
                    self.db.execute(sql, args)
                    with self.assertRaises(bridge.FixedError) as error:
                        self.transcript()
                    self.assertEqual(
                        str(error.exception), bridge.PURGE_TRANSCRIPT_SCHEMA
                    )
                finally:
                    self.db.execute("ROLLBACK TO change")
                    self.db.execute("RELEASE change")

    def test_transcript_row_count_and_payload_bounds(self):
        for name, limit in (
            ("_PURGE_TRANSCRIPT_ROW_BYTES", 8),
            ("_PURGE_TRANSCRIPT_BYTES", 128),
            ("_PURGE_TRANSCRIPT_MESSAGES", 1),
            ("_PURGE_TRANSCRIPT_PARTS", 2),
        ):
            with self.subTest(name=name), patch.object(bridge, name, limit):
                with self.assertRaises(bridge.FixedError) as error:
                    self.transcript()
                self.assertEqual(str(error.exception), bridge.PURGE_TRANSCRIPT_LIMIT)


class GuardedPurgeEntryKindTests(unittest.TestCase):
    """Shapes OpenCode 2.6.7 really writes, and the near misses beside them."""

    PNG = "data:image/png;base64,c3ludGhldGlj"

    def signature(self, **item):
        item = {"id": "msg_synthetic", "time": {"created": 1}, **item}
        return bridge._purge_transcript_signature("ses_synthetic", [item])

    def tool(self, **state):
        part = {"type": "tool", "id": "call_1", "name": "read", "state": state}
        return {
            "type": "assistant",
            "time": {"created": 1, "completed": 2},
            "content": [part],
        }

    def refused(self, **item):
        with self.assertRaises(bridge.FixedError):
            self.signature(**item)

    def test_finished_session_entries_qualify(self):
        finished = {"created": 1, "completed": 2}
        for item in (
            {"type": "idle", "outcome": "succeeded"},
            {"type": "idle", "outcome": "interrupted", "error": {}},
            {"type": "agent-switched", "agent": "plan", "previous": "build"},
            {"type": "model-switched", "model": {"id": "m", "providerID": "p"}},
            {"type": "location-switched", "location": {}, "previous": None},
            {"type": "system", "text": "notice", "metadata": {}},
            {"type": "synthetic", "text": "job done", "description": "job"},
            {
                "type": "shell",
                "time": finished,
                "shellID": "sh_1",
                "command": "echo",
                "status": "killed",
                "output": {"output": "", "truncated": False},
            },
            {
                "type": "compaction",
                "reason": "manual",
                "status": "completed",
                "summary": "s",
            },
            {"type": "compaction", "reason": "auto", "status": "failed", "error": {}},
            {"type": "user", "text": "t", "files": [{"data": "eA==", "mime": "a/b"}]},
            self.tool(status="error", error={"type": "x", "message": "m"}),
            self.tool(
                status="completed",
                content=[{"type": "file", "uri": self.PNG, "mime": "image/png"}],
            ),
            {
                **self.tool(status="completed", content=[{"type": "text", "text": ""}]),
                "snapshot": {"start": "a", "end": "b", "files": []},
            },
        ):
            with self.subTest(item=item):
                self.assertRegex(self.signature(**item), r"^[0-9a-f]{64}$")

    def test_unfinished_unknown_or_outside_content_is_refused(self):
        shell = {"type": "shell", "shellID": "sh_1", "command": "c", "output": {}}
        for item in (
            {"type": "skill", "skill": "s", "name": "n", "text": "t"},
            {"type": ["idle"]},
            {"type": "idle"},
            {"type": "idle", "outcome": "pending"},
            {"type": "idle", "outcome": "succeeded", "path": "/private"},
            {"type": "agent-switched", "agent": 1},
            {**shell, "status": "running"},
            {**shell, "status": "exited"},
            {"type": "compaction", "reason": "auto", "status": "running"},
            {"type": "compaction", "reason": "auto", "status": "completed"},
            {
                "type": "compaction",
                "reason": "auto",
                "status": "completed",
                "summary": "s",
                "native": {},
            },
            {"type": "user", "text": "t", "files": [{"mime": "a/b"}]},
            self.tool(status="running", content=[{"type": "text", "text": ""}]),
            self.tool(status="completed", content=[]),
            self.tool(status="error"),
            self.tool(
                status="completed",
                content=[{"type": "file", "uri": "file:///x", "mime": "a/b"}],
            ),
        ):
            with self.subTest(item=item):
                self.refused(**item)

    def test_an_attached_file_may_exceed_the_metadata_bound(self):
        large = "x" * (bridge._PURGE_METADATA_ROW_BYTES + 1)
        self.signature(type="user", text=large)
        with self.assertRaises(bridge.FixedError):
            bridge._purge_native_metadata({"metadata": {"note": large}})


class DatabaseTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="history-source-")
        self.addCleanup(self.temporary.cleanup)
        self.database = Path(self.temporary.name) / "source.db"
        self.guards = {
            "Refusal": history_reader.Refusal,
            "_check_system_config": Mock(),
            "_check_database": history_reader._check_database,
        }

    def create(self):
        with (
            contextlib.closing(sqlite3.connect(self.database)) as connection,
            connection,
        ):
            for schema in SCHEMAS:
                connection.execute(schema)

    def query(self, query, parameters=()):
        with (
            contextlib.closing(sqlite3.connect(self.database)) as connection,
            connection,
        ):
            connection.execute(query, parameters)

    def check(self):
        return bridge.history_source_database(self.guards, self.database)

    def test_quiet_metadata_is_read_only_without_history_or_secret_queries(self):
        self.create()
        before = self.database.read_bytes()
        connect = sqlite3.connect
        queries = []

        def observed(*args, **kwargs):
            self.assertTrue(args[0].endswith("?mode=ro"))
            self.assertNotIn("immutable", args[0])
            result = connect(*args, **kwargs)
            result.set_trace_callback(queries.append)
            return result

        with patch.object(bridge.sqlite3, "connect", side_effect=observed):
            self.assertIsNone(self.check())
        self.assertEqual(self.database.read_bytes(), before)
        self.assertEqual(list(self.database.parent.iterdir()), [self.database])
        self.assertFalse(any("SELECT *" in query for query in queries))
        for forbidden in ("session_message", "session_part", "credential", "auth"):
            self.assertFalse(any(forbidden in query for query in queries))

    def test_all_job_statuses_and_legacy_jobs_fall_back_without_edits(self):
        self.create()
        for status in ("running", "completed", "error", "cancelled", "unknown", None):
            with self.subTest(status=status):
                self.query("DELETE FROM job")
                self.query(
                    "INSERT INTO job VALUES (?,?,?,?,?,?)",
                    (
                        "private-notice",
                        "private-job",
                        "private-session",
                        "shell",
                        status,
                        "private-recovery",
                    ),
                )
                before = self.database.read_bytes()
                self.assertEqual(self.check(), "jobs-present")
                self.assertEqual(self.database.read_bytes(), before)
        self.query("DELETE FROM job")
        self.query("INSERT INTO kv VALUES ('job.background/private', 'private-value')")
        self.assertEqual(self.check(), "jobs-present")

    def test_every_schedule_status_and_queued_work_exclude_optimization(self):
        self.create()
        for status in ("active", "paused", "done", "cancelled", "unknown", None):
            with self.subTest(status=status):
                self.query("DELETE FROM schedule")
                self.query(
                    "INSERT INTO schedule VALUES (?,?,?,?)",
                    ("private", "private", status, "private"),
                )
                self.assertEqual(self.check(), "schedule-present")
        self.query("DELETE FROM schedule")
        self.query("INSERT INTO session_inbox VALUES ('private','private','unknown')")
        self.assertEqual(self.check(), "queued-work")

    def test_claim_compaction_and_busy_watermark_matrix(self):
        self.create()
        for values, expected in (
            ((None, None, None, None), None),
            ((None, None, 2, 2), None),
            ((None, None, 1, 2), None),
            ((0, None, None, None), "execution-present"),
            ((None, 0, None, None), "execution-present"),
            ((None, None, 0, None), "execution-present"),
            ((None, None, 3, 2), "execution-present"),
        ):
            with self.subTest(values=values):
                self.query("DELETE FROM session_v2")
                self.query("INSERT INTO session_v2 VALUES ('private',?,?,?,?)", values)
                self.assertEqual(self.check(), expected)

    def test_wal_jobs_are_visible_not_hidden_by_immutable_mode(self):
        self.create()
        connection = sqlite3.connect(self.database)
        self.addCleanup(connection.close)
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA wal_autocheckpoint=0")
        connection.execute(
            "INSERT INTO job (notification_id,status) VALUES ('private','completed')"
        )
        connection.commit()
        self.assertTrue(Path(str(self.database) + "-wal").is_file())
        self.assertEqual(self.check(), "jobs-present")

    def test_dynamic_sqlite_timestamp_types_are_not_quiet_execution_metadata(self):
        self.create()
        for column in ("time_suspended", "time_compacting", "time_busy", "time_idle"):
            with self.subTest(column=column):
                self.query("DELETE FROM session_v2")
                self.query(
                    "INSERT INTO session_v2 (id," + column + ") VALUES (?,?)",
                    ("private", "private-not-a-timestamp"),
                )
                with self.assertRaisesRegex(
                    bridge.HistorySourceError, "execution-schema"
                ):
                    self.check()

    def test_missing_database_can_fall_back_but_unsafe_malformed_and_schema_abort(self):
        self.assertEqual(self.check(), "database-missing")
        self.assertFalse(self.database.exists())
        self.database.write_bytes(b"private-sentinel")
        with self.assertRaisesRegex(bridge.HistorySourceError, "database-invalid"):
            self.check()
        self.database.unlink()
        self.create()
        for query, category in (
            ("DROP TABLE job", "job-schema"),
            ("DROP TABLE session_inbox", "execution-schema"),
        ):
            with self.subTest(category=category):
                self.query(query)
                with self.assertRaisesRegex(bridge.HistorySourceError, category):
                    self.check()
                self.database.unlink()
                self.create()
        self.database.chmod(0o666)
        with self.assertRaisesRegex(bridge.HistorySourceError, "database-unsafe"):
            self.check()

    def test_views_wrong_types_and_primary_keys_are_not_empty_known_tables(self):
        for statement in (
            "CREATE VIEW job AS SELECT 'x' AS notification_id",
            "CREATE TABLE job (notification_id TEXT, id TEXT, session_id TEXT, "
            "kind TEXT, status TEXT, recovery TEXT)",
            "CREATE TABLE job (notification_id TEXT PRIMARY KEY, id TEXT, "
            "session_id TEXT, kind TEXT, status INTEGER, recovery TEXT)",
        ):
            with self.subTest(statement=statement):
                self.create()
                self.query("DROP TABLE job")
                self.query(statement)
                with self.assertRaisesRegex(bridge.HistorySourceError, "job-schema"):
                    self.check()
                self.database.unlink()

    def test_system_guard_precedes_database_and_diagnostics_are_fixed(self):
        self.guards["_check_system_config"].side_effect = history_reader.Refusal(
            "system-config"
        )
        self.guards["_check_database"] = Mock()
        with self.assertRaisesRegex(bridge.HistorySourceError, "^system-config$"):
            self.check()
        self.guards["_check_database"].assert_not_called()

    def test_original_validated_binding_is_not_replaced_by_a_new_baseline(self):
        for race in ("replace", "symlink", "chmod", "hardlink"):
            with self.subTest(race=race):
                self.create()
                original = history_reader._check_database(self.database)
                self.assertEqual(original.st_ino, self.database.lstat().st_ino)
                saved = self.database.with_name("saved-" + race)
                real_guard = history_reader._check_database

                def changed(path):
                    binding = real_guard(path)
                    if race in ("replace", "symlink"):
                        path.rename(saved)
                        if race == "replace":
                            self.create()
                        else:
                            path.symlink_to(saved)
                    elif race == "chmod":
                        path.chmod(0o666)
                    else:
                        os.link(path, saved)
                    return binding

                self.guards["_check_database"] = changed
                with self.assertRaisesRegex(
                    bridge.HistorySourceError, "database-unsafe"
                ):
                    self.check()
                self.database.unlink()
                saved.unlink(missing_ok=True)
                self.guards["_check_database"] = real_guard

    def test_binding_is_checked_after_sqlite_open_and_execution_queries(self):
        for stage in ("open", "query"):
            with self.subTest(stage=stage):
                self.create()
                connect = sqlite3.connect
                calls = 0

                def changed(*args, **kwargs):
                    nonlocal calls
                    calls += 1
                    self.assertTrue(args[0].endswith("?mode=ro"))
                    self.assertNotIn("/proc/", args[0])
                    self.assertNotIn("immutable", args[0])
                    connection = connect(*args, **kwargs)
                    if calls == 2:
                        if stage == "open":
                            self.database.chmod(0o666)
                        else:

                            def trace(query):
                                if query == 'SELECT 1 FROM "job" LIMIT 1':
                                    os.link(
                                        self.database,
                                        self.database.with_suffix(".linked"),
                                    )

                            connection.set_trace_callback(trace)
                    return connection

                with patch.object(bridge.sqlite3, "connect", side_effect=changed):
                    with self.assertRaisesRegex(
                        bridge.HistorySourceError, "database-unsafe"
                    ):
                        self.check()
                self.database.unlink()
                self.database.with_suffix(".linked").unlink(missing_ok=True)


class Database24Tests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="history-source-24-")
        self.addCleanup(temporary.cleanup)
        self.database = Path(temporary.name) / "source.db"
        self.project = Path(temporary.name) / "project"
        self.project.mkdir()
        self.guards = {**vars(history_reader), "_check_system_config": Mock()}

    def create(self):
        self.database.unlink(missing_ok=True)
        with contextlib.closing(sqlite3.connect(self.database)) as connection:
            for schema in SCHEMAS_24 + SCHEMAS_242:
                connection.execute(schema)
            connection.executemany(
                "INSERT INTO migration VALUES (?,1)",
                ((ident,) for ident in SYNTHETIC_MIGRATIONS),
            )
            connection.commit()

    def update(self, statement, params=()):
        with (
            contextlib.closing(sqlite3.connect(self.database)) as connection,
            connection,
        ):
            connection.execute(statement, params)

    def check(self, version="2.4.0", **options):
        return bridge.history_source_database(
            self.guards,
            self.database,
            version=version,
            project=str(self.project),
            **options,
        )

    def create_243(self):
        self.create()
        self.database.chmod(0o600)
        with contextlib.closing(sqlite3.connect(self.database)) as connection:
            self.assertEqual(
                connection.execute("PRAGMA journal_mode=WAL").fetchone(), ("wal",)
            )
        self.update("INSERT INTO migration VALUES (?,1)", (SYNTHETIC_MIGRATION_243,))
        self.update(
            "CREATE TABLE space (space TEXT NOT NULL, key TEXT NOT NULL, value TEXT, "
            "revision INTEGER NOT NULL, PRIMARY KEY (space,key))"
        )
        self.update("INSERT INTO space VALUES ('','epoch',?,0)", (SYNTHETIC_EPOCH,))

    def inspect_243(self, *, projects=None, **options):
        if projects is None:
            projects = (self.project,)
        before = self.database.read_bytes() if self.database.exists() else None
        migrations = (*SYNTHETIC_MIGRATIONS, SYNTHETIC_MIGRATION_243)
        digest = hashlib.sha256(
            "".join(ident + "\n" for ident in migrations).encode()
        ).hexdigest()
        try:
            with patch.object(
                history_reader, "_DISCONNECT_READER_243_MIGRATIONS", digest
            ):
                history_reader._check_database(
                    self.database,
                    version="2.4.3",
                    startup_projects=tuple(str(path) for path in projects),
                    **options,
                )
        finally:
            if before is None:
                self.assertFalse(self.database.exists())
            else:
                self.assertEqual(self.database.read_bytes(), before)

    def assert_243_refused(self, category, **options):
        with self.assertRaises(history_reader.Refusal) as caught:
            self.inspect_243(**options)
        self.assertEqual(caught.exception.category, category)

    def test_exact_profiles_and_empty_durable_state(self):
        admitted = ("2.4.0", "2.4.1", "2.4.2", "2.4.3", "2.4.5", "2.5.0")
        for release in admitted:
            with self.subTest(admitted=release):
                self.assertTrue(bridge.history_source_2x(release))
                self.assertTrue(bridge.history_source_supported(release))
        self.assertFalse(bridge.history_source_2x("2.3.0"))
        self.assertTrue(bridge.history_source_supported("2.3.0"))
        for rejected in (
            None,
            False,
            "",
            "1.19.5",
            "2.0.0",
            "2.2.6",
            "2.3.1",
            "2.3.2",
            "2.4.01",
            "2.4.5-rc1",
            "2.5.0+local",
            "3.0.0",
            "2.4.\u0660",
            "v2.4.5",
            " 2.4.5",
        ):
            with self.subTest(rejected=rejected):
                self.assertFalse(bridge.history_source_2x(rejected))
                self.assertFalse(bridge.history_source_supported(rejected))
        self.create()
        self.update("INSERT INTO session_v2 (id,time_idle,time_busy) VALUES ('s',2,1)")
        before = self.database.read_bytes()
        for release in admitted:
            with self.subTest(release=release):
                self.assertIsNone(self.check(release))
        self.assertEqual(self.database.read_bytes(), before)

    def test_bound_snapshot_work_separates_serial_and_transcript_checks(self):
        self.create()
        self.update("INSERT INTO session_v2 (id) VALUES ('ses_x')")
        self.update(
            "INSERT INTO session_inbox VALUES "
            "('msg_x','ses_x','user','{\"text\":\"synthetic\"}','queue',1,1)"
        )
        self.update(
            "INSERT INTO project (id,worktree,time_created,time_updated,sandboxes) "
            "VALUES ('foreign','/synthetic/other',1,1,'[]')"
        )
        before = self.database.read_bytes()
        with contextlib.closing(
            sqlite3.connect(self.database.as_uri() + "?mode=ro", uri=True)
        ) as connection:
            connection.execute("PRAGMA query_only=ON")
            connection.execute("BEGIN")

            def work(*, transcript=False, serial=None):
                return bridge._history_source_work(
                    connection,
                    self.guards,
                    time.monotonic() + 5,
                    strict_layout=True,
                    require_transcript_columns=transcript,
                    serial_store_check=serial,
                )

            def serial_check(snapshot):
                self.assertIs(snapshot, connection)
                return self.guards["_history_source_2x_refusal"](
                    snapshot, str(self.project)
                )

            with self.assertRaisesRegex(
                bridge.HistorySourceError, "^execution-schema$"
            ):
                work(transcript=True, serial=serial_check)
            self.assertEqual(work(), "queued-work")
            with self.assertRaisesRegex(bridge.HistorySourceError, "^project-state$"):
                work(serial=serial_check)
            self.assertTrue(connection.in_transaction)
        self.assertEqual(self.database.read_bytes(), before)

    def test_closed_world_tables_space_blob_v2_and_migrations_fail_closed(self):
        space_schema = (
            "CREATE TABLE space (space TEXT NOT NULL, key TEXT NOT NULL, value TEXT, "
            "revision INTEGER NOT NULL, PRIMARY KEY (space, key))"
        )
        blob_v2_schema = (
            "CREATE TABLE blob_v2 (id TEXT PRIMARY KEY, session_id TEXT, hash TEXT NOT NULL, "
            "mime TEXT NOT NULL, bytes INTEGER NOT NULL, name TEXT, width INTEGER, "
            "height INTEGER, duration_ms INTEGER, metadata TEXT, "
            "time_created INTEGER NOT NULL, time_updated INTEGER NOT NULL)"
        )
        valid_blob_id = "blob_da4dcdc69ffeOmSJnC3uWTBXgS"
        valid_blob_hash = (
            "0e7604836e5da632f91e2a9c868028a5c486ff0aec71386b7b127df37fc70b23"
        )
        cleanup_migration = (
            "INSERT INTO migration VALUES ('20261202051500_blob_hash_cleanup', 1)"
        )
        valid_blob_row = (
            f"INSERT INTO blob_v2 VALUES ('{valid_blob_id}', NULL, '{valid_blob_hash}', "
            "'text/plain', 20, 'test.txt', NULL, NULL, NULL, NULL, 10, 10)"
        )
        # Positive capability checks across 2.4.3 (space), 2.4.5 (+blob_v2), and future 2.5.0.
        self.create()
        self.update(space_schema)
        self.assertIsNone(self.check("2.4.3"))
        self.update(
            "INSERT INTO space VALUES ('', 'epoch', '00000000-0000-0000-0000-000000000000', 0)"
        )
        self.assertIsNone(self.check("2.4.3"))
        self.update("UPDATE space SET revision = 7")
        self.assertIsNone(self.check("2.4.3"))
        self.update(blob_v2_schema)
        self.update(cleanup_migration)
        self.update(valid_blob_row)
        # Legitimate SQLite internal tables (sqlite_sequence, sqlite_stat1) still pass.
        self.update(
            "CREATE TABLE account_state (id INTEGER PRIMARY KEY AUTOINCREMENT, active_account_id TEXT)"
        )
        self.update("ANALYZE")
        for release in ("2.4.5", "2.5.0"):
            with self.subTest(full_245_schema=release):
                self.assertIsNone(self.check(release))
        # Structural migration counts beyond 64 (e.g. 65 on 2.4.3, 70 on 2.4.5, 75 on 2.5.0) pass.
        for extra in range(64, 75):
            self.update(
                "INSERT INTO migration VALUES (?, ?)",
                (f"20261203211648_synthetic_{extra:02}", extra + 1),
            )
        self.assertIsNone(self.check("2.5.0"))

        # Fail-closed unknown table, LIKE-wildcard, virtual table, space, blob_v2, and migration checks.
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
                "sqlite-like-wildcard-V",
                "CREATE TABLE sqliteV (id TEXT PRIMARY KEY)",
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
                "unexpected-view",
                "CREATE VIEW extra_view AS SELECT 1 AS id",
                "database-schema",
            ),
            (
                "space-extra-row",
                "INSERT INTO space VALUES ('sync','cursor','v1',1)",
                "space-state",
            ),
            (
                "space-wrong-key",
                "UPDATE space SET key = 'other'",
                "space-state",
            ),
            (
                "space-empty-value",
                "UPDATE space SET value = ''",
                "space-state",
            ),
            (
                "space-null-value",
                "UPDATE space SET value = NULL",
                "space-state",
            ),
            (
                "space-oversized-value",
                f"UPDATE space SET value = '{'x' * 129}'",
                "space-state",
            ),
            (
                "space-nul-value",
                "UPDATE space SET value = 'abc' || char(0) || 'def'",
                "space-state",
            ),
            (
                "space-whitespace-value",
                "UPDATE space SET value = 'abc def'",
                "space-state",
            ),
            (
                "space-newline-value",
                "UPDATE space SET value = 'abc' || char(10) || 'def'",
                "space-state",
            ),
            (
                "space-non-ascii-value",
                "UPDATE space SET value = 'abcé'",
                "space-state",
            ),
            (
                "space-negative-revision",
                "UPDATE space SET revision = -1",
                "space-state",
            ),
            (
                "space-bad-column",
                "ALTER TABLE space ADD COLUMN extra TEXT",
                "space-schema",
            ),
            (
                "space-swapped-pk",
                "DROP TABLE space; CREATE TABLE space (space TEXT NOT NULL, key TEXT NOT NULL, "
                "value TEXT, revision INTEGER NOT NULL, PRIMARY KEY (key, space))",
                "space-schema",
            ),
            (
                "space-notnull-value",
                "DROP TABLE space; CREATE TABLE space (space TEXT NOT NULL, key TEXT NOT NULL, "
                "value TEXT NOT NULL, revision INTEGER NOT NULL, PRIMARY KEY (space, key))",
                "space-schema",
            ),
            (
                "blob-v2-extra-column",
                "ALTER TABLE blob_v2 ADD COLUMN extra TEXT",
                "blob-schema",
            ),
            (
                "blob-v2-wrong-type",
                "DROP TABLE blob_v2; CREATE TABLE blob_v2 (id TEXT PRIMARY KEY, session_id TEXT, "
                "hash TEXT NOT NULL, mime TEXT NOT NULL, bytes TEXT NOT NULL, name TEXT, "
                "width INTEGER, height INTEGER, duration_ms INTEGER, metadata TEXT, "
                "time_created INTEGER NOT NULL, time_updated INTEGER NOT NULL)",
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
                "blob-v2-text-cleanup-migration",
                "UPDATE migration SET time_completed = 'soon' WHERE id = '20261202051500_blob_hash_cleanup'",
                "migration-state",
            ),
            (
                "blob-v2-traversal-id",
                f"UPDATE blob_v2 SET id = '../opencode.db' WHERE id = '{valid_blob_id}'",
                "blob-state",
            ),
            (
                "blob-v2-slash-id",
                f"UPDATE blob_v2 SET id = 'blob_0123456789ab0123456789/BCD' WHERE id = '{valid_blob_id}'",
                "blob-state",
            ),
            (
                "blob-v2-dotdot-id",
                f"UPDATE blob_v2 SET id = 'blob_0123456789ab..23456789ABCD' WHERE id = '{valid_blob_id}'",
                "blob-state",
            ),
            (
                "blob-v2-nul-id",
                f"UPDATE blob_v2 SET id = '{valid_blob_id}' || char(0) || 'x' WHERE id = '{valid_blob_id}'",
                "blob-state",
            ),
            (
                "blob-v2-upper-hex-id",
                f"UPDATE blob_v2 SET id = 'blob_0123456789AB0123456789ABCD' WHERE id = '{valid_blob_id}'",
                "blob-state",
            ),
            (
                "blob-v2-null-id",
                f"UPDATE blob_v2 SET id = NULL WHERE id = '{valid_blob_id}'",
                "blob-state",
            ),
            (
                "blob-v2-upper-hash",
                f"UPDATE blob_v2 SET hash = '{'A' * 64}' WHERE id = '{valid_blob_id}'",
                "blob-state",
            ),
            (
                "blob-v2-short-hash",
                f"UPDATE blob_v2 SET hash = '{'a' * 63}' WHERE id = '{valid_blob_id}'",
                "blob-state",
            ),
            (
                "blob-v2-nul-hash",
                f"UPDATE blob_v2 SET hash = '{'a' * 64}' || char(0) WHERE id = '{valid_blob_id}'",
                "blob-state",
            ),
            (
                "blob-v2-negative-bytes",
                f"UPDATE blob_v2 SET bytes = -1 WHERE id = '{valid_blob_id}'",
                "blob-state",
            ),
            (
                "blob-v2-text-bytes",
                f"UPDATE blob_v2 SET bytes = 'ten' WHERE id = '{valid_blob_id}'",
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
                "blob-v2-real-updated",
                f"UPDATE blob_v2 SET time_updated = 1.5 WHERE id = '{valid_blob_id}'",
                "blob-state",
            ),
            ("migration-empty", "DELETE FROM migration", "migration-state"),
            (
                "migration-bad-id",
                "INSERT INTO migration VALUES ('not-a-valid-migration', 1)",
                "migration-state",
            ),
            (
                "migration-uppercase",
                "INSERT INTO migration VALUES ('20261203211648_UPPER', 1)",
                "migration-state",
            ),
            (
                "migration-zero-time",
                "INSERT INTO migration VALUES ('20261203211648_zero_time', 0)",
                "migration-state",
            ),
            (
                "migration-text-time",
                "INSERT INTO migration VALUES ('20261203211648_text_time', 'soon')",
                "migration-state",
            ),
        ):
            with self.subTest(fault=label):
                self.create()
                self.update(space_schema)
                self.update(
                    "INSERT INTO space VALUES ('', 'epoch', '00000000-0000-0000-0000-000000000000', 0)"
                )
                self.update(blob_v2_schema)
                self.update(cleanup_migration)
                self.update(valid_blob_row)
                with contextlib.closing(sqlite3.connect(self.database)) as con, con:
                    con.executescript(sql)
                before = self.database.read_bytes()
                with self.assertRaisesRegex(bridge.HistorySourceError, f"^{category}$"):
                    self.check("2.5.0", preflight=True)
                self.assertEqual(self.database.read_bytes(), before)

        # Bounded migration count check.
        self.create()
        with (
            patch.object(history_reader, "_MAX_MIGRATIONS", 10),
            self.assertRaisesRegex(bridge.HistorySourceError, "^migration-state$"),
        ):
            self.check("2.5.0", preflight=True)

    def test_245_eight_column_session_inbox_empty_queued_and_malformed(self):
        inbox_245 = (
            "CREATE TABLE session_inbox (id TEXT PRIMARY KEY, session_id TEXT NOT NULL, "
            "type TEXT NOT NULL, payload TEXT NOT NULL, delivery TEXT NOT NULL, "
            "wake_on_restart INTEGER NOT NULL DEFAULT false, "
            "enqueued_seq INTEGER NOT NULL, time_created INTEGER NOT NULL)"
        )
        self.create()
        self.update("DROP TABLE session_inbox")
        self.update(inbox_245)
        for release in ("2.4.5", "2.5.0"):
            with self.subTest(empty_inbox=release):
                self.assertIsNone(self.check(release))
        self.update("INSERT INTO session_v2 (id) VALUES ('ses_q')")
        for wake in (0, 1):
            with self.subTest(wake_on_restart=wake):
                self.update("DELETE FROM session_inbox")
                self.update(
                    "INSERT INTO session_inbox VALUES "
                    "('msg_q','ses_q','user','{\"text\":\"synthetic\"}','queue',?,1,1)",
                    (wake,),
                )
                self.assertEqual(self.check("2.4.5", preflight=True), "queued-work")
                with self.assertRaisesRegex(bridge.HistorySourceError, "^queued-work$"):
                    self.check("2.4.5", preflight=False)
        for bad_wake in (2, -1, "false"):
            with self.subTest(bad_wake=bad_wake):
                self.update("DELETE FROM session_inbox")
                self.update(
                    "INSERT INTO session_inbox VALUES "
                    "('msg_q','ses_q','user','{\"text\":\"synthetic\"}','queue',?,1,1)",
                    (bad_wake,),
                )
                with self.assertRaisesRegex(
                    bridge.HistorySourceError, "^queue-metadata$"
                ):
                    self.check("2.4.5", preflight=True)
        for bad_schema in (
            inbox_245.replace(
                "wake_on_restart INTEGER NOT NULL", "wake_on_restart TEXT NOT NULL"
            ),
            inbox_245.replace(
                "wake_on_restart INTEGER NOT NULL", "wake_on_restart INTEGER"
            ),
            inbox_245.replace(
                "time_created INTEGER NOT NULL)",
                "time_created INTEGER NOT NULL, extra TEXT)",
            ),
        ):
            with self.subTest(bad_schema=bad_schema):
                self.create()
                self.update("DROP TABLE session_inbox")
                self.update(bad_schema)
                with self.assertRaisesRegex(
                    bridge.HistorySourceError, "^execution-schema$"
                ):
                    self.check("2.4.5", preflight=True)

    def test_only_the_named_config_project_is_admitted_beside_the_workspace(self):
        config = self.project.parent / "config-project"
        config.mkdir()
        row = (
            "INSERT INTO project (id,worktree,time_created,time_updated,sandboxes) "
            "VALUES (?, ?, 1, 1, '[]')"
        )
        self.create()
        self.update("ALTER TABLE session_v2 ADD COLUMN directory TEXT")
        self.update("ALTER TABLE session_v2 ADD COLUMN revert TEXT")
        with contextlib.closing(sqlite3.connect(self.database)) as db, db:
            db.execute(row, ("configdir", str(config)))

        def check(**options):
            return bridge.history_source_database(
                self.guards,
                self.database,
                version="2.6.7",
                project=str(self.project),
                preflight=True,
                **options,
            )

        # Only a named config folder is admitted.
        with self.assertRaisesRegex(bridge.HistorySourceError, "^project-state$"):
            check()
        capture = Mock()
        self.assertIsNone(check(purge_inventory=capture, config_project=str(config)))
        capture.assert_called_once()
        # A home without that folder is judged exactly as if none were named.
        missing = str(self.project.parent / "no-config")
        with self.assertRaisesRegex(bridge.HistorySourceError, "^project-state$"):
            check(config_project=missing)
        with contextlib.closing(sqlite3.connect(self.database)) as db, db:
            db.execute("DELETE FROM project WHERE id='configdir'")
        self.assertIsNone(check(config_project=missing))
        with contextlib.closing(sqlite3.connect(self.database)) as db, db:
            db.execute(row, ("configdir", str(config)))
        with contextlib.closing(sqlite3.connect(self.database)) as db, db:
            db.execute(row, ("foreign", "/synthetic/other"))
        with self.assertRaisesRegex(bridge.HistorySourceError, "^project-state$"):
            check(purge_inventory=Mock(), config_project=str(config))

    def test_push_state_and_project_state_enforced_uniformly_across_2x_and_purge(self):
        for release in ("2.4.0", "2.4.1", "2.4.2", "2.4.3", "2.4.5", "2.5.0"):
            for purge_mode in (False, True):
                for fault, sql, category in (
                    (
                        "push-state",
                        ("INSERT INTO kv VALUES ('push:device:1', '{}', 1, 1)",),
                        "push-state",
                    ),
                    (
                        "workspace-idle-state",
                        ("INSERT INTO kv VALUES ('workspace.idle:ws_1', '{}', 1, 1)",),
                        "workspace-state",
                    ),
                    (
                        "workspace-table-state",
                        (
                            "CREATE TABLE workspace (id TEXT PRIMARY KEY, provider TEXT NOT NULL, "
                            "binding TEXT, created_at INTEGER NOT NULL, last_used_at INTEGER NOT NULL)",
                            "INSERT INTO workspace VALUES ('ws_1', 'local', NULL, 1, 1)",
                        ),
                        "workspace-state",
                    ),
                    (
                        "project-state",
                        (
                            "INSERT INTO project (id,worktree,time_created,time_updated,sandboxes) "
                            "VALUES ('foreign', '/synthetic/other', 1, 1, '[]')",
                        ),
                        "project-state",
                    ),
                ):
                    with self.subTest(
                        release=release, purge_mode=purge_mode, fault=fault
                    ):
                        self.create()
                        if purge_mode:
                            self.update(
                                "ALTER TABLE session_v2 ADD COLUMN directory TEXT"
                            )
                            self.update("ALTER TABLE session_v2 ADD COLUMN revert TEXT")
                        for statement in sql:
                            self.update(statement)
                        capture = Mock()
                        with self.assertRaisesRegex(
                            bridge.HistorySourceError, f"^{category}$"
                        ):
                            bridge.history_source_database(
                                self.guards,
                                self.database,
                                version=release,
                                project=str(self.project),
                                preflight=True,
                                purge_inventory=capture if purge_mode else None,
                            )
                        capture.assert_not_called()
        # Missing project witness always fails closed with project-state.
        self.create()
        with self.assertRaisesRegex(bridge.HistorySourceError, "^project-state$"):
            bridge.history_source_database(
                self.guards, self.database, version="2.4.5", project=None
            )

    def test_242_push_state_in_wal_is_a_refusal_before_and_after_admission(self):
        self.create()
        self.update("INSERT INTO kv VALUES ('push;unrelated','{}',1,1)")
        self.assertIsNone(self.check("2.4.2", preflight=True))
        with contextlib.closing(sqlite3.connect(self.database)) as writer:
            writer.execute("PRAGMA journal_mode=WAL")
            writer.execute("PRAGMA wal_autocheckpoint=0")
            writer.execute("INSERT INTO kv VALUES ('push:sent:synthetic','{}',1,1)")
            writer.commit()
            for preflight in (True, False):
                with (
                    self.subTest(preflight=preflight),
                    self.assertRaisesRegex(bridge.HistorySourceError, "^push-state$"),
                ):
                    self.check("2.4.2", preflight=preflight)
            self.assertEqual(writer.execute("SELECT COUNT(*) FROM kv").fetchone(), (2,))

    def test_250_artifact_codemode_repl_and_workspace_state_guards(self):
        workspace_ddl = (
            "CREATE TABLE workspace (id TEXT PRIMARY KEY, provider TEXT NOT NULL, "
            "binding TEXT, created_at INTEGER NOT NULL, last_used_at INTEGER NOT NULL)"
        )
        artifact_ddl = (
            "CREATE TABLE artifact (id TEXT PRIMARY KEY, project_id TEXT NOT NULL, "
            "session_id TEXT, directory TEXT NOT NULL, provider TEXT NOT NULL, "
            "title TEXT NOT NULL, entry TEXT NOT NULL, url TEXT NOT NULL, "
            "visibility TEXT, destination TEXT, manifest TEXT NOT NULL, receipt TEXT, "
            "time_created INTEGER NOT NULL, time_updated INTEGER NOT NULL)"
        )
        repl_session_ddl = (
            "CREATE TABLE codemode_repl_session (session_id TEXT PRIMARY KEY, "
            "visible_seq INTEGER NOT NULL, root_blob BLOB NOT NULL, "
            "bytes INTEGER NOT NULL, metadata TEXT, time_updated INTEGER NOT NULL)"
        )
        repl_blob_ddl = (
            "CREATE TABLE codemode_repl_blob (hash TEXT PRIMARY KEY, "
            "bytes INTEGER NOT NULL, data BLOB NOT NULL)"
        )
        repl_ref_ddl = (
            "CREATE TABLE codemode_repl_blob_ref (session_id TEXT NOT NULL, "
            "hash TEXT NOT NULL, PRIMARY KEY (session_id, hash))"
        )
        self.create()
        for statement in (
            workspace_ddl,
            artifact_ddl,
            repl_session_ddl,
            repl_blob_ddl,
            repl_ref_ddl,
            "INSERT INTO kv VALUES ('workspace.idle;unrelated', '{}', 1, 1)",
            "INSERT INTO artifact VALUES ('art_1','proj_1','ses_1','/p','local',"
            "'title','index.html','http://127.0.0.1','private',NULL,'{}',NULL,1,1)",
            "INSERT INTO codemode_repl_session VALUES ('ses_1', 1, X'00', 1, NULL, 1)",
            "INSERT INTO codemode_repl_blob VALUES ('" + "a" * 64 + "', 1, X'00')",
            "INSERT INTO codemode_repl_blob_ref VALUES ('ses_1', '" + "a" * 64 + "')",
        ):
            self.update(statement)
        self.assertIsNone(self.check("2.5.0", preflight=True))
        self.assertIsNone(self.check("2.5.0", preflight=False))

        faults = (
            (
                "artifact-extra-column",
                ("ALTER TABLE artifact ADD COLUMN extra TEXT",),
                "database-schema",
            ),
            (
                "artifact-missing-receipt",
                (
                    "DROP TABLE artifact",
                    "CREATE TABLE artifact (id TEXT PRIMARY KEY, project_id TEXT NOT NULL, "
                    "session_id TEXT, directory TEXT NOT NULL, provider TEXT NOT NULL, "
                    "title TEXT NOT NULL, entry TEXT NOT NULL, url TEXT NOT NULL, "
                    "visibility TEXT, destination TEXT, manifest TEXT NOT NULL, "
                    "time_created INTEGER NOT NULL, time_updated INTEGER NOT NULL)",
                ),
                "database-schema",
            ),
            (
                "repl-missing-ref",
                ("DROP TABLE codemode_repl_blob_ref",),
                "database-schema",
            ),
            (
                "repl-missing-blob",
                ("DROP TABLE codemode_repl_blob",),
                "database-schema",
            ),
            (
                "repl-missing-session",
                ("DROP TABLE codemode_repl_session",),
                "database-schema",
            ),
            (
                "repl-only-session",
                ("DROP TABLE codemode_repl_blob", "DROP TABLE codemode_repl_blob_ref"),
                "database-schema",
            ),
            (
                "repl-only-blob",
                (
                    "DROP TABLE codemode_repl_session",
                    "DROP TABLE codemode_repl_blob_ref",
                ),
                "database-schema",
            ),
            (
                "repl-only-ref",
                ("DROP TABLE codemode_repl_session", "DROP TABLE codemode_repl_blob"),
                "database-schema",
            ),
            (
                "repl-pre-metadata-session",
                (
                    "DROP TABLE codemode_repl_session",
                    "CREATE TABLE codemode_repl_session (session_id TEXT PRIMARY KEY, "
                    "visible_seq INTEGER NOT NULL, root_blob BLOB NOT NULL, "
                    "bytes INTEGER NOT NULL, time_updated INTEGER NOT NULL)",
                ),
                "database-schema",
            ),
            (
                "repl-mode-key-session",
                (
                    "DROP TABLE codemode_repl_session",
                    "CREATE TABLE codemode_repl_session (session_id TEXT PRIMARY KEY, "
                    "visible_seq INTEGER NOT NULL, root_blob BLOB NOT NULL, "
                    "bytes INTEGER NOT NULL, mode_key TEXT, time_updated INTEGER NOT NULL)",
                ),
                "database-schema",
            ),
            (
                "repl-blob-text-data",
                (
                    "DROP TABLE codemode_repl_blob",
                    "CREATE TABLE codemode_repl_blob (hash TEXT PRIMARY KEY, "
                    "bytes INTEGER NOT NULL, data TEXT NOT NULL)",
                ),
                "database-schema",
            ),
            (
                "repl-ref-reversed-pk",
                (
                    "DROP TABLE codemode_repl_blob_ref",
                    "CREATE TABLE codemode_repl_blob_ref (session_id TEXT NOT NULL, "
                    "hash TEXT NOT NULL, PRIMARY KEY (hash, session_id))",
                ),
                "database-schema",
            ),
            (
                "workspace-bad-schema",
                ("ALTER TABLE workspace ADD COLUMN extra TEXT",),
                "database-schema",
            ),
            (
                "workspace-nonempty",
                ("INSERT INTO workspace VALUES ('ws_1', 'local', NULL, 1, 2)",),
                "workspace-state",
            ),
            (
                "workspace-idle-kv",
                ("INSERT INTO kv VALUES ('workspace.idle:ws_1', '{}', 1, 1)",),
                "workspace-state",
            ),
        )
        for label, statements, category in faults:
            with self.subTest(fault=label):
                self.create()
                for base in (
                    workspace_ddl,
                    artifact_ddl,
                    repl_session_ddl,
                    repl_blob_ddl,
                    repl_ref_ddl,
                ):
                    self.update(base)
                for stmt in statements:
                    self.update(stmt)
                for preflight in (True, False):
                    with self.assertRaisesRegex(
                        bridge.HistorySourceError, f"^{category}$"
                    ):
                        self.check("2.5.0", preflight=preflight)

        # WAL-committed workspace.idle: row refuses before and after admission.
        self.create()
        self.update(workspace_ddl)
        with contextlib.closing(sqlite3.connect(self.database)) as writer:
            writer.execute("PRAGMA journal_mode=WAL")
            writer.execute("PRAGMA wal_autocheckpoint=0")
            writer.execute("INSERT INTO kv VALUES ('workspace.idle:wal','{}',1,1)")
            writer.commit()
            for preflight in (True, False):
                with self.assertRaisesRegex(
                    bridge.HistorySourceError, "^workspace-state$"
                ):
                    self.check("2.5.0", preflight=preflight)

    def test_242_sweep_must_not_see_an_unbound_canonical_checkout(self):
        self.create()
        insert = (
            "INSERT INTO project (id,worktree,time_created,time_updated,time_archived,"
            "sandboxes) VALUES (?,?,1,1,?,'[]')"
        )
        self.update(insert, ("bound", str(self.project), None))
        self.update(insert, ("global", "/synthetic/other", None))
        self.update(insert, ("archived", "/synthetic/other", 2))
        self.assertIsNone(self.check("2.4.2", preflight=True))
        self.update(insert, ("foreign", "/synthetic/other", None))
        before = self.database.read_bytes()
        with self.assertRaisesRegex(bridge.HistorySourceError, "^project-state$"):
            self.check("2.4.2", preflight=True)
        self.assertEqual(self.database.read_bytes(), before)

    def test_242_incomplete_migration_cannot_add_unchecked_projects(self):
        self.create()
        self.update("CREATE TABLE session (id TEXT PRIMARY KEY)")
        with self.assertRaisesRegex(bridge.HistorySourceError, "^migration-state$"):
            self.check("2.4.2", preflight=True)
        self.update(
            "INSERT INTO kv VALUES ('migration.v1-v2','{\"phase\":\"completed\"}',1,1)"
        )
        self.assertIsNone(self.check("2.4.2", preflight=True))
        self.update("UPDATE migration SET id = id || char(0) || 'unrecognized'")
        with self.assertRaisesRegex(bridge.HistorySourceError, "^migration-state$"):
            self.check("2.4.2", preflight=True)

    def test_243_reader_requires_exact_completed_migration_journal(self):
        self.assert_243_refused("database-missing", allow_missing=True)
        self.create_243()
        self.inspect_243()

        for case, statement, parameters in (
            (
                "old 64-row inventory",
                "DELETE FROM migration WHERE id=?",
                (SYNTHETIC_MIGRATION_243,),
            ),
            ("missing journal table", "DROP TABLE migration", ()),
            ("unfinished migration", "UPDATE migration SET time_completed=0", ()),
            (
                "extra migration",
                "INSERT INTO migration VALUES ('00000000000000_synthetic_65',1)",
                (),
            ),
            ("same count, different IDs", "UPDATE migration SET id=id || '_other'", ()),
        ):
            with self.subTest(case=case):
                self.create_243()
                self.update(statement, parameters)
                self.assert_243_refused("migration-state")

        self.create_243()
        self.update("CREATE TABLE session (id TEXT PRIMARY KEY)")
        self.assert_243_refused("migration-state")
        self.update(
            "INSERT INTO kv VALUES ('migration.v1-v2',?,1,1)", ('{"phase":"pending"}',)
        )
        self.assert_243_refused("migration-state")
        self.update(
            "UPDATE kv SET value=? WHERE key='migration.v1-v2'",
            ('{"phase":"completed"}',),
        )
        self.inspect_243()

    def test_243_reader_refuses_unverified_database_sidecars(self):
        self.create_243()
        self.database.chmod(0o644)
        self.assert_243_refused("database-unsafe")
        self.database.chmod(0o600)
        link_target = self.database.with_name("unrelated")
        link_target.write_bytes(b"unmodified")
        sidecar = self.database.with_name(self.database.name + "-wal")
        sidecar.symlink_to(link_target)
        self.assert_243_refused("database-unsafe")
        self.assertEqual(link_target.read_bytes(), b"unmodified")

    def test_243_reader_refuses_any_push_key_in_wal(self):
        self.create_243()
        wal = self.database.with_name(self.database.name + "-wal")
        with contextlib.closing(sqlite3.connect(self.database)) as writer:
            writer.execute("PRAGMA journal_mode=WAL")
            writer.execute("PRAGMA wal_autocheckpoint=0")
            with writer:
                writer.execute("INSERT INTO kv VALUES ('push;unrelated','{}',1,1)")
            self.inspect_243()
            for key in (
                "push:",
                "push:settings",
                "push:sent:synthetic",
                "push:unknown",
            ):
                with self.subTest(key=key):
                    with writer:
                        writer.execute("DELETE FROM kv WHERE key != 'push;unrelated'")
                        writer.execute(
                            "INSERT INTO kv VALUES (?, 'not-json', 1, 1)", (key,)
                        )
                    before = wal.read_bytes()
                    self.assert_243_refused("push-state")
                    self.assertEqual(wal.read_bytes(), before)

    def test_243_reader_requires_the_reserved_space_epoch(self):
        self.create_243()
        self.inspect_243()
        for case, statement, parameters in (
            ("missing table", "DROP TABLE space", ()),
            ("missing reserved row", "UPDATE space SET space='another-space'", ()),
            (
                "malformed UUID",
                "UPDATE space SET value=?",
                ("g2345678-1234-4234-8234-123456789abc",),
            ),
            (
                "non-v4 UUID",
                "UPDATE space SET value=?",
                ("12345678-1234-1234-8234-123456789abc",),
            ),
            (
                "non-RFC variant",
                "UPDATE space SET value=?",
                ("12345678-1234-4234-1234-123456789abc",),
            ),
            ("nonzero revision", "UPDATE space SET revision=1", ()),
            (
                "trigger",
                "CREATE TRIGGER epoch_trigger AFTER UPDATE ON space BEGIN SELECT 1; END",
                (),
            ),
        ):
            with self.subTest(case=case):
                self.create_243()
                self.update(statement, parameters)
                self.assert_243_refused("space-state")

    def test_243_reader_requires_independently_bound_canonical_checkouts(self):
        self.create_243()
        insert = (
            "INSERT INTO project (id,worktree,time_created,time_updated,sandboxes) "
            "VALUES (?,?,1,1,'[]')"
        )
        self.update(insert, ("bound", str(self.project)))
        self.update(
            "INSERT INTO worktree VALUES ('bound',?,NULL,1)",
            (str(self.project.with_name("missing-linked")),),
        )
        self.inspect_243()

        restored = self.project.with_name("restored")
        self.update(insert, ("restored", str(restored)))
        self.assert_243_refused("project-state", projects=(self.project, restored))
        restored.mkdir()
        self.assert_243_refused("project-state")
        self.inspect_243(projects=(self.project, restored))

    def test_243_host_admits_only_live_registered_peer_controllers(self):
        self.create_243()
        root = self.project.with_name("state")
        peer = self.project.with_name("peer")
        peer.mkdir()
        with patch.dict(os.environ, {"OC_BOX_STATE_HOME": str(root)}):
            record, data = oc_box.create_workspace(peer, "tumbleweed")
        controller = record.parent / "controller"
        verified = {
            "startup_peer_controller": lambda directory: (
                workspace_uninstall.verified_archive_controller(root, directory)
            ),
        }
        self.update(
            "INSERT INTO project (id,worktree,time_created,time_updated,sandboxes) "
            "VALUES ('peer',?,1,1,'[]')",
            (str(controller),),
        )
        self.assert_243_refused("project-state")  # Source has no peer authority.
        self.inspect_243(**verified)

        self.update("UPDATE project SET worktree=?", (str(peer),))
        self.assert_243_refused("project-state", **verified)
        self.update("UPDATE project SET worktree=?", (str(controller),))
        controller.chmod(0o755)
        self.assert_243_refused("project-state", **verified)
        controller.chmod(0o700)
        oc_box.atomic_json(record, {**data, "restore_incomplete": True})
        self.assert_243_refused("project-state", **verified)
        oc_box.atomic_json(record, data)
        self.inspect_243(**verified)

        controller.rmdir()
        controller.symlink_to(peer, target_is_directory=True)
        self.assert_243_refused("project-state", **verified)

    def test_250_reader_requires_74_migrations_inbox_wake_schema_and_peer_controllers(
        self,
    ):
        self.create_243()
        migrations_250 = (
            *SYNTHETIC_MIGRATIONS,
            SYNTHETIC_MIGRATION_243,
            *(f"2026120{index}000000_mig_{index}" for index in range(1, 9)),
            "20261202051500_blob_hash_cleanup",
        )
        self.assertEqual(len(migrations_250), 74)
        digest_250 = hashlib.sha256(
            "".join(ident + "\n" for ident in sorted(migrations_250)).encode()
        ).hexdigest()

        # Missing blob_v2 fails closed with blob-schema on 2.5.0.
        with patch.object(
            history_reader, "_DISCONNECT_READER_250_MIGRATIONS", digest_250
        ):
            with self.assertRaisesRegex(history_reader.Refusal, "blob-schema"):
                history_reader._check_database(
                    self.database,
                    version="2.5.0",
                    startup_projects=(str(self.project),),
                )

        # Add blob_v2 + cleanup migration; 7-column session_inbox still fails inbox-schema.
        self.update(
            "CREATE TABLE blob_v2 (id TEXT PRIMARY KEY, session_id TEXT, "
            "hash TEXT NOT NULL, mime TEXT NOT NULL, bytes INTEGER NOT NULL, "
            "name TEXT, width INTEGER, height INTEGER, duration_ms INTEGER, "
            "metadata TEXT, time_created INTEGER NOT NULL, time_updated INTEGER NOT NULL)"
        )
        self.update(
            "INSERT INTO migration VALUES ('20261202051500_blob_hash_cleanup', 1)"
        )
        with patch.object(
            history_reader, "_DISCONNECT_READER_250_MIGRATIONS", digest_250
        ):
            with self.assertRaisesRegex(history_reader.Refusal, "inbox-schema"):
                history_reader._check_database(
                    self.database,
                    version="2.5.0",
                    startup_projects=(str(self.project),),
                )

        # Upgrade session_inbox to 8 columns, still missing 8 migrations -> migration-state.
        self.update(
            "ALTER TABLE session_inbox ADD COLUMN wake_on_restart INTEGER NOT NULL DEFAULT 0"
        )
        self.update(
            "INSERT INTO session_inbox VALUES "
            "('msg_wake','ses_one','synthetic','{\"text\":\"done\"}','steer',1,10,1)"
        )
        with patch.object(
            history_reader, "_DISCONNECT_READER_250_MIGRATIONS", digest_250
        ):
            with self.assertRaisesRegex(history_reader.Refusal, "migration-state"):
                history_reader._check_database(
                    self.database,
                    version="2.5.0",
                    startup_projects=(str(self.project),),
                )

        # Add the 8 remaining migrations -> exact 2.5.0 startup state passes.
        for ident in migrations_250[65:73]:
            self.update("INSERT INTO migration VALUES (?, 1)", (ident,))
        with patch.object(
            history_reader, "_DISCONNECT_READER_250_MIGRATIONS", digest_250
        ):
            history_reader._check_database(
                self.database,
                version="2.5.0",
                startup_projects=(str(self.project),),
            )
            # Peer controller check works identically on 2.5.0.
            root = self.project.with_name("state-250")
            peer = self.project.with_name("peer-250")
            peer.mkdir()
            with patch.dict(os.environ, {"OC_BOX_STATE_HOME": str(root)}):
                record, _ = oc_box.create_workspace(peer, "tumbleweed")
            controller = record.parent / "controller"
            self.update(
                "INSERT INTO project (id,worktree,time_created,time_updated,sandboxes) "
                "VALUES ('peer250',?,1,1,'[]')",
                (str(controller),),
            )
            with self.assertRaisesRegex(history_reader.Refusal, "project-state"):
                history_reader._check_database(
                    self.database,
                    version="2.5.0",
                    startup_projects=(str(self.project),),
                )
            history_reader._check_database(
                self.database,
                version="2.5.0",
                startup_projects=(str(self.project),),
                startup_peer_controller=lambda directory: (
                    workspace_uninstall.verified_archive_controller(root, directory)
                ),
            )
            # workspace.idle:* refuses even on a fully migrated 2.5.0 DB.
            self.update("INSERT INTO kv VALUES ('workspace.idle:ws_1','1',1,1)")
            with self.assertRaisesRegex(history_reader.Refusal, "workspace-state"):
                history_reader._check_database(
                    self.database,
                    version="2.5.0",
                    startup_projects=(str(self.project),),
                )

    def test_24_quiet_source_guard_preserves_workspace_state_refusal_category(self):
        self.create()
        self.update("INSERT INTO kv VALUES ('workspace.idle:ws_1','1',1,1)")
        with self.assertRaises(bridge.HistorySourceError) as caught:
            bridge.history_source_database(self.guards, self.database, version="2.4.1")
        self.assertEqual(caught.exception.category, "workspace-state")
        self.assertIn("workspace-state", oc_box._HISTORY_SOURCE_INSPECT_FIRST)

    def test_r24_default_guard_never_treats_durable_work_as_quiet(self):
        cases = (
            (
                "INSERT INTO automation (id,project_id,directory,name,trigger,tz,action,"
                "status,time_created,time_updated) VALUES ('a','p','/p','a','{}',"
                "'UTC','{}','paused',1,1)",
                "schedule-present",
            ),
            (
                "INSERT INTO job (notification_id,id,session_id,kind,status,recovery,"
                "time_created,time_updated) VALUES ('n','j','s','unknown','completed',"
                "'invalid',1,1)",
                "job-kind",
            ),
            ("INSERT INTO kv VALUES ('job.background/x','{}',1,1)", "legacy-jobs"),
            (
                "INSERT INTO session_inbox VALUES ('q','s','user','{}','queue',1,1)",
                "queue-metadata",
            ),
            (
                "INSERT INTO session_v2 (id,time_busy,time_idle) VALUES ('s',2,1)",
                "execution-present",
            ),
            (
                "INSERT INTO session_v2 (id,time_suspended) VALUES ('s',1)",
                "execution-present",
            ),
            (
                "INSERT INTO session_v2 (id,time_compacting) VALUES ('s',1)",
                "execution-present",
            ),
            (
                "INSERT INTO session_v2 (id,resume_attempts) VALUES ('s',1)",
                "execution-present",
            ),
            (
                "INSERT INTO session_v2 (id,resume_attempts) VALUES ('s','invalid')",
                "execution-schema",
            ),
            ("INSERT INTO kv VALUES ('video:x','{}',1,1)", "video-state"),
            ("INSERT INTO kv VALUES ('video-leader','{}',1,1)", "video-state"),
            ("INSERT INTO machine VALUES ('m',NULL,1)", "machine-state"),
            ("ALTER TABLE session_inbox ADD COLUMN future TEXT", "execution-schema"),
            ("ALTER TABLE machine ADD COLUMN future TEXT", "machine-schema"),
            ("ALTER TABLE automation RENAME TO schedule", "schedule-schema"),
        )
        for statement, category in cases:
            with self.subTest(category=category):
                self.create()
                self.update(statement)
                before = self.database.read_bytes()
                with self.assertRaisesRegex(bridge.HistorySourceError, f"^{category}$"):
                    self.check()
                self.assertEqual(self.database.read_bytes(), before)

    def test_r24_plus_admits_done_automation_history_and_refuses_other_rows(self):
        insert = (
            "INSERT INTO automation (id,project_id,directory,name,trigger,tz,action,"
            "status,time_created,time_updated) VALUES (?,'p','/p','a','{}',"
            "'UTC','{}',?,1,1)"
        )
        self.create()
        self.update(insert, ("done_main", "done"))
        with contextlib.closing(sqlite3.connect(self.database)) as writer:
            writer.execute("PRAGMA journal_mode=WAL")
            writer.execute("PRAGMA wal_autocheckpoint=0")
            writer.execute(insert, ("done_wal", "done"))
            writer.commit()
            wal = self.database.with_name(self.database.name + "-wal")
            self.assertTrue(wal.is_file())
            before = (self.database.read_bytes(), wal.read_bytes())
            for version in ("2.4.0", "2.4.1", "2.4.5", "2.5.0", "2.5.1", "2.6.0"):
                for preflight in (True, False):
                    with self.subTest(version=version, preflight=preflight):
                        self.assertIsNone(self.check(version, preflight=preflight))
            self.assertEqual((self.database.read_bytes(), wal.read_bytes()), before)

            # Mixing non-done status (including WAL-only) refuses with schedule-present.
            for status in (
                "active",
                "paused",
                "cancelled",
                "unknown",
                "",
                "DONE",
                b"done",
            ):
                with self.subTest(mixed_status=status):
                    writer.execute("DELETE FROM automation WHERE id = 'mixed'")
                    writer.execute(insert, ("mixed", status))
                    writer.commit()
                    snap = (self.database.read_bytes(), wal.read_bytes())
                    for version in ("2.4.1", "2.5.1", "2.6.0"):
                        for preflight in (True, False):
                            with self.assertRaisesRegex(
                                bridge.HistorySourceError, "^schedule-present$"
                            ):
                                self.check(version, preflight=preflight)
                    self.assertEqual(
                        (self.database.read_bytes(), wal.read_bytes()), snap
                    )
            writer.execute("DELETE FROM automation WHERE id = 'mixed'")
            writer.commit()
            self.assertIsNone(self.check("2.5.1", preflight=False))

        # Audited 2.4.3 disconnect startup path admits done history and refuses others.
        self.create_243()
        self.update(insert, ("done_243", "done"))
        self.inspect_243()
        for status in ("active", "paused", "unknown", ""):
            with self.subTest(audited_243_status=status):
                self.update("DELETE FROM automation WHERE id = 'bad_243'")
                self.update(insert, ("bad_243", status))
                self.assert_243_refused("schedule-present")

        # Crafted NULL and integer storage in automation.status refuse.
        for label, column_type, value in (
            ("null", "TEXT", None),
            ("integer", "INTEGER", 1),
        ):
            with self.subTest(crafted_type=label):
                self.create()
                relaxed = AUTOMATION_SCHEMA.replace(
                    "status TEXT NOT NULL DEFAULT 'active'",
                    f"status {column_type}",
                )
                with (
                    contextlib.closing(sqlite3.connect(self.database)) as connection,
                    connection,
                ):
                    connection.execute("DROP TABLE automation")
                    connection.execute(relaxed)
                    connection.execute(insert, ("done_row", "done"))
                    connection.execute(insert, ("bad_row", value))
                    connection.execute("PRAGMA writable_schema=ON")
                    connection.execute(
                        "UPDATE sqlite_master SET sql = ? WHERE type = 'table' AND name = 'automation'",
                        (AUTOMATION_SCHEMA,),
                    )
                with self.assertRaisesRegex(
                    bridge.HistorySourceError, "^schedule-present$"
                ):
                    self.check("2.5.1", preflight=False)

        # Exceeding MAX_DONE_AUTOMATIONS refuses with schedule-present.
        self.create()
        with (
            contextlib.closing(sqlite3.connect(self.database)) as connection,
            connection,
        ):
            connection.executemany(
                insert,
                [
                    (f"a_{i}", "done")
                    for i in range(history_reader.MAX_DONE_AUTOMATIONS)
                ],
            )
        self.assertIsNone(self.check("2.5.1", preflight=False))
        self.update(insert, (f"a_{history_reader.MAX_DONE_AUTOMATIONS}", "done"))
        with self.assertRaisesRegex(bridge.HistorySourceError, "^schedule-present$"):
            self.check("2.5.1", preflight=False)

    def test_malformed_sidecars_legacy_journal_and_expired_blobs_are_not_opened(self):
        self.create()
        for suffix in ("-wal", "-shm", "-journal"):
            with self.subTest(suffix=suffix):
                sidecar = self.database.with_name(self.database.name + suffix)
                if suffix == "-journal":
                    sidecar.touch()
                else:
                    sidecar.symlink_to(self.database)
                with (
                    patch.object(bridge.sqlite3, "connect") as connect,
                    self.assertRaisesRegex(
                        bridge.HistorySourceError, "^database-unsafe$"
                    ),
                ):
                    self.check()
                connect.assert_not_called()
                sidecar.unlink()
        blobs = self.database.with_name("blobs")
        blobs.mkdir()
        old = blobs / "blob_old"
        old.touch()
        os.utime(old, (1, 1))
        with self.assertRaisesRegex(bridge.HistorySourceError, "^blob-state$"):
            self.check()
        self.assertTrue(old.is_file())
        old.unlink()
        # Valid 2.4.5 64-hex content-addressed blob passes; unknown names/symlinks/subdirs refuse.
        hashed = blobs / ("f" * 64)
        hashed.write_bytes(b"ok")
        self.assertIsNone(self.check("2.4.5"))
        hashed.unlink()
        for label, setup in (
            ("unexpected-file", lambda: (blobs / "stray.bin").write_bytes(b"x")),
            ("subdir", lambda: (blobs / "nested").mkdir(mode=0o700)),
            ("symlink", lambda: (blobs / ("e" * 64)).symlink_to(self.database)),
        ):
            with self.subTest(blob_entry=label):
                setup()
                with self.assertRaisesRegex(bridge.HistorySourceError, "^blob-state$"):
                    self.check("2.4.5")
                for item in list(blobs.iterdir()):
                    if item.is_dir() and not item.is_symlink():
                        item.rmdir()
                    else:
                        item.unlink()

    def test_history_source_database_disables_trusted_schema(self):
        self.create()
        connect = sqlite3.connect
        queries = []

        def observed(*args, **kwargs):
            result = connect(*args, **kwargs)
            result.set_trace_callback(queries.append)
            return result

        with patch.object(bridge.sqlite3, "connect", side_effect=observed):
            self.assertIsNone(self.check("2.4.5"))
        self.assertIn("PRAGMA trusted_schema=OFF", queries)
        self.assertIn("PRAGMA query_only=ON", queries)

    def test_committed_queue_in_wal_is_visible_and_cross_phase_binding_is_enforced(
        self,
    ):
        self.create()
        self.update("INSERT INTO session_v2 (id) VALUES ('ses_x')")
        with contextlib.closing(sqlite3.connect(self.database)) as writer:
            writer.execute("PRAGMA journal_mode=WAL")
            writer.execute("PRAGMA wal_autocheckpoint=0")
            writer.execute(
                "INSERT INTO session_inbox VALUES "
                "('msg_x','ses_x','user','{\"text\":\"synthetic\"}','queue',1,1)"
            )
            writer.commit()
            with self.assertRaisesRegex(bridge.HistorySourceError, "^queued-work$"):
                self.check()
            self.assertEqual(self.check(preflight=True), "queued-work")
        original = bridge._source_stat_identity(self.database.stat())
        self.database.rename(self.database.with_suffix(".old"))
        self.create()
        with self.assertRaisesRegex(bridge.HistorySourceError, "^database-unsafe$"):
            self.check(expected=original)

    @unittest.skipUnless(
        hasattr(sqlite3, "SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE")
        and hasattr(sqlite3.Connection, "setconfig"),
        "fixture requires SQLite no-checkpoint-on-close support",
    )
    def test_detached_snapshot_classifies_work_only_in_committed_wal(self):
        cases = (
            (
                "active-automation",
                "INSERT INTO automation (id,project_id,directory,name,trigger,tz,action,"
                "status,time_created,time_updated) VALUES ('a','p','/p','a','{}',"
                "'UTC','{}','active',1,1)",
                "SELECT status FROM main.automation",
                [("active",)],
                history_reader.Refusal,
                "schedule-present",
            ),
            (
                "paused-automation",
                "INSERT INTO automation (id,project_id,directory,name,trigger,tz,action,"
                "status,time_created,time_updated) VALUES ('a','p','/p','a','{}',"
                "'UTC','{}','paused',1,1)",
                "SELECT status FROM main.automation",
                [("paused",)],
                history_reader.Refusal,
                "schedule-present",
            ),
            (
                "done-automation",
                "INSERT INTO automation (id,project_id,directory,name,trigger,tz,action,"
                "status,time_created,time_updated) VALUES ('a','p','/p','a','{}',"
                "'UTC','{}','done',1,1)",
                "SELECT status FROM main.automation",
                [("done",)],
                None,
                None,
            ),
            (
                "execution-claim",
                "INSERT INTO session_v2 (id,time_busy) VALUES ('ses_claim',3)",
                "SELECT time_busy,time_idle FROM main.session_v2",
                [(3, None)],
                None,
                "execution-present",
            ),
        )
        for name, statement, query, rows, raised, category in cases:
            with (
                self.subTest(work=name),
                tempfile.TemporaryDirectory(dir=self.database.parent) as private,
            ):
                self._check_detached_wal_work(
                    Path(private), statement, query, rows, raised, category
                )

    def _check_detached_wal_work(
        self, private, statement, query, rows, raised, category
    ):
        self.create()
        source = private / "source.db"
        source.write_bytes(self.database.read_bytes())
        suffixes = ("", "-wal", "-shm")

        def file(database, suffix):
            return database.with_name(database.name + suffix)

        def fingerprint():
            return {
                suffix: hashlib.sha256(file(source, suffix).read_bytes()).digest()
                for suffix in suffixes
                if file(source, suffix).exists()
            }

        with contextlib.closing(sqlite3.connect(source)) as writer:
            self.assertEqual(
                writer.execute("PRAGMA journal_mode=WAL").fetchone(), ("wal",)
            )
            self.assertEqual(
                writer.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone(),
                (0, 0, 0),
            )
            original_main = fingerprint()[""]
            writer.setconfig(sqlite3.SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, True)
            self.assertTrue(writer.getconfig(sqlite3.SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE))
            writer.execute("PRAGMA wal_autocheckpoint=0")
            writer.execute(statement)
            writer.commit()

        preserved = fingerprint()
        self.assertEqual(set(preserved), set(suffixes))
        self.assertEqual(preserved[""], original_main)
        self.assertGreater(file(source, "-wal").stat().st_size, 32)
        negative = private / "main-only.db"
        positive = private / "wal-copy.db"
        for copy in (negative, positive):
            copy.write_bytes(source.read_bytes())
        file(positive, "-wal").write_bytes(file(source, "-wal").read_bytes())

        for copy, expected_rows in ((negative, []), (positive, rows)):
            with (
                self.subTest(wal=copy == positive),
                contextlib.closing(
                    sqlite3.connect(copy.as_uri() + "?mode=ro", uri=True, timeout=1)
                ) as snapshot,
            ):
                snapshot.execute("PRAGMA trusted_schema=OFF")
                snapshot.execute("PRAGMA query_only=ON")
                snapshot.execute("BEGIN")
                deadline = time.monotonic() + 5
                snapshot.set_progress_handler(
                    lambda: int(time.monotonic() >= deadline), 1000
                )
                self.assertEqual(snapshot.execute(query).fetchall(), expected_rows)

                def classify():
                    return bridge._history_source_work(
                        snapshot,
                        self.guards,
                        deadline,
                        strict_layout=True,
                        require_transcript_columns=False,
                    )

                if not expected_rows:
                    self.assertIsNone(classify())
                elif raised is None:
                    self.assertEqual(classify(), category)
                else:
                    with self.assertRaises(raised) as refusal:
                        classify()
                    self.assertEqual(refusal.exception.category, category)

                self.assertTrue(snapshot.in_transaction)
        self.assertEqual(fingerprint(), preserved)

    def test_only_known_preflight_disqualifiers_allow_fallback(self):
        self.assertEqual(self.check(preflight=True), "database-missing")
        stray = self.database.with_name(self.database.name + "-wal")
        stray.touch()
        with self.assertRaisesRegex(bridge.HistorySourceError, "^database-unsafe$"):
            self.check(preflight=True)
        stray.unlink()
        self.create()
        self.update(
            "INSERT INTO session_v2 (id,time_busy,time_idle) VALUES ('ses_x',2,1)"
        )
        before = self.database.read_bytes()
        self.assertEqual(self.check(preflight=True), "execution-present")
        with self.assertRaisesRegex(bridge.HistorySourceError, "^execution-present$"):
            self.check()
        self.assertEqual(self.database.read_bytes(), before)

    def test_foreign_jobs_duplicate_or_unrecognized_queue_payloads_do_not_opt_out(self):
        self.create()
        self.update(
            "INSERT INTO job (notification_id,id,session_id,kind,status,recovery,"
            "time_created,time_updated) VALUES ('msg_x','shell_x','ses_foreign',"
            '\'shell\',\'completed\',\'{"kind":"shell","sessionID":"ses_foreign",'
            '"shellID":"shell_x","command":"true"}\',1,1)'
        )
        with self.assertRaisesRegex(bridge.HistorySourceError, "^job-metadata$"):
            self.check(preflight=True)
        self.update("DELETE FROM job")
        self.update("INSERT INTO session_v2 (id) VALUES ('ses_x')")
        for payload in ('{"text":"x","text":"y"}', '{"text":"x","unknown":true}'):
            with self.subTest(payload=payload):
                self.update("DELETE FROM session_inbox")
                self.update(
                    "INSERT INTO session_inbox VALUES "
                    f"('msg_q','ses_x','user','{payload}','queue',1,1)"
                )
                with self.assertRaisesRegex(
                    bridge.HistorySourceError, "^queue-metadata$"
                ):
                    self.check(preflight=True)


class LeaseTests(unittest.TestCase):
    def setUp(self):
        self.box = fake_box()
        self.box.container_project = lambda _: "/synthetic/project"
        self.children = []
        token = service.CONNECTION.set(None)
        self.addCleanup(service.CONNECTION.reset, token)

    def child(self, response=None, **kwargs):
        value = FakeChild(
            json.dumps(
                {"endpoint": ENDPOINT} if response is None else response
            ).encode()
            + b"\n",
            **kwargs,
        )
        self.children.append(value)
        self.addCleanup(value.dispose)
        return value

    def test_exact_read_client_uses_only_bound_engine_and_private_stdin(self):
        data = {**DATA, "opencode_version": "2.4.2", "project": "/synthetic/project"}
        child = self.child()
        token = service.LIFECYCLE_LOCK.set(object())
        self.addCleanup(service.LIFECYCLE_LOCK.reset, token)
        binding = oc_box._QuietSyncBinding(data["container"], (), {"PATH": "/usr/bin"})
        token = oc_box._QUIET_SYNC_BINDING.set(binding)
        self.addCleanup(oc_box._QUIET_SYNC_BINDING.reset, token)
        with (
            patch.object(service.subprocess, "Popen", return_value=child) as start,
            patch.object(
                service.HistorySource,
                "_wait",
                side_effect=lambda timeout: child.wait(timeout=timeout),
            ),
            patch.object(oc_box, "captured_output", new=self.box.captured_output),
            patch.object(
                oc_box,
                "run",
                return_value=SimpleNamespace(returncode=0, stdout="[]", stderr=""),
            ) as run,
            patch.object(oc_box, "exec_command") as ordinary,
            service.history_source(oc_box, data, stopped_source=True) as connection,
        ):
            source = service.quiet_history_source()
            self.assertIsNotNone(source)
            self.assertIs(source.connection, connection)
            with self.assertRaisesRegex(oc_box.BoxError, "Invalid execution target"):
                oc_box.run_v2_history(data, "sessions")
            run.assert_not_called()
            binding.start_verified = True
            oc_box.run_v2_history(data, "sessions")
            command = run.call_args.args[0]
            self.assertEqual(
                command[:8],
                [
                    "podman",
                    "exec",
                    "-i",
                    "--workdir",
                    "/",
                    data["container"],
                    "/usr/bin/env",
                    "-i",
                ],
            )
            self.assertEqual(
                command[-2:], ["quiet-history-sessions", oc_box.CONTAINER_OPENCODE]
            )
            self.assertEqual(
                command[10:15], ["/usr/bin/python3", "-I", "-S", "-B", "-c"]
            )
            self.assertEqual(command.environment, binding.engine_env)
            self.assertNotIn(ENDPOINT["password"], repr(command))
            self.assertNotIn(ENDPOINT["password"], repr(command.environment))
            private = run.call_args.kwargs
            self.assertTrue(private["capture"] and private["private"])
            self.assertEqual(
                json.loads(private["input"]),
                {
                    "directory": data["project"],
                    "endpoint": ENDPOINT,
                },
            )
            ordinary.assert_not_called()
            self.assertEqual(start.call_count, 1)
            self.assertEqual(run.call_count, 1)
            for key in ("id", "container", "home", "project", "opencode_version"):
                with self.subTest(key=key), self.assertRaises(oc_box.BoxError):
                    source.read_command({**data, key: "different"}, "sessions")
            with self.assertRaises(oc_box.BoxError):
                source.read_command(data, "auth")
            changed = service.LIFECYCLE_LOCK.set(object())
            try:
                with self.assertRaises(oc_box.BoxError):
                    source.read_command(data, "sessions")
            finally:
                service.LIFECYCLE_LOCK.reset(changed)
            foreign = service.CONNECTION.set(dict(connection))
            try:
                with self.assertRaises(oc_box.BoxError):
                    source.read_command(data, "sessions")
            finally:
                service.CONNECTION.reset(foreign)
            for value in (None, {**connection, "workspace": "d" * 32}):
                foreign = service.CONNECTION.set(value)
                try:
                    with self.assertRaisesRegex(
                        oc_box.BoxError, "Invalid execution target"
                    ):
                        oc_box.run_v2_history(data, "sessions")
                finally:
                    service.CONNECTION.reset(foreign)
            ordinary.assert_not_called()
            self.assertEqual(run.call_count, 1)
        self.assertIsNone(service.quiet_history_source())
        with self.assertRaises(oc_box.BoxError):
            source.read_command(data, "sessions")

    def test_exact_worker_command_enforces_same_binding_and_lease_guards_as_read_command(
        self,
    ):
        data = {**DATA, "opencode_version": "2.5.0", "project": "/synthetic/project"}
        child = self.child()
        lock_token = service.LIFECYCLE_LOCK.set(object())
        self.addCleanup(service.LIFECYCLE_LOCK.reset, lock_token)
        binding = oc_box._QuietSyncBinding(data["container"], (), {"PATH": "/usr/bin"})
        bind_token = oc_box._QUIET_SYNC_BINDING.set(binding)
        self.addCleanup(oc_box._QUIET_SYNC_BINDING.reset, bind_token)
        with (
            patch.object(service.subprocess, "Popen", return_value=child),
            patch.object(
                service.HistorySource,
                "_wait",
                side_effect=lambda timeout: child.wait(timeout=timeout),
            ),
            patch.object(oc_box, "captured_output", new=self.box.captured_output),
            service.history_source(oc_box, data, stopped_source=True) as connection,
        ):
            source = service.quiet_history_source()
            self.assertIsNotNone(source)
            cmd = source.worker_command(data, "print('ok')")
            self.assertEqual(
                list(cmd),
                [
                    "podman",
                    "exec",
                    "-i",
                    "--workdir",
                    "/",
                    data["container"],
                    "/usr/bin/env",
                    "-i",
                    "PATH=" + history_reader.PATH,
                    "LANG=C.UTF-8",
                    "/usr/bin/python3",
                    "-I",
                    "-S",
                    "-B",
                    "-c",
                    "print('ok')",
                ],
            )
            self.assertEqual(cmd.environment, binding.engine_env)
            self.assertNotIn(ENDPOINT["password"], repr(cmd))
            self.assertNotIn(ENDPOINT["password"], repr(cmd.environment))

            for key in ("id", "container", "home", "project", "opencode_version"):
                with self.subTest(key=key), self.assertRaises(oc_box.BoxError) as err:
                    source.worker_command({**data, key: "different"}, "print(1)")
                self.assertEqual(err.exception.history_source_category, "source")

            for bad_script in ("", None, 123):
                with (
                    self.subTest(bad_script=bad_script),
                    self.assertRaises(oc_box.BoxError) as err,
                ):
                    source.worker_command(data, bad_script)
                self.assertEqual(err.exception.history_source_category, "source")

            changed_lock = service.LIFECYCLE_LOCK.set(object())
            try:
                with self.assertRaises(oc_box.BoxError) as err:
                    source.worker_command(data, "print(1)")
                self.assertEqual(err.exception.history_source_category, "source")
            finally:
                service.LIFECYCLE_LOCK.reset(changed_lock)

            foreign_conn = service.CONNECTION.set(dict(connection))
            try:
                with self.assertRaises(oc_box.BoxError) as err:
                    source.worker_command(data, "print(1)")
                self.assertEqual(err.exception.history_source_category, "source")
            finally:
                service.CONNECTION.reset(foreign_conn)

            with patch.object(source, "_poll", return_value=0):
                with self.assertRaises(oc_box.BoxError) as err:
                    source.worker_command(data, "print(1)")
                self.assertEqual(err.exception.history_source_category, "lease-ended")

            # Non-exact (2.3.0) or non-stopped_source refuses with source.
            non_exact = service.HistorySource(
                oc_box, {**data, "opencode_version": "2.3.0"}, stopped_source=True
            )
            with self.assertRaises(oc_box.BoxError):
                non_exact.worker_command(
                    {**data, "opencode_version": "2.3.0"}, "print(1)"
                )

        # After leaving context, worker_command refuses cleanly.
        with self.assertRaises(oc_box.BoxError):
            source.worker_command(data, "print(1)")

    def test_quiet_read_helper_without_endpoint_never_starts_native(self):
        for action in ("quiet-history-sessions", "quiet-history-export"):
            for payload in (
                {},
                {"endpoint": None},
                {"endpoint": {}},
                {"endpoint": {"password": ENDPOINT["password"]}},
                {"endpoint": {"url": ENDPOINT["url"]}},
            ):
                with (
                    self.subTest(action=action, payload=payload),
                    patch.object(bridge.sys, "stdin", io.StringIO(json.dumps(payload))),
                    patch.object(bridge, "server") as server,
                    self.assertRaisesRegex(bridge.FixedError, bridge.ENDPOINT),
                ):
                    bridge.main([action, self.box.CONTAINER_OPENCODE])
                server.assert_not_called()

    def test_one_unregistered_lease_sets_resets_connection_and_never_mutates_host(self):
        child = self.child()
        before = dict(os.environ)
        cwd = os.getcwd()
        with (
            patch.object(service.subprocess, "Popen", return_value=child) as popen,
            patch.object(service, "socket_path") as socket_path,
        ):
            with service.history_source(self.box, DATA) as connection:
                self.assertEqual(connection["workspace"], DATA["id"])
                self.assertIs(service.live_connection(), connection)
                self.assertIsNone(history_reader.current())
                self.assertIsNone(history_recovery.FENCE.get())
                with service.history_source(self.box, DATA) as same:
                    self.assertIs(same, connection)
                self.assertEqual(popen.call_count, 1)
            socket_path.assert_not_called()
        self.assertIsNone(service.live_connection())
        self.assertEqual(dict(os.environ), before)
        self.assertEqual(os.getcwd(), cwd)
        command = popen.call_args.args[0]
        self.assertEqual(
            command[:6], ["podman", "exec", "-i", "--workdir", "/", DATA["container"]]
        )
        self.assertIn("/usr/bin/env", command)
        self.assertIn("-I", command)
        self.assertIn("-S", command)
        self.assertEqual(command[-2:], ["history-source", self.box.CONTAINER_OPENCODE])
        self.assertNotIn(ENDPOINT["password"], repr(command))
        self.assertNotIn(ENDPOINT["password"], repr(command.environment))
        payload = json.loads(child.stdin.saved)
        self.assertEqual(set(payload), {"guards", "version", "home"})
        self.assertEqual(payload["guards"], Path(history_reader.__file__).read_text())
        self.assertEqual(child.timeouts, [20])
        self.assertTrue(child.stdout.closed)

    def test_existing_owner_foreign_context_reader_fence_and_unsupported_skip_start(
        self,
    ):
        with patch.object(service.subprocess, "Popen") as popen:
            for live in (
                {**ENDPOINT, "workspace": DATA["id"]},
                {"workspace": "foreign"},
            ):
                token = service.CONNECTION.set(live)
                try:
                    with service.history_source(self.box, DATA) as selected:
                        self.assertIs(selected, live)
                finally:
                    service.CONNECTION.reset(token)
            for variable in (history_reader.CURRENT, history_recovery.FENCE):
                token = variable.set(object())
                try:
                    with service.history_source(self.box, DATA) as selected:
                        self.assertIsNone(selected)
                finally:
                    variable.reset(token)
            for version in (None, "1.19.5", "2.2.6", "2.2.7", "2.3.1", "2.3.0+unknown"):
                with self.subTest(version=version):
                    with service.history_source(
                        self.box, {**DATA, "opencode_version": version}
                    ) as selected:
                        self.assertIsNone(selected)
            popen.assert_not_called()

    def test_r24_selection_is_exact_explicit_locked_and_pinned(self):
        data = {**DATA, "opencode_version": "2.4.2"}
        with patch.object(service.subprocess, "Popen") as popen:
            for version in ("2.4.0", "2.4.1", "2.4.2", "2.4.3", "2.4.5", "2.5.0"):
                for stopped in (False, 1):
                    with service.history_source(
                        self.box,
                        {**data, "opencode_version": version},
                        stopped_source=stopped,
                    ) as selected:
                        self.assertIsNone(selected)
            for version in (
                None,
                "1.19.5",
                "2.0.0",
                "2.3.2",
                "2.4.2+modified",
                "2.4.5-rc1",
                "2.5.0+local",
                "2.4.01",
                "3.0.0",
            ):
                with service.history_source(
                    self.box, {**data, "opencode_version": version}, stopped_source=True
                ) as selected:
                    self.assertIsNone(selected)
            with self.assertRaisesRegex(BoxError, "source-not-stopped"):
                with service.history_source(self.box, data, stopped_source=True):
                    self.fail("An unlocked source must not start.")
            token = service.LIFECYCLE_LOCK.set(object())
            try:
                with self.assertRaisesRegex(BoxError, r"\(source\)"):
                    with service.history_source(
                        self.box,
                        {**data, "container": "mutable-name"},
                        stopped_source=True,
                    ):
                        self.fail("A mutable selector must not start.")
                self.box.runtime_safeguard = SimpleNamespace(current=lambda: object())
                with service.history_source(
                    self.box, data, stopped_source=True
                ) as selected:
                    self.assertIsNone(selected)
            finally:
                service.LIFECYCLE_LOCK.reset(token)
            popen.assert_not_called()

    def test_r24_real_bridge_requires_clean_eof_before_lease_or_fallback(self):
        script = """
import sys
control, trailing, status = sys.argv[1:]
sys.stdin.buffer.readline()
print(control, flush=True)
sys.stdin.buffer.read()
if trailing:
    print(trailing, flush=True)
sys.exit(int(status))
"""
        self.box.captured_output = lambda **_: tempfile.TemporaryFile()
        self.box.container_project = lambda _: "/synthetic/project"
        token = service.LIFECYCLE_LOCK.set(object())
        self.addCleanup(service.LIFECYCLE_LOCK.reset, token)
        data = {**DATA, "opencode_version": "2.4.2"}
        for response, trailing, code, expected in (
            ({"endpoint": ENDPOINT}, "", 0, None),
            ({"endpoint": ENDPOINT}, "private-sentinel", 0, "cleanup-failed"),
            ({"fallback": "queued-work"}, "", 0, None),
            ({"fallback": "queued-work"}, "private-sentinel", 0, "cleanup-failed"),
            ({"fallback": "queued-work"}, "", 2, "cleanup-failed"),
            ({"fallback": "schedule-present"}, "", 0, "startup-response"),
            ({"fallback": "push-state"}, "", 0, "startup-response"),
            ({"endpoint": ENDPOINT, "copied": "queue-metadata"}, "", 0, None),
            ({"endpoint": ENDPOINT, "copied": "private"}, "", 0, "startup-response"),
        ):
            with self.subTest(expected=expected):
                command = self.box.ContainerCommand(
                    [
                        sys.executable,
                        "-I",
                        "-S",
                        "-c",
                        script,
                        json.dumps(response),
                        trailing,
                        str(code),
                    ],
                    {"PATH": os.defpath},
                )
                check = (
                    contextlib.nullcontext()
                    if expected is None
                    else self.assertRaisesRegex(BoxError, expected)
                )
                with patch.object(
                    service.HistorySource, "command", return_value=command
                ):
                    with check:
                        with service.history_source(
                            self.box, data, stopped_source=True
                        ) as connection:
                            if "fallback" in response:
                                self.assertIsNone(connection)
                            else:
                                self.assertIsNotNone(connection)
                            self.assertIs(service.live_connection(), connection)
                self.assertIsNone(service.live_connection())
                if expected is not None:
                    self.assertEqual(check.exception.history_source_category, expected)
                    self.assertNotIn("private-sentinel", str(check.exception))

    def test_exact_real_wrapper_startup_cleanup_requires_terminal_evidence(self):
        script = """
import sys
wire, report, status, wait = sys.argv[1:]
sys.stdin.buffer.readline()
if wire:
    sys.stdout.write(wire)
    sys.stdout.flush()
if wire.endswith("\\n") or wait == "True":
    sys.stdin.buffer.read()
if report:
    print(report, file=sys.stderr, end="", flush=True)
sys.exit(int(status))
"""
        self.box.captured_output = oc_box.captured_output
        token = service.LIFECYCLE_LOCK.set(object())
        self.addCleanup(service.LIFECYCLE_LOCK.reset, token)
        data = {**DATA, "opencode_version": "2.4.1"}
        marker = bridge.HISTORY_SOURCE_MARKER
        cleanup = marker + "cleanup-failed\n"
        refusal = marker + "unsupported-version\n"
        fallback = '{"fallback":"queued-work"}\n'
        ready = json.dumps({"endpoint": ENDPOINT}) + "\n"
        cases = (
            ("ready-clean", ready, "", 0, True, None),
            ("ready-failed", ready, cleanup, 2, False, "cleanup-failed"),
            ("fallback-clean", fallback, "", 0, True, None),
            ("fallback-failed", fallback, cleanup, 2, False, "cleanup-failed"),
            ("clean-refusal", "", refusal, 2, True, "unsupported-version"),
            ("unclean-refusal", "", cleanup, 2, False, "cleanup-failed"),
            (
                "contradictory-refusal",
                "",
                cleanup + refusal,
                2,
                False,
                "cleanup-failed",
            ),
            ("wrong-status", "", refusal, 7, False, "cleanup-failed"),
            ("missing-readiness", "", "", 0, True, "startup-failed"),
            (
                "malformed-readiness",
                "{not-json}\n",
                cleanup,
                2,
                False,
                "cleanup-failed",
            ),
            ("malformed-zero", "{not-json}\n", "", 0, True, "startup-failed"),
            ("partial-readiness", "{", refusal, 2, False, "cleanup-failed"),
            ("conflicting-zero", fallback, cleanup, 0, False, "cleanup-failed"),
            ("timeout", "", cleanup, 2, False, "cleanup-failed"),
            ("interrupted", "", cleanup, 2, False, KeyboardInterrupt()),
            ("clean-interruption", "", refusal, 2, True, SystemExit(0)),
        )
        for name, wire, report, status, clean, expected in cases:
            with self.subTest(case=name), contextlib.ExitStack() as stack:
                command = self.box.ContainerCommand(
                    [
                        sys.executable,
                        "-I",
                        "-S",
                        "-c",
                        script,
                        wire,
                        report,
                        str(status),
                        str(name == "timeout"),
                    ],
                    {"PATH": os.defpath},
                )
                stack.enter_context(
                    patch.object(service.HistorySource, "command", return_value=command)
                )
                if name == "timeout":
                    write = service.HistorySource._write
                    real_clock = service.time.monotonic
                    expire = []

                    def send(lease, payload, deadline):
                        write(lease, payload, deadline)
                        expire.append(deadline + 1)

                    stack.enter_context(
                        patch.object(service.HistorySource, "_write", send)
                    )
                    stack.enter_context(
                        patch.object(
                            service,
                            "time",
                            SimpleNamespace(
                                monotonic=lambda: (
                                    expire.pop() if expire else real_clock()
                                )
                            ),
                        )
                    )
                if isinstance(expected, BaseException):
                    write = service.HistorySource._write

                    def interrupted(lease, payload, deadline):
                        write(lease, payload, deadline)
                        raise expected

                    stack.enter_context(
                        patch.object(service.HistorySource, "_write", interrupted)
                    )
                    check = self.assertRaises(type(expected))
                elif expected is not None:
                    check = self.assertRaisesRegex(BoxError, rf"\({expected}\)")
                else:
                    check = contextlib.nullcontext()
                with check:
                    with service.history_source(
                        self.box, data, stopped_source=True
                    ) as connection:
                        if name.startswith("ready-"):
                            self.assertIsNotNone(connection)
                        elif name == "fallback-clean":
                            self.assertIsNone(connection)
                        else:
                            self.fail("An ambiguous startup reached the caller.")
                self.assertIsNone(service.live_connection())
                self.assertIsNone(service.quiet_history_source())
                if isinstance(expected, BaseException):
                    self.assertIs(check.exception, expected)
                    self.assertEqual(
                        getattr(expected, "history_source_cleanup_failed", False),
                        not clean,
                    )
                    if isinstance(expected, SystemExit):
                        self.assertEqual(expected.code, 0)
                elif expected is not None:
                    self.assertEqual(check.exception.history_source_category, expected)
                    self.assertEqual(
                        getattr(
                            check.exception, "history_source_cleanup_failed", False
                        ),
                        expected == "cleanup-failed",
                    )

    def test_only_known_prestartup_fallbacks_allow_original_path(self):
        for category in bridge.HISTORY_SOURCE_FALLBACKS:
            with self.subTest(category=category):
                child = self.child({"fallback": category})
                with patch.object(
                    service.subprocess, "Popen", return_value=child
                ) as popen:
                    with service.history_source(self.box, DATA) as selected:
                        self.assertIsNone(selected)
                        self.assertIsNone(service.live_connection())
                    self.assertEqual(popen.call_count, 1)
                self.assertEqual(child.timeouts, [20])

    def test_invalid_fallback_endpoint_and_duplicate_record_abort_without_replay(self):
        cases = (
            {"fallback": "system-config"},
            {"fallback": "private-sentinel"},
            {
                "endpoint": {
                    "url": "http://example.test:1",
                    "password": ENDPOINT["password"],
                }
            },
            {"endpoint": ENDPOINT, "fallback": "jobs-present"},
            {"endpoint": None},
        )
        for response in cases:
            with self.subTest(response=response):
                child = self.child(response)
                with patch.object(
                    service.subprocess, "Popen", return_value=child
                ) as popen:
                    with self.assertRaises(BoxError) as raised:
                        with service.history_source(self.box, DATA):
                            self.fail("Invalid startup reached caller.")
                    self.assertEqual(popen.call_count, 1)
                self.assertNotIn("private-sentinel", str(raised.exception))
                self.assertIsNone(service.live_connection())
        child = self.child()
        os.write(child.outgoing, b"{}\n")
        with patch.object(service.subprocess, "Popen", return_value=child):
            with self.assertRaises(BoxError):
                with service.history_source(self.box, DATA):
                    pass

    def test_all_base_exceptions_clean_up_and_original_identity_survives_clean_exit(
        self,
    ):
        for original in (RuntimeError("private"), KeyboardInterrupt(), SystemExit(0)):
            with self.subTest(kind=type(original).__name__):
                child = self.child()
                with patch.object(service.subprocess, "Popen", return_value=child):
                    with self.assertRaises(type(original)) as raised:
                        with service.history_source(self.box, DATA):
                            raise original
                self.assertIs(raised.exception, original)
                self.assertTrue(child.stdin.closed)
                self.assertTrue(child.stdout.closed)
                self.assertIsNone(service.live_connection())

    def test_nonzero_forced_or_failed_cleanup_prevents_success_and_resets_context(self):
        for waits in (
            (7,),
            (subprocess.TimeoutExpired("private", 20), 0),
            (
                subprocess.TimeoutExpired("private", 20),
                subprocess.TimeoutExpired("private", 5),
            ),
        ):
            with self.subTest(waits=tuple(type(item).__name__ for item in waits)):
                child = self.child(waits=waits)
                with (
                    patch.object(service.subprocess, "Popen", return_value=child),
                    patch.object(service.os, "killpg") as kill,
                    self.assertRaisesRegex(BoxError, "cleanup-failed"),
                ):
                    with service.history_source(self.box, DATA):
                        pass
                self.assertIsNone(service.live_connection())
                if len(waits) > 1:
                    kill.assert_called_once_with(child.pid, signal.SIGKILL)

    def test_cleanup_failure_preserves_interruption_and_bad_startup_is_not_replayed(
        self,
    ):
        for original in (KeyboardInterrupt(), SystemExit(0), SystemExit(7)):
            with self.subTest(kind=type(original).__name__):
                child = self.child(waits=(7,))
                with patch.object(service.subprocess, "Popen", return_value=child):
                    with self.assertRaises(type(original)) as raised:
                        with service.history_source(self.box, DATA):
                            raise original
                self.assertIs(raised.exception, original)
                self.assertTrue(original.history_source_cleanup_failed)
                self.assertIsNone(service.live_connection())
        child = self.child(status=2)
        with patch.object(service.subprocess, "Popen", return_value=child) as popen:
            with self.assertRaisesRegex(BoxError, "startup-failed"):
                with service.history_source(self.box, DATA):
                    self.fail("Failed startup reached caller.")
            self.assertEqual(popen.call_count, 1)

    def test_startup_interrupt_identity_survives_clean_or_failed_owned_cleanup(self):
        for original, waits in (
            (KeyboardInterrupt(), ()),
            (SystemExit(0), ()),
            (KeyboardInterrupt(), (7,)),
            (SystemExit(0), (7,)),
        ):
            with self.subTest(kind=type(original).__name__, waits=waits):
                child = self.child(waits=waits)
                with (
                    patch.object(service.subprocess, "Popen", return_value=child),
                    patch.object(service.HistorySource, "_write", side_effect=original),
                ):
                    with self.assertRaises(type(original)) as raised:
                        with service.history_source(self.box, DATA):
                            self.fail("Interrupted startup reached caller.")
                self.assertIs(raised.exception, original)
                self.assertTrue(child.stdout.closed)
                self.assertTrue(child.stdin.closed)
                self.assertIsNone(service.live_connection())

    def test_wait_interrupt_identity_survives_bounded_kill_and_reap_matrix(self):
        for original in (KeyboardInterrupt(), SystemExit(0), SystemExit(7)):
            for outcome in (0, 7, subprocess.TimeoutExpired("synthetic", 5)):
                with self.subTest(
                    kind=type(original).__name__, outcome=type(outcome).__name__
                ):
                    child = self.child(waits=(original, outcome))
                    with (
                        patch.object(service.subprocess, "Popen", return_value=child),
                        patch.object(service.os, "killpg") as kill,
                    ):
                        with self.assertRaises(type(original)) as raised:
                            with service.history_source(self.box, DATA):
                                pass
                    self.assertIs(raised.exception, original)
                    self.assertTrue(original.history_source_cleanup_failed)
                    self.assertEqual(child.timeouts, [20, 5])
                    kill.assert_called_once_with(child.pid, signal.SIGKILL)
                    self.assertTrue(child.stdin.closed)
                    self.assertTrue(child.stdout.closed)
                    self.assertIsNone(service.live_connection())

    def test_first_interruption_wins_over_a_cleanup_interruption_in_enter_or_exit(self):
        for startup in (True, False):
            for original in (KeyboardInterrupt(), SystemExit(7)):
                with self.subTest(startup=startup, kind=type(original).__name__):
                    child = self.child(waits=(KeyboardInterrupt(), 0))
                    with (
                        patch.object(service.subprocess, "Popen", return_value=child),
                        patch.object(service.os, "killpg"),
                        contextlib.ExitStack() as stack,
                    ):
                        if startup:
                            stack.enter_context(
                                patch.object(
                                    service.HistorySource,
                                    "_write",
                                    side_effect=original,
                                )
                            )
                        with self.assertRaises(type(original)) as raised:
                            with service.history_source(self.box, DATA):
                                raise original
                    self.assertIs(raised.exception, original)
                    self.assertTrue(child.stdin.closed)
                    self.assertTrue(child.stdout.closed)
                    self.assertIsNone(service.live_connection())

    def test_unexpected_noninterrupt_wait_failure_is_not_success(self):
        child = self.child(waits=(RuntimeError("private-sentinel"), 0))
        with (
            patch.object(service.subprocess, "Popen", return_value=child),
            patch.object(service.os, "killpg") as kill,
            self.assertRaisesRegex(
                BoxError,
                "^Private history source lease failed "
                r"\(cleanup-failed\)\.$",
            ) as raised,
        ):
            with service.history_source(self.box, DATA):
                pass
        self.assertNotIn("private-sentinel", str(raised.exception))
        kill.assert_called_once_with(child.pid, signal.SIGKILL)
        self.assertEqual(child.timeouts, [20, 5])
        self.assertIsNone(service.live_connection())

    def test_exit_observation_error_still_reaps_and_clears_connection(self):
        child = self.child()
        lease = service.HistorySource(self.box, DATA)
        with patch.object(service.subprocess, "Popen", return_value=child):
            lease.__enter__()
            with (
                patch.object(
                    service.select,
                    "select",
                    side_effect=OSError("fixed-observation-error"),
                ),
                self.assertRaisesRegex(OSError, "fixed-observation-error"),
            ):
                lease.__exit__(None, None, None)
        self.assertTrue(child.stdin.closed)
        self.assertTrue(child.stdout.closed)
        self.assertIsNone(service.live_connection())

    def test_oversized_and_timed_out_startup_are_bounded_and_do_not_replay(self):
        with (
            patch.object(service.subprocess, "Popen") as popen,
            patch.object(bridge, "HISTORY_SOURCE_MAX_PAYLOAD", 4),
            self.assertRaisesRegex(BoxError, "payload"),
        ):
            with service.history_source(self.box, DATA):
                pass
        popen.assert_not_called()
        child = self.child()
        with (
            patch.object(service.subprocess, "Popen", return_value=child) as popen,
            patch.object(service.HistorySource, "_write"),
            patch.object(service.time, "monotonic", side_effect=(100, 161)),
            self.assertRaisesRegex(BoxError, "startup-timeout"),
        ):
            with service.history_source(self.box, DATA):
                pass
        self.assertEqual(popen.call_count, 1)
        self.assertEqual(child.timeouts, [20])

    def test_invalid_resource_metadata_and_reentry_never_start(self):
        with patch.object(service.subprocess, "Popen") as popen:
            for changes in (
                {"id": "../private"},
                {"container": "--private"},
                {"home": "relative"},
                {"home": "/home/../private"},
            ):
                with self.subTest(changes=changes):
                    with self.assertRaisesRegex(BoxError, "source"):
                        with service.history_source(self.box, {**DATA, **changes}):
                            pass
            popen.assert_not_called()
        child = self.child()
        lease = service.HistorySource(self.box, DATA)
        with patch.object(service.subprocess, "Popen", return_value=child) as popen:
            with lease:
                pass
            with self.assertRaisesRegex(BoxError, "reuse"):
                lease.__enter__()
            self.assertEqual(popen.call_count, 1)


class FlatImportTests(unittest.TestCase):
    def test_real_subprocess_exit_status_after_verified_or_failed_cleanup(self):
        script = r"""
import json, sys
from pathlib import Path
from unittest.mock import patch
sys.path[:0] = [str(Path(sys.argv[1])/"src"), str(Path(sys.argv[1])/"tests")]
from test_history_reader import FakeChild, fake_box, ENDPOINT
from oc_box import workspace_service as service
value = None if sys.argv[2] == "none" else int(sys.argv[2])
failed = sys.argv[3] == "failed"
wait_interrupt = sys.argv[4] == "wait"
waits = (SystemExit(value), 0) if wait_interrupt else ((7,) if failed else ())
child = FakeChild(json.dumps({"endpoint":ENDPOINT}).encode()+b"\n", waits=waits)
data = {"id":"b"*32,"container":"c"*64,"home":"/home/example","opencode_version":"2.3.0"}
try:
    with patch.object(service.subprocess,"Popen",return_value=child), \
         patch.object(service.os,"killpg"):
        with service.history_source(fake_box(), data):
            if not wait_interrupt:
                raise SystemExit(value)
finally:
    child.dispose()
"""
        source = Path(service.__file__).resolve().parents[2]
        for code in ("none", "0", "7"):
            for failed in (False, True):
                with self.subTest(code=code, failed=failed):
                    result = subprocess.run(
                        [
                            sys.executable,
                            "-I",
                            "-S",
                            "-B",
                            "-c",
                            script,
                            str(source),
                            code,
                            "failed" if failed else "clean",
                            "body",
                        ],
                        env={"PATH": os.defpath, "LANG": "C.UTF-8"},
                        capture_output=True,
                        timeout=20,
                    )
                    expected = 7 if code == "7" else (1 if failed else 0)
                    self.assertEqual(result.returncode, expected)
            result = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-S",
                    "-B",
                    "-c",
                    script,
                    str(source),
                    code,
                    "failed",
                    "wait",
                ],
                env={"PATH": os.defpath, "LANG": "C.UTF-8"},
                capture_output=True,
                timeout=20,
            )
            self.assertEqual(result.returncode, 7 if code == "7" else 1)

    def test_actual_flat_modules_run_source_lifecycle_in_isolated_subprocess(self):
        """Exercise every new import site without the oc_box package existing."""
        script = r"""
import contextlib, io, json, os, sys, tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
sys.path.insert(0, sys.argv[1])
import workspace_service as service
import history_reader, history_recovery, opencode_v2_io as bridge
assert service.__package__ == ""
assert "oc_box" not in sys.modules
assert Path(service.__file__).parent == Path(sys.argv[1])
class BoxError(RuntimeError):
    pass
class Command(list):
    def __init__(self, arguments, environment):
        super().__init__(arguments)
        self.environment = environment
class Child:
    def __init__(self):
        incoming, self.outgoing = os.pipe()
        self.stdout = os.fdopen(incoming, "rb", buffering=0)
        self.stdin = tempfile.TemporaryFile()
        self.status = None
        self.timeouts = []
        endpoint = {"url":"http://127.0.0.1:23456",
                    "password":"synthetic_" + "x" * 32}
        os.write(self.outgoing, json.dumps({"endpoint":endpoint}).encode() + b"\n")
    def poll(self):
        return self.status
    def wait(self, *, timeout):
        self.timeouts.append(timeout)
        self.status = 0
        if self.outgoing is not None:
            os.close(self.outgoing)
            self.outgoing = None
        return 0
@contextlib.contextmanager
def capture(*, private):
    assert private
    with io.BytesIO() as output:
        yield output
box = SimpleNamespace(
    BoxError=BoxError, ContainerCommand=Command, PACKAGE=Path(sys.argv[1]),
    CONTAINER_OPENCODE="/synthetic/native", captured_output=capture,
    maintenance_host_env=lambda: {"PATH":"/usr/bin"},
)
data = {"id":"b"*32, "container":"c"*64, "home":"/home/example",
        "opencode_version":"2.3.0"}
probe = service.HistorySource(box, data)
probe.command()
probe.error_file = io.BytesIO((bridge.HISTORY_SOURCE_MARKER+"system-config\n").encode())
assert probe._category() == "system-config"
probe.error_file.close()
child = Child()
with patch.object(service.subprocess, "Popen", return_value=child) as popen:
    with service.history_source(box, data) as connection:
        assert connection["workspace"] == data["id"]
        assert service.live_connection() is connection
        with service.history_source(box, data) as nested:
            assert nested is connection
    assert popen.call_count == 1
assert service.live_connection() is None
assert child.timeouts == [20]
assert child.stdout.closed and child.stdin.closed
with patch.object(service.subprocess, "Popen") as popen:
    with service.history_source(box, {**data,"opencode_version":"2.2.6"}) as result:
        assert result is None
    popen.assert_not_called()
assert "oc_box" not in sys.modules
print("flat-history-source-ok")
"""
        with tempfile.TemporaryDirectory(prefix="history-source-flat-") as temporary:
            root = Path(temporary)
            for name in (
                "workspace_service.py",
                "history_reader.py",
                "history_recovery.py",
                "lifecycle_output.py",
                "native_runtime_guard.py",
                "runtime_slot.py",
                "host_file_open_policy.py",
                "host_environment.py",
                "startup_output.py",
                "workspace_control.py",
                "opencode_v2_io.py",
                "web_named_native_profile.py",
            ):
                (root / name).write_bytes(
                    (Path(service.__file__).parent / name).read_bytes()
                )
            result = subprocess.run(
                [sys.executable, "-I", "-S", "-B", "-c", script, str(root)],
                env={"PATH": os.defpath, "HOME": str(root), "LANG": "C.UTF-8"},
                cwd=root,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=20,
            )
        self.assertEqual(
            result.returncode, 0, "Isolated flat lifecycle failed: " + result.stderr
        )
        self.assertEqual(result.stdout.strip(), "flat-history-source-ok")


class DeadlineTests(unittest.TestCase):
    def test_exact_native_source_disables_redirects_for_all_requests(self):
        class Native(FakeChild):
            @property
            def returncode(self):
                return self.status

        child = Native(json.dumps({"url": ENDPOINT["url"]}).encode() + b"\n")
        self.addCleanup(child.dispose)
        request = Mock(return_value={"data": {"status": "completed"}})
        exit_info = {}
        with (
            patch.object(bridge.subprocess, "Popen", return_value=child),
            patch.object(bridge, "endpoint_request", return_value=request) as endpoint,
            patch.object(
                bridge,
                "_wait_exact_child",
                side_effect=lambda proc, timeout: proc.wait(timeout=timeout),
            ),
            bridge.server(
                "synthetic-native",
                exact_history_source=True,
                exit_info=exit_info,
            ) as source,
        ):
            self.assertIs(source, request)
            self.assertTrue(source.alive())
        self.assertEqual(endpoint.call_args.args[0]["url"], ENDPOINT["url"])
        self.assertEqual(endpoint.call_args.kwargs, {"no_redirect": True})
        self.assertEqual(exit_info, {"code": 0, "forced": False})

    def test_near_deadline_migration_or_prepublication_failure_gets_full_reap_budget(
        self,
    ):
        for stage in ("migration", "prepublication"):
            with self.subTest(stage=stage):
                clock = [0.0]

                class Native(FakeChild):
                    @property
                    def returncode(self):
                        return self.status

                    def wait(self, *, timeout):
                        if not self.timeouts:
                            self.timeouts.append(timeout)
                            clock[0] = 50.0  # Old startup deadline expires here.
                            raise subprocess.TimeoutExpired("synthetic-native", timeout)
                        return super().wait(timeout=timeout)

                child = Native(json.dumps({"url": ENDPOINT["url"]}).encode() + b"\n")
                self.addCleanup(child.dispose)
                calls = []

                def request(method, route, *, deadline):
                    calls.append(deadline)
                    clock[0] = 44.999
                    if stage == "migration":
                        raise bridge.HistorySourceError("activity")
                    return {"data": {"status": "completed"}}

                exit_info = {}
                with (
                    patch.object(bridge.subprocess, "Popen", return_value=child),
                    patch.object(bridge, "endpoint_request", return_value=request),
                    patch.object(
                        bridge.time, "monotonic", side_effect=lambda: clock[0]
                    ),
                    patch.object(bridge.os, "killpg") as kill,
                    patch.object(bridge.signal, "setitimer") as alarm,
                    self.assertRaisesRegex(bridge.HistorySourceError, "activity"),
                ):
                    with bridge.server(
                        "synthetic-native", startup_deadline=45, exit_info=exit_info
                    ):
                        raise bridge.HistorySourceError("activity")
                self.assertEqual(calls, [45])
                self.assertEqual(child.timeouts, [5, 5])
                self.assertEqual(exit_info, {"code": 0, "forced": True})
                kill.assert_called_once_with(child.pid, signal.SIGKILL)
                alarm.assert_not_called()
                self.assertTrue(child.stdout.closed)
                self.assertTrue(child.stdin.closed)

    def test_http_budget_covers_body_and_closes_connection_after_deadline(self):
        clock = [0.0]
        connection = Mock()

        class Response:
            status = 200
            closed = False

            def __enter__(self):
                return self

            def __exit__(self, *_):
                self.closed = True

            def isclosed(self):
                return self.closed

            def read1(self, maximum):
                self.assert_maximum = maximum
                if clock[0] == 0:
                    clock[0] = 44
                    return b"{}"
                clock[0] = 45.01
                self.closed = True
                return b""

        connection.getresponse.return_value = Response()
        with (
            patch.object(bridge, "HTTPConnection", return_value=connection),
            patch.object(bridge.time, "monotonic", side_effect=lambda: clock[0]),
            self.assertRaisesRegex(bridge.FixedError, bridge.NOT_READY),
        ):
            bridge.endpoint_request(ENDPOINT)("GET", "/api/info", deadline=45)
        connection.close.assert_called_once()
        self.assertIn(unittest.mock.call(1), connection.sock.settimeout.call_args_list)

    def test_expired_startup_never_spawns_native(self):
        with (
            patch.object(bridge.time, "monotonic", return_value=45),
            patch.object(bridge.subprocess, "Popen") as popen,
            self.assertRaises(bridge.FixedError),
        ):
            with bridge.server("synthetic-native", startup_deadline=45):
                self.fail("Expired startup entered native lease.")
        popen.assert_not_called()


class RemoteTests(unittest.TestCase):
    def run_remote(self, *, before=None, after=None, exit_info=None, version="2.3.0"):
        settings = {"guards": "PUBLIC_GUARDS", "version": "2.3.0", "home": DATA["home"]}
        inputs = SimpleNamespace(
            buffer=io.BytesIO(json.dumps(settings).encode() + b"\n")
        )
        output = io.StringIO()
        events = []
        request = Mock(
            side_effect=lambda method, route, **kwargs: {
                "data": {} if route == "/api/session/active" else []
            }
        )
        request.endpoint = ENDPOINT
        request.alive.return_value = True

        @contextlib.contextmanager
        def server(binary, *, exit_info, startup_deadline):
            events.append("server")
            self.assertEqual(binary, "synthetic-native")
            self.assertNotIn("PRIVATE_SECRET", os.environ)
            self.assertEqual(os.environ["OPENCODE_DB"], "oc-box-v2.db")
            self.assertEqual(
                os.environ["XDG_DATA_HOME"], DATA["home"] + "/.local/share"
            )
            policy = json.loads(os.environ["OPENCODE_CONFIG_CONTENT"])
            self.assertIs(policy["warming"], False)
            self.assertEqual(
                {rule["action"] for rule in policy["policies"]},
                {"provider.use", "plugin.use", "tool.use"},
            )
            try:
                yield request
            finally:
                events.append("reaped")
                exit_info.update(self.exit_result)

        def execute(source, namespace):
            self.assertEqual(source, "PUBLIC_GUARDS")
            namespace.update(
                {
                    "_remote_environment": history_reader._remote_environment,
                    "_check_version": history_reader._check_version,
                    "Refusal": history_reader.Refusal,
                }
            )

        outcomes = iter((before, after, None))

        def guard(*_, **kwargs):
            events.append("guard")
            value = next(outcomes)
            if isinstance(value, BaseException):
                raise value
            return value

        self.exit_result = exit_info or {"code": 0, "forced": False}
        with (
            patch.dict(os.environ, {"PRIVATE_SECRET": "private-sentinel"}, clear=True),
            patch.object(bridge.sys, "stdin", inputs),
            patch.object(
                bridge,
                "_history_source_payload",
                return_value=json.dumps(settings).encode() + b"\n",
            ),
            patch.object(bridge.sys, "stdout", output),
            patch.object(bridge, "require_control_pipe", return_value=17),
            patch.object(
                bridge,
                "write_control_record",
                side_effect=lambda fd, value: output.write(json.dumps(value) + "\n"),
            ),
            patch.object(bridge.os, "chdir"),
            patch.object(bridge.os, "read", return_value=b""),
            patch.object(bridge.select, "select", return_value=([inputs], [], [])),
            patch.object(bridge.signal, "signal"),
            patch.object(bridge.signal, "setitimer") as timer,
            patch.object(bridge, "exec", side_effect=execute, create=True),
            patch.object(bridge, "history_source_database", side_effect=guard),
            patch.object(
                bridge.subprocess,
                "run",
                return_value=SimpleNamespace(returncode=0, stdout=version),
            ),
            patch.object(bridge, "server", side_effect=server),
        ):
            bridge.history_source_lease("synthetic-native")
        return events, output, request, timer

    def test_guard_precedes_startup_empty_discovery_roots_and_no_cleanup_alarms(self):
        events, output, request, timer = self.run_remote()
        self.assertEqual(events, ["guard", "server", "guard", "guard", "reaped"])
        self.assertEqual(json.loads(output.getvalue()), {"endpoint": ENDPOINT})
        self.assertEqual(request.call_count, 4)
        timer.assert_not_called()

    def test_known_incompatible_metadata_falls_back_before_any_native_service(self):
        for category in bridge.HISTORY_SOURCE_FALLBACKS:
            with self.subTest(category=category):
                events, output, request, _ = self.run_remote(before=category)
                self.assertEqual(events, ["guard"])
                self.assertEqual(json.loads(output.getvalue()), {"fallback": category})
                request.assert_not_called()

    def test_unsafe_startup_changed_version_or_poststart_work_never_falls_back(self):
        for options, category in (
            ({"before": bridge.HistorySourceError("system-config")}, "system-config"),
            ({"version": "2.3.1"}, "unsupported-version"),
            ({"after": "jobs-present"}, "activity"),
        ):
            with self.subTest(options=tuple(options)):
                with self.assertRaisesRegex(bridge.HistorySourceError, category):
                    self.run_remote(**options)

    def test_abnormal_native_cleanup_cannot_succeed(self):
        for result in ({"code": 1, "forced": False}, {"code": 0, "forced": True}):
            with self.subTest(result=result):
                with self.assertRaisesRegex(
                    bridge.HistorySourceError, "cleanup-failed"
                ):
                    self.run_remote(exit_info=result)

    def test_activity_shape_and_nonempty_jobs_are_fatal_not_recovery(self):
        for response in (
            None,
            {},
            {"data": None},
            {"data": ["private"]},
            {"data": {"private": {"type": "running"}}},
        ):
            with self.subTest(response=response):
                with self.assertRaisesRegex(bridge.HistorySourceError, "^activity$"):
                    bridge.history_source_quiet(Mock(return_value=response))

    def test_payload_is_bounded_and_rejected_before_public_code_or_native(self):
        cases = (
            b"",
            b"{}",
            b"{}\n",
            json.dumps(
                {"guards": "PUBLIC", "version": "2.3.1", "home": DATA["home"]}
            ).encode()
            + b"\n",
            json.dumps(
                {"guards": "PUBLIC", "version": "2.3.0", "home": "/home/../private"}
            ).encode()
            + b"\n",
        )
        for payload in cases:
            with self.subTest(size=len(payload)):
                inputs = SimpleNamespace(buffer=io.BytesIO(payload))
                with (
                    patch.object(bridge.sys, "stdin", inputs),
                    patch.object(
                        bridge, "_history_source_payload", return_value=payload
                    ),
                    patch.object(bridge.signal, "signal"),
                    patch.object(bridge.signal, "setitimer"),
                    patch.object(bridge, "exec", create=True) as execute,
                    patch.object(bridge.subprocess, "run") as native,
                    self.assertRaises(bridge.HistorySourceError),
                ):
                    bridge.history_source_lease("synthetic-native")
                execute.assert_not_called()
                native.assert_not_called()


class CopiedSourceTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.home = Path(temporary.name) / "home"
        self.root = Path(temporary.name) / "root"
        self.data = self.home / ".local/share/opencode"
        self.data.mkdir(parents=True)
        self.root.mkdir()
        self.database = self.data / "oc-box-v2.db"
        rows = (
            "CREATE TABLE session_v2 (id TEXT, time_suspended INTEGER,"
            " time_compacting INTEGER, time_busy INTEGER, resume_attempts INTEGER);"
            "INSERT INTO session_v2 VALUES ('ses_a',1,2,3,4);"
            "CREATE TABLE session_message (id TEXT);"
            "INSERT INTO session_message VALUES ('msg_kept');"
            "CREATE TABLE kv (key TEXT);"
            "INSERT INTO kv VALUES ('video:queued'),('video-leader'),('push:device:x'),"
            "('workspace.idle:x'),('job.background/x'),('kept:setting');"
            "CREATE TABLE project (id TEXT, worktree TEXT, sandboxes TEXT);"
            "INSERT INTO project VALUES ('p','/elsewhere','[\"/elsewhere/sandbox\"]');"
        )
        for table in history_reader._COPY_CLEARED_TABLES:
            rows += f"CREATE TABLE {table} (id TEXT); INSERT INTO {table} VALUES ('x');"
        with contextlib.closing(sqlite3.connect(self.database)) as store:
            store.executescript(rows)
        os.chmod(self.database, 0o600)

    def copy(self, deadline=None):
        return history_reader.copy_history_source(
            str(self.home), self.root, deadline or time.monotonic() + 30
        )

    def rows(self, database, query):
        with contextlib.closing(sqlite3.connect(database)) as store:
            return [row for row in store.execute(query)]

    def test_copy_keeps_history_and_drops_anything_a_server_would_act_on(self):
        blobs = self.data / "blobs"
        blobs.mkdir()
        (blobs / "blob_old").write_bytes(b"attachment")
        os.utime(blobs / "blob_old", (1, 1))
        before = hashlib.sha256(self.database.read_bytes()).hexdigest()
        stale = self.root.parent / "oc-box-history-left/copy"
        stale.mkdir(parents=True)
        (stale / "secret").write_text("left by a killed helper")

        data_home = self.copy()

        self.assertFalse(stale.exists())

        copy = data_home / "opencode/oc-box-v2.db"
        for table in history_reader._COPY_CLEARED_TABLES:
            self.assertEqual(self.rows(copy, f"SELECT * FROM {table}"), [], table)
        self.assertEqual(self.rows(copy, "SELECT key FROM kv"), [("kept:setting",)])
        self.assertEqual(
            self.rows(copy, "SELECT * FROM session_v2"),
            [("ses_a", None, None, None, 0)],
        )
        self.assertEqual(
            self.rows(copy, "SELECT id FROM session_message"), [("msg_kept",)]
        )
        self.assertEqual(self.rows(copy, "SELECT sandboxes FROM project"), [("[]",)])
        self.assertEqual(copy.stat().st_mode & 0o777, 0o600)
        copied = data_home / "opencode/blobs/blob_old"
        self.assertEqual(copied.read_bytes(), b"attachment")
        self.assertGreater(copied.stat().st_mtime, 1)
        self.assertEqual(
            hashlib.sha256(self.database.read_bytes()).hexdigest(), before
        )

    def test_copy_applies_the_store_checks_an_earlier_refusal_may_have_skipped(self):
        outside = self.home.parent / "outside"
        outside.mkdir()
        other = outside / "other.db"
        other.write_bytes(self.database.read_bytes())
        other.chmod(0o600)
        kept = self.database.read_bytes()
        sidecar = self.database.with_name(self.database.name + "-wal")
        journal = self.database.with_name(self.database.name + "-journal")
        link = self.data.parent / "linked-database"

        def replace_database():
            self.database.unlink()
            self.database.symlink_to(other)

        for name, spoil, category in (
            ("database link", replace_database, "database-unsafe"),
            ("sidecar link", lambda: sidecar.symlink_to(other), "database-unsafe"),
            ("journal", lambda: journal.write_bytes(b""), "database-unsafe"),
            ("group write", lambda: self.database.chmod(0o620), "database-unsafe"),
            ("hard link", lambda: link.hardlink_to(self.database), "database-unsafe"),
            (
                "blobs link",
                lambda: (self.data / "blobs").symlink_to(outside),
                "blob-state",
            ),
        ):
            with self.subTest(name=name):
                spoil()
                self.root = self.root.parent / name.replace(" ", "-")
                self.root.mkdir()
                with (
                    # A group that others are in.
                    patch.object(history_reader, "_group_is_own", return_value=False),
                    self.assertRaisesRegex(history_reader.Refusal, category),
                ):
                    self.copy()
                for path in (sidecar, journal, link, self.data / "blobs"):
                    path.unlink(missing_ok=True)
                self.database.unlink()
                self.database.write_bytes(kept)
                self.database.chmod(0o600)

    def test_copy_refuses_without_space_time_or_a_readable_store(self):
        full = SimpleNamespace(free=0)
        with (
            patch.object(history_reader.shutil, "disk_usage", return_value=full),
            self.assertRaisesRegex(history_reader.Refusal, "copy-space"),
        ):
            self.copy()
        self.root = self.root / "late"
        with self.assertRaisesRegex(history_reader.Refusal, "deadline"):
            self.copy(deadline=time.monotonic() - 1)
        (self.data / "blobs").mkdir()
        (self.data / "blobs/blob_link").symlink_to(self.database)
        self.root = self.root / "linked"
        with self.assertRaisesRegex(history_reader.Refusal, "blob-state"):
            self.copy()
        (self.data / "blobs/blob_link").unlink()
        self.database.write_bytes(b"not a database" * 200)
        self.root = self.root / "damaged"
        with self.assertRaisesRegex(history_reader.Refusal, "database-invalid"):
            self.copy()


    def test_system_policy_refuses_a_copy_even_after_an_earlier_refusal(self):
        source = tempfile.TemporaryDirectory()
        self.addCleanup(source.cleanup)
        payload = {
            "guards": "PINNED_GUARDS",
            "version": "2.6.7",
            "home": source.name,
            "project": "/synthetic/project",
        }

        def refuse(category):
            def check(*_args):
                raise history_reader.Refusal(category)

            return check

        def guards(code, namespace):
            # The registration check refuses before the store checks ever run.
            namespace.update(
                _check_24_host_service=refuse("host-service-state"),
                _check_system_config=refuse("system-config"),
                Refusal=history_reader.Refusal,
            )

        with (
            patch.dict(os.environ, {}, clear=True),
            patch.object(
                bridge,
                "_history_source_payload",
                return_value=json.dumps(payload).encode() + b"\n",
            ),
            patch.object(bridge, "exec", side_effect=guards, create=True),
            patch.object(bridge, "require_control_pipe", return_value=17),
            patch.object(bridge.os, "chdir"),
            patch.object(bridge, "server") as native,
        ):
            with self.assertRaisesRegex(bridge.HistorySourceError, "^system-config$"):
                bridge.history_source_lease("/synthetic/opencode")
        native.assert_not_called()

    def test_only_store_refusals_may_be_answered_with_a_copy(self):
        for category in (
            "system-config",
            "database-unsafe",
            "database-missing",
            "unsupported-version",
            "identity",
            "cleanup-failed",
            "activity",
        ):
            self.assertNotIn(category, bridge.HISTORY_COPY_CATEGORIES)
        self.assertLessEqual(
            bridge.HISTORY_COPY_CATEGORIES, bridge.HISTORY_SOURCE_ERRORS
        )

    def test_copy_failure_is_reported_only_when_native_gave_up_by_itself(self):
        for name, native_exited, published, expected in (
            ("native exited", True, [], "queued-work"),
            ("left running", False, [], "cleanup-failed"),
            ("after publishing", True, [True], "cleanup-failed"),
        ):
            error = bridge.HistorySourceError("cleanup-failed")
            error.native_exited = native_exited
            with (
                self.subTest(name=name),
                self.assertRaises(bridge.HistorySourceError) as raised,
            ):
                with bridge._unopenable_copy("queued-work", published):
                    raise error
            self.assertEqual(raised.exception.category, expected)


class GuardedPurgeSourceTests(unittest.TestCase):
    def test_a_plain_history_read_admits_the_workspace_config_project(self):
        source = tempfile.TemporaryDirectory()
        self.addCleanup(source.cleanup)
        binary = str(Path(source.name) / "opencode")
        Path(binary).touch(mode=0o700, exist_ok=False)
        payload = {
            "guards": "PINNED_GUARDS",
            "version": "2.6.7",
            "home": DATA["home"],
            "project": "/synthetic/project",
        }
        seen = []

        def guard(*args, **kwargs):
            seen.append((kwargs.get("project"), kwargs.get("config_project")))
            raise bridge.HistorySourceError("system-config")

        def guards(code, namespace):
            namespace.update(
                _check_24_host_service=lambda *_: None,
                Refusal=history_reader.Refusal,
            )

        with (
            patch.dict(os.environ, {}, clear=True),
            patch.object(
                bridge,
                "_history_source_payload",
                return_value=json.dumps(payload).encode() + b"\n",
            ),
            patch.object(bridge, "exec", side_effect=guards, create=True),
            patch.object(bridge, "history_source_database", side_effect=guard),
            patch.object(bridge, "require_control_pipe", return_value=17),
            patch.object(bridge.os, "chdir"),
            patch.object(bridge.signal, "signal"),
            patch.object(bridge.signal, "setitimer"),
        ):
            with self.assertRaisesRegex(bridge.HistorySourceError, "^system-config$"):
                bridge.history_source_lease(binary)
        self.assertEqual(
            seen, [("/synthetic/project", DATA["home"] + "/.config/opencode")]
        )

    def test_sealed_wrapper_hands_its_verified_descriptor_to_purge_worker(self):
        # Enter the real worker and stop at its version check. Only the
        # unrelated database and discovery environment are synthetic.
        driver = """
import errno, os, runpy, sys

main = runpy.run_path(sys.argv[1])["main"]
worker = main.__globals__
worker["history_source_database"] = lambda *args, **kwargs: None
binary = sys.argv[3]
inherited = None
if binary.startswith(f"/proc/{os.getpid()}/fd/"):
    inherited = int(binary.rsplit("/", 1)[1])
    assert os.get_inheritable(inherited)
try:
    main(sys.argv[2:])
except worker["HistorySourceError"] as error:
    if inherited is not None:
        try:
            os.fstat(inherited)
        except OSError as closed:
            assert closed.errno == errno.EBADF
        else:
            raise AssertionError(f"{error.category}: wrapper descriptor not closed")
    print(error.category)
else:
    raise AssertionError("The inert version probe must not start a native service")
"""
        guards = """
import contextlib, os, sys

class Refusal(Exception):
    pass

def _check_24_host_service(deadline):
    pass

def _remote_environment(home, *, version):
    return contextlib.nullcontext((home, {"HOME": home, "PATH": "/usr/bin:/bin"}))

def _check_version(output, version):
    assert output.strip() != version  # The inert ELF is not OpenCode.
    prefix = f"/proc/{os.getpid()}/fd/"
    assert sys.argv[3].startswith(prefix)
    fd = int(sys.argv[3][len(prefix):])
    assert not os.get_inheritable(fd)  # The same descriptor is still pinned.
    raise Refusal()
"""
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            prefix = root / "runtime"
            target = prefix / "lib/node_modules/@opencode/cli/bin/opencode.exe"
            target.parent.mkdir(parents=True)
            elf = Path("/usr/bin/true").read_bytes()
            target.write_bytes(elf)
            target.chmod(0o700)
            alias = prefix / "bin/opencode"
            alias.parent.mkdir()
            alias.symlink_to("../lib/node_modules/@opencode/cli/bin/opencode.exe")
            digest = hashlib.sha256(elf).hexdigest()
            worker = root / "worker.py"
            worker.write_text(
                guarded_discard._history_worker_source(oc_box.PACKAGE), encoding="utf-8"
            )
            arguments = [
                *runtime_safeguard.SYSTEM_HELPER,
                "-c",
                driver,
                str(worker),
                "guarded-purge-history",
                str(alias),
            ]
            wrong = "0" * 64
            with patch.object(runtime_safeguard, "PREFIX", str(prefix)):
                bound = runtime_safeguard.bound_command(arguments, digest)
                wrong_wrapper = runtime_safeguard.bound_command(arguments, wrong)

            with target.open("rb") as foreign:
                foreign_path = f"/proc/{os.getpid()}/fd/{foreign.fileno()}"
                for label, command, expected_digest, outcome in (
                    ("verified", bound, digest, (0, "unsupported-version\n")),
                    ("wrong worker digest", bound, wrong, (0, "identity\n")),
                    ("wrong wrapper digest", wrong_wrapper, digest, (126, "")),
                    (
                        "another process",
                        [*arguments[:-1], foreign_path],
                        digest,
                        (0, "identity\n"),
                    ),
                ):
                    with self.subTest(case=label):
                        request = {
                            "guards": guards,
                            "version": "2.4.1",
                            "home": str(root),
                            "digest": expected_digest,
                            "directory": str(root),
                            "action": "export",
                            "session": "ses_synthetic",
                        }
                        result = subprocess.run(
                            command,
                            input=json.dumps(request) + "\n",
                            env={"HOME": str(root), "PATH": "/usr/bin:/bin"},
                            cwd=root,
                            text=True,
                            capture_output=True,
                            timeout=15,
                        )
                        self.assertEqual(
                            (result.returncode, result.stdout), outcome, result.stderr
                        )
                        self.assertEqual(result.stderr, "")

    def test_one_shot_never_publishes_endpoints_or_replies_before_verified_cleanup(
        self,
    ):
        # Pinning and execution are mocked, but the worker still stats the
        # path. Use a private file instead of the CI interpreter's permissions.
        source = tempfile.TemporaryDirectory()
        self.addCleanup(source.cleanup)
        binary = str(Path(source.name) / "opencode")
        Path(binary).touch(mode=0o700, exist_ok=False)
        settings = {
            "guards": "PINNED_GUARDS",
            "version": "2.4.1",
            "home": DATA["home"],
            "digest": "a" * 64,
            "directory": "/synthetic/project",
            "action": "sessions",
            "session": None,
        }
        for mode, reason in (
            ("success", None),
            ("unknown", "payload"),
            ("queued", "queued-work"),
            ("cleanup", "cleanup-failed"),
            ("late-revert", bridge.PURGE_REVERT),
            ("reaped-revert", bridge.PURGE_REVERT),
            ("invalid-metadata", bridge.PURGE_METADATA_SCHEMA),
            ("late-metadata", bridge.PURGE_METADATA_CHANGED),
            ("late-transcript", bridge.PURGE_TRANSCRIPT_CHANGED),
        ):
            with self.subTest(mode=mode):
                payload = {
                    **settings,
                    "version": "2.3.2" if mode == "unknown" else settings["version"],
                }
                events, output, request = [], io.StringIO(), Mock()

                def guard(*args, **kwargs):
                    self.assertEqual(kwargs.get("project"), settings["directory"])
                    events.append("metadata")
                    if mode == "queued":
                        return "queued-work"
                    kwargs["purge_inventory"](database)
                    return None

                def stage():
                    database.execute(
                        "UPDATE session_v2 SET revert = ?",
                        (json.dumps({"messageID": "msg_synthetic", "files": []}),),
                    )

                def guards(code, namespace):
                    self.assertEqual(code, "PINNED_GUARDS")
                    namespace.update(
                        _check_version=history_reader._check_version,
                        _check_capability_version=history_reader._check_capability_version,
                        _check_24_host_service=lambda *args: events.append("service"),
                        Refusal=history_reader.Refusal,
                    )

                @contextlib.contextmanager
                def server(
                    selected, *, exit_info, startup_deadline, exact_history_source
                ):
                    self.assertTrue(exact_history_source)
                    self.assertEqual(selected, binary)
                    events.append("service-start")
                    try:
                        yield request
                    finally:
                        self.assertEqual(output.getvalue(), "")
                        events.append("service-reaped")
                        exit_info.update(code=0, forced=mode == "cleanup")
                        if mode == "reaped-revert":
                            stage()

                def read_inventory(
                    selected, directory, expected, deadline, *, transcripts
                ):
                    self.assertIs(selected, request)
                    self.assertEqual(directory, settings["directory"])
                    self.assertEqual(expected, {"sessynthetic": EMPTY_METADATA})
                    self.assertEqual(
                        transcripts, {"sessynthetic": empty_transcript("sessynthetic")}
                    )
                    events.append("inventory")
                    if mode == "late-revert":
                        stage()
                    if mode == "late-metadata":
                        database.execute(
                            "UPDATE session_v2 SET metadata=?",
                            (json.dumps({"new": 1}),),
                        )
                    if mode == "late-transcript":
                        database.execute(
                            "INSERT INTO session_message VALUES "
                            "('msg_late','sessynthetic','user',1,1,1,?)",
                            (
                                json.dumps(
                                    {"time": {"created": 1}, "text": "synthetic input"}
                                ),
                            ),
                        )
                    return {
                        "scope": bridge.PURGE_INVENTORY_SCOPE,
                        "sessions": [
                            {
                                "id": "sessynthetic",
                                "metadataDigest": EMPTY_METADATA,
                                "transcriptDigest": empty_transcript("sessynthetic"),
                            }
                        ],
                    }

                with (
                    contextlib.closing(sqlite3.connect(":memory:")) as database,
                    patch.dict(os.environ, {}, clear=True),
                    patch.object(bridge.sys, "stdout", output),
                    patch.object(
                        bridge,
                        "_history_source_payload",
                        return_value=json.dumps(payload).encode() + b"\n",
                    ),
                    patch.object(bridge, "exec", side_effect=guards, create=True),
                    patch.object(
                        bridge,
                        "require_control_pipe",
                        side_effect=AssertionError("not a lease"),
                    ),
                    patch.object(
                        bridge,
                        "write_control_record",
                        side_effect=AssertionError("no endpoint"),
                    ),
                    patch.object(bridge, "history_source_database", side_effect=guard),
                    patch.object(
                        bridge,
                        "_purge_home_scope",
                        side_effect=lambda *args: events.append("home-scope"),
                    ),
                    patch.object(
                        bridge,
                        "_pinned_history_source_binary",
                        return_value=contextlib.nullcontext((binary, lambda: None)),
                    ) as pin,
                    patch.object(
                        bridge,
                        "_history_source_environment",
                        return_value=contextlib.nullcontext(
                            ("/", {}, "/synthetic/scratch")
                        ),
                    ),
                    patch.object(bridge.os, "chdir"),
                    patch.object(
                        bridge.subprocess,
                        "run",
                        return_value=SimpleNamespace(returncode=0, stdout="2.4.1"),
                    ),
                    patch.object(
                        bridge,
                        "_history_source_24_identity",
                        side_effect=lambda *args: events.append("identity"),
                    ),
                    patch.object(
                        bridge,
                        "history_source_quiet",
                        side_effect=lambda *args, **kwargs: events.append("quiet"),
                    ),
                    patch.object(bridge, "server", side_effect=server),
                    patch.object(
                        bridge, "_purge_session_inventory", side_effect=read_inventory
                    ),
                ):
                    database.execute(PURGE_SESSION_SCHEMA)
                    for schema in PURGE_TRANSCRIPT_SCHEMAS:
                        database.execute(schema)
                    database.execute(
                        "INSERT INTO session_v2 VALUES ('sessynthetic', ?, NULL, ?)",
                        (
                            settings["directory"],
                            "[]" if mode == "invalid-metadata" else None,
                        ),
                    )
                    if reason is None:
                        bridge.history_source_lease(binary, purge_read=True)
                    elif reason in (
                        bridge.PURGE_REVERT,
                        bridge.PURGE_METADATA_SCHEMA,
                        bridge.PURGE_METADATA_CHANGED,
                        bridge.PURGE_TRANSCRIPT_CHANGED,
                    ):
                        with self.assertRaises(bridge.FixedError) as error:
                            bridge.history_source_lease(binary, purge_read=True)
                        self.assertEqual(str(error.exception), reason)
                    else:
                        with self.assertRaisesRegex(bridge.HistorySourceError, reason):
                            bridge.history_source_lease(binary, purge_read=True)
                if mode == "unknown":
                    self.assertEqual(events, [])
                    pin.assert_not_called()
                elif mode == "queued":
                    self.assertNotIn("service-start", events)
                elif mode == "invalid-metadata":
                    self.assertEqual(events, ["home-scope", "service", "metadata"])
                    pin.assert_not_called()
                else:
                    self.assertEqual(
                        events,
                        [
                            "home-scope",
                            "service",
                            "metadata",
                            "metadata",
                            "service-start",
                            "identity",
                            "quiet",
                            "metadata",
                            "inventory",
                            "identity",
                            "quiet",
                            "metadata",
                            "service-reaped",
                        ]
                        + (["metadata"] if mode in ("success", "reaped-revert") else [])
                        + (["home-scope"] if mode == "success" else []),
                    )
                    self.assertEqual(
                        pin.call_args.args[:2], (binary, settings["digest"])
                    )
                self.assertEqual(
                    output.getvalue(),
                    json.dumps(
                        {
                            "scope": bridge.PURGE_INVENTORY_SCOPE,
                            "sessions": [
                                {
                                    "id": "sessynthetic",
                                    "metadataDigest": EMPTY_METADATA,
                                    "transcriptDigest": empty_transcript(
                                        "sessynthetic"
                                    ),
                                }
                            ],
                        },
                        separators=(",", ":"),
                    )
                    + "\n"
                    if mode == "success"
                    else "",
                )

    def test_purge_read_admits_canonical_2x_capabilities_and_rejects_prereleases(self):
        source = tempfile.TemporaryDirectory()
        self.addCleanup(source.cleanup)
        binary = str(Path(source.name) / "opencode")
        Path(binary).touch(mode=0o700, exist_ok=False)
        base = {
            "guards": "PINNED_GUARDS",
            "home": DATA["home"],
            "digest": "a" * 64,
            "directory": "/synthetic/project",
            "action": "sessions",
            "session": None,
        }
        for release in ("2.4.0", "2.4.1", "2.4.2", "2.4.3", "2.4.5", "2.5.0"):
            with self.subTest(admitted=release):
                payload = {**base, "version": release}
                output, seen_projects = io.StringIO(), []

                def guard(*args, **kwargs):
                    seen_projects.append(kwargs.get("project"))
                    self.assertEqual(
                        kwargs.get("config_project"),
                        DATA["home"] + "/.config/opencode",
                    )
                    kwargs["purge_inventory"](database)
                    return None

                def guards(code, namespace):
                    namespace.update(
                        _check_version=history_reader._check_version,
                        _check_capability_version=history_reader._check_capability_version,
                        _check_24_host_service=lambda *_: None,
                        Refusal=history_reader.Refusal,
                    )

                @contextlib.contextmanager
                def server(
                    selected, *, exit_info, startup_deadline, exact_history_source
                ):
                    try:
                        yield Mock()
                    finally:
                        exit_info.update(code=0, forced=False)

                with (
                    contextlib.closing(sqlite3.connect(":memory:")) as database,
                    patch.dict(os.environ, {}, clear=True),
                    patch.object(bridge.sys, "stdout", output),
                    patch.object(
                        bridge,
                        "_history_source_payload",
                        return_value=json.dumps(payload).encode() + b"\n",
                    ),
                    patch.object(bridge, "exec", side_effect=guards, create=True),
                    patch.object(bridge, "history_source_database", side_effect=guard),
                    patch.object(bridge, "_purge_home_scope"),
                    patch.object(
                        bridge,
                        "_pinned_history_source_binary",
                        return_value=contextlib.nullcontext((binary, lambda: None)),
                    ),
                    patch.object(
                        bridge,
                        "_history_source_environment",
                        return_value=contextlib.nullcontext(
                            ("/", {}, "/synthetic/scratch")
                        ),
                    ),
                    patch.object(bridge.os, "chdir"),
                    patch.object(
                        bridge.subprocess,
                        "run",
                        return_value=SimpleNamespace(returncode=0, stdout=release),
                    ),
                    patch.object(bridge, "_history_source_24_identity"),
                    patch.object(bridge, "history_source_quiet"),
                    patch.object(bridge, "server", side_effect=server),
                    patch.object(
                        bridge,
                        "_purge_session_inventory",
                        return_value={
                            "scope": bridge.PURGE_INVENTORY_SCOPE,
                            "sessions": [],
                        },
                    ),
                ):
                    database.execute(PURGE_SESSION_SCHEMA)
                    for schema in PURGE_TRANSCRIPT_SCHEMAS:
                        database.execute(schema)
                    bridge.history_source_lease(binary, purge_read=True)
                self.assertEqual(seen_projects, [base["directory"]] * 5)
                self.assertEqual(
                    json.loads(output.getvalue()),
                    {"scope": bridge.PURGE_INVENTORY_SCOPE, "sessions": []},
                )
        for rejected in (
            "1.19.5",
            "2.0.0",
            "2.3.0",
            "2.4.5-rc1",
            "2.5.0+local",
            "2.4.01",
        ):
            with self.subTest(rejected=rejected):
                payload = {**base, "version": rejected}
                with (
                    patch.object(
                        bridge,
                        "_history_source_payload",
                        return_value=json.dumps(payload).encode() + b"\n",
                    ),
                    patch.object(bridge, "_pinned_history_source_binary") as pin,
                    self.assertRaisesRegex(bridge.HistorySourceError, "^payload$"),
                ):
                    bridge.history_source_lease(binary, purge_read=True)
                pin.assert_not_called()


if __name__ == "__main__":
    unittest.main()
