"""Tests for Phase F.3 cryptographic DB-hash Quit sync pre-filter and fast-path optimizations."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import http.server
import json
import os
from pathlib import Path
import socketserver
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from oc_box import (
    history_reader,
    history_recovery,
    host_archive_service,
    live_history_sync as lhs,
    oc_box as box,
    opencode_v2_io,
    runtime_safeguard,
    workspace_control,
    workspace_service,
)


_STOCK_OPENCODE = Path("/opt/oc-box/runtime/bin/opencode")


def _create_v2_schema(
    conn: sqlite3.Connection,
    *,
    include_optional: bool = True,
    blob_v2_has_session_id: bool = True,
    part_pk: bool = True,
):
    conn.execute(
        """
        CREATE TABLE session_v2 (
            id TEXT PRIMARY KEY,
            directory TEXT NOT NULL,
            title TEXT,
            version TEXT NOT NULL,
            metadata,
            time_created INTEGER NOT NULL,
            time_updated INTEGER NOT NULL,
            time_archived INTEGER,
            parent_id TEXT
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE session_message (
            id TEXT PRIMARY KEY,
            session_id TEXT NOT NULL,
            type TEXT NOT NULL,
            seq INTEGER NOT NULL,
            time_created INTEGER NOT NULL,
            time_updated INTEGER NOT NULL,
            data TEXT NOT NULL
        )
        """
    )
    pk_clause = ", PRIMARY KEY (message_id, ordinal)" if part_pk else ""
    conn.execute(
        f"""
        CREATE TABLE session_part (
            message_id TEXT NOT NULL,
            session_id TEXT NOT NULL,
            ordinal INTEGER NOT NULL,
            type TEXT NOT NULL,
            data TEXT NOT NULL{pk_clause}
        )
        """
    )
    if include_optional:
        if blob_v2_has_session_id:
            conn.execute(
                """
                CREATE TABLE blob_v2 (
                    id TEXT PRIMARY KEY,
                    session_id TEXT,
                    hash TEXT NOT NULL
                )
                """
            )
        else:
            conn.execute(
                """
                CREATE TABLE blob_v2 (
                    id TEXT PRIMARY KEY,
                    hash TEXT NOT NULL
                )
                """
            )
        conn.execute(
            """
            CREATE TABLE blob_ref (
                session_id TEXT NOT NULL,
                message_id TEXT NOT NULL,
                hash TEXT NOT NULL,
                seq INTEGER NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE session_inbox (
                id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                payload TEXT NOT NULL
            )
            """
        )
    conn.commit()


def _insert_session(
    conn: sqlite3.Connection,
    sid: str,
    directory: str,
    *,
    title: str = "Session",
    updated: int = 1000,
    messages: list[tuple[str, str, int, str]] | None = None,
    parts: list[tuple[str, str, int, str, str]] | None = None,
):
    conn.execute(
        "INSERT INTO session_v2 "
        "(id, directory, title, version, metadata, time_created, time_updated, time_archived, parent_id) "
        "VALUES (?, ?, ?, '2.5.1', NULL, 100, ?, NULL, NULL)",
        (sid, directory, title, updated),
    )
    if messages is None:
        messages = [(f"msg_{sid}_1", "user", 1, json.dumps({"text": f"hello {sid}"}))]
    for mid, mtype, seq, data_json in messages:
        conn.execute(
            "INSERT INTO session_message "
            "(id, session_id, type, seq, time_created, time_updated, data) "
            "VALUES (?, ?, ?, ?, 100, ?, ?)",
            (mid, sid, mtype, seq, updated, data_json),
        )
    if parts is None:
        parts = [(messages[0][0], sid, 0, "text", json.dumps({"text": f"part {sid}"}))]
    for pmid, psid, ordinal, ptype, pdata in parts:
        conn.execute(
            "INSERT INTO session_part (message_id, session_id, ordinal, type, data) "
            "VALUES (?, ?, ?, ?, ?)",
            (pmid, psid, ordinal, ptype, pdata),
        )
    conn.commit()


class _SqliteBackedServer:
    """Loopback V2 HTTP server reading live sessions/messages/parts from a SQLite DB."""

    def __init__(self, directory: str, db_path: Path):
        self.directory = directory
        self.db_path = Path(db_path)
        self.password = "s" * 48
        self.auth_header = "Basic " + base64.b64encode(
            ("opencode:" + self.password).encode()
        ).decode("ascii")
        self.lock = threading.Lock()
        self.requests: list[str] = []
        self.active: dict = {}
        self.jobs: list = []
        self.extra_inventory_fields: dict[str, dict] = {}
        self.interrupted_sids: set[str] = set()
        self._server = self._build()
        self.port = self._server.server_address[1]
        self.endpoint = {
            "url": f"http://127.0.0.1:{self.port}",
            "password": self.password,
        }
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.02},
            daemon=True,
        )
        self._thread.start()

    def _query_sessions(self):
        conn = sqlite3.connect(str(self.db_path))
        try:
            rows = conn.execute(
                "SELECT id, directory, title, time_created, time_updated, time_archived, parent_id "
                "FROM session_v2 ORDER BY id ASC"
            ).fetchall()
            out = []
            for sid, directory, title, created, updated, archived, parent_id in rows:
                item = {
                    "id": sid,
                    "location": {"directory": directory},
                    "title": title,
                    "time": {
                        "created": created,
                        "updated": updated,
                        "archived": archived,
                        "idle": updated,
                    },
                }
                if parent_id is not None:
                    item["parentID"] = parent_id
                extra = self.extra_inventory_fields.get(sid)
                if extra:
                    item.update(extra)
                out.append(item)
            return out
        finally:
            conn.close()

    def _query_session_and_messages(self, sid: str):
        conn = sqlite3.connect(str(self.db_path))
        try:
            row = conn.execute(
                "SELECT id, directory, title, time_created, time_updated, time_archived, parent_id "
                "FROM session_v2 WHERE id = ?",
                (sid,),
            ).fetchone()
            if row is None:
                return None, None, None
            sid, directory, title, created, updated, archived, parent_id = row
            info = {
                "id": sid,
                "location": {"directory": directory},
                "title": title,
                "time": {
                    "created": created,
                    "updated": updated,
                    "archived": archived,
                    "idle": updated,
                },
            }
            if parent_id is not None:
                info["parentID"] = parent_id
            mrows = conn.execute(
                "SELECT id, type, seq, time_created, time_updated, data "
                "FROM session_message WHERE session_id = ? ORDER BY seq ASC, id ASC",
                (sid,),
            ).fetchall()
            prows = conn.execute(
                "SELECT message_id, ordinal, type, data "
                "FROM session_part WHERE session_id = ? ORDER BY message_id ASC, ordinal ASC",
                (sid,),
            ).fetchall()
            parts_by_msg: dict[str, list[dict]] = {}
            for pmid, ordinal, ptype, pdata in prows:
                parts_by_msg.setdefault(pmid, []).append(
                    {
                        "id": f"prt_{pmid}_{ordinal}",
                        "type": ptype,
                        "ordinal": ordinal,
                        "data": json.loads(pdata),
                    }
                )
            api_messages = []
            export_messages = []
            for mid, mtype, seq, mcreated, mupdated, mdata in mrows:
                parsed = json.loads(mdata)
                msg_obj = {
                    "id": mid,
                    "type": mtype,
                    "seq": seq,
                    "time": {
                        "created": mcreated,
                        "updated": mupdated,
                        "completed": mupdated,
                    },
                    "content": parsed,
                    "parts": parts_by_msg.get(mid, []),
                }
                api_messages.append(msg_obj)
                export_messages.append(msg_obj)
            if sid in self.interrupted_sids:
                # An interrupted unfinished assistant message BEFORE a completed message
                # causes native export to omit it (omitted=1) while /message includes it.
                unfinished = {
                    "id": f"msg_{sid}_omitted",
                    "type": "assistant",
                    "seq": 0,
                    "time": {"created": created, "updated": updated, "completed": None},
                    "content": {"text": "interrupted"},
                    "parts": [],
                }
                api_messages.insert(0, unfinished)
            return info, api_messages, export_messages
        finally:
            conn.close()

    def _build(self):
        srv = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                return

            def _send(self, code: int, payload: dict):
                body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "keep-alive")
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                if self.headers.get("Authorization") != srv.auth_header:
                    self._send(401, {"error": "unauthorized"})
                    return
                with srv.lock:
                    srv.requests.append(self.path)
                if self.path == "/api/project":
                    self._send(200, [])
                    return
                if self.path.startswith("/api/session?"):
                    items = srv._query_sessions()
                    self._send(200, {"data": items, "cursor": {"next": None}})
                    return
                if self.path == "/api/session/active":
                    with srv.lock:
                        active = dict(srv.active)
                    self._send(200, {"data": active})
                    return
                if self.path == "/api/experimental/job":
                    with srv.lock:
                        jobs = list(srv.jobs)
                    self._send(200, {"data": jobs})
                    return
                if self.path.startswith("/api/session/") and "/message" in self.path:
                    sid = self.path.split("/api/session/", 1)[1].split("/message", 1)[0]
                    info, api_msgs, _ = srv._query_session_and_messages(sid)
                    if info is None:
                        self._send(404, {"error": "not-found"})
                        return
                    self._send(200, {"data": api_msgs, "cursor": {"next": None}})
                    return
                if self.path.startswith(
                    "/api/experimental/session/"
                ) and self.path.endswith("/export"):
                    sid = self.path.split("/api/experimental/session/", 1)[1].rsplit(
                        "/export", 1
                    )[0]
                    info, _, exp_msgs = srv._query_session_and_messages(sid)
                    if info is None:
                        self._send(404, {"error": "not-found"})
                        return
                    self._send(200, {"data": {"info": info, "messages": exp_msgs}})
                    return
                self._send(404, {"error": "unknown"})

        class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
            allow_reuse_address = True
            daemon_threads = True

        return Server(("127.0.0.1", 0), Handler)

    def export_requests(self) -> list[str]:
        with self.lock:
            return [
                p for p in self.requests if p.endswith("/export") or "/message" in p
            ]

    def clear_requests(self):
        with self.lock:
            self.requests.clear()

    def close(self):
        self._server.shutdown()
        self._server.server_close()


class DbSessionHashesWorkerTests(unittest.TestCase):
    """Real SQLite + real LiveExportWorker tests for cryptographic db_session_hashes."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="oc-dbhash-")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.project = self.root / "project"
        self.project.mkdir(mode=0o700)
        self.db_path = self.root / "oc-box-v2.db"
        self.conn = sqlite3.connect(str(self.db_path))
        self.addCleanup(self.conn.close)
        _create_v2_schema(self.conn)
        self.srv = _SqliteBackedServer(str(self.project), self.db_path)
        self.addCleanup(self.srv.close)

    def _query_hashes(self, db_path=None):
        with lhs.LiveExportWorker(
            self.srv.endpoint,
            str(self.project),
            local=True,
            version="2.5.1",
            db_path=str(self.db_path if db_path is None else db_path),
        ) as worker:
            return worker.db_session_hashes()

    def test_blob_ref_v2_tracks_shared_media_and_requires_verifiable_bytes(self):
        _insert_session(self.conn, "ses_media", str(self.project))
        _insert_session(self.conn, "ses_other", str(self.project))
        self.conn.executescript("""
            ALTER TABLE blob_v2 ADD COLUMN bytes INTEGER;
            CREATE TABLE blob_ref_v2 (
                session_id TEXT NOT NULL, message_id TEXT NOT NULL,
                blob_id TEXT NOT NULL, seq INTEGER NOT NULL,
                PRIMARY KEY (session_id, message_id, blob_id)
            );
            CREATE TABLE session_asset (session_id TEXT REFERENCES session_v2(id));
        """)
        media = b"synthetic media"
        digest = hashlib.sha256(media).hexdigest()
        blobs = self.root / "blobs"
        blobs.mkdir()
        content = blobs / digest
        content.write_bytes(media)
        self.conn.execute(
            "INSERT INTO blob_v2 VALUES ('blob_test', NULL, ?, ?)", (digest, len(media))
        )
        self.conn.commit()
        before = self._query_hashes()["hashes"]
        self.conn.execute(
            "INSERT INTO blob_ref_v2 VALUES ('ses_media', 'msg_ses_media_1', 'blob_test', 1)"
        )
        self.conn.commit()
        after = self._query_hashes()["hashes"]
        self.assertNotEqual(before["ses_media"], after["ses_media"])
        self.assertEqual(before["ses_other"], after["ses_other"])
        self.conn.execute("INSERT INTO session_asset VALUES ('ses_media')")
        self.conn.commit()
        self.assertEqual(self._query_hashes()["hashes"], after)
        content.write_bytes(b"!" + media[1:])
        result = self._query_hashes()
        self.assertEqual(result["ineligible"], ["ses_media"])
        self.assertEqual(result["hashes"], {"ses_other": before["ses_other"]})

    def test_one_bit_mutations_in_all_three_tables_and_type_changes_invalidate_hash(
        self,
    ):
        _insert_session(
            self.conn, "ses_alpha", str(self.project), title="Alpha", updated=500
        )
        _insert_session(
            self.conn, "ses_beta", str(self.project), title="Beta", updated=500
        )

        base = self._query_hashes()
        self.assertTrue(base["ok"])
        self.assertTrue(base["available"])
        self.assertEqual(set(base["hashes"]), {"ses_alpha", "ses_beta"})
        self.assertEqual(base["ineligible"], [])
        h_alpha_0 = base["hashes"]["ses_alpha"]
        h_beta_0 = base["hashes"]["ses_beta"]

        # 1. 1-bit change in session_v2.title with UNCHANGED time_updated!
        self.conn.execute(
            "UPDATE session_v2 SET title = 'Alphb' WHERE id = 'ses_alpha'"
        )
        self.conn.commit()
        r1 = self._query_hashes()
        self.assertNotEqual(r1["hashes"]["ses_alpha"], h_alpha_0)
        self.assertEqual(r1["hashes"]["ses_beta"], h_beta_0)
        h_alpha_1 = r1["hashes"]["ses_alpha"]

        # 2. 1-bit change in session_message.data with UNCHANGED time_updated!
        self.conn.execute(
            "UPDATE session_message SET data = ? WHERE session_id = 'ses_alpha'",
            (json.dumps({"text": "hellp ses_alpha"}),),
        )
        self.conn.commit()
        r2 = self._query_hashes()
        self.assertNotEqual(r2["hashes"]["ses_alpha"], h_alpha_1)
        self.assertEqual(r2["hashes"]["ses_beta"], h_beta_0)
        h_alpha_2 = r2["hashes"]["ses_alpha"]

        # 3. 1-bit change in session_part.data with UNCHANGED time_updated!
        self.conn.execute(
            "UPDATE session_part SET data = ? WHERE session_id = 'ses_alpha'",
            (json.dumps({"text": "paru ses_alpha"}),),
        )
        self.conn.commit()
        r3 = self._query_hashes()
        self.assertNotEqual(r3["hashes"]["ses_alpha"], h_alpha_2)
        self.assertEqual(r3["hashes"]["ses_beta"], h_beta_0)

        # 4. SQLite storage class / type changes (NULL vs int 1 vs float 1.0 vs text '1' vs blob b'1')!
        seen = set()
        for val in (None, 1, 1.0, "1", b"1"):
            self.conn.execute(
                "UPDATE session_v2 SET metadata = ? WHERE id = 'ses_alpha'", (val,)
            )
            self.conn.commit()
            seen.add(self._query_hashes()["hashes"]["ses_alpha"])
        self.assertEqual(len(seen), 5)

    def test_wal_mode_reads_uncheckpointed_writes_without_writing_db(self):
        self.conn.execute("PRAGMA journal_mode=WAL")
        _insert_session(
            self.conn, "ses_wal", str(self.project), title="Initial", updated=200
        )
        r1 = self._query_hashes()
        self.assertTrue(r1["available"])
        self.assertIn("ses_wal", r1["hashes"])

        # Keep an active writer connection open so writes sit in -wal!
        self.conn.execute("UPDATE session_v2 SET title = 'InWal' WHERE id = 'ses_wal'")
        self.conn.commit()
        r2 = self._query_hashes()
        self.assertTrue(r2["available"])
        self.assertNotEqual(r2["hashes"]["ses_wal"], r1["hashes"]["ses_wal"])

    def test_blobs_inbox_orphans_cross_session_and_duplicate_parts_fail_closed(self):
        _insert_session(self.conn, "ses_clean", str(self.project), title="Clean")
        _insert_session(self.conn, "ses_blob", str(self.project), title="HasBlob")
        _insert_session(self.conn, "ses_ref", str(self.project), title="HasRef")
        _insert_session(self.conn, "ses_inbox", str(self.project), title="HasInbox")
        _insert_session(self.conn, "ses_orphan", str(self.project), title="HasOrphan")
        _insert_session(self.conn, "ses_cross_a", str(self.project), title="CrossA")
        _insert_session(self.conn, "ses_cross_b", str(self.project), title="CrossB")
        _insert_session(
            self.conn, "ses_ref_orphan", str(self.project), title="RefOrphan"
        )
        _insert_session(
            self.conn, "ses_ref_cross_a", str(self.project), title="RefCrossA"
        )
        _insert_session(
            self.conn, "ses_ref_cross_b", str(self.project), title="RefCrossB"
        )

        # Valid blob_v2 and valid blob_ref (matching msg_ses_ref_1) MUST stay ELIGIBLE!
        self.conn.execute(
            "INSERT INTO blob_v2 (id, session_id, hash) VALUES ('b1', 'ses_blob', 'h1')"
        )
        self.conn.execute(
            "INSERT INTO blob_ref (session_id, message_id, hash, seq) "
            "VALUES ('ses_ref', 'msg_ses_ref_1', 'h2', 1)"
        )
        # session_inbox MUST still mark session ineligible!
        self.conn.execute(
            "INSERT INTO session_inbox (id, session_id, payload) "
            "VALUES ('in1', 'ses_inbox', '{}')"
        )
        # Orphan session_part referencing missing message_id
        self.conn.execute(
            "INSERT INTO session_part (message_id, session_id, ordinal, type, data) "
            "VALUES ('msg_missing', 'ses_orphan', 0, 'text', '{}')"
        )
        # Cross-session part: part.session_id = ses_cross_b but message belongs to ses_cross_a
        self.conn.execute(
            "INSERT INTO session_part (message_id, session_id, ordinal, type, data) "
            "VALUES ('msg_ses_cross_a_1', 'ses_cross_b', 99, 'text', '{}')"
        )
        # Orphan blob_ref referencing missing message_id
        self.conn.execute(
            "INSERT INTO blob_ref (session_id, message_id, hash, seq) "
            "VALUES ('ses_ref_orphan', 'msg_nonexistent', 'h_orph', 1)"
        )
        # Cross-session blob_ref: blob_ref.session_id = ses_ref_cross_b, message belongs to ses_ref_cross_a
        self.conn.execute(
            "INSERT INTO blob_ref (session_id, message_id, hash, seq) "
            "VALUES ('ses_ref_cross_b', 'msg_ses_ref_cross_a_1', 'h_cross', 1)"
        )
        self.conn.commit()

        res = self._query_hashes()
        self.assertTrue(res["available"])
        self.assertEqual(set(res["hashes"]), {"ses_clean", "ses_blob", "ses_ref"})
        self.assertEqual(
            set(res["ineligible"]),
            {
                "ses_inbox",
                "ses_orphan",
                "ses_cross_a",
                "ses_cross_b",
                "ses_ref_orphan",
                "ses_ref_cross_a",
                "ses_ref_cross_b",
            },
        )

        # Unmappable NULL session_id in blob_v2 fails closed GLOBALLY!
        self.conn.execute(
            "INSERT INTO blob_v2 (id, session_id, hash) VALUES ('b_null', NULL, 'h3')"
        )
        self.conn.commit()
        res_global = self._query_hashes()
        self.assertEqual(
            res_global, {"ok": True, "available": False, "reason": "data-invalid"}
        )

    def test_blob_v2_and_blob_ref_one_bit_mutations_and_directory_isolation(self):
        blob_db = self.root / "blobs_mut.db"
        other_dir = str(self.root / "other_project")
        c = sqlite3.connect(str(blob_db))
        try:
            _create_v2_schema(c, include_optional=False)
            c.execute(
                """
                CREATE TABLE blob_v2 (
                    id TEXT PRIMARY KEY,
                    session_id TEXT,
                    hash TEXT NOT NULL,
                    bytes BLOB,
                    metadata
                )
                """
            )
            c.execute(
                """
                CREATE TABLE blob_ref (
                    session_id TEXT NOT NULL,
                    message_id TEXT,
                    hash TEXT NOT NULL,
                    seq INTEGER NOT NULL
                )
                """
            )
            _insert_session(c, "ses_a", str(self.project), title="A", updated=500)
            _insert_session(c, "ses_b", str(self.project), title="B", updated=500)
            _insert_session(c, "ses_foreign", other_dir, title="Foreign", updated=500)
            c.execute(
                "INSERT INTO blob_v2 (id, session_id, hash, bytes, metadata) "
                "VALUES ('bv1', 'ses_a', 'sha_aaa', ?, NULL)",
                (b"\x00\x01\x02\x03",),
            )
            c.execute(
                "INSERT INTO blob_ref (session_id, message_id, hash, seq) "
                "VALUES ('ses_a', 'msg_ses_a_1', 'ref_aaa', 1)"
            )
            # Foreign-only orphan blob_ref MUST NOT poison target directory!
            c.execute(
                "INSERT INTO blob_ref (session_id, message_id, hash, seq) "
                "VALUES ('ses_foreign', 'msg_missing_foreign', 'ref_f', 1)"
            )
            c.commit()

            r0 = self._query_hashes(blob_db)
            self.assertTrue(r0["available"])
            self.assertEqual(set(r0["hashes"]), {"ses_a", "ses_b"})
            self.assertEqual(r0["ineligible"], [])
            ha0, hb0 = r0["hashes"]["ses_a"], r0["hashes"]["ses_b"]

            # 1. 1-bit mutation in blob_v2.bytes invalidates ONLY ses_a!
            c.execute(
                "UPDATE blob_v2 SET bytes = ? WHERE id = 'bv1'",
                (b"\x00\x01\x02\x02",),
            )
            c.commit()
            r1 = self._query_hashes(blob_db)
            self.assertNotEqual(r1["hashes"]["ses_a"], ha0)
            self.assertEqual(r1["hashes"]["ses_b"], hb0)
            ha1 = r1["hashes"]["ses_a"]

            # 2. 1-bit mutation in blob_v2.hash invalidates ONLY ses_a!
            c.execute("UPDATE blob_v2 SET hash = 'sha_aab' WHERE id = 'bv1'")
            c.commit()
            r2 = self._query_hashes(blob_db)
            self.assertNotEqual(r2["hashes"]["ses_a"], ha1)
            self.assertEqual(r2["hashes"]["ses_b"], hb0)

            # 3. SQLite storage class / metadata mutations in blob_v2 produce 5 distinct hashes!
            seen = set()
            for val in (None, 1, 1.0, "1", b"1"):
                c.execute("UPDATE blob_v2 SET metadata = ? WHERE id = 'bv1'", (val,))
                c.commit()
                seen.add(self._query_hashes(blob_db)["hashes"]["ses_a"])
            self.assertEqual(len(seen), 5)

            # 4. 1-bit mutation in blob_ref.hash and blob_ref.seq invalidates ONLY ses_a!
            ha_pre_ref = self._query_hashes(blob_db)["hashes"]["ses_a"]
            c.execute("UPDATE blob_ref SET hash = 'ref_aab' WHERE session_id = 'ses_a'")
            c.commit()
            r_ref1 = self._query_hashes(blob_db)
            self.assertNotEqual(r_ref1["hashes"]["ses_a"], ha_pre_ref)
            self.assertEqual(r_ref1["hashes"]["ses_b"], hb0)

            c.execute("UPDATE blob_ref SET seq = 2 WHERE session_id = 'ses_a'")
            c.commit()
            r_ref2 = self._query_hashes(blob_db)
            self.assertNotEqual(r_ref2["hashes"]["ses_a"], r_ref1["hashes"]["ses_a"])
            self.assertEqual(r_ref2["hashes"]["ses_b"], hb0)

            # 5. NULL message_id in blob_ref marks ses_a ineligible (fails closed)!
            c.execute(
                "INSERT INTO blob_ref (session_id, message_id, hash, seq) "
                "VALUES ('ses_a', NULL, 'ref_null', 3)"
            )
            c.commit()
            r_null_mid = self._query_hashes(blob_db)
            self.assertTrue(r_null_mid["available"])
            self.assertEqual(set(r_null_mid["hashes"]), {"ses_b"})
            self.assertEqual(r_null_mid["ineligible"], ["ses_a"])

            # 6. Cross-directory blob_ref (foreign sid pointing at target msg) marks target ineligible!
            c.execute(
                "INSERT INTO blob_ref (session_id, message_id, hash, seq) "
                "VALUES ('ses_foreign', 'msg_ses_b_1', 'ref_xdir', 1)"
            )
            c.commit()
            r_xdir = self._query_hashes(blob_db)
            self.assertTrue(r_xdir["available"])
            self.assertEqual(r_xdir["hashes"], {})
            self.assertEqual(set(r_xdir["ineligible"]), {"ses_a", "ses_b"})

            # 7. Malformed session_id in blob_ref fails closed globally!
            c.execute(
                "INSERT INTO blob_ref (session_id, message_id, hash, seq) "
                "VALUES ('not_a_ses_id', 'msg_ses_b_1', 'ref_bad', 9)"
            )
            c.commit()
            self.assertEqual(
                self._query_hashes(blob_db),
                {"ok": True, "available": False, "reason": "data-invalid"},
            )
        finally:
            c.close()

        # 8. blob_ref WITHOUT message_id column still validates session_id and hashes rows;
        #    blob_ref WITHOUT session_id column fails closed when non-empty.
        nomid_db = self.root / "blob_ref_nomid.db"
        c2 = sqlite3.connect(str(nomid_db))
        try:
            _create_v2_schema(c2, include_optional=False)
            c2.execute(
                "CREATE TABLE blob_ref (session_id TEXT NOT NULL, hash TEXT NOT NULL)"
            )
            _insert_session(c2, "ses_nomid", str(self.project), title="NoMid")
            c2.execute(
                "INSERT INTO blob_ref (session_id, hash) VALUES ('ses_nomid', 'h1')"
            )
            c2.commit()
            rn0 = self._query_hashes(nomid_db)
            self.assertTrue(rn0["available"])
            self.assertEqual(set(rn0["hashes"]), {"ses_nomid"})
            self.assertEqual(rn0["ineligible"], [])
            c2.execute("UPDATE blob_ref SET hash = 'h2' WHERE session_id = 'ses_nomid'")
            c2.commit()
            rn1 = self._query_hashes(nomid_db)
            self.assertNotEqual(rn1["hashes"]["ses_nomid"], rn0["hashes"]["ses_nomid"])
        finally:
            c2.close()

        nosid_ref_db = self.root / "blob_ref_nosid.db"
        c3 = sqlite3.connect(str(nosid_ref_db))
        try:
            _create_v2_schema(c3, include_optional=False)
            c3.execute("CREATE TABLE blob_ref (hash TEXT NOT NULL)")
            _insert_session(c3, "ses_nosid", str(self.project))
            self.assertTrue(self._query_hashes(nosid_ref_db)["available"])
            c3.execute("INSERT INTO blob_ref (hash) VALUES ('h1')")
            c3.commit()
            self.assertEqual(
                self._query_hashes(nosid_ref_db),
                {"ok": True, "available": False, "reason": "data-invalid"},
            )
        finally:
            c3.close()

    def test_duplicate_part_ordinal_without_pk_marks_session_ineligible(self):
        dup_db = self.root / "dup.db"
        conn = sqlite3.connect(str(dup_db))
        try:
            _create_v2_schema(conn, part_pk=False)
            _insert_session(conn, "ses_ok", str(self.project))
            _insert_session(conn, "ses_dup", str(self.project))
            conn.execute(
                "INSERT INTO session_part (message_id, session_id, ordinal, type, data) "
                "VALUES ('msg_ses_dup_1', 'ses_dup', 0, 'text', '{\"dup\":true}')"
            )
            conn.commit()
        finally:
            conn.close()
        res = self._query_hashes(dup_db)
        self.assertTrue(res["available"])
        self.assertEqual(set(res["hashes"]), {"ses_ok"})
        self.assertIn("ses_dup", res["ineligible"])

    def test_schema_ddl_change_missing_table_view_symlink_and_optional_no_sid(self):
        _insert_session(self.conn, "ses_one", str(self.project))
        r0 = self._query_hashes()
        self.assertTrue(r0["available"])

        # Schema DDL change alters schema_sha256!
        self.conn.execute("ALTER TABLE session_v2 ADD COLUMN extra_col TEXT")
        self.conn.commit()
        r1 = self._query_hashes()
        self.assertTrue(r1["available"])
        self.assertNotEqual(r1["schema_sha256"], r0["schema_sha256"])

        # Adding an unrelated metadata table (without session_id) keeps schema_sha256 UNCHANGED!
        self.conn.execute("CREATE TABLE kv_v2 (k TEXT PRIMARY KEY, v TEXT)")
        self.conn.commit()
        r2 = self._query_hashes()
        self.assertTrue(r2["available"])
        self.assertEqual(r2["schema_sha256"], r1["schema_sha256"])

        # Adding a known non-history OpenCode 2.x table WITH session_id also keeps schema_sha256 UNCHANGED!
        self.conn.execute(
            "CREATE TABLE session_share (id TEXT PRIMARY KEY, session_id TEXT)"
        )
        self.conn.execute(
            "CREATE TABLE job (id TEXT PRIMARY KEY, session_id TEXT, status TEXT)"
        )
        self.conn.commit()
        r_known = self._query_hashes()
        self.assertTrue(r_known["available"])
        self.assertEqual(r_known["schema_sha256"], r1["schema_sha256"])

        # Adding a VIEW or TRIGGER NOT referencing any tracked table keeps schema_sha256 UNCHANGED!
        self.conn.execute("CREATE VIEW kv_v2_view AS SELECT k FROM kv_v2")
        self.conn.execute(
            "CREATE TRIGGER kv_v2_trig AFTER INSERT ON kv_v2 BEGIN SELECT 1; END"
        )
        self.conn.commit()
        r_unrel_vt = self._query_hashes()
        self.assertTrue(r_unrel_vt["available"])
        self.assertEqual(r_unrel_vt["schema_sha256"], r1["schema_sha256"])

        # Adding a TRIGGER referencing a tracked table DOES alter schema_sha256!
        self.conn.execute(
            "CREATE TRIGGER part_trig AFTER INSERT ON session_part BEGIN SELECT 1; END"
        )
        self.conn.commit()
        r_tracked_trig = self._query_hashes()
        self.assertTrue(r_tracked_trig["available"])
        self.assertNotEqual(r_tracked_trig["schema_sha256"], r1["schema_sha256"])

        # Adding an UNKNOWN table WITH a session_id column fails closed with schema-invalid!
        unk_db = self.root / "unknown_history.db"
        c_unk = sqlite3.connect(str(unk_db))
        try:
            _create_v2_schema(c_unk)
            _insert_session(c_unk, "ses_u", str(self.project))
            self.assertTrue(self._query_hashes(unk_db)["available"])
            c_unk.execute(
                "CREATE TABLE future_history_v3 (id TEXT PRIMARY KEY, session_id TEXT)"
            )
            c_unk.commit()
            self.assertEqual(
                self._query_hashes(unk_db),
                {"ok": True, "available": False, "reason": "schema-invalid"},
            )
        finally:
            c_unk.close()

        # Unknown table with uppercase SESSION_ID column also fails closed with schema-invalid!
        unk_upper_db = self.root / "unknown_upper.db"
        c_uu = sqlite3.connect(str(unk_upper_db))
        try:
            _create_v2_schema(c_uu)
            _insert_session(c_uu, "ses_uu", str(self.project))
            c_uu.execute(
                "CREATE TABLE custom_events (id TEXT PRIMARY KEY, SESSION_ID TEXT)"
            )
            c_uu.commit()
            self.assertEqual(
                self._query_hashes(unk_upper_db),
                {"ok": True, "available": False, "reason": "schema-invalid"},
            )
        finally:
            c_uu.close()

        # Symlink DB refuses!
        sym = self.root / "sym.db"
        sym.symlink_to(self.db_path)
        self.assertEqual(
            self._query_hashes(sym),
            {"ok": True, "available": False, "reason": "unsafe-file"},
        )

        # Missing DB refuses!
        self.assertEqual(
            self._query_hashes(self.root / "missing.db"),
            {"ok": True, "available": False, "reason": "missing-db"},
        )

        # Symlink -wal sidecar refuses!
        wal_db = self.root / "wal_sym.db"
        c_wal = sqlite3.connect(str(wal_db))
        try:
            _create_v2_schema(c_wal)
            _insert_session(c_wal, "ses_w", str(self.project))
        finally:
            c_wal.close()
        (self.root / "wal_sym.db-wal").symlink_to(self.db_path)
        self.assertEqual(
            self._query_hashes(wal_db),
            {"ok": True, "available": False, "reason": "unsafe-file"},
        )

        # Optional blob_v2 without session_id column: empty -> ok, non-empty -> unavailable!
        nosid_db = self.root / "nosid.db"
        c_no = sqlite3.connect(str(nosid_db))
        try:
            _create_v2_schema(c_no, blob_v2_has_session_id=False)
            _insert_session(c_no, "ses_n", str(self.project))
            self.assertTrue(self._query_hashes(nosid_db)["available"])
            c_no.execute("INSERT INTO blob_v2 (id, hash) VALUES ('b1', 'h1')")
            c_no.commit()
            self.assertEqual(
                self._query_hashes(nosid_db),
                {"ok": True, "available": False, "reason": "data-invalid"},
            )
        finally:
            c_no.close()

        # View replacing session_part fails closed!
        view_db = self.root / "view.db"
        c_v = sqlite3.connect(str(view_db))
        try:
            _create_v2_schema(c_v, include_optional=False)
            c_v.execute("DROP TABLE session_part")
            c_v.execute(
                "CREATE VIEW session_part AS SELECT 'm' AS message_id, 'ses_x' AS session_id, 0 AS ordinal"
            )
            c_v.commit()
            self.assertEqual(
                self._query_hashes(view_db),
                {"ok": True, "available": False, "reason": "schema-invalid"},
            )
        finally:
            c_v.close()

    def test_worker_db_path_auto_derivation_only_for_container_workers(self):
        fake_data = {"home": "/home/containeruser"}
        local_w = lhs.LiveExportWorker(
            self.srv.endpoint,
            str(self.project),
            data=fake_data,
            local=True,
            version="2.5.1",
        )
        self.assertIsNone(local_w._db_path)

        explicit_w = lhs.LiveExportWorker(
            self.srv.endpoint,
            str(self.project),
            data=fake_data,
            local=True,
            version="2.5.1",
            db_path=str(self.db_path),
        )
        self.assertEqual(explicit_w._db_path, str(self.db_path))

        container_w = lhs.LiveExportWorker(
            self.srv.endpoint,
            str(self.project),
            box=box,
            data=fake_data,
            connection={"container": "c" * 64},
            local=False,
            version="2.5.1",
        )
        self.assertEqual(
            container_w._db_path,
            "/home/containeruser/.local/share/opencode/oc-box-v2.db",
        )

    def test_leading_double_slash_and_root_db_paths_refused_cleanly(self):
        for bad in ("//localhost/foo.db", "//etc/passwd", "/"):
            with self.assertRaises(lhs.LiveWorkerError) as raised:
                lhs._validate_db_path(bad)
            self.assertEqual(raised.exception.category, "binding")
            with self.assertRaises(lhs.LiveWorkerError) as w_raised:
                lhs.LiveExportWorker(
                    self.srv.endpoint,
                    str(self.project),
                    local=True,
                    version="2.5.1",
                    db_path=bad,
                )
            self.assertEqual(w_raised.exception.category, "binding")

        self.assertIsNone(lhs._default_db_path({"home": "//localhost/user"}))
        self.assertIsNone(lhs._default_db_path({"home": "/"}))

        src = lhs.WORKER_SCRIPT
        body = src.split('if __name__ == "__main__":', 1)[0]
        body = body.replace("os.environ.clear()\n", "").replace(
            'os.environ.update({"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"})\n', ""
        )
        ns = {}
        exec(compile(body, "<worker_script>", "exec"), ns)
        self.assertEqual(
            ns["_db_session_hashes"]("//localhost/foo.db", None),
            {"ok": True, "available": False, "reason": "invalid-path"},
        )

    def test_concurrent_wal_write_journal_file_and_hardlink_fail_closed(self):
        _insert_session(self.conn, "ses_live", str(self.project), title="Initial")

        # 1. Presence of -journal refuses immediately!
        jrn = Path(str(self.db_path) + "-journal")
        jrn.write_bytes(b"")
        self.assertEqual(
            self._query_hashes(),
            {"ok": True, "available": False, "reason": "journal-present"},
        )
        jrn.unlink()
        self.assertTrue(self._query_hashes()["available"])

        # 2. Hardlinked DB (st_nlink != 1) refuses immediately!
        hlink = self.root / "hardlink.db"
        os.link(self.db_path, hlink)
        try:
            self.assertEqual(
                self._query_hashes(),
                {"ok": True, "available": False, "reason": "unsafe-file"},
            )
        finally:
            hlink.unlink()
        self.assertTrue(self._query_hashes()["available"])

        # 3. Concurrent WAL write mid-scan (between snapshot acquisition and final SELECT)
        #    is caught by mid-post check (WAL/shm header change) and returns available=False!
        wal_db = self.root / "concurrent_wal.db"
        wconn = sqlite3.connect(str(wal_db))
        try:
            wconn.execute("PRAGMA journal_mode=WAL")
            _create_v2_schema(wconn)
            _insert_session(wconn, "ses_cw", str(self.project), title="Before")

            src = lhs.WORKER_SCRIPT
            body = src.split('if __name__ == "__main__":', 1)[0]
            body = body.replace("os.environ.clear()\n", "").replace(
                'os.environ.update({"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"})\n', ""
            )
            ns = {}
            exec(compile(body, "<worker_script>", "exec"), ns)

            # Verify clean baseline succeeds on this WAL DB first.
            clean = ns["_db_session_hashes"](str(wal_db), time.monotonic() + 10.0)
            self.assertTrue(clean["available"])

            real_connect = sqlite3.connect
            fired = {"done": False}

            class _MutatingProxy:
                def __init__(self, inner):
                    self._inner = inner

                def execute(self, sql, *a, **kw):
                    res = self._inner.execute(sql, *a, **kw)
                    if not fired["done"] and 'FROM main."session_v2"' in sql:
                        fired["done"] = True
                        wconn.execute(
                            "UPDATE session_v2 SET title = 'MutatedMidScan' WHERE id = 'ses_cw'"
                        )
                        wconn.commit()
                    return res

                def __getattr__(self, name):
                    return getattr(self._inner, name)

            with patch.object(
                sqlite3,
                "connect",
                side_effect=lambda *a, **kw: _MutatingProxy(real_connect(*a, **kw)),
            ):
                raced = ns["_db_session_hashes"](str(wal_db), time.monotonic() + 10.0)
            self.assertTrue(fired["done"])
            self.assertEqual(
                raced,
                {"ok": True, "available": False, "reason": "mid-post-mismatch"},
            )
        finally:
            wconn.close()

    def test_case_variant_blob_v2_view_ddl_and_duplicate_message_id_with_null_seq(self):
        # 1. Case-variant BLOB_V2 with SESSION_ID hashes matching session (ELIGIBLE!),
        #    while case-variant SESSION_INBOX still marks its session ineligible!
        cv_db = self.root / "case_variant.db"
        c = sqlite3.connect(str(cv_db))
        try:
            _create_v2_schema(c, include_optional=False)
            c.execute(
                "CREATE TABLE BLOB_V2 (id TEXT PRIMARY KEY, SESSION_ID TEXT, hash TEXT NOT NULL)"
            )
            c.execute(
                "CREATE TABLE SESSION_INBOX (id TEXT PRIMARY KEY, SESSION_ID TEXT, payload TEXT)"
            )
            _insert_session(c, "ses_clean", str(self.project), title="Clean")
            _insert_session(
                c, "ses_upper_blob", str(self.project), title="HasUpperBlob"
            )
            _insert_session(
                c, "ses_upper_inbox", str(self.project), title="HasUpperInbox"
            )
            c.execute(
                "INSERT INTO BLOB_V2 (id, SESSION_ID, hash) VALUES ('b1', 'ses_upper_blob', 'h1')"
            )
            c.execute(
                "INSERT INTO SESSION_INBOX (id, SESSION_ID, payload) VALUES ('i1', 'ses_upper_inbox', '{}')"
            )
            c.commit()
        finally:
            c.close()

        res = self._query_hashes(cv_db)
        self.assertTrue(res["available"])
        self.assertEqual(set(res["hashes"]), {"ses_clean", "ses_upper_blob"})
        self.assertEqual(res["ineligible"], ["ses_upper_inbox"])

        # Mutating BLOB_V2.hash invalidates ONLY ses_upper_blob!
        c_mut = sqlite3.connect(str(cv_db))
        try:
            c_mut.execute("UPDATE BLOB_V2 SET hash = 'h2' WHERE id = 'b1'")
            c_mut.commit()
        finally:
            c_mut.close()
        res_mut = self._query_hashes(cv_db)
        self.assertTrue(res_mut["available"])
        self.assertNotEqual(
            res_mut["hashes"]["ses_upper_blob"], res["hashes"]["ses_upper_blob"]
        )
        self.assertEqual(res_mut["hashes"]["ses_clean"], res["hashes"]["ses_clean"])

        # 2. Adding a VIEW referencing a tracked table alters schema_sha256!
        c2 = sqlite3.connect(str(cv_db))
        try:
            c2.execute("CREATE VIEW aux_summary_view AS SELECT id FROM session_v2")
            c2.commit()
        finally:
            c2.close()
        res_view = self._query_hashes(cv_db)
        self.assertTrue(res_view["available"])
        self.assertNotEqual(res_view["schema_sha256"], res["schema_sha256"])

        # 3. Duplicate session_message.id when first row has non-int seq still fails closed globally!
        dup_mid_db = self.root / "dup_mid.db"
        c3 = sqlite3.connect(str(dup_mid_db))
        try:
            c3.execute(
                "CREATE TABLE session_v2 (id TEXT PRIMARY KEY, directory TEXT, title TEXT, time_updated INTEGER)"
            )
            c3.execute(
                "CREATE TABLE session_message (id TEXT, session_id TEXT, seq, data TEXT)"
            )
            c3.execute(
                "CREATE TABLE session_part (message_id TEXT, session_id TEXT, ordinal INTEGER, data TEXT)"
            )
            c3.execute(
                "INSERT INTO session_v2 VALUES ('ses_dup_mid', ?, 'T', 100)",
                (str(self.project),),
            )
            c3.execute(
                "INSERT INTO session_message VALUES ('msg_collide', 'ses_dup_mid', NULL, '{}')"
            )
            c3.execute(
                "INSERT INTO session_message VALUES ('msg_collide', 'ses_dup_mid', 1, '{}')"
            )
            c3.commit()
        finally:
            c3.close()
        self.assertEqual(
            self._query_hashes(dup_mid_db),
            {"ok": True, "available": False, "reason": "data-invalid"},
        )

    def test_readonly_wal_shm_ctime_bump_succeeds_while_shm_header_write_fails_closed(
        self,
    ):
        import struct

        wal_db = self.root / "ro_shm.db"
        wconn = sqlite3.connect(str(wal_db))
        try:
            wconn.execute("PRAGMA journal_mode=WAL")
            _create_v2_schema(wconn)
            _insert_session(wconn, "ses_ro", str(self.project), title="RO")

            wal_file = Path(str(wal_db) + "-wal")
            shm_file = Path(str(wal_db) + "-shm")
            self.assertTrue(wal_file.is_file())
            self.assertTrue(shm_file.is_file())
            self.assertGreaterEqual(shm_file.stat().st_size, 32)

            src = lhs.WORKER_SCRIPT
            body = src.split('if __name__ == "__main__":', 1)[0]
            body = body.replace("os.environ.clear()\n", "").replace(
                'os.environ.update({"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"})\n', ""
            )
            ns = {}
            exec(compile(body, "<worker_script>", "exec"), ns)

            real_connect = sqlite3.connect

            # 1. Pure read-only SQLite query + explicit -wal ctime / -shm mtime+ctime bump
            #    while -shm WAL-index header (bytes 0..32) is unchanged -> MUST succeed!
            ro_fired = {"done": False}
            wal_st_before = wal_file.lstat()
            shm_st_before = shm_file.lstat()

            class _ReadOnlySideEffectProxy:
                def __init__(self, inner):
                    self._inner = inner

                def execute(self, sql, *a, **kw):
                    res = self._inner.execute(sql, *a, **kw)
                    if not ro_fired["done"] and 'FROM main."session_v2"' in sql:
                        ro_fired["done"] = True
                        # Open a concurrent read-only SQLite reader AND bump -wal ctime
                        # (preserving mtime) + -shm mtime/ctime (simulating read-mark updates).
                        rconn = real_connect(f"file:{wal_db}?mode=ro", uri=True)
                        try:
                            rconn.execute("SELECT count(*) FROM session_v2").fetchone()
                        finally:
                            rconn.close()
                        os.utime(
                            wal_file,
                            ns=(
                                wal_st_before.st_atime_ns + 5000,
                                wal_st_before.st_mtime_ns,
                            ),
                        )
                        os.utime(
                            shm_file,
                            ns=(
                                shm_st_before.st_atime_ns + 5000,
                                shm_st_before.st_mtime_ns + 5000,
                            ),
                        )
                    return res

                def __getattr__(self, name):
                    return getattr(self._inner, name)

            with patch.object(
                sqlite3,
                "connect",
                side_effect=lambda *a, **kw: _ReadOnlySideEffectProxy(
                    real_connect(*a, **kw)
                ),
            ):
                res_ro = ns["_db_session_hashes"](
                    str(wal_db), time.monotonic() + 10.0, directory=str(self.project)
                )
            self.assertTrue(ro_fired["done"])
            self.assertTrue(res_ro["available"])
            self.assertIn("ses_ro", res_ro["hashes"])

            # 2. Mutating -shm WAL-index header (iChange/mxFrame in bytes 0..32) even with
            #    identical -wal size & mtime -> MUST fail closed with mid-post-mismatch!
            hdr_fired = {"done": False}
            orig_hdr = shm_file.read_bytes()[:32]

            class _ShmHeaderMutateProxy:
                def __init__(self, inner):
                    self._inner = inner

                def execute(self, sql, *a, **kw):
                    res = self._inner.execute(sql, *a, **kw)
                    if not hdr_fired["done"] and 'FROM main."session_v2"' in sql:
                        hdr_fired["done"] = True
                        fields = list(struct.unpack("<IIIIIIII", orig_hdr))
                        fields[2] = (fields[2] + 1) & 0xFFFFFFFF  # iChange
                        fields[4] = (fields[4] + 1) & 0xFFFFFFFF  # mxFrame
                        mutated = struct.pack("<IIIIIIII", *fields)
                        fd = os.open(str(shm_file), os.O_RDWR)
                        try:
                            os.pwrite(fd, mutated, 0)
                        finally:
                            os.close(fd)
                    return res

                def __getattr__(self, name):
                    return getattr(self._inner, name)

            try:
                with patch.object(
                    sqlite3,
                    "connect",
                    side_effect=lambda *a, **kw: _ShmHeaderMutateProxy(
                        real_connect(*a, **kw)
                    ),
                ):
                    res_mut = ns["_db_session_hashes"](
                        str(wal_db),
                        time.monotonic() + 10.0,
                        directory=str(self.project),
                    )
                self.assertTrue(hdr_fired["done"])
                self.assertEqual(
                    res_mut,
                    {"ok": True, "available": False, "reason": "mid-post-mismatch"},
                )
            finally:
                # Restore original -shm header before closing wconn cleanly.
                fd = os.open(str(shm_file), os.O_RDWR)
                try:
                    os.pwrite(fd, orig_hdr, 0)
                finally:
                    os.close(fd)
        finally:
            wconn.close()

    def test_directory_filtering_skips_foreign_rows_and_catches_cross_session_parts(
        self,
    ):
        other_dir = str(self.root / "other_project")
        _insert_session(self.conn, "ses_target_ok", str(self.project), title="TargetOK")
        _insert_session(
            self.conn, "ses_target_cross", str(self.project), title="TargetCross"
        )
        _insert_session(self.conn, "ses_foreign_ok", other_dir, title="ForeignOK")
        _insert_session(
            self.conn, "ses_foreign_orphan", other_dir, title="ForeignOrphan"
        )

        # Cross-session part: foreign session_part pointing at target session's message!
        self.conn.execute(
            "INSERT INTO session_part (message_id, session_id, ordinal, type, data) "
            "VALUES ('msg_ses_target_cross_1', 'ses_foreign_ok', 7, 'text', '{}')"
        )
        # Foreign-only orphan part: should NOT poison target directory!
        self.conn.execute(
            "INSERT INTO session_part (message_id, session_id, ordinal, type, data) "
            "VALUES ('msg_nonexistent_foreign', 'ses_foreign_orphan', 0, 'text', '{}')"
        )
        self.conn.commit()

        # Worker defaults to pinned self.project directory!
        res_target = self._query_hashes()
        self.assertTrue(res_target["available"])
        self.assertEqual(set(res_target["hashes"]), {"ses_target_ok"})
        self.assertEqual(res_target["ineligible"], ["ses_target_cross"])
        self.assertNotIn("ses_foreign_ok", res_target["hashes"])
        self.assertNotIn("ses_foreign_orphan", res_target["ineligible"])

        # Passing directory=None scans ALL directories and produces identical hash for target!
        with lhs.LiveExportWorker(
            self.srv.endpoint,
            str(self.project),
            local=True,
            version="2.5.1",
            db_path=str(self.db_path),
        ) as worker:
            res_all = worker.db_session_hashes(directory=None)
            res_other = worker.db_session_hashes(directory=other_dir)
        self.assertTrue(res_all["available"])
        self.assertEqual(
            res_all["hashes"]["ses_target_ok"], res_target["hashes"]["ses_target_ok"]
        )
        self.assertIn("ses_target_cross", res_all["ineligible"])
        self.assertIn("ses_foreign_ok", res_all["ineligible"])
        self.assertTrue(res_other["available"])
        self.assertEqual(res_other["hashes"], {})
        self.assertEqual(
            set(res_other["ineligible"]), {"ses_foreign_ok", "ses_foreign_orphan"}
        )

        # Target-side cross-session part pointing at a foreign message ALSO fails closed!
        _insert_session(self.conn, "ses_target_bad", str(self.project), title="Bad")
        self.conn.execute(
            "INSERT INTO session_part (message_id, session_id, ordinal, type, data) "
            "VALUES ('msg_ses_foreign_ok_1', 'ses_target_bad', 3, 'text', '{}')"
        )
        self.conn.commit()
        res_target2 = self._query_hashes()
        self.assertTrue(res_target2["available"])
        self.assertEqual(set(res_target2["hashes"]), {"ses_target_ok"})
        self.assertEqual(
            set(res_target2["ineligible"]), {"ses_target_cross", "ses_target_bad"}
        )

    def test_parallel_rowid_session_part_scan_matches_single_threaded_and_fails_closed(
        self,
    ):
        other_dir = str(self.root / "other_par")
        par_db = self.root / "parallel_parts.db"
        conn = sqlite3.connect(str(par_db))
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            _create_v2_schema(conn, part_pk=False)
            # Multiple sessions with parts spread across wide rowid spans [-5000..25000],
            # exceeding the default 10000 threshold AND exercising all 4 worker partitions!
            for idx in range(1, 5):
                sid = f"ses_par_{idx:02d}"
                _insert_session(
                    conn,
                    sid,
                    str(self.project),
                    title=f"Par {idx}",
                    messages=[
                        (f"msg_{sid}_1", "user", 1, json.dumps({"n": idx})),
                        (f"msg_{sid}_2", "assistant", 2, json.dumps({"r": idx})),
                    ],
                    parts=[],
                )
            _insert_session(
                conn, "ses_par_dup", str(self.project), title="DupSplit", parts=[]
            )
            _insert_session(
                conn, "ses_par_orph", str(self.project), title="Orph", parts=[]
            )
            _insert_session(
                conn, "ses_par_xtarget", str(self.project), title="XTarget", parts=[]
            )
            _insert_session(
                conn, "ses_par_foreign", other_dir, title="Foreign", parts=[]
            )

            part_rows = [
                # Spread across negative, low, mid, and high rowids across 4 ranges!
                (-5000, "msg_ses_par_01_1", "ses_par_01", 0, "text", '{"a":1}'),
                (1, "msg_ses_par_01_2", "ses_par_01", 1, "text", '{"a":2}'),
                (4000, "msg_ses_par_02_1", "ses_par_02", 0, "text", '{"b":1}'),
                (8500, "msg_ses_par_02_2", "ses_par_02", 0, "text", '{"b":2}'),
                (12500, "msg_ses_par_03_1", "ses_par_03", 0, "text", '{"c":1}'),
                (17000, "msg_ses_par_03_2", "ses_par_03", 2, "text", '{"c":2}'),
                (21000, "msg_ses_par_04_1", "ses_par_04", 0, "text", '{"d":1}'),
                (25000, "msg_ses_par_04_2", "ses_par_04", 1, "text", '{"d":2}'),
                # Duplicate (message_id, ordinal) split across FIRST and LAST worker ranges!
                (-4999, "msg_ses_par_dup_1", "ses_par_dup", 0, "text", '{"dup":1}'),
                (24999, "msg_ses_par_dup_1", "ses_par_dup", 0, "text", '{"dup":2}'),
                # Orphan part in middle partition
                (11111, "msg_missing_par", "ses_par_orph", 0, "text", "{}"),
                # Cross-directory part in high partition
                (19999, "msg_ses_par_xtarget_1", "ses_par_foreign", 0, "text", "{}"),
                # Foreign valid part
                (15000, "msg_ses_par_foreign_1", "ses_par_foreign", 0, "text", "{}"),
            ]
            conn.executemany(
                "INSERT INTO session_part (rowid, message_id, session_id, ordinal, type, data) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                part_rows,
            )
            conn.commit()

            # 1. Real subprocess LiveExportWorker using default PART_PARALLEL_MIN_SPAN=10000
            res_worker = self._query_hashes(par_db)
            self.assertTrue(res_worker["available"])
            self.assertEqual(
                set(res_worker["hashes"]),
                {"ses_par_01", "ses_par_02", "ses_par_03", "ses_par_04"},
            )
            self.assertEqual(
                set(res_worker["ineligible"]),
                {"ses_par_dup", "ses_par_orph", "ses_par_xtarget"},
            )

            # 2. Direct in-process comparison: parallel vs forced single-threaded MUST be
            #    100% bit-for-bit identical AND prove parallel actually opened worker connections!
            src = lhs.WORKER_SCRIPT
            body = src.split('if __name__ == "__main__":', 1)[0]
            body = body.replace("os.environ.clear()\n", "").replace(
                'os.environ.update({"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"})\n', ""
            )
            ns = {}
            exec(compile(body, "<worker_script>", "exec"), ns)

            real_connect = sqlite3.connect
            range_queries = []
            q_lock = threading.Lock()

            class _SpyProxy:
                def __init__(self, inner):
                    self._inner = inner

                def execute(self, sql, *a, **kw):
                    if "WHERE _rowid_ >= ? AND _rowid_ <= ?" in sql:
                        with q_lock:
                            range_queries.append(a[0] if a else None)
                    return self._inner.execute(sql, *a, **kw)

                def __getattr__(self, name):
                    return getattr(self._inner, name)

            with (
                patch.object(os, "cpu_count", return_value=4),
                patch.object(
                    sqlite3,
                    "connect",
                    side_effect=lambda *a, **kw: _SpyProxy(real_connect(*a, **kw)),
                ),
            ):
                ns["PART_PARALLEL_ENABLED"] = True
                ns["PART_PARALLEL_MIN_SPAN"] = 10000
                res_parallel = ns["_db_session_hashes"](
                    str(par_db), time.monotonic() + 10.0, directory=str(self.project)
                )
                res_parallel_all = ns["_db_session_hashes"](
                    str(par_db), time.monotonic() + 10.0, directory=None
                )

            # Verify 4 disjoint inclusive worker ranges ran for each parallel call!
            self.assertEqual(len(range_queries), 8)
            first_four = sorted(range_queries[:4])
            self.assertEqual(first_four[0][0], -5000)
            self.assertEqual(first_four[-1][1], 25000)
            for idx in range(1, len(first_four)):
                self.assertEqual(first_four[idx - 1][1] + 1, first_four[idx][0])

            # Force single-threaded scan and assert 100% bit-for-bit equality!
            ns["PART_PARALLEL_ENABLED"] = False
            ns["PART_PARALLEL_MIN_SPAN"] = 10**12
            res_single = ns["_db_session_hashes"](
                str(par_db), time.monotonic() + 10.0, directory=str(self.project)
            )
            res_single_all = ns["_db_session_hashes"](
                str(par_db), time.monotonic() + 10.0, directory=None
            )
            self.assertEqual(res_parallel, res_single)
            self.assertEqual(res_parallel, res_worker)
            self.assertEqual(res_parallel_all, res_single_all)

            # 3. Concurrent WAL write during parallel worker scan MUST fail closed (mid-post-mismatch)!
            ns["PART_PARALLEL_ENABLED"] = True
            ns["PART_PARALLEL_MIN_SPAN"] = 10000
            fired = {"done": False}
            f_lock = threading.Lock()

            class _WriteDuringParallelProxy:
                def __init__(self, inner):
                    self._inner = inner

                def execute(self, sql, *a, **kw):
                    res = self._inner.execute(sql, *a, **kw)
                    if "WHERE _rowid_ >= ? AND _rowid_ <= ?" in sql:
                        do_write = False
                        with f_lock:
                            if not fired["done"]:
                                fired["done"] = True
                                do_write = True
                        if do_write:
                            tw = real_connect(str(par_db))
                            try:
                                tw.execute(
                                    "UPDATE session_v2 SET title = 'RacedPar' WHERE id = 'ses_par_01'"
                                )
                                tw.commit()
                            finally:
                                tw.close()
                    return res

                def __getattr__(self, name):
                    return getattr(self._inner, name)

            with (
                patch.object(os, "cpu_count", return_value=4),
                patch.object(
                    sqlite3,
                    "connect",
                    side_effect=lambda *a, **kw: _WriteDuringParallelProxy(
                        real_connect(*a, **kw)
                    ),
                ),
            ):
                res_raced = ns["_db_session_hashes"](
                    str(par_db), time.monotonic() + 10.0, directory=str(self.project)
                )
            self.assertTrue(fired["done"])
            self.assertEqual(
                res_raced,
                {"ok": True, "available": False, "reason": "mid-post-mismatch"},
            )

            # 4. Worker SQLite error in one partition fails closed with sqlite-error!
            err_fired = {"done": False}
            e_lock = threading.Lock()

            class _ErrorWorkerProxy:
                def __init__(self, inner):
                    self._inner = inner

                def execute(self, sql, *a, **kw):
                    if "WHERE _rowid_ >= ? AND _rowid_ <= ?" in sql:
                        with e_lock:
                            if not err_fired["done"]:
                                err_fired["done"] = True
                                raise sqlite3.OperationalError("injected-worker-err")
                    return self._inner.execute(sql, *a, **kw)

                def __getattr__(self, name):
                    return getattr(self._inner, name)

            with (
                patch.object(os, "cpu_count", return_value=4),
                patch.object(
                    sqlite3,
                    "connect",
                    side_effect=lambda *a, **kw: _ErrorWorkerProxy(
                        real_connect(*a, **kw)
                    ),
                ),
            ):
                res_werr = ns["_db_session_hashes"](
                    str(par_db), time.monotonic() + 10.0, directory=str(self.project)
                )
            self.assertTrue(err_fired["done"])
            self.assertEqual(
                res_werr, {"ok": True, "available": False, "reason": "sqlite-error"}
            )

            # 5. Malformed session_id in a high-rowid worker partition fails closed with data-invalid!
            #    Close the connection whose in-process POSIX lock was released by steps 2-4
            #    in-process scans, then open a fresh WAL writer connection (matching a live
            #    separate-process OpenCode server) and verify the real worker subprocess!
            conn.close()
            conn = sqlite3.connect(str(par_db))
            conn.execute(
                "INSERT INTO session_part (rowid, message_id, session_id, ordinal, type, data) "
                "VALUES (24500, 'msg_bad', 'bad_sid', 0, 'text', '{}')"
            )
            conn.commit()
            self.assertEqual(
                self._query_hashes(par_db),
                {"ok": True, "available": False, "reason": "data-invalid"},
            )
        finally:
            conn.close()

        # 6. WITHOUT ROWID session_part falls back cleanly to single-threaded scan!
        wor_db = self.root / "without_rowid.db"
        c_wor = sqlite3.connect(str(wor_db))
        try:
            c_wor.execute(
                "CREATE TABLE session_v2 (id TEXT PRIMARY KEY, directory TEXT NOT NULL, title TEXT, time_updated INTEGER)"
            )
            c_wor.execute(
                "CREATE TABLE session_message (id TEXT PRIMARY KEY, session_id TEXT NOT NULL, seq INTEGER NOT NULL, data TEXT)"
            )
            c_wor.execute(
                "CREATE TABLE session_part ("
                "message_id TEXT NOT NULL, session_id TEXT NOT NULL, ordinal INTEGER NOT NULL, "
                "data TEXT NOT NULL, PRIMARY KEY (message_id, ordinal)) WITHOUT ROWID"
            )
            c_wor.execute(
                "INSERT INTO session_v2 VALUES ('ses_wor', ?, 'WOR', 100)",
                (str(self.project),),
            )
            c_wor.execute(
                "INSERT INTO session_message VALUES ('msg_wor_1', 'ses_wor', 1, '{}')"
            )
            c_wor.execute(
                "INSERT INTO session_part VALUES ('msg_wor_1', 'ses_wor', 0, '{\"ok\":1}')"
            )
            c_wor.commit()
            res_wor = self._query_hashes(wor_db)
            self.assertTrue(res_wor["available"])
            self.assertEqual(set(res_wor["hashes"]), {"ses_wor"})
            self.assertEqual(res_wor["ineligible"], [])
        finally:
            c_wor.close()

    def test_native_tool_state_tables_do_not_disable_or_change_session_hashes(self):
        # Native 2.7.0 caches offered tool definitions; export does not include them.
        _insert_session(self.conn, "ses_tools", str(self.project))
        without = self._query_hashes()
        self.conn.execute(
            "CREATE TABLE tool_blob (hash text PRIMARY KEY, value text NOT NULL)"
        )
        self.conn.execute(
            "CREATE TABLE tool_state (session_id text PRIMARY KEY, model text NOT NULL, "
            "epoch_start integer NOT NULL, baseline text NOT NULL, changes text NOT NULL, "
            "FOREIGN KEY (session_id) REFERENCES session_v2(id) ON DELETE CASCADE)"
        )
        self.conn.commit()
        empty = self._query_hashes()
        self.assertTrue(empty["available"], empty.get("reason"))
        self.assertEqual(empty["hashes"], without["hashes"])
        self.conn.execute(
            "INSERT INTO tool_state VALUES ('ses_tools', 'fixture/model', 0, '[]', '[]')"
        )
        self.conn.commit()
        self.assertEqual(self._query_hashes()["hashes"], without["hashes"])

    def test_unknown_history_linking_tables_cross_session_blob_ref_and_on_disk_blobs(
        self,
    ):
        # 1. Unknown table with history-linking columns (message_id/part_id/blob_id/sid/sessionid)
        #    or DDL referencing tracked tables MUST fail closed as schema-invalid!
        for label, ddl in (
            ("message_id_col", "CREATE TABLE future_attach (id TEXT, message_id TEXT)"),
            ("part_id_col", "CREATE TABLE future_part_meta (id TEXT, part_id TEXT)"),
            ("blob_id_col", "CREATE TABLE future_blob_map (id TEXT, blob_id TEXT)"),
            ("sessionid_col", "CREATE TABLE future_camel (id TEXT, sessionId TEXT)"),
            (
                "fk_ref_tracked",
                "CREATE TABLE future_fk (id TEXT, owner TEXT REFERENCES session_v2(id))",
            ),
        ):
            with self.subTest(case=label):
                tdb = self.root / f"unk_{label}.db"
                tc = sqlite3.connect(str(tdb))
                try:
                    _create_v2_schema(tc)
                    _insert_session(tc, "ses_unk", str(self.project))
                    tc.execute(ddl)
                    tc.commit()
                    self.assertEqual(
                        self._query_hashes(tdb),
                        {"ok": True, "available": False, "reason": "schema-invalid"},
                    )
                finally:
                    tc.close()

        # 2. blob_ref pointing at a hash owned solely by another session in blob_v2
        #    marks the referencing session ineligible!
        cross_db = self.root / "blob_cross.db"
        cc = sqlite3.connect(str(cross_db))
        try:
            _create_v2_schema(cc)
            _insert_session(cc, "ses_owner", str(self.project))
            _insert_session(cc, "ses_thief", str(self.project))
            h_own = "a" * 64
            cc.execute(
                "INSERT INTO blob_v2 (id, session_id, hash) VALUES ('b1', 'ses_owner', ?)",
                (h_own,),
            )
            cc.execute(
                "INSERT INTO blob_ref (session_id, message_id, hash, seq) "
                "VALUES ('ses_thief', 'msg_ses_thief_1', ?, 1)",
                (h_own,),
            )
            cc.commit()
            res_cross = self._query_hashes(cross_db)
            self.assertTrue(res_cross["available"])
            self.assertIn("ses_owner", res_cross["hashes"])
            self.assertIn("ses_thief", res_cross["ineligible"])
            self.assertNotIn("ses_thief", res_cross["hashes"])
        finally:
            cc.close()

        # 3. When an on-disk blobs/ directory exists beside the DB, matching regular
        #    blob files stay eligible while missing or tampered files fail closed!
        blob_store_dir = self.root / "with_blobs"
        blob_store_dir.mkdir()
        blobs_dir = blob_store_dir / "blobs"
        blobs_dir.mkdir()
        blob_db = blob_store_dir / "oc-box-v2.db"
        good_bytes = b"exact-blob-payload"
        good_hash = hashlib.sha256(good_bytes).hexdigest()
        bad_bytes = b"original-payload"
        bad_hash = hashlib.sha256(bad_bytes).hexdigest()
        missing_hash = "b" * 64
        (blobs_dir / good_hash).write_bytes(good_bytes)
        (blobs_dir / bad_hash).write_bytes(b"TAMPERED-payload")
        bc = sqlite3.connect(str(blob_db))
        try:
            _create_v2_schema(bc)
            bc.execute("ALTER TABLE blob_v2 ADD COLUMN bytes INTEGER")
            _insert_session(bc, "ses_blob_ok", str(self.project))
            _insert_session(bc, "ses_blob_tampered", str(self.project))
            _insert_session(bc, "ses_blob_missing", str(self.project))
            bc.execute(
                "INSERT INTO blob_v2 (id, session_id, hash, bytes) VALUES ('b_ok', 'ses_blob_ok', ?, ?)",
                (good_hash, len(good_bytes)),
            )
            bc.execute(
                "INSERT INTO blob_v2 (id, session_id, hash, bytes) VALUES ('b_bad', 'ses_blob_tampered', ?, ?)",
                (bad_hash, len(bad_bytes)),
            )
            bc.execute(
                "INSERT INTO blob_v2 (id, session_id, hash, bytes) VALUES ('b_miss', 'ses_blob_missing', ?, ?)",
                (missing_hash, 12),
            )
            bc.commit()
            res_blobs = self._query_hashes(blob_db)
            self.assertTrue(res_blobs["available"])
            self.assertIn("ses_blob_ok", res_blobs["hashes"])
            self.assertIn("ses_blob_tampered", res_blobs["ineligible"])
            self.assertIn("ses_blob_missing", res_blobs["ineligible"])
        finally:
            bc.close()

        # 4. Replacing blobs/ with a symlink fails closed (never skips verification!).
        sym_store_dir = self.root / "with_symlink_blobs"
        sym_store_dir.mkdir()
        real_blobs = self.root / "real_blobs_target"
        real_blobs.mkdir()
        (real_blobs / good_hash).write_bytes(good_bytes)
        (sym_store_dir / "blobs").symlink_to(real_blobs)
        sym_db = sym_store_dir / "oc-box-v2.db"
        sc = sqlite3.connect(str(sym_db))
        try:
            _create_v2_schema(sc)
            _insert_session(sc, "ses_sym_blob", str(self.project))
            sc.execute(
                "INSERT INTO blob_v2 (id, session_id, hash) VALUES ('b_sym', 'ses_sym_blob', ?)",
                (good_hash,),
            )
            sc.commit()
            res_sym = self._query_hashes(sym_db)
            self.assertTrue(res_sym["available"])
            self.assertIn("ses_sym_blob", res_sym["ineligible"])
            self.assertNotIn("ses_sym_blob", res_sym["hashes"])
        finally:
            sc.close()


class WireIfNotMatchOptimizationTests(unittest.TestCase):
    """Verify _checked_export skips _read_quiet_wire on unchanged if_not_match hits."""

    def test_checked_export_skips_read_quiet_wire_on_unchanged_and_validates_on_changed(
        self,
    ):
        # Compile WORKER_SCRIPT functions without executing main() by stripping the final guard.
        src = lhs.WORKER_SCRIPT
        marker = 'if __name__ == "__main__":'
        self.assertIn(marker, src)
        body = src.split(marker, 1)[0]
        # Avoid clearing our own test process os.environ while exec'ing helpers.
        body = body.replace("os.environ.clear()\n", "")
        body = body.replace(
            'os.environ.update({"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"})\n', ""
        )
        ns = {}
        exec(compile(body, "<worker_script>", "exec"), ns)

        export_payload = {
            "data": {
                "info": {"id": "ses_wire", "location": {"directory": "/proj"}},
                "messages": [{"id": "msg_1", "type": "user", "time": {"completed": 1}}],
            }
        }
        raw_bytes = json.dumps(export_payload, separators=(",", ":")).encode("utf-8")

        class FakeClient:
            def __init__(self):
                self.raw_calls = 0
                self.with_bytes_calls = 0

            def get(
                self, path, deadline, *, raw=False, with_bytes=False, activity=False
            ):
                if "/message" in path:
                    return {
                        "data": export_payload["data"]["messages"],
                        "cursor": {"next": None},
                    }
                if raw:
                    self.raw_calls += 1
                    parsed, wire = ns["_read_quiet_wire"](raw_bytes)
                    return parsed, wire, raw_bytes
                if with_bytes:
                    self.with_bytes_calls += 1
                    return json.loads(raw_bytes), raw_bytes
                raise AssertionError(f"unexpected call: {path}")

        orig_rqw = ns["_read_quiet_wire"]
        rqw_calls = []

        def spy_rqw(data):
            rqw_calls.append(len(data))
            return orig_rqw(data)

        ns["_read_quiet_wire"] = spy_rqw
        client = FakeClient()

        # 1. Cold want_wire=True without if_not_match -> 1 _read_quiet_wire call.
        wire1, sha1, omitted1 = ns["_checked_export"](
            client,
            "ses_wire",
            time.monotonic() + 10.0,
            want_wire=True,
            if_not_match=None,
        )
        self.assertEqual(wire1, raw_bytes)
        self.assertFalse(omitted1)
        self.assertEqual(len(rqw_calls), 1)
        self.assertEqual(client.raw_calls, 1)

        # 2. Warm want_wire=True WITH matching if_not_match -> ZERO _read_quiet_wire calls!
        rqw_calls.clear()
        wire2, sha2, omitted2 = ns["_checked_export"](
            client,
            "ses_wire",
            time.monotonic() + 10.0,
            want_wire=True,
            if_not_match=sha1,
        )
        self.assertIsNone(wire2)
        self.assertEqual(sha2, sha1)
        self.assertFalse(omitted2)
        self.assertEqual(rqw_calls, [])
        self.assertEqual(client.with_bytes_calls, 1)

        # 3. Changed want_wire=True WITH non-matching if_not_match -> validates via _read_quiet_wire!
        rqw_calls.clear()
        wire3, sha3, omitted3 = ns["_checked_export"](
            client,
            "ses_wire",
            time.monotonic() + 10.0,
            want_wire=True,
            if_not_match="0" * 64,
        )
        self.assertEqual(wire3, raw_bytes)
        self.assertEqual(sha3, sha1)
        self.assertFalse(omitted3)
        self.assertEqual(len(rqw_calls), 1)


class QuitFastSyncEndToEndTests(unittest.TestCase):
    """End-to-end Quit _sync_sessions tests with real SQLite DB + real LiveExportWorker."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="oc-quitfast-")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.state_root = self.root / "state"
        self.ws_id = "f" * 32
        self.ws_dir = self.state_root / "workspaces" / self.ws_id
        self.ws_dir.mkdir(parents=True, mode=0o700)
        (self.ws_dir / "controller").mkdir(mode=0o700)
        (self.ws_dir / "history").mkdir(mode=0o700)
        self.project = self.root / "project"
        self.project.mkdir(mode=0o700)
        self.db_path = self.root / "oc-box-v2.db"
        self.conn = sqlite3.connect(str(self.db_path))
        self.addCleanup(self.conn.close)
        _create_v2_schema(self.conn)
        self.srv = _SqliteBackedServer(str(self.project), self.db_path)
        self.addCleanup(self.srv.close)

        self.data = {
            "id": self.ws_id,
            "distro": "test",
            "project": str(self.project),
            "opencode_version": "2.5.1",
            "container": "d" * 64,
        }
        self.ws_path = self.ws_dir / "workspace.json"
        self.ws_path.write_text(json.dumps(self.data), encoding="utf-8")
        self.host_db: dict[str, dict] = {}
        self.direct_calls: list[str] = []

    def _fake_direct(
        self,
        executable,
        env,
        cwd,
        archive_id,
        payload_bytes,
        *,
        replace=False,
        expected_version=None,
        gate=contextlib.nullcontext,
        deadline=None,
        **kwargs,
    ):
        with gate():
            parsed = json.loads(payload_bytes.decode("utf-8"))
            self.direct_calls.append(archive_id)
            info = json.loads(json.dumps(parsed["info"]))
            info["location"] = {"directory": str(cwd)}
            stored = {"info": info, "messages": parsed["messages"]}
            self.host_db[archive_id] = stored
            return stored

    def _run_quit_pass(
        self,
        *,
        force_full=(),
        set_quit_connection: bool = True,
        archive_spy=None,
        db_path=None,
    ):
        counts = dict.fromkeys(
            ("sessions", "exported", "unchanged", "updated", "pending", "interrupted"),
            0,
        )
        live = {**self.srv.endpoint, "workspace": self.data["id"]}
        with lhs.LiveExportWorker(
            self.srv.endpoint,
            str(self.project),
            local=True,
            version=self.data["opencode_version"],
            db_path=str(self.db_path if db_path is None else db_path),
        ) as worker:
            t_live = workspace_service.CONNECTION.set(live)
            t_worker = box._LIVE_EXPORT_WORKER.set(worker)
            t_quit = box._QUIT_EXPORT_CONNECTION.set(
                live if set_quit_connection else None
            )
            t_force = box._QUIT_FORCE_FULL_SESSIONS.set(force_full)
            try:
                with (
                    patch.object(
                        box, "_direct_host_archive_eligible", return_value=True
                    ),
                    patch.object(
                        box,
                        "host_command",
                        return_value=["/usr/bin/true", "--pure", "import"],
                    ),
                    patch.object(box, "private_host_env", return_value={}),
                    patch.object(
                        host_archive_service,
                        "archive_session_direct",
                        side_effect=self._fake_direct,
                    ),
                    patch.object(
                        box,
                        "archive_session",
                        side_effect=archive_spy or box.archive_session,
                    ),
                    patch.object(box, "state_root", return_value=self.state_root),
                ):
                    box._sync_sessions(
                        self.ws_path,
                        self.data,
                        time.monotonic(),
                        "private-endpoint",
                        counts,
                    )
            finally:
                box._QUIT_FORCE_FULL_SESSIONS.reset(t_force)
                box._QUIT_EXPORT_CONNECTION.reset(t_quit)
                box._LIVE_EXPORT_WORKER.reset(t_worker)
                workspace_service.CONNECTION.reset(t_live)
        return counts

    def test_warm_quit_skips_all_untouched_and_exports_only_mutated_or_forced_sessions(
        self,
    ):
        for i in range(1, 6):
            _insert_session(
                self.conn,
                f"ses_q_{i:03d}",
                str(self.project),
                title=f"Sess {i}",
                updated=1000,
            )

        # 1. Cold Quit: exports & archives all 5, seeds export_digests AND db_hashes.
        c1 = self._run_quit_pass()
        self.assertEqual(c1["sessions"], 5)
        self.assertEqual(c1["exported"], 5)
        self.assertEqual(c1["updated"], 5)
        self.assertEqual(c1["unchanged"], 0)
        st1 = box.session_state(self.ws_path)
        self.assertEqual(len(st1["db_hashes"]), 5)
        self.assertEqual(len(st1["export_digests"]), 5)

        # 2. Warm Quit with 0 changes -> ZERO HTTP exports, ZERO archive_session calls!
        self.srv.clear_requests()
        self.direct_calls.clear()
        archive_calls = []
        orig_archive = box.archive_session

        def spy_archive(*a, **kw):
            archive_calls.append(a[0]["info"]["id"])
            return orig_archive(*a, **kw)

        c2 = self._run_quit_pass(archive_spy=spy_archive)
        self.assertEqual(c2["sessions"], 5)
        self.assertEqual(c2["exported"], 0)
        self.assertEqual(c2["unchanged"], 5)
        self.assertEqual(c2["updated"], 0)
        self.assertEqual(self.srv.export_requests(), [])
        self.assertEqual(archive_calls, [])
        self.assertEqual(self.direct_calls, [])

        # 3. 1-bit change in session_part of ses_q_003 (time_updated UNCHANGED!)
        #    -> ONLY ses_q_003 does HTTP export & host write; 4 untouched do 0 HTTP exports!
        self.conn.execute(
            "UPDATE session_part SET data = ? WHERE session_id = 'ses_q_003'",
            (json.dumps({"text": "part ses_q_003!"}),),
        )
        self.conn.commit()
        self.srv.clear_requests()
        self.direct_calls.clear()
        archive_calls.clear()
        c3 = self._run_quit_pass(archive_spy=spy_archive)
        self.assertEqual(c3["exported"], 1)
        self.assertEqual(c3["unchanged"], 4)
        self.assertEqual(c3["updated"], 1)
        self.assertEqual(archive_calls, ["ses_q_003"])
        self.assertEqual(len(self.direct_calls), 1)
        self.assertTrue(all("ses_q_003" in p for p in self.srv.export_requests()))

        # 4. Next Warm Quit is back to 0 HTTP exports!
        self.srv.clear_requests()
        c4 = self._run_quit_pass(archive_spy=spy_archive)
        self.assertEqual(c4["exported"], 0)
        self.assertEqual(c4["unchanged"], 5)
        self.assertEqual(self.srv.export_requests(), [])

        # 5. Selected/touched force_full session runs checked HTTP export; others still skip!
        self.srv.clear_requests()
        c5 = self._run_quit_pass(force_full=frozenset({"ses_q_002"}))
        self.assertEqual(c5["exported"], 1)
        self.assertEqual(c5["unchanged"], 5)
        self.assertEqual(c5["updated"], 0)
        self.assertTrue(all("ses_q_002" in p for p in self.srv.export_requests()))

        # 6. _QUIT_FORCE_ALL forces ALL 5 sessions through checked HTTP export!
        self.srv.clear_requests()
        c6 = self._run_quit_pass(force_full=box._QUIT_FORCE_ALL)
        self.assertEqual(c6["exported"], 5)
        self.assertEqual(c6["unchanged"], 5)
        self.assertEqual(c6["updated"], 0)

    def test_tampered_host_archive_version_bump_inventory_drift_and_corrupt_state_fail_closed(
        self,
    ):
        for i in range(1, 4):
            _insert_session(
                self.conn, f"ses_t_{i:03d}", str(self.project), title=f"T{i}"
            )
        self._run_quit_pass()
        st = box.session_state(self.ws_path)
        archives = self.ws_dir / "history"

        # 1. Tamper 1 host archive file on disk -> ONLY that session fails parallel check & heals!
        target_1 = archives / (st["host_sessions"]["ses_t_001"] + ".json")
        target_1.write_text('{"tampered": true}\n', encoding="utf-8")
        self.srv.clear_requests()
        c1 = self._run_quit_pass()
        self.assertEqual(c1["exported"], 1)
        self.assertEqual(c1["unchanged"], 3)
        self.assertTrue(all("ses_t_001" in p for p in self.srv.export_requests()))
        # Healed archive matches checkpoint again!
        self.assertTrue(
            box._archive_matches_checkpoint(
                target_1,
                st["synced"]["ses_t_001"],
                st["db_hashes"]["ses_t_001"]["size"],
            )
        )

        # 2. Wrong permissions (0o644) on host archive -> fails check & heals back to 0o600!
        target_2 = archives / (st["host_sessions"]["ses_t_002"] + ".json")
        target_2.chmod(0o644)
        self.srv.clear_requests()
        c2 = self._run_quit_pass()
        self.assertEqual(c2["exported"], 1)
        self.assertTrue(all("ses_t_002" in p for p in self.srv.export_requests()))
        self.assertEqual(stat.S_IMODE(target_2.lstat().st_mode), 0o600)

        # 3. Live inventory JSON change (without touching SQLite!) invalidates inventory_sha256!
        self.srv.extra_inventory_fields["ses_t_003"] = {"customBadge": "changed"}
        self.srv.clear_requests()
        c3 = self._run_quit_pass()
        self.assertEqual(c3["exported"], 1)
        self.assertTrue(all("ses_t_003" in p for p in self.srv.export_requests()))
        self.srv.extra_inventory_fields.clear()

        # 4. opencode_version bump invalidates ALL db_hashes ctx -> exports all 3 & re-seeds!
        self.data["opencode_version"] = "2.5.2"
        self.srv.clear_requests()
        c4 = self._run_quit_pass()
        self.assertEqual(c4["exported"], 3)
        self.assertEqual(c4["unchanged"], 3)
        # Immediately warm again under 2.5.2!
        self.srv.clear_requests()
        c5 = self._run_quit_pass()
        self.assertEqual(c5["exported"], 0)
        self.assertEqual(c5["unchanged"], 3)

        # 5. Corrupt non-dict db_hashes fails closed and self-heals!
        bad = box.session_state(self.ws_path)
        bad["db_hashes"] = ["corrupted"]
        box.atomic_json(box.session_file(self.ws_path), bad)
        self.srv.clear_requests()
        c6 = self._run_quit_pass()
        self.assertEqual(c6["exported"], 3)
        healed = box.session_state(self.ws_path)
        self.assertIsInstance(healed["db_hashes"], dict)
        self.assertEqual(
            set(healed["db_hashes"]), {"ses_t_001", "ses_t_002", "ses_t_003"}
        )

        # 6. Symlinked host archive fails _archive_matches_checkpoint and heals cleanly!
        sym_real = self.root / "real_copy.json"
        sym_real.write_bytes(target_1.read_bytes())
        os.chmod(sym_real, 0o600)
        target_1.unlink()
        target_1.symlink_to(sym_real)
        self.srv.clear_requests()
        c_sym = self._run_quit_pass()
        self.assertEqual(c_sym["exported"], 1)
        self.assertTrue(all("ses_t_001" in p for p in self.srv.export_requests()))
        self.assertFalse(target_1.is_symlink())
        self.assertEqual(stat.S_IMODE(target_1.lstat().st_mode), 0o600)

        # 7. SQLite schema DDL change invalidates ALL db_hashes and re-seeds!
        self.conn.execute("ALTER TABLE session_v2 ADD COLUMN schema_bump TEXT")
        self.conn.commit()
        self.srv.clear_requests()
        c_ddl = self._run_quit_pass()
        self.assertEqual(c_ddl["exported"], 3)
        self.assertEqual(c_ddl["unchanged"], 3)
        self.srv.clear_requests()
        c_ddl_warm = self._run_quit_pass()
        self.assertEqual(c_ddl_warm["exported"], 0)

        # 8. 1-bit changes in session_v2 and session_message (time_updated UNCHANGED!)
        self.conn.execute("UPDATE session_v2 SET title = 'T1!' WHERE id = 'ses_t_001'")
        self.conn.execute(
            "UPDATE session_message SET data = ? WHERE session_id = 'ses_t_002'",
            (json.dumps({"text": "hellp ses_t_002"}),),
        )
        self.conn.commit()
        self.srv.clear_requests()
        c_mut = self._run_quit_pass()
        self.assertEqual(c_mut["exported"], 2)
        self.assertEqual(c_mut["updated"], 2)
        self.assertEqual(c_mut["unchanged"], 1)
        self.assertFalse(any("ses_t_003" in p for p in self.srv.export_requests()))

        # 9. Deleting a session prunes it from db_hashes in refresh_sessions!
        self.conn.execute("DELETE FROM session_v2 WHERE id = 'ses_t_003'")
        self.conn.commit()
        c7 = self._run_quit_pass()
        self.assertEqual(c7["sessions"], 2)
        self.assertEqual(c7["exported"], 0)
        pruned = box.session_state(self.ws_path)
        self.assertNotIn("ses_t_003", pruned["db_hashes"])
        self.assertEqual(set(pruned["db_hashes"]), {"ses_t_001", "ses_t_002"})

        # 10. An unchanged pass where DB snapshot is unavailable (e.g. non-Quit sync)
        #     preserves valid db_hashes, whereas an update without DB snapshot pops them!
        c_unavail_unchanged = self._run_quit_pass(db_path=self.root / "absent.db")
        self.assertEqual(c_unavail_unchanged["exported"], 2)
        self.assertEqual(c_unavail_unchanged["unchanged"], 2)
        self.assertEqual(
            set(box.session_state(self.ws_path)["db_hashes"]),
            {"ses_t_001", "ses_t_002"},
        )
        self.conn.execute(
            "UPDATE session_v2 SET title = 'T1-no-db' WHERE id = 'ses_t_001'"
        )
        self.conn.commit()
        c_unavail_updated = self._run_quit_pass(db_path=self.root / "absent.db")
        self.assertEqual(c_unavail_updated["updated"], 1)
        st_after_unavail = box.session_state(self.ws_path)
        self.assertNotIn("ses_t_001", st_after_unavail["db_hashes"])
        self.assertIn("ses_t_002", st_after_unavail["db_hashes"])

    def test_settled_omitted_interrupted_session_cached_in_db_hashes_with_integrity_and_warning(
        self,
    ):
        _insert_session(self.conn, "ses_clean", str(self.project), title="Clean")
        _insert_session(self.conn, "ses_omit", str(self.project), title="Interrupted")
        self.srv.interrupted_sids.add("ses_omit")

        c1 = self._run_quit_pass()
        self.assertEqual(c1["exported"], 2)
        self.assertEqual(c1["interrupted"], 1)
        st = box.session_state(self.ws_path)
        self.assertIn("ses_clean", st["db_hashes"])
        self.assertNotIn("interrupted", st["db_hashes"]["ses_clean"])
        self.assertIn("ses_omit", st["db_hashes"])
        self.assertIs(st["db_hashes"]["ses_omit"].get("interrupted"), True)
        self.assertIn("db_snapshot_stamp", st)
        self.assertNotIn("ses_omit", st["db_snapshot_stamp"]["ineligible"])

        # Warm Quit: BOTH ses_clean and settled ses_omit hit db_hashes (0 HTTP exports),
        # while STILL preserving counts["interrupted"] == 1!
        self.srv.clear_requests()
        c2 = self._run_quit_pass()
        self.assertEqual(c2["exported"], 0)
        self.assertEqual(c2["unchanged"], 2)
        self.assertEqual(c2["interrupted"], 1)
        self.assertEqual(self.srv.export_requests(), [])

        # Tampering with the interrupted flag (dropping it or setting False/1) MUST
        # fail closed on ctx/schema validation and fall back to checked HTTP export.
        for tamper_label, mutate in (
            ("drop-interrupted", lambda e: e.pop("interrupted", None)),
            ("set-false", lambda e: e.__setitem__("interrupted", False)),
            ("set-int-1", lambda e: e.__setitem__("interrupted", 1)),
        ):
            with self.subTest(tamper=tamper_label):
                st_bad = box.session_state(self.ws_path)
                mutate(st_bad["db_hashes"]["ses_omit"])
                box.atomic_json(box.session_file(self.ws_path), st_bad)
                self.srv.clear_requests()
                c_tamper = self._run_quit_pass()
                self.assertEqual(c_tamper["exported"], 1)
                self.assertEqual(c_tamper["unchanged"], 2)
                self.assertEqual(c_tamper["interrupted"], 1)
                self.assertTrue(
                    all("ses_omit" in p for p in self.srv.export_requests())
                )
                self.assertIs(
                    box.session_state(self.ws_path)["db_hashes"]["ses_omit"].get(
                        "interrupted"
                    ),
                    True,
                )

        # Forging interrupted=True on a clean session also fails closed on ctx.
        st_forge = box.session_state(self.ws_path)
        st_forge["db_hashes"]["ses_clean"]["interrupted"] = True
        box.atomic_json(box.session_file(self.ws_path), st_forge)
        self.srv.clear_requests()
        c_forge = self._run_quit_pass()
        self.assertEqual(c_forge["exported"], 1)
        self.assertEqual(c_forge["interrupted"], 1)
        self.assertTrue(all("ses_clean" in p for p in self.srv.export_requests()))
        self.assertNotIn(
            "interrupted", box.session_state(self.ws_path)["db_hashes"]["ses_clean"]
        )

        # Guarded purge still excludes settled interrupted sessions from db_hashes.
        archives = self.ws_dir / "history"
        st_now = box.session_state(self.ws_path)
        with lhs.LiveExportWorker(
            self.srv.endpoint,
            str(self.project),
            local=True,
            version="2.5.1",
            db_path=str(self.db_path),
        ) as worker:
            snap = worker.db_session_hashes()
            inv = worker.sessions()
        inv_map = {item["id"]: box._inventory_item_sha256(item) for item in inv}
        live = {**self.srv.endpoint, "workspace": self.data["id"]}
        t_live = workspace_service.CONNECTION.set(live)
        t_quit = box._QUIT_EXPORT_CONNECTION.set(live)
        t_worker = box._LIVE_EXPORT_WORKER.set(object())
        t_purge = box._GUARDED_PURGE_HISTORY.set(object())
        try:
            self.assertFalse(
                box._eligible_db_hash(
                    self.data,
                    st_now,
                    "ses_omit",
                    archives,
                    db_snapshot=snap,
                    inventory_by_sid=inv_map,
                )
            )
        finally:
            box._GUARDED_PURGE_HISTORY.reset(t_purge)
            box._LIVE_EXPORT_WORKER.reset(t_worker)
            box._QUIT_EXPORT_CONNECTION.reset(t_quit)
            workspace_service.CONNECTION.reset(t_live)

        # Mutating ses_omit in SQLite invalidates live_db_sha -> fails closed and
        # refreshes interrupted state if the omitted stub is resolved.
        self.srv.interrupted_sids.discard("ses_omit")
        self.conn.execute(
            "INSERT INTO session_message (id, session_id, type, seq, time_created, time_updated, data) "
            "VALUES (?, ?, 'user', 99, 2000, 2000, '{}')",
            ("msg_ses_omit_resolved", "ses_omit"),
        )
        self.conn.commit()
        self.srv.clear_requests()
        c_res = self._run_quit_pass()
        self.assertEqual(c_res["exported"], 1)
        self.assertEqual(c_res["interrupted"], 0)
        self.assertTrue(all("ses_omit" in p for p in self.srv.export_requests()))
        self.assertNotIn(
            "interrupted", box.session_state(self.ws_path)["db_hashes"]["ses_omit"]
        )

    def test_exclusion_contexts_strictly_disable_db_hash_fastpath(self):
        _insert_session(self.conn, "ses_guard", str(self.project))
        self._run_quit_pass()
        st = box.session_state(self.ws_path)
        archives = self.ws_dir / "history"
        with lhs.LiveExportWorker(
            self.srv.endpoint,
            str(self.project),
            local=True,
            version="2.5.1",
            db_path=str(self.db_path),
        ) as worker:
            snap = worker.db_session_hashes()
            inv = worker.sessions()
        inv_map = {item["id"]: box._inventory_item_sha256(item) for item in inv}
        live = {**self.srv.endpoint, "workspace": self.data["id"]}

        # Without _QUIT_EXPORT_CONNECTION -> _sync_sessions MUST NOT skip HTTP export!
        self.srv.clear_requests()
        c_no_quit = self._run_quit_pass(set_quit_connection=False)
        self.assertEqual(c_no_quit["exported"], 1)
        self.assertTrue(self.srv.export_requests())

        # Direct exclusion check across every safeguard ContextVar.
        t_live = workspace_service.CONNECTION.set(live)
        t_quit = box._QUIT_EXPORT_CONNECTION.set(live)
        t_worker = box._LIVE_EXPORT_WORKER.set(object())
        try:
            self.assertTrue(
                box._eligible_db_hash(
                    self.data,
                    st,
                    "ses_guard",
                    archives,
                    db_snapshot=snap,
                    inventory_by_sid=inv_map,
                )
            )
            for ctx_var in (
                history_reader.CURRENT,
                box._GUARDED_PURGE_HISTORY,
                history_recovery.FENCE,
                runtime_safeguard._ACTIVE,
                box._QUIET_SYNC_BINDING,
                workspace_service._QUIET_HISTORY_SOURCE,
            ):
                tok = ctx_var.set(object())
                try:
                    self.assertFalse(
                        box._eligible_db_hash(
                            self.data,
                            st,
                            "ses_guard",
                            archives,
                            db_snapshot=snap,
                            inventory_by_sid=inv_map,
                        )
                    )
                finally:
                    ctx_var.reset(tok)
        finally:
            box._LIVE_EXPORT_WORKER.reset(t_worker)
            box._QUIT_EXPORT_CONNECTION.reset(t_quit)
            workspace_service.CONNECTION.reset(t_live)

    def test_lone_utf16_surrogate_in_session_title_succeeds_cleanly(self):
        surrogate_title = "title\ud83d"
        digest = box._inventory_item_sha256(
            {"id": "ses_surr", "title": surrogate_title}
        )
        self.assertTrue(box._valid_sha256(digest))

        _insert_session(self.conn, "ses_surr", str(self.project), title="SafeBase")
        self.srv.extra_inventory_fields["ses_surr"] = {"title": surrogate_title}
        c1 = self._run_quit_pass()
        self.assertEqual(c1["exported"], 1)
        self.assertEqual(c1["updated"], 1)
        self.assertIn("ses_surr", box.session_state(self.ws_path)["db_hashes"])

        self.srv.clear_requests()
        c2 = self._run_quit_pass()
        self.assertEqual(c2["exported"], 0)
        self.assertEqual(c2["unchanged"], 1)

    def test_db_session_hashes_live_worker_timeout_preserves_read_failed_and_never_swallows(
        self,
    ):
        _insert_session(self.conn, "ses_to", str(self.project), title="TimeoutCheck")
        self._run_quit_pass()

        for category, expected_msg in (
            ("timeout", "OpenCode 2.x history worker timed out."),
            ("transport", opencode_v2_io.HISTORY_TRANSPORT),
        ):
            live = {**self.srv.endpoint, "workspace": self.data["id"]}
            counts = dict.fromkeys(
                (
                    "sessions",
                    "exported",
                    "unchanged",
                    "updated",
                    "pending",
                    "interrupted",
                ),
                0,
            )
            with lhs.LiveExportWorker(
                self.srv.endpoint,
                str(self.project),
                local=True,
                version="2.5.1",
                db_path=str(self.db_path),
            ) as worker:
                export_called = {"n": 0}
                orig_run = worker.run

                def spy_run(action, **kw):
                    if action == "export":
                        export_called["n"] += 1
                    return orig_run(action, **kw)

                def fail_db(timeout=60.0):
                    worker._failed = True
                    raise lhs.LiveWorkerError(
                        category, history_source_cleanup_failed=True
                    )

                worker.run = spy_run
                worker.db_session_hashes = fail_db

                t_live = workspace_service.CONNECTION.set(live)
                t_worker = box._LIVE_EXPORT_WORKER.set(worker)
                t_quit = box._QUIT_EXPORT_CONNECTION.set(live)
                try:
                    with (
                        patch.object(box, "state_root", return_value=self.state_root),
                        self.assertRaises(box.BoxError) as raised,
                    ):
                        box._sync_sessions(
                            self.ws_path,
                            self.data,
                            time.monotonic(),
                            "private-endpoint",
                            counts,
                        )
                finally:
                    box._QUIT_EXPORT_CONNECTION.reset(t_quit)
                    box._LIVE_EXPORT_WORKER.reset(t_worker)
                    workspace_service.CONNECTION.reset(t_live)

                self.assertEqual(str(raised.exception), expected_msg)
                self.assertTrue(
                    getattr(raised.exception, "history_source_read_failed", False)
                )
                self.assertTrue(
                    getattr(raised.exception, "history_source_cleanup_failed", False)
                )
                self.assertEqual(export_called["n"], 0)

    def test_launch_client_forwards_selected_and_touched_sessions_and_unclean_stop(
        self,
    ):
        captured = []

        def fake_sync_sessions(path, data, *, announce=True):
            captured.append(
                (
                    box._QUIT_EXPORT_CONNECTION.get(),
                    box._QUIT_FORCE_FULL_SESSIONS.get(),
                )
            )
            return True

        def run_launch(
            *,
            clean_stop: bool,
            command: str = "start",
            exit_code: int = 0,
            new_session: bool = False,
            model: str | None = None,
        ):
            captured.clear()
            owner = workspace_service.Owner.__new__(workspace_service.Owner)
            owner.connection = {
                "url": "http://127.0.0.1:42424",
                "password": "p" * 48,
                "workspace": self.data["id"],
            }
            owner.ready = True
            owner.closing = True
            owner.clients = 0
            owner._named_stop_token = None
            owner._guest_stop_token = None
            owner._stop_token = None
            owner.child = None
            owner.publish = MagicMock()
            owner.wait_clients = MagicMock()
            owner.set_live_history_sync = MagicMock()

            args = MagicMock()
            args.command = command
            args.new = new_session
            args.model = model
            args.resume = not new_session
            args.host_drop = None
            args.web_session = None
            args._activity_timeline = False
            args._inline_timestamps = False

            fake_live = MagicMock()
            fake_live.is_alive.return_value = False
            fake_live.stop.return_value = {
                "clean_stop": clean_stop,
                "touched_sessions": ["ses_bg_touched"],
            }
            fake_live.touched_sessions.return_value = frozenset({"ses_bg_touched"})

            def fake_api(_box, _data, _conn, method, route, payload=None):
                if method == "POST" and route == "/api/session":
                    return {"data": {"id": "ses_created"}}
                return {"data": {}}

            with (
                patch.object(
                    box, "refresh_sessions", return_value={"last": "ses_selected"}
                ),
                patch.object(workspace_service, "api", side_effect=fake_api),
                patch.object(box, "effective_live_history_sync", return_value=True),
                patch.object(
                    box, "effective_live_history_sync_sidebar", return_value=False
                ),
                patch.object(box, "effective_host_file_open", return_value=False),
                patch.object(box, "effective_host_drop", return_value=False),
                patch.object(box, "effective_host_clipboard", return_value=False),
                patch.object(
                    box, "_client_features_sidebar_payload", return_value=None
                ),
                patch.object(
                    workspace_service, "live_worker_eligible", return_value=True
                ),
                patch.object(host_archive_service, "_can_pin_child", return_value=True),
                patch.object(lhs, "LiveBackgroundSync", return_value=fake_live),
                patch.object(
                    workspace_service,
                    "client_command",
                    return_value=["/usr/bin/true"],
                ),
                patch.object(box, "run_native_tui", return_value=exit_code),
                patch.object(workspace_service, "web_session", return_value=exit_code),
                patch.object(workspace_service, "cancel_background_jobs_on_exit"),
                patch.object(workspace_service, "wait_history"),
                patch.object(box, "sync_sessions", side_effect=fake_sync_sessions),
            ):
                rc = box.launch_client(
                    self.ws_path, self.data, args, "2.5.1", None, owner=owner
                )
            return (*captured[0], rc)

        # Plain resumed selected_session is NOT forced out of cryptographic db_hashes
        # (only bg-touched sessions are forced), avoiding wasted huge-session re-exports.
        quit_conn, forced, rc = run_launch(clean_stop=True)
        self.assertIsNotNone(quit_conn)
        self.assertEqual(forced, frozenset({"ses_bg_touched"}))
        self.assertEqual(rc, 0)

        # Ordinary Ctrl+C (SIGINT -> exit 130) TUI quit on start/reset after
        # verified history-wait still enables the cryptographic db_hashes Quit
        # fastpath while preserving the original 130 client exit code.
        for cmd in ("start", "reset"):
            sigint_conn, sigint_forced, sigint_rc = run_launch(
                clean_stop=True, command=cmd, exit_code=130
            )
            self.assertIsNotNone(sigint_conn)
            self.assertEqual(sigint_forced, frozenset({"ses_bg_touched"}))
            self.assertEqual(sigint_rc, 130)

        # Non-SIGINT nonzero exits on start/reset still disable `_QUIT_EXPORT_CONNECTION`.
        for cmd in ("start", "reset"):
            for bad_code in (1, 137):
                bad_conn, _, bad_rc = run_launch(
                    clean_stop=True, command=cmd, exit_code=bad_code
                )
                self.assertIsNone(bad_conn)
                self.assertEqual(bad_rc, bad_code)

        # Newly created sessions and model-mutated selected sessions ARE forced.
        _, forced_new, _ = run_launch(clean_stop=True, new_session=True)
        self.assertEqual(forced_new, frozenset({"ses_created", "ses_bg_touched"}))
        _, forced_model, _ = run_launch(clean_stop=True, model="prov/mod")
        self.assertEqual(forced_model, frozenset({"ses_selected", "ses_bg_touched"}))

        # Owning `oc-box web` clean exit enables the same cryptographic Quit
        # connection and touched-session forwarding.
        web_quit_conn, web_forced, web_rc = run_launch(clean_stop=True, command="web")
        self.assertIsNotNone(web_quit_conn)
        self.assertEqual(web_forced, frozenset({"ses_bg_touched"}))
        self.assertEqual(web_rc, 0)

        # Non-zero `oc-box web` exits (including 130) still disable `_QUIT_EXPORT_CONNECTION`.
        for web_bad in (1, 130):
            web_fail_conn, _, web_bad_rc = run_launch(
                clean_stop=True, command="web", exit_code=web_bad
            )
            self.assertIsNone(web_fail_conn)
            self.assertEqual(web_bad_rc, web_bad)

        # Legacy stop dict without write_clean falls back to clean_stop=False -> _QUIT_FORCE_ALL.
        quit_conn2, forced2, _ = run_launch(clean_stop=False)
        self.assertIsNotNone(quit_conn2)
        self.assertIs(forced2, box._QUIT_FORCE_ALL)

    def test_launch_client_decouples_readonly_worker_abort_from_quit_force_all(self):
        captured = []

        def fake_sync_sessions(path, data, *, announce=True):
            captured.append(box._QUIT_FORCE_FULL_SESSIONS.get())
            return True

        def run_case(*, clean_stop: bool, write_clean: bool):
            captured.clear()
            owner = workspace_service.Owner.__new__(workspace_service.Owner)
            owner.connection = {
                "url": "http://127.0.0.1:42424",
                "password": "p" * 48,
                "workspace": self.data["id"],
            }
            owner.ready = True
            owner.closing = True
            owner.clients = 0
            owner._named_stop_token = None
            owner._guest_stop_token = None
            owner._stop_token = None
            owner.child = None
            owner.publish = MagicMock()
            owner.wait_clients = MagicMock()
            owner.set_live_history_sync = MagicMock()

            args = MagicMock()
            args.command = "start"
            args.new = False
            args.model = None
            args.resume = True
            args.host_drop = None
            args._activity_timeline = False
            args._inline_timestamps = False

            fake_live = MagicMock()
            fake_live.is_alive.return_value = False
            fake_live.stop.return_value = {
                "clean_stop": clean_stop,
                "write_clean": write_clean,
                "touched_sessions": ["ses_bg_touched"],
            }
            fake_live.touched_sessions.return_value = frozenset({"ses_bg_touched"})

            with (
                patch.object(
                    box, "refresh_sessions", return_value={"last": "ses_selected"}
                ),
                patch.object(box, "effective_live_history_sync", return_value=True),
                patch.object(
                    box, "effective_live_history_sync_sidebar", return_value=False
                ),
                patch.object(box, "effective_host_file_open", return_value=False),
                patch.object(box, "effective_host_drop", return_value=False),
                patch.object(box, "effective_host_clipboard", return_value=False),
                patch.object(
                    box, "_client_features_sidebar_payload", return_value=None
                ),
                patch.object(
                    workspace_service, "live_worker_eligible", return_value=True
                ),
                patch.object(host_archive_service, "_can_pin_child", return_value=True),
                patch.object(lhs, "LiveBackgroundSync", return_value=fake_live),
                patch.object(
                    workspace_service,
                    "client_command",
                    return_value=["/usr/bin/true"],
                ),
                patch.object(box, "run_native_tui", return_value=0),
                patch.object(workspace_service, "cancel_background_jobs_on_exit"),
                patch.object(workspace_service, "wait_history"),
                patch.object(box, "sync_sessions", side_effect=fake_sync_sessions),
            ):
                box.launch_client(
                    self.ws_path, self.data, args, "2.5.1", None, owner=owner
                )
            return captured[0]

        # Read-only worker abort (clean_stop=False, write_clean=True, thread stopped)
        # MUST NOT set _QUIT_FORCE_ALL; bg-touched sessions remain forced!
        forced_ro = run_case(clean_stop=False, write_clean=True)
        self.assertIsNot(forced_ro, box._QUIT_FORCE_ALL)
        self.assertEqual(forced_ro, frozenset({"ses_bg_touched"}))

        # Uncertain host write failure (write_clean=False) MUST still force ALL!
        forced_wr = run_case(clean_stop=True, write_clean=False)
        self.assertIs(forced_wr, box._QUIT_FORCE_ALL)

    def test_transient_mid_post_mismatch_retries_once_and_non_transient_does_not_retry(
        self,
    ):
        import io

        for i in range(1, 4):
            _insert_session(
                self.conn, f"ses_r_{i:03d}", str(self.project), title=f"R{i}"
            )
        self._run_quit_pass()

        def run_with_sequence(seq):
            calls = []
            sleeps = []
            out = io.StringIO()
            counts = dict.fromkeys(
                (
                    "sessions",
                    "exported",
                    "unchanged",
                    "updated",
                    "pending",
                    "interrupted",
                ),
                0,
            )
            live = {**self.srv.endpoint, "workspace": self.data["id"]}
            self.srv.clear_requests()
            with lhs.LiveExportWorker(
                self.srv.endpoint,
                str(self.project),
                local=True,
                version="2.5.1",
                db_path=str(self.db_path),
            ) as worker:
                orig_db = worker.db_session_hashes

                def scripted_db(timeout=60.0):
                    idx = len(calls)
                    calls.append(idx)
                    item = seq[idx]
                    return orig_db(timeout=timeout) if item == "REAL" else item

                worker.db_session_hashes = scripted_db
                t_live = workspace_service.CONNECTION.set(live)
                t_worker = box._LIVE_EXPORT_WORKER.set(worker)
                t_quit = box._QUIT_EXPORT_CONNECTION.set(live)
                t_force = box._QUIT_FORCE_FULL_SESSIONS.set(())
                try:
                    with (
                        patch.object(box, "state_root", return_value=self.state_root),
                        patch.object(
                            box.lifecycle_output, "concise", return_value=False
                        ),
                        patch.object(
                            box.time, "sleep", side_effect=lambda d: sleeps.append(d)
                        ),
                        patch("sys.stdout", out),
                    ):
                        box._sync_sessions(
                            self.ws_path,
                            self.data,
                            time.monotonic(),
                            "private-endpoint",
                            counts,
                        )
                finally:
                    box._QUIT_FORCE_FULL_SESSIONS.reset(t_force)
                    box._QUIT_EXPORT_CONNECTION.reset(t_quit)
                    box._LIVE_EXPORT_WORKER.reset(t_worker)
                    workspace_service.CONNECTION.reset(t_live)
            return counts, calls, sleeps, out.getvalue()

        # 1. Transient mid-post-mismatch retries ONCE after 0.2s and succeeds on attempt 2!
        c1, calls1, sleeps1, out1 = run_with_sequence(
            [
                {"ok": True, "available": False, "reason": "mid-post-mismatch"},
                "REAL",
            ]
        )
        self.assertEqual(len(calls1), 2)
        self.assertEqual(sleeps1, [0.2])
        self.assertEqual(c1["exported"], 0)
        self.assertEqual(c1["unchanged"], 3)
        self.assertEqual(self.srv.export_requests(), [])
        self.assertIn("db_fastpath=3,", out1)

        # 2. Persistent mid-post-mismatch caps at 2 attempts (1 retry max) & logs reason!
        c2, calls2, sleeps2, out2 = run_with_sequence(
            [
                {"ok": True, "available": False, "reason": "mid-post-mismatch"},
                {"ok": True, "available": False, "reason": "mid-post-mismatch"},
            ]
        )
        self.assertEqual(len(calls2), 2)
        self.assertEqual(sleeps2, [0.2])
        self.assertEqual(c2["exported"], 3)
        self.assertIn("db_fastpath=0(mid-post-mismatch),", out2)

        # 3. Non-transient reason (journal-present) NEVER retries (1 attempt, 0 sleeps)!
        c3, calls3, sleeps3, out3 = run_with_sequence(
            [{"ok": True, "available": False, "reason": "journal-present"}]
        )
        self.assertEqual(len(calls3), 1)
        self.assertEqual(sleeps3, [])
        self.assertEqual(c3["exported"], 3)
        self.assertIn("db_fastpath=0(journal-present),", out3)

    def test_eligible_export_digest_reuses_verified_archives_without_double_hashing(
        self,
    ):
        for i in range(1, 4):
            _insert_session(
                self.conn, f"ses_v_{i:03d}", str(self.project), title=f"V{i}"
            )
        self._run_quit_pass()
        st = box.session_state(self.ws_path)
        archives = self.ws_dir / "history"

        # 1. Direct unit check: verified_archives={sid: True/False} skips _archive_matches_checkpoint!
        t_worker = box._LIVE_EXPORT_WORKER.set(object())
        try:
            with patch.object(
                box,
                "_archive_matches_checkpoint",
                side_effect=AssertionError("should not re-hash"),
            ):
                got_ok = box._eligible_export_digest(
                    self.data,
                    st,
                    "ses_v_001",
                    archives,
                    verified_archives={"ses_v_001": True},
                )
                self.assertEqual(got_ok, st["export_digests"]["ses_v_001"]["sha256"])
                got_bad = box._eligible_export_digest(
                    self.data,
                    st,
                    "ses_v_002",
                    archives,
                    verified_archives={"ses_v_002": False},
                )
                self.assertIsNone(got_bad)
        finally:
            box._LIVE_EXPORT_WORKER.reset(t_worker)

        # 2. End-to-end _sync_sessions fallback when db_snapshot is unavailable:
        #    8-thread pool hashes each of the 3 archives ONCE, then _eligible_export_digest
        #    reuses verified_archives with ZERO second hashing calls!
        match_calls = []
        orig_match = box._archive_matches_checkpoint

        def spy_match(target, checkpoint, size):
            match_calls.append(Path(target).name)
            return orig_match(target, checkpoint, size)

        counts = dict.fromkeys(
            ("sessions", "exported", "unchanged", "updated", "pending", "interrupted"),
            0,
        )
        live = {**self.srv.endpoint, "workspace": self.data["id"]}
        with lhs.LiveExportWorker(
            self.srv.endpoint,
            str(self.project),
            local=True,
            version="2.5.1",
            db_path=str(self.db_path),
        ) as worker:
            worker.db_session_hashes = lambda timeout=60.0: {
                "ok": True,
                "available": False,
                "reason": "journal-present",
            }
            t_live = workspace_service.CONNECTION.set(live)
            t_worker = box._LIVE_EXPORT_WORKER.set(worker)
            t_quit = box._QUIT_EXPORT_CONNECTION.set(live)
            t_force = box._QUIT_FORCE_FULL_SESSIONS.set(())
            try:
                with (
                    patch.object(box, "state_root", return_value=self.state_root),
                    patch.object(
                        box, "_archive_matches_checkpoint", side_effect=spy_match
                    ),
                ):
                    box._sync_sessions(
                        self.ws_path,
                        self.data,
                        time.monotonic(),
                        "private-endpoint",
                        counts,
                    )
            finally:
                box._QUIT_FORCE_FULL_SESSIONS.reset(t_force)
                box._QUIT_EXPORT_CONNECTION.reset(t_quit)
                box._LIVE_EXPORT_WORKER.reset(t_worker)
                workspace_service.CONNECTION.reset(t_live)
        self.assertEqual(counts["exported"], 3)
        self.assertEqual(counts["unchanged"], 3)
        # Exactly 3 calls total (once per session in the parallel pool), NOT 6!
        self.assertEqual(len(match_calls), 3)

        # 3. Sessions forced via force_full or with db_hashes popped (as after
        #    LiveBackgroundSync) are ALSO pre-verified in the parallel pool once,
        #    not hashed serially in _eligible_export_digest!
        st_pop = box.session_state(self.ws_path)
        st_pop["db_hashes"].pop("ses_v_002", None)
        box.atomic_json(box.session_file(self.ws_path), st_pop)
        match_calls.clear()
        counts2 = dict.fromkeys(
            ("sessions", "exported", "unchanged", "updated", "pending", "interrupted"),
            0,
        )
        with lhs.LiveExportWorker(
            self.srv.endpoint,
            str(self.project),
            local=True,
            version="2.5.1",
            db_path=str(self.db_path),
        ) as worker2:
            t_live = workspace_service.CONNECTION.set(live)
            t_worker = box._LIVE_EXPORT_WORKER.set(worker2)
            t_quit = box._QUIT_EXPORT_CONNECTION.set(live)
            t_force = box._QUIT_FORCE_FULL_SESSIONS.set(frozenset({"ses_v_001"}))
            try:
                with (
                    patch.object(box, "state_root", return_value=self.state_root),
                    patch.object(
                        box, "_archive_matches_checkpoint", side_effect=spy_match
                    ),
                ):
                    box._sync_sessions(
                        self.ws_path,
                        self.data,
                        time.monotonic(),
                        "private-endpoint",
                        counts2,
                    )
            finally:
                box._QUIT_FORCE_FULL_SESSIONS.reset(t_force)
                box._QUIT_EXPORT_CONNECTION.reset(t_quit)
                box._LIVE_EXPORT_WORKER.reset(t_worker)
                workspace_service.CONNECTION.reset(t_live)
        # ses_v_003 hits db_fastpath; ses_v_001 (force_full) and ses_v_002 (db_hashes popped)
        # export with if_not_match, reusing their single parallel archive verification.
        self.assertEqual(counts2["exported"], 2)
        self.assertEqual(counts2["unchanged"], 3)
        self.assertEqual(len(match_calls), 3)

    def test_quit_fastpath_with_blobs_and_unrelated_schema_table(self):
        _insert_session(
            self.conn, "ses_b1", str(self.project), title="WithBlob", updated=100
        )
        _insert_session(
            self.conn, "ses_b2", str(self.project), title="Plain", updated=100
        )
        self.conn.execute(
            "INSERT INTO blob_v2 (id, session_id, hash) VALUES ('blob1', 'ses_b1', 'hash_orig')"
        )
        self.conn.execute(
            "INSERT INTO blob_ref (session_id, message_id, hash, seq) "
            "VALUES ('ses_b1', 'msg_ses_b1_1', 'hash_orig', 1)"
        )
        self.conn.commit()

        # 1. Cold Quit seeds db_hashes for BOTH ses_b1 (with valid blobs!) and ses_b2.
        c1 = self._run_quit_pass()
        self.assertEqual(c1["exported"], 2)
        self.assertEqual(c1["updated"], 2)
        st = box.session_state(self.ws_path)
        self.assertEqual(set(st["db_hashes"]), {"ses_b1", "ses_b2"})

        # 2. Adding an unrelated metadata table (kv_v2) preserves schema_sha256 -> 0 HTTP exports!
        self.conn.execute("CREATE TABLE kv_v2 (k TEXT PRIMARY KEY, v TEXT)")
        self.conn.commit()
        self.srv.clear_requests()
        c2 = self._run_quit_pass()
        self.assertEqual(c2["exported"], 0)
        self.assertEqual(c2["unchanged"], 2)
        self.assertEqual(self.srv.export_requests(), [])

        # 3. 1-bit change in blob_v2.hash with UNCHANGED time_updated invalidates ONLY ses_b1!
        self.conn.execute("UPDATE blob_v2 SET hash = 'hash_orih' WHERE id = 'blob1'")
        self.conn.commit()
        self.srv.clear_requests()
        c3 = self._run_quit_pass()
        self.assertEqual(c3["exported"], 1)
        self.assertEqual(c3["unchanged"], 2)
        self.assertTrue(all("ses_b1" in p for p in self.srv.export_requests()))
        self.assertFalse(any("ses_b2" in p for p in self.srv.export_requests()))


class LiveBackgroundSyncDigestAndTouchedTests(unittest.TestCase):
    """Verify LiveBackgroundSync seeds export_digests, uses if_not_match, and tracks touched sessions."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="oc-bgfast-")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.state_root = self.root / "state"
        self.ws_id = "e" * 32
        self.ws_dir = self.state_root / "workspaces" / self.ws_id
        self.ws_dir.mkdir(parents=True, mode=0o700)
        (self.ws_dir / "controller").mkdir(mode=0o700)
        (self.ws_dir / "history").mkdir(mode=0o700)
        self.project = self.root / "project"
        self.project.mkdir(mode=0o700)
        self.db_path = self.root / "oc-box-v2.db"
        self.conn = sqlite3.connect(str(self.db_path))
        self.addCleanup(self.conn.close)
        _create_v2_schema(self.conn)
        self.srv = _SqliteBackedServer(str(self.project), self.db_path)
        self.addCleanup(self.srv.close)

        self.data = {
            "id": self.ws_id,
            "project": str(self.project),
            "opencode_version": "2.5.1",
            "container": "e" * 64,
        }
        self.ws_path = self.ws_dir / "workspace.json"
        self.ws_path.write_text(json.dumps(self.data), encoding="utf-8")
        self.stop_token = workspace_control.capture(self.ws_path)
        self.host_env = {"XDG_STATE_HOME": str(self.root / "host-state")}
        Path(self.host_env["XDG_STATE_HOME"]).mkdir(parents=True, mode=0o700)

    def _fake_direct(
        self,
        executable,
        env,
        cwd,
        archive_id,
        payload_bytes,
        *,
        replace=False,
        expected_version=None,
        gate=contextlib.nullcontext,
        deadline=None,
        **kwargs,
    ):
        with gate():
            parsed = json.loads(payload_bytes.decode("utf-8"))
            info = json.loads(json.dumps(parsed["info"]))
            info["location"] = {"directory": str(cwd)}
            return {"info": info, "messages": parsed["messages"]}

    def test_background_sync_leaves_an_unrecorded_host_conversation_to_quit(self):
        # Nothing records it, so the direct route tries to create it and is refused.
        self.check_a_refusal_is_left_to_quit("conflict")

    def test_background_sync_leaves_a_copy_written_on_the_host_to_quit(self):
        self.check_a_refusal_is_left_to_quit("host-content")

    def check_a_refusal_is_left_to_quit(self, category):
        _insert_session(self.conn, "ses_kept", str(self.project), title="Kept")
        calls = []

        def refused(*_args, replace=False, **_kwargs):
            calls.append(replace)
            raise host_archive_service.DirectArchiveError(
                category, operation="write", mutated=False
            )

        with (
            patch.object(
                host_archive_service, "archive_session_direct", side_effect=refused
            ),
            patch.object(box, "state_root", return_value=self.state_root),
        ):
            sync = lhs.LiveBackgroundSync(
                box,
                self.ws_path,
                self.data,
                self.srv.endpoint,
                stop_token=self.stop_token,
                poll_interval=0.03,
                cooldown_polls=1,
                executable="/usr/bin/true",
                host_env=self.host_env,
                state_root=self.state_root,
                worker_factory=lambda ev: lhs.LiveExportWorker(
                    self.srv.endpoint,
                    str(self.project),
                    local=True,
                    worker_timeout=None,
                    abort_event=ev,
                    version="2.5.1",
                ),
                expected_version="2.5.1",
            )
            sync.start()
            try:
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline and not calls:
                    time.sleep(0.03)
                time.sleep(0.3)
            finally:
                result = sync.stop(timeout=10.0)
        self.assertEqual(calls, [False])
        self.assertEqual(sync.metrics()["errors"], 0)
        self.assertTrue(result["write_clean"])
        self.assertIn("ses_kept", result["touched_sessions"])
        state = box.session_state(self.ws_path)
        self.assertNotIn("ses_kept", state.get("synced", {}))
        self.assertNotIn("ses_kept", state.get("host_sessions", {}))

    def test_background_sync_seeds_export_digest_on_unchanged_uses_if_not_match_and_tracks_touched(
        self,
    ):
        _insert_session(
            self.conn,
            "ses_untouched",
            str(self.project),
            title="Untouched",
            updated=100,
        )
        _insert_session(
            self.conn, "ses_mutated", str(self.project), title="Mutated", updated=100
        )

        # Pre-populate archives and checkpoints WITHOUT export_digests (legacy upgrade case)
        # and with a dummy db_hashes entry on ses_mutated to verify invalidation on write!
        archives = self.ws_dir / "history"
        state = {
            "sessions": ["ses_untouched", "ses_mutated"],
            "synced": {},
            "host_sessions": {},
            "db_hashes": {},
        }
        with lhs.LiveExportWorker(
            self.srv.endpoint, str(self.project), local=True, version="2.5.1"
        ) as w:
            for sid in ("ses_untouched", "ses_mutated"):
                exp = w.export(sid)
                archived = box.archive_session(exp, self.data, copy_payload=True)
                aid = archived["info"]["id"]
                digest = box.atomic_json(
                    archives / f"{aid}.json", archived, checksum=True
                )
                state["synced"][sid] = digest
                state["host_sessions"][sid] = aid
        state["db_hashes"]["ses_mutated"] = {
            "sha256": "a" * 64,
            "ctx": "b" * 64,
            "size": 10,
        }
        box.atomic_json(box.session_file(self.ws_path), state)

        checked_calls = []

        def factory(abort_event):
            inner = lhs.LiveExportWorker(
                self.srv.endpoint,
                str(self.project),
                local=True,
                worker_timeout=None,
                abort_event=abort_event,
                version="2.5.1",
            )
            orig_checked = inner.export_checked

            def spy_checked(sid, **kw):
                res = orig_checked(sid, **kw)
                checked_calls.append((sid, kw.get("if_not_match"), res[2]))
                return res

            inner.export_checked = spy_checked
            return inner

        with (
            patch.object(
                host_archive_service,
                "archive_session_direct",
                side_effect=self._fake_direct,
            ),
            patch.object(box, "state_root", return_value=self.state_root),
        ):
            # Phase 1: Cold sweep verifies ses_untouched matches checkpoint -> SEEDS export_digests!
            sync1 = lhs.LiveBackgroundSync(
                box,
                self.ws_path,
                self.data,
                self.srv.endpoint,
                stop_token=self.stop_token,
                poll_interval=0.03,
                cooldown_polls=2,
                max_sessions_per_cycle=4,
                executable="/usr/bin/true",
                host_env=self.host_env,
                state_root=self.state_root,
                worker_factory=factory,
                expected_version="2.5.1",
            )
            sync1.start()
            try:
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    st = box.session_state(self.ws_path)
                    if "ses_untouched" in st.get(
                        "export_digests", {}
                    ) and "ses_mutated" in st.get("export_digests", {}):
                        break
                    time.sleep(0.03)
                st_seeded = box.session_state(self.ws_path)
                self.assertIn("ses_untouched", st_seeded.get("export_digests", {}))
                self.assertIn("ses_mutated", st_seeded.get("export_digests", {}))
                # Neither session was busy/mutated yet -> touched_sessions is empty!
                self.assertEqual(sync1.touched_sessions(), frozenset())

                # Now mutate ses_mutated + bump updated -> LiveBackgroundSync syncs it,
                # invalidates db_hashes["ses_mutated"], and records ses_mutated as touched!
                self.conn.execute(
                    "UPDATE session_v2 SET title = 'Mutated v2', time_updated = 200 "
                    "WHERE id = 'ses_mutated'"
                )
                self.conn.commit()
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    if sync1.metrics()["synced_count"] >= 1:
                        break
                    time.sleep(0.03)
                self.assertEqual(sync1.metrics()["synced_count"], 1)
                self.assertNotIn(
                    "ses_mutated", box.session_state(self.ws_path).get("db_hashes", {})
                )
            finally:
                stop1 = sync1.stop(timeout=10.0)
            self.assertTrue(stop1["clean_stop"])
            self.assertEqual(stop1["touched_sessions"], ["ses_mutated"])
            self.assertNotIn("ses_untouched", stop1["touched_sessions"])

            # Phase 2: Fresh LiveBackgroundSync starts with export_digests ALREADY populated ->
            # uses export_checked(if_not_match=...) and hits unchanged=True!
            checked_calls.clear()
            sync2 = lhs.LiveBackgroundSync(
                box,
                self.ws_path,
                self.data,
                self.srv.endpoint,
                stop_token=self.stop_token,
                poll_interval=0.03,
                cooldown_polls=2,
                max_sessions_per_cycle=4,
                executable="/usr/bin/true",
                host_env=self.host_env,
                state_root=self.state_root,
                worker_factory=factory,
                expected_version="2.5.1",
            )
            sync2.start()
            try:
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    if len(checked_calls) >= 2:
                        break
                    time.sleep(0.03)
            finally:
                stop2 = sync2.stop(timeout=10.0)
            self.assertTrue(stop2["clean_stop"])
            self.assertTrue(stop2["write_clean"])
            self.assertEqual(stop2["synced_count"], 0)
            self.assertGreaterEqual(len(checked_calls), 2)
            for _sid, inm, unchanged in checked_calls:
                self.assertIsNotNone(inm)
                self.assertTrue(unchanged)

    def test_cold_start_db_hash_watermark_seeding_zero_exports_and_graceful_fallback(
        self,
    ):
        for sid, title in (
            ("ses_seed_ok1", "Seed OK 1"),
            ("ses_seed_ok2", "Seed OK 2"),
            ("ses_seed_mut", "Seed Mutated"),
            ("ses_seed_tamper", "Seed Tampered"),
            ("ses_seed_busy", "Seed Busy"),
            ("ses_seed_inbox", "Seed Inbox"),
            ("ses_seed_new", "Seed Unseeded"),
        ):
            _insert_session(self.conn, sid, str(self.project), title=title, updated=500)

        # Pre-populate archives, synced checkpoints, host_sessions, and real db_hashes
        # for all sessions except ses_seed_new (unseeded).
        archives = self.ws_dir / "history"
        state = {
            "sessions": [
                "ses_seed_ok1",
                "ses_seed_ok2",
                "ses_seed_mut",
                "ses_seed_tamper",
                "ses_seed_busy",
                "ses_seed_inbox",
            ],
            "synced": {},
            "host_sessions": {},
            "db_hashes": {},
        }
        with lhs.LiveExportWorker(
            self.srv.endpoint,
            str(self.project),
            local=True,
            version="2.5.1",
            db_path=str(self.db_path),
        ) as w:
            inv_items = {item["id"]: item for item in w.sessions()}
            snap = w.db_session_hashes()
            self.assertTrue(snap["available"])
            for sid in state["sessions"]:
                exp = w.export(sid)
                archived = box.archive_session(exp, self.data, copy_payload=True)
                aid = archived["info"]["id"]
                target = archives / f"{aid}.json"
                digest = box.atomic_json(target, archived, checksum=True)
                state["synced"][sid] = digest
                state["host_sessions"][sid] = aid
                inv_sha = box._inventory_item_sha256(inv_items[sid])
                entry = box._db_hash_entry(
                    self.data,
                    sid,
                    aid,
                    digest,
                    snap["hashes"][sid],
                    snap["schema_sha256"],
                    inv_sha,
                    target,
                )
                self.assertIsNotNone(entry)
                state["db_hashes"][sid] = entry
        box.atomic_json(box.session_file(self.ws_path), state)

        # Now apply 4 distinct invalidations WITHOUT changing time_updated:
        # 1) 1-bit DB mutation on ses_seed_mut
        self.conn.execute(
            "UPDATE session_part SET data = ? WHERE session_id = 'ses_seed_mut'",
            (json.dumps({"text": "mutated part"}),),
        )
        # 2) Pending inbox item on ses_seed_inbox (ineligible!)
        self.conn.execute(
            "INSERT INTO session_inbox (id, session_id, payload) "
            "VALUES ('in_bg', 'ses_seed_inbox', '{}')"
        )
        self.conn.commit()
        # 3) Tampered archive file on disk for ses_seed_tamper
        tamper_target = archives / f"{state['host_sessions']['ses_seed_tamper']}.json"
        tamper_target.write_text('{"corrupted": true}\n', encoding="utf-8")
        # 4) Active busy session ses_seed_busy
        with self.srv.lock:
            self.srv.active = {"ses_seed_busy": {"type": "running"}}

        db_hash_calls = []

        def factory(abort_event):
            inner = lhs.LiveExportWorker(
                self.srv.endpoint,
                str(self.project),
                local=True,
                worker_timeout=None,
                abort_event=abort_event,
                version="2.5.1",
                db_path=str(self.db_path),
            )
            orig_db = inner.db_session_hashes

            def spy_db(timeout=60.0, **kw):
                db_hash_calls.append(timeout)
                return orig_db(timeout=timeout, **kw)

            inner.db_session_hashes = spy_db
            return inner

        with (
            patch.object(
                host_archive_service,
                "archive_session_direct",
                side_effect=self._fake_direct,
            ),
            patch.object(box, "state_root", return_value=self.state_root),
        ):
            sync = lhs.LiveBackgroundSync(
                box,
                self.ws_path,
                self.data,
                self.srv.endpoint,
                stop_token=self.stop_token,
                poll_interval=0.05,
                cooldown_polls=1,
                max_sessions_per_cycle=10,
                executable="/usr/bin/true",
                host_env=self.host_env,
                state_root=self.state_root,
                worker_factory=factory,
                expected_version="2.5.1",
            )
            try:
                self.srv.clear_requests()
                # Cycle 1: cold-start seeds ses_seed_ok1 & ses_seed_ok2 immediately!
                # Because active is non-empty, write_budget=1 so run cycles until all
                # non-busy unseeded sessions settle.
                sync._cycle()
                self.assertTrue(sync._db_seed_attempted)
                self.assertEqual(len(db_hash_calls), 1)
                self.assertIn("ses_seed_ok1", sync._clean_watermarks)
                self.assertIn("ses_seed_ok2", sync._clean_watermarks)
                self.assertNotIn("ses_seed_busy", sync._clean_watermarks)
                # Neither unchanged session was touched or exported!
                self.assertNotIn("ses_seed_ok1", sync.touched_sessions())
                self.assertNotIn("ses_seed_ok2", sync.touched_sessions())

                # Run more cycles (clearing busy after cycle 2) -> db_session_hashes NEVER called again!
                for _ in range(5):
                    sync._cycle()
                self.assertEqual(len(db_hash_calls), 1)

                exported_paths = self.srv.export_requests()
                # ZERO HTTP /export or /message calls for unchanged seeded sessions!
                self.assertFalse(
                    any(
                        "ses_seed_ok1" in p or "ses_seed_ok2" in p
                        for p in exported_paths
                    )
                )
                # Mutated, tampered, inbox-ineligible, and new sessions ALL got exported!
                for sid in (
                    "ses_seed_mut",
                    "ses_seed_tamper",
                    "ses_seed_inbox",
                    "ses_seed_new",
                ):
                    self.assertTrue(
                        any(sid in p for p in exported_paths),
                        f"expected {sid} to be exported; got {exported_paths}",
                    )
                # Busy session was NOT exported while active!
                self.assertFalse(any("ses_seed_busy" in p for p in exported_paths))
            finally:
                sync._close_worker()

            # Verify tampered archive healed cleanly!
            self.assertTrue(
                box._archive_matches_checkpoint(
                    tamper_target,
                    state["synced"]["ses_seed_tamper"],
                    state["db_hashes"]["ses_seed_tamper"]["size"],
                )
            )

    def test_worker_fast_stdin_eof_abort_and_live_sync_write_clean_separation(self):
        # 1. Multi-page /message export aborts cleanly in <0.5s (not 5s _EOF_GRACE) on stdin EOF!
        class _PagedServer:
            def __init__(self):
                self.password = "p" * 48
                self.auth = "Basic " + base64.b64encode(
                    ("opencode:" + self.password).encode("utf-8")
                ).decode("ascii")
                self.pages_served = 0
                srv = self

                class Handler(http.server.BaseHTTPRequestHandler):
                    protocol_version = "HTTP/1.1"

                    def log_message(self, fmt, *args):
                        return

                    def do_GET(self):
                        if self.headers.get("Authorization") != srv.auth:
                            self.send_response(401)
                            self.end_headers()
                            return
                        srv.pages_served += 1
                        time.sleep(0.08)
                        n = srv.pages_served
                        payload = {
                            "data": [
                                {
                                    "id": f"msg_p_{n}",
                                    "type": "user",
                                    "time": {"completed": n},
                                }
                            ],
                            "cursor": {"next": f"cur_{n}" if n < 100 else None},
                        }
                        body = json.dumps(payload, separators=(",", ":")).encode(
                            "utf-8"
                        )
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(body)))
                        self.send_header("Connection", "keep-alive")
                        self.end_headers()
                        try:
                            self.wfile.write(body)
                        except OSError:
                            pass

                class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
                    allow_reuse_address = True
                    daemon_threads = True

                self._srv = Server(("127.0.0.1", 0), Handler)
                self.endpoint = {
                    "url": f"http://127.0.0.1:{self._srv.server_address[1]}",
                    "password": self.password,
                }
                self._t = threading.Thread(
                    target=self._srv.serve_forever,
                    kwargs={"poll_interval": 0.02},
                    daemon=True,
                )
                self._t.start()

            def close(self):
                self._srv.shutdown()
                self._srv.server_close()

        psrv = _PagedServer()
        self.addCleanup(psrv.close)
        abort = threading.Event()
        worker = lhs.LiveExportWorker(
            psrv.endpoint,
            str(self.project),
            local=True,
            abort_event=abort,
            version="2.5.1",
        )
        worker.start()
        timer = threading.Timer(0.18, abort.set)
        timer.start()
        try:
            with self.assertRaises(lhs.LiveWorkerError) as raised:
                worker.export("ses_paged", timeout=15.0)
            self.assertEqual(raised.exception.category, "aborted")
            t_close = time.monotonic()
            worker.close()
            close_elapsed = time.monotonic() - t_close
        finally:
            timer.cancel()
        self.assertLess(close_elapsed, 1.0)
        self.assertLess(psrv.pages_served, 15)

        # 2. LiveExportWorker.close() accepts returncode 2 when self._aborted is True!
        exit2_script = (
            "import json, sys\n"
            "sys.stdin.readline()\n"
            f"sys.stdout.write(json.dumps({{'protocol': {lhs.PROTOCOL!r}}}) + '\\n')\n"
            "sys.stdout.flush()\n"
            "sys.stdin.readline()\n"
            "sys.stdin.read()\n"
            "sys.exit(2)\n"
        )
        abort2 = threading.Event()
        w2 = lhs.LiveExportWorker(
            self.srv.endpoint,
            str(self.project),
            command=[sys.executable, "-c", exit2_script],
            abort_event=abort2,
            version="2.5.1",
        )
        w2.start()
        timer2 = threading.Timer(0.1, abort2.set)
        timer2.start()
        try:
            with self.assertRaises(lhs.LiveWorkerError) as r2:
                w2.export("ses_exit2", timeout=5.0)
            self.assertEqual(r2.exception.category, "aborted")
            w2.close()  # Must succeed cleanly without raising cleanup error!
        finally:
            timer2.cancel()

        # 3. LiveBackgroundSync keeps write_clean=True on read-only worker cleanup failure
        #    and resets _worker_cleanup_clean=True once _ensure_worker spawns a fresh healthy worker!
        _insert_session(self.conn, "ses_bg_ro", str(self.project), title="BG")
        sync_ro = lhs.LiveBackgroundSync(
            box,
            self.ws_path,
            self.data,
            self.srv.endpoint,
            stop_token=self.stop_token,
            poll_interval=0.05,
            cooldown_polls=1,
            executable="/usr/bin/true",
            host_env=self.host_env,
            state_root=self.state_root,
            expected_version="2.5.1",
        )
        bad_worker = MagicMock()
        bad_worker.close.side_effect = lhs.LiveWorkerError(
            "cleanup", history_source_cleanup_failed=True
        )
        sync_ro._worker = bad_worker
        self.assertFalse(sync_ro._close_worker())
        m_dirty = sync_ro.metrics()
        self.assertFalse(m_dirty["clean_stop"])
        self.assertTrue(m_dirty["write_clean"])

        # Spawning a fresh healthy worker resets _worker_cleanup_clean back to True!
        fresh_worker = MagicMock()
        sync_ro._worker_factory = lambda _ev: fresh_worker
        sync_ro._ensure_worker()
        self.assertTrue(sync_ro.metrics()["clean_stop"])
        self.assertTrue(sync_ro.metrics()["write_clean"])

        # 4. Uncertain host archive write failure marks write_clean=False!
        def fail_mutated(*_a, **_kw):
            raise host_archive_service.DirectArchiveError(
                "request", operation="write", mutated=True
            )

        with (
            patch.object(
                host_archive_service, "archive_session_direct", side_effect=fail_mutated
            ),
            patch.object(box, "state_root", return_value=self.state_root),
        ):
            sync_fail = lhs.LiveBackgroundSync(
                box,
                self.ws_path,
                self.data,
                self.srv.endpoint,
                stop_token=self.stop_token,
                poll_interval=0.03,
                cooldown_polls=1,
                executable="/usr/bin/true",
                host_env=self.host_env,
                state_root=self.state_root,
                worker_factory=lambda ev: lhs.LiveExportWorker(
                    self.srv.endpoint,
                    str(self.project),
                    local=True,
                    worker_timeout=None,
                    abort_event=ev,
                    version="2.5.1",
                ),
                expected_version="2.5.1",
            )
            sync_fail.start()
            try:
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    m = sync_fail.metrics()
                    if m["errors"] >= 1 and not m["write_clean"]:
                        break
                    time.sleep(0.03)
                self.assertGreaterEqual(sync_fail.metrics()["errors"], 1)
                self.assertFalse(sync_fail.metrics()["write_clean"])
            finally:
                stop_fail = sync_fail.stop(timeout=10.0)
            self.assertTrue(stop_fail["clean_stop"])
            self.assertFalse(stop_fail["write_clean"])

    def test_seed_watermarks_closes_failed_worker_on_db_hashes_error(self):
        sync = lhs.LiveBackgroundSync(
            box,
            self.ws_path,
            self.data,
            self.srv.endpoint,
            stop_token=self.stop_token,
            poll_interval=0.05,
            cooldown_polls=1,
            executable="/usr/bin/true",
            host_env=self.host_env,
            state_root=self.state_root,
            expected_version="2.5.1",
        )
        closed = {"called": False}

        class _FailingSeedWorker:
            _failed = True

            def db_session_hashes(self, *, timeout=30.0):
                raise lhs.LiveWorkerError("transport")

            def close(self):
                closed["called"] = True

        worker = _FailingSeedWorker()
        sync._worker = worker
        # Seed state with one valid candidate so _seed_watermarks_from_db_hashes runs.
        with patch.object(
            sync,
            "_close_worker",
            side_effect=lambda: (
                closed.__setitem__("called", True),
                setattr(sync, "_worker", None),
            ),
        ):
            sync._seed_watermarks_from_db_hashes(
                worker,
                [{"id": "ses_seed_fail", "time": {"updated": 100}}],
                set(),
                {
                    "synced": {"ses_seed_fail": "c" * 64},
                    "host_sessions": {"ses_seed_fail": "ses_seed_fail"},
                    "db_hashes": {
                        "ses_seed_fail": {
                            "sha256": "a" * 64,
                            "ctx": "b" * 64,
                            "size": 10,
                        }
                    },
                },
            )
        self.assertTrue(closed["called"])
        self.assertIsNone(sync._worker)

        # And _cycle() returns cleanly without reusing a closed worker after seed closes it.
        sync2 = lhs.LiveBackgroundSync(
            box,
            self.ws_path,
            self.data,
            self.srv.endpoint,
            stop_token=self.stop_token,
            poll_interval=0.05,
            cooldown_polls=1,
            executable="/usr/bin/true",
            host_env=self.host_env,
            state_root=self.state_root,
            expected_version="2.5.1",
        )
        poll_calls = []

        class _CycleWorker:
            _failed = True

            def sessions(self, *, timeout=15.0):
                return [{"id": "ses_seed_fail", "time": {"updated": 100}}]

            def db_session_hashes(self, *, timeout=30.0):
                raise lhs.LiveWorkerError("transport")

            def close(self):
                pass

        cw = _CycleWorker()
        sync2._worker = cw
        with (
            patch.object(sync2, "_ensure_worker", return_value=cw),
            patch.object(
                sync2,
                "_poll_activity",
                side_effect=lambda w: (poll_calls.append(w), ({}, []))[1],
            ),
            patch.object(
                box,
                "session_state",
                return_value={
                    "synced": {"ses_seed_fail": "c" * 64},
                    "host_sessions": {"ses_seed_fail": "ses_seed_fail"},
                    "db_hashes": {
                        "ses_seed_fail": {
                            "sha256": "a" * 64,
                            "ctx": "b" * 64,
                            "size": 10,
                        }
                    },
                },
            ),
        ):
            sync2._cycle()
        self.assertIsNone(sync2._worker)
        self.assertEqual(len(poll_calls), 1)
        self.assertEqual(sync2.metrics()["errors"], 0)

    def test_clean_direct_deadline_timeout_preserves_write_clean_defers_retries_and_forces_quit_reimport(
        self,
    ):
        _insert_session(
            self.conn,
            "ses_untouched",
            str(self.project),
            title="Already synced",
            updated=100,
        )
        _insert_session(
            self.conn,
            "ses_slow",
            str(self.project),
            title="Slow session rev 1",
            updated=100,
        )
        self.conn.commit()

        # Seed both sessions as initially synced with valid archives and export digests.
        host_store = {}

        def ok_archive(
            executable,
            env,
            cwd,
            archive_id,
            payload_bytes,
            *,
            archive_dict=None,
            replace=False,
            **kw,
        ):
            payload = (
                archive_dict
                if archive_dict is not None
                else json.loads(payload_bytes.decode("utf-8"))
            )
            stored = json.loads(json.dumps(payload))
            stored["info"]["location"] = {"directory": str(cwd)}
            host_store[archive_id] = stored
            return stored

        live_conn = {
            "workspace": self.data["id"],
            "url": self.srv.endpoint["url"],
            "password": self.srv.endpoint["password"],
        }
        seed_worker = lhs.LiveExportWorker(
            self.srv.endpoint,
            str(self.project),
            local=True,
            worker_timeout=None,
            version="2.5.1",
            db_path=str(self.db_path),
        )
        seed_counts = dict.fromkeys(
            ("sessions", "exported", "unchanged", "updated", "pending", "interrupted"),
            0,
        )
        with (
            seed_worker,
            patch.object(
                host_archive_service, "archive_session_direct", side_effect=ok_archive
            ),
            patch.object(box, "state_root", return_value=self.state_root),
            patch.object(box, "host_command", return_value=["/usr/bin/true"]),
            patch.object(box, "private_host_env", return_value=self.host_env),
            patch.object(box, "_direct_host_archive_eligible", return_value=True),
        ):
            t_live = workspace_service.CONNECTION.set(live_conn)
            t_worker = box._LIVE_EXPORT_WORKER.set(seed_worker)
            t_quit = box._QUIT_EXPORT_CONNECTION.set(live_conn)
            try:
                box._sync_sessions(
                    self.ws_path,
                    self.data,
                    time.monotonic(),
                    "private-endpoint",
                    seed_counts,
                )
            finally:
                box._QUIT_EXPORT_CONNECTION.reset(t_quit)
                box._LIVE_EXPORT_WORKER.reset(t_worker)
                workspace_service.CONNECTION.reset(t_live)
        self.assertEqual(seed_counts["updated"], 2)

        # Update only ses_slow and simulate a cleanly-retired 25s DirectArchiveError("deadline", mutated=True).
        self.conn.execute(
            "UPDATE session_v2 SET title = 'Slow session rev 2', time_updated = 200 "
            "WHERE id = 'ses_slow'"
        )
        self.conn.commit()

        deadline_attempts = []

        def fail_clean_deadline(*args, **kw):
            deadline_attempts.append(args[3])
            raise host_archive_service.DirectArchiveError(
                "deadline",
                operation="write",
                mutated=True,
                history_destination_cleanup_failed=False,
            )

        with (
            patch.object(
                host_archive_service,
                "archive_session_direct",
                side_effect=fail_clean_deadline,
            ),
            patch.object(box, "state_root", return_value=self.state_root),
        ):
            sync = lhs.LiveBackgroundSync(
                box,
                self.ws_path,
                self.data,
                self.srv.endpoint,
                stop_token=self.stop_token,
                poll_interval=0.03,
                cooldown_polls=1,
                executable="/usr/bin/true",
                host_env=self.host_env,
                state_root=self.state_root,
                worker_factory=lambda ev: lhs.LiveExportWorker(
                    self.srv.endpoint,
                    str(self.project),
                    local=True,
                    worker_timeout=None,
                    abort_event=ev,
                    version="2.5.1",
                ),
                expected_version="2.5.1",
            )
            sync.start()
            try:
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline and sync.metrics()["errors"] < 1:
                    time.sleep(0.03)
                # Give several more poll cycles to prove no destructive retry thrashing occurs.
                time.sleep(0.25)
                status = sync.last_status()
            finally:
                stop_res = sync.stop(timeout=10.0)

        self.assertEqual(len(deadline_attempts), 1)
        self.assertTrue(stop_res["clean_stop"])
        self.assertTrue(stop_res["write_clean"])
        self.assertIn("ses_slow", stop_res["touched_sessions"])
        self.assertEqual(stop_res["host_uncertain_sessions"], ["ses_slow"])
        self.assertNotIn("ses_untouched", stop_res["host_uncertain_sessions"])
        self.assertIsNotNone(status)
        self.assertEqual(status["state"], "deferred")
        self.assertEqual(status["reason"], "quit-sync")
        self.assertEqual(status["pending"], 1)

        # Audit Fix #1 verification: sessions.json MUST have durably cleared
        # ses_slow's stale checkpoint/digests/db_hashes while keeping host_sessions
        # and untouched session checkpoints intact (so crash + oc-box sync / recovery
        # can never silently skip re-importing a deleted host archive!).
        state_after_timeout = box.session_state(self.ws_path)
        self.assertIn("ses_slow", state_after_timeout.get("host_sessions", {}))
        self.assertNotIn("ses_slow", state_after_timeout.get("synced", {}))
        self.assertNotIn("ses_slow", state_after_timeout.get("export_digests", {}))
        self.assertNotIn("ses_slow", state_after_timeout.get("db_hashes", {}))
        self.assertNotIn("db_snapshot_stamp", state_after_timeout)
        self.assertIn("ses_untouched", state_after_timeout.get("synced", {}))
        self.assertIn("ses_untouched", state_after_timeout.get("db_hashes", {}))

        # Audit Fix #1 fail-closed check: if atomic_json raises OSError when
        # invalidating mutated state, _invalidate_mutated_session_state returns
        # False and LiveBackgroundSync MUST fail closed (write_clean=False).
        orig_atomic = box.atomic_json
        with patch.object(box, "atomic_json", side_effect=OSError("disk full")):
            self.assertFalse(
                sync._invalidate_mutated_session_state(
                    dict(state_after_timeout), "ses_slow", "ses_dummy_host"
                )
            )
        self.assertIs(box.atomic_json, orig_atomic)

        # Verify Quit sync forces full export + replace=True re-import for ses_slow
        # even if its private archive checkpoint happens to match the digest,
        # while keeping ses_untouched eligible for fastpaths!
        state_now = box.session_state(self.ws_path)
        slow_host_id = state_now["host_sessions"]["ses_slow"]
        slow_archive = self.ws_path.parent / "history" / (slow_host_id + ".json")
        # Force checkpoint == current file digest to prove force_reimport bypasses
        # both if_not_match AND the checkpoint==digest shortcut.
        state_now["synced"]["ses_slow"] = hashlib.sha256(
            slow_archive.read_bytes()
        ).hexdigest()
        box.atomic_json(box.session_file(self.ws_path), state_now)

        reimported = []

        def spy_quit_direct(
            executable,
            env,
            cwd,
            archive_id,
            payload_bytes,
            *,
            archive_dict=None,
            replace=False,
            **kw,
        ):
            reimported.append((archive_id, replace))
            return ok_archive(
                executable,
                env,
                cwd,
                archive_id,
                payload_bytes,
                archive_dict=archive_dict,
                replace=replace,
                **kw,
            )

        self.srv.clear_requests()
        worker = lhs.LiveExportWorker(
            self.srv.endpoint,
            str(self.project),
            local=True,
            worker_timeout=None,
            version="2.5.1",
            db_path=str(self.db_path),
        )
        counts = dict.fromkeys(
            ("sessions", "exported", "unchanged", "updated", "pending", "interrupted"),
            0,
        )
        timings = {}
        with (
            worker,
            patch.object(
                host_archive_service,
                "archive_session_direct",
                side_effect=spy_quit_direct,
            ),
            patch.object(box, "state_root", return_value=self.state_root),
            patch.object(box, "host_command", return_value=["/usr/bin/true"]),
            patch.object(box, "private_host_env", return_value=self.host_env),
            patch.object(box, "_direct_host_archive_eligible", return_value=True),
        ):
            t_live = workspace_service.CONNECTION.set(live_conn)
            t_worker = box._LIVE_EXPORT_WORKER.set(worker)
            t_quit = box._QUIT_EXPORT_CONNECTION.set(live_conn)
            t_force = box._QUIT_FORCE_FULL_SESSIONS.set(frozenset({"ses_slow"}))
            t_reimp = box._QUIT_FORCE_REIMPORT_SESSIONS.set(frozenset({"ses_slow"}))
            try:
                box._sync_sessions(
                    self.ws_path,
                    self.data,
                    time.monotonic(),
                    "private-endpoint",
                    counts,
                    timings=timings,
                )
            finally:
                box._QUIT_FORCE_REIMPORT_SESSIONS.reset(t_reimp)
                box._QUIT_FORCE_FULL_SESSIONS.reset(t_force)
                box._QUIT_EXPORT_CONNECTION.reset(t_quit)
                box._LIVE_EXPORT_WORKER.reset(t_worker)
                workspace_service.CONNECTION.reset(t_live)

        self.assertEqual(reimported, [(slow_host_id, True)])
        self.assertEqual(counts["updated"], 1)
        self.assertEqual(counts["unchanged"], 1)
        self.assertEqual(counts["exported"], 1)
        self.assertEqual(timings["db_fastpath_hits"], 1)
        self.assertFalse(any("ses_untouched" in p for p in self.srv.export_requests()))

        # Contrast: deadline WITH history_destination_cleanup_failed=True MUST still set
        # write_clean=False -> _QUIT_FORCE_ALL and emit history.pass reason="write-unclean"!
        self.conn.execute(
            "UPDATE session_v2 SET title = 'Slow session rev 3', time_updated = 300 "
            "WHERE id = 'ses_slow'"
        )
        self.conn.commit()

        def fail_unclean_deadline(*args, **kw):
            raise host_archive_service.DirectArchiveError(
                "deadline",
                operation="write",
                mutated=True,
                history_destination_cleanup_failed=True,
            )

        with (
            patch.object(
                host_archive_service,
                "archive_session_direct",
                side_effect=fail_unclean_deadline,
            ),
            patch.object(box, "state_root", return_value=self.state_root),
        ):
            sync_bad = lhs.LiveBackgroundSync(
                box,
                self.ws_path,
                self.data,
                self.srv.endpoint,
                stop_token=self.stop_token,
                poll_interval=0.03,
                cooldown_polls=1,
                executable="/usr/bin/true",
                host_env=self.host_env,
                state_root=self.state_root,
                worker_factory=lambda ev: lhs.LiveExportWorker(
                    self.srv.endpoint,
                    str(self.project),
                    local=True,
                    worker_timeout=None,
                    abort_event=ev,
                    version="2.5.1",
                ),
                expected_version="2.5.1",
            )
            sync_bad.start()
            try:
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline and sync_bad.metrics()["write_clean"]:
                    time.sleep(0.03)
                self.assertFalse(sync_bad.metrics()["write_clean"])
            finally:
                stop_bad = sync_bad.stop(timeout=10.0)
        self.assertTrue(stop_bad["clean_stop"])
        self.assertFalse(stop_bad["write_clean"])

        # Verify launch_client logs reason="write-unclean" when clean_stop=True & write_clean=False,
        # and forwards host_uncertain_sessions into _QUIT_FORCE_REIMPORT_SESSIONS when write_clean=True.
        captured_ctx = []
        recorded_events = []

        def fake_sync(path, data, *, announce=True):
            captured_ctx.append(
                (
                    box._QUIT_FORCE_FULL_SESSIONS.get(),
                    box._QUIT_FORCE_REIMPORT_SESSIONS.get(),
                )
            )
            return True

        def run_launch_case(*, clean_stop, write_clean, uncertain):
            captured_ctx.clear()
            recorded_events.clear()
            owner = workspace_service.Owner.__new__(workspace_service.Owner)
            owner.connection = {
                "url": "http://127.0.0.1:42424",
                "password": "p" * 48,
                "workspace": self.data["id"],
            }
            owner.ready = True
            owner.closing = True
            owner.clients = 0
            owner._named_stop_token = None
            owner._guest_stop_token = None
            owner._stop_token = None
            owner.child = None
            owner.publish = MagicMock()
            owner.wait_clients = MagicMock()
            owner.set_live_history_sync = MagicMock()

            args = MagicMock()
            args.command = "start"
            args.new = False
            args.model = None
            args.resume = True
            args.host_drop = None
            args._activity_timeline = False
            args._inline_timestamps = False

            fake_live = MagicMock()
            fake_live.is_alive.return_value = False
            fake_live.stop.return_value = {
                "clean_stop": clean_stop,
                "write_clean": write_clean,
                "touched_sessions": list(uncertain),
                "host_uncertain_sessions": list(uncertain),
            }
            fake_live.touched_sessions.return_value = frozenset(uncertain)
            fake_live.host_uncertain_sessions.return_value = frozenset(uncertain)

            with (
                patch.object(
                    box, "refresh_sessions", return_value={"last": "ses_untouched"}
                ),
                patch.object(box, "effective_live_history_sync", return_value=True),
                patch.object(
                    box, "effective_live_history_sync_sidebar", return_value=False
                ),
                patch.object(box, "effective_host_file_open", return_value=False),
                patch.object(box, "effective_host_drop", return_value=False),
                patch.object(box, "effective_host_clipboard", return_value=False),
                patch.object(
                    workspace_service, "live_worker_eligible", return_value=True
                ),
                patch.object(host_archive_service, "_can_pin_child", return_value=True),
                patch.object(lhs, "LiveBackgroundSync", return_value=fake_live),
                patch.object(
                    workspace_service, "client_command", return_value=["true"]
                ),
                patch.object(box, "run_native_tui", return_value=0),
                patch.object(
                    workspace_service, "cancel_background_jobs_on_exit", return_value=0
                ),
                patch.object(workspace_service, "wait_history", return_value=None),
                patch.object(box, "sync_sessions", side_effect=fake_sync),
                patch.object(
                    box.lifecycle_output,
                    "record",
                    side_effect=lambda ev, **kw: recorded_events.append((ev, kw)),
                ),
            ):
                rc = box.launch_client(
                    self.ws_path,
                    {**self.data, "distro": "ubuntu"},
                    args,
                    "2.5.1",
                    None,
                    owner=owner,
                )
            self.assertEqual(rc, 0)
            return captured_ctx[0], list(recorded_events)

        (forced_ok, reimp_ok), events_ok = run_launch_case(
            clean_stop=True, write_clean=True, uncertain=["ses_slow"]
        )
        self.assertEqual(forced_ok, frozenset({"ses_slow"}))
        self.assertEqual(reimp_ok, frozenset({"ses_slow"}))
        self.assertFalse(
            any(kw.get("reason") == "write-unclean" for _, kw in events_ok)
        )

        (forced_bad, reimp_bad), events_bad = run_launch_case(
            clean_stop=True, write_clean=False, uncertain=["ses_slow"]
        )
        self.assertIs(forced_bad, box._QUIT_FORCE_ALL)
        self.assertEqual(reimp_bad, frozenset({"ses_slow"}))
        self.assertTrue(
            any(
                ev == "history.pass" and kw.get("reason") == "write-unclean"
                for ev, kw in events_bad
            )
        )

    def test_export_digests_fallback_verifies_archives_in_parallel_and_records_archive_check_ms(
        self,
    ):
        for idx in range(4):
            _insert_session(
                self.conn,
                f"ses_par_{idx}",
                str(self.project),
                title=f"Parallel {idx}",
                updated=100,
            )
        self.conn.commit()

        def ok_archive(
            executable, env, cwd, archive_id, payload_bytes, *, archive_dict=None, **kw
        ):
            payload = (
                archive_dict
                if archive_dict is not None
                else json.loads(payload_bytes.decode("utf-8"))
            )
            stored = json.loads(json.dumps(payload))
            stored["info"]["location"] = {"directory": str(cwd)}
            return stored

        with (
            patch.object(
                host_archive_service, "archive_session_direct", side_effect=ok_archive
            ),
            patch.object(box, "state_root", return_value=self.state_root),
        ):
            seed_sync = lhs.LiveBackgroundSync(
                box,
                self.ws_path,
                self.data,
                self.srv.endpoint,
                stop_token=self.stop_token,
                poll_interval=0.03,
                cooldown_polls=1,
                max_sessions_per_cycle=4,
                executable="/usr/bin/true",
                host_env=self.host_env,
                state_root=self.state_root,
                worker_factory=lambda ev: lhs.LiveExportWorker(
                    self.srv.endpoint,
                    str(self.project),
                    local=True,
                    worker_timeout=None,
                    abort_event=ev,
                    version="2.5.1",
                ),
                expected_version="2.5.1",
            )
            seed_sync.start()
            try:
                deadline = time.monotonic() + 5.0
                while (
                    time.monotonic() < deadline
                    and seed_sync.metrics()["synced_count"] < 4
                ):
                    time.sleep(0.03)
                self.assertEqual(seed_sync.metrics()["synced_count"], 4)
            finally:
                seed_sync.stop(timeout=10.0)

        # Force _QUIT_FORCE_ALL (use_db_hash_fastpath=False, use_digest_fastpath=True)
        # and verify _archive_matches_checkpoint runs in oc-box-archive-check pool
        # exactly once per archive and records archive_check_ms.
        matcher_threads = []
        orig_matcher = box._archive_matches_checkpoint

        def spy_matcher(path, checkpoint, size):
            matcher_threads.append((threading.current_thread().name, Path(path).name))
            return orig_matcher(path, checkpoint, size)

        live_conn = {
            "workspace": self.data["id"],
            "url": self.srv.endpoint["url"],
            "password": self.srv.endpoint["password"],
        }
        worker = lhs.LiveExportWorker(
            self.srv.endpoint,
            str(self.project),
            local=True,
            worker_timeout=None,
            version="2.5.1",
        )
        counts = dict.fromkeys(
            ("sessions", "exported", "unchanged", "updated", "pending", "interrupted"),
            0,
        )
        timings = {}
        with (
            worker,
            patch.object(box, "_archive_matches_checkpoint", side_effect=spy_matcher),
            patch.object(box, "state_root", return_value=self.state_root),
        ):
            t_live = workspace_service.CONNECTION.set(live_conn)
            t_worker = box._LIVE_EXPORT_WORKER.set(worker)
            t_quit = box._QUIT_EXPORT_CONNECTION.set(live_conn)
            t_force = box._QUIT_FORCE_FULL_SESSIONS.set(box._QUIT_FORCE_ALL)
            try:
                box._sync_sessions(
                    self.ws_path,
                    self.data,
                    time.monotonic(),
                    "private-endpoint",
                    counts,
                    timings=timings,
                )
            finally:
                box._QUIT_FORCE_FULL_SESSIONS.reset(t_force)
                box._QUIT_EXPORT_CONNECTION.reset(t_quit)
                box._LIVE_EXPORT_WORKER.reset(t_worker)
                workspace_service.CONNECTION.reset(t_live)

        self.assertEqual(counts["sessions"], 4)
        self.assertEqual(counts["exported"], 4)
        self.assertEqual(counts["unchanged"], 4)
        self.assertEqual(counts["updated"], 0)
        self.assertEqual(timings["db_hash_ms"], 0)
        self.assertEqual(timings["db_fastpath_hits"], 0)
        self.assertIn("archive_check_ms", timings)
        self.assertEqual(len(matcher_threads), 4)
        self.assertTrue(
            all(name.startswith("oc-box-archive-check") for name, _ in matcher_threads),
            f"Expected parallel pool threads, got: {matcher_threads}",
        )

    @unittest.skipUnless(
        sys.platform == "linux" and hasattr(os, "fork"),
        "Linux os.fork worker path only",
    )
    def test_scoped_forked_db_session_hashes_parity_fallback_and_deadline_reaping(self):
        # Build a multi-workspace WAL DB with >= 8 eligible workspace sessions and
        # >= 2000 rows across session_message + session_part (plus duplicate-part,
        # session_inbox, blob_ref, and blob_v2 rows) to exercise use_scoped_scan +
        # zero-GIL forked workers in a fresh single-threaded subprocess.
        db_path = self.root / "fork_parity.db"
        fconn = sqlite3.connect(str(db_path))
        fconn.execute("PRAGMA journal_mode=WAL")
        fconn.executescript(
            """
            CREATE TABLE session_v2 (
                id TEXT PRIMARY KEY,
                directory TEXT NOT NULL,
                title TEXT,
                time_updated INTEGER NOT NULL
            );
            CREATE TABLE session_message (
                id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                type TEXT NOT NULL,
                seq INTEGER NOT NULL,
                time_created INTEGER NOT NULL,
                time_updated INTEGER NOT NULL,
                data TEXT NOT NULL
            );
            CREATE INDEX idx_sm_sid_seq ON session_message(session_id, seq);
            CREATE TABLE session_part (
                message_id TEXT NOT NULL,
                session_id TEXT NOT NULL,
                ordinal INTEGER NOT NULL,
                data TEXT NOT NULL
            );
            CREATE INDEX idx_sp_sid_mid_ord ON session_part(session_id, message_id, ordinal);
            CREATE TABLE session_inbox (
                id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL
            );
            CREATE TABLE blob_v2 (
                id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                hash TEXT NOT NULL,
                bytes INTEGER NOT NULL
            );
            CREATE TABLE blob_ref (
                session_id TEXT NOT NULL,
                message_id TEXT NOT NULL,
                hash TEXT NOT NULL,
                seq INTEGER NOT NULL
            );
            """
        )
        proj = str(self.project)
        for idx in range(12):
            sid = f"ses_fork_{idx:02d}"
            fconn.execute(
                "INSERT INTO session_v2 VALUES (?, ?, ?, ?)",
                (sid, proj, f"Fork {idx}", 1000 + idx),
            )
            for m in range(100):
                mid = f"msg_{idx:02d}_{m:03d}"
                fconn.execute(
                    "INSERT INTO session_message VALUES (?, ?, 'assistant', ?, 1000, 1000, ?)",
                    (mid, sid, m, f'{{"text":"row-{idx}-{m}"}}'),
                )
                fconn.execute(
                    "INSERT INTO session_part VALUES (?, ?, 0, ?)",
                    (mid, sid, f'{{"part":"{idx}-{m}"}}'),
                )
        # Duplicate (message_id, ordinal) on ses_fork_11 -> must be marked ineligible
        fconn.execute(
            "INSERT INTO session_part VALUES (?, ?, 0, ?)",
            ("msg_11_000", "ses_fork_11", '{"part":"dup"}'),
        )
        # session_inbox entry on ses_fork_10 -> must be marked ineligible
        fconn.execute("INSERT INTO session_inbox VALUES ('ib_1', 'ses_fork_10')")
        # Valid blob_v2 + blob_ref on ses_fork_00
        bhash = "a" * 64
        fconn.execute(
            "INSERT INTO blob_v2 VALUES ('bv_1', 'ses_fork_00', ?, 42)", (bhash,)
        )
        fconn.execute(
            "INSERT INTO blob_ref VALUES ('ses_fork_00', 'msg_00_000', ?, 1)", (bhash,)
        )
        # Unrelated directory sessions so len(session_rows) < len(all_sids) -> use_scoped_scan
        for idx in range(2):
            osid = f"ses_other_{idx:02d}"
            fconn.execute(
                "INSERT INTO session_v2 VALUES (?, '/tmp/other-proj', 'Other', 500)",
                (osid,),
            )
            fconn.execute(
                "INSERT INTO session_message VALUES (?, ?, 'user', 0, 500, 500, '{}')",
                (f"msg_other_{idx}", osid),
            )
        fconn.commit()
        # Keep fconn open (matching live OpenCode holding WAL/-shm files active)
        # so read-only scans do not recreate -shm on first open.
        self.addCleanup(fconn.close)

        worker_file = self.root / "worker_script.py"
        idx_main = lhs.WORKER_SCRIPT.find("\ndef main(")
        self.assertGreater(idx_main, 0)
        worker_file.write_text(lhs.WORKER_SCRIPT[:idx_main], encoding="utf-8")

        probe = """
import json, os, sys, threading, time
ns = {}
exec(compile(open(sys.argv[1]).read(), "worker_script.py", "exec"), ns)
db_path, proj = sys.argv[2], sys.argv[3]
fn = ns["_db_session_hashes"]

# 1. Single-threaded call exercises real os.fork() workers (independent of host vCPU count).
assert threading.active_count() == 1
orig_cpu_count = os.cpu_count
os.cpu_count = lambda: max(4, orig_cpu_count() or 2)
fork_calls = [0]
orig_fork = os.fork
def counting_fork():
    fork_calls[0] += 1
    return orig_fork()
os.fork = counting_fork
try:
    r_fork = fn(db_path, time.monotonic() + 30.0, directory=proj)
finally:
    os.fork = orig_fork
assert fork_calls[0] >= 2, f"expected >=2 forks, got {fork_calls[0]}"

# Verify zero unreaped children remain.
try:
    os.waitpid(-1, os.WNOHANG)
    raise AssertionError("unreaped child remained after fork scan")
except ChildProcessError:
    pass

# 2. Multithreaded call exercises 2-thread fallback; must match bit-for-bit.
ev = threading.Event()
bg = threading.Thread(target=ev.wait, daemon=True)
bg.start()
try:
    assert threading.active_count() > 1
    r_thread = fn(db_path, time.monotonic() + 30.0, directory=proj)
finally:
    ev.set()
    bg.join(timeout=2.0)

# 3. Partial os.fork() OSError on 2nd child must kill/reap 1st child and fall back cleanly.
attempt = [0]
def flaky_fork():
    attempt[0] += 1
    if attempt[0] == 2:
        raise OSError("EAGAIN simulated")
    return orig_fork()
os.fork = flaky_fork
try:
    r_fallback = fn(db_path, time.monotonic() + 30.0, directory=proj)
finally:
    os.fork = orig_fork
try:
    os.waitpid(-1, os.WNOHANG)
    raise AssertionError("unreaped child remained after partial fork failure")
except ChildProcessError:
    pass

# 4. Expired deadline kills & reaps all forked children and fails closed with 'deadline'.
orig_select = ns["select"].select
def slow_select(rlist, wlist, xlist, timeout=None):
    time.sleep(0.05)
    return [], [], []
ns["select"].select = slow_select
try:
    r_deadline = fn(db_path, time.monotonic() + 0.15, directory=proj)
finally:
    ns["select"].select = orig_select
try:
    os.waitpid(-1, os.WNOHANG)
    raise AssertionError("unreaped child remained after deadline abort")
except ChildProcessError:
    pass

print(json.dumps({
    "fork_calls": fork_calls[0],
    "r_fork": r_fork,
    "r_thread": r_thread,
    "r_fallback": r_fallback,
    "r_deadline": r_deadline,
}))
"""
        proc = subprocess.run(
            [sys.executable, "-B", "-c", probe, str(worker_file), str(db_path), proj],
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(proc.returncode, 0, f"probe failed:\n{proc.stderr}")
        res = json.loads(proc.stdout)
        self.assertGreaterEqual(res["fork_calls"], 2)
        for key in ("r_fork", "r_thread", "r_fallback"):
            self.assertTrue(res[key]["ok"])
            self.assertTrue(res[key]["available"])
            self.assertEqual(len(res[key]["hashes"]), 10)
            self.assertEqual(res[key]["ineligible"], ["ses_fork_10", "ses_fork_11"])
        self.assertEqual(res["r_fork"]["hashes"], res["r_thread"]["hashes"])
        self.assertEqual(res["r_fork"]["hashes"], res["r_fallback"]["hashes"])
        self.assertEqual(
            res["r_fork"]["schema_sha256"], res["r_thread"]["schema_sha256"]
        )
        self.assertEqual(
            res["r_fork"]["disk_state_sha256"], res["r_thread"]["disk_state_sha256"]
        )
        self.assertFalse(res["r_deadline"]["available"])
        self.assertEqual(res["r_deadline"]["reason"], "deadline")


@unittest.skipUnless(
    _STOCK_OPENCODE.is_file() and os.access(_STOCK_OPENCODE, os.X_OK),
    "stock OpenCode binary not installed at /opt/oc-box/runtime/bin/opencode",
)
class StockOpenCodeQuitFastSyncTests(unittest.TestCase):
    """Real stock OpenCode v2.5.1 end-to-end verification of db_session_hashes Quit fast path."""

    def test_stock_v2_cold_warm_and_single_modified_session_quit_sync(self):
        tests_dir = str(Path(__file__).resolve().parent)
        if tests_dir not in sys.path:
            sys.path.insert(0, tests_dir)
        import smoke_live_history_sync_v2 as sm

        binary = str(_STOCK_OPENCODE)
        ver_out = subprocess.run(
            [binary, "--version"],
            capture_output=True,
            text=True,
            check=True,
            timeout=15,
        )
        version = ver_out.stdout.strip().split()[-1].lstrip("v")

        with tempfile.TemporaryDirectory(prefix="oc-stock-quitfast-") as tmp:
            root = Path(tmp)
            src_env = sm._isolated_env(root / "container")
            src_env["OPENCODE_DB"] = "oc-box-v2.db"
            host_env = sm._isolated_env(root / "host")
            project = root / "project"
            project.mkdir(mode=0o700)

            state_root = root / "state-root"
            ws_id = "9" * 32
            ws_dir = state_root / "workspaces" / ws_id
            ws_dir.mkdir(parents=True, mode=0o700)
            (ws_dir / "controller").mkdir(mode=0o700)
            (ws_dir / "history").mkdir(mode=0o700)
            ws_path = ws_dir / "workspace.json"
            data = {
                "id": ws_id,
                "project": str(project),
                "opencode_version": version,
                "container": "9" * 64,
            }
            ws_path.write_text(json.dumps(data), encoding="utf-8")
            db_path = Path(src_env["XDG_DATA_HOME"]) / "opencode" / "oc-box-v2.db"

            with (
                patch.dict(os.environ, {"XDG_STATE_HOME": host_env["XDG_STATE_HOME"]}),
                sm._stock_stdio_server(binary, src_env, project, version) as (
                    endpoint,
                    call,
                ),
            ):
                sids = [
                    sm._seed_session_with_messages(
                        call,
                        project,
                        f"ses_stock_{i:03d}",
                        f"Stock Session {i}",
                        [f"prompt {i}.1", f"prompt {i}.2"],
                    )
                    for i in range(1, 7)
                ]
                self.assertTrue(db_path.is_file())

                def run_stock_quit(force_full=()):
                    counts = dict.fromkeys(
                        (
                            "sessions",
                            "exported",
                            "unchanged",
                            "updated",
                            "pending",
                            "interrupted",
                        ),
                        0,
                    )
                    live = {**endpoint, "workspace": ws_id}
                    with lhs.LiveExportWorker(
                        endpoint,
                        str(project),
                        local=True,
                        version=version,
                        db_path=str(db_path),
                    ) as worker:
                        t_live = workspace_service.CONNECTION.set(live)
                        t_worker = box._LIVE_EXPORT_WORKER.set(worker)
                        t_quit = box._QUIT_EXPORT_CONNECTION.set(live)
                        t_force = box._QUIT_FORCE_FULL_SESSIONS.set(force_full)
                        try:
                            with (
                                patch.object(
                                    box,
                                    "host_command",
                                    return_value=[binary, "--pure", "import"],
                                ),
                                patch.object(
                                    box, "private_host_env", return_value=host_env
                                ),
                                patch.object(
                                    box, "state_root", return_value=state_root
                                ),
                            ):
                                try:
                                    box._sync_sessions(
                                        ws_path,
                                        data,
                                        time.monotonic(),
                                        "private-endpoint",
                                        counts,
                                    )
                                except box.BoxError as error:
                                    # The message is generic on purpose; a load failure needs the category.
                                    category = getattr(
                                        error.__context__, "category", None
                                    )
                                    self.fail(
                                        f"{error} (direct write category: {category})"
                                    )
                        finally:
                            box._QUIT_FORCE_FULL_SESSIONS.reset(t_force)
                            box._QUIT_EXPORT_CONNECTION.reset(t_quit)
                            box._LIVE_EXPORT_WORKER.reset(t_worker)
                            workspace_service.CONNECTION.reset(t_live)
                    return counts

                # 1. Cold Quit syncs all 6 sessions to real stock host DB & seeds db_hashes!
                c1 = run_stock_quit()
                self.assertEqual(c1["sessions"], 6)
                self.assertEqual(c1["exported"], 6)
                self.assertEqual(c1["updated"], 6)
                st1 = box.session_state(ws_path)
                self.assertEqual(set(st1["db_hashes"]), set(sids))

                # 2. Warm Quit with 0 changes -> 0 HTTP exports!
                c2 = run_stock_quit()
                self.assertEqual(c2["sessions"], 6)
                self.assertEqual(c2["exported"], 0)
                self.assertEqual(c2["unchanged"], 6)
                self.assertEqual(c2["updated"], 0)

                # 3. Modify 1 real session via stock OpenCode API -> ONLY 1 HTTP export & 1 update!
                mod_sid = sids[2]
                call(
                    "PATCH",
                    f"/api/session/{mod_sid}",
                    {"title": "Stock Session 3 Updated"},
                )
                c3 = run_stock_quit()
                self.assertEqual(c3["sessions"], 6)
                self.assertEqual(c3["exported"], 1)
                self.assertEqual(c3["unchanged"], 5)
                self.assertEqual(c3["updated"], 1)

                # Verify updated host copy in real stock host DB!
                st3 = box.session_state(ws_path)
                archive_id = st3["host_sessions"][mod_sid]
                rb = host_archive_service.readback_session_direct(
                    binary,
                    host_env,
                    ws_dir / "controller",
                    archive_id,
                    expected_version=version,
                )
                self.assertEqual(
                    rb["info"]["title"], "[oc-box project] Stock Session 3 Updated"
                )

                # 4. Warm Quit again -> 0 HTTP exports!
                c4 = run_stock_quit()
                self.assertEqual(c4["exported"], 0)
                self.assertEqual(c4["unchanged"], 6)
                self.assertEqual(c4["updated"], 0)

    def test_cli_fallback_never_deletes_a_copy_it_cannot_clear(self):
        from oc_box import host_archive_service

        with tempfile.TemporaryDirectory(prefix="oc-box-cli-keep-") as tmp:
            root = Path(tmp)
            workspace = root / "ws" / "workspace.json"
            workspace.parent.mkdir()
            data = {
                "id": "a" * 32,
                "project": str(root / "proj"),
                "opencode_version": "2.5.1",
            }
            archive_id = "ses_" + "a" * 12 + "_test"
            typed = json.dumps({"messages": [{"id": "msg_typed", "type": "user"}]})
            sync = lhs.LiveBackgroundSync(
                box,
                workspace,
                data,
                {
                    "url": "http://127.0.0.1:1",
                    "password": "x" * 40,
                    "workspace": data["id"],
                },
                expected_version="2.5.1",
                executable="/usr/bin/true",
                host_env={"PATH": "/usr/bin"},
            )
            for case, code, output in (
                ("written-on-host", 0, typed),
                ("unreadable", 0, "not JSON"),
                ("failed", 1, ""),
                ("timed-out", None, ""),
            ):
                commands = []

                def run(cmd, **_kwargs):
                    commands.append(cmd)
                    if "api" in cmd:
                        return subprocess.CompletedProcess(
                            cmd, 0, '{"data":[],"cursor":{"next":null}}', ""
                        )
                    if code is None:
                        raise box.BoxError("the command exceeded its timeout")
                    return subprocess.CompletedProcess(cmd, code, output, "")

                with (
                    self.subTest(case=case),
                    patch.object(box, "run", side_effect=run),
                    self.assertRaises(host_archive_service.DirectArchiveError) as kept,
                ):
                    sync._archive_via_cli_fallback(
                        "/usr/bin/true",
                        {"PATH": "/usr/bin"},
                        root,
                        workspace.parent / "archive.json",
                        {"info": {"id": archive_id}, "messages": []},
                        archive_id,
                        replace=True,
                        latest_state={},
                        sid="ses_orig",
                        deadline=time.monotonic() + 30.0,
                    )
                self.assertEqual(
                    (kept.exception.category, kept.exception.mutated),
                    ("host-content", False),
                )
                self.assertFalse(
                    [cmd for cmd in commands if {"delete", "import"} & set(cmd)]
                )

    def test_cli_fallback_abort_after_delete_or_import_marks_mutated_true(self):
        from oc_box import host_archive_service

        with tempfile.TemporaryDirectory(prefix="oc-box-cli-mut-") as tmp:
            root = Path(tmp)
            ws_dir = root / "ws"
            ws_dir.mkdir()
            ws_path = ws_dir / "workspace.json"
            target = ws_dir / "archive.json"
            target.write_text("{}")
            data = {
                "id": "a" * 32,
                "project": str(root / "proj"),
                "opencode_version": "2.5.1",
            }
            archive_id = "ses_" + "a" * 12 + "_test"
            archived = {"info": {"id": archive_id}, "messages": []}
            host_env = {"HOME": str(root), "PATH": os.environ.get("PATH", "/usr/bin")}

            # Case 1: Stop arrives right after --pure session delete (replace=True) -> mutated=True!
            sync = lhs.LiveBackgroundSync(
                box,
                ws_path,
                data,
                {
                    "url": "http://127.0.0.1:1",
                    "password": "x" * 40,
                    "workspace": data["id"],
                },
                expected_version="2.5.1",
                executable="/usr/bin/true",
                host_env=host_env,
            )

            def fake_run_replace(cmd, **_kwargs):
                if "api" in cmd:
                    return subprocess.CompletedProcess(
                        cmd, 0, '{"data":[],"cursor":{"next":null}}', ""
                    )
                if "delete" in cmd:
                    sync._stop_event.set()
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                if "export" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, '{"messages":[]}', "")
                raise AssertionError(f"unexpected cmd: {cmd}")

            with patch.object(box, "run", side_effect=fake_run_replace):
                with self.assertRaises(host_archive_service.DirectArchiveError) as cm:
                    sync._archive_via_cli_fallback(
                        "/usr/bin/true",
                        host_env,
                        root,
                        target,
                        archived,
                        archive_id,
                        replace=True,
                        latest_state={},
                        sid="ses_orig",
                        deadline=time.monotonic() + 30.0,
                    )
            self.assertEqual(cm.exception.category, "admission")
            self.assertTrue(cm.exception.mutated)

            # Case 2: Stop arrives right after --pure import (replace=False) -> mutated=True and records host_sessions!
            sync2 = lhs.LiveBackgroundSync(
                box,
                ws_path,
                data,
                {
                    "url": "http://127.0.0.1:1",
                    "password": "x" * 40,
                    "workspace": data["id"],
                },
                expected_version="2.5.1",
                executable="/usr/bin/true",
                host_env=host_env,
            )
            state2 = {}

            def fake_run_import(cmd, **_kwargs):
                if "import" in cmd:
                    sync2._stop_event.set()
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                raise AssertionError(f"unexpected cmd: {cmd}")

            with patch.object(box, "run", side_effect=fake_run_import):
                with self.assertRaises(host_archive_service.DirectArchiveError) as cm2:
                    sync2._archive_via_cli_fallback(
                        "/usr/bin/true",
                        host_env,
                        root,
                        target,
                        archived,
                        archive_id,
                        replace=False,
                        latest_state=state2,
                        sid="ses_orig",
                        deadline=time.monotonic() + 30.0,
                    )
            self.assertEqual(cm2.exception.category, "admission")
            self.assertTrue(cm2.exception.mutated)
            self.assertEqual(
                state2.get("host_sessions", {}).get("ses_orig"), archive_id
            )

            # Case 3: Stop already set BEFORE import runs -> mutated stays False!
            sync3 = lhs.LiveBackgroundSync(
                box,
                ws_path,
                data,
                {
                    "url": "http://127.0.0.1:1",
                    "password": "x" * 40,
                    "workspace": data["id"],
                },
                expected_version="2.5.1",
                executable="/usr/bin/true",
                host_env=host_env,
            )
            sync3._stop_event.set()
            state3 = {}
            with self.assertRaises(host_archive_service.DirectArchiveError) as cm3:
                sync3._archive_via_cli_fallback(
                    "/usr/bin/true",
                    host_env,
                    root,
                    target,
                    archived,
                    archive_id,
                    replace=False,
                    latest_state=state3,
                    sid="ses_orig",
                    deadline=time.monotonic() + 30.0,
                )
            self.assertEqual(cm3.exception.category, "admission")
            self.assertFalse(cm3.exception.mutated)
            self.assertEqual(state3, {})


class Phase1SyncHardeningTests(unittest.TestCase):
    """Phase 1 regression tests: mutated replace invalidation, recovery handoff, flock, telemetry."""

    def test_archive_host_session_direct_replace_mutated_invalidates_checkpoints(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ws_path = root / "workspaces" / ("a" * 32) / "workspace.json"
            ws_path.parent.mkdir(parents=True)
            data = {
                "id": "a" * 32,
                "project": str(root / "proj"),
                "opencode_version": "2.5.1",
            }
            (root / "proj").mkdir()
            archived = {
                "info": {
                    "id": "ses_arc_rep",
                    "directory": str(root / "proj"),
                    "version": "2.5.1",
                },
                "messages": [],
            }
            target = ws_path.parent / "history" / "ses_arc_rep.json"
            target.parent.mkdir(parents=True)
            target.write_text(json.dumps(archived), encoding="utf-8")

            for fail_kind in ("direct_error", "verify_error"):
                with self.subTest(fail_kind=fail_kind):
                    state = {
                        "sessions": ["ses_orig"],
                        "host_sessions": {"ses_orig": "ses_arc_rep"},
                        "synced": {"ses_orig": "a" * 64},
                        "export_digests": {"ses_orig": {"sha256": "b" * 64}},
                        "db_hashes": {"ses_orig": {"row_hash": "c" * 64}},
                        "db_snapshot_stamp": {"disk_state_sha256": "d" * 64},
                    }
                    box.atomic_json(box.session_file(ws_path), state)

                    if fail_kind == "direct_error":

                        def fake_direct(*_a, **_kw):
                            raise host_archive_service.DirectArchiveError(
                                "conflict", mutated=True
                            )

                        verify_patch = contextlib.nullcontext()
                    else:

                        def fake_direct(*_a, **_kw):
                            return archived

                        verify_patch = patch.object(
                            box,
                            "_verify_host_projection",
                            side_effect=box.BoxError("mismatch"),
                        )

                    with (
                        patch.object(
                            box, "host_command", return_value=["/usr/bin/true"]
                        ),
                        patch.object(box, "private_host_env", return_value={}),
                        patch.object(box, "state_root", return_value=root),
                        patch.object(
                            host_archive_service,
                            "archive_session_direct",
                            side_effect=fake_direct,
                        ),
                        verify_patch,
                    ):
                        with self.assertRaises(box.BoxError):
                            box._archive_host_session_direct(
                                ws_path,
                                data,
                                archived,
                                replace=True,
                                state=state,
                                ident="ses_orig",
                                target=target,
                            )
                    persisted = box.session_state(ws_path)
                    self.assertEqual(
                        persisted.get("host_sessions", {}).get("ses_orig"),
                        "ses_arc_rep",
                    )
                    self.assertNotIn("ses_orig", persisted.get("synced", {}))
                    self.assertNotIn("ses_orig", persisted.get("export_digests", {}))
                    self.assertNotIn("ses_orig", persisted.get("db_hashes", {}))
                    self.assertNotIn("db_snapshot_stamp", persisted)

    def test_launch_client_records_bg_summary_and_preserves_handoff_on_wait_timeout(
        self,
    ):
        from types import SimpleNamespace

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            project = root / "proj"
            project.mkdir()
            ws_path = root / "workspaces" / ("b" * 32) / "workspace.json"
            ws_path.parent.mkdir(parents=True)
            data = {
                "id": "b" * 32,
                "name": "demo",
                "container": "oc-box-demo",
                "home": "oc-box-home",
                "project": str(project),
                "distro": "ubuntu",
                "opencode_version": "2.5.1",
            }
            owner = object.__new__(workspace_service.Owner)
            owner.connection = {
                "url": "http://127.0.0.1:4096",
                "password": "pw",
                "workspace": data["id"],
            }
            owner.ready = True
            owner.closing = True
            owner.clients = 0
            owner.child = SimpleNamespace(poll=lambda: None, returncode=0)
            owner._history_source = object()
            owner._named_stop_token = None
            owner._guest_stop_token = None
            owner._stop_token = None
            owner.wait_clients = lambda: None
            owner.set_live_history_sync = lambda _v: None
            owner.publish = lambda *_a, **_kw: None

            fake_live = SimpleNamespace(
                _stop_event=threading.Event(),
                start=lambda: None,
                is_alive=lambda: False,
                stop=lambda timeout=35.0: {
                    "synced_count": 3,
                    "cli_fallback_count": 1,
                    "skipped_busy": 2,
                    "deferred_host_service": 0,
                    "deferred_large": 1,
                    "errors": 0,
                    "clean_stop": True,
                    "write_clean": False,
                    "touched_sessions": ["ses_touch1"],
                    "host_uncertain_sessions": ["ses_uncert1"],
                },
                touched_sessions=lambda: frozenset({"ses_touch1"}),
                host_uncertain_sessions=lambda: frozenset({"ses_uncert1"}),
            )
            args = SimpleNamespace(
                command="start",
                attach=False,
                new=False,
                model=None,
                resume=True,
                web_session=None,
                live_history_sync=True,
                live_history_sync_sidebar=False,
                host_clipboard=None,
                host_drop=None,
                host_file_open=None,
                image_preview=None,
                features_sidebar=None,
                startup_logo=None,
                _activity_timeline=False,
                _inline_timestamps=False,
            )
            recorded = []
            timeout_exc = box.HistoryWaitTimeout("still busy")
            with (
                patch.object(
                    box, "refresh_sessions", return_value={"last": "ses_selected"}
                ),
                patch.object(box, "effective_live_history_sync", return_value=True),
                patch.object(
                    box, "effective_live_history_sync_sidebar", return_value=False
                ),
                patch.object(box, "effective_host_file_open", return_value=False),
                patch.object(box, "effective_host_drop", return_value=False),
                patch.object(box, "effective_host_clipboard", return_value=False),
                patch.object(
                    box, "_client_features_sidebar_payload", return_value=None
                ),
                patch.object(
                    workspace_service, "live_worker_eligible", return_value=True
                ),
                patch.object(host_archive_service, "_can_pin_child", return_value=True),
                patch.object(lhs, "LiveBackgroundSync", return_value=fake_live),
                patch.object(
                    workspace_service, "client_command", return_value=["true"]
                ),
                patch.object(box, "run_native_tui", return_value=0),
                patch.object(
                    workspace_service, "cancel_background_jobs_on_exit", return_value=0
                ),
                patch.object(
                    workspace_service, "wait_history", side_effect=timeout_exc
                ),
                patch.object(
                    history_recovery, "exit_retry_eligible", return_value=True
                ),
                patch.object(
                    box.lifecycle_output,
                    "record",
                    side_effect=lambda ev, **kw: recorded.append((ev, kw)),
                ),
            ):
                rc = box.launch_client(ws_path, data, args, "2.5.1", None, owner=owner)
            self.assertEqual(rc, 1)
            self.assertIs(owner._history_failure, timeout_exc)
            # Handoff MUST be captured even though wait_history timed out before sync_sessions!
            self.assertEqual(
                owner._live_sync_handoff,
                (box._QUIT_FORCE_ALL, frozenset({"ses_uncert1"})),
            )
            bg_events = [
                kw
                for ev, kw in recorded
                if ev == "history.pass" and kw.get("reason") == "write-unclean"
            ]
            self.assertEqual(len(bg_events), 1)
            self.assertEqual(
                bg_events[0]["metrics"],
                {
                    "bg_synced": 3,
                    "bg_cli_fallback": 1,
                    "bg_skipped_busy": 2,
                    "bg_deferred_host": 0,
                    "bg_deferred_large": 1,
                    "bg_errors": 0,
                },
            )

    def test_sync_sessions_records_pending_reason_metrics_and_non_audited_recovery_flock(
        self,
    ):
        from types import SimpleNamespace

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            project = root / "proj"
            project.mkdir()
            ws_path = root / "workspaces" / ("c" * 32) / "workspace.json"
            ws_path.parent.mkdir(parents=True)
            data = {
                "id": "c" * 32,
                "name": "demo",
                "container": "oc-box-demo",
                "home": "oc-box-home",
                "project": str(project),
                "opencode_version": "2.5.1",
            }
            # 1. Pending reason metrics emitted on history.pass even on non-manual pass.
            pend_exc = box.HistoryPending("still running")
            pend_exc.history_pending_reason = "assistant-tail"
            recorded = []
            with (
                patch.object(box, "state_root", return_value=root),
                patch.object(
                    box,
                    "refresh_sessions",
                    return_value={
                        "sessions": ["ses_p1"],
                        "synced": {},
                        "host_sessions": {},
                    },
                ),
                patch.object(box, "export_container_session", side_effect=pend_exc),
                patch.object(
                    box.lifecycle_output,
                    "record",
                    side_effect=lambda ev, **kw: recorded.append((ev, kw)),
                ),
            ):
                with self.assertRaises(box.HistoryPending):
                    box.sync_sessions(ws_path, data, announce=False)
            pass_events = [kw for ev, kw in recorded if ev == "history.pass"]
            self.assertEqual(len(pass_events), 1)
            self.assertEqual(pass_events[0]["metrics"].get("pending"), 1)
            self.assertEqual(pass_events[0]["metrics"].get("pending_assistant_tail"), 1)

            # 2. Non-audited recovery CLI fallback acquires deadline-bounded host archive flock.
            exported = {
                "info": {
                    "id": "ses_rec1",
                    "location": {"directory": str(project)},
                    "version": "2.5.1",
                    "time": {"created": 1, "updated": 2},
                },
                "messages": [],
            }
            lock_deadlines = []

            @contextlib.contextmanager
            def track_lock(*, deadline=None):
                lock_deadlines.append(deadline)
                yield

            fake_reader = SimpleNamespace(
                audited_host=None,
                data=data,
                audited_startup=False,
                _runtime_digest=None,
                connection=None,
                child=None,
            )
            with contextlib.ExitStack() as stack:
                stack.callback(
                    history_recovery.FENCE.reset,
                    history_recovery.FENCE.set((ws_path, object())),
                )
                stack.callback(
                    history_reader.CURRENT.reset,
                    history_reader.CURRENT.set(fake_reader),
                )
                stack.enter_context(
                    patch.object(
                        history_reader,
                        "export_pass",
                        return_value=contextlib.nullcontext(),
                    )
                )
                stack.enter_context(patch.object(box, "state_root", return_value=root))
                stack.enter_context(
                    patch.object(
                        box,
                        "list_container_sessions",
                        return_value=[exported["info"]],
                    )
                )
                stack.enter_context(
                    patch.object(box, "export_container_session", return_value=exported)
                )
                stack.enter_context(
                    patch.object(
                        box, "_direct_host_archive_eligible", return_value=False
                    )
                )
                stack.enter_context(
                    patch.object(
                        box,
                        "_acquired_host_archive_lock",
                        side_effect=track_lock,
                    )
                )
                stack.enter_context(
                    patch.object(history_recovery, "remaining", return_value=45.0)
                )
                stack.enter_context(
                    patch.object(
                        history_recovery,
                        "admit",
                        side_effect=lambda: contextlib.nullcontext(),
                    )
                )
                stack.enter_context(
                    patch.object(box, "host_command", return_value=["/usr/bin/true"])
                )
                stack.enter_context(
                    patch.object(box, "private_host_env", return_value={})
                )
                stack.enter_context(
                    patch.object(box, "verify_host_archive", return_value=None)
                )
                stack.enter_context(
                    patch.object(
                        history_recovery,
                        "run_admitted",
                        return_value=subprocess.CompletedProcess(["true"], 0, "", ""),
                    )
                )
                box.sync_sessions(ws_path, data, announce=False)

            self.assertEqual(len(lock_deadlines), 1)
            self.assertIsNotNone(lock_deadlines[0])


if __name__ == "__main__":
    unittest.main()
