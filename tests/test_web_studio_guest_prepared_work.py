"""One focused WAL-only claim refusal; no native, real engine or user store."""

from contextlib import closing
from hashlib import sha256
from pathlib import Path
import sqlite3
import tempfile
from time import monotonic
import unittest

from oc_box import web_studio_guest_live_history as history
from oc_box import web_studio_guest_prepared_profile as prepared
from oc_box import web_studio_guest_prepared_work as work

from test_history_reader import AUTOMATION_SCHEMA, JOB_SCHEMA, KV_SCHEMA


_INBOX = """CREATE TABLE session_inbox (
id TEXT PRIMARY KEY, session_id TEXT NOT NULL, type TEXT NOT NULL,
payload TEXT NOT NULL, delivery TEXT NOT NULL, enqueued_seq INTEGER NOT NULL,
time_created INTEGER NOT NULL)"""
_MACHINE = "CREATE TABLE machine (id TEXT PRIMARY KEY, time_created INTEGER NOT NULL, key TEXT)"


def _session_table():
    # This fixture is about an actual committed WAL-only claim reaching
    # the existing schema auditor, not re-auditing the column layout.
    fields = []
    for name, (kind, required, primary) in history._SESSION_LAYOUT.items():
        column = f'"{name}" {kind}'
        if primary:
            column += " PRIMARY KEY"
        if required:
            column += " NOT NULL DEFAULT " + ("''" if kind == "TEXT" else "0")
        fields.append(column)
    return "CREATE TABLE session_v2 (" + ", ".join(fields) + ")"


class PreparedWorkTests(unittest.TestCase):
    def test_committed_wal_claim_refuses_without_writing_source_or_falling_back(self):
        with tempfile.TemporaryDirectory(prefix="ocb-prepared-wal-") as directory:
            root = Path(directory)
            home, cwd = root / "home", root / "project"
            store = home / ".local/share/opencode"
            config = home / ".config/opencode/oc-box-profile.json"
            for path in (
                cwd,
                store,
                config.parent,
                home / ".local/state",
                home / ".cache",
            ):
                path.mkdir(parents=True, mode=0o700)
            config.write_text("{}\n")
            files = [store / name for name in prepared._SQLITE]
            with closing(sqlite3.connect(files[0])) as db:
                self.assertEqual(
                    db.execute("PRAGMA journal_mode=WAL").fetchone(), ("wal",)
                )
                db.execute("PRAGMA wal_autocheckpoint=0")
                for sql in (
                    AUTOMATION_SCHEMA,
                    JOB_SCHEMA,
                    KV_SCHEMA,
                    _INBOX,
                    _MACHINE,
                    _session_table(),
                ):
                    db.execute(sql)
                db.execute("INSERT INTO session_v2 (id) VALUES ('ses_fixture')")
                db.commit()
                self.assertEqual(
                    db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone(), (0, 0, 0)
                )
                checkpoint = files[0].read_bytes()

                db.execute("INSERT INTO kv VALUES ('fixture:idle', '{}', 0, 0)")
                db.commit()
                clean = tuple(path.read_bytes() for path in files)
                self.assertTrue(clean[1])
                with prepared.pin(
                    str(cwd), str(home), deadline=monotonic() + 3
                ) as pins:
                    proof = work.prove(pins, monotonic() + 3, capture=True)
                    self.assertIs(proof.pins, pins)
                    self.assertEqual(
                        proof.digests, tuple(sha256(raw).digest() for raw in clean)
                    )
                self.assertEqual(tuple(path.read_bytes() for path in files), clean)

                db.execute("UPDATE session_v2 SET time_suspended=7, resume_attempts=1")
                db.commit()
                pending = tuple(path.read_bytes() for path in files)
                self.assertEqual(pending[0], clean[0])
                self.assertEqual(pending[0], checkpoint)
                self.assertNotEqual(pending[1], clean[1])
                with prepared.pin(
                    str(cwd), str(home), deadline=monotonic() + 3
                ) as pins:
                    with self.assertRaises(prepared.PreparedProfileError):
                        work.prove(pins, monotonic() + 3)
                self.assertEqual(tuple(path.read_bytes() for path in files), pending)
