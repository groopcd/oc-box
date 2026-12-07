"""Read-only logical history across stopped SQLite checkpoints of one fixture."""

from contextlib import closing
from hashlib import sha256
import sqlite3
from time import monotonic

from oc_box import session_backups
from oc_box import web_studio_guest_root_preflight as root_probe


def observe(pins, deadline):
    image = root_probe._image(pins, deadline)
    with closing(sqlite3.connect(":memory:")) as db:
        db.deserialize(bytes(image))
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA temp_store=MEMORY")
        db.set_progress_handler(lambda: int(monotonic() >= deadline), 1000)
        digest = sha256()
        for table, fields, ordering in (
            (
                "session_v2",
                "id, parent_id, project_id, directory, path, workspace_id",
                "id",
            ),
            (
                "session_message",
                "id, session_id, seq, type, data",
                "session_id, seq, id",
            ),
            (
                "session_part",
                "message_id, session_id, ordinal, type, call_id, data",
                "session_id, message_id, ordinal",
            ),
        ):
            kind = db.execute(f"PRAGMA main.table_list('{table}')").fetchone()
            if not kind or kind[:3] != ("main", table, "table"):
                raise ValueError("Stopped Studio history is unavailable.")
            rows = db.execute(
                f"SELECT {fields} FROM main.{table} ORDER BY {ordering} LIMIT 257"
            ).fetchall()
            if len(rows) > 256 or monotonic() >= deadline:
                raise ValueError("Stopped Studio history is unavailable.")
            digest.update(session_backups._json((table, rows), 2 * 1024 * 1024))
        return digest.digest()
