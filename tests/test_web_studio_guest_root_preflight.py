"""Synthetic checked images only; no native binary, runtime or user state."""

from contextlib import closing, contextmanager
from hashlib import sha1
from pathlib import Path
import sqlite3
import tempfile
from time import monotonic
import unittest

from oc_box import web_studio_guest_prepared_profile as prepared
from oc_box import web_studio_guest_root_preflight as root

from test_web_studio_guest_prepared_work import _session_table


_PROJECT = """CREATE TABLE project (
 id TEXT PRIMARY KEY, worktree TEXT NOT NULL, vcs TEXT, name TEXT, icon_url TEXT,
 icon_url_override TEXT, icon_color TEXT, time_created INTEGER NOT NULL,
 time_updated INTEGER NOT NULL, time_initialized INTEGER, time_active INTEGER NOT NULL,
 time_archived INTEGER, sandboxes TEXT NOT NULL, commands TEXT)"""
_DIRECTORY = "/workspace"
_HOME = "/home/synthetic"
_ID = sha1(b"directory:/workspace", usedforsecurity=False).hexdigest()


def _insert(
    db,
    ident,
    *,
    project=_ID,
    directory=_DIRECTORY,
    parent=None,
    archive=None,
    workspace=None,
):
    db.execute(
        "INSERT INTO session_v2"
        " (id, project_id, directory, parent_id, time_archived, workspace_id)"
        " VALUES (?, ?, ?, ?, ?, ?)",
        (ident, project, directory, parent, archive, workspace),
    )


class PreparedRootPreflightTests(unittest.TestCase):
    @contextmanager
    def store(self, *, session_schema=None, close_before_read=False):
        with tempfile.TemporaryDirectory(prefix="ocb-prepared-root-") as directory:
            path = Path(directory)
            project, home = path / "project", path / "home"
            store = home / ".local/share/opencode"
            config = home / ".config/opencode/oc-box-profile.json"
            for entry in (
                project,
                store,
                config.parent,
                home / ".local/state",
                home / ".cache",
            ):
                entry.mkdir(parents=True, mode=0o700)
            config.write_text("{}\n")
            mounts = str(project), _DIRECTORY, str(home), _HOME
            files = [store / name for name in prepared._SQLITE]
            with closing(sqlite3.connect(files[0])) as db:
                self.assertEqual(
                    db.execute("PRAGMA journal_mode=WAL").fetchone(), ("wal",)
                )
                db.execute("PRAGMA wal_autocheckpoint=0")
                db.execute(_PROJECT)
                db.execute(session_schema or _session_table())
                db.execute(
                    "INSERT INTO project (id, worktree, time_created, time_updated,"
                    " time_active, sandboxes) VALUES (?, ?, 0, 0, 0, '[]')",
                    (_ID, _DIRECTORY),
                )
                db.commit()
                self.assertEqual(
                    db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone(), (0, 0, 0)
                )
                if close_before_read:
                    _insert(db, "ses_exact")
                    db.commit()
                    db.close()
                yield db, mounts, files

    def probe(self, mounts, selected, *, version="2.4.1", pins=None):
        deadline = monotonic() + 5.0
        if pins is not None:
            return root.probe(
                pins,
                selected,
                mount_signature=mounts,
                native_version=version,
                deadline=deadline,
            )
        with prepared.pin(*mounts[::2], deadline=deadline) as held:
            return self.probe(mounts, selected, version=version, pins=held)

    def test_exact_wal_root_then_wal_archive_without_a_main_file_fallback(self):
        with self.store() as (db, mounts, files):
            checkpoint = files[0].read_bytes()
            self.assertIs(self.probe(mounts, "ses_exact"), root.Status.MISSING_ROOT)
            _insert(db, "ses_exact")
            db.commit()
            before = tuple(file.read_bytes() for file in files)
            self.assertEqual(before[0], checkpoint)
            self.assertTrue(before[1])
            self.assertIs(self.probe(mounts, "ses_exact"), root.Status.MATCHED)
            self.assertEqual(tuple(file.read_bytes() for file in files), before)

            db.execute("UPDATE session_v2 SET time_archived=1 WHERE id='ses_exact'")
            db.commit()
            archived = tuple(file.read_bytes() for file in files)
            self.assertEqual(archived[0], checkpoint)
            self.assertIs(self.probe(mounts, "ses_exact"), root.Status.MISSING_ROOT)
            self.assertEqual(tuple(file.read_bytes() for file in files), archived)

    def test_closed_wal_mode_store_does_not_create_sidecars(self):
        with self.store(close_before_read=True) as (_, mounts, files):
            before = files[0].read_bytes()
            self.assertFalse(any(file.exists() for file in files[1:]))
            self.assertIs(self.probe(mounts, "ses_exact"), root.Status.MATCHED)
            self.assertFalse(any(file.exists() for file in files[1:]))
            self.assertEqual(files[0].read_bytes(), before)

    def test_incomplete_pinned_wal_is_not_positive_absence(self):
        with self.store() as (db, mounts, files):
            _insert(db, "ses_exact")
            db.commit()
            valid = files[1].read_bytes()
            torn = valid[:-1]
            files[1].write_bytes(torn)
            try:
                before = tuple(file.read_bytes() for file in files)
                self.assertIs(
                    self.probe(mounts, "ses_exact"), root.Status.STALE_CHECKPOINT
                )
                self.assertEqual(tuple(file.read_bytes() for file in files), before)
            finally:
                files[1].write_bytes(
                    valid
                )  # Repair only this synthetic fixture's damage.

    def test_foreign_and_other_ineligible_rows_do_not_differ_from_absence(self):
        with self.store() as (db, mounts, files):
            _insert(db, "ses_sameDirectory", project="synthetic_foreign_project")
            _insert(db, "ses_sameProject", directory="/synthetic-foreign-path")
            _insert(db, "ses_child", parent="ses_parent")
            _insert(db, "ses_otherWorkspace", workspace="ws_fixture")
            _insert(db, "ses_Archived", archive=0)
            db.commit()
            before = tuple(file.read_bytes() for file in files)
            for selected in (
                "ses_sameDirectory",
                "ses_sameProject",
                "ses_child",
                "ses_otherWorkspace",
                "ses_Archived",
                "ses_archived",
                "ses_notThere",
            ):
                with self.subTest(selected=selected):
                    self.assertIs(
                        self.probe(mounts, selected), root.Status.MISSING_ROOT
                    )
            self.assertEqual(tuple(file.read_bytes() for file in files), before)

    def test_location_mismatch_and_visible_marker_are_not_positive_absence(self):
        with self.store() as (db, mounts, _):
            _insert(db, "ses_exact")
            db.commit()
            self.assertIs(
                self.probe(mounts, "ses_exact", version="2.4.2"),
                root.Status.LOCATION_UNVERIFIED,
            )
            for name in root._MARKERS:
                with self.subTest(name=name):
                    marker = Path(mounts[0]) / name
                    marker.symlink_to("nonexistent")
                    self.assertIs(
                        self.probe(mounts, "ses_exact"), root.Status.LOCATION_UNVERIFIED
                    )
                    self.assertIs(
                        self.probe(mounts, "ses_missing"),
                        root.Status.LOCATION_UNVERIFIED,
                    )
                    marker.unlink()
            db.execute("UPDATE project SET worktree='/foreign'")
            db.commit()
            self.assertIs(
                self.probe(mounts, "ses_exact"), root.Status.LOCATION_UNVERIFIED
            )

    def test_stale_original_pin_does_not_open_a_new_snapshot(self):
        with self.store() as (db, mounts, files):
            with prepared.pin(*mounts[::2], deadline=monotonic() + 5) as pins:
                _insert(db, "ses_exact")
                db.commit()
                changed = tuple(file.read_bytes() for file in files)
                self.assertIs(
                    self.probe(mounts, "ses_exact", pins=pins),
                    root.Status.STALE_CHECKPOINT,
                )
                self.assertEqual(tuple(file.read_bytes() for file in files), changed)

    def test_unknown_session_shape_never_reports_missing(self):
        for statement in (
            "CREATE TABLE session_v2 (id TEXT PRIMARY KEY, directory TEXT)",
            "CREATE VIEW session_v2 AS SELECT id, worktree AS directory FROM project",
        ):
            with (
                self.subTest(statement=statement),
                self.store(session_schema=statement) as (_, mounts, files),
            ):
                before = tuple(file.read_bytes() for file in files)
                self.assertIs(
                    self.probe(mounts, "ses_missing"),
                    root.Status.MALFORMED_OR_UNKNOWN_SCHEMA,
                )
                self.assertEqual(tuple(file.read_bytes() for file in files), before)
