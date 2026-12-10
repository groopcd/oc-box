"""Independent metadata from the existing registered synthetic Send workspace."""

from contextlib import closing, contextmanager
from dataclasses import dataclass
from hashlib import sha1
from pathlib import Path
import re
import sqlite3
from time import monotonic

from oc_box import (
    entrypoint_migration,
    history_overlap_engine,
    history_recovery,
    oc_box as box,
)
from oc_box import web_studio_guest_live_history as history
from oc_box import web_studio_guest_prepared_profile as prepared
from oc_box import web_studio_guest_root_preflight as preflight

from . import provider_profile as profile
from .workspace_setup import PreparedSendWorkspace, _require_engine


_LIMIT = 3
_ID = re.compile(r"ses[A-Za-z0-9_-]{1,125}")


class SessionsMetadataUnverified(ValueError):
    def __init__(self):
        super().__init__("stock-sessions-original-metadata-unverified")


def _require(ok):
    if not ok:
        raise SessionsMetadataUnverified()


@dataclass(frozen=True, slots=True, repr=False)
class SessionRow:
    session: str
    title: str
    parent: str | None
    archived: bool

    def cells(self):
        return (
            self.title,
            self.session,
            "Child" if self.parent else "Root",
            "Archived" if self.archived else "Not archived",
            self.parent or "—",
        )


@dataclass(frozen=True, slots=True, repr=False)
class Snapshot:
    generation: tuple[str, int]
    rows: tuple[SessionRow, ...]


def _rows(image, project, directory, chat, deadline):
    with closing(sqlite3.connect(":memory:", timeout=0)) as db:
        db.set_progress_handler(lambda: int(monotonic() >= deadline), 1000)
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA temp_store=MEMORY")
        db.deserialize(bytes(image))
        _require(
            db.execute("PRAGMA query_only").fetchone() == (1,)
            and db.execute("PRAGMA trusted_schema").fetchone() == (0,)
            and db.execute("PRAGMA integrity_check(1)").fetchone() == ("ok",)
        )
        for table, layout in (
            ("project", preflight._PROJECT_LAYOUT),
            ("session_v2", history._SESSION_LAYOUT),
        ):
            kinds = db.execute(f"PRAGMA main.table_list('{table}')").fetchall()
            _require(len(kinds) == 1 and kinds[0][:3] == ("main", table, "table"))
            history.history._table_schema(db, table, layout, "execution-schema")
        _require(
            db.execute(
                "SELECT worktree, vcs, sandboxes, time_archived FROM main.project WHERE id = ?",
                (project,),
            ).fetchall()
            == [(directory, None, "[]", None)]
        )
        raw = db.execute(
            "SELECT id, title, parent_id, time_archived, project_id, directory, path, workspace_id "
            "FROM main.session_v2 LIMIT ?",
            (_LIMIT + 1,),
        ).fetchall()
    _require(1 <= len(raw) <= _LIMIT and monotonic() < deadline)
    rows = {}
    for ident, title, parent, archived, actual_project, path, subpath, workspace in raw:
        _require(
            type(ident) is str
            and _ID.fullmatch(ident)
            and ident not in rows
            and type(title) is str
            and title.startswith("Synthetic ")
            and title == title.strip()
            and title.isprintable()
            and "/" not in title
            and "\\" not in title
            and len(title.encode("utf-8")) <= 160
            and (parent is None or (type(parent) is str and _ID.fullmatch(parent)))
            and (archived is None or (type(archived) is int and 0 < archived < 2**53))
            and (actual_project, path, workspace) == (project, directory, None)
            and subpath in (None, "")
        )
        rows[ident] = SessionRow(ident, title, parent, archived is not None)
    _require(rows.get(chat) == SessionRow(chat, profile.SEED_TITLE, None, False))
    for row in rows.values():
        # Reviewed bounded fixture permits a root or its direct child only.
        if row.parent is not None:
            _require(row.parent in rows and rows[row.parent].parent is None)
    return tuple(sorted(rows.values(), key=lambda row: row.session))


def project_id(directory):
    return sha1(("directory:" + directory).encode(), usedforsecurity=False).hexdigest()


def sample(original, engine, *, deadline):
    """Use the original private home pins and stock committed SQLite projection."""
    try:
        _require(type(original) is PreparedSendWorkspace)
        stage = original.staged
        directory, home = stage._paths
        project = project_id(directory)
        deadline = min(deadline, monotonic() + 8)
        binding = stage.binding()

        def registration():
            path, data = box.find_workspace(directory)
            _require(
                path == original.path
                and data["id"] == original.workspace_id
                and data["project"] == directory
                and data["image"] == stage._image
                and data["opencode_version"] == "2.4.1"
                and data["ready"] is True
                and Path(home).parts[-2:] == (data["home_volume"], "_data")
            )
            engine.recheck()
            row = engine.inspect(original.container_id, deadline)
            _require(
                row["Id"] == original.container_id
                and row["Name"] == data["container"]
                and row["Image"].removeprefix("sha256:") == stage._image
                and history_recovery.verified_container_state(row, running=True)
                and type(row["State"]["StartedAt"]) is str
                and bool(row["State"]["StartedAt"])
                and type(row["State"]["Pid"]) is int
                and row["State"]["Pid"] > 1
                and row["HostConfig"]["NetworkMode"] == "none"
                and len(row["Mounts"]) == 2
                and all(mount["RW"] is True for mount in row["Mounts"])
                and history_recovery.passive_workspace_mounts(box, data, row)
                == (directory, directory, home, data["home"])
            )
            return data, row["State"]["StartedAt"], row["State"]["Pid"]

        run = registration()
        with (
            profile.pin_staged_profile(
                directory,
                home,
                workspace_id=original.workspace_id,
                image_id=stage._image,
                expected=binding,
                deadline=deadline,
            ),
            prepared.pin(directory, home, deadline=deadline) as pins,
        ):
            _require(pins.evidence.roots[:2] == stage._roots)
            locations = Path(directory), Path(home)
            ancestors = preflight._visible_ancestors(pins, *locations, deadline)
            _require(ancestors is not None)
            before = _rows(
                preflight._image(pins, deadline),
                project,
                directory,
                original.root,
                deadline,
            )
            pins.check(deadline)
            after = _rows(
                preflight._image(pins, deadline),
                project,
                directory,
                original.root,
                deadline,
            )
            pins.check(deadline)
            _require(
                before == after
                and preflight._visible_ancestors(pins, *locations, deadline)
                == ancestors
                and stage.binding() == binding
            )
        _require(registration() == run and monotonic() < deadline)
        return Snapshot(run[1:], before)
    except Exception:
        raise SessionsMetadataUnverified() from None


@contextmanager
def pinned_engine(original, *, podman_sha256):
    """Reborrow the isolated case's measured local engine, without starting it."""
    try:
        _require(type(original) is PreparedSendWorkspace)
        with history_overlap_engine.pin_local_witness_engine(
            entrypoint_migration.engine_environment(box)
        ) as engine:
            _require_engine(engine, original.store, podman_sha256)
            yield engine
    except Exception:
        raise SessionsMetadataUnverified() from None
