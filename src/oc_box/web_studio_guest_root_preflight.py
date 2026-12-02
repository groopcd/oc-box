"""Unserved, read-only preflight for one explicit stopped Studio root."""

from contextlib import closing, ExitStack
from enum import Enum
from hashlib import sha1
import os
import sqlite3
from time import monotonic

if __package__:
    from . import web_studio_guest_live_history as history
    from . import web_studio_guest_prepared_profile as prepared
    from . import web_studio_guest_prepared_work as work
    from .web_manager_stock_session import valid_session
else:
    import web_studio_guest_live_history as history
    import web_studio_guest_prepared_profile as prepared
    import web_studio_guest_prepared_work as work
    from web_manager_stock_session import valid_session


class Status(Enum):
    MATCHED = "persisted-root-matched"
    MISSING_ROOT = "persisted-root-missing"
    STALE_CHECKPOINT = "stale-checkpoint"
    MALFORMED_OR_UNKNOWN_SCHEMA = "malformed-or-unknown-schema"
    LOCATION_UNVERIFIED = "native-location-unverified"
    UNAVAILABLE = "preflight-unavailable"


# The 2.4.1 core project, session and path serializers at
# anomalyco/opencode 6f0514052a3c859894ad01bb14cc14dda1e44b96.
_PROJECT_LAYOUT = {
    "id": ("TEXT", None, True),
    **dict.fromkeys(("worktree", "sandboxes"), ("TEXT", True, False)),
    **dict.fromkeys(
        ("vcs", "name", "icon_url", "icon_url_override", "icon_color", "commands"),
        ("TEXT", False, False),
    ),
    **dict.fromkeys(
        ("time_created", "time_updated", "time_active"), ("INTEGER", True, False)
    ),
    **dict.fromkeys(("time_initialized", "time_archived"), ("INTEGER", False, False)),
}
_LIMIT_SECONDS = 8
_MARKERS = (".git", ".hg")


def _unchanged(pins, deadline):
    try:
        pins.check(deadline)
    except (OSError, prepared.PreparedProfileError, OverflowError):
        return False
    return True


def _visible_ancestors(pins, project, home, deadline):
    """Witness absence only inside the original mounted roots, never host parents."""
    relative = (
        project.relative_to(home).parts[:-1] if project.is_relative_to(home) else ()
    )
    with ExitStack() as stack:
        directories = [pins.cwd]
        if project.is_relative_to(home):
            fd, mount = pins.home, pins._mounts[1]
            directories.append(fd)
            for name in relative:
                prepared._budget(deadline)
                fd, _ = prepared._directory(stack, fd, name, mount)
                directories.append(fd)

        def stamp(fd):
            info = os.fstat(fd)
            return (
                *prepared._stamp(info, directory=True),
                info.st_mtime_ns,
                info.st_ctime_ns,
            )

        before = tuple(map(stamp, directories))
        for fd in directories:
            for name in _MARKERS:
                prepared._budget(deadline)
                try:
                    os.stat(name, dir_fd=fd, follow_symlinks=False)
                except FileNotFoundError:
                    continue
                return None  # VCS identity is not inferred, even from a cached row.
        return before if tuple(map(stamp, directories)) == before else None


def _image(pins, deadline):
    # Never choose a different database, open it with SQLite, or recover an
    # unmatched WAL by looking for the selected root in the old main file.
    for name in (
        "opencode.db",
        "opencode.db-wal",
        "opencode.db-shm",
        "opencode.db-journal",
    ):
        prepared._budget(deadline)
        try:
            os.stat(name, dir_fd=pins.store, follow_symlinks=False)
        except FileNotFoundError:
            continue
        raise prepared.PreparedProfileError()
    main, wal, shm = (
        None if fd is None else work._read(fd, expected, limit, deadline)
        for fd, expected, limit in zip(
            pins.sqlite,
            (pins.evidence.database, pins.evidence.wal, pins.evidence.shm),
            (work._LIMIT, work._LIMIT, 4 * 1024 * 1024),
            strict=True,
        )
    )
    return work._committed(main, wal, shm, deadline)


def _root_status(image, directory, selected_root, deadline):
    # For the stock markerless branch only, Project.resolve uses the SHA-1
    # hex ID of "directory:" + canonical path. Compare the exact independent
    # candidate; never infer a project ID from the selected session row.
    project_id = sha1(
        ("directory:" + directory).encode(), usedforsecurity=False
    ).hexdigest()
    with closing(sqlite3.connect(":memory:")) as db:
        db.set_progress_handler(lambda: int(monotonic() >= deadline), 1000)
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA temp_store=MEMORY")
        db.deserialize(bytes(image))
        for pragma, wanted in (
            ("query_only", 1),
            ("trusted_schema", 0),
            ("temp_store", 2),
        ):
            if db.execute("PRAGMA " + pragma).fetchone() != (wanted,):
                return Status.UNAVAILABLE
        if db.execute("PRAGMA integrity_check(1)").fetchone() != ("ok",):
            return Status.MALFORMED_OR_UNKNOWN_SCHEMA
        for name, layout in (
            ("project", _PROJECT_LAYOUT),
            ("session_v2", history._SESSION_LAYOUT),
        ):
            # table_xinfo alone can mistake a virtual table for ordinary storage.
            rows = db.execute("PRAGMA main.table_list('" + name + "')").fetchall()
            if len(rows) != 1 or rows[0][:3] != ("main", name, "table"):
                return Status.MALFORMED_OR_UNKNOWN_SCHEMA
            history.history._table_schema(db, name, layout, "execution-schema")
        if db.execute(
            "SELECT 1 FROM main.project WHERE id = ? COLLATE BINARY"
            " AND worktree = ? COLLATE BINARY AND vcs IS NULL"
            " AND time_archived IS NULL AND sandboxes = '[]' COLLATE BINARY LIMIT 1",
            (project_id, directory),
        ).fetchone() != (1,):
            return Status.LOCATION_UNVERIFIED

        # Return one constant, not session metadata. Child, archived,
        # remote-workspace, foreign and absent IDs have the same outcome.
        row = db.execute(
            "SELECT 1 FROM main.session_v2 WHERE id = ? COLLATE BINARY"
            " AND project_id = ? COLLATE BINARY AND directory = ? COLLATE BINARY"
            " AND parent_id IS NULL AND workspace_id IS NULL AND time_archived IS NULL"
            " AND typeof(time_created) = 'integer'"
            " AND time_created BETWEEN 0 AND 9007199254740991"
            " AND typeof(time_updated) = 'integer'"
            " AND time_updated BETWEEN 0 AND 9007199254740991"
            " LIMIT 1",
            (selected_root, project_id, directory),
        ).fetchone()
        return Status.MATCHED if row == (1,) else Status.MISSING_ROOT


def probe(pins, selected_root, *, mount_signature, native_version, deadline):
    """Classify the selected root on the original verified stopped capture.

    The private caller must hold lifecycle custody and supply the original
    stopped observer's mount signature and native version alongside its
    original host ``prepared.pin``. This function does not verify Podman.
    MATCHED/MISSING_ROOT refer only to the scoped, coherent persisted image.
    Guest-only ancestor markers and canonical mount resolution are unknown
    here. This is not a native-location, quiet-work, or startup authorization;
    the authenticated original-owner project, directory and root checks stay
    mandatory. Do not retry with another store or choose another root.
    """
    if (
        sqlite3.sqlite_version_info < (3, 37, 0)
        or not valid_session(selected_root)
        or not (
            type(deadline) in (float, int)
            and 0 < deadline - monotonic() <= _LIMIT_SECONDS
        )
    ):
        return Status.UNAVAILABLE
    if (
        type(pins) is not prepared._Pins
        or pins._guest is not False
        or type(mount_signature) is not tuple
        or len(mount_signature) != 4
        or any(type(path) is not str for path in mount_signature)
        or mount_signature[::2] != pins._paths
        or type(native_version) is not str
        or native_version != history._VERSION
    ):
        return Status.LOCATION_UNVERIFIED
    directory, guest_home = mount_signature[1::2]
    try:
        project, home = prepared._locations(directory, guest_home, guest=True)
        if (
            not directory.isprintable()
            or len(directory.encode()) > 1024
            or len(project.parts) > 64
        ):
            return Status.LOCATION_UNVERIFIED
    except ValueError:
        return Status.LOCATION_UNVERIFIED

    if not _unchanged(pins, deadline):
        return Status.STALE_CHECKPOINT if monotonic() < deadline else Status.UNAVAILABLE
    try:
        image = _image(pins, deadline)
    except (OSError, prepared.PreparedProfileError, OverflowError):
        # File changes, an incomplete generation and an inconclusive WAL /
        # wal-index pairing do not say anything about the selected row.
        return Status.STALE_CHECKPOINT if monotonic() < deadline else Status.UNAVAILABLE
    try:
        visible = _visible_ancestors(pins, project, home, deadline)
    except (OSError, prepared.PreparedProfileError, OverflowError):
        visible = None
    try:
        result = _root_status(image, directory, selected_root, deadline)
    except (sqlite3.Error, ValueError, OverflowError):
        result = Status.MALFORMED_OR_UNKNOWN_SCHEMA
    except AttributeError:  # Python/SQLite build without deserialize.
        result = Status.UNAVAILABLE
    if result in (Status.MATCHED, Status.MISSING_ROOT):
        try:
            if (
                visible is None
                or _visible_ancestors(pins, project, home, deadline) != visible
            ):
                result = Status.LOCATION_UNVERIFIED
        except (OSError, prepared.PreparedProfileError, OverflowError):
            result = Status.LOCATION_UNVERIFIED
    if not _unchanged(pins, deadline):
        return Status.STALE_CHECKPOINT if monotonic() < deadline else Status.UNAVAILABLE
    return result if monotonic() < deadline else Status.UNAVAILABLE
