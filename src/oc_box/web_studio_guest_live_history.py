"""Unserved native 2.4.1 quiet observation, not live export admission."""

from contextlib import closing, ExitStack
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
from time import monotonic, sleep

if __package__:
    from . import history_reader as history, opencode_v2_io as native
    from . import web_studio_guest_native_startup as startup
    from . import web_studio_guest_prepared_wire as prepared_wire
    from .web_named_native_profile import is_studio_version
else:
    import history_reader as history
    import opencode_v2_io as native
    import web_studio_guest_native_startup as startup
    import web_studio_guest_prepared_wire as prepared_wire
    from web_named_native_profile import is_studio_version


_DATABASE = "oc-box-v2.db"
_FILES = (_DATABASE, _DATABASE + "-wal", _DATABASE + "-shm")
_VERSION = "2.4.1"  # Exact live execution layout, not the stopped series profile.
_MAX_SECONDS = 10
_PAIR_INTERVAL = 0.2
_MAX_NATIVE_FDS = 512
_CHECKED_READ = re.compile(
    r"/api/(?:info|session(?:/active|\?.+|/ses[A-Za-z0-9_-]{1,125}/message\?.+)"
    r"|experimental/(?:job|session/ses[A-Za-z0-9_-]{1,125}/export))"
)
_EXECUTION_TIMES = ("time_busy", "time_idle", "time_compacting", "time_suspended")
_SESSION_LAYOUT = {
    "id": ("TEXT", None, True),
    "cost": ("REAL", True, False),
    **dict.fromkeys("project_id slug directory version".split(), ("TEXT", True, False)),
    **dict.fromkeys(
        """workspace_id parent_id fork_session_id fork_boundary path title
        share_url summary_diffs metadata revert permission agent model
        idle_outcome""".split(),
        ("TEXT", False, False),
    ),
    **dict.fromkeys(
        """tokens_input tokens_output tokens_reasoning tokens_cache_read
        tokens_cache_write time_created time_updated resume_attempts""".split(),
        ("INTEGER", True, False),
    ),
    **dict.fromkeys(
        (
            *_EXECUTION_TIMES,
            "summary_additions",
            "summary_deletions",
            "summary_files",
            "time_viewed",
            "time_archived",
        ),
        ("INTEGER", False, False),
    ),
}


def _require(ok):
    if not ok:
        raise ValueError("Native Studio guest quiet could not be verified.")


def _budget(deadline):
    left = deadline - monotonic()
    _require(0 < left <= _MAX_SECONDS)
    return left


def _files(directory):
    stamps = {}
    for name in _FILES:
        info = os.stat(name, dir_fd=directory, follow_symlinks=False)
        _require(
            stat.S_ISREG(info.st_mode)
            and info.st_uid == os.geteuid()
            and info.st_nlink == 1
            and info.st_mode & 0o077 == 0
        )
        stamps[name] = (info.st_dev, info.st_ino)
    _require(len(set(stamps.values())) == len(_FILES))
    return stamps


def _native_files(pid, data_directory, stamps, deadline):
    """The authenticated native PID must hold all three original SQLite files."""
    paths = {str(data_directory / name): stamp for name, stamp in stamps.items()}
    with os.scandir(f"/proc/{pid}/fd") as entries:
        for count, entry in enumerate(entries, 1):
            _budget(deadline)
            _require(count <= _MAX_NATIVE_FDS)
            try:
                target = os.readlink(entry.path)
                if target not in paths:
                    continue
                info = os.stat(entry.path)
            except FileNotFoundError:
                continue  # An unrelated native descriptor can close during enumeration.
            _require((info.st_dev, info.st_ino) == paths.pop(target))
            if not paths:
                return
    _require(False)


def _durable_quiet(connection):
    # Share the already audited table shapes only. Unlike the stopped
    # Reader, any job in any state refuses; never load job recovery or outputs.
    history._check_scheduler(connection, history.SNAPSHOT_24)
    history._check_job_tables(connection)
    history._check_24_state(connection)
    inbox_rows = connection.execute("PRAGMA table_info(session_inbox)").fetchall()
    _require(bool(inbox_rows))
    observed_inbox = {
        row[1]: (row[2], bool(row[3]), bool(row[5])) for row in inbox_rows
    }
    required_inbox = {
        "id": ("TEXT", None, True),
        **dict.fromkeys(
            ("session_id", "type", "payload", "delivery"), ("TEXT", True, False)
        ),
        **dict.fromkeys(("enqueued_seq", "time_created"), ("INTEGER", True, False)),
    }
    optional_inbox = {"wake_on_restart": ("INTEGER", True, False)}
    _require(
        len(observed_inbox) == len(inbox_rows)
        and required_inbox.keys() <= observed_inbox.keys()
        and (observed_inbox.keys() - required_inbox.keys()) <= optional_inbox.keys()
        and all(
            observed_inbox[k][0] == spec[0]
            and observed_inbox[k][2] is spec[2]
            and (spec[1] is None or observed_inbox[k][1] is spec[1])
            for k, spec in required_inbox.items()
        )
        and all(
            observed_inbox[k] == optional_inbox[k]
            for k in observed_inbox.keys() - required_inbox.keys()
        )
    )
    history._table_schema(connection, "session_v2", _SESSION_LAYOUT, "execution-schema")
    for query in (
        "SELECT 1 FROM job LIMIT 1",
        "SELECT 1 FROM kv WHERE key LIKE 'job.background/%' LIMIT 1",
        "SELECT 1 FROM session_inbox LIMIT 1",
    ):
        _require(connection.execute(query).fetchone() is None)
    # The stock SessionStore persists claim/release in time_suspended and
    # resume_attempts. Foreground projections separately persist busy/idle.
    dynamic_types = " OR ".join(
        f"typeof({name}) NOT IN ('integer', 'null')" for name in _EXECUTION_TIMES
    )
    _require(
        connection.execute(
            "SELECT 1 FROM session_v2 WHERE "
            + dynamic_types
            + " OR typeof(resume_attempts) != 'integer' OR resume_attempts != 0"
            " OR time_suspended IS NOT NULL OR time_compacting IS NOT NULL"
            " OR (time_busy IS NOT NULL AND "
            "(time_idle IS NULL OR time_busy > time_idle)) LIMIT 1"
        ).fetchone()
        is None
    )


def _exact_native(identity, request, deadline):
    info = native.named_native_info(
        request("GET", "/api/info", deadline=deadline),
        identity.version,
        identity.url,
    )
    _require(info["pid"] == identity.pid)


class _DataVersion:
    def __init__(self, db):
        self._db = db
        self._version = db.execute("PRAGMA data_version").fetchone()
        _require(self._version is not None and type(self._version[0]) is int)
        self._retained = None

    def __call__(self, until):
        _budget(until)
        self._db.set_progress_handler(lambda: int(monotonic() >= until), 1000)
        _require(self._db.execute("PRAGMA data_version").fetchone() == self._version)
        _budget(until)

    def check_tree(self, root, digest, deadline):
        """One fixed metadata projection on the same retained WAL connection."""
        self(deadline)
        db = self._db
        _require(not db.in_transaction and hasattr(db, "setlimit"))
        # Do not let an oversized record allocate an unbounded SQLite value.
        category = sqlite3.SQLITE_LIMIT_LENGTH
        limit, text_factory = db.getlimit(category), db.text_factory
        bounded = min(limit, 256 * 1024)
        try:
            db.setlimit(category, bounded)
            _require(db.getlimit(category) == bounded)
            # Decode only the qualified metadata fields inside the bounded scan.
            db.text_factory = bytes
            with closing(db.cursor()) as cursor:
                try:
                    rows = _tree_rows(cursor, deadline)
                except sqlite3.DataError as error:
                    if error.sqlite_errorcode != sqlite3.SQLITE_TOOBIG:
                        raise
                    # The column can hit the SQLite cap before CASE can reject it.
                    rows = None
        finally:
            db.text_factory = text_factory
            db.setlimit(category, limit)
            _require(
                not db.in_transaction
                and db.getlimit(category) == limit
                and db.text_factory is text_factory
            )
        _budget(deadline)
        if rows is None or root not in rows:
            return False, None

        children, checked = {}, set()
        for ident, row in rows.items():
            _budget(deadline)
            parent = row[1]
            if parent is not None:
                children.setdefault(parent, []).append(ident)
            chain = set()
            while ident is not None and ident not in checked:
                if ident in chain or ident not in rows:
                    return False, None
                chain.add(ident)
                ident = rows[ident][1]
            checked.update(chain)

        tree, pending = [], [root]
        root_row = rows[root]
        parent, raw_path = root_row[1], root_row[4]
        scope = _tree_scope(root_row)
        if scope[-1] is not None or (
            parent is not None and _tree_scope(rows[parent]) != scope
        ):
            return False, None
        uniform_path = True
        while pending:
            _budget(deadline)
            ident = pending.pop()
            row = rows[ident]
            if len(tree) >= prepared_wire.TREE_LIMIT or _tree_scope(row) != scope:
                return False, None
            uniform_path = uniform_path and row[4] == raw_path
            tree.append((*row[:2], *scope))
            pending.extend(sorted(children.get(ident, ()), reverse=True))
        matched = prepared_wire.tree_digest(tree) == digest
        if not matched or not uniform_path:
            return matched, None
        if raw_path is None:
            return True, prepared_wire.TreePathKind.NULL
        if raw_path == "":
            return True, prepared_wire.TreePathKind.EMPTY
        return True, prepared_wire.TreePathKind.NONEMPTY


def _data_version_witness(db):
    return _DataVersion(db)


_TREE_COLUMNS = ("id", "parent_id", "project_id", "directory", "path", "workspace_id")
_TREE_SELECT = (
    "SELECT "
    + ", ".join(
        f"CASE WHEN {col} IS NULL OR"
        f" (typeof({col}) = 'text' AND length(CAST({col} AS BLOB)) <= 4096)"
        f" THEN {col} ELSE 0 END"
        for col in _TREE_COLUMNS
    )
    + " FROM main.session_v2 LIMIT 1001"
)


def _tree_scope(row):
    _, _, project, directory, path, workspace = row
    # Stock fromRow omits subpath for both NULL and empty path.
    return project, directory, path or None, workspace


def _tree_rows(cursor, deadline):
    rows, size = {}, 0
    for fields in cursor.execute(_TREE_SELECT):
        _budget(deadline)
        if len(rows) >= 1000 or any(
            item is not None
            and (type(item) is not bytes or len(item) > 4096 or b"\0" in item)
            for item in fields
        ):
            return None
        size += sum(len(item) for item in fields if item is not None)
        if size > 4 * 1024 * 1024:
            return None
        try:
            ident, parent, project, directory, path, workspace = (
                item.decode("utf-8") if item is not None else None for item in fields
            )
        except UnicodeDecodeError:
            return None
        if (
            ident is None
            or not re.fullmatch(r"ses[A-Za-z0-9_-]{1,125}", ident)
            or ident in rows
            or not project
            or not directory
            or not directory.startswith("/")
        ):
            return None
        rows[ident] = (ident, parent, project, directory, path, workspace)
    return rows


def observe_quiet(
    identity, endpoint, data_directory, *, fenced, deadline, during=None, _retain=None
):
    """In-owner namespace only; return the original identity or refuse with None.

    The private caller must already hold the original ready native child, its
    authenticated endpoint, and the trusted data directory. `fenced(identity,
    deadline)` must be an independent, bounded witness returning this identical
    object only while the pinned stock executable, owner, store and *all*
    native-work admission fences are continuously held. No caller-supplied
    Boolean, HTTP result, or prior quiet observation can supply that fence.
    A fixed resident caller can supply a read-only checked-export operation.
    It runs between the quiet observations under the same held DB and
    data-version check. No operation result is valid unless this returns the
    original identity. This is not permission to retire, restart, or stop.

    The fixed prepared resident may supply its own ExitStack in `_retain`.
    On success it takes the original read-only connection and receives its
    change witness instead of `identity`. A new connection cannot recheck the
    same data_version. The witness also needs a fresh independent file fence.
    """
    try:
        _require(
            type(deadline) in (int, float)
            and type(identity) is startup.NativeIdentity
            and is_studio_version(identity.version)
            and type(identity.pid) is int
            and 0 < identity.pid <= 2**31 - 1
            and (_retain is None or type(_retain) is ExitStack)
            and type(endpoint) is dict
            and endpoint.keys() == {"url", "password"}
            and endpoint["url"]
            == identity.url
            == f"http://127.0.0.1:{startup.named_native_port(identity.url)}"
            and type(endpoint["password"]) is str
            and startup._PASSWORD.fullmatch(endpoint["password"]) is not None
        )
        _budget(deadline)
        selected = dict(endpoint)
        data_directory = Path(data_directory)

        def checkpoint(until=deadline):
            _budget(until)
            _require(fenced(identity, until) is identity and endpoint == selected)
            return _budget(until)

        private_request = native.endpoint_request(selected)

        def request(method, route, *, deadline, max_body=8192):
            checkpoint()
            response = private_request(
                method, route, deadline=deadline, max_body=max_body
            )
            checkpoint()
            return response

        _exact_native(identity, request, deadline)
        with ExitStack() as held:
            directory = held.enter_context(
                history._native_directory(data_directory, deadline, "database-unsafe")
            )
            _require(directory is not None)
            stamps = _files(directory)
            _native_files(identity.pid, data_directory, stamps, deadline)

            def check_store(until):
                with history._native_directory(
                    data_directory, until, "database-unsafe"
                ) as reopened:
                    _require(
                        reopened is not None
                        and os.path.samestat(os.fstat(directory), os.fstat(reopened))
                        and _files(reopened) == stamps
                    )
                _native_files(identity.pid, data_directory, stamps, until)

            # Keep the canonical filename behind the held directory, including
            # its preexisting WAL/SHM. Opening just the main file descriptor or
            # setting immutable=1 can lose committed rows.
            uri = Path(f"/proc/self/fd/{directory}/{_DATABASE}").as_uri() + "?mode=ro"
            db = held.enter_context(
                closing(sqlite3.connect(uri, uri=True, timeout=min(1, checkpoint())))
            )
            db.set_progress_handler(lambda: int(monotonic() >= deadline), 1000)
            db.execute("PRAGMA query_only=ON")
            db.execute("PRAGMA trusted_schema=OFF")
            _require(db.execute("PRAGMA journal_mode").fetchone() == ("wal",))
            unchanged = _data_version_witness(db)
            native.history_source_quiet(request, deadline=deadline)
            db.execute("BEGIN")
            _durable_quiet(db)
            db.rollback()
            _require(checkpoint() > _PAIR_INTERVAL)
            sleep(_PAIR_INTERVAL)
            if during is not None:
                during(request)
            native.history_source_quiet(request, deadline=deadline)
            _exact_native(identity, request, deadline)
            check_store(deadline)
            checkpoint()
            unchanged(deadline)
            if _retain is not None:
                checkpoint()
                db.execute("PRAGMA busy_timeout=0")

                def retained(candidate, quiet, until):
                    _require(
                        candidate is identity and quiet is unchanged and quiet._db is db
                    )
                    checkpoint(until)
                    check_store(until)

                unchanged._retained = retained, private_request
                _retain.enter_context(held.pop_all())
                return unchanged
        checkpoint()
    except (KeyboardInterrupt, Exception):
        return None  # No native, SQLite, path, or credential detail leaves the check.
    return identity


def collect_checked_exports(request, directory, deadline):
    """The common bounded export projection, on the caller's verified reader."""
    remaining = prepared_wire.HISTORY_REQUESTS

    def read(method, route):
        nonlocal remaining
        _require(method == "GET" and remaining > 0)
        remaining -= 1
        return request(
            method, route, deadline=deadline, max_body=prepared_wire.HISTORY_LIMIT
        )

    def encoded(value):
        return json.dumps(
            value, ensure_ascii=True, separators=(",", ":"), allow_nan=False
        ).encode("ascii")

    rows = native.session_inventory(read, directory)
    parts = [b"[", encoded(rows), b",["]
    size = sum(map(len, parts)) + 2
    for index, row in enumerate(rows):
        ident = row["id"]
        _require(re.fullmatch(r"ses[A-Za-z0-9_-]{1,124}", ident) is not None)
        result = encoded(native.checked_export(read, ident))
        size += len(result) + bool(index)
        _require(size <= prepared_wire.HISTORY_LIMIT)
        if index:
            parts.append(b",")
        parts.append(result)
    _require(size <= prepared_wire.HISTORY_LIMIT)
    parts.append(b"]]")
    return b"".join(parts)


def observe_restored_quiet(
    identity, original_quiet, verified_delta, *, fenced, deadline, during
):
    """Recheck quiet and checked exports after a successful verified-source take.

    The private caller passes the delta returned by
    ``verified_source.take(identity, original_quiet, deadline)`` and holds the
    original reader and owner pins. ``fenced`` must return the identical
    identity while the original profile/config and work-admission pins still
    hold, including an independently verified loaded default location. The
    original quiet fence must also still hold. Neither native quiet nor the
    accepted delta supplies those proofs.

    ``during`` is the fixed read-only checked-export collector. Discard its
    results unless this returns the original identity. The old quiet stamp and
    the accepted delta are never rebased; this is not retirement admission.
    """
    # The prepared payload loads the live module before the restore module.
    if __package__:
        from . import web_studio_guest_restore_delta as delta
    else:
        import web_studio_guest_restore_delta as delta

    try:
        _require(
            type(deadline) in (int, float)
            and type(identity) is startup.NativeIdentity
            and type(original_quiet) is _DataVersion
            and type(verified_delta) is delta.RestoreDelta
            and callable(fenced)
            and callable(during)
        )
        _budget(deadline)
        retained, private_request = original_quiet._retained
        db = original_quiet._db
        until = deadline

        def current():
            verified_delta.check_verified(identity, original_quiet, deadline)
            retained(identity, original_quiet, deadline)
            _require(fenced(identity, deadline) is identity)
            verified_delta.check_verified(identity, original_quiet, deadline)

        def request(method, route, *, deadline, max_body=8192):
            _require(
                method == "GET"
                and type(route) is str
                and _CHECKED_READ.fullmatch(route) is not None
                and type(max_body) is int
                and 0 < max_body <= prepared_wire.HISTORY_LIMIT
                and deadline == until
            )
            current()
            response = private_request(
                method, route, deadline=deadline, max_body=max_body
            )
            current()
            return response

        current()
        with delta._bounded(db, deadline):
            db.execute("BEGIN")
            try:
                _durable_quiet(db)
            finally:
                db.set_progress_handler(None, 0)
                db.rollback()
        _exact_native(identity, request, deadline)
        native.history_source_quiet(request, deadline=deadline, exact=True)
        _require(_budget(deadline) > _PAIR_INTERVAL)
        sleep(_PAIR_INTERVAL)
        current()
        during(request)
        current()
        native.history_source_quiet(request, deadline=deadline, exact=True)
        _exact_native(identity, request, deadline)
        current()
        return identity
    except (KeyboardInterrupt, Exception):
        return None
