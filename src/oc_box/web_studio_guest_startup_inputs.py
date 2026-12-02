"""Refusal-only observations of named inputs to stock 2.4.1 Studio startup.

These are pre-spawn snapshots in the original prepared guest. They are not an
effective-config resolver, a filesystem seal, or terminal-create authority.
"""

from contextlib import closing, contextmanager, ExitStack
import hashlib
import json
import os
import sqlite3
import stat
from time import monotonic

if __package__:
    from . import private_memory
    from . import web_studio_guest_live_history as history
    from . import web_studio_guest_prepared_profile as prepared
    from . import web_studio_guest_prepared_work as work
    from . import web_studio_guest_resident_supervisor as resident
    from . import web_studio_guest_static_config as static
else:
    import private_memory
    import web_studio_guest_live_history as history
    import web_studio_guest_prepared_profile as prepared
    import web_studio_guest_prepared_work as work
    import web_studio_guest_resident_supervisor as resident
    import web_studio_guest_static_config as static


_DIR = static._DIR
_READ_DIR = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NOATIME
_MAX_PROFILE = 4096

# Stock v2.4.1 (6f05140): config/discovery.ts walks to / and adds .agents
# and .claude; config.ts also consults global and per-project config folders.
# These related names are intentionally refused even if the current flags or
# precedence might make one inert. No integration is disabled by this guard.
_LOCAL = (
    *static._COMPETITORS,
    ".agents",
    ".claude",
    ".mcp.json",
    ".env",
    ".env.local",
    ".env.development",
    ".env.production",
    ".env.test",
)
_HOME = (".profile", ".bash_profile", ".bash_login", ".bashrc", ".shrc")
_STORE = (
    "auth.json",
    "opencode.db",
    "opencode.db-wal",
    "opencode.db-shm",
    "opencode.db-journal",
)
_INERT_FIELDS = {
    "automations": False,
    "formatter": False,
    "lsp": False,
    "mcp": {"servers": {}},
    "plugins": [],
    "snapshots": False,
    "update": "disable",
    "warming": False,
}

# The exact bytes staged by studio_installed_fixture.provider_profile._config,
# including its synthetic loopback settings and built-in OpenAI-compatible
# package. Keep the fixture writer as the only generator of the document.
_SEND_REVIEW = ("ses_managed_guest_fixture", "fixture", "gpt-studio-browser-fixture")
_SEND_PROFILE_SHA256 = bytes.fromhex(
    "387e5480922cb1d7e5bf699988e0df2cdd8cee2445d31a3e4312c334b03ae094"
)
# Stock 2.4.1 (6f05140), packages/core/src/provider.ts: the exact package specifier
# selects a compiled-in import before the file/installed-package path.
_SEND_NATIVE_SHA256 = "ec93043f18f8a6b4d8e71ec9260e292ba6f91b66b142782135d40f0b58b0c152"


class StartupInputsRefusal(ValueError):
    def __init__(self):
        super().__init__("The existing Studio startup inputs could not be verified.")


def _require(ok):
    if not ok:
        raise StartupInputsRefusal()


def _unique(pairs):
    value = dict(pairs)
    _require(len(value) == len(pairs))
    return value


def _inert_document(raw):
    # Native substitutes in the raw text before parsing, including in strings.
    # Reject extra syntax and keys instead of emulating JSONC or native merging.
    _require(b"{env:" not in raw and b"{file:" not in raw)
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
    _require(type(value) is dict and value.keys() <= _INERT_FIELDS.keys())
    for name, actual in value.items():
        expected = _INERT_FIELDS[name]
        _require(type(actual) is type(expected) and actual == expected)


def _only_entry(stack, fd, name):
    with os.scandir(prepared._open(stack, ".", _READ_DIR, fd)) as rows:
        first = next(rows, None)
        if name is None:
            _require(first is None)
        else:
            _require(
                first is not None and first.name == name and next(rows, None) is None
            )


def _profile(stack, fd, mount, evidence, deadline, *, staged_send):
    prepared._budget(deadline)
    _only_entry(stack, fd, prepared._PROFILE)
    pin = prepared._inside(stack, fd, prepared._PROFILE, prepared._PATH, mount)
    stamp = prepared._file_stamp(os.fstat(pin))
    _require(stamp == evidence[:-1] and 0 < stamp[3] <= _MAX_PROFILE)
    # Inspect the type and identity before opening the exact inode. Refuse
    # unsupported no-atime reads; never open a named competitor for inspection.
    source = prepared._open(
        stack, f"/proc/self/fd/{pin}", prepared._READ | os.O_NOATIME
    )
    raw = os.pread(source, _MAX_PROFILE + 1, 0)
    _require(
        prepared._mount(source) == mount
        and stamp == prepared._file_stamp(os.fstat(source))
        and len(raw) == stamp[3]
        and hashlib.sha256(raw).digest() == evidence[-1]
    )
    if staged_send:
        _require(
            stat.S_IMODE(stamp[2]) == 0o400 and evidence[-1] == _SEND_PROFILE_SHA256
        )
    else:
        _inert_document(raw)
    return pin


def _native_stamp(fd):
    _require(type(fd) is int and fd >= 3)
    info = os.fstat(fd)
    # The caller still has to obtain this fd from resident._sealed_native.
    # Memfd metadata alone is not a provenance or binary checksum check.
    _require(
        stat.S_ISREG(info.st_mode)
        and info.st_uid == os.geteuid()
        and info.st_nlink == 0
        and stat.S_IMODE(info.st_mode) == 0o500
        and os.readlink(f"/proc/self/fd/{fd}")
        == "/memfd:oc-box-resident-native (deleted)"
        and private_memory.is_sealed(fd, exact=True)
    )
    return resident._snapshot(info)


def _check_send_native(fd, stamp, deadline):
    # Check the immutable exec image once. The repeated observation checks
    # that the same sealed inode is still selected; a memfd name isn't proof.
    size = stamp[5]
    _require(0 < size <= resident._LIMIT and resident._SHA256 == _SEND_NATIVE_SHA256)
    digest = hashlib.sha256()
    offset = 0
    while offset < size:
        prepared._budget(deadline)
        chunk = os.pread(fd, min(1024 * 1024, size - offset), offset)
        _require(chunk)
        digest.update(chunk)
        offset += len(chunk)
    _require(digest.hexdigest() == _SEND_NATIVE_SHA256 and _native_stamp(fd) == stamp)
    prepared._budget(deadline)


def _no_stored_provider_overrides(db):
    """Check stock provider inputs by presence only on a private committed image."""
    for table, columns in (("credential", 9), ("kv", 4)):
        _require(
            db.execute("PRAGMA main.table_list('" + table + "')").fetchall()
            == [("main", table, "table", columns, 0, 0)]
        )
    _require(
        db.execute("SELECT 1 FROM main.credential NOT INDEXED LIMIT 1").fetchone()
        is None
    )
    _require(
        db.execute(
            "SELECT 1 FROM main.kv NOT INDEXED WHERE typeof(key) != 'text'"
            " OR key GLOB 'wellknown:*' OR key GLOB 'models-dev:*' LIMIT 1"
        ).fetchone()
        is None
    )


def _check_send_store(stack, startup, scope, deadline):
    # Use the original bounded SQLite read/committed-WAL projection. No live
    # SQLite connection, no fallback to main, and no credentials/cache values
    # leave scratch memory. Compare the source bytes to the spawn snapshot.
    pins = startup.pins
    files = []
    for fd, stamp, limit in zip(
        pins.sqlite, pins.evidence.sqlite_stamps, prepared._SQLITE_LIMITS, strict=True
    ):
        prepared._budget(deadline)
        if fd is None:
            files.append(None)
            continue
        read_fd = prepared._open(
            stack, f"/proc/self/fd/{fd}", prepared._READ | os.O_NOATIME
        )
        _require(prepared._mount(read_fd) == pins._mounts[1])
        files.append(work._read(read_fd, stamp, limit, deadline))
    _require(
        tuple(None if raw is None else hashlib.sha256(raw).digest() for raw in files)
        == startup.digests
    )
    prepared._budget(deadline)
    image = work._committed(*files, deadline)
    del files
    prepared._budget(deadline)
    with closing(sqlite3.connect(":memory:")) as db:
        try:
            db.deserialize(bytes(image))
        except AttributeError:  # SQLite build without in-memory deserialization.
            raise StartupInputsRefusal() from None
        db.set_progress_handler(lambda: int(monotonic() >= deadline), 1000)
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA temp_store=MEMORY")
        _no_stored_provider_overrides(db)
        # Match the reviewed root and persisted model at its original
        # location. Stock fromRow treats both NULL and empty path as no
        # subpath. Do not select or return arbitrary session/model data.
        layout = history._SESSION_LAYOUT
        _require(
            db.execute("PRAGMA main.table_list('session_v2')").fetchall()
            == [("main", "session_v2", "table", len(layout), 0, 0)]
        )
        history.history._table_schema(db, "session_v2", layout, "execution-schema")
        review = scope.native_send_review
        _require(
            db.execute(
                "SELECT 1 FROM main.session_v2 NOT INDEXED"
                " WHERE id = ? COLLATE BINARY AND directory = ? COLLATE BINARY"
                " AND parent_id IS NULL AND workspace_id IS NULL"
                " AND (path IS NULL OR path = '' COLLATE BINARY)"
                " AND time_archived IS NULL AND revert IS NULL"
                " AND fork_session_id IS NULL AND fork_boundary IS NULL"
                " AND agent = 'build' COLLATE BINARY"
                " AND CASE WHEN typeof(model) = 'text'"
                " AND length(CAST(model AS BLOB)) <= 256 AND json_valid(model)"
                " THEN json_type(model) = 'object'"
                " AND (SELECT count(*) FROM json_each(model)) = 3"
                " AND json_extract(model, '$.providerID') = ?"
                " AND json_extract(model, '$.id') = ?"
                " AND json_extract(model, '$.variant') = 'default'"
                " ELSE 0 END LIMIT 1",
                (review.root, scope.cwd, review.provider_id, review.model_id),
            ).fetchone()
            == (1,)
        )
    prepared._budget(deadline)


def _store_selection(stack, store, pins, deadline):
    static._absent_names(store, (*_STORE, prepared._DB + "-journal"), deadline)
    mount = pins._mounts[1]
    for name, old, expected in zip(
        prepared._SQLITE, pins.sqlite, pins.evidence.sqlite_stamps, strict=True
    ):
        prepared._budget(deadline)
        fd = prepared._inside(stack, store, name, prepared._PATH, mount, optional=True)
        if expected is None:
            _require(old is fd is None)
        else:
            _require(
                old is not None
                and fd is not None
                and prepared._mount(old) == mount
                and prepared._file_stamp(os.fstat(old)) == expected
                and prepared._file_stamp(os.fstat(fd)) == expected
            )


def _service_selection(stack, state, deadline):
    with os.scandir(prepared._open(stack, ".", _READ_DIR, state)) as rows:
        for count, item in enumerate(rows, 1):
            prepared._budget(deadline)
            _require(count <= 512 and prepared._SERVICE.fullmatch(item.name) is None)


class _PinnedStartupInputs:
    def __init__(self, stack, ancestors, env, deadline, *, staged_send):
        self._ancestors = ancestors
        self._owner = owner = ancestors._owner
        self._pins = owner.profile
        self._native = owner.native
        self._sqlite = getattr(owner, "_startup_sqlite", None)
        _require(
            type(self._sqlite) is prepared._SQLiteContent
            and self._sqlite.pins is self._pins
            and resident.startup.GUEST_OWNER_VERSION == "2.4.1"
            and type(env) is dict
            and type(password := env.get("OPENCODE_PASSWORD")) is str
            and resident.startup._PASSWORD.fullmatch(password) is not None
        )
        self._env = env
        self._password = password
        self._executable = _native_stamp(self._native)
        self._staged_send = staged_send
        if staged_send:
            scope = ancestors._scope
            review = scope.native_send_review
            _require(
                type(review) is prepared.NativeSendReview
                and (review.root, review.provider_id, review.model_id) == _SEND_REVIEW
            )
            _check_send_native(self._native, self._executable, deadline)
        self._until = deadline
        self._live = True
        self._dirs, self._snapshot = self._observe(stack, deadline)

    def _bound(self, deadline):
        self._ancestors._bound(deadline)
        owner = self._owner
        expected = static.supervisor._environment(owner._scope, self._password)
        _require(
            getattr(owner, "_startup_sqlite", None) is self._sqlite
            and owner.native == self._native
            and _native_stamp(self._native) == self._executable
            and len(self._env) == len(expected)
            and all(type(k) is type(v) is str for k, v in self._env.items())
            and self._env == expected
        )

    def _observe(self, stack, deadline):
        self._bound(deadline)
        pins = self._pins
        project, home = prepared._locations(*pins._paths, guest=True)
        location, project_chain = prepared._canonical_location(stack, pins, deadline)
        cwd = prepared._open(stack, ".", _DIR)
        _require(
            os.path.samestat(os.fstat(cwd), os.fstat(pins.cwd))
            and prepared._mount(cwd) == pins._mounts[0]
            and os.getcwd() == str(project)
        )
        home_mount = pins._mounts[1]
        paths = dict(
            zip((*reversed(project.parents), project), project_chain, strict=True)
        )
        root, root_mount = paths[project.parents[-1]]
        for path in (*reversed(home.parents), home):
            prepared._budget(deadline)
            if path not in paths:
                parent, mount = paths[path.parent]
                leaf = prepared._open(stack, path.name, _DIR, parent)
                expected = home_mount if path == home else mount
                _require(
                    prepared._mount(leaf) == expected
                    and (expected != mount) == (path == home)
                )
                paths[path] = leaf, expected
        home_fd, _ = paths[home]
        _require(static._stamp(home_fd, False) == static._stamp(pins.home, False))

        directories, stamps = [], []

        def watch(fd, names=()):
            prepared._budget(deadline)
            directories.append(fd)
            stamps.append(static._stamp(fd, True))
            static._absent_names(fd, names, deadline)

        for fd, _ in paths.values():
            watch(fd, _LOCAL)
        static._absent_names(home_fd, _HOME, deadline)
        etc = prepared._inside(stack, root, "etc", _DIR, root_mount)
        # A managed input outranks the inline startup policy. A loader override
        # is also outside this positive subset. Neither name is opened.
        watch(etc, ("opencode", "ld.so.preload"))

        def directory(parent, name, *, optional=False, index=None):
            prepared._budget(deadline)
            fd = prepared._inside(
                stack, parent, name, _DIR, home_mount, optional=optional
            )
            if fd is not None:
                watch(fd)
                if index is not None:
                    _require(stamps[-1][1] == pins.evidence.roots[index])
            return fd

        config = directory(home_fd, ".config", index=2)
        config = directory(config, "opencode", index=3)
        profile = _profile(
            stack,
            config,
            home_mount,
            pins.evidence.profile,
            deadline,
            staged_send=self._staged_send,
        )
        local = directory(home_fd, ".local", index=4)
        share = directory(local, "share", index=5)
        store = directory(share, "opencode", index=6)
        _require(os.path.samestat(os.fstat(store), os.fstat(pins.store)))
        state = directory(local, "state", index=7)
        # PersistentPty uses Global.state/pty. A leftover empty directory is
        # compatible with a prior retired owner; any entry is unqualified.
        state = directory(state, "opencode", optional=True, index=9)
        _require((state is None) == (pins.evidence.roots[9] is None))
        if state is not None:
            _service_selection(stack, state, deadline)
            pty = directory(state, "pty", optional=True)
            if pty is not None:
                _only_entry(stack, pty, None)
        cache = directory(home_fd, ".cache", index=8)
        cache = directory(cache, "opencode", optional=True)
        if cache is not None:
            bin_dir = directory(cache, "bin", optional=True)
            if bin_dir is not None:
                # With no PATH or SHELL in the exact exec environment, stock
                # ShellSelect can still search Global.bin for an executable bash.
                static._absent_names(bin_dir, ("bash",), deadline)

        _store_selection(stack, store, pins, deadline)
        if self._staged_send:
            _check_send_store(stack, self._sqlite, self._ancestors._scope, deadline)
            _store_selection(stack, store, pins, deadline)
        stamps = tuple(stamps)
        _require(self._stamps(directories, deadline) == stamps)
        _require(prepared._file_stamp(os.fstat(profile)) == pins.evidence.profile[:-1])
        self._bound(deadline)
        return tuple(directories), (location, stamps)

    @staticmethod
    def _stamps(directories, deadline):
        values = []
        for fd in directories:
            prepared._budget(deadline)
            values.append(static._stamp(fd, True))
        return tuple(values)

    def check_before_spawn(self, *, env, deadline):
        """Check the same env object and baseline on the original foreground."""
        _require(self._live)
        self._live = False
        try:
            prepared._budget(deadline)
            deadline = min(deadline, self._until)
            _require(env is self._env)
            self._ancestors.check(deadline=deadline)
            with ExitStack() as stack:
                _, snapshot = self._observe(stack, deadline)
                _require(
                    snapshot == self._snapshot
                    and self._stamps(self._dirs, deadline) == self._snapshot[1]
                )
                self._bound(deadline)
        except (OSError, ValueError, OverflowError, RecursionError, sqlite3.Error):
            raise StartupInputsRefusal() from None
        self._live = True


@contextmanager
def pin_startup_inputs(owner, *, env, deadline, staged_send=False):
    """Observe a closed subset after prepared adoption, cwd and exec setup.

    Recheck with the very same env immediately before the fixed Popen. The
    caller owns the prepared work/recovery proof and the original sealed
    executable. The source-only staged_send option observes the exact installed
    fixture's profile and persisted root without resolving effective config.
    It is for a future Terminal-enabled path; it conveys no creator exclusion
    or launch/Bind authority. Named inputs are not held immutable. Neither form
    audits Git, the image shell/loader, or access to the native API and daemon.
    """
    with ExitStack() as stack:
        try:
            _require(type(staged_send) is bool)
            ancestors = stack.enter_context(
                static.pin_guest_ancestors(owner, deadline=deadline)
            )
            observation = _PinnedStartupInputs(
                stack, ancestors, env, deadline, staged_send=staged_send
            )
        except (OSError, ValueError, OverflowError, RecursionError, sqlite3.Error):
            raise StartupInputsRefusal() from None
        try:
            yield observation
        finally:
            observation._live = False
            observation._env = observation._password = None
