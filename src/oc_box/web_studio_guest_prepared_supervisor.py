"""Fixed prepared-store resident, not an installed carrier or launcher."""

from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import secrets
import select
import signal
import socket
import stat
import subprocess
import sys
from time import monotonic

if __package__:
    from . import web_studio_guest_native_entry as entry
    from . import web_studio_guest_live_history as history
    from . import web_studio_guest_prepared_profile as prepared
    from . import web_studio_guest_prepared_wire as prepared_wire
    from . import web_studio_guest_restore_apply as restore_apply
    from . import web_studio_guest_restore_delta as restore_delta
    from . import web_studio_guest_resident_supervisor as resident
    from . import web_studio_guest_terminal_exit as terminal_exit
    from .web_studio_guest_resident_authority import SETTLING
else:
    import web_studio_guest_native_entry as entry
    import web_studio_guest_live_history as history
    import web_studio_guest_prepared_profile as prepared
    import web_studio_guest_prepared_wire as prepared_wire
    import web_studio_guest_restore_apply as restore_apply
    import web_studio_guest_restore_delta as restore_delta
    import web_studio_guest_resident_supervisor as resident
    import web_studio_guest_terminal_exit as terminal_exit
    from web_studio_guest_resident_authority import SETTLING


_MAX_NATIVE_FDS = 512
_TCP_TABLE_LIMIT = 64 * 1024
_PEEK = os.WEXITED | os.WNOHANG | os.WNOWAIT
_PROC = os.O_PATH | os.O_CLOEXEC  # Only the original child's kernel magic links.
_require = prepared._require
_PROJECT_ID = re.compile(r"[A-Za-z0-9_-]{1,128}")
# The stock 2.4.1 core project serializer and database/schema.gen.ts.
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


def _raw_restore_project(db, directory, key):
    _require(
        db.execute("PRAGMA main.table_list('project')").fetchmany(2)
        == [("main", "project", "table", len(_PROJECT_LAYOUT), 0, 0)]
    )
    history.history._table_schema(db, "project", _PROJECT_LAYOUT, "restore-project")
    rows = db.execute(
        "SELECT +id, +worktree, +vcs, +sandboxes, +time_archived, *"
        " FROM main.project NOT INDEXED WHERE worktree = ? COLLATE BINARY LIMIT 2",
        (directory,),
    ).fetchmany(2)
    _require(len(rows) == 1)
    ident, worktree, vcs, sandboxes, archived, *raw = rows[0]
    _require(
        type(ident) is str
        and _PROJECT_ID.fullmatch(ident) is not None
        and ident != "global"
        and (worktree, vcs, sandboxes, archived) == (directory, "git", "[]", None)
    )
    return ident, restore_delta._digest(raw, None, key)[0]


def _native_restore_project(read, project, directory):
    # Project.list reads existing rows. Require its exact root before asking
    # for the unqualified default Location, which may initialize if cold.
    rows = read("/api/project", 8192)
    _require(type(rows) is list and 1 <= len(rows) <= 16)
    matches, seen = [], set()
    for row in rows:
        _require(
            type(row) is dict
            and type(ident := row.get("id")) is str
            and _PROJECT_ID.fullmatch(ident) is not None
            and ident not in seen
            and type(canonical := row.get("canonical")) is str
            and canonical.startswith("/")
        )
        seen.add(ident)
        if ident == project or canonical == directory:
            matches.append(row)
    _require(len(matches) == 1)
    row = matches[0]
    _require(
        row["id"] == project
        and row["canonical"] == directory
        and row.get("vcs") == "git"
        and row.get("sandboxes") == []
        and type(times := row.get("time")) is dict
        and times.keys() == {"created", "updated", "active"}
        and all(
            type(value) is int and 0 <= value <= 2**53 - 1 for value in times.values()
        )
    )
    _require(
        read("/api/location", 4096)
        == {
            "directory": directory,
            "project": {"id": project, "directory": directory, "canonical": directory},
        }
    )


def _sqlite_prefix_digest(fd, prefix_size, expected_stamp, deadline):
    prepared._budget(deadline)
    _require(
        prepared._file_stamp(os.fstat(fd)) == expected_stamp
        and 0 <= prefix_size < expected_stamp[3]
    )
    digest = hashlib.sha256()
    offset = 0
    while offset < prefix_size:
        prepared._budget(deadline)
        part = os.pread(fd, min(256 * 1024, prefix_size - offset), offset)
        _require(part)
        digest.update(part)
        offset += len(part)
    _require(prepared._file_stamp(os.fstat(fd)) == expected_stamp)
    prepared._budget(deadline)
    return digest.digest()


def _transition(before, after, *, startup=None, deadline=None):
    a, b = before.evidence, after.evidence
    _require(
        before._mounts == after._mounts
        and before._stock_log is after._stock_log
        and a.roots == b.roots
        and a.profile == b.profile
        and a.store == b.store
        and a.database is not None
        and b.database is not None
        and (a.wal is None) == (a.shm is None)
        and b.wal is not None
        and b.shm is not None
    )
    saved = b.sqlite_stamps
    _require(len({item[:2] for item in saved}) == len(saved))
    for index, (old, new) in enumerate(zip(a.sqlite_stamps, saved, strict=True)):
        if old is None or old == new:
            continue
        _require(
            old[:3] == new[:3]
            and stat.S_IMODE(old[2]) == 0o600
            and type(startup) is prepared._SQLiteContent
            and startup.pins is before
            and type(startup.digests) is tuple
            and len(startup.digests) == len(saved)
        )
        # Read through the original descriptor, not a freshly selected path.
        fd = before.sqlite[index]
        _require(_same_fd(fd, after.sqlite[index]))
        if old[:-1] == new[:-1] and old[-1] < new[-1]:
            # Stock startup may chmod an already-private file to the same mode.
            _require(
                prepared._sqlite_digest(
                    fd, new, prepared._SQLITE_LIMITS[index], deadline
                )
                == startup.digests[index]
            )
            continue
        # When reopening an existing SQLite WAL-mode store left by a prior
        # owner, stock OpenCode appends startup WAL frames on the same -wal
        # inode (preserving every prior byte) and refreshes its ephemeral -shm
        # WAL-index on the same inode. The main database bytes never change.
        if index == 1:
            _require(
                old[3] < new[3] <= prepared._SQLITE_LIMITS[1]
                and old[4] < new[4]
                and old[5] < new[5]
                and _sqlite_prefix_digest(fd, old[3], new, deadline)
                == startup.digests[1]
            )
            continue
        if index == 2:
            _require(
                old[3] <= new[3] <= prepared._SQLITE_LIMITS[2]
                and old[4] < new[4]
                and old[5] < new[5]
            )
            continue
        raise prepared.PreparedProfileError()
    return saved


def _child_alive(child, pid, deadline):
    prepared._budget(deadline)
    _require(
        type(child) is subprocess.Popen
        and child.pid == pid
        and child.returncode is None
        and signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL
        and os.waitid(os.P_PID, pid, _PEEK) is None
    )


def _same_fd(fd, other):
    return os.path.samestat(os.fstat(fd), os.fstat(other)) and prepared._mount(
        fd
    ) == prepared._mount(other)


def _native_files(held, child, pid, native, sqlite, deadline):
    """Verify kernel identities, not paths claimed by the ready JSON."""
    _child_alive(child, pid, deadline)
    proc = f"/proc/{pid}"
    _require(os.path.samestat(os.stat(proc + "/ns/mnt"), os.stat("/proc/self/ns/mnt")))
    with ExitStack() as stack:
        cwd = prepared._open(stack, proc + "/cwd", _PROC)
        root = prepared._open(stack, proc + "/root", _PROC)
        ours = prepared._open(stack, "/", _PROC)
        exe = prepared._open(stack, proc + "/exe", _PROC)
        _require(
            _same_fd(held.cwd, cwd)
            and _same_fd(ours, root)
            and os.path.samestat(os.fstat(exe), os.fstat(native))
        )
    _, home = held._paths
    prefix = home + "/.local/share/opencode/"
    paths = dict(zip((prefix + name for name in prepared._SQLITE), sqlite, strict=True))
    identities = {stamp[:2]: path for path, stamp in paths.items()}
    seen = set()
    with os.scandir(proc + "/fd") as files:
        for count, item in enumerate(files, 1):
            prepared._budget(deadline)
            _require(count <= _MAX_NATIVE_FDS)
            try:
                target = os.readlink(item.path)
                info = os.stat(item.path)
            except FileNotFoundError:
                continue  # An unrelated native descriptor can close during scan.
            if target not in paths:
                _require(
                    (info.st_dev, info.st_ino) not in identities
                    and target.removesuffix(" (deleted)").rsplit("/", 1)[-1]
                    not in prepared._SQLITE
                )
                continue
            with ExitStack() as stack:
                fd = prepared._open(stack, item.path, _PROC)
                _require(
                    prepared._mount(fd) == held._mounts[1]
                    and prepared._file_stamp(os.fstat(fd)) == paths[target]
                    and os.readlink(item.path) == target
                )
            seen.add(target)
    _require(seen == paths.keys())
    _child_alive(child, pid, deadline)


def _verify_ready(stack, held, child, pid, native, deadline, *, startup=None):
    after = stack.enter_context(held.reopen(deadline=deadline))
    sqlite = _transition(held, after, startup=startup, deadline=deadline)
    _require(
        _same_fd(held.cwd, after.cwd)
        and _same_fd(held.home, after.home)
        and _same_fd(held.store, after.store)
    )
    _native_files(after, child, pid, native, sqlite, deadline)
    after.check(deadline)
    _native_files(after, child, pid, native, sqlite, deadline)
    # Keep the new WAL/SHM pins alongside the original selection until the
    # original supervisor leaves, including after an unconfirmed outcome.
    return after


class _PreparedEntry(entry.ResidentGuestEntry):
    """Attach the exact store check to the last native stdout checkpoint."""

    def __init__(self, supervisor, password):
        authority = supervisor.authority
        super().__init__(
            supervisor.child,
            authority._source,
            authority._sink,
            binary=resident.NATIVE,
            stderr_fd=supervisor.errors,
            password=password,
            seal=authority._seal,
            startup_scope=authority._startup,
            current_startup=authority._startup_current,
            retirement_scope=authority._retirement,
            current_retirement=self._retirement_current,
        )
        self._supervisor = supervisor
        self.verified = False

    def _startup_current(self, deadline):
        current = super()._startup_current(deadline)
        if current is not self._startup_scope:
            return None
        identity = self._startup.identity
        if identity is not None and not self.verified:
            # The pinned ResidentGuestEntry sets this identity only after
            # authenticated startup and calls its quiet checkpoint before
            # the *first* readiness write. Do not consume any extra stdout.
            owner = self._supervisor
            prepared._exclusive_resident(identity.pid)
            owner.ready_profile = _verify_ready(
                owner._pins,
                owner.profile,
                owner.child,
                identity.pid,
                owner.native,
                deadline,
                startup=owner._startup_sqlite,
            )
            prepared._exclusive_resident(identity.pid)
            resident._no_system_config()
            if owner._fixture:
                options = prepared._read_proc(identity.pid, "environ").split(b"\0")
                content = b"OPENCODE_CONFIG_CONTENT=" + _fixture_content().encode()
                _require(options.count(content) == 1)
            if super()._startup_current(deadline) is not self._startup_scope:
                return None
            self.verified = True
        return current

    def _retirement_current(self, identity, deadline):
        owner = self._supervisor
        # A bound digest matches the checked snapshot, not an archive proof.
        # The fixed host may grant only after its independent archive handoff.
        _require(owner._final_ready)
        granted = owner.authority._retirement_current(identity, deadline)
        if granted is not None:
            monitor = self._controller._monitor
            if monitor is None or not monitor.input_closed:
                # The last grant is followed by this *guest-side* recheck,
                # immediately before the exact monitor can close native stdin.
                owner._source_current(deadline)
            else:
                owner._history_pins.close()
                if monitor.exit_code == 0 and owner._terminal_history is not None:
                    authority = owner.authority
                    owner._terminal_history.check_after_owner_eof(
                        monitor,
                        deadline=deadline,
                        current=lambda until: (
                            identity
                            if authority._identity is identity
                            and not authority._events(until)
                            else None
                        ),
                    )
        return granted


def _policy(review=None):
    policy = {
        "automations": False,
        "snapshots": False,
        "formatter": False,
        "update": "disable",
        "warming": False,
        "policies": [
            {"action": action, "resource": "*", "effect": "deny"}
            for action in ("plugin.use", "provider.use", "tool.use")
        ],
    }
    if review is not None:
        _require(type(review) is prepared.NativeSendReview)
        policy["policies"].append(
            {
                "action": "provider.use",
                "resource": review.provider_id,
                "effect": "allow",
            }
        )
    return policy


def _fixture_content():
    base = _policy()
    model = "gpt-studio-browser-fixture"
    base.update(
        model="fixture/" + model,
        lsp=False,
        providers={
            "fixture": {
                "package": "@opencode/ai/providers/openai-compatible",
                "settings": {
                    "baseURL": "http://127.0.0.1:38971/v1",
                    "apiKey": "synthetic-not-a-credential",
                },
                "models": {
                    model: {
                        "name": "Synthetic Studio browser Send",
                        "limit": {"context": 32000, "output": 2000},
                        "capabilities": {
                            "tools": False,
                            "input": ["text"],
                            "output": ["text"],
                        },
                    }
                },
            }
        },
    )
    base["policies"].extend(
        {"action": action, "resource": resource, "effect": effect}
        for action, resource, effect in (
            ("provider.use", "*", "deny"),
            ("provider.use", "fixture", "allow"),
            ("tool.use", "*", "deny"),
        )
    )
    return json.dumps(base, separators=(",", ":"), allow_nan=False)


def _environment(scope, password, *, fixture=False):
    review = getattr(scope, "native_send_review", None)
    _require(not fixture or review is None)
    return {
        **prepared._selectors(scope),
        "OPENCODE_PASSWORD": password,
        "LANG": "C.UTF-8",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "OPENCODE_FLAGS": "-machines,-sqlite_fts",
        "OPENCODE_DISABLE_AUTOUPDATE": "1",
        "OPENCODE_DISABLE_MODELS_FETCH": "1",
        "OPENCODE_DISABLE_CLAUDE_CODE": "1",
        "OPENCODE_FILEWATCHER_DISABLE": "1",
        **(
            {
                "OPENCODE_CONFIG_PROJECT_DISABLE": "1",
                "OPENCODE_DISABLE_PROJECT_CONFIG": "1",
            }
            if fixture
            else {}
        ),
        "OPENCODE_CONFIG_CONTENT": (
            _fixture_content()
            if fixture
            else json.dumps(_policy(review), separators=(",", ":"))
        ),
    }


def _write_history_body(authority, payload, deadline, *, current=None):
    writer = select.poll()
    writer.register(authority._tx[0], select.POLLOUT)
    pending = memoryview(payload)
    while pending:
        _require(not authority._events(deadline))
        if not resident.retirement._poll(writer, deadline):
            continue
        if current is not None:
            current()
        try:
            sent = os.write(authority._tx[0], pending[:65536])
        except BlockingIOError:
            continue
        _require(sent > 0)
        pending = pending[sent:]


def _qualify_terminal_creator_exclusion(_owner, _identity, _root, _cwd, _deadline):
    """Read the exact, still-held pre-spawn creator exclusion on this owner.

    The pinned stock create is unconditional. Loopback authentication, a
    process census and an empty native inventory are earlier observations,
    not exclusion of other native creators at that write. A qualifying
    original carrier must establish the hold before native spawn and return
    the same object through the BIND acknowledgment. No carrier does so yet.
    """
    return None


def _check_terminal_tcp_table(raw, port, uid, inode, deadline):
    _require(0 < len(raw) <= _TCP_TABLE_LIMIT)
    lines = raw.splitlines()
    _require(lines[0].split()[:4] == [b"sl", b"local_address", b"rem_address", b"st"])
    loopback = int.from_bytes(socket.inet_aton("127.0.0.1"), sys.byteorder)
    local = f"{loopback:08X}:{port:04X}".encode("ascii")
    found = False
    for line in lines[1:]:
        prepared._budget(deadline)
        row = line.split()
        _require(len(row) >= 10)
        if row[3] == b"06" and row[9] == b"0":  # Closed native HTTP probe.
            continue
        _require(
            not found
            and row[1:4] == [local, b"00000000:0000", b"0A"]
            and row[7] == str(uid).encode("ascii")
            and row[9] == str(inode).encode("ascii")
        )
        found = True
    _require(found)


def _terminal_socket_census(pid, port, deadline):
    """Observe the original pre-pair listener and absence of other socket FDs."""
    _require(
        type(pid) is int
        and 1 < pid <= 2**31 - 1
        and type(port) is int
        and 0 < port <= 65535
    )
    proc = Path("/proc") / str(pid)
    namespace = os.stat(proc / "ns/net")
    _require(
        os.path.samestat(namespace, os.stat("/proc/self/ns/net"))
        and os.path.samestat(namespace, os.stat("/proc/1/ns/net"))
        and socket.if_nameindex() == [(1, "lo")]
    )

    def sockets():
        found = []
        with os.scandir(proc / "fd") as files:
            for count, item in enumerate(files, 1):
                prepared._budget(deadline)
                _require(count <= _MAX_NATIVE_FDS)
                info = os.stat(item.path)
                if stat.S_ISSOCK(info.st_mode):
                    _require(os.readlink(item.path) == f"socket:[{info.st_ino}]")
                    found.append((item.name, info.st_ino))
        _require(len(found) == 1)
        return found[0]

    listener = sockets()
    with (proc / "net/tcp").open("rb") as table:
        _check_terminal_tcp_table(
            table.read(_TCP_TABLE_LIMIT + 1), port, os.geteuid(), listener[1], deadline
        )
    _require(
        sockets() == listener
        and os.path.samestat(namespace, os.stat(proc / "ns/net"))
        and socket.if_nameindex() == [(1, "lo")]
    )
    return namespace.st_dev, namespace.st_ino, listener


def _native_terminal_data(value):
    _require(type(value) is dict and value.keys() == {"data"})
    return value["data"]


def _native_terminal_record(row, root, cwd):
    _require(
        type(row) is dict
        and type(pty := row.get("id")) is str
        and re.fullmatch(r"pty[A-Za-z0-9_-]{1,200}", pty) is not None
        and row.get("sessionID") == root
        and row.get("cwd") == cwd
        and type(pid := row.get("pid")) is int
        and 1 < pid <= 2**31 - 1
        and row.get("status") == "running"
    )
    return prepared_wire.TerminalBind(pty, pid)


class _Supervisor(resident._Supervisor):
    def __init__(self, authority, scope, *, fixture=False):
        super().__init__(authority)
        self._scope = scope
        self._fixture = fixture
        self._history_pins = ExitStack()
        self._final_ready = False
        self._history_witness = None
        self._terminal_history = None
        self._restore_observed = False
        self._restore_snapshot_attempted = False

    def _live_history_source(self, *, terminal=None):
        """Bind file/owner checks to the original prepared readiness pins."""
        _require(terminal is None or type(terminal) is terminal_exit._FirstTerminal)
        authority = self.authority
        identity = authority._identity
        held = self.ready_profile
        store = Path(held._paths[1]) / ".local/share/opencode"
        selected = tuple(
            os.fstat(fd) for fd in held.sqlite
        )  # Includes the original readiness WAL and SHM.
        output = select.poll()
        output.register(self.entry._startup._rx[0], select.POLLIN)

        def source_stamp(until):
            with ExitStack() as stack:
                fd = prepared._absolute(stack, store, until)
                _require(_same_fd(held.store, fd))
                return (
                    held.companions(fd, until),
                    # SQLite reader marks live in SHM; its identity, not its
                    # bytes, belongs to the independent process/file fence.
                    tuple(
                        prepared._file_stamp(os.fstat(item)) for item in held.sqlite[:2]
                    ),
                )

        def fenced(candidate, until):
            _require(candidate is identity and self.entry.verified)
            _require(self.entry._outer_live(until, quiet=True) and not output.poll(0))
            held.check_roots(until)
            with ExitStack() as stack:
                # The DB *contents* were allowed to change during browser use.
                # Each name must still select the readiness inode and mount.
                fd = prepared._absolute(stack, store, until)
                _require(_same_fd(held.store, fd))
                stamps = []
                for name, old in zip(prepared._SQLITE, selected, strict=True):
                    now = os.stat(name, dir_fd=fd, follow_symlinks=False)
                    _require(os.path.samestat(old, now) and old.st_mode == now.st_mode)
                    stamps.append(prepared._file_stamp(now))
                _native_files(
                    held, self.child, identity.pid, self.native, stamps, until
                )
            if terminal is None:
                prepared._exclusive_resident(identity.pid)
            else:
                terminal.check_history(identity, deadline=until)
            resident._no_system_config()
            return identity

        return identity, store, source_stamp, fenced

    def _restore_source(self, password, deadline, *, loaded_default=None):
        """One unserved read-only witness: (identity, original_quiet, scope, current).

        Call at a drained frame boundary. The original default native location
        must already be loaded, with an independent witness returning the
        identical native identity for the exact directory. A cold stock
        Location GET can bootstrap it;
        detecting drift cannot undo a native side effect or prove cache warmth.
        No result grants a write or replaces the caller's durable/stop check.
        """
        if (
            self._restore_observed
            or self._history_witness is not None
            or self._final_ready
            or not callable(loaded_default)
        ):
            return None
        self._restore_observed = True
        try:
            history._budget(deadline)
            authority, scope = self.authority, self._scope
            held, guest_entry, pins = self.ready_profile, self.entry, self._history_pins
            child, native = self.child, self.native
            _require(
                type(scope) is prepared.PreparedScope
                and held._paths == (scope.cwd, scope.home)
            )
            workspace, directory = scope.run[0], scope.cwd
            prepared_wire._hex(workspace, 16)
            identity, store, source_stamp, fenced = self._live_history_source()
            _require(type(identity) is history.startup.NativeIdentity)
            endpoint = {"url": identity.url, "password": password}

            def pinned(candidate, until):
                _require(
                    type(until) in (int, float)
                    and until <= deadline
                    and candidate is identity is authority._identity
                    and self.authority is authority
                    and self._scope is scope
                    and self.entry is guest_entry
                    and guest_entry._startup.identity is identity
                    and self.child is child
                    and self.native == native
                    and self.ready_profile is held
                    and self._history_pins is pins
                    and self._history_witness is None
                    and not self._final_ready
                    and fenced(identity, until) is identity
                    and loaded_default(identity, directory, until) is identity
                    and not authority._events(until)
                )
                return identity

            pinned(identity, deadline)
            companions, _ = source_stamp(deadline)

            def check_files(until):
                with held.reopen(deadline=until) as now:
                    old, new = held.evidence, now.evidence
                    _require(
                        now._mounts == held._mounts
                        and old.roots == new.roots
                        and old.profile == new.profile
                        and new.store == companions
                        and all(
                            after is not None and before[:3] == after[:3]
                            for before, after in zip(
                                old.sqlite_stamps, new.sqlite_stamps, strict=True
                            )
                        )
                    )

            check_files(deadline)
            with ExitStack() as retained:
                quiet = history.observe_quiet(
                    identity,
                    endpoint,
                    store,
                    fenced=pinned,
                    deadline=deadline,
                    _retain=retained,
                )
                _require(type(quiet) is history._DataVersion)
                db, version = quiet._db, quiet._version
                key = os.urandom(32)
                request = history.native.endpoint_request(endpoint)

                def sample(until, *, previous=None):
                    pinned(identity, until)
                    check_files(until)

                    def read(route, max_body):
                        pinned(identity, until)
                        value = request("GET", route, deadline=until, max_body=max_body)
                        pinned(identity, until)
                        return value

                    with restore_delta._bounded(db, until):
                        stamp = restore_delta._stamp(db, until)
                        _require(previous is not None or stamp[0] == version)
                        project, digest = _raw_restore_project(db, directory, key)
                        observed = (stamp[1], project, digest)
                        _require(previous is None or observed == previous)
                        _native_restore_project(read, project, directory)
                        check_files(until)
                        _require(restore_delta._stamp(db, until) == stamp)
                    pinned(identity, until)
                    return observed

                original = sample(deadline)
                root_scope = (workspace, original[1], directory)
                pins.enter_context(retained.pop_all())
        except (KeyboardInterrupt, Exception):
            return None

        usable = True

        def source_current(candidate, witness, expected_scope, until):
            nonlocal usable
            if usable:
                try:
                    _require(
                        candidate is identity
                        and witness is quiet
                        and quiet._db is db
                        and quiet._version == version
                        and type(expected_scope) is tuple
                        and all(type(value) is str for value in expected_scope)
                        and expected_scope == root_scope
                    )
                    sample(until, previous=original)
                    # The callback never approves or rebases history changes.
                    # RestoreDelta alone compares the full planned raw delta.
                    return identity
                except (KeyboardInterrupt, Exception):
                    usable = False
            return None

        return identity, quiet, root_scope, source_current

    def _checked_restored_history(
        self, result, identity, original_quiet, *, fenced, deadline
    ):
        """Serve the exact restore batch once, without adopting it for retirement.

        The private caller owns the preceding exchange and independent positive
        source, loaded-default and work-admission checks. A failure during
        output can leave a partial frame or body on the original pipe.
        """
        _require(
            not self._restore_snapshot_attempted
            and self._restore_observed
            and type(deadline) in (int, float)
            and type(result) is restore_apply._GuestExchangeResult
            and type(result.report) is tuple
            and len(result.report) == 3
            and result.report[0] is prepared_wire.RestoreOutcome.FULL
            and type(result.verified_source) is restore_apply._VerifiedSource
            and type(identity) is history.startup.NativeIdentity
            and type(original_quiet) is history._DataVersion
            and original_quiet._retained is not None
            and callable(fenced)
        )
        history._budget(deadline)
        authority, guest_entry, scope = self.authority, self.entry, self._scope
        _require(
            type(authority) is prepared.GuestAuthority
            and type(guest_entry) is _PreparedEntry
            and type(scope) is prepared.PreparedScope
            and result.directory == scope.cwd
        )
        rx, tx, seal, sequence = (
            authority._rx,
            authority._tx,
            authority._seal,
            authority._sequence,
        )
        _require(scope.seal == seal and type(sequence) is int)
        header = result.header
        # A restore batch names the next sequence; it is not an authority grant.
        prepared_wire.parse_restore_header(header, seal, sequence + 1)
        prepared_wire.restore_result(header, *result.report)
        expected = prepared_wire.restore_snapshot_request(header)
        source = result.verified_source
        # The collector spends the capability. Keep its exact accepted witness
        # to recheck the same stamp through potentially backpressured output.
        witness = source._witness
        _require(
            source._identity is identity
            and source._quiet is original_quiet
            and type(witness) is restore_delta.RestoreDelta
        )
        retained, _ = original_quiet._retained

        def boundary(*, pending_request=False):
            _require(
                self.authority is authority
                and self._scope is scope
                and self.entry is guest_entry is authority._held
                and guest_entry.verified
                and guest_entry._startup.identity is authority._identity is identity
                and not self._final_ready
                and self._history_witness is None
                and guest_entry._rx == authority._rx == rx
                and guest_entry._tx == authority._tx == tx
                and authority._seal == seal
                and authority._sequence == sequence
                and guest_entry._outer_live(deadline, quiet=not pending_request)
            )
            readable = authority._events(deadline)
            _require(pending_request or not readable)

        def source_fenced(candidate, until):
            _require(candidate is identity and until == deadline)
            boundary()
            _require(fenced(identity, deadline) is identity)
            boundary()
            return identity

        def current():
            witness.check_verified(identity, original_quiet, deadline)
            retained(identity, original_quiet, deadline)
            source_fenced(identity, deadline)
            witness.check_verified(identity, original_quiet, deadline)

        # The source fence requires a drained pipe. Check custody first, then
        # consume exactly this request before asking for a source observation.
        self._restore_snapshot_attempted = True
        boundary(pending_request=True)
        _require(
            authority._read(prepared_wire.RESTORE_SNAPSHOT_SIZE, deadline) == expected
        )
        current()
        _require(source._witness is witness)
        frame, payload = restore_apply.collect_restored_history(
            result, identity, original_quiet, fenced=source_fenced, deadline=deadline
        )
        _require(
            source._witness is None
            and type(frame) is bytes
            and frame == prepared_wire.restore_checked_frame(header, payload)
        )
        current()
        _require(os.write(tx[0], frame) == len(frame))
        _write_history_body(authority, payload, deadline, current=current)
        end = prepared_wire.restore_checked_end(frame, header)
        current()
        _require(os.write(tx[0], end) == len(end))

    def _first_terminal_create(self, password, root, deadline):
        authority, scope = self.authority, self._scope
        identity, directory = authority._identity, scope.cwd
        endpoint = {"url": identity.url, "password": password}
        session = f"/api/session/{root}"
        route = f"/api/experimental/session/{root}/terminal"
        exclusion = _qualify_terminal_creator_exclusion(
            self, identity, root, directory, deadline
        )

        def qualified():
            return (
                exclusion is not None
                and _qualify_terminal_creator_exclusion(
                    self, identity, root, directory, deadline
                )
                is exclusion
            )

        def current():
            _require(
                identity is authority._identity
                and self._scope is scope
                and self.entry.verified
                and self.entry._outer_live(deadline, quiet=True)
                and not authority._events(deadline)
            )
            _child_alive(self.child, identity.pid, deadline)
            resident._no_system_config()

        def root_project(read):
            row = _native_terminal_data(read("GET", session, deadline=deadline))
            _require(
                type(row) is dict
                and row.get("id") == root
                and "parentID" not in row
                and "subpath" not in row
                and row.get("location") == {"directory": directory}
                and type(project := row.get("projectID")) is str
                and _PROJECT_ID.fullmatch(project) is not None
                and type(times := row.get("time")) is dict
                and "archived" not in times
                and all(
                    type(times.get(key)) in (int, float)
                    and 0 <= times[key] <= 2**53 - 1
                    for key in ("created", "updated")
                )
            )
            return project

        current()
        project = quiet = None
        with ExitStack() as observed:
            if exclusion is not None:
                try:
                    port = history.native.named_native_port(identity.url)
                    listener = _terminal_socket_census(identity.pid, port, deadline)
                    same, store, _, fenced = self._live_history_source()
                    _require(same is identity)

                    def check_empty(read):
                        nonlocal project
                        history.native.history_source_quiet(
                            read, deadline=deadline, exact=True
                        )
                        project = root_project(read)
                        for path, empty in (
                            (session + "/inbox", []),
                            (route, []),
                            (route + "/read", None),
                        ):
                            _require(
                                _native_terminal_data(
                                    read("GET", path, deadline=deadline)
                                )
                                == empty
                            )

                    quiet = history.observe_quiet(
                        identity,
                        endpoint,
                        store,
                        fenced=fenced,
                        deadline=deadline,
                        during=check_empty,
                        _retain=observed,
                    )
                except Exception:
                    pass  # All native work so far was read-only.

            # Keep the final host stop-intent check after the guest's reads.
            # A matching grant cannot replace guest-local creator exclusion.
            grant = object()
            _require(authority._ask(SETTLING, grant, deadline) is grant)
            current()
            if (
                type(quiet) is not history._DataVersion
                or project is None
                or not qualified()
            ):
                return None, None
            quiet(deadline)
            _require(fenced(identity, deadline) is identity)
            request = history.native.endpoint_request(endpoint)

            def read(method, path, *, deadline):
                current()
                value = request(method, path, deadline=deadline, max_body=8192)
                current()
                return value

            current()
            # There is no replay or refusal result once the POST may have
            # reached native. Any later exception retains the original owner.
            _require(
                _terminal_socket_census(identity.pid, port, deadline) == listener
                and qualified()
            )
            created = _native_terminal_record(
                _native_terminal_data(
                    request(
                        "POST",
                        route,
                        {
                            "args": [],
                            "cwd": directory,
                            "title": "Terminal",
                            "env": {},
                            "size": {"cols": 80, "rows": 24},
                        },
                        deadline=deadline,
                        max_body=8192,
                    )
                ),
                root,
                directory,
            )
            current()
            history._exact_native(identity, read, deadline)
            table = _native_terminal_data(read("GET", route, deadline=deadline))
            detail = _native_terminal_data(
                read(
                    "GET",
                    "/api/experimental/persistent-pty/" + created.pty,
                    deadline=deadline,
                )
            )
            _require(
                type(table) is list
                and len(table) == 1
                and _native_terminal_record(table[0], root, directory) == created
                and _native_terminal_record(detail, root, directory) == created
                and _native_terminal_data(
                    read("GET", route + "/read", deadline=deadline)
                )
                is None
                and root_project(read) == project
            )
            current()
            _require(qualified())
            return created, exclusion

    def _history_request(self, password):
        authority = self.authority
        seal, identity = authority._seal, authority._identity
        terminal = created = bound = exclusion = None

        def exclusion_current(root, deadline):
            _require(
                exclusion is not None
                and _qualify_terminal_creator_exclusion(
                    self, identity, root, self._scope.cwd, deadline
                )
                is exclusion
            )

        create_attempted = exited = False
        while True:
            authority.wait_for_retirement()
            deadline = monotonic() + prepared_wire.TERMINAL_SECONDS
            prefix = os.read(authority._rx[0], 1)
            if prefix == prepared_wire.SETTLE[:1]:
                # An unused pin has no effect on the strict legacy census.
                _require((created is None and bound is None) or exited)
                return terminal if exited else None
            _require(
                not self._fixture
                and not exited
                and type(review := self._scope.native_send_review)
                is prepared.NativeSendReview
                and type(intent := self._scope.terminal_intent)
                is prepared.TerminalIntent
                and intent.root == review.root
                and prefix
                in (
                    prepared_wire.TERMINAL_PIN[:1],
                    prepared_wire.TERMINAL_CREATE[:1],
                    prepared_wire.TERMINAL_BIND[:1],
                    prepared_wire.TERMINAL_EXIT[:1],
                )
            )
            frame = prefix + authority._read(prepared_wire.TERMINAL_SIZE - 1, deadline)
            record = prepared_wire.parse_terminal_frame(
                frame, seal, authority._sequence + 1
            )
            kind = type(record)
            if kind is prepared_wire.TerminalPin:
                _require(terminal is None and record.root == review.root)
            elif kind is prepared_wire.TerminalCreate:
                _require(
                    terminal is not None
                    and bound is None
                    and not create_attempted
                    and record.root == review.root
                )
                create_attempted = True
                created, exclusion = self._first_terminal_create(
                    password, review.root, deadline
                )
                result = prepared_wire.terminal_create_result(
                    frame, seal, authority._sequence, created
                )
                _require(not authority._events(deadline))
                _require(os.write(authority._tx[0], result) == len(result))
                continue
            elif kind is prepared_wire.TerminalBind:
                _require(terminal is not None and bound is None and record == created)
                exclusion_current(review.root, deadline)
            else:
                _require(
                    bound is not None
                    and (bound.pty, bound.pid) == (record.pty, record.pid)
                )
            grant = object()
            _require(authority._ask(SETTLING, grant, deadline) is grant)
            _require(
                self.entry.verified and self.entry._outer_live(deadline, quiet=True)
            )
            _child_alive(self.child, identity.pid, deadline)
            resident._no_system_config()
            request = history.native.endpoint_request(
                {"url": identity.url, "password": password}
            )

            def read(method, route, *, deadline):
                return request(method, route, deadline=deadline, max_body=8192)

            history._exact_native(identity, read, deadline)
            root = f"/api/experimental/session/{review.root}/terminal"
            if kind is prepared_wire.TerminalPin:
                _require(read("GET", root, deadline=deadline) == {"data": []})
                terminal = self._pins.enter_context(
                    terminal_exit.pin_before_create(
                        identity, self.native, review.root, deadline=deadline
                    )
                )
            elif kind is prepared_wire.TerminalBind:
                rows = _native_terminal_data(read("GET", root, deadline=deadline))
                _require(
                    type(rows) is list
                    and len(rows) == 1
                    and _native_terminal_record(rows[0], review.root, self._scope.cwd)
                    == record
                    and _native_terminal_data(
                        read("GET", root + "/read", deadline=deadline)
                    )
                    is None
                )
                terminal.capture(record.pid, deadline=deadline)
                bound = record
            else:
                # Only the original host custody may deliver this stage, after
                # the exact native exit observation and local worker drain.
                terminal.observe_normal_exit(record.pid, deadline=deadline)
                exited = True
            _child_alive(self.child, identity.pid, deadline)
            _require(not authority._events(deadline))
            if kind is prepared_wire.TerminalBind:
                exclusion_current(review.root, deadline)
            ack = prepared_wire.terminal_ack(seal, frame)
            _require(os.write(authority._tx[0], ack) == len(ack))

    def _checked_history(self, password, deadline, *, terminal=None, prefix=b""):
        if terminal is not None:
            _require(
                type(terminal) is terminal_exit._FirstTerminal
                and not self._fixture
                and type(self._scope.native_send_review) is prepared.NativeSendReview
                and terminal._selected_root == self._scope.native_send_review.root
                and self._history_witness is None
                and not self._final_ready
            )
        authority = self.authority
        seal = authority._seal
        settle = prepared_wire.SETTLE + seal
        _require(
            prefix in (b"", settle[:1])
            and prefix + authority._read(len(settle) - len(prefix), deadline) == settle
        )
        grant = object()
        _require(authority._ask(SETTLING, grant, deadline) is grant)
        identity, store, source_stamp, fenced = self._live_history_source(
            terminal=terminal
        )
        before_companions, (before_main, before_wal) = source_stamp(deadline)
        wal_fd = self.ready_profile.sqlite[1]
        wal_limit = prepared._SQLITE_LIMITS[1]
        wal_digest = None
        if stat.S_IMODE(before_wal[2]) == 0o600 and before_wal[3] <= wal_limit:
            wal_digest = prepared._sqlite_digest(
                wal_fd, before_wal, wal_limit, deadline
            )
        export_stamp = payload = None

        def collect(request):
            nonlocal export_stamp, payload
            export_stamp = source_stamp(deadline)
            companions, (main, wal) = export_stamp
            _require(companions == before_companions and main == before_main)
            if wal != before_wal:
                # Opening the private read-only WAL connection can advance
                # ctime without changing the existing private WAL. Admit this
                # only at setup, on the original descriptor with equal bytes.
                _require(
                    wal_digest is not None
                    and wal[:-1] == before_wal[:-1]
                    and wal[-1] > before_wal[-1]
                    and prepared._sqlite_digest(wal_fd, wal, wal_limit, deadline)
                    == wal_digest
                )
            if terminal is not None:
                root = self._scope.native_send_review.root
                _require(
                    request(
                        "GET",
                        f"/api/experimental/session/{root}/terminal",
                        deadline=deadline,
                    )
                    == {"data": []}
                )
            payload = history.collect_checked_exports(
                request, self._scope.cwd, deadline
            )

        unchanged = history.observe_quiet(
            identity,
            {"url": identity.url, "password": password},
            store,
            fenced=fenced,
            deadline=deadline,
            during=collect,
            _retain=self._history_pins,
        )
        _require(
            unchanged is not None and export_stamp is not None and payload is not None
        )

        def source_current(until):
            _require(fenced(identity, until) is identity)
            _require(source_stamp(until) == export_stamp)
            unchanged(until)
            _require(not authority._events(until))

        self._source_current = source_current
        self._history_witness = unchanged
        self._terminal_history = terminal
        _require(authority._ask(SETTLING, grant, deadline) is grant)
        source_current(deadline)
        frame = prepared_wire.CHECKED + seal + len(payload).to_bytes(4, "big")
        _require(os.write(authority._tx[0], frame) == len(frame))
        _write_history_body(authority, payload, deadline)
        return prepared_wire.final_request(seal, payload)

    def _finalize_history(self, expected, deadline):
        authority = self.authority
        _require(not self._final_ready)
        _require(authority._read(len(expected), deadline) == expected)
        self._acknowledge_final_history(deadline)

    def _finalize_or_check_tree(self, expected, deadline):
        authority = self.authority
        _require(not self._final_ready)
        # Podman may fragment an atomic host write. Read only the tag, then
        # use the existing exact, no-surplus reader for that frame's body.
        tag = bytearray()
        frame_deadline = deadline
        while len(tag) < len(prepared_wire.FINALIZE):
            if not authority._events(frame_deadline, wait=True):
                continue
            try:
                part = os.read(authority._rx[0], len(prepared_wire.FINALIZE) - len(tag))
            except BlockingIOError:
                continue
            _require(part)
            if not tag and part.startswith(prepared_wire.TREE_CHECK[:1]):
                frame_deadline = min(deadline, monotonic() + prepared_wire.TREE_SECONDS)
            tag.extend(part)
        if tag == prepared_wire.TREE_CHECK:
            request = bytes(tag) + authority._read(
                prepared_wire.TREE_REQUEST_SIZE - len(tag), frame_deadline
            )
            root, digest = prepared_wire.tree_choice(request, expected)
            self._source_current(frame_deadline)
            _require(type(self._history_witness) is history._DataVersion)
            matched, path_kind = self._history_witness.check_tree(
                root, digest, frame_deadline
            )
            reply = prepared_wire.tree_result(
                authority._seal, request, matched, path_kind
            )
            self._source_current(frame_deadline)
            _require(os.write(authority._tx[0], reply) == len(reply))
            authority.wait_for_retirement()
            self._finalize_history(
                expected, monotonic() + resident.retirement._MAX_SECONDS
            )
            return
        _require(
            expected.startswith(tag)
            and authority._read(len(expected) - len(tag), deadline)
            == expected[len(tag) :]
        )
        self._acknowledge_final_history(deadline)

    def _acknowledge_final_history(self, deadline):
        authority = self.authority
        self._source_current(deadline)
        ready = prepared_wire.FINAL_READY + authority._seal
        _require(os.write(authority._tx[0], ready) == len(ready))
        self._final_ready = True

    def _run(self, deadline):
        authority = self.authority
        _require(
            type(authority) is prepared.GuestAuthority
            and (
                self._scope is None
                or (
                    type(self._scope) is prepared.PreparedScope
                    and self._scope.native_send_review is None
                )
            )
            and (
                self._fixture is False
                or (self._fixture is True and self._scope is None)
            )
            and signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL
            and signal.getsignal(signal.SIGPIPE) == signal.SIG_IGN
        )
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        signal.signal(signal.SIGINT, self._interrupt)
        if not authority.begin(deadline=deadline):
            return 3
        if self._scope is None:
            self._scope = prepared_wire.receive(authority, deadline)
        _require(
            self._scope.terminal_intent is None
            and (not self._fixture or self._scope.native_send_review is None)
        )
        os.umask(0o077)
        resident._no_system_config()
        self.native = resident._sealed_native(deadline)
        self._pins.callback(os.close, self.native)
        self.errors = os.memfd_create("oc-box-prepared-errors", os.MFD_CLOEXEC)
        self._pins.callback(os.close, self.errors)
        os.fchmod(self.errors, 0o600)
        password = secrets.token_urlsafe(32)
        self.profile = self._pins.enter_context(
            prepared._adopt_pins(
                authority, self._scope, deadline=deadline, verify_location=True
            )
        )
        self._startup_sqlite = prepared._snapshot_sqlite(self.profile, deadline)
        prepared._exclusive_resident()
        resident._no_system_config()
        if self._fixture:
            _require([name for _, name in socket.if_nameindex()] == ["lo"])
        os.fchdir(self.profile.cwd)
        _require(os.getcwd() == self._scope.cwd)
        env = _environment(self._scope, password, fixture=self._fixture)
        _require(not authority._events(deadline))
        self._attempted = True
        try:
            self.child = subprocess.Popen(
                (resident.NATIVE, *resident.startup._ARGS),
                executable=f"/proc/self/fd/{self.native}",
                pass_fds=(self.native,),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=self.errors,
                bufsize=0,
                env=env,
                start_new_session=True,
            )
        finally:
            env.clear()
        _require(not authority._events(deadline) and authority._held is None)
        self.entry = authority._held = _PreparedEntry(self, password)
        _require(
            self.entry.ready(deadline=deadline) is entry.Readiness.WRITTEN_WITHOUT_ACK
            and self.entry.verified
        )
        authority._identity = self.entry._startup.identity
        terminal = self._history_request(password)
        expected = self._checked_history(
            password,
            monotonic() + history._MAX_SECONDS,
            terminal=terminal,
            prefix=prepared_wire.SETTLE[:1],
        )
        del password
        authority.wait_for_retirement()
        self._finalize_or_check_tree(
            expected, monotonic() + resident.retirement._MAX_SECONDS
        )
        authority.wait_for_retirement()
        result = self.entry.retire(
            deadline=monotonic() + resident.retirement._MAX_SECONDS
        )
        if (
            result.delivery is resident.control.Delivery.WRITTEN_WITHOUT_ACK
            and not authority._interrupted
        ):
            return 0
        return None


def run(authority, scope, *, deadline):
    """Only for a future fixed private peer holding the original prepared arm.

    The peer must deliver the exact typed scope from its held original launch
    and independently fence queued execution *before* answering startup
    grants. No installed carrier, launcher, or generic exec accepts it.
    """
    return _Supervisor(authority, scope).run(deadline)


def run_carrier(authority, *, deadline, fixture=False):
    """Fixed prepared entry receiving its selection only on the private pipe."""
    return _Supervisor(authority, None, fixture=fixture).run(deadline)
