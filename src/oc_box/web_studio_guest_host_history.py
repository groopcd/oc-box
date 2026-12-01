"""One bounded host archive pass over the original Studio guest's checked exports."""

from contextlib import ExitStack, closing, contextmanager
from dataclasses import dataclass
from enum import Enum
import hashlib
import json
from operator import eq
import os
from pathlib import Path
import re
import secrets
import signal
import sqlite3
import stat
import subprocess
import tempfile
from time import monotonic

if __package__:
    from . import (
        history_reader as guards,
        history_write_intent,
        opencode_compat,
        private_memory,
        runtime_safeguard,
        studio_registry,
        workspace_control,
    )
    from . import web_studio_guest_live_history as history
    from . import web_studio_guest_owner_coordinator as coordinator
    from . import web_studio_guest_prepared_carrier as carrier
    from . import web_studio_guest_prepared_profile as prepared
    from . import web_studio_guest_prepared_wire as wire
    from .web_studio_guest_resident_producer import HeldResidentOwner
    from .web_studio_guest_resident_supervisor import _SHA256
    from .web_named_native_profile import named_native_json
else:
    import history_reader as guards
    import history_write_intent
    import opencode_compat
    import private_memory
    import runtime_safeguard
    import studio_registry
    import workspace_control
    import web_studio_guest_live_history as history
    import web_studio_guest_owner_coordinator as coordinator
    import web_studio_guest_prepared_carrier as carrier
    import web_studio_guest_prepared_profile as prepared
    import web_studio_guest_prepared_wire as wire
    from web_studio_guest_resident_producer import HeldResidentOwner
    from web_studio_guest_resident_supervisor import _SHA256
    from web_named_native_profile import named_native_json


_MAX_SECONDS = 45
_OUTPUT = wire.HISTORY_LIMIT
_CLAIM = "_studio_host_history_pass"
_CHECKPOINT = "sessions-v2.json"
_STATE_LIMIT = 2 * 1024 * 1024
_SQLITE_SUFFIXES = ("", "-wal", "-shm")


class Status(Enum):
    REFUSED = "refused"
    RETAIN_UNCONFIRMED = "retain-unconfirmed"
    VERIFIED = "verified"


class _Refusal(ValueError):
    pass


class _Repeat(Enum):
    """Private observations only; none is approval to replace an archive."""

    UNCHANGED = "unchanged"
    CHANGED = "changed"
    CONFLICT = "conflict"
    HOST_CONFLICT = "host-conflict"
    INCOMPLETE = "incomplete"
    CONCURRENT = "concurrent"
    UNVERIFIED = "unverified"

    @property
    def diagnostic(self):
        detail = {
            _Repeat.UNCHANGED: (
                "The checked transcript matched the independently verified prior archive."
            ),
            _Repeat.CHANGED: (
                "The checked transcript differs, but the prior host archive matches its saved copy."
            ),
            _Repeat.CONFLICT: (
                "Saved archive provenance disagrees with the checkpoint or expected identity."
            ),
            _Repeat.HOST_CONFLICT: (
                "The current host archive is missing, moved, or differs from its saved copy."
            ),
            _Repeat.INCOMPLETE: (
                "Saved archive provenance is incomplete or a prior write intent is present."
            ),
            _Repeat.CONCURRENT: "Archive evidence changed during review.",
            _Repeat.UNVERIFIED: "The prior archive could not be independently verified.",
        }[self]
        return (
            f"Repeat archive review (repeat-check={self.value}): {detail} "
            "No archive write or checkpoint publication was attempted."
        )


class _RepeatChanged(_Refusal):
    pass


class _ProvenanceRepeat(_Refusal):
    def __init__(self, source):
        super().__init__("Studio refused to overwrite saved archive provenance.")
        self.source = source


def _repeat_unchanged(ok):
    if not ok:
        raise _RepeatChanged("Studio archive evidence changed during review.")


def _require(ok):
    if not ok:
        raise _Refusal("Studio host archive could not be verified.")


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class HostHistoryReceipt:
    """Verified host readback and local checkpoint; never authority for teardown."""

    source: carrier.CheckedHistory
    _pass: "_Pass"
    destination: tuple | None
    count: int
    checkpoint_digest: str


@dataclass(frozen=True, slots=True, repr=False)
class _Published:
    directory: tuple
    history: tuple | None
    checkpoint: tuple
    files: tuple


@dataclass(frozen=True, slots=True, repr=False)
class Review:
    status: Status
    receipt: HostHistoryReceipt | None = None
    repeat: _Repeat | None = None


def _fd_path(fd):
    return Path(f"/proc/{os.getpid()}/fd/{fd}")


def _file_id(info):
    _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
    studio_registry._owned(info)
    return info.st_dev, info.st_ino, info.st_uid, info.st_mode


def _readback_digest(fd, stamp, limit, deadline):
    info = os.fstat(fd)
    _repeat_unchanged(studio_registry._stamp(info) == stamp)
    digest = prepared._sqlite_digest(fd, prepared._file_stamp(info), limit, deadline)
    _repeat_unchanged(studio_registry._stamp(os.fstat(fd)) == stamp)
    return digest


def _verify_archive(expected, actual, controller, *, equal=eq):
    """Use the ordinary native archive readback contract, not CLI exit status."""
    ident = expected["info"]["id"]
    _require(opencode_compat.native(actual))
    opencode_compat.validate_native(actual, ident)
    wanted, seen = expected["info"], actual["info"]
    at = wanted.get("time", {})
    idle = at.get("idle")
    times = {
        "created": at.get("created"),
        "archived": at.get("archived"),
        "idle": idle,
        **{
            key: min(idle, at[key])
            if idle is not None and at.get(key) is not None
            else None
            for key in ("busy", "viewed")
        },
    }
    _require(
        equal(actual["messages"], expected["messages"])
        and equal(seen.get("metadata", {}), wanted.get("metadata", {}))
        and all(
            equal(seen.get(key), wanted.get(key))
            for key in ("title", "agent", "model", "cost", "tokens")
        )
        and opencode_compat.directory(actual) == str(controller)
        and not any(
            key in seen for key in ("parentID", "permissions", "fork", "revert")
        )
        and all(
            equal(seen.get("time", {}).get(key), value) for key, value in times.items()
        )
        and equal(
            seen.get("outcome"), wanted.get("outcome") if idle is not None else None
        )
    )


def _exact_json(left, right):
    """Keep JSON types distinct: Python's generic equality equates true and 1."""
    if type(left) is not type(right):
        return False
    if type(left) is dict:
        return left.keys() == right.keys() and all(
            _exact_json(value, right[key]) for key, value in left.items()
        )
    if type(left) is list:
        return len(left) == len(right) and all(
            _exact_json(a, b) for a, b in zip(left, right)
        )
    return left == right


class _Destination:
    """Pinned stock host executable and existing normal store, not a shared service."""

    def __init__(self, owner, root, box, path):
        self._owner, self._root, self._box = owner, root, box
        self.controller = path.parent / "controller"
        self._data_home = studio_registry._path(
            os.environ.get("XDG_DATA_HOME", str(Path.home() / ".local/share"))
        )
        self._database = None

    def open(self):
        stack = self._owner.resources
        self._controller_fd = stack.enter_context(
            studio_registry._absolute_directory(self.controller)
        )
        studio_registry._owned(os.fstat(self._controller_fd), private=0o700)
        self._home_fd = stack.enter_context(
            studio_registry._absolute_directory(self._data_home)
        )
        studio_registry._owned(os.fstat(self._home_fd))
        self._store = self._data_home / "opencode"
        self._store_fd = stack.enter_context(
            studio_registry._directory(self._home_fd, "opencode")
        )
        self._host = stack.enter_context(runtime_safeguard.pinned_host(self._box))
        _require(self._host.digest == _SHA256)
        for name in ("config", "cache", "state", "run"):
            (self._root / name).mkdir(mode=0o700)
        self._env = guards.fence_environment(
            {
                "HOME": str(self._root),
                "OPENCODE_TEST_HOME": str(self._root),
                "XDG_DATA_HOME": str(_fd_path(self._home_fd)),
                "XDG_CONFIG_HOME": str(self._root / "config"),
                "XDG_STATE_HOME": str(self._root / "state"),
                "XDG_CACHE_HOME": str(self._root / "cache"),
                "XDG_RUNTIME_DIR": str(self._root / "run"),
                "TMPDIR": str(self._root),
                "PATH": "/usr/bin:/bin",
                "LANG": "C.UTF-8",
            },
            version=history._VERSION,
        )
        release = self._command(("--version",), limit=128)
        _require(opencode_compat.version(release.decode("ascii")) == history._VERSION)
        probe = self._command(("debug", "paths", "db"), limit=4097)
        reported = Path(os.fsdecode(probe.removesuffix(b"\n")))
        _require(
            probe.endswith(b"\n")
            and reported.parent in (self._store, _fd_path(self._home_fd) / "opencode")
            and re.fullmatch(r"[a-zA-Z0-9._-]{1,120}\.db", reported.name) is not None
        )
        self._database = reported.name
        self._database_fd = os.open(
            self._database, studio_registry._READ, dir_fd=self._store_fd
        )
        stack.callback(os.close, self._database_fd)
        self.identity = _file_id(os.fstat(self._database_fd))
        self._current()

    def _current(self):
        deadline = self._owner.until()
        _require(self._data_home == Path(self._box.host_archive_data_home()))
        with ExitStack() as stack:
            for path, fd in (
                (self.controller, self._controller_fd),
                (self._data_home, self._home_fd),
                (self._store, self._store_fd),
            ):
                now = stack.enter_context(studio_registry._absolute_directory(path))
                observed = os.fstat(now)
                studio_registry._owned(observed)
                _require(os.path.samestat(observed, os.fstat(fd)))
        guards._check_system_config()
        guards._check_24_host_service(deadline)
        guards._check_24_blobs(self._store, deadline)
        if self._database is not None:
            _require(_file_id(os.fstat(self._database_fd)) == self.identity)
            for suffix in (*_SQLITE_SUFFIXES, "-journal"):
                try:
                    info = os.stat(
                        self._database + suffix,
                        dir_fd=self._store_fd,
                        follow_symlinks=False,
                    )
                except FileNotFoundError:
                    _require(suffix != "")
                    continue
                _require(suffix != "-journal")
                stamp = _file_id(info)
                if not suffix:
                    _require(stamp == self.identity)

    def present(self, identities):
        """Positively check exact archive IDs and deployment schema without opening a service."""
        self._current()
        source = (_fd_path(self._store_fd) / self._database).as_uri() + "?mode=ro"
        with closing(
            sqlite3.connect(source, uri=True, timeout=min(1.0, self._owner.left()))
        ) as db:
            db.set_progress_handler(
                lambda: int(monotonic() >= self._owner.deadline), 1000
            )
            db.execute("PRAGMA query_only=ON")
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("BEGIN")
            history._durable_quiet(db)
            present = frozenset(
                ident
                for ident in identities
                if db.execute(
                    "SELECT 1 FROM session_v2 WHERE id=?", (ident,)
                ).fetchone()
                is not None
            )
        self._current()
        return present

    def _command(self, args, *, body=None, before_write=None, limit=_OUTPUT):
        _require((body is None) == (before_write is None))
        self._owner.check()
        self._current()
        executable = self._host.command(self._box)
        command = (
            [executable, "--version"]
            if args == ("--version",)
            else opencode_compat.command(history._VERSION, executable, args)
        )
        data_fd = None
        try:
            if body is not None:
                _require(0 < len(body) <= _OUTPUT)
                data_fd = os.memfd_create(
                    "oc-box-studio-archive-input", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING
                )
                with os.fdopen(os.dup(data_fd), "wb") as stream:
                    stream.write(body)
                private_memory.seal(data_fd)
                os.lseek(data_fd, 0, os.SEEK_SET)
            raw = self._owner.invoke(
                command,
                cwd=_fd_path(self._controller_fd),
                env=self._env,
                stdin=data_fd if data_fd is not None else subprocess.DEVNULL,
                limit=limit,
                mutation=data_fd is not None,
                before_write=before_write,
            )
        finally:
            if data_fd is not None:
                os.close(data_fd)
        self._current()
        _require(self._host.command(self._box) == executable)
        self._owner.check()
        return raw

    def verify(self, archive):
        ident = archive["info"]["id"]
        _require(self.present((ident,)) == {ident})
        raw = self._command(("export", ident))
        _verify_archive(archive, named_native_json(raw), self.controller)

    def _repeat_store(self):
        # A retained directory alone would not reveal a replacement of the
        # database or one of its sidecars, including a temporary name switch.
        with studio_registry._absolute_directory(self._store) as current:
            return (
                studio_registry._stamp(os.fstat(current)),
                *(
                    _current_file(current, self._database + suffix)
                    for suffix in (*_SQLITE_SUFFIXES, "-journal")
                ),
            )

    def _pin_readback_content(self, stack, stamp):
        deadline = self._owner.until()
        mount = prepared._mount(self._store_fd)
        pins = {}
        for suffix, before, limit in zip(
            _SQLITE_SUFFIXES, stamp[1:-1], prepared._SQLITE_LIMITS, strict=True
        ):
            # An ineligible file still has to meet the original exact stamp.
            if before is None or stat.S_IMODE(before[2]) != 0o600 or before[6] > limit:
                continue
            fd = self._database_fd
            if suffix:
                fd, _ = prepared._artifact(
                    stack, self._store_fd, self._database + suffix, mount
                )
            _repeat_unchanged(prepared._mount(fd) == mount)
            pins[suffix] = fd, _readback_digest(fd, before, limit, deadline)
        _repeat_unchanged(self._repeat_store() == stamp)
        return mount, pins

    def _same_readback_store(self, stamp, content):
        observed = self._repeat_store()
        if observed == stamp:
            return True
        if content is None or observed[0] != stamp[0] or observed[-1] != stamp[-1]:
            return False
        mount, pins = content
        files = tuple(
            zip(
                _SQLITE_SUFFIXES,
                stamp[1:-1],
                observed[1:-1],
                prepared._SQLITE_LIMITS,
                strict=True,
            )
        )
        if not all(
            before == after
            or (
                suffix in pins
                and before is not None
                and after is not None
                and before[:-1] == after[:-1]
                and before[-1] < after[-1]
            )
            for suffix, before, after, _ in files
        ):
            return False
        deadline = self._owner.until()
        with ExitStack() as stack:
            directory = stack.enter_context(
                studio_registry._absolute_directory(self._store)
            )
            if prepared._mount(directory) != mount:
                return False
            for suffix, before, after, limit in files:
                if after is None:
                    continue
                # Check that the canonical name still selects the original mount
                # and inode. Rehash through the descriptor held before export.
                named = prepared._inside(
                    stack, directory, self._database + suffix, prepared._PATH, mount
                )
                if studio_registry._stamp(os.fstat(named)) != after:
                    return False
                if before != after:
                    fd, digest = pins[suffix]
                    if (
                        prepared._mount(fd) != mount
                        or _readback_digest(fd, after, limit, deadline) != digest
                    ):
                        return False
        return self._repeat_store() == observed

    @contextmanager
    def _readback_snapshot(self):
        """Check external commits; capture bounded file content only for export."""
        self._current()
        source = (_fd_path(self._store_fd) / self._database).as_uri() + "?mode=ro"
        with (
            ExitStack() as files,
            closing(
                sqlite3.connect(source, uri=True, timeout=min(1.0, self._owner.left()))
            ) as db,
        ):
            db.set_progress_handler(
                lambda: int(monotonic() >= self._owner.deadline), 1000
            )
            db.execute("PRAGMA query_only=ON")
            db.execute("PRAGMA trusted_schema=OFF")
            version = db.execute("PRAGMA data_version").fetchone()
            _require(version is not None and type(version[0]) is int)
            # Take the sidecar baseline after SQLite has opened the WAL.
            stamp = self._repeat_store()
            content = None

            def before_export():
                nonlocal content
                if content is None:
                    content = self._pin_readback_content(files, stamp)

            try:
                self._current()
                history._durable_quiet(db)
                yield db, before_export
            finally:
                try:
                    same = self._same_readback_store(stamp, content)
                except (FileNotFoundError, NotADirectoryError):
                    same = False
                _repeat_unchanged(same)
                _repeat_unchanged(
                    db.execute("PRAGMA data_version").fetchone() == version
                )
                self._current()

    def _matches_prior(self, db, ident, prior, *, before_export):
        row = db.execute(
            "SELECT directory = ? FROM session_v2 WHERE id=?",
            (str(self.controller), ident),
        ).fetchone()
        if row != (1,):
            return False
        before_export()
        actual = named_native_json(self._command(("export", ident)))
        # An unrecognized export is not positive evidence of a conflict.
        _require(opencode_compat.native(actual))
        try:
            _verify_archive(prior, actual, self.controller, equal=_exact_json)
        except _Refusal:
            return False
        return True

    def verify_baseline(self, prior, new):
        with self._readback_snapshot() as (db, before_export):
            for ident in new:
                _require(
                    db.execute(
                        "SELECT 1 FROM session_v2 WHERE id=?", (ident,)
                    ).fetchone()
                    is None
                )
            for ident, archive in prior.items():
                _require(
                    self._matches_prior(db, ident, archive, before_export=before_export)
                )

    def import_absent(self, archive, *, before_write):
        ident = archive["info"]["id"]
        _require(not self.present((ident,)))
        document = {
            **archive,
            "info": {
                **archive["info"],
                "location": {"directory": str(self.controller)},
            },
            "location": {"directory": str(self.controller)},
        }
        body = _json(document)
        raw = self._command(
            ("import", "/proc/self/fd/0", "--directory", str(self.controller)),
            body=body,
            before_write=before_write,
            limit=512,
        )
        # Native returns zero for an existing-ID conflict. Even explicit
        # acknowledgement is not proof; a separate export must still match.
        _require(raw.strip() == ("Imported session: " + ident).encode("ascii"))


def _json(value):
    # Keep transcripts private even when native import requires a file-like stdin.
    return json.dumps(
        value, ensure_ascii=True, allow_nan=False, separators=(",", ":")
    ).encode("ascii")


def _saved_json(value):
    # Match the ordinary atomic_json wire bytes: synced hashes the file, not
    # a separately normalized representation of the native transcript.
    return (json.dumps(value, indent=2, allow_nan=False) + "\n").encode("ascii")


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _saved(directory, name, limit):
    before = _current_file(directory, name) if directory is not None else None
    if before is None:
        return None, None
    raw, stamp = studio_registry._read(directory, name, limit, private=0o600)
    _require(stamp == before)
    return raw, stamp


def _current_file(directory, name):
    try:
        return studio_registry._entry(directory, name)
    except FileNotFoundError:
        return None


def _directory_identity(fd):
    info = os.fstat(fd)
    return info.st_dev, info.st_ino


_HISTORY_JOURNAL = (
    history_write_intent.PENDING_NAME,
    history_write_intent.RECEIPT_NAME,
)


@dataclass(frozen=True, slots=True)
class _RepeatFiles:
    directory: tuple
    history: tuple | None
    checkpoint: tuple | None
    archive: tuple | None
    journal: tuple


def _repeat_files(directory, history_fd, name):
    return _RepeatFiles(
        _directory_identity(directory),
        None if history_fd is None else _directory_identity(history_fd),
        _current_file(directory, _CHECKPOINT),
        None if history_fd is None else _current_file(history_fd, name),
        tuple(_current_file(directory, item) for item in _HISTORY_JOURNAL),
    )


def _review_repeat(destination, source):
    """Single-target verification against the immediately preceding checkpoint.

    The caller must already hold the original Studio pass and opened stock
    destination. No lookup by path, native service discovery, repair, local
    publication, or write/finalization authority follows from the result.
    """
    try:
        _require(type(destination) is _Destination)
        owner = destination._owner
        _require(type(owner) is _Pass and owner.child is None)
        owner.check()
        held = owner.owner
        path, data, box = held.owner.path, held.data, held.owner.box
        _require(
            data["opencode_version"]
            == owner.source.identity.version
            == history._VERSION
            and destination.controller == path.parent / "controller"
            and destination._data_home == Path(box.host_archive_data_home())
            and destination._database is not None
            and type(source) is str
            and len(source) <= 128
            and box.valid_session_id(source)
        )
        ident = box.archive_id(data["id"] + "-v2", source, "ses")
        _require(re.fullmatch(r"ses_[0-9a-f]{12}_[A-Za-z0-9_-]{1,128}", ident))
        name = ident + ".json"
        rows, exports = owner.source.unpack()
        _require(len(rows) == len(exports) <= wire.HISTORY_REQUESTS)
        matches = [
            (row["id"], item)
            for row, item in zip(rows, exports, strict=True)
            if source in (row["id"], item["info"]["id"])
        ]
        _require(len(matches) == 1 and matches[0][0] == matches[0][1]["info"]["id"])
        candidate = box.archive_session(matches[0][1], data)
        opencode_compat.validate_native(candidate, ident)
        _require(
            opencode_compat.native(candidate)
            and opencode_compat.directory(candidate) == data["project"]
        )
        body = _saved_json(candidate)
        _require(len(body) <= _OUTPUT)
        with (
            workspace_control._workspace_directory(path) as directory,
            studio_registry._directory(
                directory, "history", private=0o700, optional=True
            ) as history_fd,
        ):
            baseline = _repeat_files(directory, history_fd, name)
            try:
                return _repeat_from_checkpoint(
                    destination,
                    directory,
                    history_fd,
                    baseline,
                    source,
                    ident,
                    name,
                    body,
                    data["project"],
                )
            finally:
                try:
                    with (
                        workspace_control._workspace_directory(path) as current,
                        studio_registry._directory(
                            current, "history", private=0o700, optional=True
                        ) as current_history,
                    ):
                        same = _repeat_files(current, current_history, name) == baseline
                except (FileNotFoundError, NotADirectoryError):
                    same = False
                _repeat_unchanged(same)
                owner.check()
                _repeat_unchanged(
                    destination._data_home == Path(box.host_archive_data_home())
                )
    except _RepeatChanged:
        return _Repeat.CONCURRENT
    except (Exception, KeyboardInterrupt):
        return _Repeat.UNVERIFIED


def _repeat_from_checkpoint(
    destination, directory, history_fd, baseline, source, ident, name, body, project
):
    if any(item is not None for item in baseline.journal):
        return _Repeat.INCOMPLETE  # Do not interpret or settle other writers' intents.
    checkpoint, stamp = _saved(directory, _CHECKPOINT, _STATE_LIMIT)
    _repeat_unchanged(stamp == baseline.checkpoint)
    state = named_native_json(checkpoint) if checkpoint is not None else None
    if type(state) is not dict:
        return _Repeat.INCOMPLETE
    mapping, synced = state.get("host_sessions"), state.get("synced")
    if (
        type(mapping) is not dict
        or type(synced) is not dict
        or max(len(mapping), len(synced)) > 10000
        or source not in mapping
        or type(digest := synced.get(source)) is not str
        or re.fullmatch(r"[a-f0-9]{64}", digest) is None
    ):
        return _Repeat.INCOMPLETE
    if mapping[source] != ident or any(
        key != source and value == ident for key, value in mapping.items()
    ):
        return _Repeat.CONFLICT
    raw, stamp = _saved(history_fd, name, _OUTPUT)
    _repeat_unchanged(stamp == baseline.archive)
    if raw is None:
        return _Repeat.INCOMPLETE
    if _digest(raw) != digest:
        return _Repeat.CONFLICT
    prior = named_native_json(raw)
    try:
        _validate_saved_archive(prior, ident, project)
    except (ValueError, KeyError, TypeError, AttributeError):
        return _Repeat.CONFLICT
    with destination._readback_snapshot() as (db, before_export):
        if not destination._matches_prior(
            db, ident, prior, before_export=before_export
        ):
            return _Repeat.HOST_CONFLICT
        return _Repeat.CHANGED if raw != body else _Repeat.UNCHANGED


def _validate_saved_archive(archive, ident, project):
    opencode_compat.validate_native(archive, ident)
    _require(
        opencode_compat.native(archive)
        and opencode_compat.directory(archive) == project
        and type(archive["info"]["time"]) is dict
        and not any(
            key in archive["info"]
            for key in ("parentID", "permissions", "fork", "revert")
        )
    )


@contextmanager
def _staged(directory, raw):
    """Write and sync an exclusive same-directory temporary, not a publication."""
    name = ".studio-history-" + secrets.token_hex(16) + ".tmp"
    fd = workspace_control._open_file(directory, name, write=True, create=True)
    try:
        with os.fdopen(os.dup(fd), "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        stamp = studio_registry._stamp(os.fstat(fd))
        _require(stamp == _current_file(directory, name))
        yield name, stamp
    finally:
        try:
            info = os.stat(name, dir_fd=directory, follow_symlinks=False)
        except FileNotFoundError:
            pass  # The exact staged inode may already be the checkpoint.
        else:
            _require(os.path.samestat(info, os.fstat(fd)))
            os.unlink(name, dir_fd=directory)
        finally:
            os.close(fd)


class _Provenance:
    """Keep local evidence pinned across the whole native pass; publish last."""

    def __init__(self, owner, path, data, rows, links, archives):
        self.owner, self.path = owner, path
        self.directory = owner.resources.enter_context(
            workspace_control._workspace_directory(path)
        )
        self.history = owner.resources.enter_context(
            studio_registry._directory(
                self.directory, "history", private=0o700, optional=True
            )
        )
        self.prior, self.baseline = _saved(self.directory, _CHECKPOINT, _STATE_LIMIT)
        state = named_native_json(self.prior) if self.prior is not None else {}
        _require(type(state) is dict)
        previous, missing = (state.get(key, []) for key in ("sessions", "missing"))
        mapped, synced = (state.get(key, {}) for key in ("host_sessions", "synced"))
        box = owner.owner.owner.box

        def sid(value):
            return (
                type(value) is str
                and 0 < len(value) <= 128
                and box.valid_session_id(value)
            )

        _require(
            all(
                type(items) is list and len(items) <= 10000 and all(map(sid, items))
                for items in (previous, missing)
            )
            and all(
                type(items) is dict and len(items) <= 10000 and all(map(sid, items))
                for items in (mapped, synced)
            )
            and (state.get("last") is None or sid(state["last"]))
            and all(
                type(archive) is str
                and archive == box.archive_id(data["id"] + "-v2", source, "ses")
                for source, archive in mapped.items()
            )
            and len(set(mapped.values())) == len(mapped)
            and all(
                type(value) is str and re.fullmatch(r"[a-f0-9]{64}", value)
                for value in synced.values()
            )
        )
        rows = [history.native.web_session_info(row) for row in rows]
        current = [row["id"] for row in rows]
        present = set(current)
        _require(len(current) == len(present) and present == links.keys())
        roots = [
            row
            for row in rows
            if row.get("parentID") is None and row["time"].get("archived") is None
        ]
        last = max(roots, default=None, key=lambda row: row["time"]["updated"])
        self.files, self.prior_archives = {}, {}
        tracked = set(previous).union(missing, (state.get("last"),))
        all_links = mapped | links
        _require(len(all_links) <= wire.HISTORY_REQUESTS)
        total = 0
        for source, archive in all_links.items():
            owner.left()
            _require(archive == box.archive_id(data["id"] + "-v2", source, "ses"))
            name = archive + ".json"
            body = _saved_json(archives[archive]) if source in links else None
            prior, baseline = _saved(self.history, name, _OUTPUT)
            if prior is not None and body is not None and prior != body:
                raise _ProvenanceRepeat(source)
            if source in mapped:
                _require(
                    source in tracked
                    and prior is not None
                    and synced.get(source) == _digest(prior)
                )
                saved = named_native_json(prior)
                _validate_saved_archive(saved, archive, data["project"])
                self.prior_archives[archive] = saved
                body = prior
            else:
                # Do not adopt incomplete, orphaned, or partial prior evidence.
                _require(
                    source not in tracked and source not in synced and prior is None
                )
                mapped[source] = archive
                synced[source] = _digest(body)
            total += len(body)
            _require(total <= _OUTPUT)
            self.files[name] = body, baseline
        _require(mapped.keys() == synced.keys())
        state.update(
            sessions=list(
                dict.fromkeys(
                    [ident for ident in previous if ident in present] + current
                )
            ),
            missing=list(
                dict.fromkeys(
                    ident for ident in missing + previous if ident not in present
                )
            ),
            last=None if last is None else last["id"],
            host_sessions=mapped,
            synced=synced,
        )
        self.checkpoint = _saved_json(state)
        _require(len(self.checkpoint) <= _STATE_LIMIT)

    def _directories(self):
        with (
            workspace_control._workspace_directory(self.path) as directory,
            studio_registry._directory(
                directory, "history", private=0o700, optional=True
            ) as history_fd,
        ):
            _require(os.path.samestat(os.fstat(self.directory), os.fstat(directory)))
            _require(
                (self.history is None and history_fd is None)
                or (
                    self.history is not None
                    and history_fd is not None
                    and os.path.samestat(os.fstat(self.history), os.fstat(history_fd))
                )
            )

    def _checkpoint_current(self):
        _require(_current_file(self.directory, _CHECKPOINT) == self.baseline)
        # Studio does not interpret, recover, or supersede ordinary write intents.
        _require(
            all(
                _current_file(self.directory, name) is None for name in _HISTORY_JOURNAL
            )
        )

    def check_current(self):
        self._directories()
        self._checkpoint_current()
        if self.history is not None:
            _require(
                all(
                    _current_file(self.history, name) == stamp
                    for name, (_, stamp) in self.files.items()
                )
            )

    @contextmanager
    def _publication(self):
        # Match the arm's ordering. A stop may publish while staging and
        # syncing; only the namespace effect is ordered under its writer.
        with (
            workspace_control.admission(self.path, timeout=min(1.0, self.owner.left())),
            workspace_control._control(self.path, create=False) as (marker, _),
            workspace_control._writer(marker),
            workspace_control._control(self.path, create=False) as (current_marker, _),
        ):
            _require(os.path.samestat(os.fstat(marker), os.fstat(current_marker)))
            self.owner.local_publication()
            self._directories()
            self._checkpoint_current()
            yield

    def publish(self):
        self.owner.check()
        self.check_current()
        if self.files and self.history is None:
            with self._publication():
                self.owner.attempted = True
                os.mkdir("history", 0o700, dir_fd=self.directory)
                self.history = self.owner.resources.enter_context(
                    studio_registry._directory(self.directory, "history", private=0o700)
                )
            os.fsync(self.directory)
        written = {}
        for name, (raw, baseline) in self.files.items():
            self.owner.left()
            if baseline is None:
                self.owner.attempted = True
                with (
                    _staged(self.history, raw) as (name_tmp, stamp),
                    self._publication(),
                ):
                    _require(_current_file(self.history, name_tmp) == stamp)
                    os.link(
                        name_tmp,
                        name,
                        src_dir_fd=self.history,
                        dst_dir_fd=self.history,
                        follow_symlinks=False,
                    )
                observed, baseline = _saved(self.history, name, _OUTPUT)
                _require(observed == raw and baseline[:2] == stamp[:2])
            else:
                _require(_current_file(self.history, name) == baseline)
            written[name] = baseline
        if written:
            os.fsync(self.history)
        self.owner.check()
        if self.prior != self.checkpoint:
            self.owner.attempted = True
            with (
                _staged(self.directory, self.checkpoint) as (name_tmp, stamp),
                self._publication(),
            ):
                _require(_current_file(self.directory, name_tmp) == stamp)
                _require(
                    all(
                        _current_file(self.history, name) == pin
                        for name, pin in written.items()
                    )
                )
                if self.baseline is None:
                    os.link(
                        name_tmp,
                        _CHECKPOINT,
                        src_dir_fd=self.directory,
                        dst_dir_fd=self.directory,
                        follow_symlinks=False,
                    )
                else:
                    os.replace(
                        name_tmp,
                        _CHECKPOINT,
                        src_dir_fd=self.directory,
                        dst_dir_fd=self.directory,
                    )
            observed, baseline = _saved(self.directory, _CHECKPOINT, _STATE_LIMIT)
            _require(observed == self.checkpoint and baseline[:2] == stamp[:2])
            self.baseline = baseline
            os.fsync(self.directory)
        self._directories()
        self._checkpoint_current()
        _require(
            all(
                _current_file(self.history, name) == pin
                for name, pin in written.items()
            )
        )
        return _digest(self.checkpoint), _Published(
            _directory_identity(self.directory),
            None if self.history is None else _directory_identity(self.history),
            self.baseline,
            tuple(written.items()),
        )


class _Pass:
    def __init__(self, run, owner, source, deadline):
        self.run, self.source, self.deadline = run, source, deadline
        self.owner, self.custody = owner, owner.custody
        self.resources = ExitStack()
        self.child = self.receipt = None
        self.publication = None
        self.repeat = None
        self.attempted = False

    def left(self):
        left = self.deadline - monotonic()
        _require(0 < left <= _MAX_SECONDS)
        return left

    def until(self):
        return min(self.deadline, monotonic() + min(self.left(), 8.0))

    def check(self):
        until = self.until()
        _require(
            _source_owner(self.run, self.source) is self.owner
            and self.owner.custody is self.custody
            and getattr(self.custody, _CLAIM, None) is self
            and self.work_fenced(deadline=until) is self.source.identity
        )
        self.custody._check_outer(until)

    def work_fenced(self, *, deadline):
        if type(self.run) is coordinator.ForegroundGuestRun:
            return self.run.work_fenced(deadline=deadline)
        return self.run._resident_work_fenced(deadline=deadline)

    def local_publication(self):
        """Under short admission: use kernel owner/stop checks, not Podman I/O."""
        _require(
            _source_owner(self.run, self.source) is self.owner
            and self.owner.custody is self.custody
            and getattr(self.custody, _CLAIM, None) is self
            and self.child is None
        )
        self.custody._run.check_live_borrow(self.source.identity, deadline=self.until())

    def invoke(self, command, *, limit, mutation, before_write, **options):
        path = self.owner.owner.path
        until = self.until()
        # Native CLI exports can truncate on pipes. Supply a regular anonymous
        # file with a kernel size ceiling, not ordinary unbounded CLI capture.
        fd = os.memfd_create(
            "oc-box-studio-archive-output", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING
        )
        try:
            os.ftruncate(fd, limit + 1)
            private_memory.seal_size(fd)
            # Stop intent orders process admission only, not the native work.
            with workspace_control.admission(path, timeout=min(1.0, self.left())):
                self.custody._run.check_live_borrow(
                    self.source.identity, deadline=until
                )
                _require(self.child is None)
                if mutation:
                    before_write()
                interrupted = False

                def defer_interrupt(*_):
                    nonlocal interrupted
                    interrupted = True

                previous = signal.signal(signal.SIGINT, defer_interrupt)
                try:
                    _require(not interrupted)
                    self.attempted |= mutation
                    self.child = subprocess.Popen(
                        command,
                        stdout=fd,
                        stderr=subprocess.DEVNULL,
                        start_new_session=True,
                        **options,
                    )
                finally:
                    signal.signal(signal.SIGINT, previous)
                _require(not interrupted)
            code = self.child.wait(timeout=self.left())
            self.child = None
            _require(code == 0)
            private_memory.seal(fd)
            size = os.lseek(fd, 0, os.SEEK_CUR)
            _require(0 <= size <= limit)
            raw = os.pread(fd, size, 0)
            _require(len(raw) == size)
            return raw
        finally:
            os.close(fd)

    def _open_destination(self, box, path):
        root = Path(
            self.resources.enter_context(
                tempfile.TemporaryDirectory(prefix="oc-box-studio-host-history-")
            )
        )
        destination = _Destination(self, root, box, path)
        destination.open()
        return destination

    def execute(self):
        self.check()
        held = self.owner
        path, data = held.owner.path, held.data
        box = held.owner.box
        _require(
            data["opencode_version"] == self.source.identity.version == history._VERSION
        )
        rows, exports = self.source.unpack()
        _require(len(rows) == len(exports) <= wire.HISTORY_REQUESTS)
        archives, links = {}, {}
        size = 0
        for row, exported in zip(rows, exports, strict=True):
            self.left()
            archived = box.archive_session(exported, data)
            ident = archived["info"]["id"]
            _require(
                row["id"] == exported["info"]["id"]
                and row["id"] not in links
                and re.fullmatch(r"ses_[0-9a-f]{12}_[A-Za-z0-9_-]{1,128}", ident)
                and ident not in archives
            )
            size += len(_json(archived))
            _require(size <= _OUTPUT)
            archives[ident] = archived
            links[row["id"]] = ident
        try:
            provenance = _Provenance(self, path, data, rows, links, archives)
        except _ProvenanceRepeat as refusal:
            # Only diagnose the target that blocked the batch. Even a match
            # is not permission to continue to import, publish, or finalize.
            self.repeat = _Repeat.UNVERIFIED
            self.repeat = _review_repeat(
                self._open_destination(box, path), refusal.source
            )
            raise
        provenance.check_current()
        destination_id = None
        prior = provenance.prior_archives
        if archives or prior:
            destination = self._open_destination(box, path)
            destination_id = destination.identity
            new = tuple(ident for ident in archives if ident not in prior)
            destination.verify_baseline(prior, new)
            for ident in new:
                destination.import_absent(
                    archives[ident], before_write=provenance.check_current
                )
                destination.verify(archives[ident])
            if new and prior:
                # Recheck prior rows after our own writes, before publishing files.
                destination.verify_baseline(prior, ())
            expected = archives.keys() | prior.keys()
            _require(destination.present(expected) == expected)
        # No local provenance bytes or checkpoint have changed before this
        # point, including on partial or unverified destination readback.
        checkpoint_digest, self.publication = provenance.publish()
        self.check()
        self.receipt = HostHistoryReceipt(
            self.source, self, destination_id, len(archives), checkpoint_digest
        )
        return self.receipt


def _source_owner(run, checked):
    # Import lazily so loading the foreground does not load the archival path.
    if __package__:
        from .web_manager_foreground import _ForegroundLaunch
    else:
        from web_manager_foreground import _ForegroundLaunch

    if type(checked) is not carrier.CheckedHistory:
        return None
    if type(run) is coordinator.ForegroundGuestRun:
        if (
            run._step is not coordinator.Step.CHECKED_HISTORY
            or checked is not run._checked
            or not run._in_scope()
        ):
            return None
        owner = run._owner
    elif type(run) is _ForegroundLaunch:
        if checked is not run._history or not run._resident_workers_drained():
            return None
        owner = run.owner
    else:
        return None
    if (
        checked.identity is run._identity
        and type(owner) is HeldResidentOwner
        and type(owner.custody) is carrier.Custody
        and checked is owner.custody._checked
        and getattr(owner.custody, "_workspace_receipt", None) is None
    ):
        return owner
    return None


def verify_publication(receipt, *, foreground, deadline):
    """Recheck the original process-local readback and its exact local files."""
    _require(type(receipt) is HostHistoryReceipt)
    claimed = receipt._pass
    _require(
        type(claimed) is _Pass
        and claimed.run is foreground
        and claimed.receipt is receipt
        and claimed.source is receipt.source
        and getattr(claimed.custody, _CLAIM, None) is claimed
        and claimed.child is None
        and _source_owner(foreground, receipt.source) is claimed.owner
        and type(claimed.publication) is _Published
        and monotonic() < deadline
    )
    saved = claimed.publication
    with (
        workspace_control._workspace_directory(claimed.owner.owner.path) as directory,
        studio_registry._directory(
            directory, "history", private=0o700, optional=True
        ) as history_fd,
    ):
        _require(_directory_identity(directory) == saved.directory)
        _require(
            (None if history_fd is None else _directory_identity(history_fd))
            == saved.history
        )
        raw, stamp = _saved(directory, _CHECKPOINT, _STATE_LIMIT)
        _require(
            raw is not None
            and stamp == saved.checkpoint
            and _digest(raw) == receipt.checkpoint_digest
        )
        for name, expected in saved.files:
            _require(monotonic() < deadline)
            _require(_current_file(history_fd, name) == expected)
    _require(
        _source_owner(foreground, receipt.source) is claimed.owner
        and monotonic() < deadline
    )
    return receipt


def archive(run, checked, *, deadline):
    """Consume only the original process-local receipt after the verified drain."""
    if (
        type(deadline) not in (int, float)
        or not 0 < deadline - monotonic() <= _MAX_SECONDS
    ):
        return Review(Status.REFUSED)
    owner = _source_owner(run, checked)
    if owner is None:
        return Review(Status.REFUSED)
    held = _Pass(run, owner, checked, deadline)
    if owner.custody.__dict__.setdefault(_CLAIM, held) is not held:
        return Review(Status.REFUSED)
    try:
        receipt = held.execute()
        held.resources.close()
        return Review(Status.VERIFIED, receipt)
    except (KeyboardInterrupt, Exception):
        held.receipt = None
        if held.child is None:
            try:
                held.resources.close()
            except Exception:
                pass
        # An unconfirmed host child stays with the pass, not an ordinary force
        # cleanup path. Native imports or individual local files can have
        # committed before a later verification/publication failure.
        return Review(
            (
                Status.RETAIN_UNCONFIRMED
                if held.attempted or held.child is not None
                else Status.REFUSED
            ),
            repeat=held.repeat,
        )
