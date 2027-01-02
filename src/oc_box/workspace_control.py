"""Private stop intent and bounded admission, independent of lifecycle locks.

Only an owning launch or explicit stop may initialize control. A stop publishes its new
opaque token *before* its caller waits for :func:`admission`. An admission holder
can safely call either marker operation: the short marker-writer lock is distinct
and no marker operation acquires admission. Readers never create or repair state.

The fixed files contain only a version, random public tokens, a persistent
uncertainty flag and a fixed ready byte; they are not credentials, workspace
identities, or activity records. Failed initialization remains failed closed.
No operation sweeps abandoned temp files, unlinks a lock, or repairs a missing or
unsafe marker. Uncertainty refuses automatic-recovery baselines, not admission
for explicit lifecycle work. Only an explicit verified transition completion may
clear that fence; capture and stop intent never clear it.
"""

from contextlib import contextmanager, suppress
from contextvars import ContextVar
import fcntl
import json
import math
import os
from pathlib import Path
import re
import secrets
import signal
import stat
import sys
import threading
import time


_DIRECTORY = "control"
_MARKER = "history-stop.json"
_ADMISSION = "admission.lock"
_WRITER = "marker.lock"
_RETIREMENT_GATE = ".stop-retirement.lock"
_LIVE_LIMIT_GATE = ".live-limits.lock"
_READY = b"1\n"
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_MAX_MARKER_BYTES = 256
_TOKEN = re.compile(r"[0-9a-f]{64}\Z")
_WRITER_TIMEOUT = 1.0
_POLL = 0.01
DEFAULT_TIMEOUT = 5.0
MAX_TIMEOUT = 60.0
_CATEGORIES = frozenset(
    {
        "invalid-path",
        "invalid-timeout",
        "invalid-baseline",
        "missing-control",
        "unsafe-control",
        "invalid-marker",
        "incomplete-control",
        "stop-requested",
        "uncertain-control",
        "control-timeout",
        "control-unavailable",
    }
)


class ControlError(ValueError):
    """A fixed, secret-free refusal; ``category`` never contains caller data."""

    def __init__(self, category):
        self.category = (
            category
            if isinstance(category, str) and category in _CATEGORIES
            else "control-unavailable"
        )
        super().__init__(f"Workspace control failed ({self.category}).")


@contextmanager
def _errors():
    try:
        yield
    except ControlError as exc:
        raise exc from None
    except (OSError, ValueError, TypeError, OverflowError):
        raise ControlError("control-unavailable") from None


def _directory_info(fd, *, private):
    info = os.fstat(fd)
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.getuid()
        or (
            stat.S_IMODE(info.st_mode) != 0o700
            if private
            else bool(stat.S_IMODE(info.st_mode) & 0o022)
        )
    ):
        raise ControlError("unsafe-control")


def _file_info(fd, *, private=True):
    info = os.fstat(fd)
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_nlink != 1
        or (
            stat.S_IMODE(info.st_mode) != 0o600
            if private
            else bool(stat.S_IMODE(info.st_mode) & 0o022)
        )
    ):
        raise ControlError("unsafe-control")
    return info


def _same_file(directory, name, fd, *, private=True):
    info = _file_info(fd, private=private)
    try:
        current = os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        raise ControlError("missing-control") from None
    if (info.st_dev, info.st_ino) != (current.st_dev, current.st_ino):
        raise ControlError("unsafe-control")


def tighten_lock(fd):
    """Remove group and world write from this user's own workspace lock.

    Older releases created it group-writable under a 002 umask, which the checks
    on it refuse. ``fd`` may be a path-only descriptor.
    """
    info = os.fstat(fd)
    if (
        stat.S_ISREG(info.st_mode)
        and info.st_uid == os.getuid()
        and info.st_nlink == 1
        and info.st_mode & 0o022
    ):
        os.chmod(f"/proc/self/fd/{fd}", 0o600)


def _open_file(
    directory, name, *, write=False, create=False, private=True, tighten=False
):
    flags = (
        (os.O_RDWR if write else os.O_RDONLY)
        | os.O_CLOEXEC
        | os.O_NOFOLLOW
        | os.O_NONBLOCK
    )
    if create:
        flags |= os.O_CREAT | os.O_EXCL
    fd = os.open(name, flags, 0o600, dir_fd=directory)
    try:
        if create:
            os.fchmod(fd, 0o600)
        if tighten:
            tighten_lock(fd)
        _file_info(fd, private=private)
        return fd
    except BaseException:
        os.close(fd)
        raise


@contextmanager
def _workspace_directory(path):
    """Pin the registry parent without following links; validate its registry."""
    path = Path(path).absolute()
    if path.name != "workspace.json" or ".." in path.parts:
        raise ControlError("invalid-path")
    ancestor_flags = (
        getattr(os, "O_PATH", os.O_RDONLY)
        | os.O_DIRECTORY
        | os.O_NOFOLLOW
        | os.O_CLOEXEC
    )
    parts = path.parent.parts[1:]
    fd = os.open(path.anchor, ancestor_flags if parts else _DIR_FLAGS)
    try:
        # Public ancestors such as /tmp and /home need not be owned/private.
        # Open each component without following links; validate the workspace
        # registry parent, accepting its legitimate owned legacy 0755 mode.
        for index, component in enumerate(parts, 1):
            flags = _DIR_FLAGS if index == len(parts) else ancestor_flags
            child = os.open(component, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        _directory_info(fd, private=False)
        registry = _open_file(fd, path.name, private=False)
        os.close(registry)
        yield fd
    finally:
        os.close(fd)


@contextmanager
def _control(path, *, create):
    with _workspace_directory(path) as directory:
        created = False
        if create:
            try:
                os.mkdir(_DIRECTORY, 0o700, dir_fd=directory)
                created = True
            except FileExistsError:
                pass
        try:
            child = os.open(_DIRECTORY, _DIR_FLAGS, dir_fd=directory)
        except FileNotFoundError:
            raise ControlError("missing-control") from None
        try:
            _directory_info(child, private=True)
            yield child, created
        finally:
            os.close(child)


def _pause(deadline, category="control-timeout"):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise ControlError(category)
    time.sleep(min(_POLL, remaining))


def _flock(fd, deadline):
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except (BlockingIOError, InterruptedError):
            _pause(deadline)


def _check_workspace_gate(path, name, fd, identity):
    with _errors(), _workspace_directory(path) as current:
        info = os.fstat(current)
        if (info.st_dev, info.st_ino) != identity or os.fstat(fd).st_size != 0:
            raise ControlError("unsafe-control")
        _same_file(current, name, fd)


def _acquire_workspace_gate(path, name, timeout):
    with _errors(), _workspace_directory(path) as directory:
        try:
            fd = _open_file(directory, name, write=True)
        except FileNotFoundError:
            try:
                fd = _open_file(directory, name, write=True, create=True)
            except FileExistsError:
                fd = _open_file(directory, name, write=True)
        try:
            _flock(fd, time.monotonic() + timeout)
            # A caller may have opened the old directory or lock before a
            # retirement and then waited. Reopen the active pathname now.
            info = os.fstat(directory)
            identity = (info.st_dev, info.st_ino)
            _check_workspace_gate(path, name, fd, identity)
            return fd, identity
        except BaseException:
            os.close(fd)
            raise


@contextmanager
def retirement_gate(path, *, timeout=_WRITER_TIMEOUT):
    """Serialize retirement with stop intent, including creation of control."""
    fd, _ = _acquire_workspace_gate(path, _RETIREMENT_GATE, timeout)
    try:
        yield
    finally:
        os.close(fd)


@contextmanager
def live_limit_gate(path, *, timeout):
    """Serialize a live update against the launcher's normal stop or removal.

    It is not the lifetime, history, or intent-writer lock. Acquire after native
    admission if both are needed. Do not initialize stop intent or hold this
    gate around history work.
    """
    fd, identity = _acquire_workspace_gate(path, _LIVE_LIMIT_GATE, timeout)
    try:
        yield lambda: _check_workspace_gate(path, _LIVE_LIMIT_GATE, fd, identity)
    finally:
        os.close(fd)


@contextmanager
def _writer(directory):
    deadline = time.monotonic() + _WRITER_TIMEOUT
    while True:
        try:
            fd = _open_file(directory, _WRITER, write=True)
        except FileNotFoundError:
            # The directory creator alone may create the stable lock. Waiting
            # here covers first-use races without repairing an interrupted init.
            _pause(deadline, "incomplete-control")
            continue
        try:
            _flock(fd, deadline)
            _same_file(directory, _WRITER, fd)
            ready = os.read(fd, len(_READY) + 1)
            if ready == _READY:
                yield
                return
            if ready:
                raise ControlError("unsafe-control")
        finally:
            os.close(fd)
        # A newly created lock can be observed just before its creator locks it.
        # Release it while waiting, so the creator can finish initialization.
        _pause(deadline, "incomplete-control")


def _marker_object(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ControlError("invalid-marker")
        value[key] = item
    return value


def _read_marker(directory):
    try:
        fd = _open_file(directory, _MARKER)
    except FileNotFoundError:
        raise ControlError("missing-control") from None
    try:
        if os.fstat(fd).st_size > _MAX_MARKER_BYTES:
            raise ControlError("invalid-marker")
        raw = os.read(fd, _MAX_MARKER_BYTES + 1)
        if len(raw) > _MAX_MARKER_BYTES:
            raise ControlError("invalid-marker")
        try:
            value = json.loads(raw.decode("ascii"), object_pairs_hook=_marker_object)
        except (UnicodeError, ValueError):
            raise ControlError("invalid-marker") from None
        if (
            not isinstance(value, dict)
            or set(value) != {"version", "token", "uncertain"}
            or type(value["version"]) is not int
            or value["version"] != 1
            or not isinstance(value["token"], str)
            or not _TOKEN.fullmatch(value["token"])
            or type(value["uncertain"]) is not bool
        ):
            raise ControlError("invalid-marker")
        return value
    finally:
        os.close(fd)


def _validate_locks(directory):
    for name in (_WRITER, _ADMISSION):
        try:
            fd = _open_file(directory, name)
        except FileNotFoundError:
            raise ControlError("missing-control") from None
        try:
            if name == _WRITER:
                if os.read(fd, len(_READY) + 1) != _READY:
                    raise ControlError("incomplete-control")
            elif os.fstat(fd).st_size != 0:
                raise ControlError("unsafe-control")
        finally:
            os.close(fd)


def _write_all(fd, content):
    while content:
        written = os.write(fd, content)
        if written <= 0:
            raise ControlError("control-unavailable")
        content = content[written:]


def _publish(directory, token, *, uncertain=False, previous=None):
    name = ".history-stop." + secrets.token_hex(16) + ".tmp"
    # Keep permission/metadata setup inside the cleanup scope too. Lock creation
    # deliberately never unlinks on failure, but a newly created temp is ours.
    fd = os.open(
        name,
        os.O_RDWR
        | os.O_CREAT
        | os.O_EXCL
        | os.O_NOFOLLOW
        | os.O_CLOEXEC
        | os.O_NONBLOCK,
        0o600,
        dir_fd=directory,
    )
    try:
        os.fchmod(fd, 0o600)
        _file_info(fd)
        content = (
            json.dumps(
                {"version": 1, "token": token, "uncertain": uncertain},
                separators=(",", ":"),
            ).encode("ascii")
            + b"\n"
        )
        _write_all(fd, content)
        os.fsync(fd)
        _same_file(directory, name, fd)
        if previous is None:
            try:
                os.stat(_MARKER, dir_fd=directory, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                raise ControlError("unsafe-control")
        elif _read_marker(directory) != previous:
            raise ControlError("unsafe-control")
        os.replace(name, _MARKER, src_dir_fd=directory, dst_dir_fd=directory)
        os.fsync(directory)
    finally:
        # Remove only this writer's still-identical temp, including cancellation.
        # Never sweep a crashed writer's temp or touch a substituted pathname.
        failed = sys.exc_info()[0] is not None
        try:
            current = os.stat(name, dir_fd=directory, follow_symlinks=False)
            own = os.fstat(fd)
            if (
                stat.S_ISREG(current.st_mode)
                and current.st_nlink == 1
                and (current.st_dev, current.st_ino) == (own.st_dev, own.st_ino)
            ):
                os.unlink(name, dir_fd=directory)
        except FileNotFoundError:
            pass
        except OSError:
            if not failed:
                raise
        finally:
            try:
                os.close(fd)
            except OSError:
                if not failed:
                    raise


def _initialize(directory):
    # Only the successful mkdir caller comes here. Incomplete existing state is
    # never initialized again, and both locks use O_EXCL with no truncation.
    fd = _open_file(directory, _WRITER, write=True, create=True)
    try:
        _flock(fd, time.monotonic() + _WRITER_TIMEOUT)
        lock = _open_file(directory, _ADMISSION, write=True, create=True)
        os.close(lock)
        try:
            os.stat(_MARKER, dir_fd=directory, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise ControlError("unsafe-control")
        token = secrets.token_hex(32)
        _publish(directory, token)
        _write_all(fd, _READY)
        os.fsync(fd)
        os.fsync(directory)
        return token
    finally:
        os.close(fd)


def capture(path):
    """Return the opaque baseline, initializing only previously absent control.

    Existing valid intent is preserved, including a stop racing initial launch.
    A missing marker or persistent uncertainty is a refusal, not reset. Callers
    must not turn this automatic-recovery refusal into a ban on explicit launch.
    """
    with _errors(), _control(path, create=True) as (directory, created):
        if created:
            return _initialize(directory)
        with _writer(directory):
            _validate_locks(directory)
            return _certain(_read_marker(directory))


def observe(path):
    """Observe a certain stop baseline or positive absence, with no writes."""
    with _errors():
        try:
            with _control(path, create=False) as (directory, _):
                _validate_locks(directory)
                return _certain(_read_marker(directory))
        except ControlError as exc:
            if exc.category != "missing-control":
                raise
            return None


def capture_reviewed(path, observed):
    """Admit an accepted optional transition only under the reviewed token.

    An absent baseline may initialize control only after the user accepted.
    Stop-intent publication shares the gate, so initial creation by a racing
    explicit stop is not silently adopted as approval.
    """
    if observed is not None and (
        type(observed) is not str or _TOKEN.fullmatch(observed) is None
    ):
        raise ControlError("invalid-baseline")
    with retirement_gate(path), _errors():
        if observe(path) != observed:
            raise ControlError("stop-requested")
        if observed is not None:
            return observed
        with _control(path, create=True) as (directory, created):
            if not created:
                raise ControlError("stop-requested")
            return _initialize(directory)


def request_stop(path):
    """Publish and return a fresh opaque token without acquiring admission."""
    with (
        retirement_gate(path),
        _errors(),
        _control(path, create=True) as (directory, created),
    ):
        if created:
            return _initialize(directory)
        with _writer(directory):
            _validate_locks(directory)
            previous = _read_marker(directory)
            token = secrets.token_hex(32)
            if token == previous["token"]:
                raise ControlError("control-unavailable")
            _publish(
                directory,
                token,
                uncertain=previous["uncertain"],
                previous=previous,
            )
            return token


def _certain(marker):
    if marker["uncertain"]:
        raise ControlError("uncertain-control")
    return marker["token"]


def mark_uncertain(path):
    """Reserve the persistent uncertainty fence *before* invoking a start command.

    The caller holds admission and must not start if this write fails. Control
    must already exist. Repeated calls preserve the marker/token exactly. Any
    start exception, interruption, timeout or unverifiable result leaves the
    fence set: do not call finish_transition for those outcomes.
    """
    _mark_uncertain(path, baseline=None)


def mark_uncertain_if_current(path, baseline):
    """Reserve start only for this still-certain token, under the intent writer."""
    if not isinstance(baseline, str) or not _TOKEN.fullmatch(baseline):
        raise ControlError("invalid-baseline")
    return _mark_uncertain(path, baseline=baseline)


def _mark_uncertain(path, *, baseline):
    with _errors(), _control(path, create=False) as (directory, _):
        with _writer(directory):
            _validate_locks(directory)
            previous = _read_marker(directory)
            if baseline is not None and _certain(previous) != baseline:
                return False
            if not previous["uncertain"]:
                _publish(
                    directory, previous["token"], uncertain=True, previous=previous
                )
            return True


UNINTERRUPTIBLE = ContextVar("oc_box_uninterruptible", default=False)


@contextmanager
def finish_despite_interrupt(limit=60):
    """Let one Podman step finish before Ctrl+C or a closed terminal acts.

    A start or removal that is cut off can leave a container Podman cannot use.
    The step runs in its own session, so the terminal cannot signal it. A signal
    that arrived meanwhile is delivered afterwards, or after ``limit`` seconds
    if the step is still running.
    """
    received, previous, timers, ending = {}, {}, {}, False

    def hold(number, frame):
        since = received.setdefault(number, time.monotonic())
        if time.monotonic() - since >= limit:
            del received[number]
            if callable(previous[number]):
                previous[number](number, frame)
            else:
                signal.signal(number, previous[number])
                signal.raise_signal(number)
        elif number not in timers and not ending:
            first = not timers
            timers[number] = timer = threading.Timer(
                limit, signal.pthread_kill, (threading.get_ident(), number)
            )
            timer.daemon = True
            timer.start()
            if first:
                # Not print(): a handler must not re-enter a stream, and the
                # terminal may be gone.
                with suppress(OSError):
                    os.write(
                        2,
                        b"\noc-box: Interrupt received; finishing this Podman step "
                        b"first (up to a minute).\n",
                    )

    if threading.current_thread() is threading.main_thread():
        for number in (signal.SIGINT, signal.SIGHUP):
            handler = signal.getsignal(number)
            if handler not in (signal.SIG_IGN, None):
                previous[number] = handler
                signal.signal(number, hold)
    token = UNINTERRUPTIBLE.set(True)
    try:
        yield
    finally:
        UNINTERRUPTIBLE.reset(token)
        ending = True  # a signal from here on is only recorded
        for timer in timers.values():
            timer.cancel()
        for number, handler in previous.items():
            signal.signal(number, handler)
        for number in sorted(received):  # a hangup before an interrupt
            signal.raise_signal(number)


def finish_transition(path):
    """Clear only the fence after a caller-verified successful start transition.

    Internal lifecycle use only, while admission remains held: the start command
    must have returned zero and inspection of the pinned container must have
    verified it running. This helper cannot establish those external facts. It
    preserves the *latest* stop token, including intent published during start.
    """
    with _errors(), _control(path, create=False) as (directory, _):
        with _writer(directory):
            _validate_locks(directory)
            previous = _read_marker(directory)
            if previous["uncertain"]:
                _publish(
                    directory, previous["token"], uncertain=False, previous=previous
                )


def require_certain(path):
    """Read and validate only; refuse persistent uncertainty before stop success."""
    with _errors(), _control(path, create=False) as (directory, _):
        _validate_locks(directory)
        _certain(_read_marker(directory))


def disposal_observation(path, *, admission_fd=None):
    """Observe the existing stop binding even if uncertain; never admit work."""
    with _errors(), _control(path, create=False) as (directory, _):
        _validate_locks(directory)
        if admission_fd is not None:
            _same_file(directory, _ADMISSION, admission_fd)
        marker = _read_marker(directory)
        return marker["token"], marker["uncertain"]


def unchanged(path, baseline):
    """Read/validate only; return false for changed intent, refuse unsafe state."""
    with _errors():
        if not isinstance(baseline, str) or not _TOKEN.fullmatch(baseline):
            raise ControlError("invalid-baseline")
        with _control(path, create=False) as (directory, _):
            _validate_locks(directory)
            return _certain(_read_marker(directory)) == baseline


def _acquire_admission(path, timeout):
    with _errors():
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not 0 <= timeout <= MAX_TIMEOUT
            or not math.isfinite(timeout)
        ):
            raise ControlError("invalid-timeout")
        deadline = time.monotonic() + timeout
        with _control(path, create=False) as (directory, _):
            # No lock order inversion: this readiness check never takes writer.
            _validate_locks(directory)
            _read_marker(directory)
            try:
                fd = _open_file(directory, _ADMISSION, write=True)
            except FileNotFoundError:
                raise ControlError("missing-control") from None
            try:
                if os.fstat(fd).st_size != 0:
                    raise ControlError("unsafe-control")
                _flock(fd, deadline)
                _same_file(directory, _ADMISSION, fd)
                return fd
            except BaseException:
                os.close(fd)
                raise


@contextmanager
def admission(path, timeout=DEFAULT_TIMEOUT):
    """Hold the stable exclusive admission lock for at most ``timeout`` waiting.

    ``timeout`` is finite, numeric, and in [0, MAX_TIMEOUT] seconds. Zero attempts
    an immediate nonblocking acquisition. Caller work inside the context is not
    timed or interrupted, and caller exceptions are preserved. This function
    never initializes control state.
    """
    fd = _acquire_admission(path, timeout)
    try:
        yield
    finally:
        with _errors():
            os.close(fd)


@contextmanager
def disposal_admission(path, timeout=DEFAULT_TIMEOUT):
    """Keep disposal observations bound to the held admission lock inode."""
    fd = _acquire_admission(path, timeout)
    try:
        yield lambda: disposal_observation(path, admission_fd=fd)
    finally:
        with _errors():
            os.close(fd)
