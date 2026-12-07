"""Standalone guest worker, sent as Python source by the workspace owner.

The stdin pipe carries advisory snapshots only. Closing it terminates the worker.
Cgroup readings and the status file never authorize a resource update.
"""

from contextlib import contextmanager
import ctypes
import fcntl
import json
import math
import os
import re
import select
import signal
import stat
import sys
import time


MAX_FRAME = 4096
MAX_COUNT = 2**53 - 1
MAX_PID = 2**31 - 1
INTERVAL = 2
HOST_FRESH_SECONDS = 5
RESOURCES = ("tasks", "cpu", "memory", "swap")
LEVELS = ("unavailable", "healthy", "warning", "critical")
WARNING_PERCENT = 75
CRITICAL_PERCENT = 90
COUNTS = ("used", "limit", "headroom", "peak", "denials")
OUTCOMES = ("applied", "unavailable", "unverified", "ceiling", "reserve")
DIRECTORY = "oc-box-pressure"
STATUS = "status.json"
STAGING = ".status-stage"
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
READ_FLAGS = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
PROC_SUPER_MAGIC = 0x9FA0
CGROUP2_SUPER_MAGIC = 0x63677270
TMPFS_MAGIC = 0x01021994


def _count(value):
    return type(value) is int and 0 <= value <= MAX_COUNT


def _matches(value, pattern):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def _generation(value):
    return _matches(value, r"[a-f0-9]{32}")


def _writer(value):
    return (
        isinstance(value, dict)
        and value.keys() == {"pid", "start_ticks"}
        and _count(value["pid"])
        and 0 < value["pid"] <= MAX_PID
        and _count(value["start_ticks"])
        and value["start_ticks"] > 0
    )


def _fresh(snapshot, now):
    return -1 <= now - snapshot["observed_at"] <= HOST_FRESH_SECONDS


def _decode(raw, *, stored=False):
    """Validate the closed transport without forwarding any free-form values."""
    try:
        value = json.loads(raw)
    except (ValueError, RecursionError):
        return None
    required = {"version", "observed_at", "status", "resources"}
    optional = {"container", "started_at", "action"}
    if stored:
        required.add("generation")
        # A writer may replace a stale file from the earlier status layout,
        # but neither staging recovery nor the TUI uses that old layout.
        optional.add("writer")
    if (
        not isinstance(value, dict)
        or not required <= value.keys() <= required | optional
        or type(value["version"]) is not int
        or value["version"] != 1
        or type(value["observed_at"]) not in (int, float)
        or not 0 < value["observed_at"] <= MAX_COUNT
        or value["status"] not in LEVELS
        or (stored and not _generation(value["generation"]))
        or ("writer" in value and not _writer(value["writer"]))
        or ("container" in value and not _matches(value["container"], r"[a-f0-9]{64}"))
        or (
            "started_at" in value
            and not _matches(value["started_at"], r"[A-Za-z0-9_.:+ -]{1,64}")
        )
    ):
        return None
    resources = value["resources"]
    if not isinstance(resources, dict) or not resources.keys() <= set(RESOURCES):
        return None
    fields = {*COUNTS, "level"}
    allowed = fields if stored else fields | {"saved", "mode"}
    for name, row in resources.items():
        if (
            not isinstance(row, dict)
            or not fields <= row.keys() <= allowed
            or row["level"] not in LEVELS
            or any(row[key] is not None and not _count(row[key]) for key in COUNTS)
        ):
            return None
        # Host dashboard metadata is neither rendered nor stored in the guest.
        resources[name] = {key: row[key] for key in (*COUNTS, "level")}
    if "action" in value:
        action = value["action"]
        if (
            not isinstance(action, dict)
            or set(action) != {"resource", "outcome"}
            or action["resource"] not in RESOURCES
            or action["outcome"] not in OUTCOMES
        ):
            return None
    return value


class HostFrames:
    def __init__(self):
        self.pending = b""
        self.discarding = False
        self.latest = None
        self.identity = {}

    def feed(self, chunk, now):
        for line in _lines(chunk):
            complete = line.endswith(b"\n")
            if not self.discarding and len(self.pending) + len(line) <= MAX_FRAME:
                self.pending += line
                if complete:
                    self._observe(self.pending, now)
            else:
                self.discarding = True
            if complete or self.discarding:
                self.pending = b""
            if complete:
                self.discarding = False

    def _observe(self, line, now):
        snapshot = _decode(line)
        if snapshot is None or not _fresh(snapshot, now):
            return
        if self.latest and _fresh(self.latest, now):
            if snapshot["observed_at"] < self.latest["observed_at"]:
                return
        identity = {
            key: snapshot[key] for key in ("container", "started_at") if key in snapshot
        }
        if any(
            self.identity.get(key, value) != value for key, value in identity.items()
        ):
            return
        self.identity.update(identity)
        self.latest = snapshot


def _lines(chunk):
    *lines, tail = chunk.split(b"\n")
    return [line + b"\n" for line in lines] + ([tail] if tail else [])


@contextmanager
def _directory(*parts):
    fd = os.open("/", DIR_FLAGS)
    try:
        for part in parts:
            child = os.open(part, DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def _on_filesystem(fd, magic):
    # f_type is the first native word of Linux struct statfs. Reserve space
    # for the complete structure, including the architecture-specific tail.
    result = (ctypes.c_long * 32)()
    libc = ctypes.CDLL(None)
    return (
        libc.fstatfs(ctypes.c_int(fd), ctypes.byref(result)) == 0 and result[0] == magic
    )


def _read(fd, name, maximum=MAX_FRAME, *, private=False):
    entry = os.open(name, READ_FLAGS, dir_fd=fd)
    with os.fdopen(entry, "rb") as stream:
        info = os.fstat(entry)
        if not stat.S_ISREG(info.st_mode) or info.st_dev != os.fstat(fd).st_dev:
            raise ValueError
        if private and not _private_file(info):
            raise ValueError
        data = stream.read(maximum + 1)
        if len(data) > maximum:
            raise ValueError
        return data, info


def _number(raw):
    if re.fullmatch(rb"[0-9]{1,16}", raw):
        number = int(raw)
        if _count(number):
            return number
    return None


def _writer_identity():
    pid = os.getpid()
    with _directory("proc", str(pid)) as proc:
        if not _on_filesystem(proc, PROC_SUPER_MAGIC):
            raise ValueError
        raw, _ = _read(proc, "stat")
    # The comm field can contain spaces and closing parentheses.
    prefix, end, tail = raw.rpartition(b") ")
    fields = tail.split()
    if not end or not prefix.startswith(f"{pid} (".encode()) or len(fields) <= 19:
        raise ValueError
    writer = {"pid": pid, "start_ticks": _number(fields[19])}
    if not _writer(writer):
        raise ValueError
    return writer


def _cgroup_dir():
    with _directory("proc", str(os.getpid())) as proc:
        if not _on_filesystem(proc, PROC_SUPER_MAGIC):
            raise ValueError
        membership, _ = _read(proc, "cgroup")
    if not re.fullmatch(
        rb"0::/(?:[A-Za-z0-9_.@:-]+(?:/[A-Za-z0-9_.@:-]+)*)?\n", membership
    ):
        raise ValueError
    relative = membership[4:-1].decode("ascii")
    parts = relative.split("/") if relative else []
    if len(parts) > 32 or any(part in (".", "..") for part in parts):
        raise ValueError
    with _directory("sys", "fs", "cgroup", *parts) as fd:
        # cgroup.type exists at non-root nodes, including a private namespace's
        # visible root, and is absent on the global hierarchy root.
        if (
            not _on_filesystem(fd, CGROUP2_SUPER_MAGIC)
            or _read(fd, "cgroup.type")[0] != b"domain\n"
        ):
            raise ValueError
        return os.dup(fd)


def _resource(used=None, limit=None, peak=None, denials=None, *, event=None):
    level = "unavailable"
    headroom = None
    if used is not None and limit is not None:
        headroom = max(0, limit - used)
        level = "healthy"
        if limit == 0:
            if used > 0:
                level = "critical"
        elif used * 100 >= limit * CRITICAL_PERCENT:
            level = "critical"
        elif used * 100 >= limit * WARNING_PERCENT:
            level = "warning"
    if event is not None:
        level = max(level, event, key=LEVELS.index)
    return dict(
        used=used,
        limit=limit,
        headroom=headroom,
        peak=peak,
        denials=denials,
        level=level,
    )


class CgroupSampler:
    def __init__(self, fd):
        self.fd = fd
        self.previous_cpu = None
        self.cpu_peak = None
        self.previous_denials = {}

    def _fields(self, name):
        if self.fd is None:
            return []
        try:
            raw, _ = _read(self.fd, name)
        except (OSError, ValueError):
            return []
        return raw.splitlines() if raw.endswith(b"\n") else []

    def _value(self, name):
        fields = self._fields(name)
        return _number(fields[0]) if len(fields) == 1 else None

    def _stats(self, name):
        result = {}
        for line in self._fields(name):
            fields = line.split()
            if len(fields) != 2 or fields[0] in result:
                return {}
            result[fields[0]] = _number(fields[1])
        return result

    def _event(self, resource, count, level):
        previous = self.previous_denials.get(resource)
        self.previous_denials[resource] = count
        return (
            level
            if count is not None and previous is not None and count > previous
            else None
        )

    def _cpu(self, monotonic_ns):
        fields = self._fields("cpu.max")
        quota = fields[0].split() if len(fields) == 1 else []
        limit = None
        if len(quota) == 2:
            count, period = map(_number, quota)
            if count and period:
                scaled = count * 1000 // period
                limit = scaled if _count(scaled) else None
        stats = self._stats("cpu.stat")
        usage, denials = stats.get(b"usage_usec"), stats.get(b"nr_throttled")
        previous = self.previous_cpu
        self.previous_cpu = (monotonic_ns, usage) if usage is not None else None
        used = None
        if previous is not None and usage is not None and monotonic_ns > previous[0]:
            scaled = (usage - previous[1]) * 1_000_000 // (monotonic_ns - previous[0])
            if _count(scaled):
                used = scaled
                self.cpu_peak = max(used, self.cpu_peak or 0)
        return _resource(
            used,
            limit,
            self.cpu_peak,
            denials,
            event=self._event("cpu", denials, "warning"),
        )

    def sample(self, monotonic_ns):
        resources = {"cpu": self._cpu(monotonic_ns)}
        for name, prefix, counter in (
            ("tasks", "pids", b"max"),
            ("memory", "memory", b"oom"),
            ("swap", "memory.swap", b"fail"),
        ):
            denials = self._stats(prefix + ".events").get(counter)
            resources[name] = _resource(
                self._value(prefix + ".current"),
                self._value(prefix + ".max"),
                self._value(prefix + ".peak"),
                denials,
                event=self._event(name, denials, "critical"),
            )
        return resources


def _stamp(info):
    return info.st_dev, info.st_ino


def _private_file(info):
    return (
        stat.S_ISREG(info.st_mode)
        and info.st_uid == os.geteuid()
        and stat.S_IMODE(info.st_mode) == 0o600
        and info.st_nlink == 1
    )


class StatusStore:
    """Pin one private tmpfs directory; serialize complete records and cleanup."""

    def __init__(self, parent, fd, generation, writer):
        self.parent = parent
        self.fd = fd
        self.generation = generation
        self.writer = writer
        self.published = None

    def _check(self):
        with _directory("dev", "shm") as parent:
            if _stamp(os.fstat(parent)) != _stamp(os.fstat(self.parent)):
                raise ValueError
        info = os.stat(DIRECTORY, dir_fd=self.parent, follow_symlinks=False)
        if (
            _stamp(info) != _stamp(os.fstat(self.fd))
            or info.st_dev != os.fstat(self.parent).st_dev
            or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o700
        ):
            raise ValueError

    @classmethod
    @contextmanager
    def open(cls, generation):
        with _directory("dev", "shm") as parent:
            mode = os.fstat(parent).st_mode
            if (
                not _on_filesystem(parent, TMPFS_MAGIC)
                or mode & 0o022
                and not mode & stat.S_ISVTX
            ):
                raise ValueError
            try:
                os.mkdir(DIRECTORY, 0o700, dir_fd=parent)
            except FileExistsError:
                pass
            fd = os.open(DIRECTORY, DIR_FLAGS, dir_fd=parent)
            try:
                store = cls(parent, fd, generation, _writer_identity())
                store._check()
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                store._recover_stage()
                try:
                    yield store
                finally:
                    store.clear()
            finally:
                os.close(fd)

    def _record(self, name):
        try:
            raw, info = _read(self.fd, name, private=True)
        except FileNotFoundError:
            return None, None
        record = _decode(raw, stored=True)
        if record is None:
            raise ValueError
        return record, _stamp(info)

    def _recover_stage(self):
        # The lock has been acquired, so this is not another active writer's
        # staging file. Only a complete, verified record is recoverable.
        record, stamp = self._record(STAGING)
        if record is not None and (
            "writer" not in record or not self._unlink(STAGING, stamp)
        ):
            raise ValueError

    def write(self, snapshot):
        self._check()
        _, before = self._record(STATUS)
        payload = json.dumps(
            {**snapshot, "generation": self.generation, "writer": self.writer},
            separators=(",", ":"),
        ).encode()
        if len(payload) + 1 > MAX_FRAME:
            raise ValueError
        # A crash while writing cannot leave a partial named file. Link the
        # complete anonymous inode using our own procfs descriptor.
        entry = os.open(".", os.O_WRONLY | os.O_TMPFILE, 0o600, dir_fd=self.fd)
        linked = False
        try:
            with os.fdopen(entry, "wb") as stream:
                stamp = _stamp(os.fstat(entry))
                stream.write(payload + b"\n")
                stream.flush()
                self._check()
                os.link(
                    f"/proc/self/fd/{entry}",
                    STAGING,
                    dst_dir_fd=self.fd,
                    follow_symlinks=True,
                )
                linked = True
            self._check()
            staged = os.stat(STAGING, dir_fd=self.fd, follow_symlinks=False)
            if (
                not _private_file(staged)
                or _stamp(staged) != stamp
                or self._record(STATUS)[1] != before
            ):
                raise ValueError
            os.replace(STAGING, STATUS, src_dir_fd=self.fd, dst_dir_fd=self.fd)
            linked = False
            self.published = stamp
        finally:
            if linked:
                self._unlink(STAGING, stamp)

    def _unlink(self, name, stamp):
        try:
            self._check()
            info = os.stat(name, dir_fd=self.fd, follow_symlinks=False)
            if _private_file(info) and _stamp(info) == stamp:
                os.unlink(name, dir_fd=self.fd)
                return True
        except (OSError, ValueError):
            pass
        return False

    def clear(self):
        if self.published is None:
            return
        try:
            self._check()
            record, stamp = self._record(STATUS)
            if (
                stamp == self.published
                and record["generation"] == self.generation
                and record.get("writer") == self.writer
            ):
                self._unlink(STATUS, stamp)
        except (OSError, ValueError):
            pass


def _snapshot(sampler, host, now, monotonic_ns):
    resources = sampler.sample(monotonic_ns)
    remote = host.latest if host.latest and _fresh(host.latest, now) else None
    snapshot = {
        "version": 1,
        **host.identity,
        "observed_at": now,
        "resources": resources,
    }
    if remote:
        for name, row in remote["resources"].items():
            if LEVELS.index(row["level"]) >= LEVELS.index(resources[name]["level"]):
                resources[name] = row
        if "action" in remote:
            snapshot["action"] = remote["action"]
    levels = {row["level"] for row in resources.values()}
    status = max(levels, key=LEVELS.index)
    snapshot["status"] = (
        "unavailable" if status == "healthy" and "unavailable" in levels else status
    )
    return snapshot


def _monitor(store, sampler, incoming, interrupts):
    host = HostFrames()
    poll = select.poll()
    poll.register(incoming, select.POLLIN)
    poll.register(interrupts, select.POLLIN)
    os.set_blocking(incoming, False)
    next_sample = time.monotonic()
    while True:
        timeout = max(0, math.ceil((next_sample - time.monotonic()) * 1000))
        for fd, events in poll.poll(timeout):
            if fd == interrupts or events & (
                select.POLLHUP | select.POLLERR | select.POLLNVAL
            ):
                return
            try:
                data = os.read(incoming, MAX_FRAME)
            except BlockingIOError:
                continue
            if not data:
                return
            host.feed(data, time.time())
        if time.monotonic() >= next_sample:
            store.write(_snapshot(sampler, host, time.time(), time.monotonic_ns()))
            next_sample = time.monotonic() + INTERVAL


def main(argv):
    if len(argv) != 2 or not _generation(argv[1]):
        return 1
    os.umask(0o077)
    interrupts, wake = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
    signal.set_wakeup_fd(wake, warn_on_full_buffer=False)
    for signum in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(signum, lambda *_: None)
    try:
        try:
            cgroup = _cgroup_dir()
        except (OSError, ValueError):
            cgroup = None
        try:
            with StatusStore.open(argv[1]) as store:
                _monitor(store, CgroupSampler(cgroup), 0, interrupts)
        finally:
            if cgroup is not None:
                os.close(cgroup)
    except (OSError, ValueError):
        return 1
    finally:
        signal.set_wakeup_fd(-1)
        os.close(interrupts)
        os.close(wake)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
