"""Fixed, unserved Linux resident for one admitted stock native child."""

from contextlib import contextmanager, ExitStack
import hashlib
import json
import os
import resource
import secrets
import signal
import stat
import subprocess
from time import monotonic

if __package__:
    from . import private_memory
    from . import web_studio_guest_native_control as control
    from . import web_studio_guest_native_retirement as retirement
    from . import web_studio_guest_native_startup as startup
else:
    import private_memory
    import web_studio_guest_native_control as control
    import web_studio_guest_native_retirement as retirement
    import web_studio_guest_native_startup as startup


NATIVE = "/opt/oc-box/runtime/bin/opencode"
_PREFIX = "/opt/oc-box/runtime"
_NPM = "lib/node_modules/@opencode/cli/bin/opencode.exe"
# The unmodified @opencode/cli-linux-x64 2.4.1 ELF from the reviewed native
# Studio fixture. No acceptance for other architectures, variants or wrappers.
_SHA256 = "ec93043f18f8a6b4d8e71ec9260e292ba6f91b66b142782135d40f0b58b0c152"
_PARENT = "/tmp"
_SYSTEM = "/etc"
_DIRS = ("home", "config", "data", "cache", "state", "tmp", "work")
_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC
_LIMIT = 768 * 1024 * 1024


def _require(ok):
    if not ok:
        raise ValueError("The fixed resident native profile could not be verified.")


def _stamp(info):
    return info.st_dev, info.st_ino


def _snapshot(info):
    return (
        *_stamp(info),
        info.st_mode,
        info.st_uid,
        info.st_nlink,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


@contextmanager
def _directory(path):
    _require(path.startswith("/") and os.path.normpath(path) == path)
    with ExitStack() as stack:
        fd = os.open("/", _DIR)
        stack.callback(os.close, fd)
        prefix = ""
        for component in path[1:].split("/"):
            fd = os.open(component, _DIR, dir_fd=fd)
            stack.callback(os.close, fd)
            prefix += "/" + component
            info = os.fstat(fd)
            _require(
                (info.st_uid in (0, os.geteuid()) and not info.st_mode & 0o022)
                or (
                    prefix == "/tmp"
                    and info.st_uid == 0
                    and info.st_mode & stat.S_ISVTX
                )
            )
        yield fd


def _no_system_config():
    # Managed native config outranks our inline restrictions. Never replace
    # or bypass it. NOFOLLOW also refuses a dangling managed-config link.
    with _directory(_SYSTEM) as etc:
        try:
            config = os.open("opencode", _DIR, dir_fd=etc)
        except FileNotFoundError:
            return
        try:
            info = os.fstat(config)
            _require(info.st_uid == 0 and not info.st_mode & 0o022)
            with os.scandir(config) as rows:
                _require(next(rows, None) is None)
        finally:
            os.close(config)


def _write_all(fd, raw):
    view = memoryview(raw)
    while view:
        written = os.write(fd, view)
        _require(written > 0)
        view = view[written:]


def _sealed_native(deadline, *, expected_version=None):
    """Hash the bytes actually copied and execute that sealed inode, not a path."""
    _require(os.uname().machine == "x86_64")
    version = (
        expected_version
        if expected_version is not None
        else os.environ.get("OC_BOX_STUDIO_NATIVE_VERSION", startup.GUEST_OWNER_VERSION)
    )
    _require(startup.is_studio_version(version))
    with ExitStack() as stack:
        alias_dir = stack.enter_context(_directory(_PREFIX + "/bin"))
        name = "opencode"
        alias = os.stat(name, dir_fd=alias_dir, follow_symlinks=False)
        link = None
        if stat.S_ISLNK(alias.st_mode):
            _require(alias.st_uid in (0, os.geteuid()))
            link = os.readlink(name, dir_fd=alias_dir)
            _require(link in ("../" + _NPM, _PREFIX + "/" + _NPM))
            directory, name = (_PREFIX + "/" + _NPM).rsplit("/", 1)
            parent = stack.enter_context(_directory(directory))
        else:
            parent = alias_dir
        source = os.open(name, _FILE, dir_fd=parent)
        stack.callback(os.close, source)
        info = os.fstat(source)
        _require(
            stat.S_ISREG(info.st_mode)
            and info.st_uid in (0, os.geteuid())
            and info.st_nlink > 0
            and info.st_mode & 0o111
            and not info.st_mode & (stat.S_ISUID | stat.S_ISGID | 0o022)
            and 64 <= info.st_size <= _LIMIT
            and (link is not None or _snapshot(info) == _snapshot(alias))
        )
        frozen = os.memfd_create(
            "oc-box-resident-native", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING
        )
        stack.callback(os.close, frozen)
        digest = hashlib.sha256()
        remaining = info.st_size
        while remaining:
            retirement._remaining(deadline)
            raw = os.read(source, min(1024 * 1024, remaining))
            _require(raw)
            if remaining == info.st_size:
                _require(
                    len(raw) >= 64
                    and raw[:7] == b"\x7fELF\x02\x01\x01"
                    and raw[16:18] in (b"\x02\x00", b"\x03\x00")
                    and raw[18:24] == b"\x3e\x00\x01\x00\x00\x00"
                )
            _write_all(frozen, raw)
            digest.update(raw)
            remaining -= len(raw)
        digest_hex = digest.hexdigest()
        _require(
            not os.read(source, 1)
            and (version != "2.4.1" or digest_hex == _SHA256)
            and _snapshot(os.fstat(source)) == _snapshot(info)
            and _snapshot(os.stat(name, dir_fd=parent, follow_symlinks=False))
            == _snapshot(info)
            and _snapshot(os.stat("opencode", dir_fd=alias_dir, follow_symlinks=False))
            == _snapshot(alias)
            and (link is None or os.readlink("opencode", dir_fd=alias_dir) == link)
        )
        os.fchmod(frozen, 0o500)
        private_memory.seal(frozen)
        path = f"/proc/self/fd/{frozen}"
        pin = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
        try:
            _require(
                _stamp(os.fstat(pin)) == _stamp(os.fstat(frozen))
                and os.fstat(pin).st_size == info.st_size
                and private_memory.is_sealed(pin, exact=True)
            )
            retirement._remaining(deadline)
        except BaseException:
            os.close(pin)
            raise
        return pin  # The writable handle is closed before the first exec.


class _Profile:
    """Exclusive fresh scratch; no existing workspace database or config."""

    def __init__(self):
        self._pins = {}
        self.path = _PARENT + "/oc-box-resident-" + secrets.token_hex(16)
        self._name = self.path.rsplit("/", 1)[1]

    @staticmethod
    def _checked(fd):
        info = os.fstat(fd)
        _require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700)
        return _stamp(info)

    def open(self, stack):
        self._parent = stack.enter_context(_directory(_PARENT))
        os.mkdir(self._name, 0o700, dir_fd=self._parent)
        self._root = os.open(self._name, _DIR, dir_fd=self._parent)
        stack.callback(os.close, self._root)
        self._root_pin = self._checked(self._root)
        for name in _DIRS:
            os.mkdir(name, 0o700, dir_fd=self._root)
            fd = os.open(name, _DIR, dir_fd=self._root)
            stack.callback(os.close, fd)
            stamp = self._checked(fd)
            _require(stamp[0] == self._root_pin[0])
            self._pins[name] = fd, stamp

    def check(self):
        with _directory(self.path) as root:
            _require(self._checked(root) == self._checked(self._root) == self._root_pin)
            with os.scandir(root) as rows:
                _require(all(row.name in self._pins for row in rows))
            for name, (fd, stamp) in self._pins.items():
                current = os.open(name, _DIR, dir_fd=root)
                try:
                    _require(self._checked(current) == self._checked(fd) == stamp)
                    with os.scandir(current) as rows:
                        _require(next(rows, None) is None)
                finally:
                    os.close(current)

    def environment(self, password):
        path = self.path
        return {
            "HOME": path + "/home",
            "PWD": path + "/work",
            "TMPDIR": path + "/tmp",
            "LANG": "C.UTF-8",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "XDG_CONFIG_HOME": path + "/config",
            "XDG_CONFIG_DIRS": path + "/config",
            "XDG_DATA_HOME": path + "/data",
            "XDG_DATA_DIRS": path + "/data",
            "XDG_CACHE_HOME": path + "/cache",
            "XDG_STATE_HOME": path + "/state",
            "OPENCODE_TEST_HOME": path + "/home",
            "OPENCODE_CONFIG_DIR": path + "/config",
            "OPENCODE_DB": "oc-box-v2.db",
            "OPENCODE_PASSWORD": password,
            "OPENCODE_FLAGS": "-machines,-sqlite_fts",
            "OPENCODE_CONFIG_PROJECT_DISABLE": "1",
            "OPENCODE_DISABLE_PROJECT_CONFIG": "1",
            "OPENCODE_DISABLE_CLAUDE_CODE": "1",
            "OPENCODE_DISABLE_AUTOUPDATE": "1",
            "OPENCODE_DISABLE_MODELS_FETCH": "1",
            "OPENCODE_FILEWATCHER_DISABLE": "1",
            "OPENCODE_CONFIG_CONTENT": json.dumps(
                {
                    "automations": False,
                    "snapshots": False,
                    "formatter": False,
                    "update": "disable",
                    "warming": False,
                    "policies": [
                        {"action": action, "resource": "*", "effect": "deny"}
                        for action in ("plugin.use", "provider.use", "tool.use")
                    ],
                },
                separators=(",", ":"),
            ),
        }

    def enter(self):
        os.fchdir(self._pins["work"][0])


class _Supervisor:
    def __init__(self, authority):
        self.authority = authority
        self.child = self.errors = self.native = self.profile = self.entry = None
        self._attempted = False
        # Never a heap/stream cleanup context after a possibly successful spawn.
        self._pins = ExitStack()

    def _interrupt(self, _signum, _frame):
        # A Python KeyboardInterrupt between Popen returning and assignment
        # would lose the exact child. Observe interrupts at explicit checks.
        self.authority._interrupted = True

    def _hold(self):
        while True:
            try:
                signal.pause()
            except KeyboardInterrupt:
                pass  # Never turn Ctrl+C into native EOF or process disposal.

    def _run(self, deadline):
        _require(
            signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL
            and signal.getsignal(signal.SIGPIPE) == signal.SIG_IGN
        )
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        signal.signal(signal.SIGINT, self._interrupt)
        if not self.authority.begin(deadline=deadline):
            return 3
        os.umask(0o077)
        _no_system_config()
        self.native = _sealed_native(deadline)
        self._pins.callback(os.close, self.native)
        self.profile = _Profile()
        self.profile.open(self._pins)
        self.errors = os.memfd_create("oc-box-resident-errors", os.MFD_CLOEXEC)
        self._pins.callback(os.close, self.errors)
        os.fchmod(self.errors, 0o600)
        password = secrets.token_urlsafe(32)
        env = self.profile.environment(password)
        _require(self.authority.before_spawn(deadline=deadline))
        self.profile.check()
        _no_system_config()
        self.profile.enter()
        _require(not self.authority._events(deadline))
        self._attempted = True
        try:
            self.child = subprocess.Popen(
                (NATIVE, *startup._ARGS),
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
        _require(not self.authority._interrupted)
        self.entry = self.authority.adopt(
            self.child,
            binary=NATIVE,
            stderr_fd=self.errors,
            password=password,
            deadline=deadline,
        )
        _require(self.entry is not None)
        del password
        # No retirement deadline or I/O while idle. Neither pipe hangup is
        # a request. The entry validates the only permitted control record.
        self.authority.wait_for_retirement()
        result = self.entry.retire(deadline=monotonic() + retirement._MAX_SECONDS)
        if (
            result.delivery is control.Delivery.WRITTEN_WITHOUT_ACK
            and not self.authority._interrupted
        ):
            return 0  # Host independently checks strict EOF and its own reap.
        return None

    def run(self, deadline):
        try:
            status = self._run(deadline)
            if status is not None:
                return status
        except (KeyboardInterrupt, Exception):
            pass
        finally:
            if not self._attempted:
                self._pins.close()
        if self._attempted:
            self._hold()
        return 3


def run(authority, *, deadline):
    return _Supervisor(authority).run(deadline)
