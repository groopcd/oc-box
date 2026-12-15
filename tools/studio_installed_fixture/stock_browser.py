"""Direct stock browser process custody for the sealed Studio fixture.

The caller owns disposable-guest, stock-package and desktop admission, and
selects the browser on that desktop. This module has no display input or
navigation authority. Use one instance per launch and one owning thread
with exclusive child waits and deferred cancellation during Popen.
"""

from contextlib import contextmanager, ExitStack
from dataclasses import dataclass
from hashlib import sha256
import os
from pathlib import Path
import pwd
import re
import signal
import stat
import subprocess
from time import monotonic, sleep

from . import stock_window


_BRAVE_ELF = Path("/opt/brave.com/brave/brave")
_MIB = 1024**2
_START_SECONDS = 18
_EXIT_SECONDS = 35
_PEEK = os.WEXITED | os.WNOHANG | os.WNOWAIT
_DESKTOP_KEYS = {
    "DISPLAY",
    "XAUTHORITY",
    "WAYLAND_DISPLAY",
    "XDG_CURRENT_DESKTOP",
    "XDG_SESSION_TYPE",
    "XDG_RUNTIME_DIR",
    "DBUS_SESSION_BUS_ADDRESS",
}


class BrowserUnverified(Exception):
    """Fixed refusal category, without desktop, browser, or process data."""


def _require(ok, category):
    if not ok:
        raise BrowserUnverified(category)


def _driver_process():
    category = "stock-browser-custody-unavailable"
    _require(
        os.getuid() == os.geteuid() != 0
        and os.getgid() == os.getegid()
        and hasattr(os, "pidfd_open")
        and hasattr(os, "P_PIDFD")
        and signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL,
        category,
    )
    # P_PIDFD can be present in Python even when the kernel cannot wait by it.
    # A pidfd for self must report ECHILD, without starting a probe child.
    try:
        fd = os.pidfd_open(os.getpid())
        try:
            os.waitid(os.P_PIDFD, fd, _PEEK)
        finally:
            os.close(fd)
    except ChildProcessError:
        return
    except OSError:
        pass
    raise BrowserUnverified(category)


def _private_member(path, file_type):
    info = path.lstat()
    return (
        path.resolve(strict=True) == path
        and file_type(info.st_mode)
        and info.st_uid == os.getuid()
        and not info.st_mode & 0o7077
    )


def _environment(home, desktop):
    category = "stock-browser-environment-unverified"
    runtime = Path("/run/user") / str(os.getuid())
    _require(
        isinstance(home, Path)
        and re.fullmatch(r"/[A-Za-z0-9_./-]{1,511}", str(home))
        and type(desktop) is dict
        and desktop.keys() <= _DESKTOP_KEYS
        and all(type(value) is str and len(value) <= 512 for value in desktop.values())
        and desktop.get("XDG_RUNTIME_DIR") == str(runtime)
        and desktop.get("DBUS_SESSION_BUS_ADDRESS") == f"unix:path={runtime}/bus",
        category,
    )
    display = desktop.get("DISPLAY")
    wayland = desktop.get("WAYLAND_DISPLAY")
    session = desktop.get("XDG_SESSION_TYPE")
    _require(
        (display is not None or wayland is not None)
        and (display is None or re.fullmatch(r":[0-9]{1,3}(?:\.[0-9]{1,2})?", display))
        and (wayland is None or re.fullmatch(r"wayland-[0-9]{1,3}", wayland))
        and (
            "XDG_CURRENT_DESKTOP" not in desktop
            or desktop["XDG_CURRENT_DESKTOP"] == "GNOME"
        )
        and (
            session is None
            or (session == "wayland" and wayland is not None)
            or (session == "x11" and display is not None and wayland is None)
        ),
        category,
    )
    try:
        _require(_private_member(home, stat.S_ISDIR), category)
        if "XAUTHORITY" in desktop:
            authority = Path(desktop["XAUTHORITY"])
            _require(
                display is not None
                and re.fullmatch(r"/[A-Za-z0-9_./-]{1,511}", str(authority))
                and (
                    authority.is_relative_to(home) or authority.is_relative_to(runtime)
                )
                and _private_member(authority, stat.S_ISREG),
                category,
            )
        user = pwd.getpwuid(os.getuid()).pw_name
    except (OSError, KeyError, ValueError):
        raise BrowserUnverified(category) from None
    _require(re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", user), category)
    return {
        **desktop,
        "PATH": "/usr/bin",
        "HOME": str(home),
        "USER": user,
        "LOGNAME": user,
        "LANG": "C.UTF-8",
    }


def _bounded_deadline(deadline, limit, category):
    now = monotonic()
    _require(type(deadline) in (int, float) and now < deadline < float("inf"), category)
    return min(deadline, now + limit)


def _pin(files, path, digest, maximum, deadline):
    category = "stock-browser-file-unverified"
    stamp = stock_window._file_stamp
    stock_window._safe_system_file(path)
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    files.callback(os.close, fd)
    info = os.fstat(fd)
    initial = stamp(info)
    _require(
        stat.S_ISREG(info.st_mode)
        and info.st_nlink == 1
        and not info.st_mode & 0o7022
        and 4 <= info.st_size <= maximum
        and stamp(path.lstat()) == initial
        and os.read(fd, 4) == b"\x7fELF",
        category,
    )
    hashed = sha256(b"\x7fELF")
    remaining = info.st_size - 4
    while remaining:
        _require(monotonic() < deadline, "stock-browser-start-timeout")
        chunk = os.read(fd, min(_MIB, remaining))
        _require(chunk, category)
        hashed.update(chunk)
        remaining -= len(chunk)
    _require(
        not os.read(fd, 1)
        and hashed.hexdigest() == digest
        and stamp(os.fstat(fd)) == stamp(path.lstat()) == initial,
        category,
    )
    return path, fd, initial


@dataclass(frozen=True, slots=True)
class BrowserExit:
    """Exact direct-child reap. Ordinary exit is not a GUI or tree receipt."""

    returncode: int
    ordinary_exit: bool


def _reviewed_images(browser, executable, executable_sha256):
    if browser == "brave" and executable == _BRAVE_ELF:
        _require(
            type(executable_sha256) is str
            and re.fullmatch(r"[a-f0-9]{64}", executable_sha256),
            "stock-browser-selection-unverified",
        )
        return ((_BRAVE_ELF, executable_sha256, 512 * _MIB),)
    launcher, binary = stock_window._DEBIAN_FIREFOX_LAUNCH
    _require(
        browser == "firefox" and (executable, executable_sha256) == launcher,
        "stock-browser-selection-unverified",
    )
    return tuple(
        (path, digest, stock_window._LAUNCH_BYTES)
        for path, digest in (launcher, binary)
    )


def verify_reviewed_inputs(browsers, *, deadline):
    """Check the deployed launch profiles before any case can provision."""
    _require(
        type(browsers) is dict and browsers.keys() in ({"brave", "firefox"}, {"brave"}),
        "stock-browser-selection-unverified",
    )
    specs = tuple(
        _reviewed_images(browser, *browsers[browser])
        for browser in ("brave", "firefox")
        if browser in browsers
    )
    with ExitStack() as files:
        pins = tuple(_pin(files, *item, deadline) for spec in specs for item in spec)
        _require(
            len({(entry[2][0], entry[2][1]) for entry in pins}) == len(pins)
            and all(
                stock_window._file_stamp(os.fstat(fd))
                == stock_window._file_stamp(path.lstat())
                == stamp
                for path, fd, stamp in pins
            ),
            "stock-browser-files-changed",
        )


class StockBrowser:
    """Launch once on the pre-admitted seat; never signal or adopt a browser.

    `executable` and `executable_sha256` come from the frozen admission. For
    Debian Firefox these name the audited launcher, not firefox-bin. Supply
    the already checked local desktop metadata as a projection, not os.environ.
    Keep the object even after a start, bind or exit refusal; only
    `observe_exit` reaps a positively identified child.
    """

    def __init__(self, browser, executable, *, executable_sha256, home, desktop):
        self._browser = browser
        self._home = home
        _require(
            type(desktop) is dict and desktop.keys() <= _DESKTOP_KEYS,
            "stock-browser-environment-unverified",
        )
        self._desktop = desktop.copy()
        self._spec = _reviewed_images(browser, executable, executable_sha256)
        self._files = ExitStack()
        self._pins = ()
        self._process = None
        self._pidfd = None
        self._started = self._ready = self._binding = False
        self._navigation_started = False
        self._close_deadline = None
        self._exit_started = False
        self._exit_cleanup_failed = False

    def _check_files(self):
        stamp = stock_window._file_stamp
        for path, fd, initial in self._pins:
            stock_window._safe_system_file(path)
            _require(
                stamp(os.fstat(fd)) == stamp(path.lstat()) == initial,
                "stock-browser-files-changed",
            )

    def _image(self):
        category = "stock-browser-child-unverified"
        _require(
            self._process.returncode is None
            and os.waitid(os.P_PIDFD, self._pidfd, _PEEK) is None,
            category,
        )
        proc = Path("/proc") / str(self._process.pid)
        _require(proc.stat().st_uid == os.getuid(), category)
        image = stock_window._file_stamp((proc / "exe").stat())
        _require(os.waitid(os.P_PIDFD, self._pidfd, _PEEK) is None, category)
        return image

    def start(self, *, deadline):
        """Start the installed entry with no operands; await the exact live ELF."""
        _require(not self._started, "stock-browser-already-started")
        _driver_process()
        deadline = _bounded_deadline(
            deadline, _START_SECONDS, "stock-browser-start-timeout"
        )
        self._started = True
        try:
            env = _environment(self._home, self._desktop)
            self._pins = tuple(_pin(self._files, *row, deadline) for row in self._spec)
            self._check_files()
            _require(monotonic() < deadline, "stock-browser-start-timeout")
            self._process = subprocess.Popen(
                [str(self._pins[0][0])],
                cwd=self._home,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
                close_fds=True,
            )
            self._pidfd = os.pidfd_open(self._process.pid)
            while monotonic() < deadline:
                self._check_files()
                image = self._image()
                if image == self._pins[-1][2]:
                    _require(monotonic() < deadline, "stock-browser-start-timeout")
                    self._ready = True
                    return
                # Only this audited Firefox launcher can still be in pre-exec.
                _require(
                    len(self._pins) == 2 and image == self._pins[0][2],
                    "stock-browser-child-unverified",
                )
                sleep(min(0.04, max(0, deadline - monotonic())))
            raise BrowserUnverified("stock-browser-start-timeout")
        except (
            OSError,
            ValueError,
            subprocess.SubprocessError,
            stock_window.WindowUnverified,
        ):
            raise BrowserUnverified("stock-browser-start-unverified") from None
        finally:
            if self._process is None:
                self._files.close()

    def check_current(self):
        """Recheck the live original PID and the exact held file stamps."""
        category = "stock-browser-child-unverified"
        _require(self._ready and self._pidfd is not None, category)
        try:
            self._check_files()
            _require(self._image() == self._pins[-1][2], category)
        except (OSError, stock_window.WindowUnverified):
            raise BrowserUnverified(category) from None
        return self._process.pid

    @contextmanager
    def bind_window(self, *, expected_url):
        """Bind an already-enrolled tab for the existing read-only observer."""
        _require(not self._navigation_started, "stock-browser-binding-unavailable")
        with self._window(stock_window.bind_window, expected_url=expected_url) as bound:
            yield bound

    @contextmanager
    def bind_existing_tab(self, *, expected_url, deadline):
        """Bind one existing tab before the caller's separate GUI navigation."""
        _require(not self._navigation_started, "stock-browser-binding-unavailable")
        self._navigation_started = True
        with self._window(
            stock_window.bind_existing_tab, expected_url=expected_url, deadline=deadline
        ) as tab:
            yield tab

    @contextmanager
    def _window(self, binder, **plan):
        _require(
            not self._binding
            and self._close_deadline is None
            and not self._exit_started,
            "stock-browser-binding-unavailable",
        )
        self.check_current()
        self._binding = True
        try:
            with binder(
                self._browser, self._process, self._pins[-1][0], **plan
            ) as binding:
                self.check_current()
                # Retain the exact current tab/window, not just a busy flag.
                self._binding = binding
                yield binding
                self.check_current()
        finally:
            self._binding = False

    def arm_close(self, *, deadline):
        """Check the live child before the separate, verified normal UI close."""
        category = "stock-browser-close-unavailable"
        _require(
            not self._binding
            and self._close_deadline is None
            and not self._exit_started,
            category,
        )
        deadline = _bounded_deadline(deadline, _EXIT_SECONDS, category)
        self.check_current()
        _require(monotonic() < deadline, category)
        self._close_deadline = deadline

    def observe_exit(self, *, deadline, cleanup_only=False):
        """Observe and reap by pidfd, with no signals or numeric-PID fallback.

        Timeout or lost status is incomplete. A later cleanup wait may still
        reap the original, but cannot yield ordinary exit after a failed wait.
        """
        category = "stock-browser-reap-unverified"
        _require(
            not self._binding
            and self._pidfd is not None
            and self._process.returncode is None
            and type(cleanup_only) is bool,
            category,
        )
        close_deadline = self._close_deadline
        self._close_deadline = None
        self._exit_started = True
        deadline = _bounded_deadline(
            deadline, _EXIT_SECONDS, "stock-browser-exit-timeout"
        )
        try:
            while monotonic() < deadline:
                status = os.waitid(os.P_PIDFD, self._pidfd, _PEEK)
                if status is not None:
                    break
                sleep(min(0.04, max(0, deadline - monotonic())))
            else:
                raise BrowserUnverified("stock-browser-exit-timeout")
            _require(
                status.si_pid == self._process.pid
                and (
                    (status.si_code == os.CLD_EXITED and 0 <= status.si_status <= 255)
                    or (
                        status.si_code in (os.CLD_KILLED, os.CLD_DUMPED)
                        and status.si_status in signal.valid_signals()
                    )
                ),
                category,
            )
            _require(monotonic() < deadline, "stock-browser-exit-timeout")
            # Popen.wait can turn ECHILD into zero. Consume the same exact
            # kernel status using the pidfd, then update the retained Popen.
            reaped = os.waitid(os.P_PIDFD, self._pidfd, os.WEXITED | os.WNOHANG)
            _require(reaped == status, category)
        except OSError:
            raise BrowserUnverified(category) from None

        code = (
            status.si_status if status.si_code == os.CLD_EXITED else -status.si_status
        )
        self._process.returncode = code
        try:
            self._check_files()
            return BrowserExit(
                code,
                not cleanup_only
                and code == 0
                and close_deadline is not None
                and monotonic() < min(close_deadline, deadline),
            )
        except (OSError, BrowserUnverified, stock_window.WindowUnverified):
            return BrowserExit(code, False)
        finally:
            try:
                os.close(self._pidfd)
                self._pidfd = None
                self._files.close()
            except (Exception, KeyboardInterrupt):
                # Never use this pidfd again: close may already have taken effect.
                self._exit_cleanup_failed = True
                raise BrowserUnverified(category) from None
