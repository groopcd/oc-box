"""Factory's alerts: what raises one, and the desktop notification for it.

The coordinator is the one process that sees every change of a run, also after
the window that started it has closed. An alert is one of four fixed sentences:
it never carries a goal, title, run ID, agent name, path or command.
"""

import collections
import contextlib
import os
import queue
import re
import stat
import subprocess
import threading
import time

if __package__:
    from . import factory_orch_protocol as protocol
else:
    import factory_orch_protocol as protocol


KINDS = protocol.ALERT_KINDS
WAITING, READY, FAILED, UNCERTAIN = KINDS
TITLE = "oc-box Factory"
TEXT = {
    WAITING: "A run is waiting for you.",
    READY: "A run is ready to apply.",
    FAILED: "A run failed.",
    UNCERTAIN: "An apply did not finish.",
}
NOTIFY = "/usr/bin/notify-send"
_SEND_SECONDS = 5
# A program in the workspace can start runs, so what reaches the desktop is bounded.
_KIND_SECONDS = 10
_HOUR_LIMIT = 30
# What D-Bus takes unescaped in an address value; ``;`` and ``,`` separate.
_PLAIN = frozenset(
    b"-_/.0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
)
_ONE_PATH = re.compile(r"unix:path=(?:[-0-9A-Za-z_/.]|%[0-9a-f]{2})+")


def events(before, after):
    """The kinds to raise when a run's ``(state, waiting)`` becomes ``after``."""
    (old_state, old_waiting), (state, waiting) = before, after
    changed = state != old_state
    found = []
    # A result left ready by an apply or a recovery was the user's own act.
    if changed and state == "ready" and old_state != "applying":
        found.append(READY)
    if changed and state == "failed":
        found.append(FAILED)
    if changed and state == "uncertain":
        found.append(UNCERTAIN)
    if waiting - old_waiting or (changed and state == "awaiting_plan"):
        found.append(WAITING)
    return found


def _trusted(path):
    try:
        info = os.stat(path)
    except OSError:
        return False
    return (
        stat.S_ISREG(info.st_mode)
        and info.st_uid == 0
        and not info.st_mode & 0o022
        and os.access(path, os.X_OK)
    )


def _socket_address(path):
    """The D-Bus address of the socket at ``path`` and of nothing else, or ""."""
    value = "".join(
        chr(byte) if byte in _PLAIN else f"%{byte:02x}" for byte in os.fsencode(path)
    )
    address = "unix:path=" + value
    return address if _ONE_PATH.fullmatch(address) else ""


def environment(environ):
    """What ``notify-send`` gets, or None without a session bus to reach.

    Only a Unix socket is accepted: never a network address, and never an
    address that would start a bus.
    """
    runtime = environ.get("XDG_RUNTIME_DIR", "")
    if not runtime.startswith("/"):
        runtime = ""
    bus = environ.get("DBUS_SESSION_BUS_ADDRESS", "")
    addresses = [part for part in bus.split(";") if part]
    if not (addresses and all(part.startswith("unix:") for part in addresses)):
        bus = ""
        if runtime:
            path = os.path.join(runtime, "bus")
            with contextlib.suppress(OSError):
                if stat.S_ISSOCK(os.stat(path).st_mode):
                    bus = _socket_address(path)
    if not bus:
        return None
    chosen = {
        key: value
        for key, value in environ.items()
        if key == "LANG" or key.startswith("LC_")
    }
    chosen["DBUS_SESSION_BUS_ADDRESS"] = bus
    if runtime:
        chosen["XDG_RUNTIME_DIR"] = runtime
    return chosen


def notify(kind, *, environ=None, run=subprocess.run):
    """Try once to show one alert on this computer's desktop; silent otherwise."""
    env = environment(os.environ if environ is None else environ)
    if env is None or not _trusted(NOTIFY):
        return
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        run(
            [NOTIFY, "--app-name=oc-box", TITLE, TEXT[kind]],
            env=env,
            cwd="/",
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=_SEND_SECONDS,
            check=False,
        )


class Alerts:
    """One coordinator's alerts: counts for its windows, and the desktop.

    ``note`` is called under the coordinator's lock and does no I/O; a thread of
    its own reads the preference and sends.
    """

    def __init__(self, enabled, *, send=notify, clock=time.monotonic):
        self._enabled, self._send, self._clock = enabled, send, clock
        self._lock = threading.Lock()
        self._counts = dict.fromkeys(KINDS, 0)
        self._queue = queue.SimpleQueue()
        self._thread = None
        self._last = {}  # kind: when the desktop last got it
        self._sent = collections.deque()  # when, within the last hour

    def note(self, kinds):
        with self._lock:
            for kind in kinds:
                self._counts[kind] += 1
                self._queue.put(kind)
            if kinds and self._thread is None:
                self._thread = threading.Thread(target=self._deliver, daemon=True)
                self._thread.start()

    def enabled(self):
        """The saved preference as it is now; off when it cannot be read."""
        try:
            return self._enabled() is True
        except Exception:
            return False

    def counts(self):
        """What a window polls: how many of each so far, or None while off."""
        if not self.enabled():
            return None
        with self._lock:
            return dict(self._counts)

    def close(self):
        """Wait for what is queued, so that leaving does not cut a send short."""
        with self._lock:
            thread = self._thread
        if thread is not None:
            self._queue.put(None)
            thread.join(_SEND_SECONDS + 1)

    def _deliver(self):
        while (kind := self._queue.get()) is not None:
            if self.enabled() and self._allows(kind):
                with contextlib.suppress(Exception):
                    self._send(kind)

    def _allows(self, kind):
        now = self._clock()
        while self._sent and now - self._sent[0] >= 3600:
            self._sent.popleft()
        last = self._last.get(kind)
        if len(self._sent) >= _HOUR_LIMIT or (
            last is not None and now - last < _KIND_SECONDS
        ):
            return False
        self._last[kind] = now
        self._sent.append(now)
        return True
