"""Factory screenshot checks: load a page the project serves and take pictures.

A check whose program is ``oc-box-screenshot`` is run by this file, which the
engine passes to ``python3 -I -B -c`` inside the offline agent sandbox: it
starts headless Chromium, driven over the DevTools pipe, then the server command,
loads the page and prints a line for each picture and one short JSON report.
Stdlib only.

Nothing outside the sandbox runs the workspace's browser. The engine only looks
for its name (``installed``); whether it starts and draws text is asked in there
(``--probe``).

The served code is the agent's. It can tell that it is checked, draw anything
and interfere with this process, so the report is untrusted evidence, not proof.

Chromium runs with ``--no-sandbox``: its own sandbox needs user namespaces,
which the agent sandbox denies. Use it only for these offline loopback pages.

A browser that crashes is reported on the user's computer, so none is run where
it is known to, not even for its version: full Chromium without Unix sockets
(``usable``). Each run has home, config and cache folders of its own
(``_private``).
"""

import base64
import binascii
import contextlib
import fcntl
import json
import os
import re
import select
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import types

NAME = "oc-box-screenshot"
USAGE = (
    f"{NAME} http://127.0.0.1:PORT/PATH [--size=WIDTHxHEIGHT]... [--wait=SELECTOR] "
    "[--timeout=SECONDS] -- COMMAND [ARG]..."
)
NO_BROWSER = (
    "No Chromium browser is installed in this workspace. Install your "
    "distribution's Chromium package in the workspace to use screenshot checks."
)
NO_TEXT = (
    "Chromium in this workspace draws no readable text, as where no font is "
    "installed. Install a font package, such as your distribution's DejaVu fonts, "
    "in the workspace to use screenshot checks."
)
# A headless shell first: it needs no Unix socket, so it also starts where the
# kernel makes the sandbox deny them (before Linux 7.1). Full Chromium does not.
_SHELLS = ("chrome-headless-shell", "chromium-headless-shell", "headless_shell")
BROWSERS = (
    *_SHELLS,
    "chromium",
    "chromium-browser",
    "google-chrome",
    "google-chrome-stable",
)
_SEARCH = "/usr/local/bin:/usr/bin:/usr/lib64/chromium:/usr/lib/chromium"
NEEDS_SOCKETS = (
    "This computer's kernel denies checks new Unix sockets, and full Chromium cannot "
    "start without one. Install a Chromium headless shell package in the workspace, "
    "if your distribution has one, or use Linux 7.1 or later."
)
_SELECTOR_SECONDS = 10
_PROBE_SECONDS = 60
PROBE = "--probe"
SIZES = 3  # of one check
DEFAULT_SIZES = ((1280, 800), (390, 844))
_SIDE = range(200, 4097)
_PIXELS = 4_194_304  # what file_preview_png accepts
TIMEOUT, MAX_TIMEOUT = 120, 600
SHOT_BYTES = 4 * 1024 * 1024  # of one PNG, as file_preview_png accepts it
KEPT_BYTES = 1024 * 1024  # of one as the report carries it, canonical
_LINES, _LINE = 60, 300
# What is parsed outside the sandbox: the report's own line, at its longest the
# driver's lines with every character escaped. The pictures are only decoded.
_META = 256 * 1024
_PICTURE_LINE = (KEPT_BYTES + 2) // 3 * 4
REPORT_LIMIT = SIZES * (_PICTURE_LINE + 1) + _META + 64 * 1024  # the whole output
# Precedes the source of file_preview_png, which the sandbox cannot import.
NORMALIZER = "--png"
_MESSAGE = 16 * 1024 * 1024  # one DevTools message, a screenshot included
_SETTLE = 0.5
_VERSION = "oc_box_screenshot"
_URL = re.compile(r"http://(127\.0\.0\.1|localhost):([1-9][0-9]{0,4})(?:/[!-~]*)?")
_SIZE = re.compile(r"([1-9][0-9]{2,3})x([1-9][0-9]{2,3})")


def is_screenshot(argv):
    return bool(argv) and argv[0] == NAME


def is_headless_shell(browser):
    return os.path.basename(browser) in _SHELLS


def usable(browser, sockets):
    """Whether ``browser``, if any, starts in a sandbox where the kernel does or,
    with ``sockets`` false, does not allow new Unix sockets."""
    return bool(browser) and (sockets or is_headless_shell(browser))


def parse(args):
    """``(url, host, port, sizes, selector, timeout, command)`` of the arguments
    after the program name, or ``ValueError`` with what is wrong."""
    args = list(args)
    if "--" not in args:
        raise ValueError(f"Usage: {USAGE}")
    split = args.index("--")
    options, command = args[:split], args[split + 1 :]
    if not options or not command or not command[0] or "=" in command[0]:
        raise ValueError(f"Usage: {USAGE}")
    url, sizes, selector, timeout = options[0], [], None, TIMEOUT
    match = _URL.fullmatch(url)
    if not match or int(match[2]) > 65535:
        raise ValueError(
            "The page must be on this check's own loopback address: "
            "http://127.0.0.1:PORT/PATH."
        )
    for option in options[1:]:
        key, _, value = option.partition("=")
        if key == "--size":
            size = _SIZE.fullmatch(value)
            width, height = map(int, size.groups()) if size else (0, 0)
            if width not in _SIDE or height not in _SIDE or width * height > _PIXELS:
                raise ValueError("A size is WIDTHxHEIGHT, from 200 to 4096 pixels.")
            if (width, height) not in sizes:
                sizes.append((width, height))
        elif key == "--wait" and value:
            selector = value
        elif key == "--timeout" and value.isascii() and value.isdigit():
            timeout = int(value)
            if not 5 <= timeout <= MAX_TIMEOUT:
                raise ValueError(f"The time limit is 5 to {MAX_TIMEOUT} seconds.")
        else:
            raise ValueError(f"Usage: {USAGE}")
    if len(sizes) > SIZES:
        raise ValueError(f"A check takes at most {SIZES} sizes.")
    sizes = tuple(sizes) or DEFAULT_SIZES
    return url, match[1], int(match[2]), sizes, selector, timeout, command


def installed(search=_SEARCH):
    """Whether a program of a browser's name is there. Runs nothing."""
    return any(shutil.which(name, path=search) for name in BROWSERS)


def _private(folder):
    """A browser's environment: home, config and cache in ``folder``. It reads none
    of the user's, and Chromium crashes where it cannot write its crash folder."""
    own = {
        name: os.path.join(folder, name)
        for name in ("HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME")
    }
    for path in own.values():
        os.makedirs(path, exist_ok=True)
    return {**os.environ, **own}


def find_browser(folder, sockets, search=_SEARCH):
    """A Chromium that runs here, else None. A packaging stub that only says where
    to get one (as on Ubuntu) fails ``--version`` and does not count. This runs
    the program, so call it only inside the sandbox, with ``folder`` for it to
    write in. One that would crash (``usable``) is not run."""
    for name in BROWSERS:
        path = shutil.which(name, path=search)
        if not path or not usable(path, sockets):
            continue
        try:
            done = subprocess.run(
                [path, "--version"],
                env=_private(folder),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=30,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            continue
        if done.returncode == 0:
            return path
    return None


def read_report(output):
    """``(passed, lines, [(size, png), ...])`` from the driver's output, or None.

    The output is untrusted. Only a short last line is parsed as JSON; the lines
    before it are the pictures, one each in base64, which are only decoded. They
    still have to pass ``file_preview_png.validate_canonical``.
    """
    parts = bytes(output).rstrip(b"\n").rsplit(b"\n", SIZES + 1)
    last = parts.pop()
    if len(last) > _META:
        return None
    try:
        report = json.loads(last)
        if set(report) != {_VERSION, "passed", "lines", "sizes"}:
            return None
        passed, text, sizes = report["passed"], report["lines"], report["sizes"]
        if (
            type(passed) is not bool
            or type(text) is not list
            or len(text) > _LINES
            or any(type(line) is not str or len(line) > _LINE for line in text)
            or type(sizes) is not list
            or len(sizes) > min(SIZES, len(parts))
        ):
            return None
        pictures = []
        for size, data in zip(sizes, parts[len(parts) - len(sizes) :]):
            if not _SIZE.fullmatch(size) or len(data) > _PICTURE_LINE:
                return None
            pictures.append((size, base64.b64decode(data, validate=True)))
    except (ValueError, KeyError, TypeError, RecursionError, binascii.Error):
        return None
    return passed, text, pictures


# ---- inside the sandbox -------------------------------------------------------------
class _Failed(Exception):
    pass


class _Report:
    def __init__(self):
        self.passed = True
        self.lines = []
        self.shots = []

    def note(self, line):
        line = " ".join(str(line).split())[:_LINE]
        if line not in self.lines and len(self.lines) < _LINES - 1:
            self.lines.append(line)

    def fail(self, line):
        self.passed = False
        self.note(line)

    def printed(self):
        report = json.dumps(
            {
                _VERSION: 1,
                "passed": self.passed,
                "lines": self.lines,
                "sizes": [size for size, _ in self.shots],
            },
            ensure_ascii=True,
        )
        return "\n".join([*(picture for _, picture in self.shots), report])


def _tail(stream, kept):
    for chunk in iter(lambda: stream.read1(65536), b""):
        kept.extend(chunk)
        del kept[:-4096]


def _start_server(command, host, port, deadline, report, kept):
    try:
        server = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
    except OSError as error:
        raise _Failed(f"The server command could not start: {error.strerror}.")
    reader = threading.Thread(target=_tail, args=(server.stdout, kept), daemon=True)
    reader.start()
    while True:
        with contextlib.suppress(OSError):
            socket.create_connection((host, port), timeout=1).close()
            return server
        if server.poll() is not None:
            reader.join(1)
            raise _Failed(
                f"The server command ended (status {server.returncode}) before "
                "the page could load."
            )
        if time.monotonic() > deadline:
            _end(server.pid)
            raise _Failed(f"Nothing listened on port {port} within the time limit.")
        time.sleep(0.1)


def _end(group):
    with contextlib.suppress(OSError):
        os.killpg(group, signal.SIGKILL)


class _Browser:
    """Chromium, spoken to over ``--remote-debugging-pipe`` (descriptors 3 and 4)."""

    def __init__(self, path, profile, deadline):
        self.deadline = deadline
        self.sequence = 0
        self.buffer = bytearray()
        self.handle = lambda method, params: None
        theirs_in, ours_out = os.pipe()
        ours_in, theirs_out = os.pipe()
        # Above 3 and 4, so that neither dup2 below overwrites the other's source.
        source_in = fcntl.fcntl(theirs_in, fcntl.F_DUPFD_CLOEXEC, 10)
        source_out = fcntl.fcntl(theirs_out, fcntl.F_DUPFD_CLOEXEC, 10)
        self.log = os.path.join(profile, "browser.log")
        argv = [
            path,
            "--headless=new",
            "--no-sandbox",
            "--remote-debugging-pipe",
            f"--user-data-dir={os.path.join(profile, 'profile')}",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-background-networking",
            "--disable-component-update",
            "--disable-sync",
            "--disable-gpu",
            "--no-proxy-server",
            "--hide-scrollbars",
            "--mute-audio",
            "about:blank",
        ]
        write = os.O_WRONLY | os.O_CREAT | os.O_APPEND
        self.pid = os.posix_spawn(
            path,
            argv,
            _private(profile),
            file_actions=[
                (os.POSIX_SPAWN_OPEN, 0, os.devnull, os.O_RDONLY, 0),
                (os.POSIX_SPAWN_OPEN, 1, self.log, write, 0o600),
                (os.POSIX_SPAWN_DUP2, 1, 2),
                (os.POSIX_SPAWN_DUP2, source_in, 3),
                (os.POSIX_SPAWN_DUP2, source_out, 4),
            ],
            setsid=True,
        )
        for descriptor in (theirs_in, theirs_out, source_in, source_out):
            os.close(descriptor)
        self.reading, self.writing = ours_in, ours_out

    def _receive(self, deadline):
        """The next message, or None at ``deadline``, which a page that keeps the
        browser talking must not move."""
        if time.monotonic() >= min(deadline, self.deadline):
            return None
        while (end := self.buffer.find(b"\0")) < 0:
            left = min(deadline, self.deadline) - time.monotonic()
            if left <= 0 or not select.select([self.reading], [], [], left)[0]:
                return None
            chunk = os.read(self.reading, 1 << 20)
            if not chunk or len(self.buffer) > _MESSAGE:
                raise _Failed("The browser stopped before the check finished.")
            self.buffer.extend(chunk)
        raw = bytes(self.buffer[:end])
        del self.buffer[: end + 1]
        return json.loads(raw)

    def pump(self, until, deadline):
        """Read events until ``until()`` or the deadline; whether it came true."""
        while not until():
            message = self._receive(deadline)
            if message is None:
                return until()
            if "method" in message:
                self.handle(message["method"], message.get("params", {}))
        return True

    def send(self, method, params=None, session=None):
        self.sequence += 1
        message = {"id": self.sequence, "method": method, "params": params or {}}
        if session:
            message["sessionId"] = session
        data = json.dumps(message).encode() + b"\0"
        try:
            while data:
                data = data[os.write(self.writing, data) :]
        except OSError:
            raise _Failed("The browser stopped before the check finished.")
        return self.sequence

    def call(self, method, params=None, session=None):
        number = self.send(method, params, session)
        while True:
            message = self._receive(self.deadline)
            if message is None:
                raise _Failed("The browser did not answer within the time limit.")
            if message.get("id") == number:
                if "error" in message:
                    raise _Failed(f"The browser refused {method}.")
                return message.get("result", {})
            if "method" in message:
                self.handle(message["method"], message.get("params", {}))


def _unix_sockets():
    try:
        socket.socket(socket.AF_UNIX).close()
    except PermissionError:
        return False
    return True


def _draws_text(browser):
    """Whether text can be read in a picture: two words on a blank page of our own
    must not look alike. With no font Chromium paints neither, and with none for
    their letters the same boxes for both."""
    target = browser.call("Target.createTarget", {"url": "about:blank"})["targetId"]
    session = browser.call(
        "Target.attachToTarget", {"targetId": target, "flatten": True}
    )["sessionId"]
    pictures = []
    for word in ("AAAA", "oooo"):
        write = f"document.body.textContent = {json.dumps(word)}"
        browser.call("Runtime.evaluate", {"expression": write}, session)
        shot = browser.call("Page.captureScreenshot", {"format": "png"}, session)
        pictures.append(shot["data"])
    browser.call("Target.closeTarget", {"targetId": target})
    return pictures[0] != pictures[1]


def _capture(browser, url, width, height, selector, report):
    """Load ``url`` in a new page of this size and return its screenshot."""
    target = browser.call("Target.createTarget", {"url": "about:blank"})["targetId"]
    session = browser.call(
        "Target.attachToTarget", {"targetId": target, "flatten": True}
    )["sessionId"]
    # Answers and load events by (loader, frame): only the page's own count.
    seen = {"requests": {}, "answers": {}, "loaded": set()}
    size = f"{width}x{height}"

    def handle(method, params):
        if method == "Network.requestWillBeSent":
            seen["requests"][params["requestId"]] = params["request"]["url"]
        elif method == "Network.responseReceived":
            if params.get("type") == "Document":
                # A navigation's request is named after its loader.
                document = params.get("requestId"), params.get("frameId")
                seen["answers"][document] = params["response"]["status"]
        elif method == "Network.loadingFailed":
            failed = seen["requests"].get(params["requestId"], "")
            if failed and not params.get("canceled"):
                if not failed.endswith("/favicon.ico"):
                    report.note(f"Request failed: {failed} ({params['errorText']})")
        elif method == "Page.lifecycleEvent" and params.get("name") == "load":
            seen["loaded"].add((params.get("loaderId"), params.get("frameId")))
        elif method == "Page.javascriptDialogOpening":
            browser.send("Page.handleJavaScriptDialog", {"accept": False}, session)
        elif method == "Runtime.exceptionThrown":
            details = params["exceptionDetails"]
            problem = details.get("exception", {}).get("description")
            problem = (problem or details.get("text", "")).split("\n")[0]
            report.fail(f"Uncaught error: {problem}")
        elif method == "Runtime.consoleAPICalled" and params.get("type") == "error":
            said = " ".join(
                str(item.get("value", item.get("description", "")))
                for item in params.get("args", [])
            )
            report.note(f"Console error: {said}")

    browser.handle = handle
    for domain in ("Page", "Runtime", "Network"):
        browser.call(f"{domain}.enable", session=session)
    browser.call("Page.setLifecycleEventsEnabled", {"enabled": True}, session)
    browser.call(
        "Emulation.setDeviceMetricsOverride",
        {
            "width": width,
            "height": height,
            "deviceScaleFactor": 1,
            "mobile": width < 600,
        },
        session,
    )
    started = browser.call("Page.navigate", {"url": url}, session)
    document = started.get("loaderId"), started.get("frameId")
    if started.get("errorText"):
        report.fail(f"The page did not load: {started['errorText']}.")
    elif not browser.pump(lambda: document in seen["loaded"], browser.deadline):
        report.fail(f"The page did not finish loading within the time limit ({size}).")
    status = seen["answers"].get(document)
    if type(status) is not int:
        report.fail(f"The page gave no HTTP answer at {size}.")
    elif 200 <= status < 400:
        report.note(f"{url} at {size}: HTTP {status}")
    else:
        report.fail(f"{url} at {size}: HTTP {status}")

    def evaluate(expression):
        reply = browser.call(
            "Runtime.evaluate",
            {"expression": expression, "returnByValue": True},
            session,
        )
        return reply.get("result", {}).get("value")

    if selector:
        query = f"!!document.querySelector({json.dumps(selector)})"
        # Each size waits this long, and leaves the time a screenshot takes.
        left = browser.deadline - time.monotonic()
        give_up = time.monotonic() + min(_SELECTOR_SECONDS, left / 2)
        while not (found := evaluate(query)) and time.monotonic() < give_up:
            browser.pump(lambda: False, time.monotonic() + 0.2)
        if not found:
            report.fail(f"Nothing matched {selector} at {size}.")
    browser.pump(lambda: False, time.monotonic() + _SETTLE)
    wide = evaluate("document.documentElement.scrollWidth")
    if type(wide) is int and wide > width:
        report.note(f"The page is wider than the window at {size}: {wide} px.")
    data = browser.call("Page.captureScreenshot", {"format": "png"}, session)["data"]
    browser.handle = lambda method, params: None
    browser.call("Target.closeTarget", {"targetId": target})
    if len(data) * 3 // 4 > SHOT_BYTES:
        report.note(f"The screenshot at {size} is too large to keep.")
    else:
        report.shots.append((size, data))


def _log_tail(path, limit=2000):
    """The last lines of the browser's log. The served code can have replaced or
    filled it, so only a regular file is read, and only its end."""
    with contextlib.suppress(OSError):
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(descriptor, "rb") as handle:
            info = os.fstat(handle.fileno())
            if stat.S_ISREG(info.st_mode):
                handle.seek(max(0, info.st_size - limit))
                return handle.read(limit).splitlines()[-5:]
    return []


def _check(args, report):
    url, host, port, sizes, selector, timeout, command = parse(args)
    kept, server, browser = bytearray(), None, None
    profile = tempfile.mkdtemp(prefix="oc-box-screenshot-")
    try:
        sockets = _unix_sockets()
        path = find_browser(profile, sockets)
        if path is None:
            # One that would crash here was not run, so only its name is known.
            raise _Failed(NEEDS_SOCKETS if not sockets and installed() else NO_BROWSER)
        deadline = time.monotonic() + timeout
        browser = _Browser(path, profile, deadline)
        try:
            browser.call("Browser.getVersion")
        except _Failed:
            for line in _log_tail(browser.log):
                report.note(line.decode("utf-8", "replace"))
            raise _Failed("The browser did not start.")
        if not _draws_text(browser):  # before any of the project's code runs
            raise _Failed(NO_TEXT)
        server = _start_server(command, host, port, deadline, report, kept)
        for width, height in sizes:
            _capture(browser, url, width, height, selector, report)
    except _Failed as failure:
        report.fail(str(failure))
    finally:
        if browser is not None:
            _end(browser.pid)
        if server is not None:
            _end(server.pid)
        if not report.passed:
            for line in kept.decode("utf-8", "replace").splitlines()[-8:]:
                report.note(f"server: {line}")
        shutil.rmtree(profile, ignore_errors=True)


def _probe():
    """Whether a browser here starts in this sandbox and draws text."""
    profile = tempfile.mkdtemp(prefix="oc-box-screenshot-")
    browser = None
    try:
        path = find_browser(profile, _unix_sockets())
        if path is None:
            return False
        browser = _Browser(path, profile, time.monotonic() + _PROBE_SECONDS)
        return _draws_text(browser)
    except (_Failed, OSError):
        return False
    finally:
        if browser is not None:
            _end(browser.pid)
        shutil.rmtree(profile, ignore_errors=True)


def _keep(report, normalizer):
    """Make each picture as the host keeps it, from the source of
    ``file_preview_png``. Reading what a page drew can be made to cost seconds:
    that is spent here, in the sandbox, and only the shape is checked outside."""
    taken, report.shots = report.shots, []
    for size, data in taken:
        picture = None
        with contextlib.suppress(Exception):  # no normalizer, or not such a PNG
            preview = types.ModuleType("file_preview_png")
            exec(compile(normalizer, "file_preview_png.py", "exec"), preview.__dict__)
            picture, _ = preview.normalize(base64.b64decode(data))
        if picture is None or len(picture) > KEPT_BYTES:
            report.note(f"The screenshot at {size} could not be kept.")
        else:
            report.shots.append((size, base64.b64encode(picture).decode("ascii")))


def main(argv):
    """``--probe`` says by its status whether screenshot checks can run here;
    otherwise ``argv`` is a check's arguments, and a report is printed."""
    normalizer = None
    if argv[:1] == [NORMALIZER]:
        normalizer, argv = argv[1], argv[2:]
    if argv == [PROBE]:
        return 0 if _probe() else 1
    report = _Report()
    try:
        _check(argv, report)
    except ValueError as problem:
        report.fail(str(problem))
    except Exception as error:  # never lose what was found
        report.fail(f"The screenshot check failed ({type(error).__name__}).")
    _keep(report, normalizer)  # after the browser and the server have ended
    print("\n" + report.printed(), flush=True)
    return 0 if report.passed else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
