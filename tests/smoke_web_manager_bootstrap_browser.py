"""Fixture-only first-document bootstrap on two private loopback origins.

Run with an installed Chromium binary, not a wrapper adding sandbox exceptions:
  PYTHONPATH=src python3 -B tests/smoke_web_manager_bootstrap_browser.py \
    --chromium /path/to/chrome

The private automation pipe selects a new browser context and seeds only its
manager-side cookie. It is not a production attester. Native HTTP and owner
lifecycle are synthetic; no real manager grant, host prompt, or route is wired.
"""

import argparse
from contextlib import contextmanager
from hashlib import sha256
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import select
import socket
import subprocess
import sys
import tempfile
from threading import Lock, Thread
from time import monotonic, sleep
from types import SimpleNamespace
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import ProxyHandler, Request, build_opener

from oc_box import oc_box as box, web_native_pair, web_sessions as studio
from oc_box import workspace_service as service


_START = "/fixture-first-document"
_CLAIM = "/fixture-claim"
_FINISH = "/fixture-finish"
_TOKEN = re.compile(rb"[A-Za-z0-9_-]{43}")
_PIPE_LIMIT = 1024 * 1024
_BROWSER_EXEC = """import os,sys
fd=int(sys.argv[1])
os.dup2(fd,3)
os.dup2(fd,4)
if fd not in (3,4): os.close(fd)
os.execv(sys.argv[2],sys.argv[2:])
"""


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def digest(value):
    return sha256(value).digest()


class Browser:
    """Bounded private Chromium automation for this fixture only."""

    def __init__(self, pipe):
        self.pipe = pipe
        self.pending = bytearray()
        self.serial = 0

    def call(self, method, params=None, *, session=None):
        self.serial += 1
        request = {"id": self.serial, "method": method, "params": params or {}}
        if session is not None:
            request["sessionId"] = session
        deadline = monotonic() + 8
        self.pipe.settimeout(8)
        self.pipe.sendall(json.dumps(request).encode() + b"\0")
        while monotonic() < deadline:
            while (end := self.pending.find(0)) < 0:
                self.pipe.settimeout(max(0.001, deadline - monotonic()))
                data = self.pipe.recv(65536)
                require(
                    data and len(self.pending) + len(data) <= _PIPE_LIMIT,
                    "Chromium control framing failed.",
                )
                self.pending.extend(data)
            reply = json.loads(self.pending[:end])
            del self.pending[: end + 1]
            if reply.get("id") != self.serial:
                continue
            require("error" not in reply, "Chromium fixture command failed: " + method)
            return reply["result"]
        raise RuntimeError("Chromium fixture command timed out: " + method)

    def target(self, context):
        ident = self.call(
            "Target.createTarget", {"url": "about:blank", "browserContextId": context}
        )["targetId"]
        return ident, self.attach(ident)

    def attach(self, ident):
        return self.call("Target.attachToTarget", {"targetId": ident, "flatten": True})[
            "sessionId"
        ]

    def evaluate(self, session, expression):
        value = self.call(
            "Runtime.evaluate",
            {
                "expression": expression,
                "returnByValue": True,
                "awaitPromise": True,
            },
            session=session,
        )
        return value.get("result", {}).get("value")

    def until(self, probe, reason):
        deadline = monotonic() + 8
        while monotonic() < deadline:
            if value := probe():
                return value
            sleep(0.025)
        raise RuntimeError(reason)

    def navigate(self, session, url, condition):
        self.call("Page.navigate", {"url": url}, session=session)
        return self.until(
            lambda: self.evaluate(session, condition),
            "Expected fixture document was not reached.",
        )


@contextmanager
def chromium(binary, *, loopback_names=()):
    # No TCP DevTools listener, existing profile, process environment, or
    # sandbox bypass. The reserved (unserved) proxy denies non-loopback HTTP.
    # Optional synthetic .localhost names use the browser's built-in resolution
    # (not custom DNS mappings); all other hostname resolution is disabled.
    if not all(
        re.fullmatch(r"(native|manager)\.[0-9a-f]{32}\.localhost", name)
        for name in loopback_names
    ):
        raise ValueError("Invalid fixture loopback name.")
    excludes = ("127.0.0.1", "127.0.0.2", *loopback_names)
    resolver = ", ".join([*(f"EXCLUDE {name}" for name in excludes), "MAP * ~NOTFOUND"])
    with (
        tempfile.TemporaryDirectory(prefix="manager-bootstrap-") as directory,
        socket.socket() as proxy,
    ):
        proxy.bind(("127.0.0.1", 0))
        home = Path(directory)
        identity = {}
        if os.getuid() == 0:
            os.chown(home, 65534, 65534)
            identity = {"user": 65534, "group": 65534, "extra_groups": []}
        peer, child = socket.socketpair()
        with peer, child:
            process = subprocess.Popen(
                [
                    sys.executable,
                    "-I",
                    "-S",
                    "-B",
                    "-c",
                    _BROWSER_EXEC,
                    str(child.fileno()),
                    str(binary),
                    "--headless",
                    "--no-first-run",
                    "--disable-gpu",
                    "--disable-background-networking",
                    "--disable-component-update",
                    "--disable-extensions",
                    "--disable-sync",
                    "--remote-debugging-pipe",
                    "--no-default-browser-check",
                    f"--host-resolver-rules={resolver}",
                    "--disable-quic",
                    f"--proxy-server=http://127.0.0.1:{proxy.getsockname()[1]}",
                    f"--user-data-dir={home / 'profile'}",
                    "about:blank",
                ],
                cwd=home,
                env={
                    "HOME": directory,
                    "PATH": "/usr/bin:/bin",
                    "TMPDIR": directory,
                    "XDG_CONFIG_HOME": directory,
                },
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                pass_fds=(child.fileno(),),
                **identity,
            )
            child.close()
            browser = Browser(peer)
            try:
                yield browser
            finally:
                if process.poll() is None:
                    try:
                        browser.call("Browser.close")
                    except (OSError, RuntimeError):
                        pass  # The browser can close the pipe before its reply.
                try:
                    process.wait(8)
                except subprocess.TimeoutExpired:
                    process.terminate()
                    try:
                        process.wait(3)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(3)
                    raise RuntimeError("Chromium did not close normally.") from None
                require(process.returncode == 0, "Chromium did not exit cleanly.")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def setup(self):
        super().setup()
        self.connection.settimeout(5)

    def log_message(self, *_):
        pass

    def reply(
        self, status, body=b"", *, mime="text/html", headers=(), referrer="no-referrer"
    ):
        self.send_response(status)
        for key, value in headers:
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Type", mime)
        self.send_header("Connection", "close")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", referrer)
        self.end_headers()
        self.wfile.write(body)

    def token(self):
        length = self.headers.get("Content-Length")
        if length == "43":
            value = self.rfile.read(43)
            if _TOKEN.fullmatch(value):
                return value
        if length == "50":
            value = self.rfile.read(50)
            if value.startswith(b"ticket=") and _TOKEN.fullmatch(value[7:]):
                return value[7:]
        return None


@contextmanager
def listen(host, handler, *, server_identity=False):
    with ThreadingHTTPServer((host, 0), handler) as server:
        worker = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05})
        worker.start()
        try:
            yield server if server_identity else f"http://{host}:{server.server_port}"
        finally:
            server.shutdown()
            worker.join(2)
            require(
                not worker.is_alive(), "A fixture loopback listener did not retire."
            )


def read_native(child, incoming):
    child.stdin.write(incoming)
    child.stdin.flush()
    deadline = monotonic() + 4
    output = bytearray()
    while True:
        left = deadline - monotonic()
        require(
            left > 0 and select.select([child.stdout], [], [], left)[0],
            "The native fixture reply timed out.",
        )
        data = os.read(child.stdout.fileno(), 4096)
        if not data:
            break
        output.extend(data)
        require(len(output) <= 8192, "The native fixture reply exceeded its bound.")
    require(
        child.wait(timeout=max(0.001, deadline - monotonic())) == 0,
        "The original fixture relay did not retire.",
    )
    return bytes(output)


class Experiment:
    """One bounded fixture exchange, not browser admission or authorization."""

    def __init__(self, *, allow):
        self.allow = allow
        self.code = secrets.token_urlsafe(16)
        self.cookie = None
        self.pair_attempted = False
        self.native_once = False
        self.cookie_hash = None
        self.ticket = None
        self.deadline = 0
        self.manager_hash = None
        self.bootstrap_hits = 0
        self.claims = []
        self.accepted = 0
        self.native_frames = 0
        self.lock = Lock()

    def native_handler(self):
        experiment = self

        class Native(Handler):
            def do_GET(handler):
                authority = urlsplit(experiment.gateway.url).netloc
                if handler.headers.get("Host") != authority or handler.headers.get(
                    "Origin"
                ) not in (None, experiment.gateway.url):
                    return handler.reply(401)
                if handler.path == experiment.pair_path and not experiment.native_once:
                    experiment.native_once = True
                    return handler.reply(
                        302,
                        headers=(
                            ("Location", "/"),
                            (
                                "Set-Cookie",
                                experiment.cookie
                                + "; Max-Age=2592000; Path=/; HttpOnly; SameSite=Lax",
                            ),
                        ),
                    )
                if handler.path == "/fixture-worker-page":
                    return handler.reply(
                        200,
                        b"""<!doctype html><script>
                    (async()=>{await navigator.serviceWorker.register('/fixture-worker.js');
                    await navigator.serviceWorker.ready; document.title='Worker installed';})();
                    </script>""",
                    )
                if handler.path == "/fixture-worker.js":
                    return handler.reply(
                        200,
                        b"""
                    self.addEventListener('install', e=>e.waitUntil(self.skipWaiting()));
                    self.addEventListener('activate', e=>e.waitUntil(self.clients.claim()));
                    self.addEventListener('fetch', e=>{
                      if (new URL(e.request.url).pathname==='/fixture-first-document')
                        e.respondWith(new Response('<title>Worker intercepted</title>',
                          {headers:{'Content-Type':'text/html'}}));
                    });""",
                        mime="text/javascript",
                    )
                valid = handler.headers.get("Cookie") == experiment.cookie
                if handler.path == "/api/info":
                    return handler.reply(
                        200 if valid else 401, b"{}", mime="application/json"
                    )
                if handler.path == experiment.frame_path and valid:
                    with experiment.lock:
                        experiment.native_frames += 1
                    return handler.reply(200, b"<title>Synthetic native frame</title>")
                return handler.reply(401)

        return Native

    def companion_handler(self):
        experiment = self

        class Manager(Handler):
            def do_POST(handler):
                if handler.headers.get("Host") != urlsplit(experiment.manager).netloc:
                    return handler.reply(401)
                token = handler.token()
                if token is None:
                    return handler.reply(401)
                origin = handler.headers.get("Origin")
                with experiment.lock:
                    if (
                        experiment.ticket != digest(token)
                        or monotonic() >= experiment.deadline
                    ):
                        return handler.reply(401)
                    if handler.path == _CLAIM and origin == experiment.gateway.url:
                        if experiment.claims:
                            return handler.reply(401)
                        experiment.claims.append(
                            (
                                "Cookie" in handler.headers,
                                handler.headers.get("Referer")
                                == experiment.gateway.url + "/",
                            )
                        )
                    elif handler.path == _FINISH and origin == experiment.manager:
                        cookie = handler.headers.get("Cookie", "").encode("latin-1")
                        if digest(cookie) != experiment.manager_hash:
                            return handler.reply(401)
                        experiment.ticket = None
                        experiment.accepted += 1
                        return handler.reply(
                            200, b"fixture-verification-only", mime="text/plain"
                        )
                    else:
                        return handler.reply(401)
                nonce = secrets.token_urlsafe(16)
                body = f"""<!doctype html><title>Fixture companion</title>
                <script nonce="{nonce}">
                fetch("{_FINISH}",{{method:"POST",body:"{token.decode("ascii")}",
                credentials:"same-origin",cache:"no-store"}}).then(r=>document.title=
                r.ok ? "Fixture companion linked" : "Fixture companion refused");
                </script>""".encode()
                return handler.reply(
                    200,
                    body,
                    referrer="origin",
                    headers=(
                        ("Cross-Origin-Opener-Policy", "same-origin"),
                        (
                            "Content-Security-Policy",
                            "default-src 'none'; connect-src 'self'; "
                            f"script-src 'nonce-{nonce}'; frame-ancestors 'none'; base-uri 'none'",
                        ),
                    ),
                )

        return Manager

    @staticmethod
    def http(stream, status, body=b"", headers=(), *, referrer="no-referrer"):
        fields = (
            f"HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {len(body)}\r\n"
            "Content-Type: text/html\r\nCache-Control: no-store\r\n"
            f"Referrer-Policy: {referrer}\r\n"
        )
        stream.sendall(
            (
                fields
                + "".join(f"{key}: {value}\r\n" for key, value in headers)
                + "\r\n"
            ).encode()
            + body
        )
        return True

    def respond(self, gateway, stream, child, raw):
        # Exact fixture interception. Non-fixture requests retain ordinary
        # Gateway dispatch, including later native shell and the native iframe.
        head, _, body = raw.partition(b"\r\n\r\n")
        line, _, rest = head.partition(b"\r\n")
        if line not in (
            f"GET {self.pair_path} HTTP/1.1".encode(),
            f"GET {_START} HTTP/1.1".encode(),
        ):
            return studio_respond(gateway, stream, child, raw)
        if body:
            return self.http(stream, "401 Unauthorized")
        fields = {}
        for field in rest.split(b"\r\n"):
            key, colon, value = field.partition(b":")
            if not colon or key.lower() in fields:
                return self.http(stream, "401 Unauthorized")
            fields[key.lower()] = value.strip()
        authority = urlsplit(gateway.url).netloc
        if fields.get(b"host") != authority.encode() or gateway is not self.gateway:
            return self.http(stream, "401 Unauthorized")
        if line.startswith(f"GET {self.pair_path} ".encode()):
            with self.lock:
                if self.pair_attempted:
                    return self.http(stream, "401 Unauthorized")
                self.pair_attempted = True
            try:
                upstream = web_native_pair._reply(read_native(child, raw))
                value = web_native_pair._parse_cookie(upstream, authority)
            except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
                return self.http(stream, "401 Unauthorized")
            self.cookie_hash = digest(
                (web_native_pair._cookie_name(authority) + "=" + value).encode()
            )
            return self.http(
                stream,
                "302 Found",
                headers=(
                    ("Location", _START),
                    ("Set-Cookie", upstream[1]["set-cookie"][0]),
                ),
            )
        with self.lock:
            self.bootstrap_hits += 1
            if (
                not self.allow
                or self.manager_hash is None
                or self.ticket is not None
                or self.accepted
                or self.cookie_hash != digest(fields.get(b"cookie", b""))
            ):
                return self.http(stream, "401 Unauthorized")
            token = secrets.token_urlsafe(32)
            self.ticket = digest(token.encode())
            self.deadline = monotonic() + 30
        body = f"""<!doctype html><title>Fixture first document</title>
        <form method="post" target="_blank" rel="noopener" action="{escape(self.manager + _CLAIM)}">
        <input type="hidden" name="ticket" value="{token}">
        <button id="companion">Continue to the isolated companion</button></form>""".encode()
        return self.http(
            stream,
            "200 OK",
            body,
            # Keep the pairing path and any payload out of the referrer while
            # avoiding Chromium's opaque Origin on a no-referrer form POST.
            referrer="origin",
            headers=(
                (
                    "Content-Security-Policy",
                    "default-src 'none'; frame-src 'none'; "
                    f"frame-ancestors 'none'; base-uri 'none'; form-action {self.manager}",
                ),
            ),
        )

    def relay(self, _box, _data, port):
        require(port == urlsplit(self.upstream).port, "Wrong fixture upstream.")
        return box.ContainerCommand(
            [sys.executable, "-I", "-S", "-B", "-c", service.PROXY, str(port)], {}
        )

    @contextmanager
    def endpoints(self):
        inventory = [
            {
                "id": "ses_fixture",
                "title": "Synthetic session",
                "location": {"directory": "/synthetic/project"},
                "time": {"updated": 1},
            }
        ]
        with (
            listen("127.0.0.1", self.native_handler()) as self.upstream,
            listen("127.0.0.2", self.companion_handler()) as self.manager,
            patch.object(studio, "respond", side_effect=self.respond),
            patch.object(service, "relay_command", side_effect=self.relay),
            patch.object(service, "web_session_catalog", return_value=inventory),
            service.Gateway(
                box,
                {"id": "a" * 32, "project": "/synthetic/project"},
                {"url": self.upstream},
                selection_snapshot_reader=lambda *_: SimpleNamespace(
                    status="valid",
                    tabs=("ses_fixture",),
                    selected="ses_fixture",
                    activeRoot="ses_fixture",
                    source="owner-tui",
                ),
            ) as self.gateway,
        ):
            authority = urlsplit(self.gateway.url).netloc
            self.cookie = (
                web_native_pair._cookie_name(authority)
                + "="
                + (secrets.token_urlsafe(7) + "." + secrets.token_urlsafe(32))
            )
            self.pair_path = "/auth/connect/" + self.code
            self.frame_path = self.gateway.native_session_route("ses_fixture")
            yield self.gateway.url + self.pair_path


studio_respond = studio.respond


def refused(url, *, token=None, origin=None, cookie=None):
    fields = {}
    if origin is not None:
        fields["Origin"] = origin
    if cookie is not None:
        fields["Cookie"] = cookie
    try:
        with build_opener(ProxyHandler({})).open(
            Request(url, data=token, headers=fields), timeout=5
        ):
            raise RuntimeError("A refused fixture request was admitted.")
    except HTTPError as error:
        with error:
            require(error.code == 401, "A fixture refusal differed from 401.")


def exercise(browser):
    fresh = Experiment(allow=True)
    context = browser.call("Target.createBrowserContext")["browserContextId"]
    try:
        with fresh.endpoints() as link:
            target, session = browser.target(context)
            refused(fresh.gateway.url + _START)
            nonce = secrets.token_urlsafe(32)
            fresh.manager_hash = digest(("fixture_manager=" + nonce).encode())
            browser.call(
                "Storage.setCookies",
                {
                    "browserContextId": context,
                    "cookies": [
                        {
                            "url": fresh.manager + "/",
                            "name": "fixture_manager",
                            "value": nonce,
                            "httpOnly": True,
                            "sameSite": "Strict",
                            "path": "/",
                        }
                    ],
                },
            )
            browser.navigate(
                session, link, "document.title === 'Fixture first document'"
            )
            require(
                browser.evaluate(
                    session,
                    "(async()=>navigator.serviceWorker.controller === null && "
                    "(await navigator.serviceWorker.getRegistrations()).length === 0)()",
                ),
                "The disposable native origin was not fresh.",
            )
            require(
                browser.evaluate(
                    session, "document.querySelectorAll('iframe').length === 0"
                ),
                "An iframe mounted before the handoff.",
            )
            refused(link)
            token = browser.evaluate(
                session, "document.querySelector('input').value"
            ).encode()
            refused(fresh.manager + _FINISH, token=token, origin=fresh.manager)
            refused(
                fresh.manager + _FINISH,
                token=token,
                origin=fresh.gateway.url,
                cookie="fixture_manager=" + nonce,
            )
            x, y = browser.evaluate(
                session,
                """(()=>{
                const r=document.getElementById('companion').getBoundingClientRect();
                return [r.x+r.width/2,r.y+r.height/2]; })()""",
            )
            for name in ("mousePressed", "mouseReleased"):
                browser.call(
                    "Input.dispatchMouseEvent",
                    {"type": name, "x": x, "y": y, "button": "left", "clickCount": 1},
                    session=session,
                )

            def companion():
                return next(
                    (
                        row
                        for row in browser.call("Target.getTargets")["targetInfos"]
                        if row["url"] == fresh.manager + _CLAIM
                        and row.get("browserContextId") == context
                        and row["targetId"] != target
                        and row["title"] == "Fixture companion linked"
                    ),
                    None,
                )

            linked = browser.until(
                companion, "The independently primed companion did not redeem."
            )
            isolated = browser.attach(linked["targetId"])
            require(
                browser.evaluate(
                    isolated, "window.opener === null && window.top === window"
                ),
                "The companion was not an isolated top-level view.",
            )
            require(
                fresh.claims == [(False, True)]
                and fresh.accepted == 1
                and fresh.native_frames == 0,
                "Unexpected cross-site headers, replay, or premature native mount.",
            )
            refused(
                fresh.manager + _FINISH,
                token=token,
                origin=fresh.manager,
                cookie="fixture_manager=" + nonce,
            )
            require(
                browser.evaluate(
                    session, "document.title === 'Fixture first document'"
                ),
                "The handoff replaced the original native tab.",
            )
            browser.navigate(
                session,
                fresh.gateway.url + studio.INDEX,
                "document.querySelectorAll('iframe').length === 1 && "
                "document.getElementById('native')?.contentDocument?.title"
                " === 'Synthetic native frame'",
            )
            require(
                fresh.native_frames == 1, "The native iframe did not load exactly once."
            )
    finally:
        browser.call("Target.disposeBrowserContext", {"browserContextId": context})

    dirty = Experiment(allow=False)
    context = browser.call("Target.createBrowserContext")["browserContextId"]
    try:
        with dirty.endpoints() as link:
            _, session = browser.target(context)
            browser.navigate(
                session,
                dirty.gateway.url + "/fixture-worker-page",
                "document.title === 'Worker installed'",
            )
            browser.navigate(session, link, "document.title === 'Worker intercepted'")
            require(
                dirty.native_once
                and dirty.cookie_hash is not None
                and dirty.bootstrap_hits == 0
                and dirty.ticket is None
                and dirty.accepted == 0,
                "The contaminated browser did not demonstrate pre-document interception.",
            )
            require(
                browser.evaluate(
                    session, "document.querySelectorAll('iframe').length === 0"
                ),
                "The worker fixture unexpectedly mounted an iframe.",
            )
    finally:
        browser.call("Target.disposeBrowserContext", {"browserContextId": context})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chromium", type=Path, required=True)
    args = parser.parse_args()
    with chromium(args.chromium.resolve(strict=True)) as browser:
        exercise(browser)
    print(
        "Controlled first-document handoff and service-worker blocker passed (synthetic only)."
    )


if __name__ == "__main__":
    main()
