"""Loopback HTTP evidence, not browser, real native, or live owner acceptance."""

from contextlib import contextmanager, redirect_stdout
from http.cookiejar import CookieJar
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from html.parser import HTMLParser
import io
import sys
from threading import Thread
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPCookieProcessor, ProxyHandler, Request, build_opener

from oc_box import oc_box as box, ui_state, web_sessions as studio
from oc_box import workspace_service as service


_ORIGINAL_CODE = "fixture-original"
_OTHER_CODE = "fixture-independent"
_FIXTURE_BASIC = "Basic c3ludGhldGlj"
_NATIVE_FRAME = b"<!doctype html><title>Synthetic native frame</title>"


class FixtureHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def reply(self, status, body=b"", **headers):
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        for name, value in headers.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)


@contextmanager
def loopback(host, handler):
    with ThreadingHTTPServer((host, 0), handler) as server:
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05})
        thread.start()
        try:
            yield "http://" + host + ":" + str(server.server_port)
        finally:
            server.shutdown()
            thread.join(2)
            if thread.is_alive():
                raise RuntimeError("The synthetic listener did not retire.")


class Frame(HTMLParser):
    def __init__(self, body):
        super().__init__()
        self.frames = []
        self.feed(body.decode("utf-8"))

    def handle_starttag(self, tag, attrs):
        if tag == "iframe":
            self.frames.append(dict(attrs))


def client():
    # Cookie jars model HTTP host scoping only, not a browser's SameSite or
    # navigation policy. Client identity is known to the harness, not a server.
    return build_opener(ProxyHandler({}), HTTPCookieProcessor(CookieJar()))


class PairingEvidenceTests(unittest.TestCase):
    def refusal(self, opener, url, *, headers=None):
        with self.assertRaises(HTTPError) as found:
            opener.open(Request(url, headers=headers or {}), timeout=5)
        with found.exception as response:
            self.assertEqual(response.code, 401)
            response.read()

    def test_one_link_and_native_origin_auth_do_not_link_the_isolated_companion(self):
        gateway = None
        # Two independent pairing codes on the same fixture service. Only the
        # original is issued by the ordinary launcher in this run.
        unspent = {_OTHER_CODE}
        cookies = set()
        authentication = []
        companion_requests = []

        class Native(FixtureHandler):
            def do_GET(handler):
                host, origin = handler.headers["Host"], handler.headers["Origin"]
                authority = gateway.url.removeprefix("http://")
                if host != authority or origin not in (None, gateway.url):
                    return handler.reply(401)
                if handler.path.startswith("/auth/connect/"):
                    code = handler.path.removeprefix("/auth/connect/")
                    if code not in unspent:
                        return handler.reply(401)
                    unspent.remove(code)
                    cookie = (
                        f"opencode_session_{gateway.listener.getsockname()[1]}={code}"
                    )
                    cookies.add(cookie)
                    return handler.reply(
                        302,
                        Location="/",
                        **{"Set-Cookie": cookie + "; HttpOnly; SameSite=Lax; Path=/"},
                    )
                valid = handler.headers["Cookie"] in cookies
                if handler.path == "/api/info":
                    authentication.append(
                        (valid, origin, "Authorization" in handler.headers)
                    )
                    allowed = (
                        valid or handler.headers["Authorization"] == _FIXTURE_BASIC
                    )
                    return handler.reply(200 if allowed else 401, b"{}")
                if (
                    handler.path == gateway.native_session_route("ses_fixture")
                    and valid
                ):
                    return handler.reply(
                        200, _NATIVE_FRAME, **{"Content-Type": "text/html"}
                    )
                return handler.reply(401)

        class Companion(FixtureHandler):
            def do_GET(handler):
                # This placeholder serves no authority. Record only the
                # request evidence available from this origin, not raw cookies.
                companion_requests.append(
                    (
                        handler.path,
                        handler.client_address[0],
                        handler.headers["Host"],
                        handler.headers["Origin"],
                        handler.headers["Sec-Fetch-Site"],
                        "Cookie" in handler.headers,
                        "Authorization" in handler.headers,
                    )
                )
                handler.reply(200, b"Isolated fixture; no authority.")

        def verify_printed_link(*_):
            lines = output.getvalue().splitlines()
            self.assertEqual(len(lines), 3)
            link = lines[1]
            self.assertEqual(link, gateway.url + "/auth/connect/" + _ORIGINAL_CODE)
            self.assertNotIn(companion, output.getvalue())
            shell = gateway.url + studio.INDEX
            paired, independent, unrelated = client(), client(), client()
            self.refusal(paired, shell)
            with paired.open(link, timeout=5) as response:
                self.assertEqual(response.geturl(), shell)
                self.assertEqual(response.status, 200)
                (frame,) = Frame(response.read()).frames
            self.assertEqual(frame["id"], "native")
            self.assertEqual(frame["src"], gateway.native_session_route("ses_fixture"))
            self.assertEqual(urlsplit(frame["src"]).netloc, "")
            self.refusal(unrelated, link)
            self.refusal(unrelated, shell)
            with independent.open(
                gateway.url + "/auth/connect/" + _OTHER_CODE, timeout=5
            ) as response:
                self.assertEqual(response.geturl(), shell)
                self.assertEqual(Frame(response.read()).frames, [frame])

            # The original Gateway still checks the exact origin; a distinct
            # manager origin cannot use a paired client's native auth.
            origin = {"Origin": companion, "Sec-Fetch-Site": "cross-site"}
            native_calls = len(authentication)
            self.refusal(paired, shell, headers=origin)
            self.assertEqual(len(authentication), native_calls)
            with paired.open(
                Request(shell, headers={"Origin": gateway.url}), timeout=5
            ) as response:
                self.assertEqual(Frame(response.read()).frames, [frame])
            self.assertEqual(authentication[-1], (True, gateway.url, False))
            with unrelated.open(
                Request(shell, headers={"Authorization": _FIXTURE_BASIC}), timeout=5
            ) as response:
                self.assertEqual(Frame(response.read()).frames, [frame])
            self.assertEqual(authentication[-1], (False, None, True))

            # The exact companion address, reached by the original paired
            # client, another native pairing, and a client with no native
            # credentials, conveys the same evidence to the companion.
            with paired.open(gateway.url + frame["src"], timeout=5) as response:
                self.assertEqual(response.read(), _NATIVE_FRAME)
            for opener in (paired, independent, unrelated):
                with opener.open(companion + "/", timeout=5) as response:
                    self.assertEqual(
                        response.read(), b"Isolated fixture; no authority."
                    )
            self.assertEqual(
                companion_requests,
                [
                    (
                        "/",
                        "127.0.0.1",
                        urlsplit(companion).netloc,
                        None,
                        None,
                        False,
                        False,
                    )
                ]
                * 3,
            )
            with paired.open(gateway.url + frame["src"], timeout=5) as response:
                self.assertEqual(response.read(), _NATIVE_FRAME)
            raise KeyboardInterrupt

        gateway_type = service.Gateway

        def remember_gateway(*args, **kwargs):
            nonlocal gateway
            gateway = gateway_type(*args, **kwargs)
            return gateway

        def issue_pair(_box, _data, _connection, method, route):
            self.assertEqual((method, route), ("POST", "/api/pair"))
            self.assertNotIn(_ORIGINAL_CODE, unspent)
            unspent.add(_ORIGINAL_CODE)
            return {"code": _ORIGINAL_CODE}

        def relay(_box, _data, port):
            self.assertEqual(port, upstream_port)
            return box.ContainerCommand(
                [sys.executable, "-I", "-S", "-B", "-c", service.PROXY, str(port)], {}
            )

        output = io.StringIO()
        snapshot = SimpleNamespace(
            status="valid",
            tabs=("ses_fixture",),
            selected="ses_fixture",
            activeRoot="ses_fixture",
            source="owner-tui",
        )
        inventory = [
            {
                "id": "ses_fixture",
                "title": "Synthetic session",
                "location": {"directory": "/synthetic/project"},
                "time": {"updated": 1},
            }
        ]
        with (
            loopback("127.0.0.1", Native) as upstream,
            loopback("127.0.0.2", Companion) as companion,
        ):
            upstream_port = urlsplit(upstream).port
            with (
                patch.object(service, "live_connection", return_value=None),
                patch.object(service, "Gateway", side_effect=remember_gateway),
                patch.object(service, "api", side_effect=issue_pair) as pair,
                patch.object(service, "relay_command", side_effect=relay),
                patch.object(service, "web_session_catalog", return_value=inventory),
                patch.object(ui_state, "read_snapshot", return_value=snapshot),
                patch.object(service, "build_opener", side_effect=verify_printed_link),
                redirect_stdout(output),
            ):
                code = service.web_session(
                    box,
                    {"id": "a" * 32, "project": "/synthetic/project"},
                    {"url": upstream},
                    SimpleNamespace(port=0, no_open=True),
                )
            self.assertEqual(code, 0)
            pair.assert_called_once()
            self.assertTrue(gateway.closed.is_set())
            self.assertEqual(gateway.listener.fileno(), -1)
